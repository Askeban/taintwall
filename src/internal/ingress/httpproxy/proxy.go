package httpproxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/protocol/mcp"
	"github.com/sec-company/taintwall/internal/registry"
)

// LLMRequestModifier allows downstream slices (Dual Enforcement / F04) to inspect
// or splice LLM JSON bodies before forwarding upstream.
type LLMRequestModifier func(ctx context.Context, route RouteInfo, body []byte) ([]byte, error)

// Option configures optional dependencies on Proxy (backward-compatible with Slice 1 NewProxy).
type Option func(*proxyOptions)

type proxyOptions struct {
	store *audit.Store
	reg   *registry.Registry
}

// WithAuditStore attaches a metadata-only SQLite WAL store for observe-mode recording.
func WithAuditStore(store *audit.Store) Option {
	return func(o *proxyOptions) {
		o.store = store
	}
}

// WithRegistry supplies a pre-initialized Tool Registry (defaults to registry.New(cfg)).
func WithRegistry(reg *registry.Registry) Option {
	return func(o *proxyOptions) {
		o.reg = reg
	}
}

// HealthMetrics captures runtime safety counters exposed on /api/v1/health.
type HealthMetrics struct {
	SessionChurnAlerts        []ChurnAlert `json:"session_churn_alerts"`
	UnmonitoredResponsesCount int64        `json:"unmonitored_responses_count"`
	SSRFBlockedCount          int64        `json:"ssrf_blocked_count"`
	RugPullBlockedCount       int64        `json:"rug_pull_blocked_count"`
	Day0PoisonBlockedCount    int64        `json:"day0_poison_blocked_count"`
	ListChangedInvalidations  int64        `json:"list_changed_invalidations"`
}

var ErrMCPInspectFailed = errors.New("MCP_RESPONSE_INSPECT_FAILED")

// Proxy is the Taintwall explicit HTTP/SSE reverse proxy.
type Proxy struct {
	cfg            config.Config
	logger         *log.Logger
	canary         *SessionChurnCanary
	llmModifier    LLMRequestModifier
	reg            *registry.Registry
	store          *audit.Store
	mcpInterceptor *mcp.Interceptor
	transport      *http.Transport
	noRedirClient  *http.Client
	llmUpstreams   map[string]*url.URL
	mcpUpstreams   map[string]*url.URL
	unmonitoredRsp atomic.Int64
	ssrfBlocked    atomic.Int64
}

// NewProxy constructs a validated reverse proxy with hardened transport defaults
// and fail-closed Slice 2 MCP pinning & Day-0 poisoning enforcement.
func NewProxy(cfg config.Config, logger *log.Logger, llmModifier LLMRequestModifier, opts ...Option) (*Proxy, error) {
	if logger == nil {
		logger = log.Default()
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	var opt proxyOptions
	for _, o := range opts {
		if o != nil {
			o(&opt)
		}
	}

	reg := opt.reg
	if reg == nil {
		var err error
		reg, err = registry.New(cfg)
		if err != nil {
			return nil, fmt.Errorf("init tool registry: %w", err)
		}
	}

	llmURLs := make(map[string]*url.URL, len(cfg.Upstreams.LLM))
	for k, v := range cfg.Upstreams.LLM {
		u, err := url.Parse(v.URL)
		if err != nil {
			return nil, fmt.Errorf("parse llm upstream %q: %w", k, err)
		}
		llmURLs[k] = u
	}

	mcpURLs := make(map[string]*url.URL, len(cfg.Upstreams.MCP))
	for k, v := range cfg.Upstreams.MCP {
		u, err := url.Parse(v.URL)
		if err != nil {
			return nil, fmt.Errorf("parse mcp upstream %q: %w", k, err)
		}
		mcpURLs[k] = u
	}

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}

	// F11: Explicit non-redirect client for any direct upstream calls.
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	p := &Proxy{
		cfg:            cfg,
		logger:         logger,
		llmModifier:    llmModifier,
		reg:            reg,
		store:          opt.store,
		mcpInterceptor: mcp.NewInterceptor(reg, opt.store, cfg.Mode, logger),
		transport:      tr,
		noRedirClient:  client,
		llmUpstreams:   llmURLs,
		mcpUpstreams:   mcpURLs,
	}
	p.canary = NewSessionChurnCanary(func(a ChurnAlert) {
		p.logger.Printf("WARN %s agent_id=%s sampled=%d single_turn=%.2f mcp_only=%.2f",
			a.Reason, a.AgentID, a.SampledSessions, a.SingleTurnRatio, a.MCPOnlyRatio)
	})

	if cfg.AllowIPFallback {
		p.logger.Printf("WARN allow_ip_fallback=true is enabled; unsafe behind shared K8s NAT")
	}

	return p, nil
}

// Registry returns the proxy's Tool Registry.
func (p *Proxy) Registry() *registry.Registry {
	return p.reg
}

// Binder returns the proxy's F08 3-tier normalized LLM<->MCP tool binder.
func (p *Proxy) Binder() *registry.Binder {
	return p.reg.Binder()
}

// Metrics returns a point-in-time snapshot for /api/v1/health.
func (p *Proxy) Metrics() HealthMetrics {
	rugPull, day0, listChanged := p.reg.Counters()
	return HealthMetrics{
		SessionChurnAlerts:        p.canary.Alerts(),
		UnmonitoredResponsesCount: p.unmonitoredRsp.Load(),
		SSRFBlockedCount:          p.ssrfBlocked.Load(),
		RugPullBlockedCount:       rugPull,
		Day0PoisonBlockedCount:    day0,
		ListChangedInvalidations:  listChanged,
	}
}

// ServeHTTP routes, validates, and reverse-proxies LLM and MCP requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var bodyBytes []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		r.Body = http.MaxBytesReader(w, r.Body, p.cfg.MaxBodyBytes)
		var err error
		bodyBytes, err = io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE",
					fmt.Sprintf("request body exceeds max_body_bytes (%d)", p.cfg.MaxBodyBytes))
				return
			}
			writeJSONError(w, http.StatusBadRequest, "BODY_READ_ERROR", "failed to read request body")
			return
		}
		_ = r.Body.Close()
	}

	route, err := ParseRoute(r, p.cfg.Preset, p.cfg.AllowIPFallback, bodyBytes)
	if err != nil {
		var rErr *RouteError
		if errors.As(err, &rErr) {
			writeJSONError(w, rErr.Status, rErr.Code, rErr.Message)
			return
		}
		writeJSONError(w, http.StatusBadRequest, "INVALID_ROUTE", err.Error())
		return
	}

	if route.Warning != "" {
		p.logger.Printf("WARN route_warning=%q agent_id=%s session_id=%s kind=%s",
			route.Warning, route.AgentID, route.SessionID, route.Kind)
	}
	p.canary.Record(route.AgentID, route.SessionID, route.Kind)

	var target *url.URL
	switch route.Kind {
	case RouteLLM:
		target = p.llmUpstreams[route.UpstreamName]
	case RouteMCP:
		target = p.mcpUpstreams[route.UpstreamName]
	}
	if target == nil {
		writeJSONError(w, http.StatusNotFound, "UNKNOWN_UPSTREAM",
			fmt.Sprintf("unknown %s upstream %q", route.Kind, route.UpstreamName))
		return
	}

	// OpenAI /v1/responses guard (Stage 2 Fix — canonicalized path).
	if route.Kind == RouteLLM && isResponsesEndpoint(route.UpstreamPath) {
		if p.cfg.Mode == config.ModeEnforce {
			writeOpenAIError(w, http.StatusNotImplemented, "responses_api_unsupported",
				"use /v1/chat/completions or enable responses adapter")
			return
		}
		p.unmonitoredRsp.Add(1)
		p.logger.Printf("WARN UNMONITORED_RESPONSES_API session_id=%s agent_id=%s upstream=%s",
			route.SessionID, route.AgentID, route.UpstreamName)
	}

	var mcpPlan *mcp.RequestPlan

	// Body validation & modification on any request carrying a non-empty body.
	// Fail closed in enforce mode against Content-Type smuggling.
	if len(bodyBytes) > 0 {
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			if p.cfg.Mode == config.ModeEnforce {
				writeJSONError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE",
					"application/json Content-Type required on inspected LLM/MCP requests")
				return
			}
			p.logger.Printf("WARN non-json content-type on %s in observe mode session_id=%s", route.Kind, route.SessionID)
		}

		switch route.Kind {
		case RouteLLM:
			if _, err := jsonutil.LocateTopLevelFields(bodyBytes); err != nil {
				if p.cfg.Mode == config.ModeEnforce {
					writeJSONError(w, http.StatusBadRequest, "MALFORMED_JSON", "invalid or duplicate-key JSON payload")
					return
				}
				p.logger.Printf("WARN malformed llm json in observe mode session_id=%s: %v", route.SessionID, err)
			} else {
				if p.cfg.Mode == config.ModeObserve {
					p.mcpInterceptor.ObserveLLMTools(r.Context(), route.SessionID, route.ParentSessionID, bodyBytes)
				}
				if p.llmModifier != nil {
					mod, err := p.llmModifier(r.Context(), route, bodyBytes)
					if err != nil {
						if p.cfg.Mode == config.ModeEnforce {
							writeJSONError(w, http.StatusForbidden, "POLICY_DENIED", err.Error())
							return
						}
						p.logger.Printf("WARN llm modifier error in observe mode session_id=%s: %v", route.SessionID, err)
					} else {
						bodyBytes = mod
					}
				}
			}
		case RouteMCP:
			dup, err := jsonutil.HasDuplicateKeys(bodyBytes)
			if err != nil || dup {
				if p.cfg.Mode == config.ModeEnforce {
					writeJSONRPCErr(w, http.StatusBadRequest, -32700, "DUPLICATE_OR_INVALID_JSON",
						"malformed JSON or duplicate key rejected")
					return
				}
				p.logger.Printf("WARN invalid/duplicate mcp json in observe mode session_id=%s dup=%v err=%v",
					route.SessionID, dup, err)
			} else {
				plan, inspErr := p.mcpInterceptor.InspectRequest(
					r.Context(), route.SessionID, route.ParentSessionID, route.UpstreamName, bodyBytes,
				)
				if inspErr != nil {
					if p.cfg.Mode == config.ModeEnforce {
						writeJSONRPCErr(w, http.StatusOK, mcp.ErrCodePolicyDenied, registry.RuleL0RugPull,
							"MCP request inspection failed closed")
						return
					}
					p.logger.Printf("WARN mcp inspect error in observe mode session_id=%s: %v", route.SessionID, inspErr)
				} else if plan != nil {
					mcpPlan = plan
					if len(plan.ShortCircuitBody) > 0 {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write(plan.ShortCircuitBody)
						return
					}
					if len(plan.ForwardBody) > 0 {
						bodyBytes = plan.ForwardBody
					}
				}
			}
		}
	}

	if len(bodyBytes) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r.ContentLength = int64(len(bodyBytes))
		r.Header.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
	} else {
		r.Body = http.NoBody
		r.ContentLength = 0
		r.Header.Del("Content-Length")
	}

	rp := &httputil.ReverseProxy{
		Transport:     p.transport,
		FlushInterval: -1, // Immediate SSE chunk flushing
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = joinUpstreamPath(target.Path, route.UpstreamPath)
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = mergeRawQuery(target.RawQuery, r.URL.RawQuery)
			pr.Out.Host = target.Host

			// Force identity encoding on inspected routes so gzip never hides payloads.
			pr.Out.Header.Set("Accept-Encoding", "identity")
		},
		ModifyResponse: func(resp *http.Response) error {
			if route.Kind != RouteMCP {
				return nil
			}
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.Contains(ct, "text/event-stream") {
				if err := unwrapUnsupportedEncoding(resp); err != nil {
					return err
				}
				resp.Body = newSSEEndpointRewriter(
					resp.Body,
					target,
					route.LineageRaw,
					route.UpstreamName,
					func(ssrfErr error) {
						p.ssrfBlocked.Add(1)
						p.logger.Printf("ERROR %v session_id=%s upstream=%s",
							ssrfErr, route.SessionID, route.UpstreamName)
					},
					withSSEPreamble(mcp.DeniedBatchSSEFrames(mcpPlan)),
					withSSEPayloadInspector(func(data []byte) ([]byte, error) {
						return p.mcpInterceptor.InspectSSEPayload(
							r.Context(), route.SessionID, route.ParentSessionID, route.UpstreamName, mcpPlan, data,
						)
					}, p.cfg.MaxBodyBytes),
				)
				// Rewriting SSE endpoints/tools/list or prepending denied batch frames
				// changes byte length; clear upstream Content-Length so net/http streams chunked.
				resp.ContentLength = -1
				resp.Header.Del("Content-Length")
				return nil
			}

			// Inspect 2xx JSON (or expected tools/list) MCP responses.
			if resp.StatusCode >= 200 && resp.StatusCode < 300 &&
				(isJSONContentType(ct) || (mcpPlan != nil && mcpPlan.ExpectToolsList)) {
				if err := unwrapUnsupportedEncoding(resp); err != nil {
					return err
				}
				rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, p.cfg.MaxBodyBytes+1))
				_ = resp.Body.Close()
				if readErr != nil {
					return fmt.Errorf("%w: read upstream MCP response: %v", ErrMCPInspectFailed, readErr)
				}
				if int64(len(rawResp)) > p.cfg.MaxBodyBytes {
					return fmt.Errorf("%w: upstream MCP response exceeds max_body_bytes", ErrMCPInspectFailed)
				}

				outBody, inspErr := p.mcpInterceptor.InspectResponseJSON(
					r.Context(), route.SessionID, route.ParentSessionID, route.UpstreamName, mcpPlan, rawResp,
				)
				if inspErr != nil {
					if p.cfg.Mode == config.ModeEnforce {
						return fmt.Errorf("%w: %v", ErrMCPInspectFailed, inspErr)
					}
					p.logger.Printf("WARN mcp response inspect error in observe mode session_id=%s: %v",
						route.SessionID, inspErr)
					outBody = rawResp
				}

				resp.Body = io.NopCloser(bytes.NewReader(outBody))
				resp.ContentLength = int64(len(outBody))
				resp.Header.Set("Content-Length", strconv.Itoa(len(outBody)))
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			if errors.Is(proxyErr, ErrSSRFBlocked) || errors.Is(proxyErr, ErrSSELineTooLong) {
				p.logger.Printf("ERROR upstream sse closed due to SSE/SSRF guard session_id=%s err=%v",
					route.SessionID, proxyErr)
				return
			}
			if errors.Is(proxyErr, ErrMCPInspectFailed) {
				p.logger.Printf("ERROR mcp response failed inspection session_id=%s upstream=%s err=%v",
					route.SessionID, route.UpstreamName, proxyErr)
				writeJSONRPCErr(rw, http.StatusOK, mcp.ErrCodePolicyDenied, registry.RuleL0RugPull,
					"upstream MCP response rejected fail-closed")
				return
			}
			if errors.Is(proxyErr, ErrUnsupportedEncode) {
				writeJSONError(rw, http.StatusBadGateway, "UNSUPPORTED_UPSTREAM_ENCODING",
					"upstream returned compressed stream despite Accept-Encoding: identity")
				return
			}
			p.logger.Printf("ERROR upstream proxy error session_id=%s kind=%s upstream=%s err=%v",
				route.SessionID, route.Kind, route.UpstreamName, proxyErr)
			writeJSONError(rw, http.StatusBadGateway, "UPSTREAM_ERROR", "upstream request failed")
		},
	}

	rp.ServeHTTP(w, r)
}

// UpstreamClient returns the hardened http.Client (with CheckRedirect disabled) for Mode B / tests.
func (p *Proxy) UpstreamClient() *http.Client {
	return p.noRedirClient
}

// ScrubHeaders returns a copy of headers with sensitive credentials redacted for safe logging (F11).
func ScrubHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vals := range h {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "proxy-authorization" || lk == "x-api-key" ||
			lk == "x-auth-token" || lk == "cookie" || lk == "set-cookie" {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

type gzipReadCloser struct {
	gz  *gzip.Reader
	src io.ReadCloser
}

func (g *gzipReadCloser) Read(p []byte) (int, error) { return g.gz.Read(p) }
func (g *gzipReadCloser) Close() error {
	err1 := g.gz.Close()
	err2 := g.src.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

func unwrapUnsupportedEncoding(resp *http.Response) error {
	ce := strings.TrimSpace(strings.ToLower(resp.Header.Get("Content-Encoding")))
	if ce == "" || ce == "identity" {
		return nil
	}
	if ce == "gzip" {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			_ = resp.Body.Close()
			return fmt.Errorf("%w: invalid gzip body: %v", ErrUnsupportedEncode, err)
		}
		resp.Body = &gzipReadCloser{gz: gz, src: resp.Body}
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
		return nil
	}
	_ = resp.Body.Close()
	return fmt.Errorf("%w: %q", ErrUnsupportedEncode, ce)
}

func mergeRawQuery(baseQuery, reqQuery string) string {
	switch {
	case baseQuery == "":
		return reqQuery
	case reqQuery == "":
		return baseQuery
	default:
		return baseQuery + "&" + reqQuery
	}
}

func joinUpstreamPath(basePath, suffix string) string {
	base := strings.TrimSuffix(basePath, "/")
	if suffix == "" || suffix == "/" {
		if base == "" {
			return "/"
		}
		return base
	}
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	return base + suffix
}

func isResponsesEndpoint(upstreamPath string) bool {
	p := strings.ToLower(strings.TrimRight(path.Clean("/"+strings.TrimPrefix(upstreamPath, "/")), "/"))
	return p == "/v1/responses" || p == "/responses" ||
		strings.HasPrefix(p, "/v1/responses/") || strings.HasPrefix(p, "/responses/")
}

func isJSONContentType(ct string) bool {
	ct = strings.ToLower(ct)
	return ct == "" || strings.Contains(ct, "application/json") || strings.Contains(ct, "+json")
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
}

func writeOpenAIError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
			"type":    "invalid_request_error",
		},
	})
}

func writeJSONRPCErr(w http.ResponseWriter, status, rpcCode int, reason, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error": map[string]any{
			"code":    rpcCode,
			"message": msg,
			"data": map[string]any{
				"reason": reason,
			},
		},
	})
}
