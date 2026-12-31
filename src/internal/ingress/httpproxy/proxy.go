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
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sec-company/taintwall/internal/approval"
	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/dlp"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/ingress/auth"
	"github.com/sec-company/taintwall/internal/policy"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/protocol/llm"
	"github.com/sec-company/taintwall/internal/protocol/mcp"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

// LLMRequestModifier allows downstream slices or tests to inspect
// or splice LLM JSON bodies before forwarding upstream.
type LLMRequestModifier func(ctx context.Context, route RouteInfo, body []byte) ([]byte, error)

// Option configures optional dependencies on Proxy (backward-compatible with Slice 1 NewProxy).
type Option func(*proxyOptions)

type proxyOptions struct {
	store         *audit.Store
	reg           *registry.Registry
	handleStore   *handles.Store
	tokenVerifier *auth.Verifier
	credBroker    auth.CredentialBroker
}

// WithAuditStore attaches a metadata-only SQLite WAL store for observe-mode & Slice 3 persistence.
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

// WithHandleStore supplies a pre-configured F01 opaque handle vault.
func WithHandleStore(hs *handles.Store) Option {
	return func(o *proxyOptions) {
		o.handleStore = hs
	}
}

// WithTokenVerifier supplies a Mode B gw_tok JWT verifier (EdDSA/ES256).
func WithTokenVerifier(v *auth.Verifier) Option {
	return func(o *proxyOptions) {
		o.tokenVerifier = v
	}
}

// WithCredentialBroker supplies a Mode B CredentialBroker (Resolve invoked strictly post-ALLOW).
func WithCredentialBroker(b auth.CredentialBroker) Option {
	return func(o *proxyOptions) {
		o.credBroker = b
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
	AuditDroppedEvents        uint64       `json:"audit_dropped_events"`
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
	dag            *taint.DAG
	policyEngine   *policy.Engine
	policySnap     atomic.Pointer[runtimePolicy]
	reloadMu       sync.Mutex
	approvalMgr    *approval.Manager
	auditMetrics   *audit.Metrics
	auditRing      *audit.RingBuffer
	otelExporter   *audit.OTELExporter
	handleStore    *handles.Store
	tokenVerifier  *auth.Verifier
	credBroker     auth.CredentialBroker
	mcpInterceptor *mcp.Interceptor
	transport      *http.Transport
	noRedirClient  *http.Client
	llmUpstreams   map[string]*url.URL
	mcpUpstreams   map[string]*url.URL
	unmonitoredRsp atomic.Int64
	ssrfBlocked    atomic.Int64
}

// NewProxy constructs a validated reverse proxy with hardened transport defaults,
// Slice 2 MCP pinning & Day-0 protection, and Slice 3 IFC taint/policy/approval engine.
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

	eng, err := policy.NewEngineWithConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("init policy engine: %w", err)
	}

	var taintPers taint.Persister
	var apprPers approval.StorePersister
	if opt.store != nil {
		taintPers = opt.store
		apprPers = opt.store
	}
	dag := taint.NewDAG(cfg.SessionTTL, cfg.SourceBarrierTimeout, taintPers)
	if err := dag.InitKills(context.Background()); err != nil {
		return nil, fmt.Errorf("load persisted kills: %w", err)
	}
	dag.SetTrustedTargets(cfg.TrustedTargets)
	dag.SetTraceCorrelationEnabled(cfg.Auth.CorrelateByTraceparent)
	apprMgr := approval.NewManager(cfg.ApprovalSyncHold, cfg.ApprovalTTL, apprPers)
	apprMgr.SetOnDecide(func(tkt approval.Ticket) {
		if tkt.Status == approval.StatusDenied {
			if sess, ok := dag.GetSession(tkt.SessionID); ok {
				sess.RecordHITLDenial(tkt.ServerName, tkt.ToolName)
			}
		}
	})
	metrics := audit.NewMetrics()
	ring := audit.NewRingBuffer(cfg.AuditRingSize, cfg.AuditOverflow, opt.store, metrics)
	var otelExp *audit.OTELExporter
	if strings.TrimSpace(cfg.OtelEndpoint) != "" {
		otelExp = audit.NewOTELExporter(cfg.OtelEndpoint)
		ring.SetOTELExporter(otelExp)
	}

	llmURLs := make(map[string]*url.URL, len(cfg.Upstreams.LLM))
	for k, v := range cfg.Upstreams.LLM {
		u, err := url.Parse(v.URL)
		if err != nil {
			ring.Close()
			return nil, fmt.Errorf("parse llm upstream %q: %w", k, err)
		}
		llmURLs[k] = u
	}

	mcpURLs := make(map[string]*url.URL, len(cfg.Upstreams.MCP))
	for k, v := range cfg.Upstreams.MCP {
		u, err := url.Parse(v.URL)
		if err != nil {
			ring.Close()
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

	handleStore := opt.handleStore
	if handleStore == nil {
		var sinks []handles.SinkParamSpec
		for _, s := range cfg.Handles.AllowedSinks {
			sinks = append(sinks, handles.SinkParamSpec{Server: s.Server, Tool: s.Tool, ArgPath: s.ArgPath})
		}
		handleStore = handles.NewStore(sinks, cfg.Handles.PinnedHosts)
	}

	tokenVerifier := opt.tokenVerifier
	if tokenVerifier == nil && (cfg.Auth.ModeBEnabled || len(cfg.Auth.Ed25519PublicKeys) > 0 || len(cfg.Auth.ECDSAP256PublicKeys) > 0) {
		v := auth.NewVerifier(cfg.Auth.Issuer, cfg.Auth.Audience)
		for kid, raw := range cfg.Auth.Ed25519PublicKeys {
			if err := v.AddKeyFromString(kid, raw); err != nil {
				ring.Close()
				return nil, fmt.Errorf("auth.ed25519_public_keys[%q]: %w", kid, err)
			}
		}
		for kid, raw := range cfg.Auth.ECDSAP256PublicKeys {
			if err := v.AddKeyFromString(kid, raw); err != nil {
				ring.Close()
				return nil, fmt.Errorf("auth.ecdsa_p256_public_keys[%q]: %w", kid, err)
			}
		}
		tokenVerifier = v
	}

	credBroker := opt.credBroker
	if credBroker == nil && cfg.Auth.ModeBEnabled {
		credBroker = auth.NewEnvBroker()
	}

	ic := mcp.NewInterceptor(reg, opt.store, cfg.Mode, logger)
	ic.ConfigureSlice3(cfg, dag, eng, apprMgr, ring, metrics)
	ic.ConfigureHandles(handleStore)
	dlpPipe, dlpErr := dlp.NewPipeline(cfg.DLP, handleStore)
	if dlpErr != nil {
		ring.Close()
		return nil, fmt.Errorf("init dlp pipeline: %w", dlpErr)
	}
	ic.ConfigureDLP(dlpPipe)

	p := &Proxy{
		cfg:            cfg,
		logger:         logger,
		llmModifier:    llmModifier,
		reg:            reg,
		store:          opt.store,
		dag:            dag,
		policyEngine:   eng,
		approvalMgr:    apprMgr,
		auditMetrics:   metrics,
		auditRing:      ring,
		otelExporter:   otelExp,
		handleStore:    handleStore,
		tokenVerifier:  tokenVerifier,
		credBroker:     credBroker,
		mcpInterceptor: ic,
		transport:      tr,
		noRedirClient:  client,
		llmUpstreams:   llmURLs,
		mcpUpstreams:   mcpURLs,
	}
	p.policySnap.Store(buildRuntimePolicy(clonePolicyConfig(cfg), eng, dlpPipe))
	if !cfg.Auth.ModeBEnabled {
		for aid, sc := range cfg.Agents {
			if sc.Mode == config.ModeObserve {
				p.logger.Printf("WARN per-agent mode=observe configured for agent=%s without auth.mode_b_enabled=true (X-Agent-ID header is spoofable by local callers)", aid)
			}
		}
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

// Close flushes the async audit ring buffer and zeroes all F01 handle secrets.
func (p *Proxy) Close() {
	if p.handleStore != nil {
		p.handleStore.Close()
	}
	if p.auditRing != nil {
		p.auditRing.Close()
	}
}

// HandleStore returns the proxy's F01 opaque handle vault.
func (p *Proxy) HandleStore() *handles.Store { return p.handleStore }

// Registry returns the proxy's Tool Registry.
func (p *Proxy) Registry() *registry.Registry { return p.reg }

// Binder returns the proxy's F08 3-tier normalized LLM<->MCP tool binder.
func (p *Proxy) Binder() *registry.Binder { return p.reg.Binder() }

// DAG returns the proxy's 2-bit session taint DAG.
func (p *Proxy) DAG() *taint.DAG { return p.dag }

// PolicyEngine returns the Hybrid 3-Layer Policy Engine.
func (p *Proxy) PolicyEngine() *policy.Engine {
	_, eng := p.currentPolicy()
	return eng
}

// ApprovalManager returns the F10 Two-Phase Approval Manager.
func (p *Proxy) ApprovalManager() *approval.Manager { return p.approvalMgr }

// AuditMetrics returns the lock-free Metrics collector for /api/v1/metrics.
func (p *Proxy) AuditMetrics() *audit.Metrics { return p.auditMetrics }

// AuditRing returns the F12 async audit ring buffer.
func (p *Proxy) AuditRing() *audit.RingBuffer { return p.auditRing }

// AuditStore returns the SQLite audit store for /api/v1/graph.
func (p *Proxy) AuditStore() *audit.Store { return p.store }

// Kill immediately terminates a compromised session or agent, zeroing F01 handles,
// cancelling pending HITL approvals, persisting kill state across restarts, and emitting an audit record.
func (p *Proxy) Kill(ctx context.Context, entityType, entityID, reason string) error {
	if p == nil || p.dag == nil {
		return fmt.Errorf("proxy DAG not initialized")
	}
	kind := strings.ToLower(strings.TrimSpace(entityType))
	id := strings.TrimSpace(entityID)
	if id == "" {
		return fmt.Errorf("entity_id is required")
	}
	var sessionID, agentID string
	var persistErr error
	switch kind {
	case "session":
		sessionID = id
		persistErr = p.dag.KillSession(ctx, id, reason)
		if p.handleStore != nil {
			p.handleStore.EvictSession(id)
		}
		if p.approvalMgr != nil {
			p.approvalMgr.CancelSession(ctx, id)
		}
	case "agent":
		agentID = id
		evictedSIDs, err := p.dag.KillAgent(ctx, id, reason)
		persistErr = err
		for _, sid := range evictedSIDs {
			if p.handleStore != nil {
				p.handleStore.EvictSession(sid)
			}
			if p.approvalMgr != nil {
				p.approvalMgr.CancelSession(ctx, sid)
			}
		}
	default:
		return fmt.Errorf("invalid kill entity_type %q: must be session or agent", entityType)
	}
	if persistErr != nil {
		return persistErr
	}

	if p.auditMetrics != nil {
		p.auditMetrics.RecordDenyForAgent(agentID, policy.RuleL0SessionKilled)
	}
	if p.auditRing != nil {
		_, eng := p.currentPolicy()
		polVer := ""
		if eng != nil {
			polVer = eng.PolicyVersion()
		}
		_ = p.auditRing.Enqueue(audit.DecisionRecord{
			DecisionID:          audit.NewDecisionID(),
			SpecVersion:         "ifc-001@v0.3",
			PolicyVersion:       polVer,
			SessionID:           sessionID,
			AgentID:             agentID,
			Action:              "KILL_SWITCH",
			RuleLayer:           policy.LayerL0,
			RuleID:              policy.RuleL0SessionKilled,
			Detail:              reason,
			TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
		})
	}
	p.logger.Printf("WARN KILL_SWITCH type=%s id=%s reason=%q", kind, id, reason)
	return nil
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
		AuditDroppedEvents:        p.auditMetrics.AuditDroppedEvents(),
	}
}

// ServeHTTP routes, validates, enforces IFC policy, and reverse-proxies LLM and MCP requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	curSnap := p.currentSnapshot()
	curCfg, curEng := curSnap.cfg, curSnap.eng
	var bodyBytes []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		r.Body = http.MaxBytesReader(w, r.Body, curCfg.MaxBodyBytes)
		var err error
		bodyBytes, err = io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE",
					fmt.Sprintf("request body exceeds max_body_bytes (%d)", curCfg.MaxBodyBytes))
				return
			}
			writeJSONError(w, http.StatusBadRequest, "BODY_READ_ERROR", "failed to read request body")
			return
		}
		_ = r.Body.Close()
	}

	// Mode B (Priority 1, F11): Verify `Authorization: Bearer gw_tok.<jwt>` and ALWAYS strip it before upstream.
	// Always strip client-supplied lineage headers so downstream components cannot be spoofed.
	r.Header.Del("X-Owner-Subject")
	r.Header.Del("X-Act-Chain")
	// RFC-004: Always strip client-supplied identity headers before forwarding;
	// only capture them if RemoteAddr explicitly matches auth.trusted_proxy_cidrs.
	var trustedHdrTier, trustedHdrRole string
	remoteIsTrustedProxy := isTrustedProxyRemote(r.RemoteAddr, curSnap.trustedProxyPrefixes)
	if remoteIsTrustedProxy {
		trustedHdrTier = strings.ToLower(strings.TrimSpace(r.Header.Get("X-Principal-Tier")))
		trustedHdrRole = strings.TrimSpace(r.Header.Get("X-Caller-Role"))
	}
	r.Header.Del("X-Principal-Tier")
	r.Header.Del("X-Caller-Role")
	if trustedHdrTier != "" && !config.IsValidPrincipalTier(trustedHdrTier) {
		writeJSONError(w, http.StatusBadRequest, "INVALID_PRINCIPAL_HEADER", "invalid X-Principal-Tier header")
		return
	}
	if len(trustedHdrRole) > 64 || hasControlChar(trustedHdrRole) {
		writeJSONError(w, http.StatusBadRequest, "INVALID_PRINCIPAL_HEADER", "invalid X-Caller-Role header")
		return
	}
	var principal auth.Principal
	hasPrincipal := false
	rawJWT, isGwTok := auth.ExtractBearerGwTok(r.Header.Get("Authorization"))
	if isGwTok {
		r.Header.Del("Authorization")
	}
	if isGwTok || curCfg.Auth.ModeBEnabled {
		if !isGwTok || p.tokenVerifier == nil {
			writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Mode B gw_tok Bearer token required")
			return
		}
		verP, vErr := p.tokenVerifier.Verify(rawJWT)
		if vErr != nil {
			writeJSONError(w, http.StatusUnauthorized, "INVALID_GW_TOKEN", vErr.Error())
			return
		}
		// F09: Validate JWT session_id, parent_session_id, and agent_id against segment rules.
		if !validSessionSegment.MatchString(verP.SessionID) ||
			(verP.ParentSessionID != "" && !validSessionSegment.MatchString(verP.ParentSessionID)) ||
			!validAgentID.MatchString(verP.AgentID) {
			writeJSONError(w, http.StatusUnauthorized, "INVALID_GW_TOKEN_CLAIMS", "JWT sid/psid/sub failed segment validation")
			return
		}
		principal = verP
		hasPrincipal = true
		// Bind verified JWT identity into headers before ParseRoute if path had no session.
		r.Header.Set("X-Agent-ID", principal.AgentID)
		r.Header.Set("X-Session-ID", principal.SessionID)
		if principal.ParentSessionID != "" {
			r.Header.Set("X-Parent-Session-ID", principal.ParentSessionID)
		}
		if principal.OwnerSubject != "" {
			r.Header.Set("X-Owner-Subject", principal.OwnerSubject)
		}
		if len(principal.ActChain) > 0 {
			if b, err := json.Marshal(principal.ActChain); err == nil {
				r.Header.Set("X-Act-Chain", string(b))
			}
		}
	}

	prelimAgentID := strings.TrimSpace(r.Header.Get("X-Agent-ID"))
	if prelimAgentID == "" {
		prelimAgentID = PeekURLAgentID(r.URL.Path, r.URL.RawPath)
	}
	effPreset := curEng.EffectivePreset(prelimAgentID)
	route, err := ParseRoute(r, effPreset, curCfg.AllowIPFallback, bodyBytes)
	if err != nil {
		var rErr *RouteError
		if errors.As(err, &rErr) {
			writeJSONError(w, rErr.Status, rErr.Code, rErr.Message)
			return
		}
		writeJSONError(w, http.StatusBadRequest, "INVALID_ROUTE", err.Error())
		return
	}
	if hasPrincipal {
		// Priority 1: verified JWT claims override URL/header session identity.
		route.AgentID = principal.AgentID
		route.SessionID = principal.SessionID
		route.ParentSessionID = principal.ParentSessionID
	}
	effPreset = curEng.EffectivePreset(route.AgentID)
	canCorrelateTrace := curCfg.Auth.CorrelateByTraceparent && (remoteIsTrustedProxy || hasPrincipal)
	tpVals := r.Header.Values("traceparent")
	if canCorrelateTrace && len(tpVals) > 1 {
		writeJSONError(w, http.StatusBadRequest, "INVALID_TRACEPARENT", "multiple traceparent headers rejected")
		return
	}
	var traceID string
	if len(tpVals) == 1 {
		traceID = ParseTraceparent(tpVals[0])
	}

	killSessIDs := append([]string{route.SessionID, route.ParentSessionID}, route.Lineage...)
	killAgentIDs := []string{route.AgentID}
	if canCorrelateTrace && traceID != "" {
		tSids, tAids, tpErr := p.dag.LookupTraceParticipants(r.Context(), traceID)
		if tpErr != nil {
			writeJSONError(w, http.StatusServiceUnavailable, "TRACE_STORE_ERROR", "failed to load trace participants")
			return
		}
		killSessIDs = append(killSessIDs, tSids...)
		killAgentIDs = append(killAgentIDs, tAids...)
	}
	if killed, killKind, killReason := p.dag.IsKilledLineage(r.Context(), killSessIDs, killAgentIDs); killed {
		p.respondKilled(w, route, curEng.PolicyVersion(), traceID, killKind, killReason)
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

	// Resolve/create session in Taint DAG with sub-agent lineage inheritance & Turn-0 agent_id lock.
	sess, sessWarn, sessErr := p.dag.GetOrCreateSession(r.Context(), route.SessionID, route.ParentSessionID, route.AgentID, effPreset)
	if sessErr != nil {
		if errors.Is(sessErr, taint.ErrSessionKilled) {
			p.respondKilled(w, route, curEng.PolicyVersion(), traceID, "session/lineage", sessErr.Error())
			return
		}
		if errors.Is(sessErr, taint.ErrAgentIDMismatch) {
			writeJSONError(w, http.StatusForbidden, "AGENT_ID_MISMATCH", sessErr.Error())
			return
		}
		if errors.Is(sessErr, taint.ErrUnknownParentSession) {
			writeJSONError(w, http.StatusBadRequest, "UNKNOWN_PARENT_SESSION", sessErr.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "SESSION_ERROR", sessErr.Error())
		return
	}
	if sessWarn != "" {
		p.logger.Printf("WARN %s session_id=%s", sessWarn, route.SessionID)
	}

	// RFC-006: Optional trusted W3C traceparent correlation across unlinked microservices.
	// CR-1: Once a session is durably bound to a trace, omitting/malforming the header on later requests
	// must NOT disable kill propagation, correlation refresh, or the trace enforce floor.
	boundTraceID, boundTraceCorr := sess.BoundTrace()
	effectiveTraceID := traceID
	// R3: Gate bound-trace mismatch enforcement on correlation being enabled so disabling
	// auth.correlate_by_traceparent restores logging-only trace handling across restarts.
	if curCfg.Auth.CorrelateByTraceparent && boundTraceCorr && boundTraceID != "" {
		if traceID != "" && traceID != boundTraceID {
			writeJSONError(w, http.StatusForbidden, "TRACE_ID_MISMATCH",
				taint.ErrTraceIDMismatchWrap(route.SessionID, boundTraceID, traceID).Error())
			return
		}
		if effectiveTraceID == "" {
			effectiveTraceID = boundTraceID
			traceID = boundTraceID
		}
	}
	useTraceCorr := (canCorrelateTrace && effectiveTraceID != "") || (curCfg.Auth.CorrelateByTraceparent && boundTraceCorr && effectiveTraceID != "")
	if useTraceCorr {
		// Re-verify kill lineage using the session's bound trace (covers omitted-header requests & cold restore)
		// and retain trace participants in killSessIDs/killAgentIDs for downstream kill checks (R1).
		if !(canCorrelateTrace && len(tpVals) == 1 && ParseTraceparent(tpVals[0]) == effectiveTraceID) {
			tSids, tAids, tpErr := p.dag.LookupTraceParticipants(r.Context(), effectiveTraceID)
			if tpErr != nil {
				writeJSONError(w, http.StatusServiceUnavailable, "TRACE_STORE_ERROR", "failed to load trace participants")
				return
			}
			killSessIDs = append(killSessIDs, tSids...)
			killAgentIDs = append(killAgentIDs, tAids...)
			if killed, killKind, killReason := p.dag.IsKilledLineage(r.Context(), killSessIDs, killAgentIDs); killed {
				p.respondKilled(w, route, curEng.PolicyVersion(), effectiveTraceID, killKind, killReason)
				return
			}
		}
		if tErr := p.dag.CorrelateSessionWithTrace(
			r.Context(), sess, effectiveTraceID, curCfg.Auth.TraceparentInheritScope, curCfg.Auth.TraceTTL,
		); tErr != nil {
			if errors.Is(tErr, taint.ErrTraceIDMismatch) {
				writeJSONError(w, http.StatusForbidden, "TRACE_ID_MISMATCH", tErr.Error())
				return
			}
			if errors.Is(tErr, taint.ErrTraceParticipantLimit) {
				writeJSONError(w, http.StatusForbidden, "TRACE_PARTICIPANT_LIMIT", tErr.Error())
				return
			}
			writeJSONError(w, http.StatusServiceUnavailable, "TRACE_STORE_ERROR", tErr.Error())
			return
		}
	}

	// RFC-004: Resolve spoof-safe (principalTier, callerRole) in strict priority order:
	//   1. Cryptographically verified gw_tok.<jwt> claims
	//   2. Trusted-CIDR proxy headers (only when RemoteAddr ∈ auth.trusted_proxy_cidrs)
	//   3. Server-side agent/profile default_principal_tier (default "internal")
	resolvedTier := curEng.AgentDefaultPrincipalTier(route.AgentID)
	resolvedRole := ""
	if trustedHdrTier != "" {
		resolvedTier = trustedHdrTier
	}
	if trustedHdrRole != "" {
		resolvedRole = trustedHdrRole
	}
	if hasPrincipal {
		if principal.PrincipalTier != "" {
			resolvedTier = principal.PrincipalTier
		}
		if principal.CallerRole != "" {
			resolvedRole = principal.CallerRole
		}
	}
	if bindErr := p.dag.BindPrincipalAndTurn0Taint(
		r.Context(), sess, resolvedTier, resolvedRole, curEng.AgentUntrustedUserInput(route.AgentID),
	); bindErr != nil {
		if errors.Is(bindErr, taint.ErrPrincipalMismatch) {
			writeJSONError(w, http.StatusForbidden, "PRINCIPAL_MISMATCH", bindErr.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "SESSION_PRINCIPAL_ERROR", bindErr.Error())
		return
	}
	if len(route.Lineage) > 2 {
		p.dag.InheritLineageAncestors(r.Context(), sess, route.Lineage[:len(route.Lineage)-1])
	}
	traceEnforce := useTraceCorr && p.dag.TraceHasEnforce(r.Context(), effectiveTraceID)
	hasParentRef := route.ParentSessionID != "" || sess.Snapshot().ParentSessionID != ""
	parentEnforce := traceEnforce || curEng.HasEnforceAncestor(sess.ParentAgentID(), sess.AncestorAgentIDs()) ||
		(hasParentRef && sess.ParentAgentID() == "" && curCfg.Mode == config.ModeEnforce)
	effMode := curEng.EffectiveMode(route.AgentID, parentEnforce)
	if useTraceCorr && effMode == config.ModeEnforce {
		if mErr := p.dag.MarkTraceEnforce(r.Context(), effectiveTraceID, route.SessionID, route.AgentID, curCfg.Auth.TraceTTL); mErr != nil {
			writeJSONError(w, http.StatusServiceUnavailable, "TRACE_STORE_ERROR", "failed to persist trace enforce floor")
			return
		}
	}

	// OpenAI /v1/responses native adapter: POST /v1/responses (and /responses) is natively enforced
	// (Dual Enforcement, F04 input[] tail-scan, F05 output[]/SSE FSM, hosted-tool stripping).
	// Sub-paths like /v1/responses/{id} or non-POST methods fail closed with 501 in enforce mode.
	if route.Kind == RouteLLM && isResponsesUnsupportedSubpath(route.UpstreamPath, r.Method) {
		if effMode == config.ModeEnforce {
			writeOpenAIError(w, http.StatusNotImplemented, "responses_api_unsupported",
				"only POST /v1/responses is supported in enforce mode")
			return
		}
		p.unmonitoredRsp.Add(1)
		p.logger.Printf("WARN UNMONITORED_RESPONSES_API session_id=%s agent_id=%s upstream=%s path=%s",
			route.SessionID, route.AgentID, route.UpstreamName, route.UpstreamPath)
	}
	postSessLineageIDs := append(append([]string(nil), killSessIDs...), sess.Snapshot().ParentSessionID)
	postAgentIDs := append(append([]string(nil), killAgentIDs...), sess.ParentAgentID())
	postAgentIDs = append(postAgentIDs, sess.AncestorAgentIDs()...)
	if killed, killKind, killReason := p.dag.IsKilledLineage(r.Context(), postSessLineageIDs, postAgentIDs); killed {
		p.respondKilled(w, route, curEng.PolicyVersion(), effectiveTraceID, killKind, killReason)
		return
	}

	var mcpPlan *mcp.RequestPlan
	llmEffectiveState := sess.EffectiveState()

	// Body validation & enforcement on any request carrying a non-empty body.
	if len(bodyBytes) > 0 {
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			if effMode == config.ModeEnforce {
				writeJSONError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE",
					"application/json Content-Type required on inspected LLM/MCP requests")
				return
			}
			p.logger.Printf("WARN non-json content-type on %s in observe mode session_id=%s", route.Kind, route.SessionID)
		}

		switch route.Kind {
		case RouteLLM:
			if _, err := jsonutil.LocateTopLevelFields(bodyBytes); err != nil {
				if effMode == config.ModeEnforce {
					writeJSONError(w, http.StatusBadRequest, "MALFORMED_JSON", "invalid or duplicate-key JSON payload")
					return
				}
				p.logger.Printf("WARN malformed llm json in observe mode session_id=%s: %v", route.SessionID, err)
			} else {
				sess.NextTurn()
				if effMode == config.ModeObserve {
					p.mcpInterceptor.ObserveLLMToolsForMode(r.Context(), route.SessionID, route.ParentSessionID, bodyBytes, effMode)
				}

				// F04: Incremental messages[] tail scan (UNMONITORED_TOOL_RESULT + RFC-007 content-hash binding + handoff Gate D).
				tailRes, tailErr := llm.ScanMessagesTailWithOptions(
					r.Context(), p.dag, sess, bodyBytes,
					llm.TailScanOptions{
						InputTaintHeader:    r.Header.Get("X-Taintwall-Input-Taint"),
						Preset:              effPreset,
						Mode:                effMode,
						ExtraTrustedTargets: curEng.AgentTrustedEntities(route.AgentID),
						TraceID:             traceID,
						CanCorrelateTrace:   canCorrelateTrace,
						IsHandoffToolAllowed: func(toolName string) bool {
							return curEng.IsHandoffToolAllowed(route.AgentID, toolName)
						},
					},
				)
				if tailErr != nil {
					if errors.Is(tailErr, llm.ErrUnmonitoredToolResult) {
						decID := audit.NewDecisionID()
						p.auditMetrics.RecordDenyForAgent(route.AgentID, policy.RuleF04Unmonitored)
						snap := sess.Snapshot()
						_ = p.auditRing.Enqueue(audit.DecisionRecord{
							DecisionID:          decID,
							SpecVersion:         "ifc-001@v0.3",
							PolicyVersion:       curEng.PolicyVersion(),
							SessionID:           route.SessionID,
							AgentID:             route.AgentID,
							TraceID:             traceID,
							Turn:                snap.Turn,
							SessionState:        snap.StateName,
							EffectiveState:      snap.StateName,
							Action:              "DENY_AND_STRIP",
							RuleLayer:           policy.LayerL1,
							RuleID:              policy.RuleF04Unmonitored,
							Detail:              tailErr.Error(),
							TrifectaLegs:        audit.ComputeTrifectaLegs(snap.State, false),
							InjectionPoint:      snap.InjectionPoint,
							TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
							TaintedAncestors:    snap.Ancestors,
						})
						writeJSONError(w, http.StatusForbidden, "UNMONITORED_TOOL_RESULT", tailErr.Error())
						return
					}
					if effMode == config.ModeEnforce {
						writeJSONError(w, http.StatusBadRequest, "MALFORMED_MESSAGES_JSON", tailErr.Error())
						return
					}
				}
				if len(tailRes.CleanedBody) > 0 {
					bodyBytes = tailRes.CleanedBody
				}
				if len(tailRes.UnmonitoredCallIDs) > 0 {
					p.auditMetrics.IncBlockRule(policy.RuleF04Unmonitored)
					snap := sess.Snapshot()
					if err := p.auditRing.Enqueue(audit.DecisionRecord{
						DecisionID:          audit.NewDecisionID(),
						SpecVersion:         "ifc-001@v0.3",
						PolicyVersion:       curEng.PolicyVersion(),
						SessionID:           route.SessionID,
						AgentID:             route.AgentID,
						TraceID:             traceID,
						Turn:                snap.Turn,
						SessionState:        snap.StateName,
						EffectiveState:      snap.StateName,
						Action:              "UNMONITORED_TOOL_RESULT",
						RuleLayer:           policy.LayerL1,
						RuleID:              policy.RuleF04Unmonitored,
						Detail:              "auto_tainted:" + strings.Join(tailRes.UnmonitoredCallIDs, ","),
						TrifectaLegs:        audit.ComputeTrifectaLegs(snap.State, false),
						InjectionPoint:      snap.InjectionPoint,
						TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
						TaintedAncestors:    snap.Ancestors,
					}); errors.Is(err, audit.ErrAuditBackpressure) {
						writeJSONError(w, http.StatusServiceUnavailable, "AUDIT_BACKPRESSURE", "audit ring buffer full")
						return
					}
				}

				// Dual Enforcement LLM tools[] splice from one atomic snapshot.
				llmEffectiveState = sess.EffectiveState()
				if effMode == config.ModeEnforce {
					isAnthropic := strings.Contains(strings.ToLower(route.UpstreamName), "anthropic") ||
						strings.HasSuffix(strings.ToLower(route.UpstreamPath), "/messages")
					effCfg := curCfg
					effCfg.Mode = effMode
					effCfg.Preset = effPreset
					dualRes, dualErr := llm.EnforceToolsSplice(
						bodyBytes, isAnthropic, sess, llmEffectiveState,
						route.AgentID, effCfg, p.reg, curEng,
					)
					if dualErr != nil {
						if errors.Is(dualErr, llm.ErrPolicyDeniedToolChoice) {
							decID := audit.NewDecisionID()
							ruleID := dualRes.TriggeredRuleID
							if ruleID == "" {
								ruleID = policy.RuleL1Preset
							}
							p.auditMetrics.RecordDenyForAgent(route.AgentID, ruleID)
							snap := sess.Snapshot()
							_ = p.auditRing.Enqueue(audit.DecisionRecord{
								DecisionID:              decID,
								PolicyVersion:           curEng.PolicyVersion(),
								SessionID:               route.SessionID,
								AgentID:                 route.AgentID,
								TraceID:                 traceID,
								Turn:                    snap.Turn,
								SessionState:            snap.StateName,
								EffectiveState:          llmEffectiveState.String(),
								Action:                  "DENY_AND_STRIP",
								RuleLayer:               dualRes.TriggeredLayer,
								RuleID:                  ruleID,
								Detail:                  dualErr.Error(),
								TrifectaLegs:            audit.ComputeTrifectaLegs(llmEffectiveState, true),
								PrivilegeReductionRatio: dualRes.PRR,
								StrippedTools:           audit.StrippedToolsSummary{Stripped: dualRes.StrippedTools, Total: dualRes.TotalTools},
								InjectionPoint:          snap.InjectionPoint,
								TargetArgProvenance:     audit.TargetArgProvenance{Status: "N/A"},
								TaintedAncestors:        snap.Ancestors,
							})
							writeJSONErrorWithDecision(w, http.StatusForbidden, "POLICY_DENIED_TOOL_CHOICE", dualErr.Error(), decID)
							return
						}
						writeJSONError(w, http.StatusBadRequest, "MALFORMED_TOOLS_JSON", dualErr.Error())
						return
					}
					bodyBytes = dualRes.Body
					if dualRes.StrippedTools > 0 {
						snap := sess.Snapshot()
						ruleID := dualRes.TriggeredRuleID
						if ruleID == "" {
							ruleID = policy.RuleL1Preset
						}
						layer := dualRes.TriggeredLayer
						if layer == "" {
							layer = policy.LayerL1
						}
						if len(dualRes.TriggeredRules) > 0 {
							for _, rID := range dualRes.TriggeredRules {
								p.auditMetrics.IncBlockRule(rID)
							}
						} else {
							p.auditMetrics.IncBlockRule(ruleID)
						}
						if err := p.auditRing.Enqueue(audit.DecisionRecord{
							DecisionID:              audit.NewDecisionID(),
							PolicyVersion:           curEng.PolicyVersion(),
							SessionID:               route.SessionID,
							AgentID:                 route.AgentID,
							TraceID:                 traceID,
							Turn:                    snap.Turn,
							SessionState:            snap.StateName,
							EffectiveState:          llmEffectiveState.String(),
							Action:                  "DENY_AND_STRIP",
							RuleLayer:               layer,
							RuleID:                  ruleID,
							Detail:                  "LLM_TOOLS_STRIPPED:" + strings.Join(dualRes.StrippedNames, ","),
							TrifectaLegs:            audit.ComputeTrifectaLegs(llmEffectiveState, true),
							PrivilegeReductionRatio: dualRes.PRR,
							StrippedTools:           audit.StrippedToolsSummary{Stripped: dualRes.StrippedTools, Total: dualRes.TotalTools},
							InjectionPoint:          snap.InjectionPoint,
							TargetArgProvenance:     audit.TargetArgProvenance{Status: "N/A"},
							TaintedAncestors:        snap.Ancestors,
						}); errors.Is(err, audit.ErrAuditBackpressure) {
							writeJSONError(w, http.StatusServiceUnavailable, "AUDIT_BACKPRESSURE", "audit ring buffer full")
							return
						}
					}
				}

				if p.llmModifier != nil {
					mod, err := p.llmModifier(r.Context(), route, bodyBytes)
					if err != nil {
						if effMode == config.ModeEnforce {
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
				if effMode == config.ModeEnforce {
					if tcID := r.Header.Get("X-Tool-Call-ID"); tcID != "" {
						sess.RegisterBlockedMCPCallID(tcID, taint.BlockedCallRecord{
							RuleID:    registry.RuleL0RugPull,
							Reason:    "DUPLICATE_OR_INVALID_JSON",
							ErrorCode: -32700,
						})
					}
					writeJSONRPCErr(w, http.StatusBadRequest, -32700, "DUPLICATE_OR_INVALID_JSON",
						"malformed JSON or duplicate key rejected")
					return
				}
				p.logger.Printf("WARN invalid/duplicate mcp json in observe mode session_id=%s dup=%v err=%v",
					route.SessionID, dup, err)
			} else {
				sess.NextTurn()
				plan, inspErr := p.mcpInterceptor.InspectRequestWithContext(
					r.Context(), route.SessionID, route.ParentSessionID, route.UpstreamName, bodyBytes,
					mcp.CallContext{
						Session:          sess,
						AgentID:          route.AgentID,
						EffectiveMode:    effMode,
						EffectivePreset:  effPreset,
						ParentAgentID:    sess.ParentAgentID(),
						AncestorAgentIDs: sess.AncestorAgentIDs(),
						ParentTainted:    sess.HasTaintedAncestor(),
						PolicyCfg:        &curCfg,
						PolicyEng:        curEng,
						TraceID:          traceID,
						ApprovalHeader:   r.Header.Get("X-Taintwall-Approval-ID"),
						ToolCallID:       r.Header.Get("X-Tool-Call-ID"),
						McpMethodHeader:  r.Header.Get("Mcp-Method"),
						McpNameHeader:    r.Header.Get("Mcp-Name"),
						McpMethodValues:  r.Header.Values("Mcp-Method"),
						McpNameValues:    r.Header.Values("Mcp-Name"),
					},
				)
				if inspErr != nil {
					if errors.Is(inspErr, audit.ErrAuditBackpressure) {
						writeJSONError(w, http.StatusServiceUnavailable, "AUDIT_BACKPRESSURE", "audit ring buffer full")
						return
					}
					if effMode == config.ModeEnforce {
						if tcID := r.Header.Get("X-Tool-Call-ID"); tcID != "" {
							sess.RegisterBlockedMCPCallID(tcID, taint.BlockedCallRecord{
								RuleID:    registry.RuleL0RugPull,
								Reason:    "MCP_INSPECT_FAILED_CLOSED",
								ErrorCode: mcp.ErrCodePolicyDenied,
							})
						}
						writeJSONRPCErr(w, http.StatusOK, mcp.ErrCodePolicyDenied, registry.RuleL0RugPull,
							"MCP request inspection failed closed")
						return
					}
					p.logger.Printf("WARN mcp inspect error in observe mode session_id=%s: %v", route.SessionID, inspErr)
				} else if plan != nil {
					mcpPlan = plan
					defer p.mcpInterceptor.ReleaseInFlight(sess, mcpPlan)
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
		if route.Kind == RouteMCP && effMode == config.ModeEnforce &&
			(len(r.Header.Values("Mcp-Method")) > 0 || len(r.Header.Values("Mcp-Name")) > 0) {
			if p.auditMetrics != nil {
				p.auditMetrics.RecordDenyForAgent(route.AgentID, "MCP_HEADER_MISMATCH")
			}
			if tcID := r.Header.Get("X-Tool-Call-ID"); tcID != "" {
				sess.RegisterBlockedMCPCallID(tcID, taint.BlockedCallRecord{
					RuleID:    "MCP_HEADER_MISMATCH",
					Reason:    "MCP_HEADER_MISMATCH",
					ErrorCode: -32600,
				})
			}
			writeJSONRPCErr(w, http.StatusBadRequest, -32600, "MCP_HEADER_MISMATCH",
				"Mcp-Method/Mcp-Name headers are not permitted on empty-body MCP requests")
			return
		}
		if route.Kind == RouteMCP && mcpPlan == nil {
			mcpPlan = &mcp.RequestPlan{
				EffectiveMode:    effMode,
				EffectivePreset:  effPreset,
				AgentID:          route.AgentID,
				ParentAgentID:    sess.ParentAgentID(),
				AncestorAgentIDs: sess.AncestorAgentIDs(),
				ParentTainted:    sess.HasTaintedAncestor(),
				PolicyEng:        curEng,
			}
		}
		r.Body = http.NoBody
		r.ContentLength = 0
		r.Header.Del("Content-Length")
	}

	// Re-check Kill Switch immediately before Mode B credential brokering or upstream forwarding (closes Sync Hold / Source Barrier TOCTOU window).
	// R1: Refresh trace participants right before forwarding so peer sessions/agents added or killed
	// during HITL Sync Hold / Source Barrier wait are enforced fail-closed.
	finalSessLineageIDs := postSessLineageIDs
	finalAgentIDs := postAgentIDs
	if useTraceCorr && effectiveTraceID != "" {
		tSids, tAids, tpErr := p.dag.LookupTraceParticipants(r.Context(), effectiveTraceID)
		if tpErr != nil {
			writeJSONError(w, http.StatusServiceUnavailable, "TRACE_STORE_ERROR", "failed to load trace participants")
			return
		}
		finalSessLineageIDs = append(append([]string(nil), postSessLineageIDs...), tSids...)
		finalAgentIDs = append(append([]string(nil), postAgentIDs...), tAids...)
	}
	if killed, killKind, killReason := p.dag.IsKilledLineage(r.Context(), finalSessLineageIDs, finalAgentIDs); killed {
		p.respondKilled(w, route, curEng.PolicyVersion(), effectiveTraceID, killKind, killReason)
		return
	}

	// Mode B (F11): Resolve upstream credential STRICTLY POST-ALLOW and zero []byte immediately post-write.
	var injectedCred auth.InjectedCredential
	hasInjectedCred := false
	if hasPrincipal && p.credBroker != nil {
		cred, cErr := p.credBroker.Resolve(r.Context(), principal, auth.UpstreamTarget{
			Kind:     string(route.Kind),
			Name:     route.UpstreamName,
			Endpoint: target.String(),
		}, sess.State())
		if cErr != nil {
			p.logger.Printf("ERROR credential broker resolve failed upstream=%s err=%v", route.UpstreamName, cErr)
			writeJSONError(w, http.StatusBadGateway, "CREDENTIAL_BROKER_ERROR", "failed to resolve upstream credential")
			return
		}
		injectedCred = cred
		hasInjectedCred = true
		defer injectedCred.Zero()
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
			if isGwTok {
				pr.Out.Header.Del("Authorization")
			}
			if hasInjectedCred && injectedCred.HeaderName != "" {
				pr.Out.Header.Set(injectedCred.HeaderName, string(injectedCred.HeaderValue))
			}
			if route.Kind == RouteMCP {
				pr.Out.Header.Del("Mcp-Method")
				pr.Out.Header.Del("Mcp-Name")
				if mcpPlan != nil {
					if mcpPlan.UpstreamMethod != "" {
						pr.Out.Header.Set("Mcp-Method", mcpPlan.UpstreamMethod)
					}
					if mcpPlan.UpstreamToolName != "" {
						pr.Out.Header.Set("Mcp-Name", mcpPlan.UpstreamToolName)
					}
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// Unconditionally strip all X-DLP-* response headers and trailers before replying to the Agent
			// across ALL response paths (LLM, MCP JSON, MCP SSE, non-JSON 2xx, and 4xx/5xx errors).
			defer func() {
				stripDLPHeaders(resp.Header)
				stripDLPHeaders(resp.Trailer)
			}()

			// F05 LLM Output Exfil FSM + RFC-005 BYO-DLP (ContextLLMOutput) on 2xx LLM responses.
			if route.Kind == RouteLLM && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				ct := strings.ToLower(resp.Header.Get("Content-Type"))
				isAnthropic := strings.Contains(strings.ToLower(route.UpstreamName), "anthropic") ||
					strings.HasSuffix(strings.ToLower(route.UpstreamPath), "/messages")
				dlpPipe := curSnap.dlpPipeline
				hasLLMOutputDLP := dlpPipe != nil && dlpPipe.HasLLMOutputRules()
				if effMode != config.ModeEnforce && !hasLLMOutputDLP {
					return nil
				}
				fsm := llm.NewOutputFSMWithDomainSet(llmEffectiveState, effPreset, curSnap.allowedDomainsForAgent(route.AgentID), sess)
				fsm.SetPlaceholder(curCfg.RedactionPlaceholder)
				emitF05Redaction := func(count int) error {
					if count <= 0 {
						return nil
					}
					if p.auditRing != nil {
						snap := sess.Snapshot()
						if err := p.auditRing.Enqueue(audit.DecisionRecord{
							DecisionID:          audit.NewDecisionID(),
							PolicyVersion:       curEng.PolicyVersion(),
							SessionID:           route.SessionID,
							AgentID:             route.AgentID,
							TraceID:             traceID,
							Turn:                snap.Turn,
							SessionState:        snap.StateName,
							EffectiveState:      llmEffectiveState.String(),
							Action:              "REDACT",
							RuleLayer:           policy.LayerL1,
							RuleID:              policy.RuleF05OutputExfil,
							Detail:              fmt.Sprintf("F05_OUTPUT_EXFIL_REDACTED:%d", count),
							TrifectaLegs:        audit.ComputeTrifectaLegs(llmEffectiveState, true),
							InjectionPoint:      snap.InjectionPoint,
							TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
							TaintedAncestors:    snap.Ancestors,
						}); err != nil {
							return err
						}
					}
					p.auditMetrics.IncBlockRule(policy.RuleF05OutputExfil)
					return nil
				}
				if strings.Contains(ct, "text/event-stream") {
					if effMode != config.ModeEnforce {
						return nil
					}
					if err := unwrapUnsupportedEncoding(resp); err != nil {
						return err
					}
					resp.Body = llm.NewSSESanitizerWithAuditErr(resp.Body, fsm, isAnthropic, curCfg.MaxBodyBytes, emitF05Redaction)
					resp.ContentLength = -1
					resp.Header.Del("Content-Length")
					return nil
				}
				if isJSONContentType(ct) {
					if err := unwrapUnsupportedEncoding(resp); err != nil {
						return err
					}
					rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, curCfg.MaxBodyBytes+1))
					_ = resp.Body.Close()
					if readErr != nil {
						return readErr
					}
					if int64(len(rawResp)) > curCfg.MaxBodyBytes {
						return fmt.Errorf("upstream LLM JSON response exceeds max_body_bytes (%d)", curCfg.MaxBodyBytes)
					}
					outBody := rawResp
					if effMode == config.ModeEnforce {
						var changed bool
						outBody, changed = llm.SanitizeLLMJSONResponse(outBody, fsm)
						if changed && fsm.RedactedCount() > 0 {
							if err := emitF05Redaction(fsm.RedactedCount()); errors.Is(err, audit.ErrAuditBackpressure) {
								return err
							}
						}
					}
					if hasLLMOutputDLP {
						pTier, _ := sess.PrincipalIdentity()
						dlpOut := llm.ApplyDLPToLLMJSONResponse(r.Context(), outBody, dlpPipe, dlp.DLPInspectRequest{
							ContentContext: dlp.ContextLLMOutput,
							Mode:           string(effMode),
							SessionID:      route.SessionID,
							PrincipalTier:  pTier,
						}, curCfg.RedactionPlaceholder)
						matchedRuleStr := strings.Join(dlpOut.MatchedRuleIDs, ",")
						if dlpOut.ElevateTainted || dlpOut.ElevateSensitive || dlpOut.ElevateSecret {
							var addState taint.State
							tierTag := "tier1_dlp_output"
							if dlpOut.ElevateSensitive {
								addState |= taint.StateSensitive
							}
							if dlpOut.ElevateSecret {
								addState |= taint.StateSensitive | taint.StateSecret
								tierTag = "tier2_dlp_output"
							}
							if dlpOut.ElevateTainted {
								// CR-06: RFC-002 fail_policy=escalate_taint -> StateTaintedSecret.
								addState |= taint.StateTainted | taint.StateSensitive | taint.StateSecret
								tierTag = "tier2_dlp_escalate"
							}
							// Arch-3: Persist label durably before releasing annotated/redacted text in enforce mode.
							if _, pErr := p.dag.JoinStateStrict(r.Context(), sess, addState, "llm_output_dlp", route.UpstreamName, matchedRuleStr, tierTag); pErr != nil && effMode == config.ModeEnforce {
								dlpOut.Blocked = true
								dlpOut.BlockedRuleID = "DLP_STATE_PERSIST_ERROR"
								dlpOut.UnavailableErr = pErr
							}
						}
						if dlpOut.Blocked && effMode == config.ModeEnforce {
							p.auditMetrics.IncBlockRule(policy.RuleF05OutputExfil)
							snap := sess.Snapshot()
							decID := audit.NewDecisionID()
							_ = p.auditRing.Enqueue(audit.DecisionRecord{
								DecisionID:          decID,
								PolicyVersion:       curEng.PolicyVersion(),
								SessionID:           route.SessionID,
								AgentID:             route.AgentID,
								TraceID:             traceID,
								Turn:                snap.Turn,
								SessionState:        snap.StateName,
								EffectiveState:      sess.State().String(),
								Action:              "DENY_AND_STRIP",
								RuleLayer:           policy.LayerL1,
								RuleID:              policy.RuleF05OutputExfil,
								Detail:              "DLP_OUTPUT_BLOCKED:" + dlpOut.BlockedRuleID,
								TrifectaLegs:        audit.ComputeTrifectaLegs(sess.State(), true),
								InjectionPoint:      snap.InjectionPoint,
								TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
								TaintedAncestors:    snap.Ancestors,
							})
							code := http.StatusForbidden
							errCode := "DLP_OUTPUT_BLOCKED"
							if dlpOut.UnavailableErr != nil {
								code = http.StatusServiceUnavailable
								errCode = "DLP_UNAVAILABLE"
							}
							errPayload, _ := json.Marshal(map[string]any{
								"error": map[string]any{
									"code":        errCode,
									"rule_id":     dlpOut.BlockedRuleID,
									"decision_id": decID,
									"message":     "response blocked by configured DLP output policy",
								},
							})
							resp.StatusCode = code
							resp.Status = fmt.Sprintf("%d %s", code, http.StatusText(code))
							resp.Header.Set("Content-Type", "application/json")
							resp.Body = io.NopCloser(bytes.NewReader(errPayload))
							resp.ContentLength = int64(len(errPayload))
							resp.Header.Set("Content-Length", strconv.Itoa(len(errPayload)))
							return nil
						}
						if dlpOut.Changed {
							outBody = dlpOut.Body
							p.auditMetrics.IncBlockRule(policy.RuleF05OutputExfil)
							// CR-07: Emit metadata-only audit DecisionRecord (never logs response text).
							snap := sess.Snapshot()
							_ = p.auditRing.Enqueue(audit.DecisionRecord{
								DecisionID:          audit.NewDecisionID(),
								PolicyVersion:       curEng.PolicyVersion(),
								SessionID:           route.SessionID,
								AgentID:             route.AgentID,
								TraceID:             traceID,
								Turn:                snap.Turn,
								SessionState:        snap.StateName,
								EffectiveState:      sess.State().String(),
								Action:              "REDACT",
								RuleLayer:           policy.LayerL1,
								RuleID:              policy.RuleF05OutputExfil,
								Detail:              "DLP_OUTPUT_REDACTED:" + matchedRuleStr,
								TrifectaLegs:        audit.ComputeTrifectaLegs(sess.State(), true),
								InjectionPoint:      snap.InjectionPoint,
								TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
								TaintedAncestors:    snap.Ancestors,
							})
						} else if len(dlpOut.MatchedRuleIDs) > 0 || dlpOut.ElevateTainted {
							// CR-07: Emit metadata-only audit DecisionRecord for annotate / escalate_taint matches.
							snap := sess.Snapshot()
							_ = p.auditRing.Enqueue(audit.DecisionRecord{
								DecisionID:          audit.NewDecisionID(),
								PolicyVersion:       curEng.PolicyVersion(),
								SessionID:           route.SessionID,
								AgentID:             route.AgentID,
								TraceID:             traceID,
								Turn:                snap.Turn,
								SessionState:        snap.StateName,
								EffectiveState:      sess.State().String(),
								Action:              "ALLOW_ANNOTATE",
								RuleLayer:           policy.LayerL1,
								RuleID:              policy.RuleF05OutputExfil,
								Detail:              "DLP_OUTPUT_ANNOTATED:" + matchedRuleStr,
								TrifectaLegs:        audit.ComputeTrifectaLegs(sess.State(), false),
								InjectionPoint:      snap.InjectionPoint,
								TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
								TaintedAncestors:    snap.Ancestors,
							})
						}
					}
					resp.Body = io.NopCloser(bytes.NewReader(outBody))
					resp.ContentLength = int64(len(outBody))
					resp.Header.Set("Content-Length", strconv.Itoa(len(outBody)))
					return nil
				}
				return nil
			}

			if route.Kind != RouteMCP {
				return nil
			}
			// Capture attested paired Veilgate X-DLP-Hits ONLY when paired_veilgate.enabled is true
			// and upstream is an attested non-third-party loopback or mTLS SPIFFE peer.
			var attestedDLPHeaders map[string]string
			var upstreamTrustZone config.TrustZone
			if srvCfg, ok := curCfg.Upstreams.MCP[route.UpstreamName]; ok {
				upstreamTrustZone = srvCfg.TrustZone
			}
			if curCfg.DLP.PairedVeilgate.Enabled && isAttestedPairedUpstream(resp, curCfg.DLP.PairedVeilgate, upstreamTrustZone) {
				if hits := strings.TrimSpace(resp.Header.Get("X-DLP-Hits")); hits != "" {
					attestedDLPHeaders = map[string]string{"X-DLP-Hits": hits}
				}
			}

			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.Contains(ct, "text/event-stream") {
				if err := unwrapUnsupportedEncoding(resp); err != nil {
					return err
				}
				var sseVirtCount atomic.Int64
				var sseHadUnvirt atomic.Bool
				sseCtx := dlp.ContextMCPResponse
				if resp.StatusCode >= 400 {
					sseCtx = dlp.ContextMCPError
				}
				wrappedBody := newSSEEndpointRewriter(
					resp.Body,
					target,
					route.LineageRaw,
					route.UpstreamName,
					func(ssrfErr error) {
						p.ssrfBlocked.Add(1)
						p.logger.Printf("ERROR %v session_id=%s upstream=%s",
							ssrfErr, route.SessionID, route.UpstreamName)
					},
					withSSEURLAgentID(route.URLAgentID),
					withSSEPreamble(mcp.DeniedBatchSSEFrames(mcpPlan)),
					withSSEPayloadInspector(func(data []byte) ([]byte, error) {
						out, err := p.mcpInterceptor.InspectSSEPayload(
							r.Context(), route.SessionID, route.ParentSessionID, route.UpstreamName, mcpPlan, data,
						)
						if err != nil {
							return nil, err
						}
						if mcpPlan != nil && len(mcpPlan.ActiveCalls) > 0 {
							vOut, vc, allV := p.mcpInterceptor.VirtualizeSSECallData(r.Context(), sess, mcpPlan, out, attestedDLPHeaders, sseCtx)
							if vc > 0 {
								sseVirtCount.Add(int64(vc))
							}
							if !allV {
								sseHadUnvirt.Store(true)
							}
							out = vOut
						}
						return out, nil
					}, curCfg.MaxBodyBytes),
				)
				if mcpPlan != nil && len(mcpPlan.ActiveCalls) > 0 {
					resp.Body = &onCloseReadCloser{
						ReadCloser: wrappedBody,
						onClose: func() {
							p.mcpInterceptor.FinalizeCallsWithVirtualization(
								r.Context(), sess, mcpPlan, int(sseVirtCount.Load()), !sseHadUnvirt.Load(),
							)
						},
					}
				} else {
					resp.Body = wrappedBody
				}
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
				rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, curCfg.MaxBodyBytes+1))
				_ = resp.Body.Close()
				if readErr != nil {
					return fmt.Errorf("%w: read upstream MCP response: %v", ErrMCPInspectFailed, readErr)
				}
				if int64(len(rawResp)) > curCfg.MaxBodyBytes {
					return fmt.Errorf("%w: upstream MCP response exceeds max_body_bytes", ErrMCPInspectFailed)
				}

				outBody, inspErr := p.mcpInterceptor.InspectResponseJSON(
					r.Context(), route.SessionID, route.ParentSessionID, route.UpstreamName, mcpPlan, rawResp,
				)
				if inspErr != nil {
					if effMode == config.ModeEnforce {
						return fmt.Errorf("%w: %v", ErrMCPInspectFailed, inspErr)
					}
					p.logger.Printf("WARN mcp response inspect error in observe mode session_id=%s: %v",
						route.SessionID, inspErr)
					outBody = rawResp
				}

				// Run RFC-002 pluggable DLP + F01 Reverse Secret Trie + F07 virtualization + F02 Two-Tier joins.
				outBody, dlpErr := p.mcpInterceptor.ProcessCallResponseWithContext(r.Context(), sess, mcpPlan, outBody, attestedDLPHeaders, dlp.ContextMCPResponse)
				if dlpErr != nil {
					return dlpErr
				}

				resp.Body = io.NopCloser(bytes.NewReader(outBody))
				resp.ContentLength = int64(len(outBody))
				resp.Header.Set("Content-Length", strconv.Itoa(len(outBody)))
			} else if resp.StatusCode >= 200 && resp.StatusCode < 300 &&
				mcpPlan != nil && len(mcpPlan.ActiveCalls) > 0 {
				// Non-JSON 2xx MCP response (e.g. text/plain): still inspect fail-closed through DLP/F07.
				if err := unwrapUnsupportedEncoding(resp); err != nil {
					return err
				}
				rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, curCfg.MaxBodyBytes+1))
				_ = resp.Body.Close()
				if readErr != nil {
					return fmt.Errorf("%w: read non-JSON MCP response: %v", ErrMCPInspectFailed, readErr)
				}
				if int64(len(rawResp)) > curCfg.MaxBodyBytes {
					return fmt.Errorf("%w: upstream MCP response exceeds max_body_bytes", ErrMCPInspectFailed)
				}
				outBody, dlpErr := p.mcpInterceptor.ProcessCallResponseWithContext(r.Context(), sess, mcpPlan, rawResp, attestedDLPHeaders, dlp.ContextMCPResponse)
				if dlpErr != nil {
					return dlpErr
				}
				resp.Body = io.NopCloser(bytes.NewReader(outBody))
				resp.ContentLength = int64(len(outBody))
				resp.Header.Set("Content-Length", strconv.Itoa(len(outBody)))
			} else if resp.StatusCode >= 400 &&
				mcpPlan != nil && len(mcpPlan.ActiveCalls) > 0 {
				// HTTP >=400 MCP error bodies: route through DLP ContextMCPError + Reverse Secret Trie.
				if err := unwrapUnsupportedEncoding(resp); err == nil {
					rawErr, rErr := io.ReadAll(io.LimitReader(resp.Body, curCfg.MaxBodyBytes+1))
					_ = resp.Body.Close()
					if rErr == nil {
						if int64(len(rawErr)) > curCfg.MaxBodyBytes {
							return fmt.Errorf("%w: upstream MCP error exceeds max_body_bytes", ErrMCPInspectFailed)
						}
						cleanErr, dlpErr := p.mcpInterceptor.ProcessCallResponseWithContext(r.Context(), sess, mcpPlan, rawErr, attestedDLPHeaders, dlp.ContextMCPError)
						if dlpErr != nil {
							return dlpErr
						}
						resp.Body = io.NopCloser(bytes.NewReader(cleanErr))
						resp.ContentLength = int64(len(cleanErr))
						resp.Header.Set("Content-Length", strconv.Itoa(len(cleanErr)))
					}
				}
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			if errors.Is(proxyErr, audit.ErrAuditBackpressure) {
				p.logger.Printf("ERROR audit ring backpressure on response session_id=%s err=%v",
					route.SessionID, proxyErr)
				writeJSONError(rw, http.StatusServiceUnavailable, "AUDIT_BACKPRESSURE", "audit ring buffer full")
				return
			}
			if errors.Is(proxyErr, ErrSSRFBlocked) || errors.Is(proxyErr, ErrSSELineTooLong) {
				p.logger.Printf("ERROR upstream sse closed due to SSE/SSRF guard session_id=%s err=%v",
					route.SessionID, proxyErr)
				return
			}
			if errors.Is(proxyErr, mcp.ErrDLPUnavailable) {
				p.logger.Printf("ERROR dlp provider unavailable (fail-closed) session_id=%s upstream=%s err=%v",
					route.SessionID, route.UpstreamName, proxyErr)
				writeJSONRPCErr(rw, http.StatusServiceUnavailable, mcp.ErrCodePolicyDenied, "DLP_UNAVAILABLE",
					"DLP inspection unavailable; request denied fail-closed")
				return
			}
			if errors.Is(proxyErr, mcp.ErrDLPBlocked) {
				p.logger.Printf("ERROR dlp policy blocked response session_id=%s upstream=%s err=%v",
					route.SessionID, route.UpstreamName, proxyErr)
				writeJSONRPCErr(rw, http.StatusForbidden, mcp.ErrCodePolicyDenied, "DLP_BLOCKED",
					"upstream MCP response blocked by DLP policy")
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

type onCloseReadCloser struct {
	io.ReadCloser
	onClose func()
	closed  atomic.Bool
}

func (o *onCloseReadCloser) Close() error {
	err := o.ReadCloser.Close()
	if o.closed.CompareAndSwap(false, true) && o.onClose != nil {
		o.onClose()
	}
	return err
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

func isResponsesUnsupportedSubpath(upstreamPath, method string) bool {
	p := strings.ToLower(strings.TrimRight(path.Clean("/"+strings.TrimPrefix(upstreamPath, "/")), "/"))
	if p == "/v1/responses" || p == "/responses" {
		return !strings.EqualFold(method, http.MethodPost)
	}
	return strings.HasPrefix(p, "/v1/responses/") || strings.HasPrefix(p, "/responses/")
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

func writeJSONErrorWithDecision(w http.ResponseWriter, status int, code, msg, decisionID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":        code,
			"message":     msg,
			"decision_id": decisionID,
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

func (p *Proxy) respondKilled(w http.ResponseWriter, route RouteInfo, policyVer, traceID, killKind, killReason string) {
	msg := killReason
	if !strings.HasPrefix(strings.ToLower(msg), "session killed") &&
		!strings.HasPrefix(strings.ToLower(msg), "parent session killed") &&
		!strings.HasPrefix(strings.ToLower(msg), "agent killed") &&
		!strings.HasPrefix(strings.ToLower(msg), "parent agent killed") &&
		!strings.HasPrefix(strings.ToLower(msg), "ancestor agent killed") {
		msg = fmt.Sprintf("%s killed via emergency kill switch", killKind)
		if killReason != "" {
			msg += ": " + killReason
		}
	}
	decID := audit.NewDecisionID()
	if p.auditMetrics != nil {
		p.auditMetrics.RecordDenyForAgent(route.AgentID, policy.RuleL0SessionKilled)
	}
	if p.auditRing != nil {
		_ = p.auditRing.Enqueue(audit.DecisionRecord{
			DecisionID:          decID,
			SpecVersion:         "ifc-001@v0.3",
			PolicyVersion:       policyVer,
			SessionID:           route.SessionID,
			AgentID:             route.AgentID,
			TraceID:             traceID,
			Action:              "DENY_AND_STRIP",
			RuleLayer:           policy.LayerL0,
			RuleID:              policy.RuleL0SessionKilled,
			Detail:              msg,
			TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
		})
	}
	if route.Kind == RouteMCP {
		writeJSONRPCErr(w, http.StatusForbidden, mcp.ErrCodePolicyDenied, policy.RuleL0SessionKilled, msg)
		return
	}
	writeJSONErrorWithDecision(w, http.StatusForbidden, "SESSION_KILLED", msg, decID)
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

// isAttestedPairedUpstream reports whether the upstream MCP endpoint is an attested
// non-third-party local loopback or mTLS SPIFFE peer eligible to transmit paired Veilgate X-DLP-Hits headers.
// Fails closed for any third-party upstream and for any HTTPS peer without a matching SPIFFE URI SAN.
func isAttestedPairedUpstream(resp *http.Response, cfg config.PairedVeilgateConfig, trustZone config.TrustZone) bool {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return false
	}
	if trustZone == config.TrustZoneThirdParty {
		return false
	}
	u := resp.Request.URL
	if strings.EqualFold(u.Scheme, "https") {
		// Require a verified TLS connection and match SPIFFE URI SAN strictly against the leaf certificate (index 0).
		if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.TLS.PeerCertificates) == 0 || len(cfg.TrustedSPIFFEIDs) == 0 {
			return false
		}
		allowed := make(map[string]struct{}, len(cfg.TrustedSPIFFEIDs))
		for _, sid := range cfg.TrustedSPIFFEIDs {
			if s := strings.TrimSpace(sid); s != "" {
				allowed[s] = struct{}{}
			}
		}
		leaf := resp.TLS.PeerCertificates[0]
		for _, uri := range leaf.URIs {
			if _, ok := allowed[uri.String()]; ok {
				return true
			}
		}
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// stripDLPHeaders removes all X-DLP-* headers and trailer announcements so internal DLP metadata
// never leaks to the untrusted AI agent (RFC-002 §3.3).
func stripDLPHeaders(h http.Header) {
	if h == nil {
		return
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-dlp-") {
			h.Del(k)
		}
	}
	if trailers := h.Values("Trailer"); len(trailers) > 0 {
		var kept []string
		for _, tv := range trailers {
			for _, name := range strings.Split(tv, ",") {
				n := strings.TrimSpace(name)
				if n != "" && !strings.HasPrefix(strings.ToLower(n), "x-dlp-") {
					kept = append(kept, n)
				}
			}
		}
		h.Del("Trailer")
		if len(kept) > 0 {
			h.Set("Trailer", strings.Join(kept, ", "))
		}
	}
}

func isTrustedProxyRemote(remoteAddr string, prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 || strings.TrimSpace(remoteAddr) == "" {
		return false
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
