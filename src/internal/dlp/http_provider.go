package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sec-company/taintwall/internal/config"
)

const (
	defaultTier2Timeout  = 25 * time.Millisecond
	defaultTier3Timeout  = 250 * time.Millisecond
	defaultMaxConcurrent = 32
	defaultCBThreshold   = 5
	defaultCBCooldown    = 30 * time.Second
	maxProviderRespBytes = 2 * 1024 * 1024
)

type circuitBreaker struct {
	mu               sync.Mutex
	failures         int
	threshold        int
	cooldown         time.Duration
	openUntil        time.Time
	halfOpenInFlight bool
	nowFunc          func() time.Time
}

func newCircuitBreaker(threshold int, cooldown time.Duration) *circuitBreaker {
	if threshold <= 0 {
		threshold = defaultCBThreshold
	}
	if cooldown <= 0 {
		cooldown = defaultCBCooldown
	}
	return &circuitBreaker{
		threshold: threshold,
		cooldown:  cooldown,
		nowFunc:   time.Now,
	}
}

func (cb *circuitBreaker) allow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.openUntil.IsZero() {
		return true
	}
	if cb.nowFunc().After(cb.openUntil) && !cb.halfOpenInFlight {
		// Allow exactly one half-open probe per cooldown window (prevents thundering herd).
		cb.halfOpenInFlight = true
		return true
	}
	return false
}

func (cb *circuitBreaker) recordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures = 0
	cb.openUntil = time.Time{}
	cb.halfOpenInFlight = false
}

func (cb *circuitBreaker) recordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.halfOpenInFlight = false
	cb.failures++
	if cb.failures >= cb.threshold {
		cb.openUntil = cb.nowFunc().Add(cb.cooldown)
	}
}

func (cb *circuitBreaker) releaseHalfOpen() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.halfOpenInFlight = false
}

// HTTPProvider implements Tier-2 (local VPC/UDS) and Tier-3 (SaaS) DLPInspector over
// stdlib net/http JSON (zero gRPC / CGO dependencies).
type HTTPProvider struct {
	id            string
	tier          int
	adapter       string
	endpointURL   string
	apiKey        string
	timeout       time.Duration
	defaultAction DLPAction
	defaultTier   SensitivityTier
	failPolicy    string
	contexts      map[ContentContext]bool
	onlyForTiers  map[string]bool
	client        *http.Client
	sem           chan struct{}
	cb            *circuitBreaker
}

// NewHTTPProvider constructs a bounded, circuit-broken Tier-2/3 DLPInspector.
func NewHTTPProvider(cfg config.DLPProviderConfig) (*HTTPProvider, error) {
	tier := cfg.Tier
	if tier == 0 {
		tier = 2
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		if tier == 3 {
			timeout = defaultTier3Timeout
		} else {
			timeout = defaultTier2Timeout
		}
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrent
	}
	adapter := strings.ToLower(strings.TrimSpace(cfg.Adapter))
	if adapter == "" {
		adapter = "canonical_span"
	}
	act := DLPAction(strings.ToLower(strings.TrimSpace(cfg.DefaultAction)))
	if act == "" {
		act = ActionAnnotate
	}
	sensTier := SensitivityTier(strings.ToUpper(strings.TrimSpace(cfg.DefaultTier)))
	if sensTier == "" {
		sensTier = TierC1Context
	}
	fp := strings.ToLower(strings.TrimSpace(cfg.FailPolicy))
	if fp == "" {
		if act == ActionAnnotate {
			fp = "escalate_taint"
		} else {
			fp = "deny"
		}
	}

	tr := &http.Transport{
		MaxIdleConns:        maxConc,
		MaxIdleConnsPerHost: maxConc,
		IdleConnTimeout:     60 * time.Second,
	}
	endpointURL := strings.TrimSpace(cfg.Endpoint)
	trMode := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if trMode == "" {
		trMode = "http"
	}
	if trMode == "unix" {
		sockPath := endpointURL
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}
		switch adapter {
		case "presidio_analyze":
			endpointURL = "http://unix/analyze"
		default:
			endpointURL = "http://unix/v1/inspect"
		}
	} else {
		parsedURL, err := url.Parse(endpointURL)
		if err != nil || parsedURL == nil || !strings.EqualFold(parsedURL.Scheme, trMode) {
			return nil, fmt.Errorf("dlp provider %q: transport %q does not match endpoint %q", cfg.ID, trMode, endpointURL)
		}
		if trMode == "http" && strings.TrimSpace(cfg.APIKey) != "" {
			host := strings.ToLower(parsedURL.Hostname())
			ip := net.ParseIP(host)
			if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return nil, fmt.Errorf("dlp provider %q: api_key forbidden over non-loopback plaintext http", cfg.ID)
			}
		}
	}

	apiKey := strings.TrimSpace(cfg.APIKey)
	if strings.HasPrefix(apiKey, "env://") {
		apiKey = strings.TrimSpace(os.Getenv(strings.TrimPrefix(apiKey, "env://")))
	}

	var ctxMap map[ContentContext]bool
	if len(cfg.Contexts) > 0 {
		ctxMap = make(map[ContentContext]bool, len(cfg.Contexts))
		for _, c := range cfg.Contexts {
			ctxMap[ContentContext(strings.ToLower(strings.TrimSpace(c)))] = true
		}
	}

	var tierMap map[string]bool
	if len(cfg.OnlyForTiers) > 0 {
		tierMap = make(map[string]bool, len(cfg.OnlyForTiers))
		for _, tn := range cfg.OnlyForTiers {
			if nt := strings.ToLower(strings.TrimSpace(tn)); nt != "" {
				tierMap[nt] = true
			}
		}
	}

	return &HTTPProvider{
		id:            strings.TrimSpace(cfg.ID),
		tier:          tier,
		adapter:       adapter,
		endpointURL:   endpointURL,
		apiKey:        apiKey,
		timeout:       timeout,
		defaultAction: act,
		defaultTier:   sensTier,
		failPolicy:    fp,
		contexts:      ctxMap,
		onlyForTiers:  tierMap,
		client: &http.Client{
			Transport: tr,
			// Never follow HTTP 3xx redirects (prevents Authorization/payload exfiltration).
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sem:           make(chan struct{}, maxConc),
		cb:            newCircuitBreaker(cfg.CircuitBreaker.FailureThreshold, cfg.CircuitBreaker.OpenCooldown),
	}, nil
}

func (p *HTTPProvider) ID() string          { return p.id }
func (p *HTTPProvider) Tier() int           { return p.tier }
func (p *HTTPProvider) FailPolicy() string  { return p.failPolicy }
func (p *HTTPProvider) DefaultAction() DLPAction { return p.defaultAction }

func (p *HTTPProvider) MatchesTier(tier string) bool {
	if p == nil || p.onlyForTiers == nil {
		return true
	}
	nt := strings.ToLower(strings.TrimSpace(tier))
	if nt == "" {
		nt = "internal"
	}
	return p.onlyForTiers[nt]
}

func (p *HTTPProvider) SupportsContext(cc ContentContext, streaming bool) bool {
	if streaming && cc == ContextLLMOutput {
		return false // RFC-002: never block SSE token streams on external HTTP/UDS DLP
	}
	if p.contexts == nil {
		return cc != ContextLLMOutput
	}
	return p.contexts[cc]
}

func (p *HTTPProvider) Inspect(ctx context.Context, req DLPInspectRequest) (DLPInspectResponse, error) {
	if len(req.PayloadBytes) == 0 {
		return DLPInspectResponse{}, nil
	}
	if !utf8.Valid(req.PayloadBytes) {
		return DLPInspectResponse{}, ErrInvalidUTF8
	}
	if !p.cb.allow() {
		return DLPInspectResponse{}, fmt.Errorf("%w: provider=%s", ErrCircuitOpen, p.id)
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		p.cb.releaseHalfOpen()
		return DLPInspectResponse{}, fmt.Errorf("%w: provider=%s", ErrSemaphoreExhausted, p.id)
	}

	start := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	bodyBytes, err := p.marshalRequest(req)
	if err != nil {
		p.cb.recordFailure()
		return DLPInspectResponse{}, fmt.Errorf("%w: provider=%s encode error", ErrProviderDenied, p.id)
	}

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, p.endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		p.cb.recordFailure()
		return DLPInspectResponse{}, fmt.Errorf("%w: provider=%s request build error", ErrProviderDenied, p.id)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := p.client.Do(httpReq)
	if err != nil {
		p.cb.recordFailure()
		return DLPInspectResponse{}, fmt.Errorf("%w: provider=%s transport error", ErrProviderDenied, p.id)
	}
	defer resp.Body.Close()

	// RFC-002 Privacy Hygiene: NEVER echo upstream HTTP 4xx/5xx body (may contain secret snippets).
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		p.cb.recordFailure()
		return DLPInspectResponse{}, fmt.Errorf("%w: provider=%s http_status=%d", ErrProviderDenied, p.id, resp.StatusCode)
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderRespBytes+1))
	if err != nil || len(respBytes) > maxProviderRespBytes {
		p.cb.recordFailure()
		return DLPInspectResponse{}, fmt.Errorf("%w: provider=%s response read/size limit", ErrProviderDenied, p.id)
	}

	spans, err := p.unmarshalSpans(req.PayloadBytes, respBytes)
	if err != nil {
		// Payload-driven ErrTooManySpans must NOT poison the global provider circuit breaker.
		if strings.Contains(err.Error(), ErrTooManySpans.Error()) {
			p.cb.releaseHalfOpen()
		} else {
			p.cb.recordFailure()
		}
		return DLPInspectResponse{}, err
	}
	if err := ValidateSpans(req.PayloadBytes, spans); err != nil {
		if strings.Contains(err.Error(), ErrTooManySpans.Error()) {
			p.cb.releaseHalfOpen()
		} else {
			p.cb.recordFailure()
		}
		return DLPInspectResponse{}, err
	}
	// Fail closed if an escalate_taint provider attempts to escalate action beyond annotate.
	if p.failPolicy == "escalate_taint" {
		for i, sp := range spans {
			if sp.Action != ActionAnnotate {
				p.cb.recordFailure()
				return DLPInspectResponse{}, fmt.Errorf("%w: span[%d] escalate_taint provider cannot emit action %q", ErrInvalidSpanBounds, i, sp.Action)
			}
		}
	}

	p.cb.recordSuccess()
	return DLPInspectResponse{
		Spans:           spans,
		EngineLatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
	}, nil
}

func (p *HTTPProvider) marshalRequest(req DLPInspectRequest) ([]byte, error) {
	text := string(req.PayloadBytes)
	switch p.adapter {
	case "presidio_analyze":
		return json.Marshal(map[string]any{
			"text":     text,
			"language": "en",
		})
	case "gcp_dlp":
		// RFC-002: includeQuote MUST be false so Google Cloud DLP never echoes raw secrets.
		return json.Marshal(map[string]any{
			"inspectConfig": map[string]any{
				"includeQuote": false,
			},
			"item": map[string]any{
				"value": text,
			},
		})
	case "nightfall":
		return json.Marshal(map[string]any{
			"payload": []string{text},
		})
	default: // canonical_span
		return json.Marshal(map[string]any{
			"text":            text,
			"content_context": req.ContentContext,
			"mode":            req.Mode,
			"session_id":      req.SessionID,
			"server":          req.Server,
			"tool":            req.Tool,
		})
	}
}

func (p *HTTPProvider) unmarshalSpans(payload, respBytes []byte) ([]DLPSpan, error) {
	switch p.adapter {
	case "presidio_analyze":
		var raw []struct {
			EntityType string  `json:"entity_type"`
			Start      int     `json:"start"`
			End        int     `json:"end"`
			Score      float64 `json:"score"`
		}
		if err := json.Unmarshal(respBytes, &raw); err != nil {
			return nil, fmt.Errorf("%w: presidio json decode", ErrInvalidSpanBounds)
		}
		if len(raw) > MaxSpansPerResponse {
			return nil, ErrTooManySpans
		}
		runeMap := RuneToByteOffsets(payload)
		spans := make([]DLPSpan, 0, len(raw))
		for _, item := range raw {
			if item.Start < 0 || item.End <= item.Start || item.End >= len(runeMap) {
				return nil, fmt.Errorf("%w: presidio codepoint range [%d:%d] out of bounds", ErrInvalidSpanBounds, item.Start, item.End)
			}
			conf := "MEDIUM"
			if item.Score >= 0.85 {
				conf = "HIGH"
			} else if item.Score < 0.5 {
				conf = "LOW"
			}
			spans = append(spans, DLPSpan{
				StartByte:       runeMap[item.Start],
				EndByte:         runeMap[item.End],
				RuleID:          SanitizeRuleID("presidio.", item.EntityType),
				InfoType:        item.EntityType,
				SensitivityTier: p.defaultTier,
				Confidence:      conf,
				Action:          p.defaultAction,
				EngineID:        p.id,
			})
		}
		return spans, nil

	case "gcp_dlp":
		var raw struct {
			Result struct {
				Findings []struct {
					InfoType struct {
						Name string `json:"name"`
					} `json:"infoType"`
					Likelihood string `json:"likelihood"`
					Location   struct {
						ByteRange struct {
							Start int64 `json:"start,string"`
							End   int64 `json:"end,string"`
						} `json:"byteRange"`
					} `json:"location"`
				} `json:"findings"`
			} `json:"result"`
		}
		if err := json.Unmarshal(respBytes, &raw); err != nil {
			return nil, fmt.Errorf("%w: gcp_dlp json decode", ErrInvalidSpanBounds)
		}
		if len(raw.Result.Findings) > MaxSpansPerResponse {
			return nil, ErrTooManySpans
		}
		maxLen := int64(len(payload))
		spans := make([]DLPSpan, 0, len(raw.Result.Findings))
		for _, f := range raw.Result.Findings {
			s64, e64 := f.Location.ByteRange.Start, f.Location.ByteRange.End
			if s64 < 0 || e64 <= s64 || e64 > maxLen {
				return nil, fmt.Errorf("%w: gcp_dlp byteRange [%d:%d] out of range [0:%d]", ErrInvalidSpanBounds, s64, e64, maxLen)
			}
			spans = append(spans, DLPSpan{
				StartByte:       int(s64),
				EndByte:         int(e64),
				RuleID:          SanitizeRuleID("gcp_dlp.", f.InfoType.Name),
				InfoType:        f.InfoType.Name,
				SensitivityTier: p.defaultTier,
				Confidence:      f.Likelihood,
				Action:          p.defaultAction,
				EngineID:        p.id,
			})
		}
		return spans, nil

	case "nightfall":
		var raw struct {
			Findings [][]struct {
				Detector struct {
					Name string `json:"name"`
				} `json:"detector"`
				Confidence string `json:"confidence"`
				Location   struct {
					ByteRange struct {
						Start int `json:"start"`
						End   int `json:"end"`
					} `json:"byteRange"`
				} `json:"location"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(respBytes, &raw); err != nil {
			return nil, fmt.Errorf("%w: nightfall json decode", ErrInvalidSpanBounds)
		}
		var spans []DLPSpan
		for _, group := range raw.Findings {
			for _, f := range group {
				if len(spans) >= MaxSpansPerResponse {
					return nil, ErrTooManySpans
				}
				spans = append(spans, DLPSpan{
					StartByte:       f.Location.ByteRange.Start,
					EndByte:         f.Location.ByteRange.End,
					RuleID:          SanitizeRuleID("nightfall.", f.Detector.Name),
					InfoType:        f.Detector.Name,
					SensitivityTier: p.defaultTier,
					Confidence:      f.Confidence,
					Action:          p.defaultAction,
					EngineID:        p.id,
				})
			}
		}
		return spans, nil

	default: // canonical_span
		var raw struct {
			Spans []DLPSpan `json:"spans"`
		}
		if err := json.Unmarshal(respBytes, &raw); err != nil {
			return nil, fmt.Errorf("%w: canonical_span json decode", ErrInvalidSpanBounds)
		}
		for i := range raw.Spans {
			if raw.Spans[i].Action == "" {
				raw.Spans[i].Action = p.defaultAction
			}
			if raw.Spans[i].SensitivityTier == "" {
				raw.Spans[i].SensitivityTier = p.defaultTier
			}
			if raw.Spans[i].EngineID == "" {
				raw.Spans[i].EngineID = p.id
			}
		}
		return raw.Spans, nil
	}
}
