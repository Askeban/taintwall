package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const otelQueueCapacity = 1024

// OTELExporter asynchronously exports metadata-only DecisionRecord spans via OTLP/HTTP JSON.
type OTELExporter struct {
	endpoint string
	client   *http.Client
	ch       chan DecisionRecord
	stopCh   chan struct{}
	doneCh   chan struct{}
	once     sync.Once

	sent    atomic.Uint64
	dropped atomic.Uint64
	errors  atomic.Uint64
}

// NewOTELExporter constructs and starts a non-blocking OTLP/HTTP JSON trace exporter.
// Returns nil if endpoint is empty.
func NewOTELExporter(endpoint string) *OTELExporter {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, "/v1/traces") {
		u.Path = p + "/v1/traces"
	}
	exp := &OTELExporter{
		endpoint: u.String(),
		client: &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ch:       make(chan DecisionRecord, otelQueueCapacity),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	go exp.loop()
	return exp
}

// Endpoint returns the resolved OTLP/HTTP traces URL.
func (e *OTELExporter) Endpoint() string {
	if e == nil {
		return ""
	}
	return e.endpoint
}

// Enqueue schedules a decision span for asynchronous OTLP delivery without blocking the hot path.
func (e *OTELExporter) Enqueue(rec DecisionRecord) bool {
	if e == nil {
		return false
	}
	select {
	case <-e.stopCh:
		e.dropped.Add(1)
		return false
	default:
	}
	select {
	case e.ch <- rec:
		return true
	default:
		e.dropped.Add(1)
		return false
	}
}

// Close flushes queued spans and shuts down the background worker.
func (e *OTELExporter) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() {
		close(e.stopCh)
		<-e.doneCh
	})
}

// Stats returns sent, dropped, and export error counts.
func (e *OTELExporter) Stats() (sent, dropped, errs uint64) {
	if e == nil {
		return 0, 0, 0
	}
	return e.sent.Load(), e.dropped.Load(), e.errors.Load()
}

func (e *OTELExporter) loop() {
	defer close(e.doneCh)
	for {
		select {
		case rec := <-e.ch:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			e.exportOne(ctx, rec)
			cancel()
		case <-e.stopCh:
			// Bound shutdown flush to 3 seconds total so an unreachable collector never stalls shutdown.
			drainCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			for {
				select {
				case rec := <-e.ch:
					if drainCtx.Err() != nil {
						e.dropped.Add(1)
						continue
					}
					e.exportOne(drainCtx, rec)
				default:
					return
				}
			}
		}
	}
}

func (e *OTELExporter) exportOne(ctx context.Context, rec DecisionRecord) {
	payload, err := buildOTLPPayload(rec)
	if err != nil {
		e.errors.Add(1)
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(payload))
	if err != nil {
		e.errors.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		e.errors.Add(1)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e.errors.Add(1)
		return
	}
	e.sent.Add(1)
}

type otlpExportRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes"`
	Status            otlpStatus     `json:"status"`
}

type otlpStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
}

func otlpStr(k, v string) otlpKeyValue {
	val := v
	return otlpKeyValue{Key: k, Value: otlpAnyValue{StringValue: &val}}
}

func otlpInt(k string, v int64) otlpKeyValue {
	val := fmt.Sprintf("%d", v)
	return otlpKeyValue{Key: k, Value: otlpAnyValue{IntValue: &val}}
}

func buildOTLPPayload(rec DecisionRecord) ([]byte, error) {
	traceID := normalizeHexID(rec.TraceID, 32, "session:"+rec.SessionID)
	spanSeed := rec.DecisionID
	if spanSeed == "" {
		spanSeed = fmt.Sprintf("%s:%d:%d", rec.SessionID, rec.TimestampMs, rec.Turn)
	}
	spanID := normalizeHexID("", 16, "span:"+spanSeed)

	startNs := rec.TimestampMs * 1_000_000
	if startNs <= 0 {
		startNs = time.Now().UnixNano()
	}
	durNs := rec.LatencyUS * 1_000
	if durNs < 1_000 {
		durNs = 1_000
	}
	endNs := startNs + durNs

	spanName := "taintwall.decision"
	if rec.RuleID != "" {
		spanName = "taintwall.decision." + rec.RuleID
	}
	statusCode := 1 // STATUS_CODE_OK
	statusMsg := ""
	upperAct := strings.ToUpper(rec.Action)
	if strings.Contains(upperAct, "DENY") || upperAct == "KILL_SWITCH" {
		statusCode = 2 // STATUS_CODE_ERROR
		statusMsg = rec.RuleID
	}

	attrs := []otlpKeyValue{
		otlpStr("taintwall.decision_id", rec.DecisionID),
		otlpStr("taintwall.session_id", rec.SessionID),
		otlpStr("taintwall.agent_id", rec.AgentID),
		otlpStr("taintwall.action", rec.Action),
		otlpStr("taintwall.rule_layer", rec.RuleLayer),
		otlpStr("taintwall.rule_id", rec.RuleID),
		otlpInt("taintwall.trifecta_legs", int64(rec.TrifectaLegs.Count)),
		otlpStr("taintwall.owasp_asi", strings.Join(rec.OWASPASI, ",")),
	}
	if rec.Tool != nil && rec.Tool.Name != "" {
		attrs = append(attrs, otlpStr("taintwall.tool_name", rec.Tool.Name))
	}

	req := otlpExportRequest{
		ResourceSpans: []otlpResourceSpans{
			{
				Resource: otlpResource{
					Attributes: []otlpKeyValue{
						otlpStr("service.name", "taintwall-gateway"),
					},
				},
				ScopeSpans: []otlpScopeSpans{
					{
						Scope: otlpScope{
							Name:    "taintwall/audit",
							Version: "0.3.0",
						},
						Spans: []otlpSpan{
							{
								TraceID:           traceID,
								SpanID:            spanID,
								Name:              spanName,
								Kind:              2, // SPAN_KIND_SERVER
								StartTimeUnixNano: fmt.Sprintf("%d", startNs),
								EndTimeUnixNano:   fmt.Sprintf("%d", endNs),
								Attributes:        attrs,
								Status: otlpStatus{
									Code:    statusCode,
									Message: statusMsg,
								},
							},
						},
					},
				},
			},
		},
	}
	return json.Marshal(req)
}

func normalizeHexID(raw string, hexLen int, fallbackSeed string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if len(clean) == hexLen && isHex(clean) && !isAllZero(clean) {
		return clean
	}
	sum := sha256.Sum256([]byte(fallbackSeed))
	encoded := hex.EncodeToString(sum[:])
	return encoded[:hexLen]
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllZero(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}
