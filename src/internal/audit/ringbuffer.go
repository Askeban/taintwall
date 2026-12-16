package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/taint"
)

var ErrAuditBackpressure = errors.New("AUDIT_BACKPRESSURE")

// TrifectaLegs encodes the active Lethal Trifecta legs (0..3).
type TrifectaLegs struct {
	Count     int  `json:"count"`
	Priv      bool `json:"priv"`
	Untrusted bool `json:"untrusted"`
	Egress    bool `json:"egress"`
}

// ComputeTrifectaLegs builds TrifectaLegs from session state + egress/destructive sink.
func ComputeTrifectaLegs(st taint.State, isEgressOrDestructive bool) TrifectaLegs {
	legs := TrifectaLegs{
		Priv:      st.IsSensitive(),
		Untrusted: st.IsTainted(),
		Egress:    isEgressOrDestructive,
	}
	if legs.Priv {
		legs.Count++
	}
	if legs.Untrusted {
		legs.Count++
	}
	if legs.Egress {
		legs.Count++
	}
	return legs
}

// StrippedToolsSummary reports LLM tools[] stripping counts for PRR.
type StrippedToolsSummary struct {
	Stripped int `json:"stripped"`
	Total    int `json:"total"`
}

// ToolRef identifies an MCP tool in a DecisionRecord (metadata only).
type ToolRef struct {
	Server    string `json:"server,omitempty"`
	Name      string `json:"name,omitempty"`
	TrustZone string `json:"trust_zone,omitempty"`
}

// TargetArgProvenance is the zero-migration Slice 3 placeholder ("UNKNOWN" | "N/A"),
// populated with M1 provenance in Slice 3.5.
type TargetArgProvenance struct {
	Status          string   `json:"status"` // "UNKNOWN" | "N/A" in Slice 3
	UntrustedFields []string `json:"untrusted_fields,omitempty"`
}

// OpaqueShieldSummary is the zero-migration Slice 3 zero placeholder, populated in Slice 4.
type OpaqueShieldSummary struct {
	Virtualized  int `json:"virtualized"`
	DerefBlocked int `json:"deref_blocked"`
	EchoRedacted int `json:"echo_redacted"`
}

// AuditGapInfo is attached to F12 AUDIT_GAP_DETECTED tombstone records.
type AuditGapInfo struct {
	DroppedEvents uint64 `json:"dropped_events"`
	WindowStartMs int64  `json:"window_start_ms"`
	WindowEndMs   int64  `json:"window_end_ms"`
}

// DecisionRecord is the frozen RFC-001 v0.3 §6 zero-migration forensic record.
type DecisionRecord struct {
	DecisionID              string               `json:"decision_id"`
	SpecVersion             string               `json:"spec_version"`
	PolicyVersion           string               `json:"policy_version,omitempty"`
	SessionID               string               `json:"session_id"`
	AgentID                 string               `json:"agent_id,omitempty"`
	TraceID                 string               `json:"trace_id,omitempty"`
	Turn                    int                  `json:"turn"`
	TimestampMs             int64                `json:"ts_ms"`
	LatencyUS               int64                `json:"latency_us,omitempty"`
	SessionState            string               `json:"session_state,omitempty"`
	EffectiveState          string               `json:"effective_state,omitempty"`
	ConfTier                string               `json:"conf_tier,omitempty"`
	EgressCapable           bool                 `json:"egress_capable,omitempty"`
	InFlightBarrierMs       int64                `json:"in_flight_barrier_ms,omitempty"`
	Tool                    *ToolRef             `json:"tool,omitempty"`
	EffectiveSink           string               `json:"effective_sink,omitempty"`
	Action                  string               `json:"action"`
	RuleLayer               string               `json:"rule_layer"`
	RuleID                  string               `json:"rule_id"`
	OWASPASI                []string             `json:"owasp_asi,omitempty"`
	Detail                  string               `json:"detail,omitempty"`
	TrifectaLegs            TrifectaLegs         `json:"trifecta_legs"`
	PrivilegeReductionRatio float64              `json:"privilege_reduction_ratio"`
	StrippedTools           StrippedToolsSummary `json:"stripped_tools"`
	InjectionPoint          *taint.AncestorNode  `json:"injection_point"`
	TargetArgProvenance     TargetArgProvenance  `json:"target_arg_provenance"`
	OpaqueShieldSummary     OpaqueShieldSummary  `json:"opaque_shield_summary"`
	HijackConfidence        string               `json:"hijack_confidence"`
	TaintedAncestors        []taint.AncestorNode `json:"tainted_ancestors,omitempty"`
	AuditGap                *AuditGapInfo        `json:"audit_gap,omitempty"`
	Seq                     int64                `json:"seq,omitempty"`
	PrevHash                string               `json:"prev_hash,omitempty"`
	EntryHash               string               `json:"entry_hash,omitempty"`
}

// NewDecisionID generates a compact unique decision identifier ("dec_<16-hex>").
func NewDecisionID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "dec_" + hex.EncodeToString(b)
}

// RingBuffer implements the F12 bounded async audit pipeline with mandatory
// AUDIT_GAP_DETECTED tombstone emission on drop_warn overflow (or 503 on block).
type RingBuffer struct {
	ch       chan DecisionRecord
	store    *Store
	metrics  *Metrics
	overflow config.AuditOverflowPolicy

	otelMu  sync.RWMutex
	otelExp *OTELExporter

	gapMu         sync.Mutex
	gapDropped    uint64
	gapStartMs    int64
	gapEndMs      int64
	notifyGapCh   chan struct{}

	recentMu sync.RWMutex
	recent   []DecisionRecord
	maxMem   int

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

// NewRingBuffer creates and starts an F12 async audit ring buffer.
func NewRingBuffer(capacity int, overflow config.AuditOverflowPolicy, store *Store, metrics *Metrics) *RingBuffer {
	if capacity <= 0 {
		capacity = config.DefaultAuditRingSize
	}
	if overflow == "" {
		overflow = config.AuditOverflowDropWarn
	}
	if metrics == nil {
		metrics = NewMetrics()
	}
	rb := &RingBuffer{
		ch:          make(chan DecisionRecord, capacity),
		store:       store,
		metrics:     metrics,
		overflow:    overflow,
		notifyGapCh: make(chan struct{}, 1),
		maxMem:      512,
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}
	go rb.drainLoop()
	return rb
}

// SetOTELExporter attaches (or replaces) the asynchronous OTLP trace exporter.
func (rb *RingBuffer) SetOTELExporter(exp *OTELExporter) {
	if rb == nil {
		return
	}
	rb.otelMu.Lock()
	rb.otelExp = exp
	rb.otelMu.Unlock()
}

// Enqueue pushes a DecisionRecord into the bounded ring buffer.
// Under `audit_overflow: block`, returns ErrAuditBackpressure if full.
// Under `audit_overflow: drop_warn`, drops the record, increments audit_dropped_events,
// and triggers an immediate AUDIT_GAP_DETECTED tombstone on the next available slot.
func (rb *RingBuffer) Enqueue(rec DecisionRecord) error {
	select {
	case <-rb.stopCh:
		return nil
	default:
	}
	if rec.DecisionID == "" {
		rec.DecisionID = NewDecisionID()
	}
	if rec.SpecVersion == "" {
		rec.SpecVersion = "ifc-001@v0.3"
	}
	if rec.TimestampMs == 0 {
		rec.TimestampMs = time.Now().UnixMilli()
	}
	if rec.TargetArgProvenance.Status == "" {
		rec.TargetArgProvenance.Status = "N/A"
	}
	if len(rec.OWASPASI) == 0 && rec.RuleID != "" {
		rec.OWASPASI = OWASPForRule(rec.RuleID)
	}

	select {
	case rb.ch <- rec:
		return nil
	default:
		if rb.overflow == config.AuditOverflowBlock {
			rb.metrics.IncAuditDropped()
			return ErrAuditBackpressure
		}
		rb.metrics.IncAuditDropped()
		now := time.Now().UnixMilli()
		rb.gapMu.Lock()
		if rb.gapDropped == 0 {
			rb.gapStartMs = now
		}
		rb.gapDropped++
		rb.gapEndMs = now
		rb.gapMu.Unlock()
		select {
		case rb.notifyGapCh <- struct{}{}:
		default:
		}
		return nil
	}
}

// Recent returns up to limit recent records (from SQLite if available, else RAM ring).
func (rb *RingBuffer) Recent(ctx context.Context, sessionID string, limit int) []DecisionRecord {
	return rb.RecentFiltered(ctx, sessionID, "", limit)
}

// RecentFiltered returns up to limit recent records optionally filtered by sessionID and agentID.
func (rb *RingBuffer) RecentFiltered(ctx context.Context, sessionID, agentID string, limit int) []DecisionRecord {
	if limit <= 0 {
		limit = 50
	}
	if rb.store != nil {
		if recs, err := rb.store.ListDecisionsFiltered(ctx, sessionID, agentID, limit); err == nil && len(recs) > 0 {
			return recs
		}
	}
	rb.recentMu.RLock()
	defer rb.recentMu.RUnlock()
	var out []DecisionRecord
	for i := len(rb.recent) - 1; i >= 0 && len(out) < limit; i-- {
		if sessionID != "" && rb.recent[i].SessionID != sessionID {
			continue
		}
		if agentID != "" && rb.recent[i].AgentID != agentID {
			continue
		}
		out = append(out, rb.recent[i])
	}
	return out
}

// Close flushes all queued records and any pending AUDIT_GAP_DETECTED tombstone, then stops.
func (rb *RingBuffer) Close() {
	rb.stopOnce.Do(func() {
		close(rb.stopCh)
		<-rb.doneCh
		rb.otelMu.RLock()
		exp := rb.otelExp
		rb.otelMu.RUnlock()
		if exp != nil {
			exp.Close()
		}
	})
}

func (rb *RingBuffer) drainLoop() {
	defer close(rb.doneCh)
	for {
		rb.flushPendingGap()
		select {
		case rec := <-rb.ch:
			rb.persist(rec)
		case <-rb.notifyGapCh:
			rb.flushPendingGap()
		case <-rb.stopCh:
			for {
				select {
				case rec := <-rb.ch:
					rb.persist(rec)
				default:
					rb.flushPendingGap()
					return
				}
			}
		}
	}
}

func (rb *RingBuffer) flushPendingGap() {
	rb.gapMu.Lock()
	dropped := rb.gapDropped
	startMs := rb.gapStartMs
	endMs := rb.gapEndMs
	rb.gapDropped = 0
	rb.gapStartMs = 0
	rb.gapEndMs = 0
	rb.gapMu.Unlock()

	if dropped == 0 {
		return
	}
	tombstone := DecisionRecord{
		DecisionID:          NewDecisionID(),
		SpecVersion:         "ifc-001@v0.3",
		SessionID:           "_system",
		TimestampMs:         time.Now().UnixMilli(),
		Action:              "AUDIT_GAP_DETECTED",
		RuleLayer:           "AUDIT_SYSTEM",
		RuleID:              "AUDIT_GAP_DETECTED",
		TargetArgProvenance: TargetArgProvenance{Status: "N/A"},
		AuditGap: &AuditGapInfo{
			DroppedEvents: dropped,
			WindowStartMs: startMs,
			WindowEndMs:   endMs,
		},
	}
	rb.persist(tombstone)
}

func (rb *RingBuffer) persist(rec DecisionRecord) {
	rb.recentMu.Lock()
	if len(rb.recent) >= rb.maxMem {
		rb.recent = rb.recent[1:]
	}
	rb.recent = append(rb.recent, rec)
	rb.recentMu.Unlock()

	if rb.store != nil {
		if err := rb.store.InsertDecision(context.Background(), rec); err != nil {
			rb.metrics.IncAuditDropped()
			if rec.RuleID != "AUDIT_GAP_DETECTED" {
				now := time.Now().UnixMilli()
				rb.gapMu.Lock()
				if rb.gapDropped == 0 {
					rb.gapStartMs = now
				}
				rb.gapDropped++
				rb.gapEndMs = now
				rb.gapMu.Unlock()
				select {
				case rb.notifyGapCh <- struct{}{}:
				default:
				}
			}
		}
	}
	rb.otelMu.RLock()
	exp := rb.otelExp
	rb.otelMu.RUnlock()
	if exp != nil {
		exp.Enqueue(rec)
	}
}
