package audit

import (
	"sync"
	"sync/atomic"
	"time"
)

// Fixed latency histogram upper bounds in microseconds (RFC-001 v0.3 §6):
// ≤50µs, 100µs, 250µs, 500µs, 1ms, 2ms, 5ms, 10ms, >10ms.
var latencyBucketBoundsUs = [9]int64{
	50, 100, 250, 500, 1000, 2000, 5000, 10000, -1,
}

var latencyBucketLabels = [9]string{
	"le_0.05ms", "le_0.1ms", "le_0.25ms", "le_0.5ms",
	"le_1ms", "le_2ms", "le_5ms", "le_10ms", "gt_10ms",
}

// Canonical Layer-B + v0.2/v0.5 Agent/Budget/Kill/Flow/Header/Malformed block breakdown keys.
var canonicalRuleKeys = [14]string{
	"L0_RUG_PULL",
	"L0_DAY0_POISON",
	"L0_HANDLE_CAP",
	"L0_LETHAL_TRIFECTA",
	"L0_AGENT_SCOPE",
	"L0_CALL_BUDGET",
	"L0_SESSION_KILLED",
	"L0_FLOW_TRANSITION",
	"L1_PRESET",
	"L2_CEL",
	"F04_UNMONITORED",
	"F05_OUTPUT_EXFIL",
	"MCP_HEADER_MISMATCH",
	"L0_MALFORMED_ARGS",
}

type agentAtomicCounters struct {
	total    atomic.Uint64
	allow    atomic.Uint64
	approval atomic.Uint64
	deny     atomic.Uint64
	blocks   [14]atomic.Uint64
}

// Metrics provides lock-free, 0-allocation, O(1)-memory global hot-path telemetry
// plus per-agent breakdown exposed on GET /api/v1/metrics.
type Metrics struct {
	totalDecisions atomic.Uint64
	autoAllowCount atomic.Uint64
	approvalCount  atomic.Uint64
	denyCount      atomic.Uint64
	droppedEvents  atomic.Uint64
	blocksByRule   [14]atomic.Uint64
	latencyBuckets [9]atomic.Uint64
	latencyCount   atomic.Uint64

	agentMu sync.RWMutex
	agents  map[string]*agentAtomicCounters
}

// NewMetrics allocates a zeroed Metrics instance.
func NewMetrics() *Metrics {
	return &Metrics{
		agents: make(map[string]*agentAtomicCounters),
	}
}

// ObserveLatency records a hot-path duration with 0 heap allocations.
func (m *Metrics) ObserveLatency(d time.Duration) {
	us := d.Microseconds()
	idx := 8
	for i := 0; i < 8; i++ {
		if us <= latencyBucketBoundsUs[i] {
			idx = i
			break
		}
	}
	m.latencyBuckets[idx].Add(1)
	m.latencyCount.Add(1)
}

const maxTrackedAgents = 256

func (m *Metrics) getOrCreateAgent(agentID string) *agentAtomicCounters {
	if agentID == "" {
		return nil
	}
	m.agentMu.RLock()
	ac, ok := m.agents[agentID]
	m.agentMu.RUnlock()
	if ok {
		return ac
	}
	m.agentMu.Lock()
	defer m.agentMu.Unlock()
	if m.agents == nil {
		m.agents = make(map[string]*agentAtomicCounters)
	}
	if ac, ok = m.agents[agentID]; ok {
		return ac
	}
	key := agentID
	if len(m.agents) >= maxTrackedAgents {
		key = "_other"
		if ac, ok = m.agents[key]; ok {
			return ac
		}
	}
	ac = &agentAtomicCounters{}
	m.agents[key] = ac
	return ac
}

// RecordAllow increments total & auto-allow counters (0 allocs).
func (m *Metrics) RecordAllow() {
	m.totalDecisions.Add(1)
	m.autoAllowCount.Add(1)
}

// RecordAllowForAgent increments both global and per-agent allow counters.
func (m *Metrics) RecordAllowForAgent(agentID string) {
	m.RecordAllow()
	if ac := m.getOrCreateAgent(agentID); ac != nil {
		ac.total.Add(1)
		ac.allow.Add(1)
	}
}

// RecordRequireApproval increments total & approval-friction counters (0 allocs).
func (m *Metrics) RecordRequireApproval() {
	m.totalDecisions.Add(1)
	m.approvalCount.Add(1)
}

// RecordRequireApprovalForAgent increments both global and per-agent approval counters.
func (m *Metrics) RecordRequireApprovalForAgent(agentID string) {
	m.RecordRequireApproval()
	if ac := m.getOrCreateAgent(agentID); ac != nil {
		ac.total.Add(1)
		ac.approval.Add(1)
	}
}

// RecordDeny increments total, deny, and the matching canonical rule bucket (0 allocs).
func (m *Metrics) RecordDeny(ruleID string) {
	m.totalDecisions.Add(1)
	m.denyCount.Add(1)
	m.IncBlockRule(ruleID)
}

// RecordDenyForAgent increments both global and per-agent deny/rule counters.
func (m *Metrics) RecordDenyForAgent(agentID, ruleID string) {
	m.RecordDeny(ruleID)
	if ac := m.getOrCreateAgent(agentID); ac != nil {
		ac.total.Add(1)
		ac.deny.Add(1)
		if idx := ruleKeyIndex(ruleID); idx >= 0 {
			ac.blocks[idx].Add(1)
		}
	}
}

func ruleKeyIndex(ruleID string) int {
	switch ruleID {
	case "L0_RUG_PULL":
		return 0
	case "L0_DAY0_POISON":
		return 1
	case "L0_HANDLE_CAP":
		return 2
	case "L0_LETHAL_TRIFECTA":
		return 3
	case "L0_AGENT_SCOPE":
		return 4
	case "L0_CALL_BUDGET":
		return 5
	case "L0_SESSION_KILLED":
		return 6
	case "L0_FLOW_TRANSITION":
		return 7
	case "L1_PRESET":
		return 8
	case "L2_CEL":
		return 9
	case "F04_UNMONITORED":
		return 10
	case "F05_OUTPUT_EXFIL":
		return 11
	case "MCP_HEADER_MISMATCH":
		return 12
	case "L0_MALFORMED_ARGS":
		return 13
	default:
		return -1
	}
}

// IncBlockRule increments one of the canonical Layer-B/v0.2 block counters (0 allocs).
func (m *Metrics) IncBlockRule(ruleID string) {
	if idx := ruleKeyIndex(ruleID); idx >= 0 {
		m.blocksByRule[idx].Add(1)
	}
}

// IncAuditDropped increments the F12 dropped-event counter (0 allocs).
func (m *Metrics) IncAuditDropped() {
	m.droppedEvents.Add(1)
}

// AuditDroppedEvents returns total dropped audit events.
func (m *Metrics) AuditDroppedEvents() uint64 {
	return m.droppedEvents.Load()
}

// AgentMetricsSnapshot holds per-agent decision counters.
type AgentMetricsSnapshot struct {
	TotalDecisions uint64            `json:"total_decisions"`
	AutoAllowCount uint64            `json:"auto_allow_count"`
	ApprovalCount  uint64            `json:"approval_required_count"`
	DenyCount      uint64            `json:"deny_count"`
	BlocksByRule   map[string]uint64 `json:"blocks_by_rule"`
}

// MetricsSnapshot is the JSON payload served by GET /api/v1/metrics.
type MetricsSnapshot struct {
	TotalDecisions       uint64                          `json:"total_decisions"`
	AutoAllowCount       uint64                          `json:"auto_allow_count"`
	ApprovalCount        uint64                          `json:"approval_required_count"`
	DenyCount            uint64                          `json:"deny_count"`
	AutoAllowRate        float64                         `json:"auto_allow_rate"`
	ApprovalFrictionRate float64                         `json:"approval_friction_rate"`
	BlocksByRule         map[string]uint64               `json:"blocks_by_rule"`
	LatencyHistogramMs   LatencySnapshot                 `json:"latency_histogram_ms"`
	AuditDroppedEvents   uint64                          `json:"audit_dropped_events"`
	ByAgent              map[string]AgentMetricsSnapshot `json:"by_agent,omitempty"`
}

// LatencySnapshot reports fixed-bucket counts and p50/p95/p99 estimates in milliseconds.
type LatencySnapshot struct {
	Count   uint64            `json:"count"`
	P50Ms   float64           `json:"p50"`
	P95Ms   float64           `json:"p95"`
	P99Ms   float64           `json:"p99"`
	Buckets map[string]uint64 `json:"buckets"`
}

// Snapshot computes a consistent read-only JSON snapshot for GET /api/v1/metrics.
func (m *Metrics) Snapshot() MetricsSnapshot {
	total := m.totalDecisions.Load()
	allow := m.autoAllowCount.Load()
	apprv := m.approvalCount.Load()
	deny := m.denyCount.Load()

	var allowRate, frictionRate float64
	if total > 0 {
		allowRate = float64(allow) / float64(total)
		frictionRate = float64(apprv) / float64(total)
	}

	blocks := make(map[string]uint64, len(canonicalRuleKeys))
	for i, k := range canonicalRuleKeys {
		blocks[k] = m.blocksByRule[i].Load()
	}

	var bCounts [9]uint64
	buckets := make(map[string]uint64, 9)
	var latTotal uint64
	for i := 0; i < 9; i++ {
		c := m.latencyBuckets[i].Load()
		bCounts[i] = c
		buckets[latencyBucketLabels[i]] = c
		latTotal += c
	}

	m.agentMu.RLock()
	var byAgent map[string]AgentMetricsSnapshot
	if len(m.agents) > 0 {
		byAgent = make(map[string]AgentMetricsSnapshot, len(m.agents))
		for id, ac := range m.agents {
			ab := make(map[string]uint64, len(canonicalRuleKeys))
			for i, k := range canonicalRuleKeys {
				ab[k] = ac.blocks[i].Load()
			}
			byAgent[id] = AgentMetricsSnapshot{
				TotalDecisions: ac.total.Load(),
				AutoAllowCount: ac.allow.Load(),
				ApprovalCount:  ac.approval.Load(),
				DenyCount:      ac.deny.Load(),
				BlocksByRule:   ab,
			}
		}
	}
	m.agentMu.RUnlock()

	return MetricsSnapshot{
		TotalDecisions:       total,
		AutoAllowCount:       allow,
		ApprovalCount:        apprv,
		DenyCount:            deny,
		AutoAllowRate:        allowRate,
		ApprovalFrictionRate: frictionRate,
		BlocksByRule:         blocks,
		LatencyHistogramMs: LatencySnapshot{
			Count:   latTotal,
			P50Ms:   bucketQuantileMs(bCounts, latTotal, 0.50),
			P95Ms:   bucketQuantileMs(bCounts, latTotal, 0.95),
			P99Ms:   bucketQuantileMs(bCounts, latTotal, 0.99),
			Buckets: buckets,
		},
		AuditDroppedEvents: m.droppedEvents.Load(),
		ByAgent:            byAgent,
	}
}

func bucketQuantileMs(counts [9]uint64, total uint64, q float64) float64 {
	if total == 0 {
		return 0
	}
	target := uint64(float64(total)*q + 0.999999)
	if target == 0 {
		target = 1
	}
	var cum uint64
	for i := 0; i < 9; i++ {
		cum += counts[i]
		if cum >= target {
			if latencyBucketBoundsUs[i] < 0 {
				return 10.0 // >10ms overflow bucket lower bound
			}
			return float64(latencyBucketBoundsUs[i]) / 1000.0
		}
	}
	return 10.0
}
