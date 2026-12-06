package audit

import (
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

// Canonical 8 Layer-B block breakdown keys (RFC-001 v0.3 §6).
var canonicalRuleKeys = [8]string{
	"L0_RUG_PULL",
	"L0_DAY0_POISON",
	"L0_HANDLE_CAP",
	"L0_LETHAL_TRIFECTA",
	"L1_PRESET",
	"L2_CEL",
	"F04_UNMONITORED",
	"F05_OUTPUT_EXFIL",
}

// Metrics provides lock-free, 0-allocation, O(1)-memory hot-path telemetry
// exposed on GET /api/v1/metrics (RFC-001 v0.3 §6 & §8).
type Metrics struct {
	totalDecisions   atomic.Uint64
	autoAllowCount   atomic.Uint64
	approvalCount    atomic.Uint64
	denyCount        atomic.Uint64
	droppedEvents    atomic.Uint64
	blocksByRule     [8]atomic.Uint64
	latencyBuckets   [9]atomic.Uint64
	latencyCount     atomic.Uint64
}

// NewMetrics allocates a zeroed lock-free Metrics instance.
func NewMetrics() *Metrics {
	return &Metrics{}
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

// RecordAllow increments total & auto-allow counters (0 allocs).
func (m *Metrics) RecordAllow() {
	m.totalDecisions.Add(1)
	m.autoAllowCount.Add(1)
}

// RecordRequireApproval increments total & approval-friction counters (0 allocs).
func (m *Metrics) RecordRequireApproval() {
	m.totalDecisions.Add(1)
	m.approvalCount.Add(1)
}

// RecordDeny increments total, deny, and the matching canonical rule bucket (0 allocs).
func (m *Metrics) RecordDeny(ruleID string) {
	m.totalDecisions.Add(1)
	m.denyCount.Add(1)
	m.IncBlockRule(ruleID)
}

// IncBlockRule increments one of the 8 canonical Layer-B block counters (0 allocs).
func (m *Metrics) IncBlockRule(ruleID string) {
	switch ruleID {
	case "L0_RUG_PULL":
		m.blocksByRule[0].Add(1)
	case "L0_DAY0_POISON":
		m.blocksByRule[1].Add(1)
	case "L0_HANDLE_CAP":
		m.blocksByRule[2].Add(1)
	case "L0_LETHAL_TRIFECTA":
		m.blocksByRule[3].Add(1)
	case "L1_PRESET":
		m.blocksByRule[4].Add(1)
	case "L2_CEL":
		m.blocksByRule[5].Add(1)
	case "F04_UNMONITORED":
		m.blocksByRule[6].Add(1)
	case "F05_OUTPUT_EXFIL":
		m.blocksByRule[7].Add(1)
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

// MetricsSnapshot is the JSON payload served by GET /api/v1/metrics.
type MetricsSnapshot struct {
	TotalDecisions       uint64            `json:"total_decisions"`
	AutoAllowCount       uint64            `json:"auto_allow_count"`
	ApprovalCount        uint64            `json:"approval_required_count"`
	DenyCount            uint64            `json:"deny_count"`
	AutoAllowRate        float64           `json:"auto_allow_rate"`
	ApprovalFrictionRate float64           `json:"approval_friction_rate"`
	BlocksByRule         map[string]uint64 `json:"blocks_by_rule"`
	LatencyHistogramMs   LatencySnapshot   `json:"latency_histogram_ms"`
	AuditDroppedEvents   uint64            `json:"audit_dropped_events"`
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
