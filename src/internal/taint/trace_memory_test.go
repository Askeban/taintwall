package taint

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/config"
)

// TestR7_PromotedCoarsePreservesLongerLifetimes verifies RFC-006 R7:
// promoting an unpersisted memory key on capacity eviction never shortens either
// the evicted key's lifetime or an existing coarse entry's lifetime for any reader TTL.
func TestR7_PromotedCoarsePreservesLongerLifetimes(t *testing.T) {
	now := time.Now().UnixMilli()
	oneHourMs := time.Hour.Milliseconds()

	// Case A: Evicted key has positive 1h writer TTL; existing coarse is empty; reader has 50ms TTL.
	t.Run("EvictedPositiveTTLNotShortenedByShortReaderTTL", func(t *testing.T) {
		d := NewDAG(time.Hour, time.Second, nil)
		d.mu.Lock()
		d.memoryKeyTaint = make(map[string]memoryTaintEntry, maxMemoryKeyEntries)
		// Oldest entry (will be evicted) has 1h absolute expiry.
		d.memoryKeyTaint["corp:ns_a\x00k_oldest"] = makeMemEntry(StateTainted, now-5000, now+oneHourMs, false)
		for i := 1; i < maxMemoryKeyEntries; i++ {
			d.memoryKeyTaint[fmt.Sprintf("corp:ns_other\x00k_%d", i)] = makeMemEntry(StateTainted, now-1000+int64(i), now+oneHourMs, false)
		}
		d.ensureMemoryKeyCapacityLocked(now)
		promoted, ok := d.memoryEntries["corp:ns_a"]
		d.mu.Unlock()

		if !ok {
			t.Fatalf("expected evicted unpersisted key to promote to coarse namespace corp:ns_a")
		}
		// 100ms after promotion with a 50ms reader TTL -> MUST still be tainted (1h absolute expiry preserved).
		if memEntryExpired(promoted, now+100, 50*time.Millisecond) {
			t.Fatalf("R7 regression: promoted 1h key prematurely expired under 50ms reader TTL: %+v", promoted)
		}
		// After 1h absolute expiry -> expires cleanly.
		if !memEntryExpired(promoted, now+oneHourMs+1, 50*time.Millisecond) {
			t.Fatalf("expected promoted 1h key to expire after 1h: %+v", promoted)
		}
	})

	// Case B: Existing coarse has positive 1h expiry; evicted key has no writer TTL (expiresAtMs=0).
	t.Run("ExistingCoarsePositiveTTLPreservedWhenZeroTTLKeyPromoted", func(t *testing.T) {
		d := NewDAG(time.Hour, time.Second, nil)
		d.mu.Lock()
		d.memoryEntries = map[string]memoryTaintEntry{
			"corp:ns_b": makeMemEntry(StateSensitive, now, now+oneHourMs, false),
		}
		d.memoryKeyTaint = make(map[string]memoryTaintEntry, maxMemoryKeyEntries)
		d.memoryKeyTaint["corp:ns_b\x00k_zero"] = makeMemEntry(StateTainted, now-2000, 0, false)
		for i := 1; i < maxMemoryKeyEntries; i++ {
			d.memoryKeyTaint[fmt.Sprintf("corp:ns_other\x00k_%d", i)] = makeMemEntry(StateTainted, now+int64(i), now+oneHourMs, false)
		}
		d.ensureMemoryKeyCapacityLocked(now)
		promoted := d.memoryEntries["corp:ns_b"]
		d.mu.Unlock()

		if promoted.state != StateTaintedSensitive {
			t.Fatalf("expected promoted state Tainted+Sensitive, got %v", promoted.state)
		}
		// At now+10m with 1m reader TTL: existing coarse's 1h absolute expiry MUST keep it alive!
		if memEntryExpired(promoted, now+10*time.Minute.Milliseconds(), time.Minute) {
			t.Fatalf("R7 regression: existing coarse 1h expiry shortened by zero-TTL promotion: %+v", promoted)
		}
		// At now+2h with readerTTL=0: zero-TTL evicted key has no expiry -> MUST still be alive!
		if memEntryExpired(promoted, now+2*oneHourMs, 0) {
			t.Fatalf("R7 regression: zero-TTL evicted key lost unbounded lifetime for readerTTL=0: %+v", promoted)
		}
		// At now+2h with 1m reader TTL: both 1h expiry and (now-2s)+1m anchor passed -> expires!
		if !memEntryExpired(promoted, now+2*oneHourMs, time.Minute) {
			t.Fatalf("expected promoted entry to expire after both 1h and readerTTL elapsed: %+v", promoted)
		}
	})

	// Case C: Existing coarse has no writer TTL (anchor at now-2s); evicted key has short 5s positive expiry.
	t.Run("ExistingCoarseZeroTTLAnchorPreserved", func(t *testing.T) {
		d := NewDAG(time.Hour, time.Second, nil)
		d.mu.Lock()
		d.memoryEntries = map[string]memoryTaintEntry{
			"corp:ns_c": makeMemEntry(StateTainted, now-2000, 0, false),
		}
		d.memoryKeyTaint = make(map[string]memoryTaintEntry, maxMemoryKeyEntries)
		d.memoryKeyTaint["corp:ns_c\x00k_short"] = makeMemEntry(StateSensitive, now-1000, now+5000, false)
		for i := 1; i < maxMemoryKeyEntries; i++ {
			d.memoryKeyTaint[fmt.Sprintf("corp:ns_other\x00k_%d", i)] = makeMemEntry(StateTainted, now+int64(i), now+oneHourMs, false)
		}
		d.ensureMemoryKeyCapacityLocked(now)
		promoted := d.memoryEntries["corp:ns_c"]
		d.mu.Unlock()

		// At now+10s with 1m reader TTL: zero-TTL anchor (now-2s)+1m still alive.
		if memEntryExpired(promoted, now+10000, time.Minute) {
			t.Fatalf("R7 regression: existing zero-TTL coarse entry expired early: %+v", promoted)
		}
		// At now+2m with 1m reader TTL: both 5s positive expiry and (now-2s)+1m anchor passed -> expires!
		if !memEntryExpired(promoted, now+2*time.Minute.Milliseconds(), time.Minute) {
			t.Fatalf("expected promoted entry to expire after both lifetimes elapsed: %+v", promoted)
		}
	})
}

// gateMemPersister orchestrates deterministic same-millisecond concurrent saves for R8.
type gateMemPersister struct {
	mu          sync.Mutex
	keyCalls    int
	coarseCalls int
	firstInSave chan struct{}
	releaseA    chan struct{}
}

func (g *gateMemPersister) LoadSessionState(context.Context, string) (string, uint8, bool, error) {
	return "", 0, false, nil
}
func (g *gateMemPersister) SaveSessionState(context.Context, string, string, uint8) error { return nil }
func (g *gateMemPersister) LoadMemoryTaint(context.Context, string, string) (uint8, bool, error) {
	return 0, false, nil
}
func (g *gateMemPersister) SaveMemoryTaint(context.Context, string, string, uint8) error { return nil }
func (g *gateMemPersister) LoadMemoryTaintWithMeta(context.Context, string, string) (PersistedMemoryTaint, bool, error) {
	return PersistedMemoryTaint{}, false, nil
}
func (g *gateMemPersister) SaveMemoryTaintWithTTL(ctx context.Context, server, namespace string, entry PersistedMemoryTaint) error {
	g.mu.Lock()
	g.coarseCalls++
	call := g.coarseCalls
	g.mu.Unlock()
	if call == 1 {
		close(g.firstInSave)
		<-g.releaseA
		return nil // older write A succeeds AFTER B fails
	}
	return errors.New("simulated DB failure for newer coarse write B")
}
func (g *gateMemPersister) LoadMemoryKeyTaint(context.Context, string, string, string) (PersistedMemoryTaint, bool, error) {
	return PersistedMemoryTaint{}, false, nil
}
func (g *gateMemPersister) LoadMemoryAnyKeyTaint(context.Context, string, string, int64, int64) (uint8, error) {
	return 0, nil
}
func (g *gateMemPersister) SaveMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string, entry PersistedMemoryTaint) error {
	g.mu.Lock()
	g.keyCalls++
	call := g.keyCalls
	g.mu.Unlock()
	if call == 1 {
		close(g.firstInSave)
		<-g.releaseA
		return nil // older write A succeeds AFTER B fails
	}
	return errors.New("simulated DB failure for newer key write B")
}

// TestR8_SameMillisecondConcurrentSavesUsePerWriteGeneration verifies RFC-006 R8:
// an older save completing in the same millisecond as a newer failing write MUST NOT
// mark the newer entry as persisted (both key-scoped and coarse writes).
func TestR8_SameMillisecondConcurrentSavesUsePerWriteGeneration(t *testing.T) {
	ctx := context.Background()
	sameNowMs := time.Now().UnixMilli()
	expMs := sameNowMs + time.Hour.Milliseconds()

	t.Run("KeyedWrite", func(t *testing.T) {
		gp := &gateMemPersister{
			firstInSave: make(chan struct{}),
			releaseA:    make(chan struct{}),
		}
		d := NewDAG(time.Hour, time.Second, gp)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.recordKeyMemoryWrite(ctx, "corp", "ns_r8", "k1", StateTainted, sameNowMs, expMs)
		}()
		<-gp.firstInSave

		// Write B installs stronger StateTaintedSecret with the EXACT SAME sameNowMs and its DB save FAILS.
		d.recordKeyMemoryWrite(ctx, "corp", "ns_r8", "k1", StateTaintedSecret, sameNowMs, expMs)

		// Now let older Write A's DB save succeed.
		close(gp.releaseA)
		wg.Wait()

		d.mu.RLock()
		ent := d.memoryKeyTaint["corp:ns_r8\x00k1"]
		d.mu.RUnlock()
		if ent.state != StateTaintedSecret {
			t.Fatalf("expected state Tainted+Secret, got %v", ent.state)
		}
		if ent.persisted {
			t.Fatalf("R8 regression: older same-ms save marked newer unsaved key entry as persisted!")
		}
	})

	t.Run("CoarseWrite", func(t *testing.T) {
		gp := &gateMemPersister{
			firstInSave: make(chan struct{}),
			releaseA:    make(chan struct{}),
		}
		d := NewDAG(time.Hour, time.Second, gp)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.recordCoarseMemoryWrite(ctx, "corp", "ns_r8c", StateTainted, sameNowMs, expMs)
		}()
		<-gp.firstInSave

		d.recordCoarseMemoryWrite(ctx, "corp", "ns_r8c", StateTaintedSecret, sameNowMs, expMs)
		close(gp.releaseA)
		wg.Wait()

		d.mu.RLock()
		ent := d.memoryEntries["corp:ns_r8c"]
		d.mu.RUnlock()
		if ent.state != StateTaintedSecret {
			t.Fatalf("expected state Tainted+Secret, got %v", ent.state)
		}
		if ent.persisted {
			t.Fatalf("R8 regression: older same-ms save marked newer unsaved coarse entry as persisted!")
		}
	})
}

type toggleFailTracePersister struct {
	mu       sync.Mutex
	failLoad bool
	failSave bool
	traces   map[string]PersistedTraceState
}

func (p *toggleFailTracePersister) LoadSessionState(context.Context, string) (string, uint8, bool, error) {
	return "", 0, false, nil
}
func (p *toggleFailTracePersister) SaveSessionState(context.Context, string, string, uint8) error {
	return nil
}
func (p *toggleFailTracePersister) LoadMemoryTaint(context.Context, string, string) (uint8, bool, error) {
	return 0, false, nil
}
func (p *toggleFailTracePersister) SaveMemoryTaint(context.Context, string, string, uint8) error {
	return nil
}
func (p *toggleFailTracePersister) LoadTraceState(ctx context.Context, traceID string) (PersistedTraceState, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failLoad {
		return PersistedTraceState{}, false, errors.New("injected LoadTraceState failure")
	}
	st, ok := p.traces[traceID]
	return st, ok, nil
}
func (p *toggleFailTracePersister) SaveTraceState(ctx context.Context, st PersistedTraceState) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failSave {
		return errors.New("injected SaveTraceState failure")
	}
	if p.traces == nil {
		p.traces = make(map[string]PersistedTraceState)
	}
	// Merge monotonically with existing durable row (matching SQLite SaveTraceState behavior).
	if cur, ok := p.traces[st.TraceID]; ok {
		st.StateMask |= cur.StateMask
		st.AnyEnforce = st.AnyEnforce || cur.AnyEnforce
		for _, sid := range cur.SessionIDs {
			st.SessionIDs = appendUniqueUnbounded(st.SessionIDs, sid)
		}
		for _, aid := range cur.AgentIDs {
			st.AgentIDs = appendUniqueUnbounded(st.AgentIDs, aid)
		}
		if st.SessionStates == nil && len(cur.SessionStates) > 0 {
			st.SessionStates = make(map[string]uint8, len(cur.SessionStates))
		}
		for sid, mask := range cur.SessionStates {
			st.SessionStates[sid] |= mask
		}
	}
	p.traces[st.TraceID] = st
	return nil
}

// TestR9_UnownedAggregateTraceBitsPreservedForFreshPeer verifies RFC-006 R9:
// after trace eviction + LoadTraceState error + JoinState(StateTainted), unowned
// fail-closed bits in tr.state (StateTaintedSecret) are still propagated to a fresh peer,
// while single-session self-only traces remain unaffected.
func TestR9_UnownedAggregateTraceBitsPreservedForFreshPeer(t *testing.T) {
	ctx := context.Background()
	tp := &toggleFailTracePersister{}
	d := NewDAG(time.Hour, time.Second, tp)

	traceID := "00-11112222333344445555666677778888-0123456789abcdef-01"
	sessA, _, err := d.GetOrCreateSession(ctx, "sess-r9-alpha", "", "agent-a", config.PresetMedium)
	if err != nil {
		t.Fatalf("GetOrCreateSession A: %v", err)
	}
	if err := d.CorrelateSessionWithTrace(ctx, sessA, traceID, false, time.Minute); err != nil {
		t.Fatalf("Correlate A: %v", err)
	}

	// Evict trace from RAM, inject LoadTraceState failure, then call JoinState(StateTainted) on A.
	d.mu.Lock()
	delete(d.traceStates, traceID)
	d.mu.Unlock()
	tp.mu.Lock()
	tp.failLoad = true
	tp.mu.Unlock()

	d.JoinState(ctx, sessA, StateTainted, "mcp_tool", "corp", "read_ticket", "")

	// Restore storage and correlate fresh peer Session B onto the same trace.
	tp.mu.Lock()
	tp.failLoad = false
	tp.mu.Unlock()

	sessB, _, err := d.GetOrCreateSession(ctx, "sess-r9-beta1", "", "agent-b", config.PresetMedium)
	if err != nil {
		t.Fatalf("GetOrCreateSession B: %v", err)
	}
	if err := d.CorrelateSessionWithTrace(ctx, sessB, traceID, false, time.Minute); err != nil {
		t.Fatalf("Correlate B: %v", err)
	}
	if got := sessB.State(); got != StateTaintedSecret {
		t.Fatalf("R9 regression: fresh peer missed unowned aggregate trace bits: got %v, want %v", got, StateTaintedSecret)
	}

	// Control: single session with fully attributed self-only taint does NOT self-import peerState.
	traceSolo := "00-22223333444455556666777788889999-0123456789abcdef-01"
	sessSolo, _, _ := d.GetOrCreateSession(ctx, "sess-r9-solo1", "", "agent-solo", config.PresetMedium)
	_ = d.CorrelateSessionWithTrace(ctx, sessSolo, traceSolo, false, time.Minute)
	d.JoinState(ctx, sessSolo, StateTainted, "mcp_tool", "corp", "read_ticket", "")
	if err := d.CorrelateSessionWithTrace(ctx, sessSolo, traceSolo, false, time.Minute); err != nil {
		t.Fatalf("Correlate solo turn 2: %v", err)
	}
	for _, src := range sessSolo.TaintSources() {
		if src == "__trace__" {
			t.Fatalf("control regression: single-session self-only trace falsely imported __trace__")
		}
	}
}

type coldCoarsePersister struct {
	mu       sync.Mutex
	failLoad bool
	coarse   map[string]PersistedMemoryTaint
}

func (c *coldCoarsePersister) LoadSessionState(context.Context, string) (string, uint8, bool, error) {
	return "", 0, false, nil
}
func (c *coldCoarsePersister) SaveSessionState(context.Context, string, string, uint8) error {
	return nil
}
func (c *coldCoarsePersister) LoadMemoryTaint(context.Context, string, string) (uint8, bool, error) {
	return 0, false, nil
}
func (c *coldCoarsePersister) SaveMemoryTaint(context.Context, string, string, uint8) error {
	return nil
}
func (c *coldCoarsePersister) LoadMemoryTaintWithMeta(ctx context.Context, server, namespace string) (PersistedMemoryTaint, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failLoad {
		return PersistedMemoryTaint{}, false, errors.New("injected coarse load failure")
	}
	v, ok := c.coarse[server+":"+namespace]
	return v, ok, nil
}
func (c *coldCoarsePersister) SaveMemoryTaintWithTTL(context.Context, string, string, PersistedMemoryTaint) error {
	return errors.New("simulated save failure")
}
func (c *coldCoarsePersister) LoadMemoryKeyTaint(context.Context, string, string, string) (PersistedMemoryTaint, bool, error) {
	return PersistedMemoryTaint{}, false, nil
}
func (c *coldCoarsePersister) LoadMemoryAnyKeyTaint(context.Context, string, string, int64, int64) (uint8, error) {
	return 0, nil
}
func (c *coldCoarsePersister) SaveMemoryKeyTaint(context.Context, string, string, string, PersistedMemoryTaint) error {
	return errors.New("simulated key save failure")
}

// TestF3_PromotedUnpersistedKeyPreservesColdCoarseTaint verifies Round-3 Finding #3 (CWE-636):
// promoting an unpersisted key (StateTainted) into an empty RAM coarse cache MUST merge any
// stronger cold durable coarse state (StateTaintedSecret), fail closed on load error, and keep
// the promoted state when no durable coarse row exists.
func TestF3_PromotedUnpersistedKeyPreservesColdCoarseTaint(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UnixMilli()
	oneHourMs := time.Hour.Milliseconds()

	t.Run("MergesStrongerColdCoarseState", func(t *testing.T) {
		cp := &coldCoarsePersister{
			coarse: map[string]PersistedMemoryTaint{
				"corp:ns_cold": {
					StateMask:        uint8(StateTaintedSecret),
					UpdatedAtMs:      now - 1000,
					ExpiresAtMs:      now + oneHourMs,
					NoWriterTTL:      false,
					NoWriterAnchorMs: 0,
				},
			},
		}
		d := NewDAG(time.Hour, time.Second, cp)
		d.mu.Lock()
		d.memoryKeyTaint = make(map[string]memoryTaintEntry, maxMemoryKeyEntries)
		d.memoryKeyTaint["corp:ns_cold\x00k_old"] = makeMemEntry(StateTainted, now-5000, now+oneHourMs, false)
		for i := 1; i < maxMemoryKeyEntries; i++ {
			d.memoryKeyTaint[fmt.Sprintf("corp:ns_other\x00k_%d", i)] = makeMemEntry(StateTainted, now+int64(i), now+oneHourMs, false)
		}
		d.ensureMemoryKeyCapacityLocked(now)
		promoted := d.memoryEntries["corp:ns_cold"]
		d.mu.Unlock()

		if !promoted.needsColdMerge {
			t.Fatalf("expected promoted coarse entry to set needsColdMerge=true when cold store exists")
		}
		got := d.loadCoarseMemoryState(ctx, "corp", "ns_cold", now+100, time.Minute)
		if got != StateTaintedSecret {
			t.Fatalf("F3 regression: promoted key masked cold coarse StateTaintedSecret, got %v", got)
		}
	})

	t.Run("FailsClosedOnColdLoadErrorAndRetainsMarker", func(t *testing.T) {
		cp := &coldCoarsePersister{failLoad: true}
		d := NewDAG(time.Hour, time.Second, cp)
		d.mu.Lock()
		d.memoryKeyTaint = make(map[string]memoryTaintEntry, maxMemoryKeyEntries)
		d.memoryKeyTaint["corp:ns_err\x00k_old"] = makeMemEntry(StateTainted, now-5000, now+oneHourMs, false)
		for i := 1; i < maxMemoryKeyEntries; i++ {
			d.memoryKeyTaint[fmt.Sprintf("corp:ns_other\x00k_%d", i)] = makeMemEntry(StateTainted, now+int64(i), now+oneHourMs, false)
		}
		d.ensureMemoryKeyCapacityLocked(now)
		d.mu.Unlock()

		got := d.loadCoarseMemoryState(ctx, "corp", "ns_err", now+100, time.Minute)
		if got != StateTaintedSecret {
			t.Fatalf("F3 regression: DB error on cold merge must fail closed to StateTaintedSecret, got %v", got)
		}
		d.mu.RLock()
		stillNeeds := d.memoryEntries["corp:ns_err"].needsColdMerge
		d.mu.RUnlock()
		if !stillNeeds {
			t.Fatalf("expected needsColdMerge to remain true after DB load error")
		}
	})

	t.Run("PreservesPromotedStateWhenColdStoreHasNoRow", func(t *testing.T) {
		cp := &coldCoarsePersister{}
		d := NewDAG(time.Hour, time.Second, cp)
		d.mu.Lock()
		d.memoryKeyTaint = make(map[string]memoryTaintEntry, maxMemoryKeyEntries)
		d.memoryKeyTaint["corp:ns_empty\x00k_old"] = makeMemEntry(StateTainted, now-5000, now+oneHourMs, false)
		for i := 1; i < maxMemoryKeyEntries; i++ {
			d.memoryKeyTaint[fmt.Sprintf("corp:ns_other\x00k_%d", i)] = makeMemEntry(StateTainted, now+int64(i), now+oneHourMs, false)
		}
		d.ensureMemoryKeyCapacityLocked(now)
		d.mu.Unlock()

		got := d.loadCoarseMemoryState(ctx, "corp", "ns_empty", now+100, time.Minute)
		if got != StateTainted {
			t.Fatalf("F3 regression: promoted key state lost when cold store had no coarse row, got %v", got)
		}
	})
}

// TestM1_UpdatingExistingKeyAtCapacityDoesNotEvictOrPromote verifies Round-4 M1:
// updating an already-present key when memoryKeyTaint is at maxMemoryKeyEntries
// neither evicts another key nor triggers spurious coarse namespace promotion.
func TestM1_UpdatingExistingKeyAtCapacityDoesNotEvictOrPromote(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UnixMilli()
	exp := now + time.Hour.Milliseconds()

	d := NewDAG(time.Hour, time.Second, nil)
	d.mu.Lock()
	d.memoryKeyTaint = make(map[string]memoryTaintEntry, maxMemoryKeyEntries)
	d.memoryKeyTaint["corp:ns_upd\x00k_existing"] = makeMemEntry(StateTainted, now-5000, exp, false)
	for i := 1; i < maxMemoryKeyEntries; i++ {
		d.memoryKeyTaint[fmt.Sprintf("corp:ns_other\x00k_%d", i)] = makeMemEntry(StateTainted, now-4000+int64(i), exp, false)
	}
	d.mu.Unlock()

	d.recordKeyMemoryWrite(ctx, "corp", "ns_upd", "k_existing", StateSensitive, now, exp)

	d.mu.RLock()
	keyCount := len(d.memoryKeyTaint)
	coarseCount := len(d.memoryEntries)
	ent := d.memoryKeyTaint["corp:ns_upd\x00k_existing"]
	d.mu.RUnlock()

	if keyCount != maxMemoryKeyEntries {
		t.Fatalf("M1 regression: updating existing key at capacity changed len from %d to %d", maxMemoryKeyEntries, keyCount)
	}
	if coarseCount != 0 {
		t.Fatalf("M1 regression: updating existing key at capacity spuriously promoted %d coarse entries", coarseCount)
	}
	if ent.state != StateTaintedSensitive {
		t.Fatalf("expected updated key state Tainted+Sensitive, got %v", ent.state)
	}
}

// TestM2_Major_FailedTraceLoadMarksIncompleteAndReloadsDurableParticipants verifies Round-4 M2 (CWE-636):
// when LoadTraceState fails during JoinState/publishTraceUpdate, the synthetic RAM record MUST carry
// needsColdMerge=true so LookupTraceParticipants fails closed while DB is down and recovers full
// durable membership (including revoked peers) once DB recovers.
func TestM2_Major_FailedTraceLoadMarksIncompleteAndReloadsDurableParticipants(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UnixMilli()
	tp := &toggleFailTracePersister{
		traces: map[string]PersistedTraceState{
			"trace-m2-001": {
				TraceID:          "trace-m2-001",
				StateMask:        uint8(StateTainted),
				MinPrincipalTier: "customer",
				SessionIDs:       []string{"sess-active", "sess-revoked"},
				AgentIDs:         []string{"ag-active", "ag-revoked"},
				UpdatedAtMs:      now - 1000,
				ExpiresAtMs:      now + time.Hour.Milliseconds(),
			},
		},
	}
	d := NewDAG(time.Hour, time.Second, tp)

	// Bind sess-active to trace-m2-001, then evict trace from RAM and inject DB load failure.
	sessActive, _, err := d.GetOrCreateSession(ctx, "sess-active", "", "ag-active", config.PresetMedium)
	if err != nil {
		t.Fatalf("GetOrCreateSession: %v", err)
	}
	if err := d.CorrelateSessionWithTrace(ctx, sessActive, "trace-m2-001", false, time.Hour); err != nil {
		t.Fatalf("Correlate: %v", err)
	}
	d.mu.Lock()
	delete(d.traceStates, "trace-m2-001")
	d.mu.Unlock()

	tp.mu.Lock()
	tp.failLoad = true
	tp.mu.Unlock()

	// JoinState triggers publishTraceUpdate while LoadTraceState fails -> synthetic RAM record with needsColdMerge=true.
	d.JoinState(ctx, sessActive, StateSensitive, "mcp_tool", "corp", "read_secret", "")

	// While DB is still failing, LookupTraceParticipants MUST return an error (fail closed, NOT omit sess-revoked!).
	if sids, _, err := d.LookupTraceParticipants(ctx, "trace-m2-001"); err == nil {
		t.Fatalf("M2 regression: LookupTraceParticipants returned partial RAM %v instead of failing closed while DB load fails", sids)
	}

	// Restore storage -> LookupTraceParticipants MUST reload & recover sess-revoked + ag-revoked!
	tp.mu.Lock()
	tp.failLoad = false
	tp.mu.Unlock()

	sids, aids, err := d.LookupTraceParticipants(ctx, "trace-m2-001")
	if err != nil {
		t.Fatalf("LookupTraceParticipants after recovery: %v", err)
	}
	hasRevokedSess, hasRevokedAgent := false, false
	for _, s := range sids {
		if s == "sess-revoked" {
			hasRevokedSess = true
		}
	}
	for _, a := range aids {
		if a == "ag-revoked" {
			hasRevokedAgent = true
		}
	}
	if !hasRevokedSess || !hasRevokedAgent {
		t.Fatalf("M2 regression: recovered trace participants omitted revoked peer! sids=%v aids=%v", sids, aids)
	}
}

// TestM3_Major_FailedTraceSavePropagatesErrorAndPinsUnsavedTraceInRAM verifies Round-4 M3 (CWE-252):
// failed SaveTraceState errors propagate to CorrelateSessionWithTrace / MarkTraceEnforce / BindPrincipalAndTurn0Taint,
// unsaved trace entries are never evicted by ensureTraceCapacityLocked, and capacity fails closed with ErrTraceCapacityExceeded.
func TestM3_Major_FailedTraceSavePropagatesErrorAndPinsUnsavedTraceInRAM(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UnixMilli()
	exp := now + time.Hour.Milliseconds()
	tp := &toggleFailTracePersister{failSave: true}
	d := NewDAG(time.Hour, time.Second, tp)

	sess, _, _ := d.GetOrCreateSession(ctx, "sess-m3-01", "", "ag-m3", config.PresetMedium)
	if err := d.CorrelateSessionWithTrace(ctx, sess, "trace-m3-unsaved", false, time.Hour); err == nil {
		t.Fatalf("M3 regression: CorrelateSessionWithTrace ignored SaveTraceState failure")
	}
	if err := d.MarkTraceEnforce(ctx, "trace-m3-unsaved", "sess-m3-01", "ag-m3", time.Hour); err == nil {
		t.Fatalf("M3 regression: MarkTraceEnforce ignored SaveTraceState failure")
	}

	d.mu.RLock()
	unsaved := d.traceStates["trace-m3-unsaved"]
	d.mu.RUnlock()
	if unsaved == nil || unsaved.persisted {
		t.Fatalf("M3 regression: failed save should keep trace pinned in RAM with persisted=false, got %+v", unsaved)
	}

	// Fill remaining slots with unpersisted unexpired traces -> inserting a new trace MUST fail closed with ErrTraceCapacityExceeded!
	d.mu.Lock()
	for i := 1; len(d.traceStates) < maxTraceEntries; i++ {
		d.traceStates[fmt.Sprintf("trace-unpersisted-%d", i)] = &traceRecord{
			state:       StateTainted,
			updatedAtMs: now - 10000 + int64(i),
			expiresAtMs: exp,
			persisted:   false,
		}
	}
	d.mu.Unlock()

	tp.mu.Lock()
	tp.failSave = false
	tp.mu.Unlock()

	sessNew, _, _ := d.GetOrCreateSession(ctx, "sess-m3-overflow", "", "ag-m3", config.PresetMedium)
	if err := d.CorrelateSessionWithTrace(ctx, sessNew, "trace-m3-overflow", false, time.Hour); !errors.Is(err, ErrTraceCapacityExceeded) {
		t.Fatalf("M3 regression: expected ErrTraceCapacityExceeded when all %d traces are unpersisted, got %v", maxTraceEntries, err)
	}
	d.mu.RLock()
	stillPresent := d.traceStates["trace-m3-unsaved"] != nil
	d.mu.RUnlock()
	if !stillPresent {
		t.Fatalf("M3 regression: unpersisted trace was evicted despite failed save!")
	}

	// Marking one oldest trace as persisted allows evicting ONLY that persisted trace and accepting the new trace.
	d.mu.Lock()
	d.traceStates["trace-unpersisted-1"].persisted = true
	d.traceStates["trace-unpersisted-1"].updatedAtMs = now - 999999
	d.mu.Unlock()
	if err := d.CorrelateSessionWithTrace(ctx, sessNew, "trace-m3-overflow", false, time.Hour); err != nil {
		t.Fatalf("expected correlation to succeed after evicting oldest persisted trace, got %v", err)
	}
	d.mu.RLock()
	evictedPersisted := d.traceStates["trace-unpersisted-1"] == nil
	unsavedStillPinned := d.traceStates["trace-m3-unsaved"] != nil
	d.mu.RUnlock()
	if !evictedPersisted || !unsavedStillPinned {
		t.Fatalf("expected persisted trace evicted (%v) and unsaved trace pinned (%v)", evictedPersisted, unsavedStillPinned)
	}
}

// TestR5_Major_TracePublishEvictionTOCTOURecoversDurableRevokedPeer verifies Round-5 Major (CWE-367):
// when the oldest persisted trace is evicted by a concurrent new-trace insert right between the RLock
// residency check and the write Lock in publishTraceUpdate, the publisher retries with a cold load
// so BOTH returned peerState AND subsequent LookupTraceParticipants include the durable revoked peer.
func TestR5_Major_TracePublishEvictionTOCTOURecoversDurableRevokedPeer(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UnixMilli()
	exp := now + time.Hour.Milliseconds()
	targetTID := "trace-r5-toctou-target"

	tp := &toggleFailTracePersister{
		traces: map[string]PersistedTraceState{
			targetTID: {
				TraceID:          targetTID,
				StateMask:        uint8(StateTainted),
				MinPrincipalTier: "customer",
				AnyEnforce:       true,
				SessionIDs:       []string{"sess-r5-active", "sess-r5-revoked"},
				AgentIDs:         []string{"ag-r5-active", "ag-r5-revoked"},
				SessionStates:    map[string]uint8{"sess-r5-revoked": uint8(StateTainted)},
				UpdatedAtMs:      now - 50000,
				ExpiresAtMs:      exp,
			},
		},
	}
	d := NewDAG(time.Hour, time.Second, tp)

	// Fill traceStates to exact maxTraceEntries with targetTID as the oldest persisted entry.
	d.mu.Lock()
	d.traceStates[targetTID] = &traceRecord{
		state:            StateTainted,
		minPrincipalTier: "customer",
		anyEnforce:       true,
		sessionIDs:       []string{"sess-r5-active", "sess-r5-revoked"},
		agentIDs:         []string{"ag-r5-active", "ag-r5-revoked"},
		sessionStates:    map[string]State{"sess-r5-revoked": StateTainted},
		updatedAtMs:      now - 50000,
		expiresAtMs:      exp,
		persisted:        true,
	}
	for i := 1; len(d.traceStates) < maxTraceEntries; i++ {
		d.traceStates[fmt.Sprintf("trace-r5-fill-%d", i)] = &traceRecord{
			state:       StateClean,
			updatedAtMs: now - 10000 + int64(i),
			expiresAtMs: exp,
			persisted:   true,
		}
	}
	// Fire once right inside the RLock -> Lock gap to evict targetTID via a concurrent new-trace insert!
	evictedOnce := false
	d.onTracePreLock = func() {
		d.mu.Lock()
		if !evictedOnce {
			evictedOnce = true
			d.onTracePreLock = nil
			if !d.ensureTraceCapacityLocked(now) {
				d.mu.Unlock()
				return
			}
			d.traceStates["trace-r5-concurrent-new"] = &traceRecord{
				state:       StateClean,
				updatedAtMs: now,
				expiresAtMs: exp,
				persisted:   true,
			}
		}
		d.mu.Unlock()
	}
	d.mu.Unlock()

	peerSt, _, _, err := d.publishTraceUpdate(ctx, targetTID, StateClean, "", false, "sess-r5-active", "ag-r5-active", nil, time.Hour)
	if err != nil {
		t.Fatalf("publishTraceUpdate after TOCTOU eviction: %v", err)
	}
	if !peerSt.IsTainted() {
		t.Fatalf("R5 Major regression: TOCTOU eviction dropped durable peerState, got %v want Tainted", peerSt)
	}
	sids, aids, err := d.LookupTraceParticipants(ctx, targetTID)
	if err != nil {
		t.Fatalf("LookupTraceParticipants: %v", err)
	}
	hasRevokedS, hasRevokedA := false, false
	for _, s := range sids {
		if s == "sess-r5-revoked" {
			hasRevokedS = true
		}
	}
	for _, a := range aids {
		if a == "ag-r5-revoked" {
			hasRevokedA = true
		}
	}
	if !hasRevokedS || !hasRevokedA {
		t.Fatalf("R5 Major regression: TOCTOU eviction hid durable revoked peer! sids=%v aids=%v", sids, aids)
	}
}

type gatedFlushAndPrincipalPersister struct {
	mu                 sync.Mutex
	failNextState      int
	failNextPrincipal  int
	failNextBinding    int
	onFirstFlushSave   func()
	flushHookFired     bool
	savedStateMask     uint8
	savedLocalMask     uint8
	savedPrincipalTier string
	savedDeclaredTier  string
}

func (g *gatedFlushAndPrincipalPersister) LoadSessionState(context.Context, string) (string, uint8, bool, error) {
	return "", 0, false, nil
}
func (g *gatedFlushAndPrincipalPersister) SaveSessionState(context.Context, string, string, uint8) error {
	return nil
}
func (g *gatedFlushAndPrincipalPersister) LoadMemoryTaint(context.Context, string, string) (uint8, bool, error) {
	return 0, false, nil
}
func (g *gatedFlushAndPrincipalPersister) SaveMemoryTaint(context.Context, string, string, uint8) error {
	return nil
}
func (g *gatedFlushAndPrincipalPersister) SaveSessionStatesAtomic(ctx context.Context, sessionID, parentID string, stateMask, localStateMask uint8) error {
	g.mu.Lock()
	var hook func()
	if g.onFirstFlushSave != nil && !g.flushHookFired {
		g.flushHookFired = true
		hook = g.onFirstFlushSave
	}
	if g.failNextState > 0 {
		g.failNextState--
		g.mu.Unlock()
		return errors.New("injected state save error")
	}
	g.savedStateMask |= stateMask
	g.savedLocalMask |= localStateMask
	g.mu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}
func (g *gatedFlushAndPrincipalPersister) LoadSessionLocalState(context.Context, string) (uint8, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.savedLocalMask, true, nil
}
func (g *gatedFlushAndPrincipalPersister) SaveSessionPrincipal(ctx context.Context, sessionID, tier, role string, locked bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failNextPrincipal > 0 {
		g.failNextPrincipal--
		return errors.New("injected principal save error")
	}
	g.savedPrincipalTier = tier
	return nil
}
func (g *gatedFlushAndPrincipalPersister) LoadSessionPrincipal(context.Context, string) (string, string, bool, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.savedPrincipalTier, "", g.savedPrincipalTier != "", g.savedPrincipalTier != "", nil
}
func (g *gatedFlushAndPrincipalPersister) SaveSessionBinding(ctx context.Context, sessionID, declaredTier, traceID string, traceCorrelated, strictScopeAncestors bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failNextBinding > 0 {
		g.failNextBinding--
		return errors.New("injected binding save error")
	}
	g.savedDeclaredTier = declaredTier
	return nil
}
func (g *gatedFlushAndPrincipalPersister) LoadSessionBinding(context.Context, string) (string, string, bool, bool, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.savedDeclaredTier, "", false, false, g.savedDeclaredTier != "", nil
}

// TestR6_Minor_FlushDirtyRetriesConcurrentJoinAndPrincipalSaveRetries verifies both Round-6 Minor fixes:
//  1. flushDirtySessionState retries if a concurrent JoinState mutates masks mid-save and fails closed
//     rather than returning nil while stateDirty remains true.
//  2. BindPrincipalAndTurn0Taint surfaces SaveSessionPrincipal failure and retries on the next bind.
func TestR6_Minor_FlushDirtyRetriesConcurrentJoinAndPrincipalSaveRetries(t *testing.T) {
	ctx := context.Background()

	t.Run("FlushDirtyNeverReturnsNilWhileDirtyAfterConcurrentFailedJoin", func(t *testing.T) {
		gp := &gatedFlushAndPrincipalPersister{}
		d := NewDAG(time.Hour, time.Second, gp)
		sess, _, _ := d.GetOrCreateSession(ctx, "r6-flush-sess", "", "ag-r6", config.PresetMedium)

		// Make JoinState(StateTainted) fail both attempts so stateDirty=true.
		gp.mu.Lock()
		gp.failNextState = 2
		gp.mu.Unlock()
		d.JoinState(ctx, sess, StateTainted, "mcp_tool", "corp", "t1", "")

		// During the first flush save (which succeeds for mask 2), run a concurrent JoinState(StateSensitive)
		// whose saves fail, leaving stateDirty=true with mask 3!
		gp.mu.Lock()
		gp.onFirstFlushSave = func() {
			gp.mu.Lock()
			gp.failNextState = 10 // fail concurrent JoinState AND retry flush!
			gp.mu.Unlock()
			d.JoinState(ctx, sess, StateSensitive, "mcp_tool", "corp", "t2", "")
		}
		gp.mu.Unlock()

		// flushDirtySessionState / CorrelateSessionWithTrace MUST NOT return nil while stateDirty remains true!
		if err := d.CorrelateSessionWithTrace(ctx, sess, "r6-trace-1", false, time.Minute); err == nil {
			t.Fatalf("R6-1 regression: CorrelateSessionWithTrace returned nil while session remained stateDirty=true!")
		}

		// Once storage recovers, retry succeeds, clears stateDirty, and persists full mask 3 (Tainted+Sensitive).
		gp.mu.Lock()
		gp.failNextState = 0
		gp.mu.Unlock()
		if err := d.CorrelateSessionWithTrace(ctx, sess, "r6-trace-1", false, time.Minute); err != nil {
			t.Fatalf("expected recovery flush+correlate to succeed, got %v", err)
		}
		gp.mu.Lock()
		gotMask := gp.savedStateMask
		gp.mu.Unlock()
		if gotMask != uint8(StateTaintedSensitive) {
			t.Fatalf("expected persisted mask %d after retry, got %d", StateTaintedSensitive, gotMask)
		}
	})

	t.Run("BindPrincipalFailsOnSaveErrorAndRetriesOnNextBind", func(t *testing.T) {
		gp := &gatedFlushAndPrincipalPersister{failNextPrincipal: 1}
		d := NewDAG(time.Hour, time.Second, gp)
		sess, _, _ := d.GetOrCreateSession(ctx, "r6-princ-sess", "", "ag-r6", config.PresetMedium)

		// First bind fails SaveSessionPrincipal -> MUST return error and keep principalDirty=true.
		if err := d.BindPrincipalAndTurn0Taint(ctx, sess, "customer", "", false); err == nil {
			t.Fatalf("R6-2 regression: BindPrincipalAndTurn0Taint discarded SaveSessionPrincipal error")
		}
		gp.mu.Lock()
		tierBefore := gp.savedPrincipalTier
		gp.mu.Unlock()
		if tierBefore != "" {
			t.Fatalf("expected empty persisted tier after failed save, got %q", tierBefore)
		}

		// Second bind with unchanged tier MUST retry SaveSessionPrincipal and persist "customer"!
		if err := d.BindPrincipalAndTurn0Taint(ctx, sess, "customer", "", false); err != nil {
			t.Fatalf("expected retry bind to succeed, got %v", err)
		}
		gp.mu.Lock()
		tierAfter := gp.savedPrincipalTier
		gp.mu.Unlock()
		if tierAfter != "customer" {
			t.Fatalf("R6-2 regression: retry bind did not persist customer tier, got %q", tierAfter)
		}
	})

	t.Run("EvictIdleRetriesDirtyPrincipalAndBindingThenEvicts", func(t *testing.T) {
		gp := &gatedFlushAndPrincipalPersister{failNextPrincipal: 2, failNextBinding: 2}
		d := NewDAG(10*time.Millisecond, time.Second, gp)
		sess, _, _ := d.GetOrCreateSession(ctx, "r7-evict-sess", "", "ag-r7", config.PresetMedium)

		// Initial bind fails both principal and binding saves (uses 1 failure each -> 1 left each).
		if err := d.BindPrincipalAndTurn0Taint(ctx, sess, "customer", "", false); err == nil {
			t.Fatalf("expected initial bind failure")
		}
		// First EvictIdle sees storage still failing -> MUST keep session in RAM!
		if ev := d.EvictIdle(ctx, time.Now().Add(time.Hour)); ev != 0 {
			t.Fatalf("R7 regression: EvictIdle evicted session while principal/binding save still failed (ev=%d)", ev)
		}
		// Storage now recovers (fail counters hit 0) -> next EvictIdle retries both saves, clears dirty flags, and evicts!
		gp.mu.Lock()
		gp.failNextPrincipal = 0
		gp.failNextBinding = 0
		gp.mu.Unlock()
		if ev := d.EvictIdle(ctx, time.Now().Add(time.Hour)); ev != 1 {
			t.Fatalf("R7 regression: EvictIdle failed to clear dirty identity flags and evict after recovery (ev=%d)", ev)
		}
		gp.mu.Lock()
		pTier, dTier := gp.savedPrincipalTier, gp.savedDeclaredTier
		gp.mu.Unlock()
		if pTier != "customer" || dTier != "customer" {
			t.Fatalf("R7 regression: EvictIdle did not persist recovered identity (principal=%q declared=%q)", pTier, dTier)
		}
	})
}
