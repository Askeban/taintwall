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
	if p.traces == nil {
		p.traces = make(map[string]PersistedTraceState)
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
