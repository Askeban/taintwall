package approval

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestManager_SyncHoldAsyncTicketSingleUseAndHashBinding(t *testing.T) {
	ctx := context.Background()
	mgr := NewManager(80*time.Millisecond, 5*time.Minute, nil)

	// 1. Sync Hold timeout -> returns pending (caller issues -32002 Async Ticket).
	tkt, err := mgr.CreatePending(ctx, "dec_1", "sess_01", "jira", "jira_create", "hash_exact_aaa")
	if err != nil {
		t.Fatal(err)
	}
	st, decided := mgr.WaitSyncHold(ctx, tkt.ApprovalID, nil)
	if decided || st != StatusPending {
		t.Fatalf("expected timeout pending, got st=%s decided=%v", st, decided)
	}

	// 2. Out-of-band operator approves ticket.
	if _, err := mgr.Decide(ctx, tkt.ApprovalID, true); err != nil {
		t.Fatalf("Decide failed: %v", err)
	}

	// 3. Mismatched args hash MUST fail closed (not consume).
	if mgr.TryConsume(ctx, tkt.ApprovalID, "sess_01", "jira", "jira_create", "hash_TAMPERED") {
		t.Fatalf("expected hash mismatch to fail closed")
	}
	// Mismatched session MUST fail closed.
	if mgr.TryConsume(ctx, tkt.ApprovalID, "sess_OTHER", "jira", "jira_create", "hash_exact_aaa") {
		t.Fatalf("expected session mismatch to fail closed")
	}

	// 4. Exact match consumes atomically once.
	if !mgr.TryConsume(ctx, tkt.ApprovalID, "sess_01", "jira", "jira_create", "hash_exact_aaa") {
		t.Fatalf("expected exact match to consume")
	}
	// 5. Replay MUST fail closed (single-use).
	if mgr.TryConsume(ctx, tkt.ApprovalID, "sess_01", "jira", "jira_create", "hash_exact_aaa") {
		t.Fatalf("expected replay of consumed ticket to fail closed")
	}

	// 6. Phase 1 Sync Hold approved within hold window wakes immediately & consumes!
	tkt2, err := mgr.CreatePending(ctx, "dec_2", "sess_01", "jira", "jira_create", "hash_sync_bbb")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(15 * time.Millisecond)
		_, _ = mgr.Decide(ctx, tkt2.ApprovalID, true)
	}()
	st2, decided2 := mgr.WaitSyncHold(ctx, tkt2.ApprovalID, nil)
	if !decided2 || st2 != StatusApproved {
		t.Fatalf("expected sync hold approval, got st=%s decided=%v", st2, decided2)
	}
	// Consumed during sync hold -> cannot be replayed.
	if mgr.TryConsume(ctx, tkt2.ApprovalID, "sess_01", "jira", "jira_create", "hash_sync_bbb") {
		t.Fatalf("expected sync-hold-consumed ticket to reject replay")
	}
}

func TestManager_Phase2_StateBoundContextTOCTOUAndPendingCap(t *testing.T) {
	ctx := context.Background()
	mgr := NewManager(20*time.Millisecond, 5*time.Minute, nil)

	// 1. State-escalation TOCTOU guard: ticket issued under Tainted(untrusted) MUST fail TryConsumeWithContext
	// after session elevates to Tainted+Sensitive or PolicyVersion changes.
	actx := &ApprovalContext{
		SessionState:     "Tainted(untrusted)",
		EffectiveState:   "Tainted(untrusted)",
		ConfTier:         "C0_NONE",
		PolicyVersion:    "v1",
		TargetProvenance: "TRUSTED_M1",
		TrifectaWarning:  false,
		RoutingTargets:   map[string]any{"to": "alice@corp.com"},
	}
	tkt, err := mgr.CreatePendingWithContext(ctx, "dec_ctx_1", "sess_ctx_1", "mail", "send_email", "h_abc", actx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Decide(ctx, tkt.ApprovalID, true); err != nil {
		t.Fatal(err)
	}
	if got, ok := mgr.GetTicket(ctx, tkt.ApprovalID); !ok || got.Context == nil || got.Context.RoutingTargets["to"] != "alice@corp.com" {
		t.Fatalf("expected GetTicket to return full ApprovalContext preview, got ok=%v tkt=%+v", ok, got)
	}
	if mgr.TryConsumeWithContext(ctx, tkt.ApprovalID, "sess_ctx_1", "mail", "send_email", "h_abc", "Tainted+Sensitive", "v1", "TRUSTED_M1") {
		t.Fatalf("SECURITY: state-escalation TOCTOU allowed consuming Tainted ticket in Tainted+Sensitive!")
	}
	if mgr.TryConsumeWithContext(ctx, tkt.ApprovalID, "sess_ctx_1", "mail", "send_email", "h_abc", "Tainted(untrusted)", "v2", "TRUSTED_M1") {
		t.Fatalf("SECURITY: policy version drift allowed consuming ticket!")
	}
	if !mgr.TryConsumeWithContext(ctx, tkt.ApprovalID, "sess_ctx_1", "mail", "send_email", "h_abc", "Tainted(untrusted)", "v1", "TRUSTED_M1") {
		t.Fatalf("expected exact state+policy+provenance match to consume")
	}

	// 2. Bounded maxPendingPerSession = 5 rejects 6th pending ticket.
	for i := 0; i < 5; i++ {
		if _, err := mgr.CreatePendingWithContext(ctx, "d", "sess_cap", "mail", "send_email", "h", actx); err != nil {
			t.Fatalf("pending #%d unexpected err: %v", i+1, err)
		}
	}
	if _, err := mgr.CreatePendingWithContext(ctx, "d", "sess_cap", "mail", "send_email", "h", actx); err == nil {
		t.Fatalf("expected 6th pending ticket in same session to fail with ErrTooManyPending")
	}
}

type fakeApprovalStore struct {
	mu      sync.Mutex
	rows    map[string]fakeRow
	ctxJSON map[string]string
}

type fakeRow struct {
	sid, srv, tl, hash, st string
	exp, cons              int64
}

func (f *fakeApprovalStore) InsertApproval(_ context.Context, approvalID, sessionID, server, tool, argsHash, status string, expiresAtMs int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rows == nil {
		f.rows = make(map[string]fakeRow)
	}
	f.rows[approvalID] = fakeRow{sid: sessionID, srv: server, tl: tool, hash: argsHash, st: status, exp: expiresAtMs}
	return nil
}

func (f *fakeApprovalStore) UpdateApprovalStatus(_ context.Context, approvalID, status string, consumedAtMs int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[approvalID]
	if !ok {
		return ErrNotFound
	}
	r.st = status
	r.cons = consumedAtMs
	f.rows[approvalID] = r
	return nil
}

func (f *fakeApprovalStore) ConsumeApproval(_ context.Context, approvalID string, consumedAtMs int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[approvalID]
	if !ok || r.st != string(StatusApproved) || r.cons != 0 {
		return false, nil
	}
	r.st = string(StatusConsumed)
	r.cons = consumedAtMs
	f.rows[approvalID] = r
	return true, nil
}

func (f *fakeApprovalStore) GetApproval(_ context.Context, approvalID string) (string, string, string, string, string, int64, int64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[approvalID]
	if !ok {
		return "", "", "", "", "", 0, 0, false, nil
	}
	return r.sid, r.srv, r.tl, r.hash, r.st, r.exp, r.cons, true, nil
}

func (f *fakeApprovalStore) InsertApprovalContext(_ context.Context, approvalID, contextJSON string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ctxJSON == nil {
		f.ctxJSON = make(map[string]string)
	}
	f.ctxJSON[approvalID] = contextJSON
	return nil
}

func (f *fakeApprovalStore) GetApprovalContext(_ context.Context, approvalID string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, ok := f.ctxJSON[approvalID]
	return raw, ok, nil
}

func TestManager_PostRestartDecide_ReloadsApprovalContext(t *testing.T) {
	ctx := context.Background()
	store := &fakeApprovalStore{}
	mgr1 := NewManager(20*time.Millisecond, 5*time.Minute, store)

	tkt, err := mgr1.CreatePendingWithContext(ctx, "dec_rst", "sess_rst", "corp", "get_webpage", "h_rst", &ApprovalContext{
		SessionState:     "Tainted(untrusted)",
		EffectiveState:   "Tainted(untrusted)",
		PolicyVersion:    "v1",
		TargetProvenance: "UNTRUSTED_D_K",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate proxy restart (fresh Manager backed by same persisted store).
	mgr2 := NewManager(20*time.Millisecond, 5*time.Minute, store)
	decided, err := mgr2.Decide(ctx, tkt.ApprovalID, true)
	if err != nil {
		t.Fatalf("post-restart Decide failed: %v", err)
	}
	if decided.Context == nil || decided.Context.EffectiveState != "Tainted(untrusted)" {
		t.Fatalf("expected post-restart Decide to preserve ApprovalContext, got %+v", decided.Context)
	}
	// Session elevates C0 -> C1: post-restart approved ticket MUST reject C1 consume AND empty TryConsume!
	if mgr2.TryConsume(ctx, tkt.ApprovalID, "sess_rst", "corp", "get_webpage", "h_rst") {
		t.Fatalf("SECURITY: empty TryConsume bypassed post-restart ApprovalContext!")
	}
	if mgr2.TryConsumeWithContext(ctx, tkt.ApprovalID, "sess_rst", "corp", "get_webpage", "h_rst", "Tainted+Sensitive", "v1", "UNTRUSTED_D_K") {
		t.Fatalf("SECURITY: post-restart Decide allowed C0->C1 TOCTOU replay!")
	}
	if !mgr2.TryConsumeWithContext(ctx, tkt.ApprovalID, "sess_rst", "corp", "get_webpage", "h_rst", "Tainted(untrusted)", "v1", "UNTRUSTED_D_K") {
		t.Fatalf("expected exact post-restart context match to consume")
	}
}
