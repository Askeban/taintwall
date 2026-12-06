package approval

import (
	"context"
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
