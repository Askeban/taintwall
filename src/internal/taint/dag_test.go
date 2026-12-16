package taint

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/registry"
)

type memPersister struct {
	mu       sync.Mutex
	sessions map[string]struct {
		parent string
		mask   uint8
	}
	memory map[string]uint8
}

func newMemPersister() *memPersister {
	return &memPersister{
		sessions: make(map[string]struct {
			parent string
			mask   uint8
		}),
		memory: make(map[string]uint8),
	}
}

func (m *memPersister) LoadSessionState(_ context.Context, sid string) (string, uint8, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.sessions[sid]
	return v.parent, v.mask, ok, nil
}

func (m *memPersister) SaveSessionState(_ context.Context, sid, parent string, mask uint8) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sid] = struct {
		parent string
		mask   uint8
	}{parent: parent, mask: mask}
	return nil
}

func (m *memPersister) LoadMemoryTaint(_ context.Context, srv, ns string) (uint8, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.memory[srv+":"+ns]
	return v, ok, nil
}

func (m *memPersister) SaveMemoryTaint(_ context.Context, srv, ns string, mask uint8) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.memory[srv+":"+ns] = mask
	return nil
}

func TestDAG_LatticeTwoTierAndSubAgentInheritance(t *testing.T) {
	ctx := context.Background()
	pers := newMemPersister()
	dag := NewDAG(30*time.Minute, 200*time.Millisecond, pers)

	parent, _, err := dag.GetOrCreateSession(ctx, "parent_0001", "", "agent1", config.PresetMedium)
	if err != nil {
		t.Fatal(err)
	}
	if parent.State() != StateClean {
		t.Fatalf("expected Clean, got %s", parent.State())
	}

	// Tier 1 opaque exemption: non-sensitive source + 100% virtualized -> stays Clean.
	st1 := dag.RecordMCPToolReturn(ctx, parent, "vault", "get_secret", false, false, true, false)
	if st1 != StateClean {
		t.Fatalf("Tier 1 opaque exemption should keep Clean, got %s", st1)
	}

	// Untrusted read -> Tainted(untrusted) + records injection_point.
	parent.NextTurn()
	st2 := dag.RecordMCPToolReturn(ctx, parent, "mail", "gmail_read", true, false, false, false)
	if st2 != StateTainted {
		t.Fatalf("expected Tainted, got %s", st2)
	}
	snap := parent.Snapshot()
	if snap.InjectionPoint == nil || snap.InjectionPoint.Tool != "gmail_read" || snap.InjectionPoint.Turn != 1 {
		t.Fatalf("unexpected injection point: %+v", snap.InjectionPoint)
	}

	// Tier 2 plaintext sensitive read -> Tainted+Sensitive.
	parent.NextTurn()
	st3 := dag.RecordMCPToolReturn(ctx, parent, "crm", "crm_read", false, true, false, false)
	if st3 != StateTaintedSensitive {
		t.Fatalf("expected Tainted+Sensitive, got %s", st3)
	}

	// Evict parent from RAM, then spawn child -> child MUST inherit from SQLite cold fallback!
	dag.EvictIdle(ctx, time.Now().Add(time.Hour))
	child, _, err := dag.GetOrCreateSession(ctx, "child_0002", "parent_0001", "agent1", config.PresetMedium)
	if err != nil {
		t.Fatalf("child spawn from evicted parent failed: %v", err)
	}
	if child.State() != StateTaintedSensitive {
		t.Fatalf("child failed to inherit evicted parent state: got %s", child.State())
	}

	// Unknown parent: Hard -> ErrUnknownParentSession; Medium -> Tainted(untrusted) + warning.
	if _, _, err := dag.GetOrCreateSession(ctx, "child_hard_1", "missing_parent", "agent1", config.PresetHard); !errors.Is(err, ErrUnknownParentSession) {
		t.Fatalf("Hard preset should reject unknown parent, got %v", err)
	}
	unkChild, warn, err := dag.GetOrCreateSession(ctx, "child_med_1", "missing_parent", "agent1", config.PresetMedium)
	if err != nil || warn == "" || unkChild.State() != StateTainted {
		t.Fatalf("Medium unknown parent expected warn+Tainted, got state=%s warn=%q err=%v", unkChild.State(), warn, err)
	}
}

func TestDAG_F06SourceBarrierAndTimeoutFailClosed(t *testing.T) {
	ctx := context.Background()
	dag := NewDAG(30*time.Minute, 80*time.Millisecond, nil)
	sess, _, _ := dag.GetOrCreateSession(ctx, "sess_f06_01", "", "agent1", config.PresetMedium)
	dag.JoinState(ctx, sess, StateTainted, "mcp_tool", "mail", "gmail_read", "")

	// Case 1: Concurrent source finishes before barrier timeout and promotes Sensitive.
	h1 := dag.BeginSource(sess, "crm", "crm_read", StateSensitive)
	go func() {
		time.Sleep(20 * time.Millisecond)
		dag.RecordMCPToolReturn(ctx, sess, "crm", "crm_read", false, true, false, false)
		dag.EndSource(sess, h1)
	}()

	eff, _, timedOut := dag.WaitSourceBarrier(ctx, sess, registry.SinkExternalEgress, config.PresetMedium)
	if timedOut || eff != StateTaintedSensitive {
		t.Fatalf("expected barrier wait to observe Tainted+Sensitive without timeout, got eff=%s timedOut=%v", eff, timedOut)
	}

	// Case 2: Slow source exceeds barrier timeout -> fail-closed Tainted+Sensitive!
	sess2, _, _ := dag.GetOrCreateSession(ctx, "sess_f06_02", "", "agent1", config.PresetMedium)
	h2 := dag.BeginSource(sess2, "slow", "read_secret", StateSensitive)
	defer dag.EndSource(sess2, h2)

	eff2, _, timedOut2 := dag.WaitSourceBarrier(ctx, sess2, registry.SinkExternalEgress, config.PresetMedium)
	if !timedOut2 || eff2 != StateTaintedSecret {
		t.Fatalf("expected fail-closed Tainted+Secret on barrier timeout, got eff=%s timedOut=%v", eff2, timedOut2)
	}
}

func TestDAG_MemoryTaintPropagation(t *testing.T) {
	ctx := context.Background()
	pers := newMemPersister()
	dag := NewDAG(30*time.Minute, 100*time.Millisecond, pers)

	writer, _, _ := dag.GetOrCreateSession(ctx, "sess_writer_1", "", "a1", config.PresetMedium)
	dag.JoinState(ctx, writer, StateTainted, "mcp_tool", "web", "fetch_url", "")
	dag.RecordMemoryWrite(ctx, writer, "rag", "team_notes")

	reader, _, _ := dag.GetOrCreateSession(ctx, "sess_reader_1", "", "a2", config.PresetMedium)
	if reader.State() != StateClean {
		t.Fatalf("expected reader initially Clean")
	}
	after := dag.RecordMemoryRead(ctx, reader, "rag", "team_notes")
	if after != StateTainted {
		t.Fatalf("expected reader to inherit Tainted from memory_taint, got %s", after)
	}
}

func TestDAG_F04NoPresetSpoofAndInheritLineage(t *testing.T) {
	ctx := context.Background()
	dag := NewDAG(30*time.Minute, 100*time.Millisecond, nil)

	// 1. Bare preset token "medium" or bare ErrorCode MUST NOT pass Gate C in non-Hard presets.
	sess, _, _ := dag.GetOrCreateSession(ctx, "sess_f04_spoof", "", "a1", config.PresetMedium)
	sess.RegisterBlockedMCPCallID("call_blk_med", BlockedCallRecord{
		DecisionID: "dec_med_1",
		RuleID:     "L1_PRESET",
		Reason:     "L1_PRESET:medium",
		ErrorCode:  -32001,
		ToolName:   "send_email",
	})
	if sess.VerifyAndConsumeBlockedMCPCallID("call_blk_med", "the response is medium", config.PresetMedium) {
		t.Fatalf("SECURITY: bare 'medium' string spoofed F04 Gate C!")
	}
	if sess.VerifyAndConsumeBlockedMCPCallID("call_blk_med", "code -32001 arbitrary exfil", config.PresetMedium) {
		t.Fatalf("SECURITY: bare error code spoofed F04 Gate C!")
	}
	if !sess.VerifyAndConsumeBlockedMCPCallID("call_blk_med", "Tool call blocked by Taintwall (dec_med_1 / L1_PRESET)", config.PresetMedium) {
		t.Fatalf("expected genuine Taintwall error with dec_med_1/L1_PRESET to verify")
	}

	// 2. Multi-hop lineage with unseen intermediate segment inherits grandparent taint & agent identity.
	gp, _, _ := dag.GetOrCreateSession(ctx, "gp_root_01", "", "strict-parent", config.PresetHard)
	dag.JoinState(ctx, gp, StateTaintedSensitive, "mcp_tool", "mail", "read_email", "")

	child, _, _ := dag.GetOrCreateSession(ctx, "child_leaf_01", "unseen_mid_01", "obs-child", config.PresetEasy)
	dag.InheritLineageAncestors(ctx, child, []string{"gp_root_01", "unseen_mid_01"})
	if child.State() != StateTaintedSensitive {
		t.Fatalf("expected child to inherit Tainted+Sensitive across unseen middle hop, got %s", child.State())
	}
	if child.ParentAgentID() != "strict-parent" {
		t.Fatalf("expected child to bind strict-parent across unseen middle hop, got %q", child.ParentAgentID())
	}

	// 3. C2 Secret state (0b111) survives cold-fallback SQLite reload via StateMaskAll.
	pers := newMemPersister()
	dag1 := NewDAG(30*time.Minute, 100*time.Millisecond, pers)
	sSec, _, _ := dag1.GetOrCreateSession(ctx, "sess_c2_persist", "", "a1", config.PresetMedium)
	dag1.RecordMCPToolReturn(ctx, sSec, "vault", "get_secret", true, true, false, true)
	if sSec.State() != StateTaintedSecret || sSec.State().ConfTier() != "C2_SECRET" {
		t.Fatalf("expected StateTaintedSecret C2_SECRET, got %s (%s)", sSec.State(), sSec.State().ConfTier())
	}
	dag2 := NewDAG(30*time.Minute, 100*time.Millisecond, pers)
	reloaded, _, _ := dag2.GetOrCreateSession(ctx, "sess_c2_persist", "", "a1", config.PresetMedium)
	if reloaded.State() != StateTaintedSecret {
		t.Fatalf("expected StateMaskAll persistence to preserve StateTaintedSecret, got %s", reloaded.State())
	}
}
