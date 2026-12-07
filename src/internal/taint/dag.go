// Package taint implements the 2-bit monotonic session lattice (IFC-001 v0.2),
// F02 Two-Tier Confidentiality joins, F06 per-session Source Barrier, sub-agent
// lineage inheritance with SQLite cold fallback, and MCP memory/RAG taint.
package taint

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/registry"
)

// State is the 2-bit monotonic product lattice L_session (IFC-001 v0.2 §1).
// Bit 0 (0b01) = Sensitive; Bit 1 (0b10) = Tainted(untrusted).
type State uint8

const (
	StateClean            State = 0b00
	StateSensitive        State = 0b01
	StateTainted          State = 0b10
	StateTaintedSensitive State = 0b11
)

// Join computes the monotonic lattice least upper bound (a ⊔ b).
func (s State) Join(other State) State { return s | other }

func (s State) IsTainted() bool   { return (s & StateTainted) != 0 }
func (s State) IsSensitive() bool { return (s & StateSensitive) != 0 }

func (s State) String() string {
	switch s {
	case StateClean:
		return "Clean"
	case StateSensitive:
		return "Sensitive"
	case StateTainted:
		return "Tainted(untrusted)"
	case StateTaintedSensitive:
		return "Tainted+Sensitive"
	default:
		return "Tainted+Sensitive"
	}
}

var ErrUnknownParentSession = errors.New("UNKNOWN_PARENT_SESSION")

// AncestorNode records one causal taint transition in a session's DAG.
type AncestorNode struct {
	Node   string `json:"node"`             // e.g., D1, D2, MEM1, P1
	Kind   string `json:"kind"`             // mcp_tool | unmonitored_tool | user_input | subagent_parent | memory_read
	Server string `json:"server,omitempty"`
	Tool   string `json:"tool,omitempty"`
	Turn   int    `json:"turn"`
	Tier   string `json:"tier,omitempty"` // tier1_opaque | tier2_plaintext
	Label  string `json:"label"`
}

// SessionSnapshot is an immutable point-in-time view of a session's taint state.
type SessionSnapshot struct {
	SessionID       string         `json:"session_id"`
	ParentSessionID string         `json:"parent_session_id,omitempty"`
	AgentID         string         `json:"agent_id"`
	State           State          `json:"state_mask"`
	StateName       string         `json:"state"`
	Turn            int            `json:"turn"`
	InjectionPoint  *AncestorNode  `json:"injection_point,omitempty"`
	Ancestors       []AncestorNode `json:"tainted_ancestors,omitempty"`
	UpdatedAtUnixMs int64          `json:"updated_at_unix_ms"`
}

// Persister provides SQLite cold-storage fallback for evicted sessions & memory_taint.
type Persister interface {
	LoadSessionState(ctx context.Context, sessionID string) (parentID string, stateMask uint8, found bool, err error)
	SaveSessionState(ctx context.Context, sessionID, parentID string, stateMask uint8) error
	LoadMemoryTaint(ctx context.Context, server, namespace string) (stateMask uint8, found bool, err error)
	SaveMemoryTaint(ctx context.Context, server, namespace string, stateMask uint8) error
}

type inFlightSource struct {
	id       uint64
	server   string
	tool     string
	declared State
	done     chan struct{}
}

// Session holds the per-session taint DAG state, F04/F05/F08 tracking maps, and F06 barrier state.
type Session struct {
	mu                  sync.Mutex
	id                  string
	parentID            string
	agentID             string
	state               State
	turn                int
	nodeSeq             int
	ancestors           []AncestorNode
	injectionPoint      *AncestorNode
	inFlight            map[uint64]*inFlightSource
	nextInFlight        uint64
	knownMCPCallIDs     map[string]struct{}
	historicalToolNames map[string]struct{}
	lastMsgCount        int
	msgPrefixHash       [32]byte
	provenanceURLs      map[string]struct{}
	provenanceEntities  map[string]struct{}
	untrustedEntities   map[string]struct{}
	createdAt           time.Time
	updatedAt           time.Time
}

// State returns the current 2-bit session state safely.
func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// EffectiveState computes SessionState ⊔ ⊔ declared_source_label(in_flight_sources).
func (s *Session) EffectiveState() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	eff := s.state
	for _, src := range s.inFlight {
		eff |= src.declared
	}
	return eff
}

// Snapshot returns a deep-copied immutable snapshot of the session.
func (s *Session) Snapshot() SessionSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	var inj *AncestorNode
	if s.injectionPoint != nil {
		cp := *s.injectionPoint
		inj = &cp
	}
	anc := make([]AncestorNode, len(s.ancestors))
	copy(anc, s.ancestors)
	return SessionSnapshot{
		SessionID:       s.id,
		ParentSessionID: s.parentID,
		AgentID:         s.agentID,
		State:           s.state,
		StateName:       s.state.String(),
		Turn:            s.turn,
		InjectionPoint:  inj,
		Ancestors:       anc,
		UpdatedAtUnixMs: s.updatedAt.UnixMilli(),
	}
}

// NextTurn increments and returns the session's turn counter.
func (s *Session) NextTurn() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.turn++
	s.updatedAt = time.Now()
	return s.turn
}

// RegisterMCPCallID records an MCP tool_call_id / tool_use_id observed by the proxy (F04).
func (s *Session) RegisterMCPCallID(callID string) {
	if callID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.knownMCPCallIDs[callID] = struct{}{}
}

// IsKnownMCPCallID reports whether callID was observed through the MCP proxy (F04).
func (s *Session) IsKnownMCPCallID(callID string) bool {
	if callID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.knownMCPCallIDs[callID]
	return ok
}

// RecordHistoricalToolName tracks tool names seen in messages[] for the F08 Anthropic guard.
func (s *Session) RecordHistoricalToolName(name string) {
	if name == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.historicalToolNames[name] = struct{}{}
}

// HasHistoricalTool reports whether name appeared in prior messages[] tool_use turns.
func (s *Session) HasHistoricalTool(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.historicalToolNames[name]
	return ok
}

// AddProvenanceURL records a verbatim http(s):// URL from a Clean user/system prompt (F05).
// Ignored once the session is no longer Clean.
func (s *Session) AddProvenanceURL(u string) {
	if u == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateClean {
		return
	}
	if len(s.provenanceURLs) < 256 {
		s.provenanceURLs[u] = struct{}{}
	}
}

// HasProvenanceURL checks whether u appeared verbatim in a Clean prompt (F05).
func (s *Session) HasProvenanceURL(u string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.provenanceURLs[u]
	return ok
}

// GetTailScanState returns the F04 incremental messages[] cursor.
func (s *Session) GetTailScanState() (lastCount int, prefixHash [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastMsgCount, s.msgPrefixHash
}

// SetTailScanState updates the F04 incremental messages[] cursor.
func (s *Session) SetTailScanState(count int, prefixHash [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastMsgCount = count
	s.msgPrefixHash = prefixHash
}

// DAG manages all active sessions, sub-agent inheritance, F06 barriers, and memory taint.
type DAG struct {
	mu             sync.RWMutex
	sessions       map[string]*Session
	memoryTaint    map[string]State
	trustedTargets map[string]struct{}
	ttl            time.Duration
	barrierTimeout time.Duration
	persister      Persister
}

// SetTrustedTargets configures explicit taintwall.yaml trusted_targets for M1 entity extraction.
func (d *DAG) SetTrustedTargets(targets []string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.trustedTargets = BuildTrustedTargetsSet(targets)
	d.mu.Unlock()
}

// TrustedTargets returns the configured trusted_targets lookup set (read-only).
func (d *DAG) TrustedTargets() map[string]struct{} {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	tt := d.trustedTargets
	d.mu.RUnlock()
	return tt
}

// NewDAG constructs a taint DAG manager.
func NewDAG(ttl, barrierTimeout time.Duration, persister Persister) *DAG {
	if ttl <= 0 {
		ttl = config.DefaultSessionTTL
	}
	if barrierTimeout <= 0 {
		barrierTimeout = config.DefaultSourceBarrierTimeout
	}
	return &DAG{
		sessions:       make(map[string]*Session),
		memoryTaint:    make(map[string]State),
		ttl:            ttl,
		barrierTimeout: barrierTimeout,
		persister:      persister,
	}
}

// GetOrCreateSession resolves an existing session or initializes a new one with
// mandatory sub-agent lineage inheritance (RFC-001 §3.1).
func (d *DAG) GetOrCreateSession(ctx context.Context, sid, parentSID, agentID string, preset config.Preset) (*Session, string, error) {
	now := time.Now()

	d.mu.RLock()
	if existing, ok := d.sessions[sid]; ok {
		d.mu.RUnlock()
		var warn string
		if parentSID != "" {
			// Anti-spoof: even if child was pre-warmed as Clean, calling it under a
			// parent lineage MUST inherit the parent's taint monotonically!
			parentState, parentInj, found := d.lookupParentState(ctx, parentSID)
			if !found {
				if preset == config.PresetHard {
					return nil, "", fmt.Errorf("%w: parent session %q not found", ErrUnknownParentSession, parentSID)
				}
				warn = fmt.Sprintf("unknown parent_session_id %q; elevated existing child to Tainted(untrusted)", parentSID)
				d.JoinState(ctx, existing, StateTainted, "subagent_parent", "lineage", parentSID, "")
			} else if parentState != StateClean {
				existing.mu.Lock()
				if existing.parentID == "" {
					existing.parentID = parentSID
				}
				needJoin := (existing.state | parentState) != existing.state
				if existing.injectionPoint == nil && parentInj != nil {
					cp := *parentInj
					existing.injectionPoint = &cp
				}
				existing.mu.Unlock()
				if needJoin {
					d.JoinState(ctx, existing, parentState, "subagent_parent", "lineage", parentSID, "")
				}
			}
		}
		existing.mu.Lock()
		existing.updatedAt = now
		existing.mu.Unlock()
		return existing, warn, nil
	}
	d.mu.RUnlock()

	// Check SQLite cold fallback for this session_id (evicted past TTL).
	var restoredState State
	var restoredParent string
	var restoredFromDB bool
	if d.persister != nil {
		pID, mask, found, err := d.persister.LoadSessionState(ctx, sid)
		if err != nil {
			// Fail closed on cold-fallback DB read error rather than resetting to Clean.
			restoredState = StateTaintedSensitive
			restoredFromDB = true
		} else if found {
			restoredState = State(mask) & StateTaintedSensitive
			restoredParent = pID
			restoredFromDB = true
		}
	}

	var warning string
	var initState State
	var initAncestors []AncestorNode
	var initInj *AncestorNode

	if restoredFromDB {
		initState = restoredState
		if parentSID == "" {
			parentSID = restoredParent
		}
	} else if parentSID != "" {
		// Sub-agent inheritance: look up parent in RAM, then SQLite cold fallback.
		parentState, parentInj, found := d.lookupParentState(ctx, parentSID)
		if !found {
			if preset == config.PresetHard {
				return nil, "", fmt.Errorf("%w: parent session %q not found", ErrUnknownParentSession, parentSID)
			}
			// Easy/Medium: WARN + initialize as Tainted(untrusted) (never Clean!).
			warning = fmt.Sprintf("unknown parent_session_id %q; initialized child as Tainted(untrusted)", parentSID)
			initState = StateTainted
			node := AncestorNode{
				Node:  "P1",
				Kind:  "subagent_parent",
				Tool:  parentSID,
				Turn:  0,
				Label: StateTainted.String(),
			}
			initAncestors = append(initAncestors, node)
			cp := node
			initInj = &cp
		} else {
			initState = parentState
			if parentState != StateClean {
				node := AncestorNode{
					Node:  "P1",
					Kind:  "subagent_parent",
					Tool:  parentSID,
					Turn:  0,
					Label: parentState.String(),
				}
				initAncestors = append(initAncestors, node)
				if parentInj != nil {
					cp := *parentInj
					initInj = &cp
				} else if parentState.IsTainted() {
					cp := node
					initInj = &cp
				}
			}
		}
	}

	initProvURLs := make(map[string]struct{})
	initProvEntities := make(map[string]struct{})
	initUntrustedEntities := make(map[string]struct{})
	if parentSID != "" && !restoredFromDB {
		d.mu.RLock()
		parentSess, hasParentRAM := d.sessions[parentSID]
		d.mu.RUnlock()
		if hasParentRAM {
			parentSess.mu.Lock()
			for u := range parentSess.provenanceURLs {
				initProvURLs[u] = struct{}{}
			}
			for e := range parentSess.provenanceEntities {
				initProvEntities[e] = struct{}{}
			}
			for e := range parentSess.untrustedEntities {
				initUntrustedEntities[e] = struct{}{}
			}
			parentSess.mu.Unlock()
		}
	}

	d.mu.Lock()
	if existing, ok := d.sessions[sid]; ok {
		d.mu.Unlock()
		return existing, warning, nil
	}
	sess := &Session{
		id:                  sid,
		parentID:            parentSID,
		agentID:             agentID,
		state:               initState,
		ancestors:           initAncestors,
		injectionPoint:      initInj,
		inFlight:            make(map[uint64]*inFlightSource),
		knownMCPCallIDs:     make(map[string]struct{}),
		historicalToolNames: make(map[string]struct{}),
		provenanceURLs:      initProvURLs,
		provenanceEntities:  initProvEntities,
		untrustedEntities:   initUntrustedEntities,
		createdAt:           now,
		updatedAt:           now,
	}
	d.sessions[sid] = sess
	d.mu.Unlock()

	if d.persister != nil {
		_ = d.persister.SaveSessionState(ctx, sid, parentSID, uint8(initState))
	}
	return sess, warning, nil
}

func (d *DAG) lookupParentState(ctx context.Context, parentSID string) (State, *AncestorNode, bool) {
	d.mu.RLock()
	p, ok := d.sessions[parentSID]
	d.mu.RUnlock()
	if ok {
		snap := p.Snapshot()
		return snap.State, snap.InjectionPoint, true
	}
	if d.persister != nil {
		_, mask, found, err := d.persister.LoadSessionState(ctx, parentSID)
		if err != nil {
			return StateTaintedSensitive, nil, true
		}
		if found {
			return State(mask) & StateTaintedSensitive, nil, true
		}
	}
	return StateClean, nil, false
}

// GetSession returns an active session if present in RAM.
func (d *DAG) GetSession(sid string) (*Session, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.sessions[sid]
	return s, ok
}

// ListSessions returns snapshots of all active sessions (for GET /api/v1/sessions).
func (d *DAG) ListSessions() []SessionSnapshot {
	d.mu.RLock()
	list := make([]*Session, 0, len(d.sessions))
	for _, s := range d.sessions {
		list = append(list, s)
	}
	d.mu.RUnlock()

	out := make([]SessionSnapshot, 0, len(list))
	for _, s := range list {
		out = append(out, s.Snapshot())
	}
	return out
}

// EvictIdle removes sessions idle past TTL from RAM after persisting their state to SQLite.
func (d *DAG) EvictIdle(ctx context.Context, now time.Time) int {
	d.mu.Lock()
	var evicted []*Session
	for sid, s := range d.sessions {
		s.mu.Lock()
		idle := now.Sub(s.updatedAt) > d.ttl && len(s.inFlight) == 0
		s.mu.Unlock()
		if idle {
			evicted = append(evicted, s)
			delete(d.sessions, sid)
		}
	}
	d.mu.Unlock()

	if d.persister != nil {
		for _, s := range evicted {
			snap := s.Snapshot()
			_ = d.persister.SaveSessionState(ctx, snap.SessionID, snap.ParentSessionID, uint8(snap.State))
		}
	}
	return len(evicted)
}

// JoinState monotonically elevates a session's state and records a causal ancestor node.
func (d *DAG) JoinState(ctx context.Context, sess *Session, add State, kind, server, tool, tier string) State {
	if sess == nil || add == StateClean {
		if sess != nil {
			return sess.State()
		}
		return StateClean
	}

	sess.mu.Lock()
	sess.state |= add
	sess.nodeSeq++
	node := AncestorNode{
		Node:   fmt.Sprintf("D%d", sess.nodeSeq),
		Kind:   kind,
		Server: server,
		Tool:   tool,
		Turn:   sess.turn,
		Tier:   tier,
		Label:  add.String(),
	}
	sess.ancestors = append(sess.ancestors, node)
	if add.IsTainted() && sess.injectionPoint == nil {
		cp := node
		sess.injectionPoint = &cp
	}
	newState := sess.state
	sid := sess.id
	psid := sess.parentID
	sess.updatedAt = time.Now()
	sess.mu.Unlock()

	if d.persister != nil {
		_ = d.persister.SaveSessionState(ctx, sid, psid, uint8(newState))
	}
	return newState
}

// RecordMCPToolReturn applies the F02 Two-Tier Confidentiality rule on an MCP tool return:
//   - Tier 1 (Opaque-Only Exemption): !sourceSensitive && allSecretsVirtualized && !plaintextSecret -> no Sensitive join.
//   - Tier 2 (Plaintext Sensitive Join): sourceSensitive || plaintextSecret -> mandatory Sensitive join.
//   - Untrusted source: mandatory Tainted join (records causal injection_point if first untrusted node).
func (d *DAG) RecordMCPToolReturn(ctx context.Context, sess *Session, server, tool string, sourceUntrusted, sourceSensitive, allSecretsVirtualized, plaintextSecret bool) State {
	var add State
	tier := ""
	if sourceUntrusted {
		add |= StateTainted
	}
	if sourceSensitive || plaintextSecret {
		add |= StateSensitive
		tier = "tier2_plaintext"
	} else if allSecretsVirtualized {
		tier = "tier1_opaque"
	}
	if add == StateClean {
		return sess.State()
	}
	return d.JoinState(ctx, sess, add, "mcp_tool", server, tool, tier)
}

// BeginSource registers an in-flight state-elevating source call for F06 Source Barrier protection.
func (d *DAG) BeginSource(sess *Session, server, tool string, declared State) uint64 {
	if sess == nil || declared == StateClean {
		return 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.nextInFlight++
	id := sess.nextInFlight
	sess.inFlight[id] = &inFlightSource{
		id:       id,
		server:   server,
		tool:     tool,
		declared: declared,
		done:     make(chan struct{}),
	}
	return id
}

// EndSource completes an in-flight source call and wakes all waiting F06 barriers.
func (d *DAG) EndSource(sess *Session, handle uint64) {
	if sess == nil || handle == 0 {
		return
	}
	sess.mu.Lock()
	src, ok := sess.inFlight[handle]
	if ok {
		delete(sess.inFlight, handle)
		close(src.done)
	}
	sess.mu.Unlock()
}

// WaitSourceBarrier enforces the F06 Per-Session Source Barrier before sink evaluation.
// Returns (effectiveState, waitMs, timedOut). On timeout while a source is still running,
// evaluates fail-closed as StateTaintedSensitive (IFC-001 v0.2 §1).
func (d *DAG) WaitSourceBarrier(ctx context.Context, sess *Session, sink registry.SinkClass, preset config.Preset) (State, int64, bool) {
	if sess == nil {
		return StateClean, 0, false
	}

	needsBarrier := sink == registry.SinkExternalEgress || sink == registry.SinkDestructive ||
		(sink == registry.SinkInternalWrite && (preset == config.PresetMedium || preset == config.PresetHard))

	sess.mu.Lock()
	if !needsBarrier || len(sess.inFlight) == 0 {
		eff := sess.state
		for _, src := range sess.inFlight {
			eff |= src.declared
		}
		sess.mu.Unlock()
		return eff, 0, false
	}

	waitChs := make([]chan struct{}, 0, len(sess.inFlight))
	for _, src := range sess.inFlight {
		if src.declared != StateClean {
			waitChs = append(waitChs, src.done)
		}
	}
	if len(waitChs) == 0 {
		eff := sess.state
		sess.mu.Unlock()
		return eff, 0, false
	}
	sess.mu.Unlock()

	start := time.Now()
	timer := time.NewTimer(d.barrierTimeout)
	defer timer.Stop()

	for _, ch := range waitChs {
		select {
		case <-ch:
		case <-timer.C:
			return StateTaintedSensitive, time.Since(start).Milliseconds(), true
		case <-ctx.Done():
			return StateTaintedSensitive, time.Since(start).Milliseconds(), true
		}
	}

	// All snapshotted in-flight sources finished; compute effective state with newly committed joins.
	return sess.EffectiveState(), time.Since(start).Milliseconds(), false
}

// RecordMemoryWrite joins session.state into memory_taint[server:namespace] (RAM + SQLite).
func (d *DAG) RecordMemoryWrite(ctx context.Context, sess *Session, server, namespace string) State {
	if namespace == "" {
		namespace = "default"
	}
	key := server + ":" + namespace
	sessState := StateClean
	if sess != nil {
		sessState = sess.State()
	}

	d.mu.Lock()
	cur := d.memoryTaint[key]
	if cur == StateClean && d.persister != nil {
		if mask, found, err := d.persister.LoadMemoryTaint(ctx, server, namespace); err == nil && found {
			cur = State(mask) & StateTaintedSensitive
		}
	}
	next := cur.Join(sessState)
	d.memoryTaint[key] = next
	d.mu.Unlock()

	if d.persister != nil {
		_ = d.persister.SaveMemoryTaint(ctx, server, namespace, uint8(next))
	}
	return next
}

// RecordMemoryRead joins memory_taint[server:namespace] into the reading session.
func (d *DAG) RecordMemoryRead(ctx context.Context, sess *Session, server, namespace string) State {
	if namespace == "" {
		namespace = "default"
	}
	key := server + ":" + namespace

	d.mu.RLock()
	nsState, ok := d.memoryTaint[key]
	d.mu.RUnlock()
	if !ok && d.persister != nil {
		mask, found, err := d.persister.LoadMemoryTaint(ctx, server, namespace)
		if err != nil {
			// Fail closed on DB read error so tainted memory is never treated as Clean.
			nsState = StateTaintedSensitive
		} else if found {
			nsState = State(mask) & StateTaintedSensitive
			d.mu.Lock()
			d.memoryTaint[key] |= nsState
			nsState = d.memoryTaint[key]
			d.mu.Unlock()
		}
	}
	if nsState == StateClean {
		return sess.State()
	}
	return d.JoinState(ctx, sess, nsState, "memory_read", server, "memory:"+namespace, "")
}

// SourcesToDeclaredState converts registry source classes into a declared 2-bit State.
func SourcesToDeclaredState(sources []registry.SourceClass) State {
	var st State
	for _, src := range sources {
		switch strings.ToLower(string(src)) {
		case string(registry.SourceUntrusted):
			st |= StateTainted
		case string(registry.SourceSensitive):
			st |= StateSensitive
		}
	}
	return st
}
