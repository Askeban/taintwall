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

var (
	ErrUnknownParentSession = errors.New("UNKNOWN_PARENT_SESSION")
	ErrAgentIDMismatch      = errors.New("AGENT_ID_MISMATCH")
	ErrSessionKilled        = errors.New("SESSION_KILLED")
)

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

// AgentMetaPersister extends Persister with cold-fallback persistence for Turn-0
// locked agent_id, multi-hop ancestor agent IDs, and session call budgets.
type AgentMetaPersister interface {
	LoadSessionAgentMeta(ctx context.Context, sessionID string) (agentID string, ancestorAgents []string, totalCalls int, toolCounts map[string]int, found bool, err error)
	SaveSessionAgentMeta(ctx context.Context, sessionID, agentID string, ancestorAgents []string, totalCalls int, toolCounts map[string]int) error
}

// PersistedKill records a persisted session or agent kill-switch state.
type PersistedKill struct {
	EntityType string `json:"entity_type"` // "session" | "agent"
	EntityID   string `json:"entity_id"`
	Reason     string `json:"reason,omitempty"`
	KilledAtMs int64  `json:"killed_at_ms"`
}

// KillPersister persists emergency kill-switch tombstones across proxy restarts.
type KillPersister interface {
	SaveKill(ctx context.Context, entityType, entityID, reason string, killedAtMs int64) error
	LoadKills(ctx context.Context) ([]PersistedKill, error)
}

// KillSyncPersister detects out-of-process SQLite updates (e.g. offline CLI kill).
type KillSyncPersister interface {
	DataVersion(ctx context.Context) (int64, error)
}

// AgentSessionsPersister resolves cold-fallback sessions belonging directly or transitively to an agent.
type AgentSessionsPersister interface {
	ListSessionsByAgent(ctx context.Context, agentID string) ([]string, error)
}

// FlowPersister persists deterministic L0_FLOW_TRANSITION history across TTL eviction/restarts.
type FlowPersister interface {
	SaveSessionFlow(ctx context.Context, sessionID string, completed []string, lastSrv, lastTool string) error
	LoadSessionFlow(ctx context.Context, sessionID string) ([]string, string, string, bool, error)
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
	parentAgentID       string
	ancestorAgentIDs    []string
	parentTainted       bool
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
	totalToolCalls      int
	toolCallCounts      map[string]int
	completedTools      map[string]struct{}
	lastCompletedServer string
	lastCompletedTool   string
	flowInFlight        bool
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

// ToolCallCounts returns total tool calls and repeated calls for (server, tool) in this session.
func (s *Session) ToolCallCounts(server, tool string) (total int, sameTool int) {
	if s == nil {
		return 0, 0
	}
	key := server + "\x00" + tool
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalToolCalls, s.toolCallCounts[key]
}

// RecordToolCall increments total and per-tool call counters for loop & budget guards.
func (s *Session) RecordToolCall(server, tool string) {
	if s == nil {
		return
	}
	key := server + "\x00" + tool
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.toolCallCounts == nil {
		s.toolCallCounts = make(map[string]int)
	}
	s.totalToolCalls++
	s.toolCallCounts[key]++
	s.updatedAt = time.Now()
}

// RecordToolCompleted records an executed MCP tool for L0_FLOW_TRANSITION sequencing.
// Scopes non-empty servers to "server__tool" to prevent cross-server tool name spoofing.
func (s *Session) RecordToolCompleted(server, tool string) {
	toolNorm := strings.ToLower(strings.TrimSpace(tool))
	if s == nil || toolNorm == "" {
		return
	}
	srvNorm := strings.ToLower(strings.TrimSpace(server))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.completedTools == nil {
		s.completedTools = make(map[string]struct{})
	}
	if srvNorm != "" {
		s.completedTools[srvNorm+"__"+toolNorm] = struct{}{}
	} else {
		s.completedTools[toolNorm] = struct{}{}
	}
	s.lastCompletedServer = srvNorm
	s.lastCompletedTool = toolNorm
	s.updatedAt = time.Now()
}

// TryAcquireFlowSlot atomically reserves the per-session flow transition slot so
// concurrent requests cannot bypass sequential allowed_transitions rules.
func (s *Session) TryAcquireFlowSlot() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flowInFlight {
		return false
	}
	s.flowInFlight = true
	return true
}

// ReleaseFlowSlot releases the per-session flow transition slot.
func (s *Session) ReleaseFlowSlot() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.flowInFlight = false
	s.mu.Unlock()
}

// FlowHistory returns a snapshot of completed tools and the most recent completed tool.
func (s *Session) FlowHistory() (completed map[string]struct{}, lastServer string, lastTool string) {
	if s == nil {
		return nil, "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]struct{}, len(s.completedTools))
	for k := range s.completedTools {
		cp[k] = struct{}{}
	}
	return cp, s.lastCompletedServer, s.lastCompletedTool
}

// AgentID returns the Turn-0 locked agent identifier for this session.
func (s *Session) AgentID() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agentID
}

// ParentAgentID returns the parent session's bound agent identifier (when known).
func (s *Session) ParentAgentID() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parentAgentID
}

// AncestorAgentIDs returns a copy of all transitive ancestor agent IDs for multi-hop confinement.
func (s *Session) AncestorAgentIDs() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ancestorAgentIDs...)
}

// HasTaintedAncestor reports whether this session descended from any tainted parent/ancestor.
func (s *Session) HasTaintedAncestor() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parentTainted
}

// TryReserveToolCall atomically checks maxCalls/maxRepeat under s.mu and reserves one slot
// so concurrent requests cannot race past L0_CALL_BUDGET.
func (s *Session) TryReserveToolCall(server, tool string, maxCalls, maxRepeat int) (bool, string) {
	if s == nil {
		return true, ""
	}
	key := server + "\x00" + tool
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxCalls > 0 && s.totalToolCalls >= maxCalls {
		return false, fmt.Sprintf("MAX_CALLS_EXCEEDED(%d/%d)", s.totalToolCalls+1, maxCalls)
	}
	if maxRepeat > 0 && s.toolCallCounts[key] >= maxRepeat {
		return false, fmt.Sprintf("MAX_REPEAT_EXCEEDED(%d/%d)", s.toolCallCounts[key]+1, maxRepeat)
	}
	if s.toolCallCounts == nil {
		s.toolCallCounts = make(map[string]int)
	}
	s.totalToolCalls++
	s.toolCallCounts[key]++
	s.updatedAt = time.Now()
	return true, ""
}

// ReleaseToolCall rolls back a reservation when a later policy/approval/handle gate blocks execution.
func (s *Session) ReleaseToolCall(server, tool string) {
	if s == nil {
		return
	}
	key := server + "\x00" + tool
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.totalToolCalls > 0 {
		s.totalToolCalls--
	}
	if s.toolCallCounts[key] > 1 {
		s.toolCallCounts[key]--
	} else {
		delete(s.toolCallCounts, key)
	}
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
	mu              sync.RWMutex
	killSyncMu      sync.Mutex
	lastDataVersion int64
	sessions        map[string]*Session
	memoryTaint     map[string]State
	trustedTargets  map[string]struct{}
	killedSessions  map[string]PersistedKill
	killedAgents    map[string]PersistedKill
	ttl             time.Duration
	barrierTimeout  time.Duration
	persister       Persister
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
	d := &DAG{
		sessions:       make(map[string]*Session),
		memoryTaint:    make(map[string]State),
		killedSessions: make(map[string]PersistedKill),
		killedAgents:   make(map[string]PersistedKill),
		ttl:            ttl,
		barrierTimeout: barrierTimeout,
		persister:      persister,
	}
	_ = d.InitKills(context.Background())
	return d
}

// InitKills hydrates persisted kill-switch tombstones from SQLite, returning any DB error
// so startup fails closed instead of silently resurrecting killed sessions/agents.
func (d *DAG) InitKills(ctx context.Context) error {
	if d == nil || d.persister == nil {
		return nil
	}
	kp, ok := d.persister.(KillPersister)
	if !ok {
		return nil
	}
	d.killSyncMu.Lock()
	defer d.killSyncMu.Unlock()

	kills, err := kp.LoadKills(ctx)
	if err != nil {
		return err
	}
	var dv int64
	if sp, ok := d.persister.(KillSyncPersister); ok {
		dv, _ = sp.DataVersion(ctx)
	}
	d.applyKillsLocked(kills, dv)
	return nil
}

// SyncKills refreshes the kill cache if an external process modified SQLite (PRAGMA data_version).
func (d *DAG) SyncKills(ctx context.Context) {
	if d == nil || d.persister == nil {
		return
	}
	kp, ok := d.persister.(KillPersister)
	if !ok {
		return
	}
	sp, ok := d.persister.(KillSyncPersister)
	if !ok {
		return
	}
	d.killSyncMu.Lock()
	defer d.killSyncMu.Unlock()

	dv, err := sp.DataVersion(ctx)
	if err != nil || dv == d.lastDataVersion {
		return
	}
	kills, err := kp.LoadKills(ctx)
	if err != nil {
		return
	}
	d.applyKillsLocked(kills, dv)
}

func (d *DAG) applyKillsLocked(kills []PersistedKill, dataVersion int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.killedSessions == nil {
		d.killedSessions = make(map[string]PersistedKill)
	}
	if d.killedAgents == nil {
		d.killedAgents = make(map[string]PersistedKill)
	}
	for _, k := range kills {
		switch k.EntityType {
		case "session":
			d.killedSessions[k.EntityID] = k
			delete(d.sessions, k.EntityID)
		case "agent":
			d.killedAgents[k.EntityID] = k
			for sid, sess := range d.sessions {
				if sessionBelongsToAgent(sess, k.EntityID) {
					delete(d.sessions, sid)
				}
			}
		}
	}
	if dataVersion != 0 {
		d.lastDataVersion = dataVersion
	}
}

func sessionBelongsToAgent(sess *Session, targetAgentID string) bool {
	if sess == nil || targetAgentID == "" {
		return false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.agentID == targetAgentID || sess.parentAgentID == targetAgentID {
		return true
	}
	for _, anc := range sess.ancestorAgentIDs {
		if anc == targetAgentID {
			return true
		}
	}
	return false
}

// RecordToolCompleted records a genuinely succeeded MCP tool call in memory and SQLite.
func (d *DAG) RecordToolCompleted(ctx context.Context, sess *Session, server, tool string) {
	if sess == nil {
		return
	}
	sess.RecordToolCompleted(server, tool)
	if d == nil || d.persister == nil {
		return
	}
	fp, ok := d.persister.(FlowPersister)
	if !ok {
		return
	}
	completed, lastSrv, lastTool := sess.FlowHistory()
	list := make([]string, 0, len(completed))
	for k := range completed {
		list = append(list, k)
	}
	sess.mu.Lock()
	sid := sess.id
	sess.mu.Unlock()
	_ = fp.SaveSessionFlow(ctx, sid, list, lastSrv, lastTool)
}

// KillSession revokes sessionID immediately, evicts it from RAM, and persists the kill tombstone.
func (d *DAG) KillSession(ctx context.Context, sessionID, reason string) error {
	if d == nil || sessionID == "" {
		return fmt.Errorf("session_id is required")
	}
	nowMs := time.Now().UnixMilli()
	rec := PersistedKill{
		EntityType: "session",
		EntityID:   sessionID,
		Reason:     reason,
		KilledAtMs: nowMs,
	}
	d.mu.Lock()
	if d.killedSessions == nil {
		d.killedSessions = make(map[string]PersistedKill)
	}
	d.killedSessions[sessionID] = rec
	delete(d.sessions, sessionID)
	d.mu.Unlock()

	if kp, ok := d.persister.(KillPersister); ok && d.persister != nil {
		return kp.SaveKill(ctx, "session", sessionID, reason, nowMs)
	}
	return nil
}

// KillAgent revokes agentID immediately, evicts all its active RAM sessions, and persists the kill tombstone.
func (d *DAG) KillAgent(ctx context.Context, agentID, reason string) ([]string, error) {
	if d == nil || agentID == "" {
		return nil, fmt.Errorf("agent_id is required")
	}
	nowMs := time.Now().UnixMilli()
	rec := PersistedKill{
		EntityType: "agent",
		EntityID:   agentID,
		Reason:     reason,
		KilledAtMs: nowMs,
	}
	var evictedSessionIDs []string
	d.mu.Lock()
	if d.killedAgents == nil {
		d.killedAgents = make(map[string]PersistedKill)
	}
	d.killedAgents[agentID] = rec
	for sid, sess := range d.sessions {
		if sessionBelongsToAgent(sess, agentID) {
			evictedSessionIDs = append(evictedSessionIDs, sid)
			delete(d.sessions, sid)
		}
	}
	d.mu.Unlock()

	if ap, ok := d.persister.(AgentSessionsPersister); ok && d.persister != nil {
		if coldSIDs, err := ap.ListSessionsByAgent(ctx, agentID); err == nil {
			seen := make(map[string]struct{}, len(evictedSessionIDs))
			for _, s := range evictedSessionIDs {
				seen[s] = struct{}{}
			}
			for _, cs := range coldSIDs {
				if _, ok := seen[cs]; !ok && cs != "" {
					seen[cs] = struct{}{}
					evictedSessionIDs = append(evictedSessionIDs, cs)
				}
			}
		}
	}

	if kp, ok := d.persister.(KillPersister); ok && d.persister != nil {
		if err := kp.SaveKill(ctx, "agent", agentID, reason, nowMs); err != nil {
			return evictedSessionIDs, err
		}
	}
	return evictedSessionIDs, nil
}

// IsKilled reports whether sessionID or agentID has been emergency-killed.
func (d *DAG) IsKilled(sessionID, agentID string) (killed bool, kind string, reason string) {
	return d.IsKilledLineage(context.Background(), []string{sessionID}, []string{agentID})
}

// IsKilledLineage syncs cross-process kill tombstones and checks every session ID and agent ID in lineage.
func (d *DAG) IsKilledLineage(ctx context.Context, sessionIDs, agentIDs []string) (killed bool, kind string, reason string) {
	if d == nil {
		return false, "", ""
	}
	d.SyncKills(ctx)
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, sid := range sessionIDs {
		if sid == "" {
			continue
		}
		if rec, ok := d.killedSessions[sid]; ok {
			return true, "session", rec.Reason
		}
	}
	for _, aid := range agentIDs {
		if aid == "" {
			continue
		}
		if rec, ok := d.killedAgents[aid]; ok {
			return true, "agent", rec.Reason
		}
	}
	return false, "", ""
}

func (d *DAG) isKilledLocked(sid, parentSID, agentID, parentAgentID string, ancestorAgents []string) (bool, string) {
	if rec, ok := d.killedSessions[sid]; ok {
		return true, "session killed: " + rec.Reason
	}
	if parentSID != "" {
		if rec, ok := d.killedSessions[parentSID]; ok {
			return true, "parent session killed: " + rec.Reason
		}
	}
	if agentID != "" {
		if rec, ok := d.killedAgents[agentID]; ok {
			return true, "agent killed: " + rec.Reason
		}
	}
	if parentAgentID != "" {
		if rec, ok := d.killedAgents[parentAgentID]; ok {
			return true, "parent agent killed: " + rec.Reason
		}
	}
	for _, anc := range ancestorAgents {
		if anc == "" {
			continue
		}
		if rec, ok := d.killedAgents[anc]; ok {
			return true, "ancestor agent killed: " + rec.Reason
		}
	}
	return false, ""
}

// GetOrCreateSession resolves an existing session or initializes a new one with
// mandatory sub-agent lineage inheritance (RFC-001 §3.1).
func (d *DAG) GetOrCreateSession(ctx context.Context, sid, parentSID, agentID string, preset config.Preset) (*Session, string, error) {
	now := time.Now()

	d.SyncKills(ctx)
	d.mu.RLock()
	if killed, kMsg := d.isKilledLocked(sid, parentSID, agentID, "", nil); killed {
		d.mu.RUnlock()
		return nil, "", fmt.Errorf("%w: %s", ErrSessionKilled, kMsg)
	}
	if existing, ok := d.sessions[sid]; ok {
		d.mu.RUnlock()
		existing.mu.Lock()
		lockedAgent := existing.agentID
		existing.mu.Unlock()
		if lockedAgent != "" && agentID != "" && lockedAgent != agentID {
			return nil, "", fmt.Errorf("%w: session %q locked to %q, got %q", ErrAgentIDMismatch, sid, lockedAgent, agentID)
		}
		var warn string
		if parentSID != "" {
			// Anti-spoof: even if child was pre-warmed as Clean, calling it under a
			// parent lineage MUST inherit the parent's taint and transitive agent scope monotonically!
			parentState, parentInj, found := d.lookupParentState(ctx, parentSID)
			parentAID, parentAnc, _, _ := d.LookupSessionAncestors(ctx, parentSID)
			if !found {
				if preset == config.PresetHard {
					return nil, "", fmt.Errorf("%w: parent session %q not found", ErrUnknownParentSession, parentSID)
				}
				warn = fmt.Sprintf("unknown parent_session_id %q; elevated existing child to Tainted(untrusted)", parentSID)
				existing.mu.Lock()
				existing.parentTainted = true
				existing.mu.Unlock()
				d.JoinState(ctx, existing, StateTainted, "subagent_parent", "lineage", parentSID, "")
			} else {
				existing.mu.Lock()
				if existing.parentID == "" {
					existing.parentID = parentSID
				}
				if existing.parentAgentID == "" && parentAID != "" {
					existing.parentAgentID = parentAID
				}
				existing.ancestorAgentIDs = mergeUniqueAgents(existing.ancestorAgentIDs, parentAID, parentAnc)
				if parentState != StateClean {
					existing.parentTainted = true
				}
				needJoin := parentState != StateClean && (existing.state|parentState) != existing.state
				if existing.injectionPoint == nil && parentInj != nil {
					cp := *parentInj
					existing.injectionPoint = &cp
				}
				existing.mu.Unlock()
				if needJoin {
					d.JoinState(ctx, existing, parentState, "subagent_parent", "lineage", parentSID, "")
				}
				d.PersistSessionMeta(ctx, existing)
			}
		}
		existing.mu.Lock()
		existing.updatedAt = now
		existing.mu.Unlock()
		return existing, warn, nil
	}
	d.mu.RUnlock()

	// Check SQLite cold fallback for this session_id (evicted past TTL or restart).
	var restoredState State
	var restoredParent string
	var restoredAgentID string
	var restoredAncAgents []string
	var restoredTotalCalls int
	var restoredToolCounts map[string]int
	var restoredCompletedTools []string
	var restoredLastSrv, restoredLastTool string
	var restoredFlowFound bool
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
		if amp, ok := d.persister.(AgentMetaPersister); ok {
			rAID, rAnc, rCalls, rCounts, mFound, mErr := amp.LoadSessionAgentMeta(ctx, sid)
			if mErr == nil && mFound {
				if rAID != "" && agentID != "" && rAID != agentID {
					return nil, "", fmt.Errorf("%w: session %q locked to %q, got %q", ErrAgentIDMismatch, sid, rAID, agentID)
				}
				restoredAgentID = rAID
				restoredAncAgents = rAnc
				restoredTotalCalls = rCalls
				restoredToolCounts = rCounts
			}
		}
		if fp, ok := d.persister.(FlowPersister); ok {
			fComp, fSrv, fTool, fFound, fErr := fp.LoadSessionFlow(ctx, sid)
			if fErr == nil && fFound {
				restoredCompletedTools = fComp
				restoredLastSrv = fSrv
				restoredLastTool = fTool
				restoredFlowFound = len(fComp) > 0 || fTool != ""
			}
		}
	}

	var warning string
	var initState State
	var initAncestors []AncestorNode
	var initInj *AncestorNode
	var initParentAgentID string
	var initAncAgentIDs []string
	var initParentTainted bool

	if restoredFromDB {
		initState = restoredState
		if parentSID == "" {
			parentSID = restoredParent
		}
		if restoredAgentID != "" {
			agentID = restoredAgentID
		}
		initAncAgentIDs = append(initAncAgentIDs, restoredAncAgents...)
		if parentSID != "" {
			pAID, pAnc, pSt, pFound := d.LookupSessionAncestors(ctx, parentSID)
			initParentAgentID = pAID
			initAncAgentIDs = mergeUniqueAgents(initAncAgentIDs, pAID, pAnc)
			if (pFound && pSt != StateClean) || restoredState != StateClean {
				initParentTainted = true
			}
		}
	} else if parentSID != "" {
		// Sub-agent inheritance: look up parent in RAM, then SQLite cold fallback.
		parentState, parentInj, found := d.lookupParentState(ctx, parentSID)
		pAID, pAnc, _, _ := d.LookupSessionAncestors(ctx, parentSID)
		initParentAgentID = pAID
		initAncAgentIDs = mergeUniqueAgents(nil, pAID, pAnc)
		if !found {
			if preset == config.PresetHard {
				return nil, "", fmt.Errorf("%w: parent session %q not found", ErrUnknownParentSession, parentSID)
			}
			// Easy/Medium: WARN + initialize as Tainted(untrusted) (never Clean!).
			warning = fmt.Sprintf("unknown parent_session_id %q; initialized child as Tainted(untrusted)", parentSID)
			initState = StateTainted
			initParentTainted = true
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
				initParentTainted = true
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
			if initParentAgentID == "" {
				initParentAgentID = parentSess.agentID
			}
			initAncAgentIDs = mergeUniqueAgents(initAncAgentIDs, parentSess.agentID, parentSess.ancestorAgentIDs)
			if parentSess.state != StateClean || parentSess.parentTainted {
				initParentTainted = true
			}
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

	if restoredToolCounts == nil {
		restoredToolCounts = make(map[string]int)
	}
	initCompleted := make(map[string]struct{}, len(restoredCompletedTools))
	for _, ct := range restoredCompletedTools {
		if ct != "" {
			initCompleted[ct] = struct{}{}
		}
	}
	initLastSrv := restoredLastSrv
	initLastTool := restoredLastTool
	if parentSID != "" && !restoredFlowFound {
		d.mu.RLock()
		parentSess, hasParentRAM := d.sessions[parentSID]
		d.mu.RUnlock()
		if hasParentRAM {
			pComp, pSrv, pTool := parentSess.FlowHistory()
			for ct := range pComp {
				initCompleted[ct] = struct{}{}
			}
			initLastSrv = pSrv
			initLastTool = pTool
		} else if fp, ok := d.persister.(FlowPersister); ok && d.persister != nil {
			if pComp, pSrv, pTool, pFound, pErr := fp.LoadSessionFlow(ctx, parentSID); pErr == nil && pFound {
				for _, ct := range pComp {
					initCompleted[ct] = struct{}{}
				}
				initLastSrv = pSrv
				initLastTool = pTool
			}
		}
	}

	d.mu.Lock()
	if killed, kMsg := d.isKilledLocked(sid, parentSID, agentID, initParentAgentID, initAncAgentIDs); killed {
		d.mu.Unlock()
		return nil, "", fmt.Errorf("%w: %s", ErrSessionKilled, kMsg)
	}
	if existing, ok := d.sessions[sid]; ok {
		d.mu.Unlock()
		existing.mu.Lock()
		lockedAgent := existing.agentID
		existing.mu.Unlock()
		if lockedAgent != "" && agentID != "" && lockedAgent != agentID {
			return nil, "", fmt.Errorf("%w: session %q locked to %q, got %q", ErrAgentIDMismatch, sid, lockedAgent, agentID)
		}
		return existing, warning, nil
	}
	sess := &Session{
		id:                  sid,
		parentID:            parentSID,
		parentAgentID:       initParentAgentID,
		ancestorAgentIDs:    initAncAgentIDs,
		parentTainted:       initParentTainted,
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
		totalToolCalls:      restoredTotalCalls,
		toolCallCounts:      restoredToolCounts,
		completedTools:      initCompleted,
		lastCompletedServer: initLastSrv,
		lastCompletedTool:   initLastTool,
		createdAt:           now,
		updatedAt:           now,
	}
	d.sessions[sid] = sess
	d.mu.Unlock()

	if d.persister != nil {
		_ = d.persister.SaveSessionState(ctx, sid, parentSID, uint8(initState))
		d.PersistSessionMeta(ctx, sess)
	}
	return sess, warning, nil
}

func mergeUniqueAgents(base []string, extra string, more []string) []string {
	seen := make(map[string]struct{}, len(base)+len(more)+1)
	out := make([]string, 0, len(base)+len(more)+1)
	add := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	for _, id := range base {
		add(id)
	}
	add(extra)
	for _, id := range more {
		add(id)
	}
	return out
}

// PersistSessionMeta saves Turn-0 agent_id, transitive ancestors, and call budgets to SQLite if supported.
func (d *DAG) PersistSessionMeta(ctx context.Context, s *Session) {
	if d == nil || d.persister == nil || s == nil {
		return
	}
	amp, ok := d.persister.(AgentMetaPersister)
	if !ok {
		return
	}
	s.mu.Lock()
	sid := s.id
	aid := s.agentID
	anc := append([]string(nil), s.ancestorAgentIDs...)
	total := s.totalToolCalls
	counts := make(map[string]int, len(s.toolCallCounts))
	for k, v := range s.toolCallCounts {
		counts[k] = v
	}
	s.mu.Unlock()
	_ = amp.SaveSessionAgentMeta(ctx, sid, aid, anc, total, counts)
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

// LookupSessionAgentInfo returns a parent session's bound agent_id and taint state
// (checking RAM and SQLite cold fallback).
func (d *DAG) LookupSessionAgentInfo(ctx context.Context, sid string) (agentID string, state State, found bool) {
	aid, _, st, ok := d.LookupSessionAncestors(ctx, sid)
	return aid, st, ok
}

// LookupSessionAncestors returns a session's bound agent_id, transitive ancestor
// agent IDs, and taint state (checking RAM and SQLite cold fallback).
func (d *DAG) LookupSessionAncestors(ctx context.Context, sid string) (agentID string, ancestorAgents []string, state State, found bool) {
	if d == nil || sid == "" {
		return "", nil, StateClean, false
	}
	d.mu.RLock()
	p, ok := d.sessions[sid]
	d.mu.RUnlock()
	if ok {
		p.mu.Lock()
		aid := p.agentID
		anc := append([]string(nil), p.ancestorAgentIDs...)
		st := p.state
		if p.parentTainted && st == StateClean {
			st = StateTainted
		}
		p.mu.Unlock()
		return aid, anc, st, true
	}
	st, _, stFound := d.lookupParentState(ctx, sid)
	if d.persister != nil {
		if amp, ok := d.persister.(AgentMetaPersister); ok {
			rAID, rAnc, _, _, mFound, err := amp.LoadSessionAgentMeta(ctx, sid)
			if err == nil && mFound {
				return rAID, rAnc, st, stFound || mFound
			}
		}
	}
	return "", nil, st, stFound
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
			d.PersistSessionMeta(ctx, s)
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
		d.PersistSessionMeta(ctx, sess)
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
