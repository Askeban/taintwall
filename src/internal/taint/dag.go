// Package taint implements the 2-bit monotonic session lattice (IFC-001 v0.2),
// F02 Two-Tier Confidentiality joins, F06 per-session Source Barrier, sub-agent
// lineage inheritance with SQLite cold fallback, and MCP memory/RAG taint.
package taint

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/registry"
)

// State is the 3-bit monotonic product lattice L_session (IFC-001 v0.4).
// Bit 0 (0b001) = Sensitive (C1 context); Bit 1 (0b010) = Tainted (untrusted);
// Bit 2 (0b100) = Secret (C2 raw secret / credential, implies Bit 0).
type State uint8

const (
	StateClean            State = 0b000
	StateSensitive        State = 0b001
	StateTainted          State = 0b010
	StateTaintedSensitive State = 0b011
	StateSecretBit        State = 0b100
	StateSecret           State = StateSensitive | StateSecretBit
	StateTaintedSecret    State = StateTaintedSensitive | StateSecretBit
	StateMaskAll          State = StateTaintedSecret
)

// Join computes the monotonic lattice least upper bound (a ⊔ b).
func (s State) Join(other State) State { return s | other }

func (s State) IsTainted() bool   { return (s & StateTainted) != 0 }
func (s State) IsSensitive() bool { return (s & (StateSensitive | StateSecretBit)) != 0 }
func (s State) IsSecret() bool    { return (s & StateSecretBit) != 0 }

// Base2Bit projects a 3-bit lattice value onto the 2-bit preset matrix axis.
func (s State) Base2Bit() State {
	base := s & StateTaintedSensitive
	if s.IsSecret() {
		base |= StateSensitive
	}
	return base
}

// ConfTier returns the 3-tier confidentiality classification ("C0_NONE", "C1_CONTEXT", "C2_SECRET").
func (s State) ConfTier() string {
	if s.IsSecret() {
		return "C2_SECRET"
	}
	if s.IsSensitive() {
		return "C1_CONTEXT"
	}
	return "C0_NONE"
}

func (s State) String() string {
	switch s {
	case StateClean:
		return "Clean"
	case StateSensitive:
		return "Sensitive"
	case StateSecret:
		return "Sensitive+Secret"
	case StateTainted:
		return "Tainted(untrusted)"
	case StateTaintedSensitive:
		return "Tainted+Sensitive"
	case StateTaintedSecret:
		return "Tainted+Secret"
	default:
		if s.IsTainted() && s.IsSecret() {
			return "Tainted+Secret"
		}
		if s.IsTainted() && s.IsSensitive() {
			return "Tainted+Sensitive"
		}
		if s.IsSecret() {
			return "Sensitive+Secret"
		}
		return "Tainted+Secret"
	}
}

var (
	ErrUnknownParentSession  = errors.New("UNKNOWN_PARENT_SESSION")
	ErrAgentIDMismatch       = errors.New("AGENT_ID_MISMATCH")
	ErrSessionKilled         = errors.New("SESSION_KILLED")
	ErrPrincipalMismatch     = errors.New("PRINCIPAL_MISMATCH")
	ErrTraceIDMismatch       = errors.New("TRACE_ID_MISMATCH")
	ErrTraceParticipantLimit = errors.New("TRACE_PARTICIPANT_LIMIT")
	ErrTraceCapacityExceeded = errors.New("TRACE_CAPACITY_EXCEEDED")
)

// AncestorNode records one causal taint transition in a session's DAG.
type AncestorNode struct {
	Node   string `json:"node"` // e.g., D1, D2, MEM1, P1
	Kind   string `json:"kind"` // mcp_tool | unmonitored_tool | user_input | subagent_parent | memory_read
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

// PrincipalPersister persists immutable Turn-0 principal_tier, caller_role, and principal_locked
// across TTL eviction or proxy restarts (RFC-004 / CWE-863).
type PrincipalPersister interface {
	SaveSessionPrincipal(ctx context.Context, sessionID, tier, role string, locked bool) error
	LoadSessionPrincipal(ctx context.Context, sessionID string) (tier, role string, locked, found bool, err error)
}

// SessionBindingPersister persists immutable session-level trace binding, declared_principal_tier,
// and strict ancestor scope flags across TTL eviction and proxy restarts (RFC-006).
type SessionBindingPersister interface {
	SaveSessionBinding(ctx context.Context, sessionID, declaredTier, traceID string, traceCorrelated, strictScopeAncestors bool) error
	LoadSessionBinding(ctx context.Context, sessionID string) (declaredTier, traceID string, traceCorrelated, strictScopeAncestors, found bool, err error)
}

// Mask returns the bounded 3-bit lattice mask as uint8 (State is already uint8).
func (s State) Mask() uint8 {
	return byte(s & StateMaskAll)
}

// LocalStatePersister atomically persists both aggregate session taint and locally acquired
// session taint in a single database statement so a partial write can never leave local_state_mask stale (RFC-006).
type LocalStatePersister interface {
	SaveSessionStatesAtomic(ctx context.Context, sessionID, parentID string, stateMask, localStateMask uint8) error
	LoadSessionLocalState(ctx context.Context, sessionID string) (localStateMask uint8, tracked bool, err error)
}

type inFlightSource struct {
	id       uint64
	server   string
	tool     string
	declared State
	done     chan struct{}
}

const (
	MaxBlockedMCPCallIDs      = 256
	MaxBlockedToolResultBytes = 1024
)

// BlockedCallRecord binds a locally denied/approval-gated MCP tool call ID to
// Taintwall's decision metadata for anti-spoof F04 verification.
type BlockedCallRecord struct {
	DecisionID       string
	RuleID           string
	Reason           string
	ToolName         string
	ErrorCode        int
	Consumed         bool
	ConsumedByCallID string
	ContentHash      [32]byte
}

// Session holds the per-session taint DAG state, F04/F05/F08 tracking maps, and F06 barrier state.
type Session struct {
	mu                    sync.Mutex
	id                    string
	parentID              string
	parentAgentID         string
	ancestorAgentIDs      []string
	parentTainted         bool
	agentID               string
	traceID               string
	traceCorrelated       bool
	traceTTL              time.Duration
	traceImportedState    State
	strictScopeAncestors  bool
	declaredPrincipalTier string
	principalTier         string
	callerRole            string
	principalLocked       bool
	principalReady        chan struct{}
	state                 State
	localState            State // locally acquired taint (excludes purely trace-imported taint; RFC-006 M4)
	stateDirty            bool  // true when last durable session state save failed (pins in RAM & retried before correlation)
	principalDirty        bool  // true until locked/tightened principal_tier is durably persisted
	bindingDirty          bool  // true until initial declared_principal_tier/trace binding is durably persisted
	turn                  int
	nodeSeq               int
	ancestors             []AncestorNode
	injectionPoint        *AncestorNode
	localInjectionPoint   *AncestorNode
	inFlight              map[uint64]*inFlightSource
	nextInFlight          uint64
	verifyMu               sync.Mutex // serializes per-session F04 peer verification + pin commit (RFC-007)
	knownMCPCallIDs        map[string]struct{}
	blockedMCPCallIDs      map[string]*BlockedCallRecord
	monitoredSlots         []*monitoredResultSlot
	monitoredHashIndex     map[[32]byte][]*monitoredResultSlot
	nextMonitoredSlotID    uint64
	pinnedMonitoredCallIDs map[string][32]byte
	llmToolCallNames       map[string]string
	llmToolCallNameOrder   []string
	historicalToolNames    map[string]struct{}
	lastMsgCount          int
	msgPrefixHash         [32]byte
	provenanceURLs        map[string]struct{}
	provenanceEntities    map[string]struct{}
	provenanceCleanText   string
	provenanceBrandTokens map[string]struct{}
	provenanceDates       map[string]struct{}
	untrustedURLs         map[string]struct{}
	untrustedEntities     map[string]struct{}
	untrustedText         string
	hasM1                 atomic.Bool
	hasM1Phrase           atomic.Bool
	totalToolCalls        int
	toolCallCounts        map[string]int
	flowGrantCounts       map[string]int
	hitlDenialsByTool     map[string]int
	hitlTotalCount        int
	completedTools        map[string]struct{}
	lastCompletedServer   string
	lastCompletedTool     string
	flowInFlight          bool
	createdAt             time.Time
	updatedAt             time.Time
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

// BoundTrace returns the session's durably bound W3C traceparent trace_id and correlation flag.
func (s *Session) BoundTrace() (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.traceID, s.traceCorrelated
}

// HasTaintedAncestor reports whether ancestor scope/confinement applies to this session
// (either via a tainted parent/ancestor or strict RFC-006 traceparent_inherit_scope).
func (s *Session) HasTaintedAncestor() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parentTainted || s.strictScopeAncestors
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

// RecordHITLDenial increments the per-(server, tool) explicit HITL denial counter and returns the new total.
func (s *Session) RecordHITLDenial(server, tool string) int {
	if s == nil {
		return 0
	}
	key := server + "\x00" + tool
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hitlDenialsByTool == nil {
		s.hitlDenialsByTool = make(map[string]int)
	}
	s.hitlDenialsByTool[key]++
	return s.hitlDenialsByTool[key]
}

// HITLDenialsForTool returns the number of explicit HITL denials for (server, tool) in this session.
func (s *Session) HITLDenialsForTool(server, tool string) int {
	if s == nil {
		return 0
	}
	key := server + "\x00" + tool
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hitlDenialsByTool[key]
}

// RecordHITLRequest increments the total HITL escalations in this session and returns the new count.
func (s *Session) RecordHITLRequest() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hitlTotalCount++
	return s.hitlTotalCount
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

const maxFlowGrantCounters = 64

// TryReserveFlowGrant atomically checks maxCalls under s.mu and reserves one invocation
// for a Layer 1.5 allow_flows grant so concurrent calls cannot race past max_calls.
func (s *Session) TryReserveFlowGrant(grantID string, maxCalls int) bool {
	if s == nil || grantID == "" || maxCalls <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flowGrantCounts == nil {
		s.flowGrantCounts = make(map[string]int, 8)
	}
	if cur := s.flowGrantCounts[grantID]; cur >= maxCalls {
		return false
	}
	if _, exists := s.flowGrantCounts[grantID]; !exists && len(s.flowGrantCounts) >= maxFlowGrantCounters {
		return false
	}
	s.flowGrantCounts[grantID]++
	s.updatedAt = time.Now()
	return true
}

// ReleaseFlowGrant rolls back a Layer 1.5 grant reservation when a downstream gate blocks execution.
func (s *Session) ReleaseFlowGrant(grantID string) {
	if s == nil || grantID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur := s.flowGrantCounts[grantID]; cur > 1 {
		s.flowGrantCounts[grantID]--
	} else {
		delete(s.flowGrantCounts, grantID)
	}
}

// FlowGrantCountsSnapshot returns a safe copy of per-grant execution counts for policy evaluation.
func (s *Session) FlowGrantCountsSnapshot() map[string]int {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.flowGrantCounts) == 0 {
		return nil
	}
	cp := make(map[string]int, len(s.flowGrantCounts))
	for k, v := range s.flowGrantCounts {
		cp[k] = v
	}
	return cp
}

// TaintSources returns all unique tainting sources in causal DAG order for closed-world
// Layer 1.5 allow_flows subset validation (server__tool, tool, or __sentinel__).
func (s *Session) TaintSources() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ancestors) == 0 && !s.parentTainted {
		return nil
	}
	seen := make(map[string]struct{}, len(s.ancestors)+1)
	var out []string
	add := func(src string) {
		if src == "" {
			return
		}
		if _, ok := seen[src]; !ok {
			seen[src] = struct{}{}
			out = append(out, src)
		}
	}
	hasSub := false
	for _, anc := range s.ancestors {
		switch anc.Kind {
		case "mcp_tool":
			t := strings.ToLower(strings.TrimSpace(anc.Tool))
			srv := strings.ToLower(strings.TrimSpace(anc.Server))
			if srv != "" && t != "" {
				add(srv + "__" + t)
			} else if t != "" {
				add(t)
			} else {
				add("__unknown_mcp__")
			}
		case "unmonitored_tool":
			add("__unmonitored__")
		case "subagent_parent":
			hasSub = true
			add("__subagent__")
		case "memory_read":
			add("__memory__")
		case "user_input":
			add("__user_input__")
		case "trace_peer":
			add("__trace__")
		case "llm_output_dlp":
			// Sensitivity annotation on model output — never pollutes allow_flows untrusted taint sources.
			continue
		default:
			add("__" + strings.ToLower(strings.TrimSpace(anc.Kind)) + "__")
		}
	}
	if s.parentTainted && !hasSub {
		add("__subagent__")
	}
	return out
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

// RegisterBlockedMCPCallID records a locally blocked/approval-gated MCP tool call ID
// in a strictly separate map (never knownMCPCallIDs) for anti-spoof F04 verification.
func (s *Session) RegisterBlockedMCPCallID(callID string, rec BlockedCallRecord) {
	if s == nil || callID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.knownMCPCallIDs[callID]; known {
		return
	}
	if s.blockedMCPCallIDs != nil {
		if _, exists := s.blockedMCPCallIDs[callID]; exists {
			return
		}
		if len(s.blockedMCPCallIDs) >= MaxBlockedMCPCallIDs {
			return
		}
	} else {
		s.blockedMCPCallIDs = make(map[string]*BlockedCallRecord, 8)
	}
	cp := rec
	s.blockedMCPCallIDs[callID] = &cp
}

var canonicalBlockedMessages = []string{
	"POLICY_DENIED",
	"APPROVAL_REQUIRED",
	"HANDLE_DEREF_DENIED",
	"MCP_HEADER_MISMATCH",
	"INVALID_JSON_ARGS",
	"INVALID_JSON_RPC",
	"UNPINNED_TOOL",
}

// VerifyAndConsumeBlockedMCPCallID validates a client-supplied tool result against
// a locally blocked MCP call record using 4 zero-trust gates:
//
//	A) Non-empty and <= MaxBlockedToolResultBytes (1024 B)
//	B) Single-use content pinning (rescan allowed ONLY if sha256(text) matches)
//	C) Taintwall decision/error fingerprint bound to rec
//	D) Zero secrets, stealth Unicode, IPI directives, or untrusted URLs/domains
func (s *Session) VerifyAndConsumeBlockedMCPCallID(callID, text string, preset config.Preset) bool {
	if s == nil || callID == "" || text == "" || len(text) > MaxBlockedToolResultBytes {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blockedMCPCallIDs == nil {
		return false
	}
	rec, ok := s.blockedMCPCallIDs[callID]
	matchedByDecisionID := false
	if !ok || rec == nil {
		// RFC-005: Framework harnesses that omit X-Tool-Call-ID still echo Taintwall's
		// unforgeable random DecisionID ("dec_<16-hex>") in the JSON-RPC error payload.
		for _, cand := range s.blockedMCPCallIDs {
			if cand != nil && !cand.Consumed && strings.HasPrefix(cand.DecisionID, "dec_") && len(cand.DecisionID) >= 12 &&
				strings.Contains(text, cand.DecisionID) {
				rec = cand
				ok = true
				matchedByDecisionID = true
				break
			}
		}
		if !ok || rec == nil {
			return false
		}
	}
	sum := sha256.Sum256([]byte(text))
	if rec.Consumed {
		return rec.ConsumedByCallID == callID && sum == rec.ContentHash
	}

	hasDec := rec.DecisionID != "" && strings.Contains(text, rec.DecisionID)
	hasRule := rec.RuleID != "" && strings.Contains(text, rec.RuleID)
	hasCode := rec.ErrorCode != 0 && strings.Contains(text, strconv.Itoa(rec.ErrorCode))
	hasCanon := false
	for _, msg := range canonicalBlockedMessages {
		if strings.Contains(text, msg) {
			hasCanon = true
			break
		}
	}

	fingerprintOK := false
	switch preset {
	case config.PresetHard:
		fingerprintOK = hasDec || hasRule || (hasCode && hasCanon)
	default:
		lowerText := strings.ToLower(text)
		fingerprintOK = hasDec || hasRule || (hasCode && hasCanon) ||
			(hasCanon && (strings.Contains(lowerText, "taintwall") || (rec.ToolName != "" && strings.Contains(text, rec.ToolName))))
	}
	if !fingerprintOK {
		return false
	}
	if isUnsafeBlockedPayload(text, s.provenanceURLs, s.provenanceEntities) {
		return false
	}
	rec.Consumed = true
	rec.ConsumedByCallID = callID
	rec.ContentHash = sum
	if matchedByDecisionID && len(s.blockedMCPCallIDs) < MaxBlockedMCPCallIDs {
		s.blockedMCPCallIDs[callID] = rec
	}
	return true
}

// HasM1Provenance reports whether Clean Turn-0 provenance entities or clean prompt text
// were captured for M1 target verification.
func (s *Session) HasM1Provenance() bool {
	if s == nil {
		return false
	}
	return s.hasM1.Load()
}

// HasM1PhraseText reports whether clean prompt text was captured for multi-word venue/org phrase keys.
func (s *Session) HasM1PhraseText() bool {
	if s == nil {
		return false
	}
	return s.hasM1Phrase.Load()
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
	if len(s.provenanceURLs) < MaxProvenanceEntities {
		s.provenanceURLs[u] = struct{}{}
	}
	if norm, _, ok := normalizeURL(u); ok && len(s.provenanceURLs) < MaxProvenanceEntities {
		s.provenanceURLs[norm] = struct{}{}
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
	mu                      sync.RWMutex
	killSyncMu              sync.Mutex
	lastDataVersion         int64
	sessions                map[string]*Session
	memoryTaint             map[string]State
	memoryEntries           map[string]memoryTaintEntry
	memoryKeyTaint          map[string]memoryTaintEntry
	memWriteGen             uint64
	traceStates             map[string]*traceRecord
	traceWriteGen           uint64
	onTracePreLock          func() // optional test-only hook fired between RLock check and Lock in publishTraceUpdate
	trustedTargets          map[string]struct{}
	killedSessions          map[string]PersistedKill
	killedAgents            map[string]PersistedKill
	ttl                     time.Duration
	barrierTimeout          time.Duration
	persister               Persister
	traceCorrelationEnabled atomic.Bool
}

// SetTraceCorrelationEnabled toggles runtime W3C traceparent correlation effects
// (tier clamping and trace updates) without altering already-persisted session bindings or tiers.
func (d *DAG) SetTraceCorrelationEnabled(enabled bool) {
	if d == nil {
		return
	}
	d.traceCorrelationEnabled.Store(enabled)
}

// TraceCorrelationEnabled reports whether runtime trace correlation effects are active.
func (d *DAG) TraceCorrelationEnabled() bool {
	if d == nil {
		return false
	}
	return d.traceCorrelationEnabled.Load()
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
		memoryEntries:  make(map[string]memoryTaintEntry),
		memoryKeyTaint: make(map[string]memoryTaintEntry),
		traceStates:    make(map[string]*traceRecord),
		killedSessions: make(map[string]PersistedKill),
		killedAgents:   make(map[string]PersistedKill),
		ttl:            ttl,
		barrierTimeout: barrierTimeout,
		persister:      persister,
	}
	d.traceCorrelationEnabled.Store(true)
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
	var restoredPrincipalTier, restoredCallerRole string
	var restoredPrincipalLocked bool
	var restoredDeclaredTier, restoredTraceID string
	var restoredTraceCorrelated, restoredStrictScope bool
	var restoredLocalState State
	var restoredLocalTracked bool
	var restoredFromDB bool
	if d.persister != nil {
		pID, mask, found, err := d.persister.LoadSessionState(ctx, sid)
		if err != nil {
			// Fail closed on cold-fallback DB read error rather than resetting to Clean.
			restoredState = StateTaintedSecret
			restoredFromDB = true
		} else if found {
			restoredState = State(mask) & StateMaskAll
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
		if pp, ok := d.persister.(PrincipalPersister); ok {
			pTier, pRole, pLocked, pFound, pErr := pp.LoadSessionPrincipal(ctx, sid)
			if pErr == nil && pFound && pLocked {
				restoredPrincipalTier = pTier
				restoredCallerRole = pRole
				restoredPrincipalLocked = true
			}
		}
		if bp, ok := d.persister.(SessionBindingPersister); ok {
			bDecl, bTID, bCorr, bStrict, bFound, bErr := bp.LoadSessionBinding(ctx, sid)
			if bErr != nil {
				return nil, "", fmt.Errorf("load session binding %q: %w", sid, bErr)
			}
			if bFound {
				restoredDeclaredTier = bDecl
				restoredTraceID = bTID
				restoredTraceCorrelated = bCorr
				restoredStrictScope = bStrict
			}
		}
		if lp, ok := d.persister.(LocalStatePersister); ok {
			lMask, lTracked, lErr := lp.LoadSessionLocalState(ctx, sid)
			if lErr == nil && lTracked {
				restoredLocalState = State(lMask) & StateMaskAll
				restoredLocalTracked = true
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
	initProvCleanText := ""
	initProvBrandTokens := make(map[string]struct{})
	initProvDates := make(map[string]struct{})
	initUntrustedURLs := make(map[string]struct{})
	initUntrustedEntities := make(map[string]struct{})
	initUntrustedText := ""
	initHasM1 := false
	initHasM1Phrase := false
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
			initProvCleanText = parentSess.provenanceCleanText
			for b := range parentSess.provenanceBrandTokens {
				initProvBrandTokens[b] = struct{}{}
			}
			for dt := range parentSess.provenanceDates {
				initProvDates[dt] = struct{}{}
			}
			for u := range parentSess.untrustedURLs {
				initUntrustedURLs[u] = struct{}{}
			}
			for e := range parentSess.untrustedEntities {
				initUntrustedEntities[e] = struct{}{}
			}
			initUntrustedText = parentSess.untrustedText
			initHasM1 = parentSess.hasM1.Load()
			initHasM1Phrase = parentSess.hasM1Phrase.Load()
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
		id:                    sid,
		parentID:              parentSID,
		parentAgentID:         initParentAgentID,
		ancestorAgentIDs:      initAncAgentIDs,
		parentTainted:         initParentTainted,
		agentID:               agentID,
		traceID:               restoredTraceID,
		traceCorrelated:       restoredTraceCorrelated,
		traceTTL:              d.ttl,
		strictScopeAncestors:  restoredStrictScope,
		declaredPrincipalTier: restoredDeclaredTier,
		principalTier:         restoredPrincipalTier,
		callerRole:            restoredCallerRole,
		principalLocked:       restoredPrincipalLocked,
		principalReady: func() chan struct{} {
			ch := make(chan struct{})
			if restoredPrincipalLocked {
				close(ch)
			}
			return ch
		}(),
		state: initState,
		localState: func() State {
			if restoredFromDB && restoredLocalTracked {
				return restoredLocalState
			}
			return initState
		}(),
		ancestors:             initAncestors,
		injectionPoint:        initInj,
		localInjectionPoint:   copyAncestorPtr(initInj),
		inFlight:              make(map[uint64]*inFlightSource),
		knownMCPCallIDs:       make(map[string]struct{}),
		historicalToolNames:   make(map[string]struct{}),
		provenanceURLs:        initProvURLs,
		provenanceEntities:    initProvEntities,
		provenanceCleanText:   initProvCleanText,
		provenanceBrandTokens: initProvBrandTokens,
		provenanceDates:       initProvDates,
		untrustedURLs:         initUntrustedURLs,
		untrustedEntities:     initUntrustedEntities,
		untrustedText:         initUntrustedText,
		totalToolCalls:        restoredTotalCalls,
		toolCallCounts:        restoredToolCounts,
		flowGrantCounts:       make(map[string]int),
		completedTools:        initCompleted,
		lastCompletedServer:   initLastSrv,
		lastCompletedTool:     initLastTool,
		createdAt:             now,
		updatedAt:             now,
	}
	if initHasM1 {
		sess.hasM1.Store(true)
	}
	if initHasM1Phrase {
		sess.hasM1Phrase.Store(true)
	}
	d.sessions[sid] = sess
	d.mu.Unlock()

	if d.persister != nil {
		sess.mu.Lock()
		localStInit := sess.localState
		sess.mu.Unlock()
		if err := d.saveSessionStates(ctx, sid, parentSID, initState, localStInit); err != nil {
			sess.mu.Lock()
			sess.stateDirty = true
			sess.mu.Unlock()
		}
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

// InheritLineageAncestors walks ancestorSessionIDs (excluding child sid itself) from
// nearest parent down to root so an unseen intermediate lineage segment (/s/gp~unseen~child)
// cannot drop an ancestor's taint or ModeEnforce agent identity.
func (d *DAG) InheritLineageAncestors(ctx context.Context, sess *Session, ancestorSessionIDs []string) {
	if d == nil || sess == nil || len(ancestorSessionIDs) == 0 {
		return
	}
	for i := len(ancestorSessionIDs) - 1; i >= 0; i-- {
		ancSID := ancestorSessionIDs[i]
		if ancSID == "" || ancSID == sess.id {
			continue
		}
		ancState, ancInj, found := d.lookupParentState(ctx, ancSID)
		ancAID, ancAnc, _, _ := d.LookupSessionAncestors(ctx, ancSID)
		if !found && ancAID == "" && len(ancAnc) == 0 {
			continue
		}
		sess.mu.Lock()
		if sess.parentAgentID == "" && ancAID != "" {
			sess.parentAgentID = ancAID
		}
		sess.ancestorAgentIDs = mergeUniqueAgents(sess.ancestorAgentIDs, ancAID, ancAnc)
		if ancState != StateClean {
			sess.parentTainted = true
		}
		needJoin := ancState != StateClean && (sess.state|ancState) != sess.state
		if sess.injectionPoint == nil && ancInj != nil {
			cp := *ancInj
			sess.injectionPoint = &cp
		}
		sess.mu.Unlock()
		if needJoin {
			d.JoinState(ctx, sess, ancState, "subagent_parent", "lineage", ancSID, "")
		}
		d.PersistSessionMeta(ctx, sess)
	}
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
		eff := p.EffectiveState()
		snap := p.Snapshot()
		return eff, snap.InjectionPoint, true
	}
	if d.persister != nil {
		_, mask, found, err := d.persister.LoadSessionState(ctx, parentSID)
		if err != nil {
			return StateTaintedSecret, nil, true
		}
		if found {
			return State(mask) & StateMaskAll, nil, true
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

// saveSessionStates atomically persists both aggregate state and localState via LocalStatePersister
// (single SQLite statement) or falls back to SaveSessionState for legacy persisters.
func (d *DAG) saveSessionStates(ctx context.Context, sid, psid string, aggState, localState State) error {
	if d == nil || d.persister == nil || sid == "" {
		return nil
	}
	wCtx, cancel := detachWriteCtx(ctx)
	defer cancel()
	if lp, ok := d.persister.(LocalStatePersister); ok {
		return lp.SaveSessionStatesAtomic(wCtx, sid, psid, aggState.Mask(), localState.Mask())
	}
	return d.persister.SaveSessionState(wCtx, sid, psid, aggState.Mask())
}

// flushDirtySessionState retries persisting a session whose previous durable save failed.
// Loops if a concurrent JoinState updates the masks mid-save so it never returns nil while stateDirty remains true.
func (d *DAG) flushDirtySessionState(ctx context.Context, sess *Session) error {
	if d == nil || d.persister == nil || sess == nil {
		return nil
	}
	for attempts := 0; attempts < 4; attempts++ {
		sess.mu.Lock()
		if !sess.stateDirty {
			sess.mu.Unlock()
			return nil
		}
		sid, psid, aggSt, localSt := sess.id, sess.parentID, sess.state, sess.localState
		sess.mu.Unlock()
		if err := d.saveSessionStates(ctx, sid, psid, aggSt, localSt); err != nil {
			return err
		}
		sess.mu.Lock()
		if sess.state == aggSt && sess.localState == localSt {
			sess.stateDirty = false
			sess.mu.Unlock()
			return nil
		}
		stillDirty := sess.stateDirty
		sess.mu.Unlock()
		if !stillDirty {
			return nil
		}
	}
	return errors.New("SESSION_STATE_DIRTY: concurrent updates prevented clean durable flush")
}

// EvictIdle removes sessions idle past TTL from RAM only after atomically persisting their state to SQLite.
func (d *DAG) EvictIdle(ctx context.Context, now time.Time) int {
	d.mu.RLock()
	var candidates []*Session
	for _, s := range d.sessions {
		s.mu.Lock()
		idle := now.Sub(s.updatedAt) > d.ttl && len(s.inFlight) == 0
		s.mu.Unlock()
		if idle {
			candidates = append(candidates, s)
		}
	}
	d.mu.RUnlock()

	persistedOK := make([]*Session, 0, len(candidates))
	for _, s := range candidates {
		s.mu.Lock()
		sid, psid, aggSt, localSt := s.id, s.parentID, s.state, s.localState
		pDirty, pTier, cRole, pLocked := s.principalDirty, s.principalTier, s.callerRole, s.principalLocked
		bDirty, declTier, tid, tCorr, strictScope := s.bindingDirty, s.declaredPrincipalTier, s.traceID, s.traceCorrelated, s.strictScopeAncestors
		s.mu.Unlock()
		if d.persister != nil {
			if err := d.saveSessionStates(ctx, sid, psid, aggSt, localSt); err != nil {
				s.mu.Lock()
				s.stateDirty = true
				s.mu.Unlock()
				continue // never evict a session whose state failed to persist
			}
			s.mu.Lock()
			if s.state == aggSt && s.localState == localSt {
				s.stateDirty = false
			}
			s.mu.Unlock()

			if pDirty {
				if pp, ok := d.persister.(PrincipalPersister); ok && pLocked {
					wCtx, cancel := detachWriteCtx(ctx)
					pErr := pp.SaveSessionPrincipal(wCtx, sid, pTier, cRole, true)
					cancel()
					if pErr != nil {
						continue // keep session in RAM until principal tier persists
					}
					s.mu.Lock()
					if s.principalTier == pTier && s.callerRole == cRole {
						s.principalDirty = false
					}
					s.mu.Unlock()
				} else {
					s.mu.Lock()
					s.principalDirty = false
					s.mu.Unlock()
				}
			}
			if bDirty {
				if bp, ok := d.persister.(SessionBindingPersister); ok {
					wCtx, cancel := detachWriteCtx(ctx)
					bErr := bp.SaveSessionBinding(wCtx, sid, declTier, tid, tCorr, strictScope)
					cancel()
					if bErr != nil {
						continue // keep session in RAM until binding persists
					}
					s.mu.Lock()
					if s.declaredPrincipalTier == declTier && s.traceID == tid && s.traceCorrelated == tCorr && s.strictScopeAncestors == strictScope {
						s.bindingDirty = false
					}
					s.mu.Unlock()
				} else {
					s.mu.Lock()
					s.bindingDirty = false
					s.mu.Unlock()
				}
			}
			d.PersistSessionMeta(ctx, s)
		}
		persistedOK = append(persistedOK, s)
	}

	d.mu.Lock()
	evictedCount := 0
	for _, s := range persistedOK {
		s.mu.Lock()
		idle := now.Sub(s.updatedAt) > d.ttl && len(s.inFlight) == 0 && !s.stateDirty && !s.principalDirty && !s.bindingDirty
		sid := s.id
		s.mu.Unlock()
		if idle && d.sessions[sid] == s {
			delete(d.sessions, sid)
			evictedCount++
		}
	}
	d.evictExpiredMemoryAndTracesLocked(now.UnixMilli())
	d.mu.Unlock()
	return evictedCount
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
	if kind != "trace_peer" {
		sess.localState |= add
	}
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
	if kind != "trace_peer" && add.IsTainted() && sess.localInjectionPoint == nil {
		cp := node
		sess.localInjectionPoint = &cp
	}
	newState := sess.state
	localSt := sess.localState
	sid := sess.id
	psid := sess.parentID
	aid := sess.agentID
	tid := sess.traceID
	tCorr := sess.traceCorrelated
	tTTL := sess.traceTTL
	var injCopy *AncestorNode
	if localSt != StateClean {
		if sess.localInjectionPoint != nil {
			injCopy = copyAncestorPtr(sess.localInjectionPoint)
		} else if sess.injectionPoint != nil {
			injCopy = copyAncestorPtr(sess.injectionPoint)
		}
	}
	sess.updatedAt = time.Now()
	sess.mu.Unlock()

	if d.persister != nil {
		saveErr := d.saveSessionStates(ctx, sid, psid, newState, localSt)
		if saveErr != nil {
			// One immediate detached retry before pinning stateDirty in RAM.
			saveErr = d.saveSessionStates(ctx, sid, psid, newState, localSt)
		}
		sess.mu.Lock()
		if saveErr != nil {
			sess.stateDirty = true
		} else if sess.state == newState && sess.localState == localSt {
			sess.stateDirty = false
		}
		sess.mu.Unlock()
		d.PersistSessionMeta(ctx, sess)
	}
	if d.TraceCorrelationEnabled() && tCorr && tid != "" && kind != "trace_peer" {
		_, _, _, _ = d.publishTraceUpdate(ctx, tid, localSt, "", false, sid, aid, injCopy, tTTL)
	}
	return newState
}

// JoinStateStrict behaves like JoinState but surfaces SQLite state persistence errors
// so callers (e.g. llm_output annotate/redact) can fail closed rather than release unpersisted state.
func (d *DAG) JoinStateStrict(ctx context.Context, sess *Session, add State, kind, server, tool, tier string) (State, error) {
	if sess == nil || add == StateClean {
		if sess != nil {
			return sess.State(), nil
		}
		return StateClean, nil
	}
	sess.mu.Lock()
	sess.state |= add
	if kind != "trace_peer" {
		sess.localState |= add
	}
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
	if kind != "trace_peer" && add.IsTainted() && sess.localInjectionPoint == nil {
		cp := node
		sess.localInjectionPoint = &cp
	}
	newState := sess.state
	localSt := sess.localState
	sid := sess.id
	psid := sess.parentID
	aid := sess.agentID
	tid := sess.traceID
	tCorr := sess.traceCorrelated
	tTTL := sess.traceTTL
	var injCopy *AncestorNode
	if localSt != StateClean {
		if sess.localInjectionPoint != nil {
			injCopy = copyAncestorPtr(sess.localInjectionPoint)
		} else if sess.injectionPoint != nil {
			injCopy = copyAncestorPtr(sess.injectionPoint)
		}
	}
	sess.updatedAt = time.Now()
	sess.mu.Unlock()

	if d.persister != nil {
		if err := d.saveSessionStates(ctx, sid, psid, newState, localSt); err != nil {
			sess.mu.Lock()
			sess.stateDirty = true
			sess.mu.Unlock()
			return newState, err
		}
		sess.mu.Lock()
		if sess.state == newState && sess.localState == localSt {
			sess.stateDirty = false
		}
		sess.mu.Unlock()
		d.PersistSessionMeta(ctx, sess)
	}
	if d.TraceCorrelationEnabled() && tCorr && tid != "" && kind != "trace_peer" {
		if _, _, _, err := d.publishTraceUpdate(ctx, tid, localSt, "", false, sid, aid, injCopy, tTTL); err != nil {
			return newState, err
		}
	}
	return newState, nil
}

// RecordMCPToolReturn applies the F02 Two-Tier + C0/C1/C2 Confidentiality rule on an MCP tool return:
//   - Tier 1 (Opaque-Only Exemption): !sourceSensitive && allSecretsVirtualized && !plaintextSecret -> C0 (no Sensitive join).
//   - C1 Context: sourceSensitive (without raw plaintext secret) -> StateSensitive (C1_CONTEXT).
//   - C2 Secret: plaintextSecret -> StateSecret (C2_SECRET, unbreakable L0).
//   - Untrusted source: mandatory Tainted join (records causal injection_point if first untrusted node).
func (d *DAG) RecordMCPToolReturn(ctx context.Context, sess *Session, server, tool string, sourceUntrusted, sourceSensitive, allSecretsVirtualized, plaintextSecret bool) State {
	var add State
	tier := ""
	if sourceUntrusted {
		add |= StateTainted
	}
	if plaintextSecret {
		add |= StateSecret
		tier = "tier2_secret"
	} else if sourceSensitive {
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
			return StateTaintedSecret, time.Since(start).Milliseconds(), true
		case <-ctx.Done():
			return StateTaintedSecret, time.Since(start).Milliseconds(), true
		}
	}

	// All snapshotted in-flight sources finished; compute effective state with newly committed joins.
	return sess.EffectiveState(), time.Since(start).Milliseconds(), false
}

// RecordMemoryWrite joins session.state into coarse memory_taint[server:namespace] (RAM + SQLite).
func (d *DAG) RecordMemoryWrite(ctx context.Context, sess *Session, server, namespace string) State {
	return d.RecordMemoryWriteScoped(ctx, sess, server, namespace, "", 0)
}

// RecordMemoryRead joins coarse + any-key memory_taint for server:namespace into the reading session.
func (d *DAG) RecordMemoryRead(ctx context.Context, sess *Session, server, namespace string) State {
	return d.RecordMemoryReadScoped(ctx, sess, server, namespace, "", 0)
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

// PrincipalIdentity returns the Turn-0 locked (principalTier, callerRole) for this session.
func (s *Session) PrincipalIdentity() (tier, role string) {
	if s == nil {
		return "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.principalTier, s.callerRole
}

// BindPrincipalAndTurn0Taint locks (principalTier, callerRole) onto sess on Turn 0
// (failing closed with ErrPrincipalMismatch on any mid-session drift) and monotonically
// elevates Turn-0 state to StateTainted when untrustedUserInput is true or tier is
// external (customer | partner | anonymous). Identity can never downgrade taint.
// LookupSessionPrincipalTier returns the locked/effective principal_tier for sessionID
// (checking RAM first, then SQLite PrincipalPersister cold fallback).
func (d *DAG) LookupSessionPrincipalTier(ctx context.Context, sessionID string) (string, bool) {
	if d == nil || strings.TrimSpace(sessionID) == "" {
		return "", false
	}
	d.mu.RLock()
	s, ok := d.sessions[sessionID]
	d.mu.RUnlock()
	if ok && s != nil {
		s.mu.Lock()
		t, locked, readyCh := s.principalTier, s.principalLocked, s.principalReady
		s.mu.Unlock()
		if locked && t != "" {
			return t, true
		}
		if !locked {
			// CR-14: Known parent exists in RAM but has not yet locked its Turn-0 principal.
			// Wait briefly for its principalReady barrier; if still unlocked, fail closed to "anonymous".
			if readyCh != nil {
				timer := time.NewTimer(50 * time.Millisecond)
				select {
				case <-readyCh:
					timer.Stop()
					s.mu.Lock()
					t, locked = s.principalTier, s.principalLocked
					s.mu.Unlock()
					if locked && t != "" {
						return t, true
					}
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
			return "anonymous", true
		}
	}
	if d.persister != nil {
		if pp, ok := d.persister.(PrincipalPersister); ok {
			pTier, _, pLocked, pFound, pErr := pp.LoadSessionPrincipal(ctx, sessionID)
			if pErr == nil && pFound && pLocked && pTier != "" {
				return pTier, true
			}
		}
	}
	return "", false
}

func (d *DAG) BindPrincipalAndTurn0Taint(ctx context.Context, sess *Session, tier, role string, untrustedUserInput bool) error {
	if sess == nil {
		return nil
	}
	normTier := strings.ToLower(strings.TrimSpace(tier))
	if normTier == "" {
		normTier = "internal"
	}
	normRole := strings.TrimSpace(role)

	declaredTier := normTier

	// RFC-005 / RFC-006 L0 Invariant: Sub-agent & trace-correlated sessions monotonically inherit
	// min_trust(parent, trace, child) so an external/customer caller can NEVER escalate principal_tier.
	sess.mu.Lock()
	parentIDForTier := sess.parentID
	traceIDForTier := sess.traceID
	traceCorrForTier := sess.traceCorrelated
	sess.mu.Unlock()
	if parentIDForTier != "" && d != nil {
		if pTier, ok := d.LookupSessionPrincipalTier(ctx, parentIDForTier); ok {
			normTier = config.MinTrustTier(pTier, normTier)
		}
	}
	localNormTier := normTier
	if d != nil && d.TraceCorrelationEnabled() && traceCorrForTier && traceIDForTier != "" {
		if tTier, ok := d.LookupTraceMinTier(ctx, traceIDForTier); ok {
			normTier = config.MinTrustTier(tTier, normTier)
		}
	}

	sess.mu.Lock()
	newlyLocked := false
	tierTightened := false
	if sess.principalLocked {
		if sess.callerRole != normRole {
			lockedT, lockedR := sess.principalTier, sess.callerRole
			sess.mu.Unlock()
			return fmt.Errorf("%w: session %q locked to tier=%q role=%q, got tier=%q role=%q",
				ErrPrincipalMismatch, sess.id, lockedT, lockedR, normTier, normRole)
		}
		// Anti-spoof: direct caller tier changes always fail closed with ErrPrincipalMismatch.
		// Only monotonic tightening induced by parent/trace correlation is permitted on a locked session.
		if sess.declaredPrincipalTier != "" {
			if declaredTier != sess.declaredPrincipalTier {
				lockedT, lockedR := sess.principalTier, sess.callerRole
				sess.mu.Unlock()
				return fmt.Errorf("%w: session %q locked to tier=%q role=%q, got tier=%q role=%q",
					ErrPrincipalMismatch, sess.id, lockedT, lockedR, declaredTier, normRole)
			}
			if config.PrincipalTierRank(normTier) < config.PrincipalTierRank(sess.principalTier) {
				sess.principalTier = normTier
				tierTightened = true
			}
		} else {
			// Restored from SQLite cold fallback (declaredPrincipalTier unknown):
			// allow exact match or strictly tighter trace/parent clamp; reject any loosening/drift.
			if normTier != sess.principalTier {
				if (parentIDForTier != "" || traceCorrForTier) &&
					config.PrincipalTierRank(normTier) < config.PrincipalTierRank(sess.principalTier) {
					sess.principalTier = normTier
					tierTightened = true
				} else {
					lockedT, lockedR := sess.principalTier, sess.callerRole
					sess.mu.Unlock()
					return fmt.Errorf("%w: session %q locked to tier=%q role=%q, got tier=%q role=%q",
						ErrPrincipalMismatch, sess.id, lockedT, lockedR, normTier, normRole)
				}
			}
		}
	} else {
		sess.declaredPrincipalTier = declaredTier
		sess.principalTier = normTier
		sess.callerRole = normRole
		sess.principalLocked = true
		newlyLocked = true
		if sess.principalReady != nil {
			select {
			case <-sess.principalReady:
			default:
				close(sess.principalReady)
			}
		}
	}

	effTier := sess.principalTier
	isUntrustedPrincipal := untrustedUserInput || effTier == "anonymous" || effTier == "customer" || effTier == "partner"
	isLocalUntrusted := untrustedUserInput || localNormTier == "anonymous" || localNormTier == "customer" || localNormTier == "partner"
	changed := false
	localChanged := false
	if isUntrustedPrincipal && !sess.state.IsTainted() {
		sess.state = sess.state.Join(StateTainted)
		sess.nodeSeq++
		node := AncestorNode{
			Node:  fmt.Sprintf("U%d", sess.nodeSeq),
			Kind:  "user_input",
			Turn:  sess.turn,
			Label: "untrusted_principal:" + effTier,
		}
		sess.ancestors = append(sess.ancestors, node)
		if sess.injectionPoint == nil {
			nCopy := node
			sess.injectionPoint = &nCopy
		}
		if isLocalUntrusted && sess.localInjectionPoint == nil {
			nCopy := node
			sess.localInjectionPoint = &nCopy
		}
		changed = true
	}
	if isLocalUntrusted && !sess.localState.IsTainted() {
		sess.localState = sess.localState.Join(StateTainted)
		if sess.localInjectionPoint == nil {
			sess.localInjectionPoint = &AncestorNode{
				Node:  fmt.Sprintf("U%d", sess.nodeSeq),
				Kind:  "user_input",
				Turn:  sess.turn,
				Label: "untrusted_principal:" + localNormTier,
			}
		}
		localChanged = true
	}
	if d != nil && d.persister != nil {
		if newlyLocked || tierTightened {
			sess.principalDirty = true
		}
		if newlyLocked {
			sess.bindingDirty = true
		}
	}
	sidCopy, pidCopy, aidCopy := sess.id, sess.parentID, sess.agentID
	lockedTier, lockedRole := sess.principalTier, sess.callerRole
	declCopy := sess.declaredPrincipalTier
	traceIDCopy, traceCorrCopy, traceTTLCopy, strictScopeCopy := sess.traceID, sess.traceCorrelated, sess.traceTTL, sess.strictScopeAncestors
	aggStCopy := sess.state
	localStCopy := sess.localState
	dirtyCopy := sess.stateDirty
	needPrincipalSave := newlyLocked || tierTightened || sess.principalDirty
	needBindingSave := newlyLocked || sess.bindingDirty
	var injCopy *AncestorNode
	if localStCopy != StateClean {
		if sess.localInjectionPoint != nil {
			injCopy = copyAncestorPtr(sess.localInjectionPoint)
		} else if sess.injectionPoint != nil {
			injCopy = copyAncestorPtr(sess.injectionPoint)
		}
	}
	sess.mu.Unlock()

	var principalErr error
	if d != nil && d.persister != nil {
		if needPrincipalSave {
			if pp, ok := d.persister.(PrincipalPersister); ok {
				wCtx, cancel := detachWriteCtx(ctx)
				pErr := pp.SaveSessionPrincipal(wCtx, sidCopy, lockedTier, lockedRole, true)
				cancel()
				if pErr != nil {
					principalErr = pErr
				} else {
					sess.mu.Lock()
					if sess.principalTier == lockedTier && sess.callerRole == lockedRole {
						sess.principalDirty = false
					}
					sess.mu.Unlock()
				}
			} else {
				sess.mu.Lock()
				sess.principalDirty = false
				sess.mu.Unlock()
			}
		}
		if needBindingSave {
			if bp, ok := d.persister.(SessionBindingPersister); ok {
				wCtx, cancel := detachWriteCtx(ctx)
				bErr := bp.SaveSessionBinding(wCtx, sidCopy, declCopy, traceIDCopy, traceCorrCopy, strictScopeCopy)
				cancel()
				if bErr != nil {
					if principalErr == nil {
						principalErr = bErr
					}
				} else {
					sess.mu.Lock()
					if sess.declaredPrincipalTier == declCopy && sess.traceID == traceIDCopy && sess.traceCorrelated == traceCorrCopy && sess.strictScopeAncestors == strictScopeCopy {
						sess.bindingDirty = false
					}
					sess.mu.Unlock()
				}
			} else {
				sess.mu.Lock()
				sess.bindingDirty = false
				sess.mu.Unlock()
			}
		}
		if changed || localChanged || newlyLocked || dirtyCopy {
			if err := d.saveSessionStates(ctx, sidCopy, pidCopy, aggStCopy, localStCopy); err != nil {
				sess.mu.Lock()
				sess.stateDirty = true
				sess.mu.Unlock()
				return err
			}
			sess.mu.Lock()
			if sess.state == aggStCopy && sess.localState == localStCopy {
				sess.stateDirty = false
			}
			sess.mu.Unlock()
		}
	}
	if d != nil && d.TraceCorrelationEnabled() && traceCorrCopy && traceIDCopy != "" {
		if _, _, _, err := d.publishTraceUpdate(ctx, traceIDCopy, localStCopy, lockedTier, false, sidCopy, aidCopy, injCopy, traceTTLCopy); err != nil {
			return err
		}
	}
	return principalErr
}

const (
	MaxMonitoredResultSlots   = 256
	MaxPinnedMonitoredCallIDs = 4096
	MaxLLMToolCallNames       = 1024
	MaxHandoffToolResultBytes = 512
)

type monitoredResultSlot struct {
	id       uint64
	hashes   [][32]byte
	consumed bool
}

// ParentID returns the session's parent session ID safely under s.mu.
func (s *Session) ParentID() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parentID
}

// RegisterMonitoredMCPResult records a single post-DLP/F01 MCP response text as one
// single-use F04 verification slot (RFC-007).
func (s *Session) RegisterMonitoredMCPResult(text string) {
	s.RegisterMonitoredMCPResultGroup([]string{text})
}

// RegisterMonitoredMCPResultGroup records all alternate representations (individual blocks,
// joined text, compact JSON) of ONE MCP response under ONE shared single-use slot so one
// MCP return can satisfy at most one distinct LLM tool_call_id (RFC-007).
func (s *Session) RegisterMonitoredMCPResultGroup(texts []string) {
	if s == nil || len(texts) == 0 {
		return
	}
	seen := make(map[[32]byte]struct{}, len(texts))
	hashes := make([][32]byte, 0, len(texts))
	for _, t := range texts {
		norm := strings.TrimSpace(t)
		if norm == "" {
			continue
		}
		sum := sha256.Sum256([]byte(norm))
		if _, dup := seen[sum]; dup {
			continue
		}
		seen[sum] = struct{}{}
		hashes = append(hashes, sum)
	}
	if len(hashes) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.monitoredHashIndex == nil {
		s.monitoredHashIndex = make(map[[32]byte][]*monitoredResultSlot, 16)
	}
	// Evict consumed slots first, then oldest unconsumed slots to stay strictly bounded.
	if len(s.monitoredSlots) >= MaxMonitoredResultSlots {
		live := s.monitoredSlots[:0]
		for _, sl := range s.monitoredSlots {
			if !sl.consumed {
				live = append(live, sl)
			}
		}
		s.monitoredSlots = live
		for len(s.monitoredSlots) >= MaxMonitoredResultSlots {
			oldest := s.monitoredSlots[0]
			s.monitoredSlots = s.monitoredSlots[1:]
			oldest.consumed = true
			s.removeSlotFromIndexLocked(oldest)
		}
	}
	s.nextMonitoredSlotID++
	slot := &monitoredResultSlot{id: s.nextMonitoredSlotID, hashes: hashes}
	s.monitoredSlots = append(s.monitoredSlots, slot)
	for _, h := range hashes {
		s.monitoredHashIndex[h] = append(s.monitoredHashIndex[h], slot)
	}
}

func (s *Session) removeSlotFromIndexLocked(slot *monitoredResultSlot) {
	for _, h := range slot.hashes {
		list := s.monitoredHashIndex[h]
		if len(list) == 0 {
			continue
		}
		kept := list[:0]
		for _, cand := range list {
			if cand != slot && !cand.consumed {
				kept = append(kept, cand)
			}
		}
		if len(kept) == 0 {
			delete(s.monitoredHashIndex, h)
		} else {
			s.monitoredHashIndex[h] = kept
		}
	}
}

// VerifyAndConsumeMonitoredMCPResult validates a client-supplied LLM tool result against
// exact post-DLP/F01 MCP responses observed in this session (single-use slot per distinct
// callID, content-pinned for idempotent multi-turn history replay; fail-closed if pin table is full).
func (s *Session) VerifyAndConsumeMonitoredMCPResult(callID, text string) bool {
	if s == nil {
		return false
	}
	norm := strings.TrimSpace(text)
	if norm == "" {
		return false
	}
	sum := sha256.Sum256([]byte(norm))
	s.mu.Lock()
	defer s.mu.Unlock()
	if callID != "" && s.pinnedMonitoredCallIDs != nil {
		if pinned, ok := s.pinnedMonitoredCallIDs[callID]; ok {
			return pinned == sum
		}
		// Fail closed rather than consuming a slot without being able to pin callID.
		if len(s.pinnedMonitoredCallIDs) >= MaxPinnedMonitoredCallIDs {
			return false
		}
	}
	if s.monitoredHashIndex == nil {
		return false
	}
	list := s.monitoredHashIndex[sum]
	for _, slot := range list {
		if slot != nil && !slot.consumed {
			slot.consumed = true
			s.removeSlotFromIndexLocked(slot)
			if callID != "" {
				if s.pinnedMonitoredCallIDs == nil {
					s.pinnedMonitoredCallIDs = make(map[string][32]byte, 16)
				}
				s.pinnedMonitoredCallIDs[callID] = sum
			}
			return true
		}
	}
	return false
}

func (s *Session) hasPinnedMonitoredCallID(callID string, sum [32]byte) bool {
	if s == nil || callID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pinnedMonitoredCallIDs == nil {
		return false
	}
	pinned, ok := s.pinnedMonitoredCallIDs[callID]
	return ok && pinned == sum
}

func (s *Session) consumeMonitoredSlotOnly(sum [32]byte) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.monitoredHashIndex == nil {
		return false
	}
	for _, slot := range s.monitoredHashIndex[sum] {
		if slot != nil && !slot.consumed {
			slot.consumed = true
			s.removeSlotFromIndexLocked(slot)
			return true
		}
	}
	return false
}

func (s *Session) checkPinWritableLocked(callID string, sum [32]byte) (alreadyPinned bool, match bool, canWrite bool) {
	if callID == "" {
		return false, false, true
	}
	if s.pinnedMonitoredCallIDs != nil {
		if pinned, ok := s.pinnedMonitoredCallIDs[callID]; ok {
			return true, pinned == sum, false
		}
		if len(s.pinnedMonitoredCallIDs) >= MaxPinnedMonitoredCallIDs {
			return false, false, false
		}
	}
	return false, false, true
}

func (s *Session) commitMonitoredPin(callID string, sum [32]byte) bool {
	if s == nil || callID == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pinnedMonitoredCallIDs == nil {
		s.pinnedMonitoredCallIDs = make(map[string][32]byte, 16)
	}
	if pinned, exists := s.pinnedMonitoredCallIDs[callID]; exists {
		return pinned == sum
	}
	if len(s.pinnedMonitoredCallIDs) >= MaxPinnedMonitoredCallIDs {
		return false
	}
	s.pinnedMonitoredCallIDs[callID] = sum
	return true
}

// RecordLLMToolCallName associates an LLM-generated call_id/tool_use_id with its tool name
// using a bounded FIFO ring so recent handoff calls are never dropped in long sessions (RFC-007).
func (s *Session) RecordLLMToolCallName(callID, name string) {
	if s == nil || callID == "" || name == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.llmToolCallNames == nil {
		s.llmToolCallNames = make(map[string]string, 16)
	}
	if _, exists := s.llmToolCallNames[callID]; exists {
		s.llmToolCallNames[callID] = name
		return
	}
	for len(s.llmToolCallNames) >= MaxLLMToolCallNames && len(s.llmToolCallNameOrder) > 0 {
		oldest := s.llmToolCallNameOrder[0]
		s.llmToolCallNameOrder = s.llmToolCallNameOrder[1:]
		delete(s.llmToolCallNames, oldest)
	}
	s.llmToolCallNames[callID] = name
	s.llmToolCallNameOrder = append(s.llmToolCallNameOrder, callID)
}

// LookupLLMToolCallName returns the recorded LLM tool name for callID in this session.
func (s *Session) LookupLLMToolCallName(callID string) string {
	if s == nil || callID == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.llmToolCallNames == nil {
		return ""
	}
	return s.llmToolCallNames[callID]
}

// VerifyAndConsumeHandoffToolCall validates a local SDK orchestration handoff tool output
// (e.g. OpenAI Agents SDK transfer_to_*) using strict Gate D: <=512B, zero secrets,
// zero URLs/domains (NO provenance exemptions), zero stealth Unicode, zero IPI directives,
// and fail-closed callID->sha256 content pinning (RFC-007).
func (s *Session) VerifyAndConsumeHandoffToolCall(callID, text string) bool {
	if s == nil || callID == "" {
		return false
	}
	norm := strings.TrimSpace(text)
	if norm == "" || len(norm) > MaxHandoffToolResultBytes {
		return false
	}
	sum := sha256.Sum256([]byte(norm))
	s.mu.Lock()
	defer s.mu.Unlock()
	if already, match, canWrite := s.checkPinWritableLocked(callID, sum); already {
		return match
	} else if !canWrite {
		return false
	}
	// Pass nil provenance maps so NO URL or domain (even from prior clean messages) can bypass Gate D.
	if isUnsafeBlockedPayload(norm, nil, nil) {
		return false
	}
	if s.pinnedMonitoredCallIDs == nil {
		s.pinnedMonitoredCallIDs = make(map[string][32]byte, 16)
	}
	s.pinnedMonitoredCallIDs[callID] = sum
	return true
}

type correlatedPeer struct {
	sess     *Session
	isParent bool
}

func (d *DAG) lookupLiveSession(sid string) *Session {
	if d == nil || sid == "" {
		return nil
	}
	d.mu.RLock()
	ps := d.sessions[sid]
	d.mu.RUnlock()
	return ps
}

// collectCorrelatedPeerSessions gathers live parent-lineage and authorized RFC-006 trace
// peer sessions without reading any Session fields under d.mu (strict lock ordering, race-free).
func (d *DAG) collectCorrelatedPeerSessions(sess *Session, traceID string, canCorrelateTrace bool) []correlatedPeer {
	if d == nil || sess == nil {
		return nil
	}
	selfID := sess.id
	seen := map[string]struct{}{selfID: {}}
	var peers []correlatedPeer

	// 1. Walk parent lineage chain (max 8 hops), reading each parentID safely under ps.mu.
	curPID := sess.ParentID()
	for depth := 0; depth < 8 && curPID != ""; depth++ {
		if _, dup := seen[curPID]; dup {
			break
		}
		seen[curPID] = struct{}{}
		ps := d.lookupLiveSession(curPID)
		if ps == nil {
			break
		}
		peers = append(peers, correlatedPeer{sess: ps, isParent: true})
		curPID = ps.ParentID()
	}

	// 2. Include live RFC-006 trusted-trace peers only when trace correlation is authorized.
	if canCorrelateTrace && traceID != "" && d.traceCorrelationEnabled.Load() {
		var tracePeers []*Session
		d.mu.RLock()
		if rec, ok := d.traceStates[traceID]; ok && rec != nil {
			for _, sid := range rec.sessionIDs {
				if _, dup := seen[sid]; dup {
					continue
				}
				seen[sid] = struct{}{}
				if ps, exists := d.sessions[sid]; exists && ps != nil {
					tracePeers = append(tracePeers, ps)
				}
			}
		}
		d.mu.RUnlock()
		for _, ps := range tracePeers {
			peers = append(peers, correlatedPeer{sess: ps, isParent: false})
		}
	}
	return peers
}

// VerifyAndConsumeMonitoredMCPResult checks sess first, then parent-lineage and authorized
// RFC-006 trace peers under per-session verifyMu serialization so concurrent requests for
// one callID can never bind two different texts. When accepting a peer/parent monitored
// result, the producing session's taint state is joined into sess first (RFC-007).
func (d *DAG) VerifyAndConsumeMonitoredMCPResult(ctx context.Context, sess *Session, traceID string, canCorrelateTrace bool, callID, text string) bool {
	if sess == nil {
		return false
	}
	sess.verifyMu.Lock()
	defer sess.verifyMu.Unlock()

	if sess.VerifyAndConsumeMonitoredMCPResult(callID, text) {
		return true
	}
	norm := strings.TrimSpace(text)
	if norm == "" || d == nil {
		return false
	}
	sum := sha256.Sum256([]byte(norm))

	sess.mu.Lock()
	already, match, canWrite := sess.checkPinWritableLocked(callID, sum)
	sess.mu.Unlock()
	if already {
		return match
	}
	if !canWrite {
		return false
	}

	peers := d.collectCorrelatedPeerSessions(sess, traceID, canCorrelateTrace)
	for _, peer := range peers {
		if peer.sess.hasPinnedMonitoredCallID(callID, sum) || peer.sess.consumeMonitoredSlotOnly(sum) {
			// RFC-007 security invariant: monotonically import the producing session's taint
			// state into sess before accepting its monitored result!
			if peerState := peer.sess.State(); peerState != StateClean {
				if peerState.IsTainted() {
					sess.RecordUntrustedEntities(norm)
				}
				if peer.isParent {
					sess.mu.Lock()
					sess.parentTainted = true
					sess.mu.Unlock()
					d.JoinState(ctx, sess, peerState, "subagent_parent", "parent", peer.sess.id, "")
				} else {
					d.JoinState(ctx, sess, peerState, "trace_peer", "trace", traceID, "")
				}
			}
			return sess.commitMonitoredPin(callID, sum)
		}
	}
	return false
}

// LookupLLMToolCallName resolves callID's tool name from sess or correlated parent/trace peers (RFC-007).
func (d *DAG) LookupLLMToolCallName(sess *Session, traceID string, canCorrelateTrace bool, callID string) string {
	if sess == nil || callID == "" {
		return ""
	}
	if name := sess.LookupLLMToolCallName(callID); name != "" {
		return name
	}
	if d == nil {
		return ""
	}
	for _, peer := range d.collectCorrelatedPeerSessions(sess, traceID, canCorrelateTrace) {
		if name := peer.sess.LookupLLMToolCallName(callID); name != "" {
			return name
		}
	}
	return ""
}
