// Package graph constructs Taintwall's canonical, cryptographically verifiable
// execution-flow graph (taintwall.graph.v1) from SQLite metadata and exports it
// to JSON, Cytoscape.js, Mermaid, Graphviz DOT, and CSV without any CGO or
// external runtime dependencies.
package graph

import (
	"crypto/ed25519"

	"github.com/sec-company/taintwall/internal/audit"
)

const (
	// SchemaVersion identifies the canonical execution-flow graph JSON contract.
	SchemaVersion = "taintwall.graph.v1"

	NodeTypeMCPCall      = "mcp_call"
	NodeTypeLLMCall      = "llm_call"
	NodeTypeHITLApproval = "hitl_approval"
	NodeTypeKillSwitch   = "kill_switch"
	NodeTypeObservedCall = "observed_call"

	EdgeTypeSequence      = "SEQUENCE"
	EdgeTypeTaintCausal   = "TAINT_CAUSAL"
	EdgeTypeDualStrip     = "DUAL_STRIP"
	EdgeTypeSubagentSpawn = "SUBAGENT_SPAWN"
	EdgeTypeApprovalBind  = "APPROVAL_BIND"
)

// BuildOptions controls graph filtering, bounds, and optional offline Ed25519 verification.
type BuildOptions struct {
	SessionFilter string
	AgentFilter   string
	PubKey        ed25519.PublicKey // optional; verifies inline Ed25519 decision signatures when set
	MaxDecisions  int               // 0 = unlimited (all calls in scope)
}

// GraphFilters records the active query filters used to build the document.
type GraphFilters struct {
	SessionID    string `json:"session_id,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	MaxDecisions int    `json:"max_decisions,omitempty"`
}

// ChainIntegrity reports both global SHA-256 hash-chain status and Ed25519 signature verification status.
type ChainIntegrity struct {
	Valid             bool   `json:"valid"`
	TotalRows         int    `json:"total_rows"`
	ChainedRows       int    `json:"chained_rows"`
	LegacyRows        int    `json:"legacy_rows"`
	BrokenSeq         int64  `json:"broken_seq,omitempty"`
	BrokenDecisionID  string `json:"broken_decision_id,omitempty"`
	Reason            string `json:"reason,omitempty"`
	HeadHash          string `json:"head_hash,omitempty"`
	SigAlg            string `json:"sig_alg,omitempty"`
	PubKeyFingerprint string `json:"pubkey_fingerprint,omitempty"`
	SignedNodes       int    `json:"signed_nodes"`
	VerifiedSigs      int    `json:"verified_sigs"`
	UnverifiedSigs    int    `json:"unverified_sigs"`
	FailedSigs        int    `json:"failed_sigs"`
	UnsignedNodes     int    `json:"unsigned_nodes"`
}

// GraphSummary holds top-level counts across the constructed graph.
type GraphSummary struct {
	TotalAgents    int  `json:"total_agents"`
	TotalSessions  int  `json:"total_sessions"`
	TotalNodes     int  `json:"total_nodes"`
	TotalEdges     int  `json:"total_edges"`
	TotalDecisions int  `json:"total_decisions"`
	Truncated      bool `json:"truncated,omitempty"`
	AllowCount     int  `json:"allow_count"`
	DenyCount      int  `json:"deny_count"`
	ApprovalCount  int  `json:"approval_count"`
	TrifectaCount  int  `json:"trifecta_count"`
	KillCount      int  `json:"kill_count"`
	ObservedTools  int  `json:"observed_tools"`
	SubagentLinks  int  `json:"subagent_links"`
}

// AgentSummary groups all sessions and sub-agent delegations under one Agent / SPIFFE identity.
type AgentSummary struct {
	AgentID         string   `json:"agent_id"`
	DisplayName     string   `json:"display_name"`
	SPIFFEID        string   `json:"spiffe_id,omitempty"`
	SessionCount    int      `json:"session_count"`
	CallCount       int      `json:"call_count"`
	AllowCount      int      `json:"allow_count"`
	DenyCount       int      `json:"deny_count"`
	HITLCount       int      `json:"hitl_count"`
	TrifectaCount   int      `json:"trifecta_count"`
	Killed          bool     `json:"killed"`
	KillReason      string   `json:"kill_reason,omitempty"`
	ChainValid      bool     `json:"chain_valid"`
	SigStatus       string   `json:"sig_status"`
	SessionIDs      []string `json:"session_ids"`
	DelegatedAgents []string `json:"delegated_agents,omitempty"`
}

// SessionSummary aggregates per-session call history, lineage, taint state, and integrity.
type SessionSummary struct {
	SessionID       string   `json:"session_id"`
	ParentSessionID string   `json:"parent_session_id,omitempty"`
	ChildSessions   []string `json:"child_sessions,omitempty"`
	AgentID         string   `json:"agent_id,omitempty"`
	AncestorAgents  []string `json:"ancestor_agents,omitempty"`
	FinalState      string   `json:"final_state"`
	StateMask       uint8    `json:"state_mask"`
	CallCount       int      `json:"call_count"`
	NodeCount       int      `json:"node_count"`
	AllowCount      int      `json:"allow_count"`
	DenyCount       int      `json:"deny_count"`
	HITLCount       int      `json:"hitl_count"`
	TrifectaCount   int      `json:"trifecta_count"`
	Killed          bool     `json:"killed"`
	KillReason      string   `json:"kill_reason,omitempty"`
	ChainValid      bool     `json:"chain_valid"`
	SigStatus       string   `json:"sig_status"` // verified | signed_unverified | invalid | unsigned
	FirstTsMs       int64    `json:"first_ts_ms,omitempty"`
	LastTsMs        int64    `json:"last_ts_ms,omitempty"`
	CanvasWidth     int      `json:"canvas_width"`
	CanvasHeight    int      `json:"canvas_height"`
}

// CryptoProof carries complete verifiable SHA-256 and Ed25519 metadata for a node.
type CryptoProof struct {
	SchemaSHA256  string `json:"schema_sha256,omitempty"`
	ArgsSHA256    string `json:"args_sha256,omitempty"`
	PrevHash      string `json:"prev_hash,omitempty"`
	EntryHash     string `json:"entry_hash,omitempty"`
	ChainVerified bool   `json:"chain_verified"`
	ChainError    string `json:"chain_error,omitempty"`
	SigAlg        string `json:"sig_alg,omitempty"` // "Ed25519" (future: "ES256")
	SigKeyID      string `json:"sig_key_id,omitempty"`
	SignedAtMs    int64  `json:"signed_at_ms,omitempty"`
	SignatureB64  string `json:"signature_b64,omitempty"`
	SigStatus     string `json:"sig_status"` // verified | signed_unverified | invalid | unsigned
	SigError      string `json:"sig_error,omitempty"`
}

// GraphNode represents one deterministic event/call in a session execution DAG.
type GraphNode struct {
	ID                  string                     `json:"id"`
	NodeType            string                     `json:"node_type"`
	SessionID           string                     `json:"session_id"`
	ParentSessionID     string                     `json:"parent_session_id,omitempty"`
	AgentID             string                     `json:"agent_id,omitempty"`
	TraceID             string                     `json:"trace_id,omitempty"`
	DecisionID          string                     `json:"decision_id,omitempty"`
	Seq                 int64                      `json:"seq,omitempty"`
	Turn                int                        `json:"turn,omitempty"`
	TimestampMs         int64                      `json:"ts_ms,omitempty"`
	LatencyUS           int64                      `json:"latency_us,omitempty"`
	Label               string                     `json:"label"`
	Server              string                     `json:"server,omitempty"`
	Tool                string                     `json:"tool,omitempty"`
	TrustZone           string                     `json:"trust_zone,omitempty"`
	Action              string                     `json:"action"`
	RuleLayer           string                     `json:"rule_layer,omitempty"`
	RuleID              string                     `json:"rule_id,omitempty"`
	Detail              string                     `json:"detail,omitempty"`
	StateBefore         string                     `json:"state_before,omitempty"`
	StateAfter          string                     `json:"state_after,omitempty"`
	EffectiveState      string                     `json:"effective_state,omitempty"`
	ConfTier            string                     `json:"conf_tier,omitempty"`
	TrifectaLegs        audit.TrifectaLegs         `json:"trifecta_legs"`
	OWASPASI            []string                   `json:"owasp_asi,omitempty"`
	StrippedTools       audit.StrippedToolsSummary `json:"stripped_tools"`
	PRR                 float64                    `json:"prr,omitempty"`
	HijackConfidence    string                     `json:"hijack_confidence,omitempty"`
	TargetArgProvenance audit.TargetArgProvenance  `json:"target_arg_provenance"`
	OpaqueShield        audit.OpaqueShieldSummary  `json:"opaque_shield"`
	ArgKeys             []string                   `json:"arg_keys,omitempty"`
	EgressHosts         []string                   `json:"egress_hosts,omitempty"`
	MatchedSecretRules  []string                   `json:"matched_secret_rules,omitempty"`
	InjectionSource     string                     `json:"injection_source,omitempty"`
	ApprovalID          string                     `json:"approval_id,omitempty"`
	ApprovalStatus      string                     `json:"approval_status,omitempty"`
	Crypto              CryptoProof                `json:"crypto"`
	Lane                int                        `json:"lane"`
	Col                 int                        `json:"col"`
	X                   int                        `json:"x"`
	Y                   int                        `json:"y"`
}

// GraphEdge represents a typed directed causal, temporal, lineage, or cryptographic link.
type GraphEdge struct {
	ID                string `json:"id"`
	Type              string `json:"type"`
	Source            string `json:"source"`
	Target            string `json:"target"`
	SessionID         string `json:"session_id,omitempty"`
	TargetSessionID   string `json:"target_session_id,omitempty"`
	Label             string `json:"label,omitempty"`
	DeltaMs           int64  `json:"delta_ms,omitempty"`
	StateBefore       string `json:"state_before,omitempty"`
	StateAfter        string `json:"state_after,omitempty"`
	RuleID            string `json:"rule_id,omitempty"`
	TrifectaCount     int    `json:"trifecta_count,omitempty"`
	StrippedCount     int    `json:"stripped_count,omitempty"`
	ApprovalID        string `json:"approval_id,omitempty"`
	CanonicalArgsHash string `json:"canonical_args_hash,omitempty"`
	FromEntryHash     string `json:"from_entry_hash,omitempty"`
	ToPrevHash        string `json:"to_prev_hash,omitempty"`
	Interleaved       bool   `json:"interleaved,omitempty"`
	HashLinkVerified  bool   `json:"hash_link_verified"`
	TamperReason      string `json:"tamper_reason,omitempty"`
}

// GraphDocument is the canonical, self-contained execution graph emitted by Taintwall.
type GraphDocument struct {
	SchemaVersion  string           `json:"schema_version"`
	GeneratedAt    string           `json:"generated_at"`
	Filters        GraphFilters     `json:"filters"`
	ChainIntegrity ChainIntegrity   `json:"chain_integrity"`
	Summary        GraphSummary     `json:"summary"`
	Agents         []AgentSummary   `json:"agents"`
	Sessions       []SessionSummary `json:"sessions"`
	Nodes          []GraphNode      `json:"nodes"`
	Edges          []GraphEdge      `json:"edges"`
}
