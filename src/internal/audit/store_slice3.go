package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/taint"
)

var decisionGenesisHash = strings.Repeat("0", 64)

// ChainVerifyResult reports cryptographic integrity verification over the SQLite decisions chain.
type ChainVerifyResult struct {
	TotalRows        int    `json:"total_rows"`
	ChainedRows      int    `json:"chained_rows"`
	LegacyRows       int    `json:"legacy_rows"`
	Valid            bool   `json:"valid"`
	BrokenSeq        int64  `json:"broken_seq,omitempty"`
	BrokenDecisionID string `json:"broken_decision_id,omitempty"`
	Reason           string `json:"reason,omitempty"`
	HeadHash         string `json:"head_hash,omitempty"`
}

// KilledEntity aliases taint.PersistedKill so Store satisfies taint.KillPersister directly.
type KilledEntity = taint.PersistedKill

// LoadSessionState loads a persisted session state from SQLite `session_states` (cold fallback).
func (s *Store) LoadSessionState(ctx context.Context, sessionID string) (parentID string, stateMask uint8, found bool, err error) {
	if s == nil || s.db == nil {
		return "", 0, false, nil
	}
	var mask int
	err = s.db.QueryRowContext(ctx,
		`SELECT parent_session_id, state_mask FROM session_states WHERE session_id = ?`,
		sessionID,
	).Scan(&parentID, &mask)
	if err == sql.ErrNoRows {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	return parentID, uint8(mask), true, nil
}

// SaveSessionState persists a session's monotonic 2-bit taint state to SQLite `session_states`.
func (s *Store) SaveSessionState(ctx context.Context, sessionID, parentID string, stateMask uint8) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO session_states (session_id, parent_session_id, state_mask, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(session_id) DO UPDATE SET
    parent_session_id = CASE WHEN excluded.parent_session_id != '' THEN excluded.parent_session_id ELSE session_states.parent_session_id END,
    state_mask = session_states.state_mask | excluded.state_mask,
    updated_at = excluded.updated_at
`, sessionID, parentID, int(stateMask), time.Now().UnixMilli())
	return err
}

// SaveSessionAgentMeta persists immutable Turn-0 agent_id, transitive ancestor agent IDs,
// and call/repeat budget counters for cold-fallback recovery after TTL eviction or restart.
func (s *Store) SaveSessionAgentMeta(ctx context.Context, sessionID, agentID string, ancestorAgents []string, totalCalls int, toolCounts map[string]int) error {
	if s == nil || s.db == nil {
		return nil
	}
	ancJSON := marshalStringSlice(ancestorAgents)
	countsBytes, err := json.Marshal(toolCounts)
	if err != nil || len(toolCounts) == 0 {
		countsBytes = []byte("{}")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = s.db.ExecContext(ctx, `
INSERT INTO session_states (
    session_id, parent_session_id, agent_id, ancestor_agent_ids_json, total_tool_calls, tool_counts_json, state_mask, updated_at
) VALUES (?, '', ?, ?, ?, ?, 0, ?)
ON CONFLICT(session_id) DO UPDATE SET
    agent_id = CASE WHEN session_states.agent_id = '' THEN excluded.agent_id ELSE session_states.agent_id END,
    ancestor_agent_ids_json = CASE WHEN excluded.ancestor_agent_ids_json != '[]' THEN excluded.ancestor_agent_ids_json ELSE session_states.ancestor_agent_ids_json END,
    total_tool_calls = CASE WHEN excluded.total_tool_calls > session_states.total_tool_calls THEN excluded.total_tool_calls ELSE session_states.total_tool_calls END,
    tool_counts_json = excluded.tool_counts_json,
    updated_at = excluded.updated_at
`, sessionID, agentID, ancJSON, totalCalls, string(countsBytes), time.Now().UnixMilli())
	return err
}

// LoadSessionAgentMeta restores Turn-0 agent_id, transitive ancestor agent IDs,
// and call budget counters from SQLite `session_states`.
func (s *Store) LoadSessionAgentMeta(ctx context.Context, sessionID string) (agentID string, ancestorAgents []string, totalCalls int, toolCounts map[string]int, found bool, err error) {
	if s == nil || s.db == nil {
		return "", nil, 0, nil, false, nil
	}
	var ancRaw, countsRaw string
	err = s.db.QueryRowContext(ctx, `
SELECT agent_id, ancestor_agent_ids_json, total_tool_calls, tool_counts_json
FROM session_states WHERE session_id = ?
`, sessionID).Scan(&agentID, &ancRaw, &totalCalls, &countsRaw)
	if err == sql.ErrNoRows {
		return "", nil, 0, nil, false, nil
	}
	if err != nil {
		return "", nil, 0, nil, false, err
	}
	ancestorAgents = unmarshalStringSlice(ancRaw)
	toolCounts = make(map[string]int)
	if countsRaw != "" && countsRaw != "{}" {
		_ = json.Unmarshal([]byte(countsRaw), &toolCounts)
	}
	return agentID, ancestorAgents, totalCalls, toolCounts, true, nil
}

// LoadMemoryTaint loads persistent MCP memory/RAG namespace taint from SQLite `memory_taint`.
func (s *Store) LoadMemoryTaint(ctx context.Context, server, namespace string) (uint8, bool, error) {
	if s == nil || s.db == nil {
		return 0, false, nil
	}
	var mask int
	err := s.db.QueryRowContext(ctx,
		`SELECT state_mask FROM memory_taint WHERE server_name = ? AND namespace = ?`,
		server, namespace,
	).Scan(&mask)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint8(mask), true, nil
}

// SaveMemoryTaint monotonically joins and persists namespace taint to SQLite `memory_taint`.
func (s *Store) SaveMemoryTaint(ctx context.Context, server, namespace string, stateMask uint8) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO memory_taint (server_name, namespace, state_mask, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(server_name, namespace) DO UPDATE SET
    state_mask = memory_taint.state_mask | excluded.state_mask,
    updated_at = excluded.updated_at
`, server, namespace, int(stateMask), time.Now().UnixMilli())
	return err
}

// InsertApproval persists a new RFC 8785 JCS approval ticket (metadata + args hash only).
func (s *Store) InsertApproval(ctx context.Context, approvalID, sessionID, server, tool, argsHash, status string, expiresAtMs int64) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO approvals (approval_id, session_id, server_name, tool_name, canonical_args_hash, status, expires_at, consumed_at)
VALUES (?, ?, ?, ?, ?, ?, ?, 0)
`, approvalID, sessionID, server, tool, argsHash, status, expiresAtMs)
	return err
}

// UpdateApprovalStatus updates an approval ticket's status (approved/denied/consumed).
func (s *Store) UpdateApprovalStatus(ctx context.Context, approvalID, status string, consumedAtMs int64) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
UPDATE approvals SET status = ?, consumed_at = CASE WHEN ? > 0 THEN ? ELSE consumed_at END
WHERE approval_id = ?
`, status, consumedAtMs, consumedAtMs, approvalID)
	return err
}

// ConsumeApproval atomically transitions an approved, unconsumed approval ticket
// to consumed in SQLite (CAS: returns true iff exactly 1 row was updated).
func (s *Store) ConsumeApproval(ctx context.Context, approvalID string, consumedAtMs int64) (bool, error) {
	if s == nil || s.db == nil {
		return true, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	res, err := s.db.ExecContext(ctx, `
UPDATE approvals SET status = 'consumed', consumed_at = ?
WHERE approval_id = ? AND status = 'approved' AND consumed_at = 0
`, consumedAtMs, approvalID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// InsertApprovalContext persists structured ApprovalContext JSON on an existing approval ticket.
func (s *Store) InsertApprovalContext(ctx context.Context, approvalID, contextJSON string) error {
	if s == nil || s.db == nil {
		return nil
	}
	if strings.TrimSpace(contextJSON) == "" {
		contextJSON = "{}"
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `UPDATE approvals SET context_json = ? WHERE approval_id = ?`, contextJSON, approvalID)
	return err
}

// GetApprovalContext loads persisted ApprovalContext JSON for an approval ticket.
func (s *Store) GetApprovalContext(ctx context.Context, approvalID string) (string, bool, error) {
	if s == nil || s.db == nil {
		return "", false, nil
	}
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT context_json FROM approvals WHERE approval_id = ?`, approvalID).Scan(&raw)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return raw, true, nil
}

// GetApproval retrieves a single approval ticket by ID.
func (s *Store) GetApproval(ctx context.Context, approvalID string) (sessionID, server, tool, argsHash, status string, expiresAtMs, consumedAtMs int64, found bool, err error) {
	if s == nil || s.db == nil {
		return "", "", "", "", "", 0, 0, false, nil
	}
	err = s.db.QueryRowContext(ctx, `
SELECT session_id, server_name, tool_name, canonical_args_hash, status, expires_at, consumed_at
FROM approvals WHERE approval_id = ?
`, approvalID).Scan(&sessionID, &server, &tool, &argsHash, &status, &expiresAtMs, &consumedAtMs)
	if err == sql.ErrNoRows {
		return "", "", "", "", "", 0, 0, false, nil
	}
	if err != nil {
		return "", "", "", "", "", 0, 0, false, err
	}
	return sessionID, server, tool, argsHash, status, expiresAtMs, consumedAtMs, true, nil
}

// InsertDecision writes an append-only hash-chained DecisionRecord to SQLite `decisions`.
func (s *Store) InsertDecision(ctx context.Context, rec DecisionRecord) error {
	if s == nil || s.db == nil {
		return nil
	}
	if len(rec.OWASPASI) == 0 && rec.RuleID != "" {
		rec.OWASPASI = OWASPForRule(rec.RuleID)
	}
	// Keep chain fields zeroed inside record_json so hash verification is deterministic over stored bytes.
	recForHash := rec
	recForHash.Seq = 0
	recForHash.PrevHash = ""
	recForHash.EntryHash = ""

	recJSON, err := json.Marshal(recForHash)
	if err != nil {
		return fmt.Errorf("marshal decision record: %w", err)
	}
	provStatus := rec.TargetArgProvenance.Status
	if provStatus == "" {
		provStatus = "N/A"
	}
	prrBps := int(rec.PrivilegeReductionRatio * 10000)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite conn: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin immediate: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var lastSeq int64
	var lastHash string
	err = conn.QueryRowContext(ctx,
		`SELECT seq, entry_hash FROM decisions WHERE seq > 0 ORDER BY seq DESC, rowid DESC LIMIT 1`,
	).Scan(&lastSeq, &lastHash)
	nextSeq := int64(1)
	prevHash := decisionGenesisHash
	if err == nil && lastSeq > 0 {
		nextSeq = lastSeq + 1
		prevHash = lastHash
	} else if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("query last chained decision: %w", err)
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", nextSeq, prevHash, string(recJSON))))
	entryHash := hex.EncodeToString(sum[:])

	var sigKeyID, sigB64 string
	var signedAtMs int64
	s.signerMu.RLock()
	priv := s.signer
	s.signerMu.RUnlock()
	if len(priv) == ed25519.PrivateKeySize {
		signedAtMs = time.Now().UnixMilli()
		sr, sErr := SignReceipt(priv, ReceiptPayload{
			ReceiptVersion: ReceiptVersion,
			Alg:            ReceiptAlg,
			EphemeralKey:   false,
			ChainSeq:       nextSeq,
			PrevHash:       prevHash,
			EntryHash:      entryHash,
			SignedAtMs:     signedAtMs,
			Decision:       json.RawMessage(recJSON),
		})
		if sErr != nil {
			return fmt.Errorf("inline sign decision receipt: %w", sErr)
		}
		sigKeyID = sr.Payload.KeyID
		sigB64 = sr.SignatureB64
	}

	_, err = conn.ExecContext(ctx, `
INSERT INTO decisions (
    decision_id, session_id, agent_id, trace_id, seq, prev_hash, entry_hash,
    ts_ms, turn, action, rule_layer, rule_id,
    trifecta_legs, prr_bps, target_arg_provenance, record_json,
    sig_key_id, signed_at_ms, signature_b64
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`,
		rec.DecisionID,
		rec.SessionID,
		rec.AgentID,
		rec.TraceID,
		nextSeq,
		prevHash,
		entryHash,
		rec.TimestampMs,
		rec.Turn,
		rec.Action,
		rec.RuleLayer,
		rec.RuleID,
		rec.TrifectaLegs.Count,
		prrBps,
		provStatus,
		string(recJSON),
		sigKeyID,
		signedAtMs,
		sigB64,
	)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit decision: %w", err)
	}
	committed = true
	return nil
}

// ListDecisions queries persisted DecisionRecords newest-first (optionally filtered by sessionID).
func (s *Store) ListDecisions(ctx context.Context, sessionID string, limit int) ([]DecisionRecord, error) {
	return s.ListDecisionsFiltered(ctx, sessionID, "", limit)
}

// ListDecisionsFiltered queries persisted DecisionRecords newest-first filtered by optional sessionID and agentID.
func (s *Store) ListDecisionsFiltered(ctx context.Context, sessionID, agentID string, limit int) ([]DecisionRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	var where []string
	var args []any
	if sessionID != "" {
		where = append(where, "session_id = ?")
		args = append(args, sessionID)
	}
	if agentID != "" {
		where = append(where, "agent_id = ?")
		args = append(args, agentID)
	}
	query := "SELECT record_json, trace_id, seq, prev_hash, entry_hash FROM decisions"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY ts_ms DESC, rowid DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query decisions: %w", err)
	}
	defer rows.Close()

	var out []DecisionRecord
	for rows.Next() {
		var raw, traceID, prevHash, entryHash string
		var seq int64
		if err := rows.Scan(&raw, &traceID, &seq, &prevHash, &entryHash); err != nil {
			return nil, err
		}
		var rec DecisionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			continue
		}
		if rec.TraceID == "" && traceID != "" {
			rec.TraceID = traceID
		}
		rec.Seq = seq
		rec.PrevHash = prevHash
		rec.EntryHash = entryHash
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DataVersion returns SQLite PRAGMA data_version to detect cross-process / offline DB mutations.
func (s *Store) DataVersion(ctx context.Context) (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	var ver int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&ver); err != nil {
		return 0, err
	}
	return ver, nil
}

// SaveSessionFlow persists completed MCP tools and the latest completed tool across TTL eviction/restarts.
func (s *Store) SaveSessionFlow(ctx context.Context, sessionID string, completedTools []string, lastSrv, lastTool string) error {
	if s == nil || s.db == nil || sessionID == "" {
		return nil
	}
	toolsJSON := marshalStringSlice(completedTools)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO session_states (
    session_id, parent_session_id, completed_tools_json, last_completed_server, last_completed_tool, state_mask, updated_at
) VALUES (?, '', ?, ?, ?, 0, ?)
ON CONFLICT(session_id) DO UPDATE SET
    completed_tools_json = excluded.completed_tools_json,
    last_completed_server = excluded.last_completed_server,
    last_completed_tool = excluded.last_completed_tool,
    updated_at = excluded.updated_at
`, sessionID, toolsJSON, lastSrv, lastTool, time.Now().UnixMilli())
	return err
}

// LoadSessionFlow restores completed MCP flow history from SQLite `session_states`.
func (s *Store) LoadSessionFlow(ctx context.Context, sessionID string) ([]string, string, string, bool, error) {
	if s == nil || s.db == nil || sessionID == "" {
		return nil, "", "", false, nil
	}
	var toolsRaw, lastSrv, lastTool string
	err := s.db.QueryRowContext(ctx, `
SELECT completed_tools_json, last_completed_server, last_completed_tool
FROM session_states WHERE session_id = ?
`, sessionID).Scan(&toolsRaw, &lastSrv, &lastTool)
	if err == sql.ErrNoRows {
		return nil, "", "", false, nil
	}
	if err != nil {
		return nil, "", "", false, err
	}
	return unmarshalStringSlice(toolsRaw), lastSrv, lastTool, true, nil
}

// CancelSessionApprovals marks all pending/unconsumed SQLite approvals for sessionID as denied.
func (s *Store) CancelSessionApprovals(ctx context.Context, sessionID string) error {
	if s == nil || s.db == nil || sessionID == "" {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
UPDATE approvals
SET status = 'denied'
WHERE session_id = ? AND status IN ('pending', 'approved') AND consumed_at = 0
`, sessionID)
	return err
}

// ListSessionsByAgent finds all persisted sessions belonging directly or transitively to agentID.
func (s *Store) ListSessionsByAgent(ctx context.Context, agentID string) ([]string, error) {
	if s == nil || s.db == nil || agentID == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT session_id, agent_id, ancestor_agent_ids_json FROM session_states`)
	if err != nil {
		return nil, fmt.Errorf("query session_states for agent: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var sid, aid, ancRaw string
		if err := rows.Scan(&sid, &aid, &ancRaw); err != nil {
			return nil, err
		}
		if aid == agentID {
			out = append(out, sid)
			continue
		}
		for _, anc := range unmarshalStringSlice(ancRaw) {
			if anc == agentID {
				out = append(out, sid)
				break
			}
		}
	}
	return out, rows.Err()
}

// DecisionSummaryStats holds exact SQL-aggregated KPIs for HTML reporting (anti-flood).
type DecisionSummaryStats struct {
	TotalDecisions int
	DenyCount      int
	ApprovalCount  int
	TrifectaCount  int
	AuditGapCount  int
	UniqueSessions int
	OWASPHits      map[string]int
}

// DecisionStats computes exact SQL aggregate metrics across all decisions (not capped to recent N).
func (s *Store) DecisionStats(ctx context.Context, sessionFilter string) (DecisionSummaryStats, error) {
	stats := DecisionSummaryStats{OWASPHits: make(map[string]int)}
	if s == nil || s.db == nil {
		return stats, nil
	}
	var where string
	var args []any
	if sessionFilter != "" {
		where = " WHERE session_id = ?"
		args = append(args, sessionFilter)
	}
	err := s.db.QueryRowContext(ctx, `
SELECT
    COUNT(*),
    COALESCE(SUM(CASE WHEN action LIKE '%DENY%' OR action = 'KILL_SWITCH' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN action = 'REQUIRE_APPROVAL' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN trifecta_legs >= 3 OR rule_id = 'L0_LETHAL_TRIFECTA' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN rule_id = 'AUDIT_GAP_DETECTED' THEN 1 ELSE 0 END), 0),
    COUNT(DISTINCT CASE WHEN session_id != '' THEN session_id END)
FROM decisions`+where, args...).Scan(
		&stats.TotalDecisions,
		&stats.DenyCount,
		&stats.ApprovalCount,
		&stats.TrifectaCount,
		&stats.AuditGapCount,
		&stats.UniqueSessions,
	)
	if err != nil {
		return stats, fmt.Errorf("aggregate decisions: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT rule_id, COUNT(*) FROM decisions`+where+` GROUP BY rule_id`, args...)
	if err != nil {
		return stats, fmt.Errorf("aggregate owasp hits: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ruleID string
		var cnt int
		if err := rows.Scan(&ruleID, &cnt); err != nil {
			return stats, err
		}
		for _, code := range OWASPForRule(ruleID) {
			stats.OWASPHits[code] += cnt
		}
	}
	return stats, rows.Err()
}

// DistinctObservedToolCalls returns bounded distinct "server#tool" pairs from observed_events.
func (s *Store) DistinctObservedToolCalls(ctx context.Context, sessionFilter string, limit int) (tools []string, sessions int, err error) {
	if s == nil || s.db == nil {
		return nil, 0, nil
	}
	if limit <= 0 {
		limit = 200
	}
	var where string
	var args []any
	if sessionFilter != "" {
		where = " WHERE session_id = ?"
		args = append(args, sessionFilter)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT CASE WHEN session_id != '' THEN session_id END) FROM observed_events`+where, args...).Scan(&sessions); err != nil {
		return nil, 0, err
	}

	toolWhere := " WHERE event_type = 'mcp_tools_call' AND tool_name != ''"
	if sessionFilter != "" {
		toolWhere += " AND session_id = ?"
	}
	qArgs := append([]any(nil), args...)
	qArgs = append(qArgs, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT server_name, tool_name FROM observed_events`+toolWhere+` LIMIT ?`, qArgs...)
	if err != nil {
		return nil, sessions, err
	}
	defer rows.Close()
	for rows.Next() {
		var srv, tl string
		if err := rows.Scan(&srv, &tl); err != nil {
			return nil, sessions, err
		}
		tools = append(tools, srv+"#"+tl)
	}
	return tools, sessions, rows.Err()
}

// ToxicSinkLabels returns all distinct "server#tool" pairs that triggered DENY or trifecta>=3 across ALL history.
func (s *Store) ToxicSinkLabels(ctx context.Context, sessionFilter string) (map[string]bool, error) {
	out := make(map[string]bool)
	if s == nil || s.db == nil {
		return out, nil
	}
	query := `SELECT DISTINCT record_json FROM decisions WHERE (action LIKE '%DENY%' OR trifecta_legs >= 3)`
	var args []any
	if sessionFilter != "" {
		query += ` AND session_id = ?`
		args = append(args, sessionFilter)
	}
	query += ` LIMIT 200`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return out, err
		}
		var rec DecisionRecord
		if json.Unmarshal([]byte(raw), &rec) == nil && rec.Tool != nil && rec.Tool.Name != "" {
			out[rec.Tool.Server+"#"+rec.Tool.Name] = true
		}
	}
	return out, rows.Err()
}

type sqlQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// VerifyDecisionChain verifies the SHA-256 hash chain AND SQL column parity over all `decisions` rows.
func (s *Store) VerifyDecisionChain(ctx context.Context) (ChainVerifyResult, error) {
	if s == nil || s.db == nil {
		return ChainVerifyResult{Valid: true}, nil
	}
	return verifyDecisionChainQueryer(ctx, s.db)
}

func verifyDecisionChainQueryer(ctx context.Context, q sqlQueryer) (ChainVerifyResult, error) {
	res := ChainVerifyResult{Valid: true}

	var negCount int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions WHERE seq < 0`).Scan(&negCount); err != nil {
		return ChainVerifyResult{}, fmt.Errorf("count negative seq decisions: %w", err)
	}
	if negCount > 0 {
		res.Valid = false
		res.Reason = fmt.Sprintf("found %d tampered row(s) with seq < 0", negCount)
		return res, nil
	}

	var taintedLegacy int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions WHERE seq = 0 AND (entry_hash != '' OR prev_hash != '')`).Scan(&taintedLegacy); err != nil {
		return ChainVerifyResult{}, fmt.Errorf("check seq=0 hash fields: %w", err)
	}
	if taintedLegacy > 0 {
		res.Valid = false
		res.Reason = "found seq=0 row with non-empty hash metadata (demotion tamper)"
		return res, nil
	}

	var partialSig int
	if err := q.QueryRowContext(ctx, `
SELECT COUNT(*) FROM decisions
WHERE (sig_key_id != '' OR signature_b64 != '' OR signed_at_ms != 0)
  AND NOT (sig_key_id != '' AND signature_b64 != '' AND signed_at_ms > 0)
`).Scan(&partialSig); err != nil {
		return ChainVerifyResult{}, fmt.Errorf("check inline signature metadata: %w", err)
	}
	if partialSig > 0 {
		res.Valid = false
		res.Reason = fmt.Sprintf("found %d row(s) with corrupted partial inline signature metadata", partialSig)
		return res, nil
	}

	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions WHERE seq = 0`).Scan(&res.LegacyRows); err != nil {
		return ChainVerifyResult{}, fmt.Errorf("count legacy decisions: %w", err)
	}

	var minChainedRowID, maxLegacyRowID int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MIN(rowid), 0) FROM decisions WHERE seq > 0`).Scan(&minChainedRowID); err != nil {
		return ChainVerifyResult{}, fmt.Errorf("query min chained rowid: %w", err)
	}
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(rowid), 0) FROM decisions WHERE seq = 0`).Scan(&maxLegacyRowID); err != nil {
		return ChainVerifyResult{}, fmt.Errorf("query max legacy rowid: %w", err)
	}
	if minChainedRowID > 0 && maxLegacyRowID > minChainedRowID {
		res.Valid = false
		res.Reason = "found seq=0 row inserted or demoted after chained rows"
		res.TotalRows = res.LegacyRows
		return res, nil
	}

	rows, err := q.QueryContext(ctx, `
SELECT decision_id, session_id, agent_id, trace_id, ts_ms, turn, action, rule_layer, rule_id,
       trifecta_legs, prr_bps, target_arg_provenance, seq, prev_hash, entry_hash, record_json
FROM decisions
WHERE seq > 0
ORDER BY seq ASC, rowid ASC`)
	if err != nil {
		return ChainVerifyResult{}, fmt.Errorf("query decision chain: %w", err)
	}
	defer rows.Close()

	expectedSeq := int64(1)
	expectedPrev := decisionGenesisHash
	for rows.Next() {
		var decID, sessID, agentID, traceID, action, ruleLayer, ruleID, provStatus, prevHash, entryHash, rawJSON string
		var tsMs, seq int64
		var turn, trifectaLegs, prrBps int
		if err := rows.Scan(&decID, &sessID, &agentID, &traceID, &tsMs, &turn, &action, &ruleLayer, &ruleID,
			&trifectaLegs, &prrBps, &provStatus, &seq, &prevHash, &entryHash, &rawJSON); err != nil {
			return ChainVerifyResult{}, fmt.Errorf("scan decision chain: %w", err)
		}
		res.ChainedRows++
		if seq != expectedSeq {
			res.Valid = false
			res.BrokenSeq = seq
			res.BrokenDecisionID = decID
			res.Reason = fmt.Sprintf("sequence gap or duplicate: expected seq %d, got %d", expectedSeq, seq)
			res.TotalRows = res.ChainedRows + res.LegacyRows
			return res, nil
		}
		if prevHash != expectedPrev {
			res.Valid = false
			res.BrokenSeq = seq
			res.BrokenDecisionID = decID
			res.Reason = "prev_hash mismatch (chain link broken)"
			res.TotalRows = res.ChainedRows + res.LegacyRows
			return res, nil
		}
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", seq, prevHash, rawJSON)))
		computed := hex.EncodeToString(sum[:])
		if computed != entryHash {
			res.Valid = false
			res.BrokenSeq = seq
			res.BrokenDecisionID = decID
			res.Reason = "entry_hash mismatch (record_json modified)"
			res.TotalRows = res.ChainedRows + res.LegacyRows
			return res, nil
		}
		var parsed DecisionRecord
		if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
			res.Valid = false
			res.BrokenSeq = seq
			res.BrokenDecisionID = decID
			res.Reason = "malformed record_json payload"
			res.TotalRows = res.ChainedRows + res.LegacyRows
			return res, nil
		}
		expectedProv := parsed.TargetArgProvenance.Status
		if expectedProv == "" {
			expectedProv = "N/A"
		}
		if parsed.DecisionID != decID ||
			parsed.SessionID != sessID ||
			parsed.AgentID != agentID ||
			parsed.TraceID != traceID ||
			parsed.TimestampMs != tsMs ||
			parsed.Turn != turn ||
			parsed.Action != action ||
			parsed.RuleLayer != ruleLayer ||
			parsed.RuleID != ruleID ||
			parsed.TrifectaLegs.Count != trifectaLegs ||
			int(parsed.PrivilegeReductionRatio*10000) != prrBps ||
			expectedProv != provStatus {
			res.Valid = false
			res.BrokenSeq = seq
			res.BrokenDecisionID = decID
			res.Reason = "SQL index column mismatch vs record_json (column forgery detected)"
			res.TotalRows = res.ChainedRows + res.LegacyRows
			return res, nil
		}
		res.HeadHash = entryHash
		expectedSeq++
		expectedPrev = entryHash
	}
	if err := rows.Err(); err != nil {
		return ChainVerifyResult{}, err
	}
	res.TotalRows = res.ChainedRows + res.LegacyRows
	return res, nil
}

// SaveKill persists an emergency kill-switch entry to SQLite `killed_entities`.
func (s *Store) SaveKill(ctx context.Context, entityType, entityID, reason string, killedAtMs int64) error {
	if s == nil || s.db == nil {
		return nil
	}
	if killedAtMs == 0 {
		killedAtMs = time.Now().UnixMilli()
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO killed_entities (entity_type, entity_id, reason, killed_at_ms)
VALUES (?, ?, ?, ?)
ON CONFLICT(entity_type, entity_id) DO UPDATE SET
    reason = excluded.reason,
    killed_at_ms = excluded.killed_at_ms
`, entityType, entityID, reason, killedAtMs)
	return err
}

// LoadKills returns all persisted killed sessions/agents for cold-start hydration.
func (s *Store) LoadKills(ctx context.Context) ([]KilledEntity, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT entity_type, entity_id, reason, killed_at_ms FROM killed_entities`)
	if err != nil {
		return nil, fmt.Errorf("query killed_entities: %w", err)
	}
	defer rows.Close()

	var out []KilledEntity
	for rows.Next() {
		var k KilledEntity
		if err := rows.Scan(&k.EntityType, &k.EntityID, &k.Reason, &k.KilledAtMs); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// SaveSessionPrincipal persists immutable Turn-0 principal_tier, caller_role, and
// principal_locked to SQLite `session_states` (first-write-wins lock; never overwritten once locked).
func (s *Store) SaveSessionPrincipal(ctx context.Context, sessionID, tier, role string, locked bool) error {
	if s == nil || s.db == nil {
		return nil
	}
	lockInt := 0
	if locked {
		lockInt = 1
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO session_states (
    session_id, parent_session_id, principal_tier, caller_role, principal_locked, state_mask, updated_at
) VALUES (?, '', ?, ?, ?, 0, ?)
ON CONFLICT(session_id) DO UPDATE SET
    principal_tier   = CASE
        WHEN session_states.principal_locked = 0 THEN excluded.principal_tier
        WHEN (CASE excluded.principal_tier WHEN 'anonymous' THEN 0 WHEN 'customer' THEN 1 WHEN 'partner' THEN 2 WHEN 'internal' THEN 3 WHEN '' THEN 3 ELSE 0 END) <
             (CASE session_states.principal_tier WHEN 'anonymous' THEN 0 WHEN 'customer' THEN 1 WHEN 'partner' THEN 2 WHEN 'internal' THEN 3 WHEN '' THEN 3 ELSE 0 END)
             THEN excluded.principal_tier
        ELSE session_states.principal_tier
    END,
    caller_role      = CASE WHEN session_states.principal_locked = 0 THEN excluded.caller_role      ELSE session_states.caller_role END,
    principal_locked = CASE WHEN session_states.principal_locked = 0 THEN excluded.principal_locked ELSE session_states.principal_locked END,
    updated_at       = excluded.updated_at
`, sessionID, tier, role, lockInt, time.Now().UnixMilli())
	return err
}

// LoadSessionPrincipal restores Turn-0 principal_tier, caller_role, and principal_locked from SQLite `session_states`.
func (s *Store) LoadSessionPrincipal(ctx context.Context, sessionID string) (tier, role string, locked, found bool, err error) {
	if s == nil || s.db == nil {
		return "", "", false, false, nil
	}
	var lockInt int
	err = s.db.QueryRowContext(ctx, `
SELECT principal_tier, caller_role, principal_locked
FROM session_states WHERE session_id = ?
`, sessionID).Scan(&tier, &role, &lockInt)
	if err == sql.ErrNoRows {
		return "", "", false, false, nil
	}
	if err != nil {
		return "", "", false, false, err
	}
	return tier, role, lockInt != 0, true, nil
}

// LoadMemoryTaintWithMeta loads coarse namespace taint along with dual-lifetime metadata (RFC-006).
func (s *Store) LoadMemoryTaintWithMeta(ctx context.Context, server, namespace string) (taint.PersistedMemoryTaint, bool, error) {
	if s == nil || s.db == nil {
		return taint.PersistedMemoryTaint{}, false, nil
	}
	var mask, noWTTL int
	var upd, exp, noWAnc int64
	err := s.db.QueryRowContext(ctx,
		`SELECT state_mask, updated_at, expires_at, no_writer_ttl, no_writer_anchor FROM memory_taint WHERE server_name = ? AND namespace = ?`,
		server, namespace,
	).Scan(&mask, &upd, &exp, &noWTTL, &noWAnc)
	if err == sql.ErrNoRows {
		return taint.PersistedMemoryTaint{}, false, nil
	}
	if err != nil {
		return taint.PersistedMemoryTaint{}, false, err
	}
	return taint.PersistedMemoryTaint{
		StateMask:        uint8(mask),
		UpdatedAtMs:      upd,
		ExpiresAtMs:      exp,
		NoWriterTTL:      noWTTL != 0,
		NoWriterAnchorMs: noWAnc,
	}, true, nil
}

// SaveMemoryTaintWithTTL monotonically joins and persists coarse namespace taint preserving both
// positive absolute expiry and no-writer-TTL reader anchor independently (RFC-006).
func (s *Store) SaveMemoryTaintWithTTL(ctx context.Context, server, namespace string, entry taint.PersistedMemoryTaint) error {
	if s == nil || s.db == nil {
		return nil
	}
	upd := entry.UpdatedAtMs
	if upd <= 0 {
		upd = time.Now().UnixMilli()
	}
	noWInt := 0
	noWAnc := entry.NoWriterAnchorMs
	if entry.NoWriterTTL || (entry.ExpiresAtMs == 0 && entry.StateMask != 0) {
		noWInt = 1
		if noWAnc == 0 {
			noWAnc = upd
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO memory_taint (server_name, namespace, state_mask, updated_at, expires_at, no_writer_ttl, no_writer_anchor)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(server_name, namespace) DO UPDATE SET
    state_mask = CASE
        WHEN memory_taint.expires_at > 0 AND memory_taint.no_writer_ttl = 0 AND memory_taint.expires_at <= excluded.updated_at THEN excluded.state_mask
        ELSE memory_taint.state_mask | excluded.state_mask
    END,
    expires_at = CASE
        WHEN memory_taint.expires_at > 0 AND memory_taint.no_writer_ttl = 0 AND memory_taint.expires_at <= excluded.updated_at THEN excluded.expires_at
        WHEN excluded.expires_at > memory_taint.expires_at THEN excluded.expires_at
        ELSE memory_taint.expires_at
    END,
    no_writer_ttl = CASE
        WHEN memory_taint.expires_at > 0 AND memory_taint.no_writer_ttl = 0 AND memory_taint.expires_at <= excluded.updated_at THEN excluded.no_writer_ttl
        WHEN memory_taint.no_writer_ttl != 0 OR (memory_taint.expires_at = 0 AND memory_taint.state_mask != 0) OR excluded.no_writer_ttl != 0 THEN 1
        ELSE 0
    END,
    no_writer_anchor = CASE
        WHEN memory_taint.expires_at > 0 AND memory_taint.no_writer_ttl = 0 AND memory_taint.expires_at <= excluded.updated_at THEN excluded.no_writer_anchor
        ELSE MAX(
            CASE
                WHEN memory_taint.no_writer_ttl != 0 THEN (CASE WHEN memory_taint.no_writer_anchor > 0 THEN memory_taint.no_writer_anchor ELSE memory_taint.updated_at END)
                WHEN memory_taint.expires_at = 0 AND memory_taint.state_mask != 0 THEN memory_taint.updated_at
                ELSE 0
            END,
            excluded.no_writer_anchor
        )
    END,
    updated_at = MAX(memory_taint.updated_at, excluded.updated_at)
`, server, namespace, int(entry.StateMask), upd, entry.ExpiresAtMs, noWInt, noWAnc)
	return err
}

// LoadMemoryKeyTaint loads per-record key-scoped memory taint with dual-lifetime metadata (RFC-006).
func (s *Store) LoadMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string) (taint.PersistedMemoryTaint, bool, error) {
	if s == nil || s.db == nil {
		return taint.PersistedMemoryTaint{}, false, nil
	}
	var mask, noWTTL int
	var upd, exp, noWAnc int64
	err := s.db.QueryRowContext(ctx,
		`SELECT state_mask, updated_at, expires_at, no_writer_ttl, no_writer_anchor FROM memory_key_taint WHERE server_name = ? AND namespace = ? AND record_key = ?`,
		server, namespace, recordKey,
	).Scan(&mask, &upd, &exp, &noWTTL, &noWAnc)
	if err == sql.ErrNoRows {
		return taint.PersistedMemoryTaint{}, false, nil
	}
	if err != nil {
		return taint.PersistedMemoryTaint{}, false, err
	}
	return taint.PersistedMemoryTaint{
		StateMask:        uint8(mask),
		UpdatedAtMs:      upd,
		ExpiresAtMs:      exp,
		NoWriterTTL:      noWTTL != 0,
		NoWriterAnchorMs: noWAnc,
	}, true, nil
}

// LoadMemoryAnyKeyTaint joins all non-expired key-scoped taint entries for (server, namespace)
// using the same dual-lifetime rule as RAM memEntryExpired (RFC-006 fail-closed bulk read).
func (s *Store) LoadMemoryAnyKeyTaint(ctx context.Context, server, namespace string, nowMs, maxAgeMs int64) (uint8, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT state_mask, updated_at, expires_at, no_writer_ttl, no_writer_anchor FROM memory_key_taint WHERE server_name = ? AND namespace = ?`,
		server, namespace,
	)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var acc uint8
	for rows.Next() {
		var mask, noWTTL int
		var upd, exp, noWAnc int64
		if err := rows.Scan(&mask, &upd, &exp, &noWTTL, &noWAnc); err != nil {
			return 0, err
		}
		if mask == 0 {
			continue
		}
		aliveByAbs := exp > 0 && nowMs < exp
		isNoW := noWTTL != 0 || exp == 0
		anchor := noWAnc
		if anchor == 0 {
			anchor = upd
		}
		aliveByNoW := isNoW && (maxAgeMs <= 0 || anchor == 0 || nowMs < anchor+maxAgeMs)
		if !aliveByAbs && !aliveByNoW {
			continue
		}
		acc |= uint8(mask)
	}
	return acc, rows.Err()
}

// SaveMemoryKeyTaint monotonically joins and persists key-scoped memory taint preserving both
// positive absolute expiry and no-writer-TTL reader anchor independently (RFC-006).
func (s *Store) SaveMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string, entry taint.PersistedMemoryTaint) error {
	if s == nil || s.db == nil {
		return nil
	}
	upd := entry.UpdatedAtMs
	if upd <= 0 {
		upd = time.Now().UnixMilli()
	}
	noWInt := 0
	noWAnc := entry.NoWriterAnchorMs
	if entry.NoWriterTTL || (entry.ExpiresAtMs == 0 && entry.StateMask != 0) {
		noWInt = 1
		if noWAnc == 0 {
			noWAnc = upd
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO memory_key_taint (server_name, namespace, record_key, state_mask, updated_at, expires_at, no_writer_ttl, no_writer_anchor)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(server_name, namespace, record_key) DO UPDATE SET
    state_mask = CASE
        WHEN memory_key_taint.expires_at > 0 AND memory_key_taint.no_writer_ttl = 0 AND memory_key_taint.expires_at <= excluded.updated_at THEN excluded.state_mask
        ELSE memory_key_taint.state_mask | excluded.state_mask
    END,
    expires_at = CASE
        WHEN memory_key_taint.expires_at > 0 AND memory_key_taint.no_writer_ttl = 0 AND memory_key_taint.expires_at <= excluded.updated_at THEN excluded.expires_at
        WHEN excluded.expires_at > memory_key_taint.expires_at THEN excluded.expires_at
        ELSE memory_key_taint.expires_at
    END,
    no_writer_ttl = CASE
        WHEN memory_key_taint.expires_at > 0 AND memory_key_taint.no_writer_ttl = 0 AND memory_key_taint.expires_at <= excluded.updated_at THEN excluded.no_writer_ttl
        WHEN memory_key_taint.no_writer_ttl != 0 OR (memory_key_taint.expires_at = 0 AND memory_key_taint.state_mask != 0) OR excluded.no_writer_ttl != 0 THEN 1
        ELSE 0
    END,
    no_writer_anchor = CASE
        WHEN memory_key_taint.expires_at > 0 AND memory_key_taint.no_writer_ttl = 0 AND memory_key_taint.expires_at <= excluded.updated_at THEN excluded.no_writer_anchor
        ELSE MAX(
            CASE
                WHEN memory_key_taint.no_writer_ttl != 0 THEN (CASE WHEN memory_key_taint.no_writer_anchor > 0 THEN memory_key_taint.no_writer_anchor ELSE memory_key_taint.updated_at END)
                WHEN memory_key_taint.expires_at = 0 AND memory_key_taint.state_mask != 0 THEN memory_key_taint.updated_at
                ELSE 0
            END,
            excluded.no_writer_anchor
        )
    END,
    updated_at = MAX(memory_key_taint.updated_at, excluded.updated_at)
`, server, namespace, recordKey, int(entry.StateMask), upd, entry.ExpiresAtMs, noWInt, noWAnc)
	return err
}

// SaveSessionBinding durably persists immutable declared_principal_tier, trace_id binding,
// trace_correlated, and strict_scope_ancestors to SQLite session_states (RFC-006 CR-9 / CR-14).
func (s *Store) SaveSessionBinding(ctx context.Context, sessionID, declaredTier, traceID string, traceCorrelated, strictScopeAncestors bool) error {
	if s == nil || s.db == nil || sessionID == "" {
		return nil
	}
	corrInt := 0
	if traceCorrelated {
		corrInt = 1
	}
	strictInt := 0
	if strictScopeAncestors {
		strictInt = 1
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if traceID != "" {
		var existingTraceID string
		qErr := s.db.QueryRowContext(ctx, `SELECT trace_id FROM session_states WHERE session_id = ?`, sessionID).Scan(&existingTraceID)
		if qErr != nil && qErr != sql.ErrNoRows {
			return qErr
		}
		if qErr == nil && existingTraceID != "" && existingTraceID != traceID {
			return taint.ErrTraceIDMismatchWrap(sessionID, existingTraceID, traceID)
		}
	}
	var storedTraceID string
	err := s.db.QueryRowContext(ctx, `
INSERT INTO session_states (
    session_id, parent_session_id, declared_principal_tier, trace_id, trace_correlated, strict_scope_ancestors, state_mask, updated_at
) VALUES (?, '', ?, ?, ?, ?, 0, ?)
ON CONFLICT(session_id) DO UPDATE SET
    declared_principal_tier = CASE WHEN session_states.declared_principal_tier = '' THEN excluded.declared_principal_tier ELSE session_states.declared_principal_tier END,
    trace_id                = CASE WHEN session_states.trace_id = '' THEN excluded.trace_id ELSE session_states.trace_id END,
    trace_correlated        = CASE WHEN session_states.trace_correlated != 0 OR excluded.trace_correlated != 0 THEN 1 ELSE 0 END,
    strict_scope_ancestors  = CASE WHEN session_states.strict_scope_ancestors != 0 OR excluded.strict_scope_ancestors != 0 THEN 1 ELSE 0 END,
    updated_at              = excluded.updated_at
RETURNING trace_id
`, sessionID, declaredTier, traceID, corrInt, strictInt, time.Now().UnixMilli()).Scan(&storedTraceID)
	if err != nil {
		return err
	}
	if traceID != "" && storedTraceID != "" && storedTraceID != traceID {
		return taint.ErrTraceIDMismatchWrap(sessionID, storedTraceID, traceID)
	}
	return nil
}

// LoadSessionBinding restores declared_principal_tier, trace_id binding, trace_correlated,
// and strict_scope_ancestors from SQLite session_states (RFC-006 CR-9 / CR-14).
func (s *Store) LoadSessionBinding(ctx context.Context, sessionID string) (declaredTier, traceID string, traceCorrelated, strictScopeAncestors, found bool, err error) {
	if s == nil || s.db == nil || sessionID == "" {
		return "", "", false, false, false, nil
	}
	var corrInt, strictInt int
	err = s.db.QueryRowContext(ctx, `
SELECT declared_principal_tier, trace_id, trace_correlated, strict_scope_ancestors
FROM session_states WHERE session_id = ?
`, sessionID).Scan(&declaredTier, &traceID, &corrInt, &strictInt)
	if err == sql.ErrNoRows {
		return "", "", false, false, false, nil
	}
	if err != nil {
		return "", "", false, false, false, err
	}
	return declaredTier, traceID, corrInt != 0, strictInt != 0, true, nil
}

// SaveSessionStatesAtomic monotonically persists both aggregate state_mask and locally acquired
// local_state_mask in ONE atomic SQLite statement so a crash or error can never split the two masks (RFC-006).
func (s *Store) SaveSessionStatesAtomic(ctx context.Context, sessionID, parentID string, stateMask, localStateMask uint8) error {
	if s == nil || s.db == nil || sessionID == "" {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO session_states (
    session_id, parent_session_id, state_mask, local_state_mask, local_state_tracked, updated_at
) VALUES (?, ?, ?, ?, 1, ?)
ON CONFLICT(session_id) DO UPDATE SET
    parent_session_id   = CASE WHEN session_states.parent_session_id = '' THEN excluded.parent_session_id ELSE session_states.parent_session_id END,
    state_mask          = session_states.state_mask | excluded.state_mask,
    local_state_mask    = session_states.local_state_mask | excluded.local_state_mask,
    local_state_tracked = 1,
    updated_at          = excluded.updated_at
`, sessionID, parentID, int(stateMask), int(localStateMask), time.Now().UnixMilli())
	return err
}

// LoadSessionLocalState restores locally acquired taint mask and whether local-state tracking was persisted (RFC-006 M4).
func (s *Store) LoadSessionLocalState(ctx context.Context, sessionID string) (localStateMask uint8, tracked bool, err error) {
	if s == nil || s.db == nil || sessionID == "" {
		return 0, false, nil
	}
	var mask, trackedInt int
	err = s.db.QueryRowContext(ctx, `
SELECT local_state_mask, local_state_tracked
FROM session_states WHERE session_id = ?
`, sessionID).Scan(&mask, &trackedInt)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint8(mask), trackedInt != 0, nil
}

func unionStringSlices(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// LoadTraceState loads persisted W3C traceparent correlation state from SQLite trace_states (RFC-006).
func (s *Store) LoadTraceState(ctx context.Context, traceID string) (taint.PersistedTraceState, bool, error) {
	if s == nil || s.db == nil || traceID == "" {
		return taint.PersistedTraceState{}, false, nil
	}
	var mask, enforceInt int
	var minTier, sidsRaw, aidsRaw, ssRaw, injRaw string
	var upd, exp int64
	err := s.db.QueryRowContext(ctx, `
SELECT state_mask, min_principal_tier, any_enforce, session_ids_json, agent_ids_json, session_states_json, injection_point_json, updated_at, expires_at
FROM trace_states WHERE trace_id = ?
`, traceID).Scan(&mask, &minTier, &enforceInt, &sidsRaw, &aidsRaw, &ssRaw, &injRaw, &upd, &exp)
	if err == sql.ErrNoRows {
		return taint.PersistedTraceState{}, false, nil
	}
	if err != nil {
		return taint.PersistedTraceState{}, false, err
	}
	var inj *taint.AncestorNode
	if strings.TrimSpace(injRaw) != "" {
		var node taint.AncestorNode
		if json.Unmarshal([]byte(injRaw), &node) == nil {
			inj = &node
		}
	}
	var sessStates map[string]uint8
	if strings.TrimSpace(ssRaw) != "" && ssRaw != "{}" {
		_ = json.Unmarshal([]byte(ssRaw), &sessStates)
	}
	return taint.PersistedTraceState{
		TraceID:          traceID,
		StateMask:        uint8(mask),
		MinPrincipalTier: minTier,
		AnyEnforce:       enforceInt != 0,
		SessionIDs:       unmarshalStringSlice(sidsRaw),
		AgentIDs:         unmarshalStringSlice(aidsRaw),
		SessionStates:    sessStates,
		InjectionPoint:   inj,
		UpdatedAtMs:      upd,
		ExpiresAtMs:      exp,
	}, true, nil
}

// SaveTraceState atomically unions and monotonically persists W3C traceparent correlation state
// under s.writeMu so concurrent delayed saves or RAM evictions never drop participants (RFC-006 CR-13).
func (s *Store) SaveTraceState(ctx context.Context, st taint.PersistedTraceState) error {
	if s == nil || s.db == nil || st.TraceID == "" {
		return nil
	}
	upd := st.UpdatedAtMs
	if upd == 0 {
		upd = time.Now().UnixMilli()
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	mergedMask := st.StateMask
	mergedMinTier := st.MinPrincipalTier
	mergedEnforce := st.AnyEnforce
	mergedSids := append([]string(nil), st.SessionIDs...)
	mergedAids := append([]string(nil), st.AgentIDs...)
	mergedSS := make(map[string]uint8, len(st.SessionStates))
	for k, v := range st.SessionStates {
		mergedSS[k] = v
	}
	mergedInj := ""
	if st.InjectionPoint != nil {
		if b, err := json.Marshal(st.InjectionPoint); err == nil {
			mergedInj = string(b)
		}
	}
	mergedExp := st.ExpiresAtMs

	var curMask, curEnf int
	var curMinTier, curSidsRaw, curAidsRaw, curSSRaw, curInjRaw string
	var curExp int64
	qErr := s.db.QueryRowContext(ctx, `
SELECT state_mask, min_principal_tier, any_enforce, session_ids_json, agent_ids_json, session_states_json, injection_point_json, expires_at
FROM trace_states WHERE trace_id = ?
`, st.TraceID).Scan(&curMask, &curMinTier, &curEnf, &curSidsRaw, &curAidsRaw, &curSSRaw, &curInjRaw, &curExp)
	if qErr != nil && qErr != sql.ErrNoRows {
		return qErr
	}
	if qErr == nil && (curExp == 0 || curExp > upd) {
		mergedMask |= uint8(curMask)
		if curMinTier != "" {
			if mergedMinTier == "" {
				mergedMinTier = curMinTier
			} else {
				mergedMinTier = config.MinTrustTier(curMinTier, mergedMinTier)
			}
		}
		mergedEnforce = mergedEnforce || curEnf != 0
		mergedSids = unionStringSlices(unmarshalStringSlice(curSidsRaw), mergedSids)
		mergedAids = unionStringSlices(unmarshalStringSlice(curAidsRaw), mergedAids)
		if strings.TrimSpace(curSSRaw) != "" && curSSRaw != "{}" {
			var curSS map[string]uint8
			if json.Unmarshal([]byte(curSSRaw), &curSS) == nil {
				for k, v := range curSS {
					mergedSS[k] |= v
				}
			}
		}
		if curInjRaw != "" {
			mergedInj = curInjRaw
		}
		if curExp > mergedExp {
			mergedExp = curExp
		}
	}

	enforceInt := 0
	if mergedEnforce {
		enforceInt = 1
	}
	sidsJSON := marshalStringSlice(mergedSids)
	aidsJSON := marshalStringSlice(mergedAids)
	ssJSON := "{}"
	if len(mergedSS) > 0 {
		if b, err := json.Marshal(mergedSS); err == nil {
			ssJSON = string(b)
		}
	}

	_, err := s.db.ExecContext(ctx, `
INSERT INTO trace_states (
    trace_id, state_mask, min_principal_tier, any_enforce, session_ids_json, agent_ids_json, session_states_json, injection_point_json, updated_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(trace_id) DO UPDATE SET
    state_mask           = excluded.state_mask,
    min_principal_tier   = excluded.min_principal_tier,
    any_enforce          = excluded.any_enforce,
    session_ids_json     = excluded.session_ids_json,
    agent_ids_json       = excluded.agent_ids_json,
    session_states_json  = excluded.session_states_json,
    injection_point_json = excluded.injection_point_json,
    updated_at           = excluded.updated_at,
    expires_at           = excluded.expires_at
`, st.TraceID, int(mergedMask), mergedMinTier, enforceInt, sidsJSON, aidsJSON, ssJSON, mergedInj, upd, mergedExp)
	return err
}
