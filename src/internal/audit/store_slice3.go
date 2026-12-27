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
    principal_tier   = CASE WHEN session_states.principal_locked = 0 THEN excluded.principal_tier   ELSE session_states.principal_tier END,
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
