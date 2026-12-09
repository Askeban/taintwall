package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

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

// InsertDecision writes a zero-migration RFC-001 v0.3 DecisionRecord to SQLite `decisions`.
func (s *Store) InsertDecision(ctx context.Context, rec DecisionRecord) error {
	if s == nil || s.db == nil {
		return nil
	}
	recJSON, err := json.Marshal(rec)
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
	_, err = s.db.ExecContext(ctx, `
INSERT OR REPLACE INTO decisions (
    decision_id, session_id, agent_id, ts_ms, turn, action, rule_layer, rule_id,
    trifecta_legs, prr_bps, target_arg_provenance, record_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`,
		rec.DecisionID,
		rec.SessionID,
		rec.AgentID,
		rec.TimestampMs,
		rec.Turn,
		rec.Action,
		rec.RuleLayer,
		rec.RuleID,
		rec.TrifectaLegs.Count,
		prrBps,
		provStatus,
		string(recJSON),
	)
	return err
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
	query := "SELECT record_json FROM decisions"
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
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rec DecisionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
