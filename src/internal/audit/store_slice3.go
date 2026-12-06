package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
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
    decision_id, session_id, ts_ms, turn, action, rule_layer, rule_id,
    trifecta_legs, prr_bps, target_arg_provenance, record_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`,
		rec.DecisionID,
		rec.SessionID,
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
	if s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if sessionID != "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT record_json FROM decisions WHERE session_id = ? ORDER BY ts_ms DESC, rowid DESC LIMIT ?
`, sessionID, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT record_json FROM decisions ORDER BY ts_ms DESC, rowid DESC LIMIT ?
`, limit)
	}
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
