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

	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

// DecisionGraphRow captures one SQLite decision row together with its raw JSON,
// SHA-256 chain verification result, and optional inline Ed25519 signature fields.
type DecisionGraphRow struct {
	Record        DecisionRecord
	RawJSON       string
	SigKeyID      string
	SignedAtMs    int64
	SignatureB64  string
	ChainVerified bool
	ChainError    string
}

// SessionStateRow captures one row from SQLite `session_states`.
type SessionStateRow struct {
	SessionID           string
	ParentSessionID     string
	AgentID             string
	AncestorAgents      []string
	TotalToolCalls      int
	StateMask           uint8
	CompletedTools      []string
	LastCompletedServer string
	LastCompletedTool   string
	UpdatedAtMs         int64
}

// ApprovalRow captures one row from SQLite `approvals`.
type ApprovalRow struct {
	ApprovalID        string
	SessionID         string
	ServerName        string
	ToolName          string
	CanonicalArgsHash string
	Status            string
	ExpiresAtMs       int64
	ConsumedAtMs      int64
}

// GraphSnapshot is a mutually consistent read-only SQLite snapshot used to construct
// Taintwall's canonical execution-flow graph (`taintwall.graph.v1`).
type GraphSnapshot struct {
	Chain          ChainVerifyResult
	Decisions      []DecisionGraphRow
	TotalDecisions int
	Truncated      bool
	ObservedEvents []ObservedEvent
	ObservedTools  []ObservedTool
	SessionStates  []SessionStateRow
	Approvals      []ApprovalRow
	Kills          []KilledEntity
}

// LoadGraphSnapshot reads decisions, observed events, observed tools, session states,
// approvals, and kill switches inside one read-only SQLite snapshot transaction and
// verifies every decision's SHA-256 chain link and SQL column parity.
func (s *Store) LoadGraphSnapshot(ctx context.Context, sessionFilter, agentFilter string, maxDecisions int) (GraphSnapshot, error) {
	if s == nil || s.db == nil {
		return GraphSnapshot{Chain: ChainVerifyResult{Valid: true}}, nil
	}
	sessionFilter = strings.TrimSpace(sessionFilter)
	agentFilter = strings.TrimSpace(agentFilter)

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("begin read-only graph snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	chainRes, err := verifyDecisionChainQueryer(ctx, tx)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("verify decision chain: %w", err)
	}

	snap := GraphSnapshot{
		Chain: chainRes,
	}

	// Walk all decisions in chronological chain order so every filtered node carries
	// its true global SHA-256 chain verification result (fail-visible on tamper).
	dRows, err := tx.QueryContext(ctx, `
SELECT decision_id, session_id, agent_id, trace_id, ts_ms, turn, action, rule_layer, rule_id,
       trifecta_legs, prr_bps, target_arg_provenance, seq, prev_hash, entry_hash, record_json,
       sig_key_id, signed_at_ms, signature_b64
FROM decisions
ORDER BY CASE WHEN seq > 0 THEN 0 ELSE 1 END ASC, seq ASC, ts_ms ASC, rowid ASC`)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("query decisions for graph: %w", err)
	}
	defer dRows.Close()

	expectedSeq := int64(1)
	expectedPrev := decisionGenesisHash
	for dRows.Next() {
		var decID, sessID, agentID, traceID, action, ruleLayer, ruleID, provStatus string
		var prevHash, entryHash, rawJSON, sigKeyID, sigB64 string
		var tsMs, seq, signedAtMs int64
		var turn, trifectaLegs, prrBps int
		if err := dRows.Scan(
			&decID, &sessID, &agentID, &traceID, &tsMs, &turn, &action, &ruleLayer, &ruleID,
			&trifectaLegs, &prrBps, &provStatus, &seq, &prevHash, &entryHash, &rawJSON,
			&sigKeyID, &signedAtMs, &sigB64,
		); err != nil {
			return GraphSnapshot{}, fmt.Errorf("scan decision for graph: %w", err)
		}

		var rec DecisionRecord
		parseErr := json.Unmarshal([]byte(rawJSON), &rec)
		if parseErr != nil {
			rec = DecisionRecord{
				DecisionID:  decID,
				SessionID:   sessID,
				AgentID:     agentID,
				TraceID:     traceID,
				TimestampMs: tsMs,
				Turn:        turn,
				Action:      action,
				RuleLayer:   ruleLayer,
				RuleID:      ruleID,
			}
		}
		rec.Seq = seq
		rec.PrevHash = prevHash
		rec.EntryHash = entryHash

		chainOK := true
		chainErr := ""
		if seq <= 0 {
			chainOK = false
			if seq < 0 {
				chainErr = "negative sequence number (tamper)"
			} else if entryHash != "" || prevHash != "" {
				chainErr = "seq=0 row with non-empty hash metadata (demotion tamper)"
			} else {
				chainErr = "legacy unchained row (seq=0)"
			}
		} else {
			if seq != expectedSeq {
				chainOK = false
				chainErr = fmt.Sprintf("sequence gap/duplicate: expected seq %d, got %d", expectedSeq, seq)
			} else if prevHash != expectedPrev {
				chainOK = false
				chainErr = "prev_hash mismatch (broken chain link)"
			}
			sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", seq, prevHash, rawJSON)))
			computed := hex.EncodeToString(sum[:])
			if computed != entryHash {
				chainOK = false
				if chainErr != "" {
					chainErr += "; "
				}
				chainErr += "entry_hash mismatch (record_json modified)"
			}
			if parseErr != nil {
				chainOK = false
				if chainErr != "" {
					chainErr += "; "
				}
				chainErr += "malformed record_json"
			} else {
				expectedProv := rec.TargetArgProvenance.Status
				if expectedProv == "" {
					expectedProv = "N/A"
				}
				if rec.DecisionID != decID ||
					rec.SessionID != sessID ||
					rec.AgentID != agentID ||
					rec.TraceID != traceID ||
					rec.TimestampMs != tsMs ||
					rec.Turn != turn ||
					rec.Action != action ||
					rec.RuleLayer != ruleLayer ||
					rec.RuleID != ruleID ||
					rec.TrifectaLegs.Count != trifectaLegs ||
					int(rec.PrivilegeReductionRatio*10000) != prrBps ||
					expectedProv != provStatus {
					chainOK = false
					if chainErr != "" {
						chainErr += "; "
					}
					chainErr += "SQL column forgery mismatch vs record_json"
				}
			}
			expectedSeq = seq + 1
			expectedPrev = entryHash
		}

		if sessionFilter != "" && rec.SessionID != sessionFilter {
			continue
		}
		if agentFilter != "" && rec.AgentID != agentFilter {
			continue
		}
		snap.TotalDecisions++
		if maxDecisions > 0 && len(snap.Decisions) >= maxDecisions {
			snap.Truncated = true
			continue
		}
		snap.Decisions = append(snap.Decisions, DecisionGraphRow{
			Record:        rec,
			RawJSON:       rawJSON,
			SigKeyID:      sigKeyID,
			SignedAtMs:    signedAtMs,
			SignatureB64:  sigB64,
			ChainVerified: chainOK,
			ChainError:    chainErr,
		})
	}
	if err := dRows.Err(); err != nil {
		return GraphSnapshot{}, fmt.Errorf("iterate decisions for graph: %w", err)
	}

	// Observed tools (for schema_sha256 enrichment).
	tRows, err := tx.QueryContext(ctx, `
SELECT server_name, tool_name, trust_zone, schema_sha256, canonical_schema_json,
       inferred_sources, inferred_sinks, poison_flags_json, first_seen, last_seen
FROM observed_tools
ORDER BY server_name, tool_name`)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("query observed_tools for graph: %w", err)
	}
	defer tRows.Close()
	for tRows.Next() {
		var t ObservedTool
		var srcRaw, snkRaw, poisonRaw string
		if err := tRows.Scan(
			&t.ServerName, &t.ToolName, &t.TrustZone, &t.SchemaSHA256, &t.CanonicalSchemaJSON,
			&srcRaw, &snkRaw, &poisonRaw, &t.FirstSeen, &t.LastSeen,
		); err != nil {
			return GraphSnapshot{}, fmt.Errorf("scan observed_tool for graph: %w", err)
		}
		t.InferredSources = unmarshalStringSlice(srcRaw)
		t.InferredSinks = unmarshalStringSlice(snkRaw)
		t.PoisonFlags = unmarshalStringSlice(poisonRaw)
		snap.ObservedTools = append(snap.ObservedTools, t)
	}
	if err := tRows.Err(); err != nil {
		return GraphSnapshot{}, err
	}

	// Observed events (for args_sha256, arg_keys, egress_hosts enrichment & observe-only sessions).
	evQuery := `
SELECT id, session_id, parent_session_id, agent_id, trace_id, seq, ts_ms, event_type,
       server_name, tool_name, llm_tool_name, schema_sha256, args_sha256,
       arg_keys_json, matched_secret_rules_json, egress_hosts_json, had_output_exfil
FROM observed_events`
	var evConds []string
	var evArgs []any
	if sessionFilter != "" {
		evConds = append(evConds, "session_id = ?")
		evArgs = append(evArgs, sessionFilter)
	}
	if agentFilter != "" {
		evConds = append(evConds, "agent_id = ?")
		evArgs = append(evArgs, agentFilter)
	}
	if len(evConds) > 0 {
		evQuery += " WHERE " + strings.Join(evConds, " AND ")
	}
	evQuery += " ORDER BY ts_ms ASC, id ASC"
	if maxDecisions > 0 {
		evQuery += " LIMIT ?"
		evArgs = append(evArgs, maxDecisions*2)
	}
	eRows, err := tx.QueryContext(ctx, evQuery, evArgs...)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("query observed_events for graph: %w", err)
	}
	defer eRows.Close()
	for eRows.Next() {
		var ev ObservedEvent
		var argKeysRaw, secRaw, hostsRaw string
		var exfilInt int
		if err := eRows.Scan(
			&ev.ID, &ev.SessionID, &ev.ParentSessionID, &ev.AgentID, &ev.TraceID,
			&ev.Seq, &ev.TimestampMs, &ev.EventType, &ev.ServerName, &ev.ToolName,
			&ev.LLMToolName, &ev.SchemaSHA256, &ev.ArgsSHA256,
			&argKeysRaw, &secRaw, &hostsRaw, &exfilInt,
		); err != nil {
			return GraphSnapshot{}, fmt.Errorf("scan observed_event for graph: %w", err)
		}
		ev.ArgKeys = unmarshalStringSlice(argKeysRaw)
		ev.MatchedSecretRules = unmarshalStringSlice(secRaw)
		ev.EgressHosts = unmarshalStringSlice(hostsRaw)
		ev.HadOutputExfil = exfilInt != 0
		snap.ObservedEvents = append(snap.ObservedEvents, ev)
	}
	if err := eRows.Err(); err != nil {
		return GraphSnapshot{}, err
	}

	// Session states (parent_session_id, ancestor agents, state_mask).
	ssQuery := `
SELECT session_id, parent_session_id, agent_id, ancestor_agent_ids_json,
       total_tool_calls, state_mask, completed_tools_json, last_completed_server, last_completed_tool, updated_at
FROM session_states`
	var ssConds []string
	var ssArgs []any
	if sessionFilter != "" {
		ssConds = append(ssConds, "session_id = ?")
		ssArgs = append(ssArgs, sessionFilter)
	}
	if agentFilter != "" {
		ssConds = append(ssConds, "agent_id = ?")
		ssArgs = append(ssArgs, agentFilter)
	}
	if len(ssConds) > 0 {
		ssQuery += " WHERE " + strings.Join(ssConds, " AND ")
	}
	ssQuery += " ORDER BY updated_at ASC, session_id ASC"
	sRows, err := tx.QueryContext(ctx, ssQuery, ssArgs...)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("query session_states for graph: %w", err)
	}
	defer sRows.Close()
	for sRows.Next() {
		var row SessionStateRow
		var ancRaw, compRaw string
		var mask int
		if err := sRows.Scan(
			&row.SessionID, &row.ParentSessionID, &row.AgentID, &ancRaw,
			&row.TotalToolCalls, &mask, &compRaw, &row.LastCompletedServer, &row.LastCompletedTool, &row.UpdatedAtMs,
		); err != nil {
			return GraphSnapshot{}, fmt.Errorf("scan session_state for graph: %w", err)
		}
		row.StateMask = uint8(mask)
		row.AncestorAgents = unmarshalStringSlice(ancRaw)
		row.CompletedTools = unmarshalStringSlice(compRaw)
		snap.SessionStates = append(snap.SessionStates, row)
	}
	if err := sRows.Err(); err != nil {
		return GraphSnapshot{}, err
	}

	// Approvals (for APPROVAL_BIND edges and canonical_args_hash).
	apQuery := `
SELECT approval_id, session_id, server_name, tool_name, canonical_args_hash, status, expires_at, consumed_at
FROM approvals`
	var apArgs []any
	if sessionFilter != "" {
		apQuery += " WHERE session_id = ?"
		apArgs = append(apArgs, sessionFilter)
	}
	apQuery += " ORDER BY expires_at ASC, approval_id ASC"
	aRows, err := tx.QueryContext(ctx, apQuery, apArgs...)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("query approvals for graph: %w", err)
	}
	defer aRows.Close()
	for aRows.Next() {
		var ap ApprovalRow
		if err := aRows.Scan(
			&ap.ApprovalID, &ap.SessionID, &ap.ServerName, &ap.ToolName,
			&ap.CanonicalArgsHash, &ap.Status, &ap.ExpiresAtMs, &ap.ConsumedAtMs,
		); err != nil {
			return GraphSnapshot{}, fmt.Errorf("scan approval for graph: %w", err)
		}
		snap.Approvals = append(snap.Approvals, ap)
	}
	if err := aRows.Err(); err != nil {
		return GraphSnapshot{}, err
	}

	// Killed entities.
	kRows, err := tx.QueryContext(ctx, `SELECT entity_type, entity_id, reason, killed_at_ms FROM killed_entities ORDER BY killed_at_ms ASC`)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("query killed_entities for graph: %w", err)
	}
	defer kRows.Close()
	for kRows.Next() {
		var k KilledEntity
		if err := kRows.Scan(&k.EntityType, &k.EntityID, &k.Reason, &k.KilledAtMs); err != nil {
			return GraphSnapshot{}, fmt.Errorf("scan killed_entity for graph: %w", err)
		}
		if sessionFilter != "" && k.EntityType == "session" && k.EntityID != sessionFilter {
			continue
		}
		if agentFilter != "" && k.EntityType == "agent" && k.EntityID != agentFilter {
			continue
		}
		snap.Kills = append(snap.Kills, k)
	}
	if err := kRows.Err(); err != nil {
		return GraphSnapshot{}, err
	}

	return snap, nil
}

// VerifyInlineDecisionSignature verifies an inline Ed25519 signature stored on a SQLite
// decision row using the exact RFC 8785 JCS + domain-separated signing input from SignReceipt.
// Returns (status, errorDetail) where status is one of:
// "verified", "signed_unverified", "invalid", "unsigned".
func VerifyInlineDecisionSignature(row DecisionGraphRow, pubKey ed25519.PublicKey) (status string, errMsg string) {
	hasAny := row.SigKeyID != "" || row.SignatureB64 != "" || row.SignedAtMs != 0
	hasAll := row.SigKeyID != "" && row.SignatureB64 != "" && row.SignedAtMs > 0
	if !hasAny {
		return "unsigned", ""
	}
	if !hasAll {
		return "invalid", "corrupted partial inline signature metadata"
	}
	if !isLowerHex64(row.SigKeyID) {
		return "invalid", "malformed sig_key_id (expected 64 lowercase hex)"
	}
	sigBytes, ok := isCanonicalEd25519SigB64(row.SignatureB64)
	if !ok {
		return "invalid", "malformed base64 Ed25519 signature"
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return "signed_unverified", "no public key provided for offline Ed25519 verification"
	}
	expectedKID := KeyID(pubKey)
	if row.SigKeyID != expectedKID {
		return "invalid", fmt.Sprintf("sig_key_id %s does not match provided pubkey %s", row.SigKeyID[:12], expectedKID[:12])
	}
	if row.Record.Seq <= 0 || !isLowerHex64(row.Record.PrevHash) || !isLowerHex64(row.Record.EntryHash) {
		return "invalid", "signed row lacks valid chain sequence/hash metadata"
	}
	payload := ReceiptPayload{
		ReceiptVersion: ReceiptVersion,
		Alg:            ReceiptAlg,
		KeyID:          row.SigKeyID,
		EphemeralKey:   false,
		ChainSeq:       row.Record.Seq,
		PrevHash:       row.Record.PrevHash,
		EntryHash:      row.Record.EntryHash,
		SignedAtMs:     row.SignedAtMs,
		Decision:       json.RawMessage(row.RawJSON),
	}
	rawPayload, err := MarshalJSONNoEscape(payload, false)
	if err != nil {
		return "invalid", fmt.Sprintf("marshal receipt payload: %v", err)
	}
	canonPayload, err := jsonutil.CanonicalizeJSON(rawPayload)
	if err != nil {
		return "invalid", fmt.Sprintf("canonicalize receipt payload: %v", err)
	}
	if !ed25519.Verify(pubKey, buildSigningInput(canonPayload), sigBytes) {
		return "invalid", "Ed25519 signature verification failed (payload or signature tampered)"
	}
	return "verified", ""
}
