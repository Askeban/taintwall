// Package audit implements Taintwall's metadata-only SQLite WAL store.
//
// HARD PRIVACY INVARIANT (RFC-001 v0.3 §6):
// ZERO raw prompts, raw tool arguments, raw tool responses, or raw secrets
// are EVER written to SQLite. Only hashes, key names, and stripped hostnames
// are persisted.
package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

const schemaDDL = `
CREATE TABLE IF NOT EXISTS observed_tools (
    server_name           TEXT NOT NULL,
    tool_name             TEXT NOT NULL,
    trust_zone            TEXT NOT NULL,
    schema_sha256         TEXT NOT NULL,
    canonical_schema_json TEXT NOT NULL,
    inferred_sources      TEXT NOT NULL,
    inferred_sinks        TEXT NOT NULL,
    poison_flags_json     TEXT NOT NULL,
    first_seen            INTEGER NOT NULL,
    last_seen             INTEGER NOT NULL,
    PRIMARY KEY (server_name, tool_name)
);

CREATE TABLE IF NOT EXISTS observed_events (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id                TEXT NOT NULL,
    parent_session_id         TEXT NOT NULL DEFAULT '',
    agent_id                  TEXT NOT NULL DEFAULT '',
    trace_id                  TEXT NOT NULL DEFAULT '',
    seq                       INTEGER NOT NULL DEFAULT 0,
    ts_ms                     INTEGER NOT NULL,
    event_type                TEXT NOT NULL,
    server_name               TEXT NOT NULL DEFAULT '',
    tool_name                 TEXT NOT NULL DEFAULT '',
    llm_tool_name             TEXT NOT NULL DEFAULT '',
    schema_sha256             TEXT NOT NULL DEFAULT '',
    args_sha256               TEXT NOT NULL DEFAULT '',
    arg_keys_json             TEXT NOT NULL DEFAULT '[]',
    matched_secret_rules_json TEXT NOT NULL DEFAULT '[]',
    egress_hosts_json         TEXT NOT NULL DEFAULT '[]',
    had_output_exfil          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_observed_events_session ON observed_events(session_id, ts_ms, id);

CREATE TABLE IF NOT EXISTS session_states (
    session_id              TEXT PRIMARY KEY,
    parent_session_id       TEXT NOT NULL DEFAULT '',
    agent_id                TEXT NOT NULL DEFAULT '',
    ancestor_agent_ids_json TEXT NOT NULL DEFAULT '[]',
    total_tool_calls        INTEGER NOT NULL DEFAULT 0,
    tool_counts_json        TEXT NOT NULL DEFAULT '{}',
    completed_tools_json    TEXT NOT NULL DEFAULT '[]',
    last_completed_server   TEXT NOT NULL DEFAULT '',
    last_completed_tool     TEXT NOT NULL DEFAULT '',
    principal_tier          TEXT NOT NULL DEFAULT '',
    declared_principal_tier TEXT NOT NULL DEFAULT '',
    caller_role             TEXT NOT NULL DEFAULT '',
    principal_locked        INTEGER NOT NULL DEFAULT 0,
    trace_id                TEXT NOT NULL DEFAULT '',
    trace_correlated        INTEGER NOT NULL DEFAULT 0,
    strict_scope_ancestors  INTEGER NOT NULL DEFAULT 0,
    state_mask              INTEGER NOT NULL DEFAULT 0,
    local_state_mask        INTEGER NOT NULL DEFAULT 0,
    local_state_tracked     INTEGER NOT NULL DEFAULT 0,
    updated_at              INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_taint (
    server_name      TEXT NOT NULL,
    namespace        TEXT NOT NULL,
    state_mask       INTEGER NOT NULL DEFAULT 0,
    updated_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL DEFAULT 0,
    no_writer_ttl    INTEGER NOT NULL DEFAULT 0,
    no_writer_anchor INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (server_name, namespace)
);

CREATE TABLE IF NOT EXISTS memory_key_taint (
    server_name      TEXT NOT NULL,
    namespace        TEXT NOT NULL,
    record_key       TEXT NOT NULL,
    state_mask       INTEGER NOT NULL DEFAULT 0,
    updated_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL DEFAULT 0,
    no_writer_ttl    INTEGER NOT NULL DEFAULT 0,
    no_writer_anchor INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (server_name, namespace, record_key)
);
CREATE INDEX IF NOT EXISTS idx_memory_key_taint_ns ON memory_key_taint(server_name, namespace);

CREATE TABLE IF NOT EXISTS trace_states (
    trace_id             TEXT PRIMARY KEY,
    state_mask           INTEGER NOT NULL DEFAULT 0,
    min_principal_tier   TEXT NOT NULL DEFAULT '',
    any_enforce          INTEGER NOT NULL DEFAULT 0,
    session_ids_json     TEXT NOT NULL DEFAULT '[]',
    agent_ids_json       TEXT NOT NULL DEFAULT '[]',
    session_states_json  TEXT NOT NULL DEFAULT '{}',
    injection_point_json TEXT NOT NULL DEFAULT '',
    updated_at           INTEGER NOT NULL,
    expires_at           INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS decisions (
    decision_id           TEXT PRIMARY KEY,
    session_id            TEXT NOT NULL,
    agent_id              TEXT NOT NULL DEFAULT '',
    trace_id              TEXT NOT NULL DEFAULT '',
    seq                   INTEGER NOT NULL DEFAULT 0,
    prev_hash             TEXT NOT NULL DEFAULT '',
    entry_hash            TEXT NOT NULL DEFAULT '',
    ts_ms                 INTEGER NOT NULL,
    turn                  INTEGER NOT NULL DEFAULT 0,
    action                TEXT NOT NULL,
    rule_layer            TEXT NOT NULL,
    rule_id               TEXT NOT NULL,
    trifecta_legs         INTEGER NOT NULL DEFAULT 0,
    prr_bps               INTEGER NOT NULL DEFAULT 0,
    target_arg_provenance TEXT NOT NULL DEFAULT 'N/A',
    record_json           TEXT NOT NULL,
    sig_key_id            TEXT NOT NULL DEFAULT '',
    signed_at_ms          INTEGER NOT NULL DEFAULT 0,
    signature_b64         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_decisions_session ON decisions(session_id, ts_ms);
CREATE INDEX IF NOT EXISTS idx_decisions_agent ON decisions(agent_id, ts_ms);
CREATE INDEX IF NOT EXISTS idx_decisions_seq ON decisions(seq);
CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_seq_unique ON decisions(seq) WHERE seq > 0;

CREATE TABLE IF NOT EXISTS approvals (
    approval_id         TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL,
    server_name         TEXT NOT NULL,
    tool_name           TEXT NOT NULL,
    canonical_args_hash TEXT NOT NULL,
    status              TEXT NOT NULL,
    expires_at          INTEGER NOT NULL,
    consumed_at         INTEGER NOT NULL DEFAULT 0,
    context_json        TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS killed_entities (
    entity_type  TEXT NOT NULL,
    entity_id    TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    killed_at_ms INTEGER NOT NULL,
    PRIMARY KEY (entity_type, entity_id)
);
`

// ObservedTool is a row in the metadata-only observed_tools table.
type ObservedTool struct {
	ServerName          string
	ToolName            string
	TrustZone           string
	SchemaSHA256        string
	CanonicalSchemaJSON string
	InferredSources     []string
	InferredSinks       []string
	PoisonFlags         []string
	FirstSeen           int64
	LastSeen            int64
}

// ObservedEvent is a row in the metadata-only observed_events table.
type ObservedEvent struct {
	ID                 int64
	SessionID          string
	ParentSessionID    string
	AgentID            string
	TraceID            string
	Seq                int64
	TimestampMs        int64
	EventType          string // e.g., mcp_tools_list, mcp_tools_call, llm_tools_declared
	ServerName         string
	ToolName           string
	LLMToolName        string
	SchemaSHA256       string
	ArgsSHA256         string
	ArgKeys            []string
	MatchedSecretRules []string
	EgressHosts        []string // hostnames ONLY (paths/queries/credentials stripped)
	HadOutputExfil     bool
}

// Store wraps Taintwall's pure-Go SQLite WAL database.
type Store struct {
	db       *sql.DB
	writeMu  sync.Mutex
	seqMu    sync.Mutex
	seqMap   map[string]int64
	signerMu sync.RWMutex
	signer   ed25519.PrivateKey
}

// SetSigner configures an optional Ed25519 private key for inline decision receipt signing.
// Passing nil or an empty slice disables inline signing; malformed non-empty keys fail closed.
func (s *Store) SetSigner(priv ed25519.PrivateKey) error {
	if s == nil {
		return nil
	}
	if len(priv) == 0 {
		s.signerMu.Lock()
		clear(s.signer)
		s.signer = nil
		s.signerMu.Unlock()
		return nil
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid Ed25519 private key length %d (expected %d)", len(priv), ed25519.PrivateKeySize)
	}
	cp := make(ed25519.PrivateKey, len(priv))
	copy(cp, priv)
	s.signerMu.Lock()
	clear(s.signer)
	s.signer = cp
	s.signerMu.Unlock()
	return nil
}

// SignerKeyID returns the active inline signing key_id (or "" when inline signing is disabled).
func (s *Store) SignerKeyID() string {
	if s == nil {
		return ""
	}
	s.signerMu.RLock()
	priv := s.signer
	s.signerMu.RUnlock()
	if len(priv) != ed25519.PrivateKeySize {
		return ""
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return ""
	}
	return KeyID(pub)
}

// Open opens (or creates) a SQLite WAL database at dbPath with busy_timeout=5000
// and initializes all RFC-001 v0.3 schema tables.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("db_path is required")
	}
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create db dir %q: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dbPath, err)
	}
	// Single connection inside the Store serializes writes cleanly while WAL
	// allows concurrent external readers (e.g. `taintwall propose` / `audit`).
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}
	for _, colSpec := range [][3]string{
		{"observed_events", "agent_id", "TEXT NOT NULL DEFAULT ''"},
		{"observed_events", "trace_id", "TEXT NOT NULL DEFAULT ''"},
		{"decisions", "agent_id", "TEXT NOT NULL DEFAULT ''"},
		{"decisions", "trace_id", "TEXT NOT NULL DEFAULT ''"},
		{"decisions", "seq", "INTEGER NOT NULL DEFAULT 0"},
		{"decisions", "prev_hash", "TEXT NOT NULL DEFAULT ''"},
		{"decisions", "entry_hash", "TEXT NOT NULL DEFAULT ''"},
		{"decisions", "sig_key_id", "TEXT NOT NULL DEFAULT ''"},
		{"decisions", "signed_at_ms", "INTEGER NOT NULL DEFAULT 0"},
		{"decisions", "signature_b64", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "agent_id", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "ancestor_agent_ids_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"session_states", "total_tool_calls", "INTEGER NOT NULL DEFAULT 0"},
		{"session_states", "tool_counts_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"session_states", "completed_tools_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"session_states", "last_completed_server", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "last_completed_tool", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "principal_tier", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "caller_role", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "principal_locked", "INTEGER NOT NULL DEFAULT 0"},
		{"approvals", "context_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"memory_taint", "expires_at", "INTEGER NOT NULL DEFAULT 0"},
		{"memory_taint", "no_writer_ttl", "INTEGER NOT NULL DEFAULT 0"},
		{"memory_taint", "no_writer_anchor", "INTEGER NOT NULL DEFAULT 0"},
		{"memory_key_taint", "no_writer_ttl", "INTEGER NOT NULL DEFAULT 0"},
		{"memory_key_taint", "no_writer_anchor", "INTEGER NOT NULL DEFAULT 0"},
		{"session_states", "declared_principal_tier", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "trace_id", "TEXT NOT NULL DEFAULT ''"},
		{"session_states", "trace_correlated", "INTEGER NOT NULL DEFAULT 0"},
		{"session_states", "strict_scope_ancestors", "INTEGER NOT NULL DEFAULT 0"},
		{"session_states", "local_state_mask", "INTEGER NOT NULL DEFAULT 0"},
		{"session_states", "local_state_tracked", "INTEGER NOT NULL DEFAULT 0"},
		{"trace_states", "session_states_json", "TEXT NOT NULL DEFAULT '{}'"},
	} {
		if err := ensureColumn(db, colSpec[0], colSpec[1], colSpec[2]); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS idx_decisions_agent ON decisions(agent_id, ts_ms)`)
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS idx_decisions_seq ON decisions(seq)`)
	_, _ = db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_seq_unique ON decisions(seq) WHERE seq > 0`)

	return &Store{
		db:     db,
		seqMap: make(map[string]int64),
	}, nil
}

// Close closes the underlying SQLite connection cleanly and zeroes any in-memory signing key.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.signerMu.Lock()
	clear(s.signer)
	s.signer = nil
	s.signerMu.Unlock()
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB for read-only verification in tests.
func (s *Store) DB() *sql.DB {
	return s.db
}

// UpsertObservedTool inserts or updates an MCP tool's metadata and pin hash.
func (s *Store) UpsertObservedTool(ctx context.Context, tool ObservedTool) error {
	if s == nil || s.db == nil {
		return nil
	}
	now := time.Now().UnixMilli()
	firstSeen := tool.FirstSeen
	if firstSeen == 0 {
		firstSeen = now
	}
	lastSeen := tool.LastSeen
	if lastSeen == 0 {
		lastSeen = now
	}

	sourcesJSON := marshalStringSlice(tool.InferredSources)
	sinksJSON := marshalStringSlice(tool.InferredSinks)
	flagsJSON := marshalStringSlice(tool.PoisonFlags)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx, `
INSERT INTO observed_tools (
    server_name, tool_name, trust_zone, schema_sha256, canonical_schema_json,
    inferred_sources, inferred_sinks, poison_flags_json, first_seen, last_seen
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(server_name, tool_name) DO UPDATE SET
    trust_zone = excluded.trust_zone,
    schema_sha256 = excluded.schema_sha256,
    canonical_schema_json = excluded.canonical_schema_json,
    inferred_sources = excluded.inferred_sources,
    inferred_sinks = excluded.inferred_sinks,
    poison_flags_json = excluded.poison_flags_json,
    last_seen = excluded.last_seen
`,
		tool.ServerName,
		tool.ToolName,
		tool.TrustZone,
		tool.SchemaSHA256,
		tool.CanonicalSchemaJSON,
		sourcesJSON,
		sinksJSON,
		flagsJSON,
		firstSeen,
		lastSeen,
	)
	if err != nil {
		return fmt.Errorf("upsert observed_tool %s/%s: %w", tool.ServerName, tool.ToolName, err)
	}
	return nil
}

// ListObservedTools returns all observed MCP tools ordered deterministically by (server_name, tool_name).
func (s *Store) ListObservedTools(ctx context.Context) ([]ObservedTool, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT server_name, tool_name, trust_zone, schema_sha256, canonical_schema_json,
       inferred_sources, inferred_sinks, poison_flags_json, first_seen, last_seen
FROM observed_tools
ORDER BY server_name ASC, tool_name ASC`)
	if err != nil {
		return nil, fmt.Errorf("query observed_tools: %w", err)
	}
	defer rows.Close()

	var out []ObservedTool
	for rows.Next() {
		var t ObservedTool
		var sourcesRaw, sinksRaw, flagsRaw string
		if err := rows.Scan(
			&t.ServerName, &t.ToolName, &t.TrustZone, &t.SchemaSHA256, &t.CanonicalSchemaJSON,
			&sourcesRaw, &sinksRaw, &flagsRaw, &t.FirstSeen, &t.LastSeen,
		); err != nil {
			return nil, fmt.Errorf("scan observed_tool: %w", err)
		}
		t.InferredSources = unmarshalStringSlice(sourcesRaw)
		t.InferredSinks = unmarshalStringSlice(sinksRaw)
		t.PoisonFlags = unmarshalStringSlice(flagsRaw)
		out = append(out, t)
	}
	return out, rows.Err()
}

// RecordObservedEvent persists a strictly metadata-only event into observed_events.
// Defense-in-depth sanitizes EgressHosts to bare hostnames only and validates ArgsSHA256.
func (s *Store) RecordObservedEvent(ctx context.Context, ev ObservedEvent) error {
	if s == nil || s.db == nil {
		return nil
	}
	tsMs := ev.TimestampMs
	if tsMs == 0 {
		tsMs = time.Now().UnixMilli()
	}
	seq := ev.Seq
	if seq == 0 {
		seq = s.nextSeq(ev.SessionID)
	}

	// Defense-in-depth privacy sanitization: hostnames only, never full URLs or secrets.
	cleanHosts := sanitizeHosts(ev.EgressHosts)
	cleanArgsHash := ""
	if ev.ArgsSHA256 != "" {
		if norm, err := jsonutil.NormalizePinHash(ev.ArgsSHA256); err == nil {
			cleanArgsHash = norm
		}
	}
	cleanSchemaHash := ""
	if ev.SchemaSHA256 != "" {
		if norm, err := jsonutil.NormalizePinHash(ev.SchemaSHA256); err == nil {
			cleanSchemaHash = norm
		}
	}

	hadExfil := 0
	if ev.HadOutputExfil {
		hadExfil = 1
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx, `
INSERT INTO observed_events (
    session_id, parent_session_id, agent_id, trace_id, seq, ts_ms, event_type,
    server_name, tool_name, llm_tool_name, schema_sha256, args_sha256,
    arg_keys_json, matched_secret_rules_json, egress_hosts_json, had_output_exfil
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`,
		ev.SessionID,
		ev.ParentSessionID,
		ev.AgentID,
		ev.TraceID,
		seq,
		tsMs,
		ev.EventType,
		ev.ServerName,
		ev.ToolName,
		ev.LLMToolName,
		cleanSchemaHash,
		cleanArgsHash,
		marshalStringSlice(ev.ArgKeys),
		marshalStringSlice(ev.MatchedSecretRules),
		marshalStringSlice(cleanHosts),
		hadExfil,
	)
	if err != nil {
		return fmt.Errorf("insert observed_event: %w", err)
	}
	return nil
}

// ListObservedEvents returns all observed events in chronological order for offline replay.
func (s *Store) ListObservedEvents(ctx context.Context) ([]ObservedEvent, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, session_id, parent_session_id, agent_id, trace_id, seq, ts_ms, event_type,
       server_name, tool_name, llm_tool_name, schema_sha256, args_sha256,
       arg_keys_json, matched_secret_rules_json, egress_hosts_json, had_output_exfil
FROM observed_events
ORDER BY ts_ms ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query observed_events: %w", err)
	}
	defer rows.Close()

	var out []ObservedEvent
	for rows.Next() {
		var ev ObservedEvent
		var keysRaw, secretsRaw, hostsRaw string
		var hadExfil int
		if err := rows.Scan(
			&ev.ID, &ev.SessionID, &ev.ParentSessionID, &ev.AgentID, &ev.TraceID, &ev.Seq, &ev.TimestampMs, &ev.EventType,
			&ev.ServerName, &ev.ToolName, &ev.LLMToolName, &ev.SchemaSHA256, &ev.ArgsSHA256,
			&keysRaw, &secretsRaw, &hostsRaw, &hadExfil,
		); err != nil {
			return nil, fmt.Errorf("scan observed_event: %w", err)
		}
		ev.ArgKeys = unmarshalStringSlice(keysRaw)
		ev.MatchedSecretRules = unmarshalStringSlice(secretsRaw)
		ev.EgressHosts = unmarshalStringSlice(hostsRaw)
		ev.HadOutputExfil = hadExfil != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) nextSeq(sessionID string) int64 {
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	s.seqMap[sessionID]++
	return s.seqMap[sessionID]
}

func ensureColumn(db *sql.DB, table, column, colDef string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return fmt.Errorf("pragma table_info(%s): %w", table, err)
	}
	found := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if found {
		return nil
	}
	_, err = db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, colDef))
	return err
}

var urlExtractRE = regexp.MustCompile(`https?://[^\s"'<>\]\)]+`)

// ExtractArgMetadata derives strictly metadata-only fields from raw MCP tool
// arguments: canonical RFC 8785 SHA-256 hash, sorted key names ONLY, and
// stripped hostnames ONLY (no values, paths, queries, or credentials).
func ExtractArgMetadata(rawArgs json.RawMessage) (argsSHA256 string, argKeys []string, egressHosts []string) {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil, nil
	}

	if canon, err := jsonutil.CanonicalizeJSON(trimmed); err == nil {
		argsSHA256 = jsonutil.SHA256Hex(canon)
	} else {
		// In observe mode with malformed/duplicate JSON, still hash deterministically without storing raw args.
		argsSHA256 = jsonutil.SHA256Hex(trimmed)
	}

	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return argsSHA256, nil, nil
	}

	keySet := make(map[string]struct{})
	hostSet := make(map[string]struct{})
	walkArgsMetadata(parsed, "", 0, keySet, hostSet)

	if len(keySet) > 0 {
		argKeys = make([]string, 0, len(keySet))
		for k := range keySet {
			argKeys = append(argKeys, k)
		}
		sort.Strings(argKeys)
	}
	if len(hostSet) > 0 {
		egressHosts = make([]string, 0, len(hostSet))
		for h := range hostSet {
			egressHosts = append(egressHosts, h)
		}
		sort.Strings(egressHosts)
	}
	return argsSHA256, argKeys, egressHosts
}

func walkArgsMetadata(node any, prefix string, depth int, keys, hosts map[string]struct{}) {
	if depth > 32 {
		return
	}
	switch x := node.(type) {
	case map[string]any:
		for k, v := range x {
			pathKey := k
			if prefix != "" {
				pathKey = prefix + "." + k
			}
			keys[pathKey] = struct{}{}
			walkArgsMetadata(v, pathKey, depth+1, keys, hosts)
		}
	case []any:
		for _, elem := range x {
			walkArgsMetadata(elem, prefix, depth+1, keys, hosts)
		}
	case string:
		for _, match := range urlExtractRE.FindAllString(x, 16) {
			if h := extractCleanHostname(match); h != "" {
				hosts[h] = struct{}{}
			}
		}
	}
}

func extractCleanHostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return sanitizeSingleHostname(h)
}

func sanitizeHosts(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		h := strings.TrimSpace(raw)
		if strings.Contains(h, "://") {
			h = extractCleanHostname(h)
		} else {
			h = sanitizeSingleHostname(strings.ToLower(h))
		}
		if h != "" {
			seen[h] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func sanitizeSingleHostname(h string) string {
	if h == "" || len(h) > 253 {
		return ""
	}
	// Reject any URL residue, credentials, paths, queries, or control bytes.
	if strings.ContainsAny(h, "/?#@&= \t\r\n:") {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		isValid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
		if !isValid {
			return ""
		}
	}
	return h
}

func marshalStringSlice(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func unmarshalStringSlice(raw string) []string {
	if raw == "" || raw == "[]" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}
