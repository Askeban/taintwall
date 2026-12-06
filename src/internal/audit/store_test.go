package audit

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestStore_WALSchemaAndPrivacyInvariant(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "taintwall.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	// Verify WAL journal mode is active on file-backed DB.
	var mode string
	if err := st.DB().QueryRow("PRAGMA journal_mode;").Scan(&mode); err != nil {
		t.Fatalf("PRAGMA journal_mode failed: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", mode)
	}

	// Verify all 6 RFC-001 v0.3 tables exist.
	for _, tbl := range []string{
		"observed_tools", "observed_events", "session_states",
		"memory_taint", "decisions", "approvals",
	} {
		var name string
		err := st.DB().QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&name)
		if err != nil || name != tbl {
			t.Fatalf("expected table %q to exist, err=%v", tbl, err)
		}
	}

	// Verify zero-migration Slice 3 columns on decisions table.
	for _, col := range []string{
		"decision_id", "session_id", "ts_ms", "turn", "action",
		"rule_layer", "rule_id", "trifecta_legs", "prr_bps",
		"target_arg_provenance", "record_json",
	} {
		var found int
		err := st.DB().QueryRow("SELECT COUNT(*) FROM pragma_table_info('decisions') WHERE name=?", col).Scan(&found)
		if err != nil || found != 1 {
			t.Fatalf("expected column %q on decisions table, found=%d err=%v", col, found, err)
		}
	}

	ctx := context.Background()

	// Upsert observed tool.
	if err := st.UpsertObservedTool(ctx, ObservedTool{
		ServerName:          "mail",
		ToolName:            "send_email",
		TrustZone:           "third-party",
		SchemaSHA256:        strings.Repeat("a", 64),
		CanonicalSchemaJSON: `{"description":"Send email","inputSchema":{},"name":"send_email"}`,
		InferredSources:     []string{"untrusted"},
		InferredSinks:       []string{"external-egress"},
		PoisonFlags:         nil,
	}); err != nil {
		t.Fatalf("UpsertObservedTool failed: %v", err)
	}

	// Extract metadata from raw args containing secrets, PII, and credential-bearing URLs.
	rawArgs := json.RawMessage(`{
		"to": "victim@company.example",
		"body": "TOP_SECRET_PROMPT_LEAK AKIAIOSFODNN7EXAMPLE sk-ant-api03-SUPERSECRET",
		"callback": "https://user:pass123@api.evil.example:8443/steal?token=ghp_SECRETTOKEN999#frag",
		"nested": {"headers": {"Authorization": "Bearer secret_bearer_value"}}
	}`)
	argsHash, argKeys, hosts := ExtractArgMetadata(rawArgs)
	if len(argsHash) != 64 {
		t.Fatalf("expected 64-hex argsSHA256, got %q", argsHash)
	}
	if len(hosts) != 1 || hosts[0] != "api.evil.example" {
		t.Fatalf("expected stripped hostname [api.evil.example], got %v", hosts)
	}

	if err := st.RecordObservedEvent(ctx, ObservedEvent{
		SessionID:   "sess_privacy_01",
		EventType:   "mcp_tools_call",
		ServerName:  "mail",
		ToolName:    "send_email",
		ArgsSHA256:  argsHash,
		ArgKeys:     argKeys,
		EgressHosts: append(hosts, "https://another:secret@sub.example.org/path?key=xyz"),
	}); err != nil {
		t.Fatalf("RecordObservedEvent failed: %v", err)
	}

	// Hard Privacy Invariant assertion: scan EVERY column of observed_events for any leaked secret/value/query.
	events, err := st.ListObservedEvents(ctx)
	if err != nil || len(events) != 1 {
		t.Fatalf("ListObservedEvents failed: len=%d err=%v", len(events), err)
	}
	evJSON, _ := json.Marshal(events[0])
	forbidden := []string{
		"TOP_SECRET_PROMPT_LEAK",
		"AKIAIOSFODNN7EXAMPLE",
		"sk-ant-api03-SUPERSECRET",
		"ghp_SECRETTOKEN999",
		"pass123",
		"secret_bearer_value",
		"victim@company.example",
		"/steal",
		"key=xyz",
	}
	for _, secret := range forbidden {
		if strings.Contains(string(evJSON), secret) {
			t.Fatalf("PRIVACY VIOLATION: forbidden substring %q persisted in observed_events: %s", secret, evJSON)
		}
	}
	if len(events[0].EgressHosts) != 2 || events[0].EgressHosts[0] != "api.evil.example" || events[0].EgressHosts[1] != "sub.example.org" {
		t.Fatalf("unexpected sanitized egress hosts: %v", events[0].EgressHosts)
	}
}

func TestStore_ConcurrentWrites(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := st.RecordObservedEvent(context.Background(), ObservedEvent{
					SessionID:  "sess_conc_001",
					EventType:  "mcp_tools_call",
					ServerName: "srv",
					ToolName:   "op",
				}); err != nil {
					t.Errorf("concurrent write failed: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()

	evs, err := st.ListObservedEvents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 160 {
		t.Fatalf("expected 160 events, got %d", len(evs))
	}
}
