package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/graph"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
)

type fakeGraphSource struct {
	store *audit.Store
}

func (f fakeGraphSource) Metrics() httpproxy.HealthMetrics { return httpproxy.HealthMetrics{} }
func (f fakeGraphSource) AuditStore() *audit.Store         { return f.store }

func TestAPIGraphEndpoint_AllFormatsAndErrors(t *testing.T) {
	ctx := context.Background()
	store, err := audit.Open(filepath.Join(t.TempDir(), "api_graph.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.InsertDecision(ctx, audit.DecisionRecord{
		DecisionID:     "dec_api_1",
		SessionID:      "sess_api",
		AgentID:        "agent_api",
		Turn:           1,
		TimestampMs:    time.Now().UnixMilli(),
		EffectiveState: "Clean",
		Action:         "ALLOW",
		RuleLayer:      "L1_PRESET",
		RuleID:         "L1_ALLOW",
		Tool:           &audit.ToolRef{Server: "docs", Name: "search", TrustZone: "internal"},
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(config.Config{Mode: "enforce", Preset: "medium"}, "test", fakeGraphSource{store: store})

	cases := []struct {
		query    string
		wantCode int
		wantCT   string
		contains string
	}{
		{"?format=json", http.StatusOK, "application/json", `"schema_version": "taintwall.graph.v1"`},
		{"?format=cytoscape&session=sess_api", http.StatusOK, "application/json", `"elements"`},
		{"?format=mermaid&session=sess_api", http.StatusOK, "text/plain", "flowchart LR"},
		{"?format=dot&session=sess_api", http.StatusOK, "text/vnd.graphviz", "digraph TaintwallExecutionGraph"},
		{"?format=csv&agent_id=agent_api", http.StatusOK, "text/csv", "entry_hash"},
		{"?format=xml", http.StatusBadRequest, "application/json", "INVALID_FORMAT"},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/graph"+tc.query, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("GET /api/v1/graph%s: got %d, want %d (body=%s)", tc.query, rec.Code, tc.wantCode, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.wantCT) {
			t.Fatalf("GET /api/v1/graph%s: Content-Type=%q want %q", tc.query, rec.Header().Get("Content-Type"), tc.wantCT)
		}
		if !strings.Contains(rec.Body.String(), tc.contains) {
			t.Fatalf("GET /api/v1/graph%s: missing %q in body", tc.query, tc.contains)
		}
		if tc.query == "?format=json" {
			var doc graph.GraphDocument
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatalf("invalid JSON response: %v", err)
			}
			if doc.Summary.TotalNodes != 1 || doc.Summary.TotalSessions != 1 {
				t.Fatalf("unexpected graph summary: %+v", doc.Summary)
			}
		}
	}
}
