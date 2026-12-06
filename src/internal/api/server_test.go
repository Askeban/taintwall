package api

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
)

func TestAPI_MetricsSessionsAuditAndTokenGatedApprovals(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.APIToken = "super-secret-loopback-token"

	p, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	h := NewHandler(cfg, "0.3.0-test", p)

	// 1. GET /api/v1/metrics returns canonical 8-rule blocks_by_rule and latency histogram.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/metrics, got %d", rec.Code)
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["blocks_by_rule"]; !ok {
		t.Fatalf("missing blocks_by_rule in /api/v1/metrics: %+v", m)
	}

	// 2. GET /api/v1/sessions & /api/v1/audit return 200 JSON.
	for _, ep := range []string{"/api/v1/sessions", "/api/v1/audit"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, ep, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", ep, r.Code)
		}
	}

	// 3. POST /api/v1/approvals/{id}/decide rejects missing/invalid token with 401/403.
	tkt, err := p.ApprovalManager().CreatePending(context.Background(), "dec_1", "sess_1", "jira", "jira_create", "hash123")
	if err != nil {
		t.Fatal(err)
	}

	rNoAuth := httptest.NewRecorder()
	h.ServeHTTP(rNoAuth, httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+tkt.ApprovalID+"/decide", strings.NewReader(`{"approve":true}`)))
	if rNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rNoAuth.Code)
	}

	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+tkt.ApprovalID+"/decide", strings.NewReader(`{"approve":true}`))
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	rBad := httptest.NewRecorder()
	h.ServeHTTP(rBad, reqBad)
	if rBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong token, got %d", rBad.Code)
	}

	// 4. Valid bearer token approves the ticket cleanly.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+tkt.ApprovalID+"/decide", strings.NewReader(`{"approve":true}`))
	reqOK.Header.Set("Authorization", "Bearer super-secret-loopback-token")
	rOK := httptest.NewRecorder()
	h.ServeHTTP(rOK, reqOK)
	if rOK.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d: %s", rOK.Code, rOK.Body.String())
	}
}
