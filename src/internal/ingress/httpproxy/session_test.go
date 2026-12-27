package httpproxy

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sec-company/taintwall/internal/config"
)

func TestParseRouteLineageAndValidation(t *testing.T) {
	req := httptest.NewRequest("POST", "/s/root1234~child567/llm/openai/v1/chat/completions", nil)
	info, err := ParseRoute(req, config.PresetMedium, false, nil)
	if err != nil {
		t.Fatalf("ParseRoute failed: %v", err)
	}
	if info.SessionID != "child567" || info.ParentSessionID != "root1234" {
		t.Fatalf("unexpected lineage: %+v", info)
	}
	if info.Kind != RouteLLM || info.UpstreamName != "openai" || info.UpstreamPath != "/v1/chat/completions" {
		t.Fatalf("unexpected upstream route: %+v", info)
	}

	// Colon alias also accepted.
	reqColon := httptest.NewRequest("POST", "/s/root1234:child567/mcp/github", nil)
	infoC, err := ParseRoute(reqColon, config.PresetMedium, false, nil)
	if err != nil {
		t.Fatalf("colon lineage failed: %v", err)
	}
	if infoC.SessionID != "child567" || infoC.ParentSessionID != "root1234" || infoC.Kind != RouteMCP {
		t.Fatalf("unexpected colon route: %+v", infoC)
	}

	// Invalid short segment rejected.
	reqBad := httptest.NewRequest("POST", "/s/abc/llm/openai/v1/chat/completions", nil)
	if _, err := ParseRoute(reqBad, config.PresetEasy, false, nil); err == nil {
		t.Fatalf("expected error on short session segment")
	}

	// Lineage depth > 8 rejected.
	deep := strings.Repeat("seg12345~", 8) + "seg12345"
	reqDeep := httptest.NewRequest("POST", "/s/"+deep+"/llm/openai/v1/chat/completions", nil)
	if _, err := ParseRoute(reqDeep, config.PresetEasy, false, nil); err == nil {
		t.Fatalf("expected error when lineage depth > 8")
	}

	// Path traversal and X-Agent-ID log injection rejected.
	reqTrav := httptest.NewRequest("POST", "/s/root1234/mcp/github/../../admin", nil)
	if _, err := ParseRoute(reqTrav, config.PresetMedium, false, nil); err == nil {
		t.Fatalf("expected path traversal rejection")
	}
	reqBadAgent := httptest.NewRequest("POST", "/s/root1234/llm/openai/v1/chat/completions", nil)
	reqBadAgent.Header.Set("X-Agent-ID", "bot\nWARN fake_log=1")
	if _, err := ParseRoute(reqBadAgent, config.PresetMedium, false, nil); err == nil {
		t.Fatalf("expected X-Agent-ID newline rejection")
	}
}

func TestMissingSessionPolicy(t *testing.T) {
	// Hard preset fails closed.
	reqHard := httptest.NewRequest("POST", "/llm/openai/v1/chat/completions", nil)
	if _, err := ParseRoute(reqHard, config.PresetHard, false, nil); err == nil {
		t.Fatalf("expected MISSING_SESSION_ID error in hard preset")
	}

	// Medium preset without IP fallback isolates different auth/body prefixes behind same NAT IP.
	r1 := httptest.NewRequest("POST", "/llm/openai/v1/chat/completions", nil)
	r1.RemoteAddr = "10.0.0.1:12345"
	r1.Header.Set("Authorization", "Bearer tenant-a")
	r2 := httptest.NewRequest("POST", "/llm/openai/v1/chat/completions", nil)
	r2.RemoteAddr = "10.0.0.1:54321"
	r2.Header.Set("Authorization", "Bearer tenant-b")

	i1, err := ParseRoute(r1, config.PresetMedium, false, []byte(`{"messages":[{"content":"a"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	i2, err := ParseRoute(r2, config.PresetMedium, false, []byte(`{"messages":[{"content":"b"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if i1.SessionID == i2.SessionID {
		t.Fatalf("expected isolated session keys behind shared NAT IP, got %q", i1.SessionID)
	}
}

func TestSessionChurnCanary(t *testing.T) {
	var fired int
	canary := NewSessionChurnCanary(func(a ChurnAlert) {
		fired++
	})

	for i := 0; i < 20; i++ {
		canary.Record("agent-x", fmt.Sprintf("sess_%04d_abcd", i), RouteMCP)
	}
	if fired != 1 {
		t.Fatalf("expected canary alert to fire once, fired=%d", fired)
	}
	alerts := canary.Alerts()
	if len(alerts) != 1 || alerts[0].AgentID != "agent-x" {
		t.Fatalf("unexpected alerts: %+v", alerts)
	}
}

func TestParseRoute_PathSessionWithParentHeader(t *testing.T) {
	req := httptest.NewRequest("POST", "/s/opschild1/mcp/corp", nil)
	req.Header.Set("X-Parent-Session-ID", "triparent1")
	info, err := ParseRoute(req, config.PresetMedium, false, nil)
	if err != nil {
		t.Fatalf("ParseRoute failed: %v", err)
	}
	if info.SessionID != "opschild1" || info.ParentSessionID != "triparent1" || info.LineageRaw != "triparent1~opschild1" {
		t.Fatalf("unexpected route info: %+v", info)
	}

	// Conflicting URL lineage and X-Parent-Session-ID MUST fail closed with 400.
	reqBad := httptest.NewRequest("POST", "/s/root1234~opschild1/mcp/corp", nil)
	reqBad.Header.Set("X-Parent-Session-ID", "other9999")
	if _, err := ParseRoute(reqBad, config.PresetMedium, false, nil); err == nil {
		t.Fatalf("expected conflicting X-Parent-Session-ID to be rejected")
	}
}
