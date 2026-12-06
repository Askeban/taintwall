package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseDefaultsAndTrustZoneFailClosed(t *testing.T) {
	raw := `
upstreams:
  llm:
    openai: https://api.openai.com
    anthropic:
      url: https://api.anthropic.com
  mcp:
    github:
      url: https://mcp.internal/github
      trust_zone: internal
    unlabeled_vendor:
      url: https://mcp.vendor.com/sse
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if cfg.Listen != DefaultListen {
		t.Fatalf("expected listen %q, got %q", DefaultListen, cfg.Listen)
	}
	if cfg.APIListen != DefaultAPIListen {
		t.Fatalf("expected api_listen %q, got %q", DefaultAPIListen, cfg.APIListen)
	}
	if cfg.Mode != ModeObserve {
		t.Fatalf("expected default mode observe, got %q", cfg.Mode)
	}
	if cfg.Preset != PresetMedium {
		t.Fatalf("expected default preset medium, got %q", cfg.Preset)
	}
	if cfg.AllowIPFallback {
		t.Fatalf("expected allow_ip_fallback default false")
	}
	if cfg.MaxBodyBytes != DefaultMaxBodyBytes {
		t.Fatalf("expected max_body_bytes %d, got %d", DefaultMaxBodyBytes, cfg.MaxBodyBytes)
	}
	if cfg.SessionTTL != 30*time.Minute {
		t.Fatalf("expected session_ttl 30m, got %s", cfg.SessionTTL)
	}
	if cfg.SourceBarrierTimeout != 5*time.Second {
		t.Fatalf("expected source_barrier_timeout 5s, got %s", cfg.SourceBarrierTimeout)
	}
	if cfg.AuditOverflow != AuditOverflowDropWarn {
		t.Fatalf("expected audit_overflow drop_warn, got %q", cfg.AuditOverflow)
	}
	if got := cfg.Upstreams.LLM["openai"].URL; got != "https://api.openai.com" {
		t.Fatalf("unexpected openai URL: %q", got)
	}
	if got := cfg.Upstreams.LLM["anthropic"].URL; got != "https://api.anthropic.com" {
		t.Fatalf("unexpected anthropic URL: %q", got)
	}
	if got := cfg.Upstreams.MCP["github"].TrustZone; got != TrustZoneInternal {
		t.Fatalf("expected github trust_zone internal, got %q", got)
	}
	if got := cfg.Upstreams.MCP["unlabeled_vendor"].TrustZone; got != TrustZoneThirdParty {
		t.Fatalf("expected omitted trust_zone to fail-closed to third-party, got %q", got)
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "invalid mode",
			yaml: "mode: permissive\n",
			want: "invalid mode",
		},
		{
			name: "invalid preset",
			yaml: "preset: ultra\n",
			want: "invalid preset",
		},
		{
			name: "invalid audit overflow",
			yaml: "audit_overflow: silent\n",
			want: "invalid audit_overflow",
		},
		{
			name: "negative max_body_bytes",
			yaml: "max_body_bytes: -10\n",
			want: "max_body_bytes must be > 0",
		},
		{
			name: "invalid llm url scheme",
			yaml: "upstreams:\n  llm:\n    bad: ftp://example.com\n",
			want: "must use http or https",
		},
		{
			name: "invalid mcp trust_zone",
			yaml: "upstreams:\n  mcp:\n    srv:\n      url: https://mcp.local\n      trust_zone: trusted\n",
			want: "trust_zone",
		},
		{
			name: "unknown yaml field rejected",
			yaml: "unknown_key: true\n",
			want: "field unknown_key not found",
		},
		{
			name: "invalid mcp pin hash rejected",
			yaml: "upstreams:\n  mcp:\n    srv:\n      url: https://mcp.local\n      trust_zone: internal\n      pins:\n        add: not-a-sha256\n",
			want: "invalid sha256 pin hash",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}
