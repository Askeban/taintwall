package config

import (
	"strings"
	"testing"
)

func boolPtrTest(v bool) *bool { return &v }

func TestV05_ProfilesExtendsAndValidation(t *testing.T) {
	raw := `
mode: enforce
preset: medium
upstreams:
  llm:
    openai:
      url: https://api.openai.com
  mcp:
    banking:
      url: http://127.0.0.1:9001
      trust_zone: internal
    workspace:
      url: http://127.0.0.1:9002
      trust_zone: internal
profiles:
  base-ops:
    preset: medium
    hitl_enabled: true
    allow_servers: [banking]
    deny_tools: [delete_account]
    trusted_targets: [Alice, "@corp.com"]
    allowed_output_domains: [corp.com]
    allow_cited_urls: false
    allow_flows:
      - id: read_to_write
        from: [get_transactions]
        to: [create_file]
        max_calls: 1
        effect: allow
agents:
  banking-agent:
    extends: base-ops
    allow_servers: [banking, workspace]
    deny_tools: [send_money]
    trusted_targets: [support@acme.com]
    allowed_output_domains: [acme.com]
    allow_cited_urls: true
    allow_flows:
      - id: email_internal
        from: [search_emails]
        to: [send_email]
        target_domains: ["@corp.com"]
        effect: require_approval
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	resolved, err := cfg.ResolveAgentScope("banking-agent")
	if err != nil {
		t.Fatalf("ResolveAgentScope failed: %v", err)
	}
	if resolved.Preset != PresetMedium {
		t.Fatalf("expected inherited preset medium, got %q", resolved.Preset)
	}
	if resolved.AllowCitedURLs == nil || !*resolved.AllowCitedURLs {
		t.Fatalf("expected child allow_cited_urls=true to override profile")
	}
	if len(resolved.AllowServers) != 2 || resolved.AllowServers[1] != "workspace" {
		t.Fatalf("expected child allow_servers override, got %v", resolved.AllowServers)
	}
	if len(resolved.DenyTools) != 2 {
		t.Fatalf("expected additive deny_tools (parent+child), got %v", resolved.DenyTools)
	}
	if len(resolved.TrustedTargets) != 3 || len(resolved.AllowedOutputDomains) != 2 {
		t.Fatalf("expected additive trusted_targets & allowed_output_domains, got %v / %v",
			resolved.TrustedTargets, resolved.AllowedOutputDomains)
	}
	if len(resolved.AllowFlows) != 2 {
		t.Fatalf("expected additive allow_flows (parent+child), got %d", len(resolved.AllowFlows))
	}

	t.Run("RejectProfileChainingAndCycles", func(t *testing.T) {
		badChain := `
mode: enforce
preset: medium
upstreams:
  llm:
    openai: { url: https://api.openai.com }
  mcp:
    banking: { url: http://127.0.0.1:9001, trust_zone: internal }
profiles:
  p1:
    extends: p2
    preset: medium
  p2:
    preset: easy
agents:
  a1:
    extends: p1
`
		if _, err := Parse([]byte(badChain)); err == nil || !strings.Contains(err.Error(), "single-level") {
			t.Fatalf("expected single-level inheritance error, got %v", err)
		}
	})

	t.Run("RejectUnknownExtends", func(t *testing.T) {
		badUnknown := `
mode: enforce
preset: medium
upstreams:
  llm:
    openai: { url: https://api.openai.com }
  mcp:
    banking: { url: http://127.0.0.1:9001, trust_zone: internal }
agents:
  a1:
    extends: nonexistent
`
		if _, err := Parse([]byte(badUnknown)); err == nil || !strings.Contains(err.Error(), "unknown profile") {
			t.Fatalf("expected unknown profile error, got %v", err)
		}
	})

	t.Run("RejectWildcardToAndBadEffectAndBadTargetDomain", func(t *testing.T) {
		base := Default()
		base.Upstreams.LLM["openai"] = LLMUpstream{URL: "https://api.openai.com"}
		base.Upstreams.MCP["banking"] = MCPUpstream{URL: "http://127.0.0.1:9001", TrustZone: TrustZoneInternal}

		// Bare wildcard To rejected.
		c1 := base
		c1.Agents = map[string]AgentScopeConfig{
			"a1": {AllowFlows: []FlowGrantConfig{{From: []string{"read"}, To: []string{"*"}}}},
		}
		if err := c1.Validate(); err == nil {
			t.Fatalf("expected error on bare wildcard allow_flows.to")
		}

		// Invalid effect rejected.
		c2 := base
		c2.Agents = map[string]AgentScopeConfig{
			"a1": {AllowFlows: []FlowGrantConfig{{From: []string{"read"}, To: []string{"write"}, Effect: "deny"}}},
		}
		if err := c2.Validate(); err == nil {
			t.Fatalf("expected error on invalid allow_flows.effect=deny")
		}

		// Wildcard target_domains rejected.
		c3 := base
		c3.Agents = map[string]AgentScopeConfig{
			"a1": {AllowFlows: []FlowGrantConfig{{From: []string{"read"}, To: []string{"send_email"}, TargetDomains: []string{"*.evil.com"}}}},
		}
		if err := c3.Validate(); err == nil {
			t.Fatalf("expected error on wildcard target_domains")
		}

		// Negative max_calls rejected; valid AllowCitedURLs accepted.
		c4 := base
		c4.Agents = map[string]AgentScopeConfig{
			"a1": {
				AllowCitedURLs: boolPtrTest(true),
				AllowFlows:     []FlowGrantConfig{{From: []string{"read"}, To: []string{"send_email"}, MaxCalls: -1}},
			},
		}
		if err := c4.Validate(); err == nil {
			t.Fatalf("expected error on negative max_calls")
		}
	})
}
