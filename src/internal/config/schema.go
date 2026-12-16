// Package config defines the frozen v1 taintwall.yaml configuration schema and validation.
package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Mode controls whether the firewall only records telemetry or enforces policy.
type Mode string

const (
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

// Preset defines the user-selectable IFC strictness level.
type Preset string

const (
	PresetEasy   Preset = "easy"
	PresetMedium Preset = "medium"
	PresetHard   Preset = "hard"
)

// TrustZone classifies an MCP server's provenance and minimum sink floor (F03).
type TrustZone string

const (
	TrustZoneInternal   TrustZone = "internal"
	TrustZoneThirdParty TrustZone = "third-party"
)

// AuditOverflowPolicy controls behavior when the async audit ring buffer is full (F12).
type AuditOverflowPolicy string

const (
	AuditOverflowDropWarn AuditOverflowPolicy = "drop_warn"
	AuditOverflowBlock    AuditOverflowPolicy = "block"
)

const (
	DefaultListen               = ":8080"
	DefaultAPIListen            = "127.0.0.1:8081"
	DefaultDBPath               = "taintwall.db"
	DefaultMode                 = ModeObserve
	DefaultPreset               = PresetMedium
	DefaultMaxBodyBytes         = int64(10 * 1024 * 1024) // 10 MB
	DefaultSessionTTL           = 30 * time.Minute
	DefaultSourceBarrierTimeout = 5 * time.Second
	DefaultApprovalSyncHold     = 25 * time.Second
	DefaultApprovalTTL          = 15 * time.Minute
	DefaultAuditRingSize        = 4096
	DefaultAuditOverflow        = AuditOverflowDropWarn
)

var (
	validUpstreamName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	validAgentName    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

// AgentScopeConfig declares per-agent mode/preset overrides, tool allow/deny lists, call budgets, and deterministic flow rules.
type AgentScopeConfig struct {
	Mode               Mode                `yaml:"mode,omitempty"`
	Preset             Preset              `yaml:"preset,omitempty"`
	HITLEnabled        *bool               `yaml:"hitl_enabled,omitempty"`
	AllowTools         []string            `yaml:"allow_tools,omitempty"`
	DenyTools          []string            `yaml:"deny_tools,omitempty"`
	MaxCallsPerSession int                 `yaml:"max_calls_per_session,omitempty"`
	MaxRepeatToolCalls int                 `yaml:"max_repeat_tool_calls,omitempty"`
	RequiresPrior      map[string][]string `yaml:"requires_prior,omitempty"`
	AllowedTransitions map[string][]string `yaml:"allowed_transitions,omitempty"`
}

// Config is the top-level taintwall.yaml schema.
type Config struct {
	Listen               string                      `yaml:"listen"`
	APIListen            string                      `yaml:"api_listen"`
	APIToken             string                      `yaml:"api_token,omitempty"`
	DBPath               string                      `yaml:"db_path"`
	OtelEndpoint         string                      `yaml:"otel_endpoint,omitempty"`
	Mode                 Mode                        `yaml:"mode"`
	Preset               Preset                      `yaml:"preset"`
	HITLEnabled          *bool                       `yaml:"hitl_enabled,omitempty"`
	DefaultAgentPolicy   string                      `yaml:"default_agent_policy,omitempty"` // inherit_global (default) | deny
	MaxCallsPerSession   int                         `yaml:"max_calls_per_session,omitempty"`
	MaxRepeatToolCalls   int                         `yaml:"max_repeat_tool_calls,omitempty"`
	AllowIPFallback      bool                        `yaml:"allow_ip_fallback"`
	MaxBodyBytes         int64                       `yaml:"max_body_bytes"`
	SessionTTL           time.Duration               `yaml:"session_ttl"`
	SourceBarrierTimeout time.Duration               `yaml:"source_barrier_timeout"`
	ApprovalSyncHold     time.Duration               `yaml:"approval_sync_hold,omitempty"`
	ApprovalTTL          time.Duration               `yaml:"approval_ttl,omitempty"`
	AuditRingSize        int                         `yaml:"audit_ring_size,omitempty"`
	AuditOverflow        AuditOverflowPolicy         `yaml:"audit_overflow"`
	AllowedOutputDomains []string                    `yaml:"allowed_output_domains"`
	TrustedTargets       []string                    `yaml:"trusted_targets,omitempty"`
	Auth                 AuthConfig                  `yaml:"auth,omitempty"`
	Handles              HandlesConfig               `yaml:"handles,omitempty"`
	Upstreams            UpstreamsConfig             `yaml:"upstreams"`
	Agents               map[string]AgentScopeConfig `yaml:"agents,omitempty"`
	Rules                []CustomRule                `yaml:"rules,omitempty"`
}

// AuthConfig configures Mode B gw_tok JWT verification (EdDSA / ES256 only, F11).
type AuthConfig struct {
	ModeBEnabled        bool              `yaml:"mode_b_enabled,omitempty"`
	Issuer              string            `yaml:"issuer,omitempty"`
	Audience            string            `yaml:"audience,omitempty"`
	Ed25519PublicKeys   map[string]string `yaml:"ed25519_public_keys,omitempty"`   // kid -> base64 raw 32B or PEM
	ECDSAP256PublicKeys map[string]string `yaml:"ecdsa_p256_public_keys,omitempty"` // kid -> PEM
}

// HandleSinkSpec declares an explicitly authorized credential parameter for F01 handle deref.
type HandleSinkSpec struct {
	Server  string `yaml:"server"`
	Tool    string `yaml:"tool"`
	ArgPath string `yaml:"arg_path"`
}

// HandlesConfig configures F01 opaque handle capability binding and pinned hosts.
type HandlesConfig struct {
	AllowedSinks []HandleSinkSpec `yaml:"allowed_sinks,omitempty"`
	PinnedHosts  []string         `yaml:"pinned_hosts,omitempty"`
}

// UpstreamsConfig configures downstream LLM providers and remote MCP servers.
type UpstreamsConfig struct {
	LLM map[string]LLMUpstream `yaml:"llm"`
	MCP map[string]MCPUpstream `yaml:"mcp"`
}

// LLMUpstream represents an upstream LLM API base URL.
// It accepts either a plain URL string or an object `{url: ...}` in YAML.
type LLMUpstream struct {
	URL string `yaml:"url"`
}

// UnmarshalYAML allows LLMUpstream to be parsed from a string or mapping node.
func (u *LLMUpstream) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		u.URL = s
		return nil
	}
	type rawLLMUpstream LLMUpstream
	var raw rawLLMUpstream
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*u = LLMUpstream(raw)
	return nil
}

// MCPToolConfig holds optional per-tool source/sink/memory metadata overrides.
type MCPToolConfig struct {
	Sources         []string `yaml:"sources,omitempty"`          // trusted | untrusted | sensitive
	Sinks           []string `yaml:"sinks,omitempty"`            // read-only | internal-write | external-egress | destructive
	MemoryOp        string   `yaml:"memory_op,omitempty"`        // memory-read | memory-write
	MemoryNamespace string   `yaml:"memory_namespace,omitempty"` // default: "default"
}

// MCPUpstream represents a remote MCP server and its security metadata.
type MCPUpstream struct {
	URL       string                   `yaml:"url"`
	TrustZone TrustZone                `yaml:"trust_zone"`
	Pins      map[string]string        `yaml:"pins,omitempty"`    // tool_name -> schema_sha256
	Aliases   map[string]string        `yaml:"aliases,omitempty"` // llm_tool_name -> mcp_tool_name
	Tools     map[string]MCPToolConfig `yaml:"tools,omitempty"`   // optional per-tool source/sink/memory metadata
}

// CustomRule defines an optional Layer-2 cel-go policy rule (compiled in Slice 3).
type CustomRule struct {
	ID     string `yaml:"id"`
	When   string `yaml:"when"`
	Action string `yaml:"action,omitempty"` // allow | require_approval | deny
	Effect string `yaml:"effect,omitempty"` // alias for action (IFC-001 §7.4)
}

// EffectiveAction returns the normalized lowercase action ("allow", "require_approval", "deny").
func (r CustomRule) EffectiveAction() string {
	a := strings.TrimSpace(r.Action)
	if a == "" {
		a = strings.TrimSpace(r.Effect)
	}
	return strings.ToLower(a)
}

// Default returns a Config populated with safe v1 defaults.
func Default() Config {
	return Config{
		Listen:               DefaultListen,
		APIListen:            DefaultAPIListen,
		DBPath:               DefaultDBPath,
		Mode:                 DefaultMode,
		Preset:               DefaultPreset,
		AllowIPFallback:      false,
		MaxBodyBytes:         DefaultMaxBodyBytes,
		SessionTTL:           DefaultSessionTTL,
		SourceBarrierTimeout: DefaultSourceBarrierTimeout,
		AuditOverflow:        DefaultAuditOverflow,
		Upstreams: UpstreamsConfig{
			LLM: make(map[string]LLMUpstream),
			MCP: make(map[string]MCPUpstream),
		},
	}
}

// ApplyDefaults fills unset fields with secure defaults (e.g., third-party trust_zone).
func (c *Config) ApplyDefaults() {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = DefaultListen
	}
	if strings.TrimSpace(c.APIListen) == "" {
		c.APIListen = DefaultAPIListen
	}
	if strings.TrimSpace(c.DBPath) == "" {
		c.DBPath = DefaultDBPath
	}
	if c.Mode == "" {
		c.Mode = DefaultMode
	}
	if c.Preset == "" {
		c.Preset = DefaultPreset
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.SessionTTL == 0 {
		c.SessionTTL = DefaultSessionTTL
	}
	if c.SourceBarrierTimeout == 0 {
		c.SourceBarrierTimeout = DefaultSourceBarrierTimeout
	}
	if c.ApprovalSyncHold == 0 {
		c.ApprovalSyncHold = DefaultApprovalSyncHold
	}
	if c.ApprovalTTL == 0 {
		c.ApprovalTTL = DefaultApprovalTTL
	}
	if c.AuditRingSize == 0 {
		c.AuditRingSize = DefaultAuditRingSize
	}
	if c.AuditOverflow == "" {
		c.AuditOverflow = DefaultAuditOverflow
	}
	if strings.TrimSpace(c.DefaultAgentPolicy) == "" {
		c.DefaultAgentPolicy = "inherit_global"
	} else {
		c.DefaultAgentPolicy = strings.ToLower(strings.TrimSpace(c.DefaultAgentPolicy))
	}
	if c.Upstreams.LLM == nil {
		c.Upstreams.LLM = make(map[string]LLMUpstream)
	}
	if c.Upstreams.MCP == nil {
		c.Upstreams.MCP = make(map[string]MCPUpstream)
	}
	for name, srv := range c.Upstreams.MCP {
		if srv.TrustZone == "" {
			// F03: Fail-closed default when trust_zone is omitted.
			srv.TrustZone = TrustZoneThirdParty
		}
		c.Upstreams.MCP[name] = srv
	}
}

// Validate checks all fields, URLs, and security invariants.
func (c *Config) Validate() error {
	switch c.Mode {
	case ModeObserve, ModeEnforce:
	default:
		return fmt.Errorf("invalid mode %q: must be observe or enforce", c.Mode)
	}

	switch c.Preset {
	case PresetEasy, PresetMedium, PresetHard:
	default:
		return fmt.Errorf("invalid preset %q: must be easy, medium, or hard", c.Preset)
	}

	switch c.AuditOverflow {
	case AuditOverflowDropWarn, AuditOverflowBlock:
	default:
		return fmt.Errorf("invalid audit_overflow %q: must be drop_warn or block", c.AuditOverflow)
	}

	if c.MaxBodyBytes <= 0 {
		return fmt.Errorf("max_body_bytes must be > 0, got %d", c.MaxBodyBytes)
	}
	if c.SessionTTL <= 0 {
		return fmt.Errorf("session_ttl must be > 0, got %s", c.SessionTTL)
	}
	if c.SourceBarrierTimeout <= 0 {
		return fmt.Errorf("source_barrier_timeout must be > 0, got %s", c.SourceBarrierTimeout)
	}

	for name, llm := range c.Upstreams.LLM {
		if !validUpstreamName.MatchString(name) {
			return fmt.Errorf("upstreams.llm[%q]: upstream name must match ^[a-zA-Z0-9_-]{1,64}$", name)
		}
		if err := validateHTTPURL(llm.URL); err != nil {
			return fmt.Errorf("upstreams.llm[%q].url: %w", name, err)
		}
	}

	for name, mcp := range c.Upstreams.MCP {
		if !validUpstreamName.MatchString(name) {
			return fmt.Errorf("upstreams.mcp[%q]: upstream name must match ^[a-zA-Z0-9_-]{1,64}$", name)
		}
		if err := validateHTTPURL(mcp.URL); err != nil {
			return fmt.Errorf("upstreams.mcp[%q].url: %w", name, err)
		}
		switch mcp.TrustZone {
		case TrustZoneInternal, TrustZoneThirdParty:
		default:
			return fmt.Errorf("upstreams.mcp[%q].trust_zone %q invalid: must be internal or third-party", name, mcp.TrustZone)
		}
		for toolName, pin := range mcp.Pins {
			if strings.TrimSpace(toolName) == "" {
				return fmt.Errorf("upstreams.mcp[%q].pins: empty tool name", name)
			}
			if !isValidPinHash(pin) {
				return fmt.Errorf("upstreams.mcp[%q].pins[%q]: invalid sha256 pin hash %q", name, toolName, pin)
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(c.DefaultAgentPolicy)) {
	case "", "inherit_global", "deny":
	default:
		return fmt.Errorf("invalid default_agent_policy %q: must be inherit_global or deny", c.DefaultAgentPolicy)
	}
	if c.MaxCallsPerSession < 0 {
		return fmt.Errorf("max_calls_per_session must be >= 0, got %d", c.MaxCallsPerSession)
	}
	if c.MaxRepeatToolCalls < 0 {
		return fmt.Errorf("max_repeat_tool_calls must be >= 0, got %d", c.MaxRepeatToolCalls)
	}
	if strings.TrimSpace(c.OtelEndpoint) != "" {
		if err := validateHTTPURL(c.OtelEndpoint); err != nil {
			return fmt.Errorf("otel_endpoint: %w", err)
		}
	}
	for agentName, scope := range c.Agents {
		if !validAgentName.MatchString(agentName) {
			return fmt.Errorf("agents[%q]: agent id must match ^[a-zA-Z0-9._-]{1,64}$", agentName)
		}
		if scope.Mode != "" {
			switch scope.Mode {
			case ModeObserve, ModeEnforce:
			default:
				return fmt.Errorf("agents[%q].mode %q invalid: must be observe or enforce", agentName, scope.Mode)
			}
		}
		if scope.Preset != "" {
			switch scope.Preset {
			case PresetEasy, PresetMedium, PresetHard:
			default:
				return fmt.Errorf("agents[%q].preset %q invalid: must be easy, medium, or hard", agentName, scope.Preset)
			}
		}
		if scope.MaxCallsPerSession < 0 {
			return fmt.Errorf("agents[%q].max_calls_per_session must be >= 0", agentName)
		}
		if scope.MaxRepeatToolCalls < 0 {
			return fmt.Errorf("agents[%q].max_repeat_tool_calls must be >= 0", agentName)
		}
	}

	for i, rule := range c.Rules {
		if strings.TrimSpace(rule.ID) == "" {
			return fmt.Errorf("rules[%d].id is required", i)
		}
		if strings.TrimSpace(rule.When) == "" {
			return fmt.Errorf("rules[%d].when is required", i)
		}
		switch rule.EffectiveAction() {
		case "allow", "require_approval", "deny":
		default:
			return fmt.Errorf("rules[%d].action %q invalid: must be allow, require_approval, or deny", i, rule.EffectiveAction())
		}
	}

	return nil
}

// BuildZeroYAMLConfig constructs a ready-to-run observe-mode Config without requiring a taintwall.yaml file.
func BuildZeroYAMLConfig(openaiURL, anthropicURL, mcpSpec string) Config {
	cfg := Default()
	cfg.Mode = ModeObserve
	oa := strings.TrimSpace(openaiURL)
	if oa == "" {
		oa = "https://api.openai.com"
	}
	an := strings.TrimSpace(anthropicURL)
	if an == "" {
		an = "https://api.anthropic.com"
	}
	cfg.Upstreams.LLM["openai"] = LLMUpstream{URL: oa}
	cfg.Upstreams.LLM["anthropic"] = LLMUpstream{URL: an}
	cfg.ApplyUpstreamOverrides("", "", mcpSpec)
	cfg.ApplyDefaults()
	return cfg
}

// ApplyUpstreamOverrides merges non-empty CLI/env LLM and MCP upstream specifications into c.
func (c *Config) ApplyUpstreamOverrides(openaiURL, anthropicURL, mcpSpec string) {
	if c == nil {
		return
	}
	if c.Upstreams.LLM == nil {
		c.Upstreams.LLM = make(map[string]LLMUpstream)
	}
	if c.Upstreams.MCP == nil {
		c.Upstreams.MCP = make(map[string]MCPUpstream)
	}
	if oa := strings.TrimSpace(openaiURL); oa != "" {
		c.Upstreams.LLM["openai"] = LLMUpstream{URL: oa}
	}
	if an := strings.TrimSpace(anthropicURL); an != "" {
		c.Upstreams.LLM["anthropic"] = LLMUpstream{URL: an}
	}
	if spec := strings.TrimSpace(mcpSpec); spec != "" {
		idx := 0
		for _, part := range strings.Split(spec, ",") {
			entry := strings.TrimSpace(part)
			if entry == "" {
				continue
			}
			var name, rawURL string
			if eq := strings.IndexByte(entry, '='); eq > 0 && !strings.Contains(entry[:eq], "://") {
				name = strings.TrimSpace(entry[:eq])
				rawURL = strings.TrimSpace(entry[eq+1:])
			} else {
				name = "default"
				if _, exists := c.Upstreams.MCP[name]; exists {
					idx++
					name = fmt.Sprintf("mcp_%d", idx)
				}
				rawURL = entry
			}
			srv := c.Upstreams.MCP[name]
			srv.URL = rawURL
			if srv.TrustZone == "" {
				srv.TrustZone = TrustZoneInternal
			}
			c.Upstreams.MCP[name] = srv
		}
	}
}

func validateHTTPURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL %q must use http or https scheme", u.Redacted())
	}
	if u.Host == "" {
		return fmt.Errorf("URL %q must include a host", u.Redacted())
	}
	return nil
}

func isValidPinHash(raw string) bool {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "sha256:")
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
