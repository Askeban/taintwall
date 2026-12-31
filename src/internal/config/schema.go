// Package config defines the frozen v1 taintwall.yaml configuration schema and validation.
package config

import (
	"fmt"
	"net"
	"net/netip"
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
	DefaultRedactionPlaceholder = "[REDACTED]"
)

var (
	validUpstreamName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	validAgentName    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

// FlowGrantConfig declares a per-agent Layer 1.5 deterministic workflow grant.
// C2_SECRET is hard-blocked at Layer 0 and can never be relaxed by allow_flows.
type FlowGrantConfig struct {
	ID            string   `yaml:"id,omitempty"`
	From          []string `yaml:"from"`
	To            []string `yaml:"to"`
	MaxCalls      int      `yaml:"max_calls,omitempty"`
	TargetDomains []string `yaml:"target_domains,omitempty"`
	Effect        string   `yaml:"effect,omitempty"` // "" (default "allow") | "allow" | "require_approval"
}

// AgentScopeConfig declares per-agent mode/preset overrides, tool/server allow lists, trusted targets, call budgets, and workflow flow grants.
type AgentScopeConfig struct {
	Extends              string                   `yaml:"extends,omitempty"`
	Mode                 Mode                     `yaml:"mode,omitempty"`
	Preset               Preset                   `yaml:"preset,omitempty"`
	HITLEnabled          *bool                    `yaml:"hitl_enabled,omitempty"`
	AllowServers         []string                 `yaml:"allow_servers,omitempty"`
	AllowTools           []string                 `yaml:"allow_tools,omitempty"`
	DenyTools            []string                 `yaml:"deny_tools,omitempty"`
	TrustedTargets       []string                 `yaml:"trusted_targets,omitempty"`
	AllowedOutputDomains []string                 `yaml:"allowed_output_domains,omitempty"`
	AllowCitedURLs       *bool                    `yaml:"allow_cited_urls,omitempty"`
	MaxCallsPerSession   int                      `yaml:"max_calls_per_session,omitempty"`
	MaxRepeatToolCalls   int                      `yaml:"max_repeat_tool_calls,omitempty"`
	RequiresPrior        map[string][]string      `yaml:"requires_prior,omitempty"`
	AllowedTransitions   map[string][]string      `yaml:"allowed_transitions,omitempty"`
	AllowFlows           []FlowGrantConfig        `yaml:"allow_flows,omitempty"`
	UntrustedUserInput   *bool                    `yaml:"untrusted_user_input,omitempty"`
	DefaultPrincipalTier string                   `yaml:"default_principal_tier,omitempty"` // internal (default) | customer | partner | anonymous
	AllowNativeTools     []string                 `yaml:"allow_native_tools,omitempty"`
	AllowHandoffTools    []string                 `yaml:"allow_handoff_tools,omitempty"`
	AllowResources       []string                 `yaml:"allow_resources,omitempty"`
	DenyResources        []string                 `yaml:"deny_resources,omitempty"`
	ToolOverrides        map[string]MCPToolConfig `yaml:"tool_overrides,omitempty"`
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
	AuditSigningKey      string                      `yaml:"audit_signing_key,omitempty"`
	AuditSigningKeyEnv   string                      `yaml:"audit_signing_key_env,omitempty"`
	RedactionPlaceholder string                      `yaml:"redaction_placeholder,omitempty"`
	AllowedOutputDomains []string                    `yaml:"allowed_output_domains"`
	TrustedTargets       []string                    `yaml:"trusted_targets,omitempty"`
	Auth                 AuthConfig                  `yaml:"auth,omitempty"`
	Handles              HandlesConfig               `yaml:"handles,omitempty"`
	DLP                  DLPConfig                   `yaml:"dlp,omitempty"`
	Upstreams            UpstreamsConfig             `yaml:"upstreams"`
	Profiles             map[string]AgentScopeConfig `yaml:"profiles,omitempty"`
	Agents               map[string]AgentScopeConfig `yaml:"agents,omitempty"`
	Rules                []CustomRule                `yaml:"rules,omitempty"`
}

// AuthConfig configures Mode B gw_tok JWT verification (EdDSA / ES256 only, F11).
type AuthConfig struct {
	ModeBEnabled            bool              `yaml:"mode_b_enabled,omitempty"`
	Issuer                  string            `yaml:"issuer,omitempty"`
	Audience                string            `yaml:"audience,omitempty"`
	Ed25519PublicKeys       map[string]string `yaml:"ed25519_public_keys,omitempty"`       // kid -> base64 raw 32B or PEM
	ECDSAP256PublicKeys     map[string]string `yaml:"ecdsa_p256_public_keys,omitempty"`    // kid -> PEM
	TrustedProxyCIDRs       []string          `yaml:"trusted_proxy_cidrs,omitempty"`       // CIDRs permitted to supply X-Principal-Tier / X-Caller-Role / traceparent correlation
	CorrelateByTraceparent  bool              `yaml:"correlate_by_traceparent,omitempty"`  // RFC-006: opt-in W3C traceparent IFC correlation (requires trusted_proxy_cidrs or mode_b_enabled)
	TraceparentInheritScope bool              `yaml:"traceparent_inherit_scope,omitempty"` // RFC-006: optional strict allow_tools intersection across traceparent peers
	TraceTTL                time.Duration     `yaml:"trace_ttl,omitempty"`                 // RFC-006: optional TTL for trace correlation state (default: session_ttl)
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

// DLPConfig configures the pluggable 3-tier non-destructive DLP pipeline (RFC-002).
type DLPConfig struct {
	CustomRules    []DLPCustomRuleConfig `yaml:"custom_rules,omitempty"`
	PairedVeilgate PairedVeilgateConfig  `yaml:"paired_veilgate,omitempty"`
	Providers      []DLPProviderConfig   `yaml:"providers,omitempty"`
}

// DLPCustomRuleConfig defines a startup-compiled Tier-1 AC+RE2 rule.
type DLPCustomRuleConfig struct {
	ID              string   `yaml:"id"`
	Prefixes        []string `yaml:"prefixes,omitempty"`
	Pattern         string   `yaml:"pattern"`
	InfoType        string   `yaml:"info_type,omitempty"`        // SECRET_CREDENTIAL | PII_DIRECT | FINANCIAL_PCI | PHI | CUSTOM
	SensitivityTier string   `yaml:"sensitivity_tier,omitempty"` // C2_SECRET (default) | C1_CONTEXT
	Action          string   `yaml:"action,omitempty"`           // virtualize (default) | annotate | redact | block
	Contexts        []string `yaml:"contexts,omitempty"`         // mcp_response | mcp_error | llm_tool_result | llm_user_delta | llm_output
	OnlyForTiers    []string `yaml:"only_for_tiers,omitempty"`   // optional principal_tier filter (e.g. [anonymous, customer])
}

// PairedVeilgateConfig controls trusted non-destructive X-DLP-Hits header ingestion from Veilgate.
type PairedVeilgateConfig struct {
	Enabled          bool     `yaml:"enabled,omitempty"`
	TrustedSPIFFEIDs []string `yaml:"trusted_spiffe_ids,omitempty"`
}

// DLPCircuitBreakerConfig bounds consecutive Tier-2/3 sidecar/SaaS failures.
type DLPCircuitBreakerConfig struct {
	FailureThreshold int           `yaml:"failure_threshold,omitempty"`
	OpenCooldown     time.Duration `yaml:"open_cooldown,omitempty"`
}

// DLPProviderConfig configures an external Tier-2 (local VPC/UDS) or Tier-3 (SaaS/async) inspector.
type DLPProviderConfig struct {
	ID             string                  `yaml:"id"`
	Tier           int                     `yaml:"tier,omitempty"`            // 2 (default) | 3
	Transport      string                  `yaml:"transport,omitempty"`       // http | https | unix
	Endpoint       string                  `yaml:"endpoint"`                  // URL or UDS socket path
	Adapter        string                  `yaml:"adapter,omitempty"`         // canonical_span (default) | presidio_analyze | gcp_dlp | nightfall
	Mode           string                  `yaml:"mode,omitempty"`            // sync (default) | async
	Timeout        time.Duration           `yaml:"timeout,omitempty"`         // default 25ms (Tier 2) / 250ms (Tier 3)
	MaxConcurrent  int                     `yaml:"max_concurrent,omitempty"`  // default 32
	MaxQueueBytes  int64                   `yaml:"max_queue_bytes,omitempty"` // default 64MB (Tier 3 async)
	APIKey         string                  `yaml:"api_key,omitempty"`         // env://VAR or literal (never logged)
	CircuitBreaker DLPCircuitBreakerConfig `yaml:"circuit_breaker,omitempty"`
	Contexts       []string                `yaml:"contexts,omitempty"`
	DefaultAction  string                  `yaml:"default_action,omitempty"` // annotate | virtualize | redact | block
	DefaultTier    string                  `yaml:"default_tier,omitempty"`   // C1_CONTEXT | C2_SECRET
	FailPolicy     string                  `yaml:"fail_policy,omitempty"`    // deny | escalate_taint
	OnlyForTiers   []string                `yaml:"only_for_tiers,omitempty"` // optional principal_tier filter (e.g. [anonymous, customer])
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
	Sources         []string      `yaml:"sources,omitempty"`          // trusted | untrusted | sensitive
	Sinks           []string      `yaml:"sinks,omitempty"`            // read-only | internal-write | external-egress | destructive
	MemoryOp        string        `yaml:"memory_op,omitempty"`        // memory-read | memory-write
	MemoryNamespace string        `yaml:"memory_namespace,omitempty"` // default: "default"
	MemoryKeyArg    string        `yaml:"memory_key_arg,omitempty"`   // RFC-006: optional dot-path into MCP tool args for per-record memory taint scoping
	MemoryTTL       time.Duration `yaml:"memory_ttl,omitempty"`       // RFC-006: optional memory taint TTL (0 = never expires)
}

// MCPResourceConfig holds optional source classification overrides for MCP resources/read or prompts/get patterns (RFC-007).
type MCPResourceConfig struct {
	Sources []string `yaml:"sources,omitempty"` // trusted | untrusted | sensitive
}

// MCPUpstream represents a remote MCP server and its security metadata.
type MCPUpstream struct {
	URL       string                       `yaml:"url"`
	TrustZone TrustZone                    `yaml:"trust_zone"`
	Pins      map[string]string            `yaml:"pins,omitempty"`      // tool_name -> schema_sha256
	Aliases   map[string]string            `yaml:"aliases,omitempty"`   // llm_tool_name -> mcp_tool_name
	Tools     map[string]MCPToolConfig     `yaml:"tools,omitempty"`     // optional per-tool source/sink/memory metadata
	Resources map[string]MCPResourceConfig `yaml:"resources,omitempty"` // RFC-007: optional URI pattern -> source classification
	Prompts   map[string]MCPResourceConfig `yaml:"prompts,omitempty"`   // RFC-007: optional prompt name pattern -> source classification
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
		RedactionPlaceholder: DefaultRedactionPlaceholder,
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
	if strings.TrimSpace(c.RedactionPlaceholder) == "" {
		c.RedactionPlaceholder = DefaultRedactionPlaceholder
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
		for toolName, tCfg := range mcp.Tools {
			if strings.TrimSpace(toolName) == "" {
				return fmt.Errorf("upstreams.mcp[%q].tools: empty tool name", name)
			}
			if err := validateMCPToolConfig(fmt.Sprintf("upstreams.mcp[%q].tools[%q]", name, toolName), tCfg); err != nil {
				return err
			}
		}
		for resPat, rCfg := range mcp.Resources {
			if strings.TrimSpace(resPat) == "" {
				return fmt.Errorf("upstreams.mcp[%q].resources: empty URI pattern", name)
			}
			if err := validateMCPResourceConfig(fmt.Sprintf("upstreams.mcp[%q].resources[%q]", name, resPat), rCfg); err != nil {
				return err
			}
		}
		for prmPat, pCfg := range mcp.Prompts {
			if strings.TrimSpace(prmPat) == "" {
				return fmt.Errorf("upstreams.mcp[%q].prompts: empty prompt pattern", name)
			}
			if err := validateMCPResourceConfig(fmt.Sprintf("upstreams.mcp[%q].prompts[%q]", name, prmPat), pCfg); err != nil {
				return err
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
	if strings.TrimSpace(c.AuditSigningKey) != "" && strings.TrimSpace(c.AuditSigningKeyEnv) != "" {
		return fmt.Errorf("audit_signing_key and audit_signing_key_env are mutually exclusive")
	}
	if strings.TrimSpace(c.OtelEndpoint) != "" {
		if err := validateHTTPURL(c.OtelEndpoint); err != nil {
			return fmt.Errorf("otel_endpoint: %w", err)
		}
	}
	for profName, scope := range c.Profiles {
		if !validAgentName.MatchString(profName) {
			return fmt.Errorf("profiles[%q]: profile name must match ^[a-zA-Z0-9._-]{1,64}$", profName)
		}
		if err := validateAgentScopeFields(fmt.Sprintf("profiles[%q]", profName), scope, true); err != nil {
			return err
		}
	}

	for agentName, scope := range c.Agents {
		if !validAgentName.MatchString(agentName) {
			return fmt.Errorf("agents[%q]: agent id must match ^[a-zA-Z0-9._-]{1,64}$", agentName)
		}
		if err := validateAgentScopeFields(fmt.Sprintf("agents[%q]", agentName), scope, false); err != nil {
			return err
		}
		if _, err := c.ResolveAgentScope(agentName); err != nil {
			return err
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

	for i, cidr := range c.Auth.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("auth.trusted_proxy_cidrs[%d] %q invalid CIDR: %w", i, cidr, err)
		}
	}
	if c.Auth.TraceTTL < 0 {
		return fmt.Errorf("auth.trace_ttl must be >= 0, got %s", c.Auth.TraceTTL)
	}
	if c.Auth.TraceparentInheritScope && !c.Auth.CorrelateByTraceparent {
		return fmt.Errorf("auth.traceparent_inherit_scope requires auth.correlate_by_traceparent: true")
	}
	if c.Auth.CorrelateByTraceparent && len(c.Auth.TrustedProxyCIDRs) == 0 && !c.Auth.ModeBEnabled {
		return fmt.Errorf("auth.correlate_by_traceparent requires auth.trusted_proxy_cidrs or auth.mode_b_enabled (refusing to correlate untrusted traceparent headers)")
	}

	if rp := c.RedactionPlaceholder; rp != "" {
		if len(rp) > 64 || strings.ContainsAny(rp, "\r\n\x00") || strings.Contains(rp, "«sec:") || strings.Contains(rp, "‹sec:") {
			return fmt.Errorf("redaction_placeholder invalid: must be <=64 bytes with no control chars or opaque-handle prefixes")
		}
	}
	if err := c.validateDLP(); err != nil {
		return err
	}

	return nil
}

var validDLPRuleID = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

func (c *Config) validateDLP() error {
	if len(c.DLP.CustomRules) > 256 {
		return fmt.Errorf("dlp.custom_rules: maximum 256 custom rules supported (got %d)", len(c.DLP.CustomRules))
	}
	seenRules := make(map[string]bool, len(c.DLP.CustomRules))
	for i, r := range c.DLP.CustomRules {
		id := strings.TrimSpace(r.ID)
		if !validDLPRuleID.MatchString(id) {
			return fmt.Errorf("dlp.custom_rules[%d].id %q invalid: must match ^[a-zA-Z0-9._-]{1,64}$", i, r.ID)
		}
		if seenRules[id] {
			return fmt.Errorf("dlp.custom_rules[%d].id %q duplicated", i, id)
		}
		seenRules[id] = true
		if strings.TrimSpace(r.Pattern) == "" {
			return fmt.Errorf("dlp.custom_rules[%d].pattern is required", i)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("dlp.custom_rules[%d].pattern invalid RE2 regex: %w", i, err)
		}
		if re.MatchString("") {
			return fmt.Errorf("dlp.custom_rules[%d].pattern must not match the empty string", i)
		}
		switch strings.ToUpper(strings.TrimSpace(r.SensitivityTier)) {
		case "", "C2_SECRET", "C1_CONTEXT":
		default:
			return fmt.Errorf("dlp.custom_rules[%d].sensitivity_tier %q invalid: must be C2_SECRET or C1_CONTEXT", i, r.SensitivityTier)
		}
		switch strings.ToLower(strings.TrimSpace(r.Action)) {
		case "", "virtualize", "annotate", "redact", "block":
		default:
			return fmt.Errorf("dlp.custom_rules[%d].action %q invalid: must be virtualize, annotate, redact, or block", i, r.Action)
		}
		for j, ctxName := range r.Contexts {
			if !isValidDLPContext(ctxName) {
				return fmt.Errorf("dlp.custom_rules[%d].contexts[%d] %q invalid", i, j, ctxName)
			}
		}
		for j, tierName := range r.OnlyForTiers {
			if strings.TrimSpace(tierName) == "" || !IsValidPrincipalTier(tierName) {
				return fmt.Errorf("dlp.custom_rules[%d].only_for_tiers[%d] %q invalid: must be internal, customer, partner, or anonymous", i, j, tierName)
			}
		}
	}

	seenProv := make(map[string]bool, len(c.DLP.Providers))
	for i, p := range c.DLP.Providers {
		id := strings.TrimSpace(p.ID)
		if !validDLPRuleID.MatchString(id) {
			return fmt.Errorf("dlp.providers[%d].id %q invalid: must match ^[a-zA-Z0-9._-]{1,64}$", i, p.ID)
		}
		if seenProv[id] {
			return fmt.Errorf("dlp.providers[%d].id %q duplicated", i, id)
		}
		seenProv[id] = true
		if p.Tier != 0 && p.Tier != 2 && p.Tier != 3 {
			return fmt.Errorf("dlp.providers[%d].tier %d invalid: must be 2 or 3", i, p.Tier)
		}
		tr := strings.ToLower(strings.TrimSpace(p.Transport))
		if tr == "" {
			tr = "http"
		}
		switch tr {
		case "http", "https":
			if err := validateHTTPURL(p.Endpoint); err != nil {
				return fmt.Errorf("dlp.providers[%d].endpoint: %w", i, err)
			}
			parsedURL, _ := url.Parse(strings.TrimSpace(p.Endpoint))
			if parsedURL == nil || !strings.EqualFold(parsedURL.Scheme, tr) {
				return fmt.Errorf("dlp.providers[%d]: transport %q does not match endpoint URL scheme", i, tr)
			}
			if tr == "http" && strings.TrimSpace(p.APIKey) != "" && !isLoopbackHost(parsedURL.Hostname()) {
				return fmt.Errorf("dlp.providers[%d]: api_key over non-loopback plaintext http is forbidden (use https or unix)", i)
			}
		case "unix":
			if strings.TrimSpace(p.Endpoint) == "" {
				return fmt.Errorf("dlp.providers[%d].endpoint unix socket path is required", i)
			}
		default:
			return fmt.Errorf("dlp.providers[%d].transport %q invalid: must be http, https, or unix", i, p.Transport)
		}
		switch strings.ToLower(strings.TrimSpace(p.Adapter)) {
		case "", "canonical_span", "presidio_analyze", "gcp_dlp", "nightfall":
		default:
			return fmt.Errorf("dlp.providers[%d].adapter %q invalid", i, p.Adapter)
		}
		mode := strings.ToLower(strings.TrimSpace(p.Mode))
		if mode == "" {
			mode = "sync"
		}
		if mode != "sync" {
			return fmt.Errorf("dlp.providers[%d].mode %q invalid: only sync mode is currently supported", i, p.Mode)
		}
		for j, ctxName := range p.Contexts {
			if !isValidDLPContext(ctxName) {
				return fmt.Errorf("dlp.providers[%d].contexts[%d] %q invalid", i, j, ctxName)
			}
		}
		for j, tierName := range p.OnlyForTiers {
			if strings.TrimSpace(tierName) == "" || !IsValidPrincipalTier(tierName) {
				return fmt.Errorf("dlp.providers[%d].only_for_tiers[%d] %q invalid: must be internal, customer, partner, or anonymous", i, j, tierName)
			}
		}
		switch strings.ToUpper(strings.TrimSpace(p.DefaultTier)) {
		case "", "C2_SECRET", "C1_CONTEXT":
		default:
			return fmt.Errorf("dlp.providers[%d].default_tier %q invalid: must be C2_SECRET or C1_CONTEXT", i, p.DefaultTier)
		}
		act := strings.ToLower(strings.TrimSpace(p.DefaultAction))
		if act == "" {
			act = "annotate"
		}
		switch act {
		case "virtualize", "annotate", "redact", "block":
		default:
			return fmt.Errorf("dlp.providers[%d].default_action %q invalid", i, p.DefaultAction)
		}
		fp := strings.ToLower(strings.TrimSpace(p.FailPolicy))
		switch fp {
		case "", "deny", "escalate_taint":
		default:
			return fmt.Errorf("dlp.providers[%d].fail_policy %q invalid: must be deny or escalate_taint", i, p.FailPolicy)
		}
		if fp == "escalate_taint" && act != "annotate" {
			return fmt.Errorf("dlp.providers[%d]: fail_policy=escalate_taint is only valid for annotate-only providers (action=%q requires fail_policy=deny)", i, act)
		}
	}
	return nil
}

func isValidDLPContext(ctxName string) bool {
	switch strings.ToLower(strings.TrimSpace(ctxName)) {
	case "mcp_response", "mcp_error", "llm_tool_result", "llm_user_delta", "llm_output":
		return true
	default:
		return false
	}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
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

// ResolveAgentScope resolves single-level profile inheritance (extends) for an agent.
func (c *Config) ResolveAgentScope(agentID string) (AgentScopeConfig, error) {
	if c == nil {
		return AgentScopeConfig{}, nil
	}
	agent, ok := c.Agents[agentID]
	if !ok {
		return AgentScopeConfig{}, nil
	}
	ext := strings.TrimSpace(agent.Extends)
	if ext == "" {
		return cloneAgentScope(agent), nil
	}
	if ext == agentID && c.Profiles == nil {
		return AgentScopeConfig{}, fmt.Errorf("agents[%q].extends: profile cycle %q", agentID, ext)
	}
	prof, ok := c.Profiles[ext]
	if !ok {
		return AgentScopeConfig{}, fmt.Errorf("agents[%q].extends: unknown profile %q", agentID, ext)
	}
	if strings.TrimSpace(prof.Extends) != "" {
		return AgentScopeConfig{}, fmt.Errorf("profiles[%q].extends: single-level profile inheritance only (cycles/chaining prohibited)", ext)
	}
	return mergeAgentScopes(prof, agent), nil
}

func mergeAgentScopes(parent, child AgentScopeConfig) AgentScopeConfig {
	out := cloneAgentScope(parent)
	out.Extends = strings.TrimSpace(child.Extends)

	if child.Mode != "" {
		out.Mode = child.Mode
	}
	if child.Preset != "" {
		out.Preset = child.Preset
	}
	if child.HITLEnabled != nil {
		v := *child.HITLEnabled
		out.HITLEnabled = &v
	}
	if child.AllowCitedURLs != nil {
		v := *child.AllowCitedURLs
		out.AllowCitedURLs = &v
	}
	if child.MaxCallsPerSession != 0 {
		out.MaxCallsPerSession = child.MaxCallsPerSession
	}
	if child.MaxRepeatToolCalls != 0 {
		out.MaxRepeatToolCalls = child.MaxRepeatToolCalls
	}

	// Narrowing scopes: child overrides if non-empty.
	if len(child.AllowServers) > 0 {
		out.AllowServers = append([]string(nil), child.AllowServers...)
	}
	if len(child.AllowTools) > 0 {
		out.AllowTools = append([]string(nil), child.AllowTools...)
	}
	if len(child.RequiresPrior) > 0 {
		out.RequiresPrior = cloneStringSliceMap(child.RequiresPrior)
	}
	if len(child.AllowedTransitions) > 0 {
		out.AllowedTransitions = cloneStringSliceMap(child.AllowedTransitions)
	}

	// Additive lists: parent + child.
	if len(child.DenyTools) > 0 {
		out.DenyTools = append(out.DenyTools, child.DenyTools...)
	}
	if len(child.TrustedTargets) > 0 {
		out.TrustedTargets = append(out.TrustedTargets, child.TrustedTargets...)
	}
	if len(child.AllowedOutputDomains) > 0 {
		out.AllowedOutputDomains = append(out.AllowedOutputDomains, child.AllowedOutputDomains...)
	}
	for _, g := range child.AllowFlows {
		out.AllowFlows = append(out.AllowFlows, cloneFlowGrant(g))
	}
	if child.UntrustedUserInput != nil {
		v := *child.UntrustedUserInput
		out.UntrustedUserInput = &v
	}
	if strings.TrimSpace(child.DefaultPrincipalTier) != "" {
		out.DefaultPrincipalTier = strings.ToLower(strings.TrimSpace(child.DefaultPrincipalTier))
	}
	if len(child.AllowNativeTools) > 0 {
		out.AllowNativeTools = append(out.AllowNativeTools, child.AllowNativeTools...)
	}
	if len(child.AllowHandoffTools) > 0 {
		out.AllowHandoffTools = append(out.AllowHandoffTools, child.AllowHandoffTools...)
	}
	if len(child.AllowResources) > 0 {
		out.AllowResources = append([]string(nil), child.AllowResources...)
	}
	if len(child.DenyResources) > 0 {
		out.DenyResources = append(out.DenyResources, child.DenyResources...)
	}
	if len(child.ToolOverrides) > 0 {
		if out.ToolOverrides == nil {
			out.ToolOverrides = make(map[string]MCPToolConfig, len(child.ToolOverrides))
		}
		for k, v := range child.ToolOverrides {
			out.ToolOverrides[k] = cloneMCPToolConfig(v)
		}
	}
	return out
}

func cloneAgentScope(in AgentScopeConfig) AgentScopeConfig {
	out := AgentScopeConfig{
		Extends:              strings.TrimSpace(in.Extends),
		Mode:                 in.Mode,
		Preset:               in.Preset,
		AllowServers:         append([]string(nil), in.AllowServers...),
		AllowTools:           append([]string(nil), in.AllowTools...),
		DenyTools:            append([]string(nil), in.DenyTools...),
		TrustedTargets:       append([]string(nil), in.TrustedTargets...),
		AllowedOutputDomains: append([]string(nil), in.AllowedOutputDomains...),
		MaxCallsPerSession:   in.MaxCallsPerSession,
		MaxRepeatToolCalls:   in.MaxRepeatToolCalls,
		RequiresPrior:        cloneStringSliceMap(in.RequiresPrior),
		AllowedTransitions:   cloneStringSliceMap(in.AllowedTransitions),
	}
	if in.HITLEnabled != nil {
		v := *in.HITLEnabled
		out.HITLEnabled = &v
	}
	if in.AllowCitedURLs != nil {
		v := *in.AllowCitedURLs
		out.AllowCitedURLs = &v
	}
	if len(in.AllowFlows) > 0 {
		out.AllowFlows = make([]FlowGrantConfig, len(in.AllowFlows))
		for i, g := range in.AllowFlows {
			out.AllowFlows[i] = cloneFlowGrant(g)
		}
	}
	if in.UntrustedUserInput != nil {
		v := *in.UntrustedUserInput
		out.UntrustedUserInput = &v
	}
	out.DefaultPrincipalTier = strings.ToLower(strings.TrimSpace(in.DefaultPrincipalTier))
	if len(in.AllowNativeTools) > 0 {
		out.AllowNativeTools = append([]string(nil), in.AllowNativeTools...)
	}
	if len(in.AllowHandoffTools) > 0 {
		out.AllowHandoffTools = append([]string(nil), in.AllowHandoffTools...)
	}
	if len(in.AllowResources) > 0 {
		out.AllowResources = append([]string(nil), in.AllowResources...)
	}
	if len(in.DenyResources) > 0 {
		out.DenyResources = append([]string(nil), in.DenyResources...)
	}
	if len(in.ToolOverrides) > 0 {
		out.ToolOverrides = make(map[string]MCPToolConfig, len(in.ToolOverrides))
		for k, v := range in.ToolOverrides {
			out.ToolOverrides[k] = cloneMCPToolConfig(v)
		}
	}
	return out
}

func cloneFlowGrant(g FlowGrantConfig) FlowGrantConfig {
	return FlowGrantConfig{
		ID:            g.ID,
		From:          append([]string(nil), g.From...),
		To:            append([]string(nil), g.To...),
		MaxCalls:      g.MaxCalls,
		TargetDomains: append([]string(nil), g.TargetDomains...),
		Effect:        g.Effect,
	}
}

func cloneMCPToolConfig(t MCPToolConfig) MCPToolConfig {
	return MCPToolConfig{
		Sources:         append([]string(nil), t.Sources...),
		Sinks:           append([]string(nil), t.Sinks...),
		MemoryOp:        t.MemoryOp,
		MemoryNamespace: t.MemoryNamespace,
		MemoryKeyArg:    t.MemoryKeyArg,
		MemoryTTL:       t.MemoryTTL,
	}
}

// IsValidPrincipalTier reports whether raw is empty or a supported RFC-004 principal tier.
func IsValidPrincipalTier(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "internal", "customer", "partner", "anonymous":
		return true
	default:
		return false
	}
}

// PrincipalTierRank orders principal trust monotonically:
// anonymous (0) < customer (1) < partner (2) < internal (3).
// Unknown non-empty tiers fail closed to rank 0 (anonymous).
func PrincipalTierRank(tier string) int {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "anonymous":
		return 0
	case "customer":
		return 1
	case "partner":
		return 2
	case "", "internal":
		return 3
	default:
		return 0
	}
}

// MinTrustTier returns the lower-trust principal tier of a and b (L0 monotonic clamp).
func MinTrustTier(a, b string) string {
	na := strings.ToLower(strings.TrimSpace(a))
	nb := strings.ToLower(strings.TrimSpace(b))
	if na == "" {
		na = "internal"
	}
	if nb == "" {
		nb = "internal"
	}
	if PrincipalTierRank(na) <= PrincipalTierRank(nb) {
		return na
	}
	return nb
}

func cloneStringSliceMap(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func validateAgentScopeFields(prefix string, scope AgentScopeConfig, isProfile bool) error {
	if !IsValidPrincipalTier(scope.DefaultPrincipalTier) {
		return fmt.Errorf("%s.default_principal_tier %q invalid: must be internal, customer, partner, or anonymous", prefix, scope.DefaultPrincipalTier)
	}
	for tk, tv := range scope.ToolOverrides {
		if strings.TrimSpace(tk) == "" {
			return fmt.Errorf("%s.tool_overrides: empty tool key", prefix)
		}
		for _, src := range tv.Sources {
			switch strings.ToLower(strings.TrimSpace(src)) {
			case "trusted", "untrusted", "sensitive":
			default:
				return fmt.Errorf("%s.tool_overrides[%q].sources: invalid source %q", prefix, tk, src)
			}
		}
		for _, snk := range tv.Sinks {
			switch strings.ToLower(strings.TrimSpace(snk)) {
			case "read-only", "internal-write", "external-egress", "destructive":
			default:
				return fmt.Errorf("%s.tool_overrides[%q].sinks: invalid sink %q", prefix, tk, snk)
			}
		}
		if err := validateMCPToolMemoryFields(fmt.Sprintf("%s.tool_overrides[%q]", prefix, tk), tv); err != nil {
			return err
		}
	}
	if isProfile && strings.TrimSpace(scope.Extends) != "" {
		return fmt.Errorf("%s.extends: single-level profile inheritance only (profiles cannot extend profiles)", prefix)
	}
	if scope.Mode != "" {
		switch scope.Mode {
		case ModeObserve, ModeEnforce:
		default:
			return fmt.Errorf("%s.mode %q invalid: must be observe or enforce", prefix, scope.Mode)
		}
	}
	if scope.Preset != "" {
		switch scope.Preset {
		case PresetEasy, PresetMedium, PresetHard:
		default:
			return fmt.Errorf("%s.preset %q invalid: must be easy, medium, or hard", prefix, scope.Preset)
		}
	}
	if scope.MaxCallsPerSession < 0 {
		return fmt.Errorf("%s.max_calls_per_session must be >= 0", prefix)
	}
	if scope.MaxRepeatToolCalls < 0 {
		return fmt.Errorf("%s.max_repeat_tool_calls must be >= 0", prefix)
	}
	for _, srv := range scope.AllowServers {
		if !validUpstreamName.MatchString(strings.TrimSpace(srv)) {
			return fmt.Errorf("%s.allow_servers: invalid server name %q", prefix, srv)
		}
	}
	for _, ht := range scope.AllowHandoffTools {
		htNorm := strings.TrimSpace(ht)
		if htNorm == "" || htNorm == "*" {
			return fmt.Errorf("%s.allow_handoff_tools: invalid pattern %q (bare '*' prohibited)", prefix, ht)
		}
		if strings.Count(htNorm, "*") > 1 || (strings.Contains(htNorm, "*") && !strings.HasSuffix(htNorm, "*")) {
			return fmt.Errorf("%s.allow_handoff_tools: invalid pattern %q (only trailing '*' prefix wildcard supported)", prefix, ht)
		}
	}
	for _, ar := range scope.AllowResources {
		if err := validateResourcePattern(ar); err != nil {
			return fmt.Errorf("%s.allow_resources: %w", prefix, err)
		}
	}
	for _, dr := range scope.DenyResources {
		if err := validateResourcePattern(dr); err != nil {
			return fmt.Errorf("%s.deny_resources: %w", prefix, err)
		}
	}
	for i, grant := range scope.AllowFlows {
		if len(grant.From) == 0 {
			return fmt.Errorf("%s.allow_flows[%d].from must not be empty", prefix, i)
		}
		for _, f := range grant.From {
			fn := strings.ToLower(strings.TrimSpace(f))
			if fn == "" {
				return fmt.Errorf("%s.allow_flows[%d].from contains empty pattern", prefix, i)
			}
			if strings.HasPrefix(fn, "__") && strings.HasSuffix(fn, "__") && fn != "__user_input__" {
				return fmt.Errorf("%s.allow_flows[%d].from %q invalid: only __user_input__ sentinel may be matched explicitly", prefix, i, f)
			}
		}
		if len(grant.To) == 0 {
			return fmt.Errorf("%s.allow_flows[%d].to must not be empty", prefix, i)
		}
		for _, t := range grant.To {
			tt := strings.TrimSpace(t)
			if tt == "" || tt == "*" || tt == "*__*" {
				return fmt.Errorf("%s.allow_flows[%d].to %q invalid: must not be empty or bare wildcard '*'", prefix, i, t)
			}
		}
		if grant.MaxCalls < 0 {
			return fmt.Errorf("%s.allow_flows[%d].max_calls must be >= 0", prefix, i)
		}
		switch strings.ToLower(strings.TrimSpace(grant.Effect)) {
		case "", "allow", "require_approval":
		default:
			return fmt.Errorf("%s.allow_flows[%d].effect %q invalid: must be allow or require_approval", prefix, i, grant.Effect)
		}
		for _, dom := range grant.TargetDomains {
			if err := validateTargetDomain(dom); err != nil {
				return fmt.Errorf("%s.allow_flows[%d].target_domains[%q]: %w", prefix, i, dom, err)
			}
		}
	}
	return nil
}

func validateTargetDomain(raw string) error {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "@")
	if len(s) < 4 || !strings.Contains(s, ".") {
		return fmt.Errorf("must be a valid domain or @domain")
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.ContainsAny(s, " \t\n\r/*?@") {
		return fmt.Errorf("contains invalid domain characters")
	}
	return nil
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

var validMemoryKeySegment = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func validateResourcePattern(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("empty resource pattern")
	}
	if left, rest, hasHash := strings.Cut(s, "#"); hasHash {
		if (left == "*" || validUpstreamName.MatchString(left)) && strings.TrimSpace(rest) == "" {
			return fmt.Errorf("invalid resource pattern %q: empty target after server qualifier", raw)
		}
	}
	return nil
}

func validateMCPResourceConfig(prefix string, rc MCPResourceConfig) error {
	for _, src := range rc.Sources {
		switch strings.ToLower(strings.TrimSpace(src)) {
		case "trusted", "untrusted", "sensitive":
		default:
			return fmt.Errorf("%s.sources: invalid source %q", prefix, src)
		}
	}
	return nil
}

func validateMCPToolConfig(prefix string, tv MCPToolConfig) error {
	for _, src := range tv.Sources {
		switch strings.ToLower(strings.TrimSpace(src)) {
		case "trusted", "untrusted", "sensitive":
		default:
			return fmt.Errorf("%s.sources: invalid source %q", prefix, src)
		}
	}
	for _, snk := range tv.Sinks {
		switch strings.ToLower(strings.TrimSpace(snk)) {
		case "read-only", "internal-write", "external-egress", "destructive":
		default:
			return fmt.Errorf("%s.sinks: invalid sink %q", prefix, snk)
		}
	}
	return validateMCPToolMemoryFields(prefix, tv)
}

func validateMCPToolMemoryFields(prefix string, tv MCPToolConfig) error {
	memOp := strings.ToLower(strings.TrimSpace(tv.MemoryOp))
	switch memOp {
	case "", "memory-read", "memory-write":
	default:
		return fmt.Errorf("%s.memory_op %q invalid: must be memory-read or memory-write", prefix, tv.MemoryOp)
	}
	if tv.MemoryTTL < 0 {
		return fmt.Errorf("%s.memory_ttl must be >= 0, got %s", prefix, tv.MemoryTTL)
	}
	keyArg := strings.TrimSpace(tv.MemoryKeyArg)
	if keyArg != "" {
		if memOp == "" {
			return fmt.Errorf("%s.memory_key_arg requires memory_op (memory-read or memory-write)", prefix)
		}
		segs := strings.Split(keyArg, ".")
		if len(segs) > 8 {
			return fmt.Errorf("%s.memory_key_arg %q exceeds maximum dot-path depth of 8", prefix, tv.MemoryKeyArg)
		}
		for _, seg := range segs {
			if !validMemoryKeySegment.MatchString(seg) {
				return fmt.Errorf("%s.memory_key_arg %q contains invalid segment %q (must match ^[a-zA-Z0-9_-]{1,64}$)", prefix, tv.MemoryKeyArg, seg)
			}
		}
	}
	return nil
}
