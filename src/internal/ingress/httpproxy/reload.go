package httpproxy

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/dlp"
	"github.com/sec-company/taintwall/internal/policy"
)

type runtimePolicy struct {
	cfg                  config.Config
	eng                  *policy.Engine
	dlpPipeline          *dlp.Pipeline
	allowedDomains       map[string]struct{}
	agentAllowedDomains  map[string]map[string]struct{}
	trustedProxyPrefixes []netip.Prefix
}

func compileAllowedDomains(domains []string) map[string]struct{} {
	doms := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" {
			doms[d] = struct{}{}
		}
	}
	return doms
}

func buildRuntimePolicy(cfg config.Config, eng *policy.Engine, dlpPipe *dlp.Pipeline) *runtimePolicy {
	globalSet := compileAllowedDomains(cfg.AllowedOutputDomains)
	var agentSets map[string]map[string]struct{}
	if len(cfg.Agents) > 0 {
		agentSets = make(map[string]map[string]struct{}, len(cfg.Agents))
		for id := range cfg.Agents {
			if sc, err := cfg.ResolveAgentScope(id); err == nil && len(sc.AllowedOutputDomains) > 0 {
				merged := make(map[string]struct{}, len(globalSet)+len(sc.AllowedOutputDomains))
				for k := range globalSet {
					merged[k] = struct{}{}
				}
				for _, d := range sc.AllowedOutputDomains {
					if norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); norm != "" {
						merged[norm] = struct{}{}
					}
				}
				agentSets[id] = merged
			}
		}
	}
	var trustedPrefixes []netip.Prefix
	for _, rawCIDR := range cfg.Auth.TrustedProxyCIDRs {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR)); err == nil {
			trustedPrefixes = append(trustedPrefixes, pfx)
		}
	}
	return &runtimePolicy{
		cfg:                  cfg,
		eng:                  eng,
		dlpPipeline:          dlpPipe,
		allowedDomains:       globalSet,
		agentAllowedDomains:  agentSets,
		trustedProxyPrefixes: trustedPrefixes,
	}
}

func (rp *runtimePolicy) allowedDomainsForAgent(agentID string) map[string]struct{} {
	if rp == nil {
		return nil
	}
	if agentID != "" {
		if m, ok := rp.agentAllowedDomains[agentID]; ok {
			return m
		}
	}
	return rp.allowedDomains
}

func (p *Proxy) currentSnapshot() *runtimePolicy {
	if snap := p.policySnap.Load(); snap != nil {
		return snap
	}
	return buildRuntimePolicy(p.cfg, p.policyEngine, nil)
}

// PolicyReloadResult is returned by POST /api/v1/policy/import and SIGHUP reloads.
type PolicyReloadResult struct {
	PolicyVersion      string        `json:"policy_version"`
	Mode               string        `json:"import_mode"`
	Preset             config.Preset `json:"preset"`
	DefaultAgentPolicy string        `json:"default_agent_policy"`
	MaxCallsPerSession int           `json:"max_calls_per_session"`
	MaxRepeatToolCalls int           `json:"max_repeat_tool_calls"`
	AgentsCount        int           `json:"agents_count"`
	RulesCount         int           `json:"rules_count"`
	ReloadedAtUnixMs   int64         `json:"reloaded_at_unix_ms"`
}

// PolicySummary exposes the active compiled policy snapshot via GET /api/v1/policy.
type PolicySummary struct {
	PolicyVersion        string                             `json:"policy_version"`
	Preset               config.Preset                      `json:"preset"`
	DefaultAgentPolicy   string                             `json:"default_agent_policy"`
	MaxCallsPerSession   int                                `json:"max_calls_per_session"`
	MaxRepeatToolCalls   int                                `json:"max_repeat_tool_calls"`
	TrustedTargets       []string                           `json:"trusted_targets,omitempty"`
	AllowedOutputDomains []string                           `json:"allowed_output_domains,omitempty"`
	Profiles             map[string]config.AgentScopeConfig `json:"profiles,omitempty"`
	Agents               map[string]config.AgentScopeConfig `json:"agents,omitempty"`
	RulesCount           int                                `json:"rules_count"`
}

type agentScopePatch struct {
	Extends              *string                          `yaml:"extends"`
	Mode                 *config.Mode                     `yaml:"mode"`
	Preset               *config.Preset                   `yaml:"preset"`
	HITLEnabled          *bool                            `yaml:"hitl_enabled"`
	AllowServers         *[]string                        `yaml:"allow_servers"`
	AllowTools           *[]string                        `yaml:"allow_tools"`
	DenyTools            *[]string                        `yaml:"deny_tools"`
	TrustedTargets       *[]string                        `yaml:"trusted_targets"`
	AllowedOutputDomains *[]string                        `yaml:"allowed_output_domains"`
	AllowCitedURLs       *bool                            `yaml:"allow_cited_urls"`
	MaxCallsPerSession   *int                             `yaml:"max_calls_per_session"`
	MaxRepeatToolCalls   *int                             `yaml:"max_repeat_tool_calls"`
	RequiresPrior        *map[string][]string             `yaml:"requires_prior"`
	AllowedTransitions   *map[string][]string             `yaml:"allowed_transitions"`
	AllowFlows           *[]config.FlowGrantConfig        `yaml:"allow_flows"`
	UntrustedUserInput   *bool                            `yaml:"untrusted_user_input"`
	DefaultPrincipalTier *string                          `yaml:"default_principal_tier"`
	AllowNativeTools     *[]string                        `yaml:"allow_native_tools"`
	AllowHandoffTools    *[]string                        `yaml:"allow_handoff_tools"`
	AllowResources       *[]string                        `yaml:"allow_resources"`
	DenyResources        *[]string                        `yaml:"deny_resources"`
	ToolOverrides        *map[string]config.MCPToolConfig `yaml:"tool_overrides"`
}

// policyPatch represents a partial YAML/JSON policy update for mode=merge.
type policyPatch struct {
	Preset               config.Preset              `yaml:"preset"`
	HITLEnabled          *bool                      `yaml:"hitl_enabled"`
	DefaultAgentPolicy   string                     `yaml:"default_agent_policy"`
	MaxCallsPerSession   *int                       `yaml:"max_calls_per_session"`
	MaxRepeatToolCalls   *int                       `yaml:"max_repeat_tool_calls"`
	AllowedOutputDomains *[]string                  `yaml:"allowed_output_domains"`
	TrustedTargets       *[]string                  `yaml:"trusted_targets"`
	Profiles             map[string]agentScopePatch `yaml:"profiles"`
	RemoveProfiles       []string                   `yaml:"remove_profiles"`
	Agents               map[string]agentScopePatch `yaml:"agents"`
	RemoveAgents         []string                   `yaml:"remove_agents"`
	Rules                *[]config.CustomRule       `yaml:"rules"`
	Upstreams            *struct {
		MCP map[string]struct {
			Pins    map[string]string               `yaml:"pins"`
			Aliases map[string]string               `yaml:"aliases"`
			Tools   map[string]config.MCPToolConfig `yaml:"tools"`
		} `yaml:"mcp"`
	} `yaml:"upstreams"`
}

func (p *Proxy) currentPolicy() (config.Config, *policy.Engine) {
	if snap := p.policySnap.Load(); snap != nil {
		return snap.cfg, snap.eng
	}
	return p.cfg, p.policyEngine
}

// PolicySummary returns an immutable summary of the currently active policy snapshot.
func (p *Proxy) PolicySummary() PolicySummary {
	cfg, eng := p.currentPolicy()
	ver := ""
	if eng != nil {
		ver = eng.PolicyVersion()
	}
	var profilesCopy map[string]config.AgentScopeConfig
	if len(cfg.Profiles) > 0 {
		profilesCopy = make(map[string]config.AgentScopeConfig, len(cfg.Profiles))
		for k, v := range cfg.Profiles {
			profilesCopy[k] = cloneAgentScopeConfig(v)
		}
	}
	var agentsCopy map[string]config.AgentScopeConfig
	if len(cfg.Agents) > 0 {
		agentsCopy = make(map[string]config.AgentScopeConfig, len(cfg.Agents))
		for k, v := range cfg.Agents {
			agentsCopy[k] = cloneAgentScopeConfig(v)
		}
	}
	return PolicySummary{
		PolicyVersion:        ver,
		Preset:               cfg.Preset,
		DefaultAgentPolicy:   cfg.DefaultAgentPolicy,
		MaxCallsPerSession:   cfg.MaxCallsPerSession,
		MaxRepeatToolCalls:   cfg.MaxRepeatToolCalls,
		TrustedTargets:       append([]string(nil), cfg.TrustedTargets...),
		AllowedOutputDomains: append([]string(nil), cfg.AllowedOutputDomains...),
		Profiles:             profilesCopy,
		Agents:               agentsCopy,
		RulesCount:           len(cfg.Rules),
	}
}

// ReloadPolicy atomically validates, compiles, and activates an updated policy
// snapshot (YAML or JSON) via `merge` (default) or `replace` without touching
// active session taint states or F01 opaque handles.
func (p *Proxy) ReloadPolicy(raw []byte, importMode string) (PolicyReloadResult, error) {
	mode := strings.ToLower(strings.TrimSpace(importMode))
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "replace" {
		return PolicyReloadResult{}, fmt.Errorf("invalid import mode %q: must be merge or replace", importMode)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return PolicyReloadResult{}, fmt.Errorf("policy payload is empty")
	}

	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	curCfg, _ := p.currentPolicy()
	nextCfg := clonePolicyConfig(curCfg)

	switch mode {
	case "merge":
		var patch policyPatch
		dec := yaml.NewDecoder(strings.NewReader(string(raw)))
		dec.KnownFields(true)
		if err := dec.Decode(&patch); err != nil {
			return PolicyReloadResult{}, fmt.Errorf("parse policy patch: %w", err)
		}
		if patch.Preset != "" {
			nextCfg.Preset = patch.Preset
		}
		if patch.HITLEnabled != nil {
			nextCfg.HITLEnabled = cloneBoolPtr(patch.HITLEnabled)
		}
		if patch.DefaultAgentPolicy != "" {
			nextCfg.DefaultAgentPolicy = patch.DefaultAgentPolicy
		}
		if patch.MaxCallsPerSession != nil {
			nextCfg.MaxCallsPerSession = *patch.MaxCallsPerSession
		}
		if patch.MaxRepeatToolCalls != nil {
			nextCfg.MaxRepeatToolCalls = *patch.MaxRepeatToolCalls
		}
		if patch.AllowedOutputDomains != nil {
			nextCfg.AllowedOutputDomains = append([]string(nil), (*patch.AllowedOutputDomains)...)
		}
		if patch.TrustedTargets != nil {
			nextCfg.TrustedTargets = append([]string(nil), (*patch.TrustedTargets)...)
		}
		if patch.Rules != nil {
			nextCfg.Rules = append([]config.CustomRule(nil), (*patch.Rules)...)
		}
		if len(patch.RemoveProfiles) > 0 && nextCfg.Profiles != nil {
			for _, pid := range patch.RemoveProfiles {
				delete(nextCfg.Profiles, pid)
			}
		}
		if len(patch.Profiles) > 0 {
			if nextCfg.Profiles == nil {
				nextCfg.Profiles = make(map[string]config.AgentScopeConfig, len(patch.Profiles))
			}
			for pid, sp := range patch.Profiles {
				nextCfg.Profiles[pid] = applyAgentScopePatch(nextCfg.Profiles[pid], sp)
			}
		}
		if len(patch.RemoveAgents) > 0 && nextCfg.Agents != nil {
			for _, aid := range patch.RemoveAgents {
				delete(nextCfg.Agents, aid)
			}
		}
		if len(patch.Agents) > 0 {
			if nextCfg.Agents == nil {
				nextCfg.Agents = make(map[string]config.AgentScopeConfig, len(patch.Agents))
			}
			for aid, sp := range patch.Agents {
				nextCfg.Agents[aid] = applyAgentScopePatch(nextCfg.Agents[aid], sp)
			}
		}
		if patch.Upstreams != nil && len(patch.Upstreams.MCP) > 0 {
			for srvName, mcpPatch := range patch.Upstreams.MCP {
				srv, exists := nextCfg.Upstreams.MCP[srvName]
				if !exists {
					return PolicyReloadResult{}, fmt.Errorf("upstreams.mcp[%q] does not exist in running config (add server in base config)", srvName)
				}
				if len(mcpPatch.Pins) > 0 {
					if srv.Pins == nil {
						srv.Pins = make(map[string]string, len(mcpPatch.Pins))
					}
					for k, v := range mcpPatch.Pins {
						srv.Pins[k] = v
					}
				}
				if len(mcpPatch.Aliases) > 0 {
					if srv.Aliases == nil {
						srv.Aliases = make(map[string]string, len(mcpPatch.Aliases))
					}
					for k, v := range mcpPatch.Aliases {
						srv.Aliases[k] = v
					}
				}
				if len(mcpPatch.Tools) > 0 {
					if srv.Tools == nil {
						srv.Tools = make(map[string]config.MCPToolConfig, len(mcpPatch.Tools))
					}
					for k, v := range mcpPatch.Tools {
						srv.Tools[k] = v
					}
				}
				nextCfg.Upstreams.MCP[srvName] = srv
			}
		}

	case "replace":
		parsed, err := config.Parse(raw)
		if err != nil {
			return PolicyReloadResult{}, fmt.Errorf("parse replacement config: %w", err)
		}
		// Reject adding or dropping MCP servers in replace mode (prevents 2-step F03 third-party downgrade).
		if len(parsed.Upstreams.MCP) != len(p.mcpUpstreams) {
			return PolicyReloadResult{}, fmt.Errorf("replace policy cannot add or remove MCP upstreams (got %d, running %d)", len(parsed.Upstreams.MCP), len(p.mcpUpstreams))
		}
		for srvName := range p.mcpUpstreams {
			if _, ok := parsed.Upstreams.MCP[srvName]; !ok {
				return PolicyReloadResult{}, fmt.Errorf("replace policy must preserve configured MCP upstream %q", srvName)
			}
		}
		// Preserve immutable runtime transport/auth/handles/timeouts/DB/mode & F03 third-party trust floors.
		parsed.Listen = curCfg.Listen
		parsed.APIListen = curCfg.APIListen
		parsed.APIToken = curCfg.APIToken
		parsed.DBPath = curCfg.DBPath
		parsed.OtelEndpoint = curCfg.OtelEndpoint
		parsed.Mode = curCfg.Mode
		parsed.AllowIPFallback = curCfg.AllowIPFallback
		parsed.MaxBodyBytes = curCfg.MaxBodyBytes
		parsed.SessionTTL = curCfg.SessionTTL
		parsed.SourceBarrierTimeout = curCfg.SourceBarrierTimeout
		parsed.ApprovalSyncHold = curCfg.ApprovalSyncHold
		parsed.ApprovalTTL = curCfg.ApprovalTTL
		parsed.AuditRingSize = curCfg.AuditRingSize
		parsed.AuditOverflow = curCfg.AuditOverflow
		parsed.Auth = curCfg.Auth
		parsed.Handles = curCfg.Handles
		parsed.Upstreams.LLM = clonePolicyConfig(curCfg).Upstreams.LLM
		for name, prevSrv := range curCfg.Upstreams.MCP {
			if newSrv, ok := parsed.Upstreams.MCP[name]; ok {
				newSrv.URL = prevSrv.URL
				if prevSrv.TrustZone == config.TrustZoneThirdParty {
					newSrv.TrustZone = config.TrustZoneThirdParty
				}
				parsed.Upstreams.MCP[name] = newSrv
			}
		}
		nextCfg = clonePolicyConfig(parsed)
	}

	nextCfg.ApplyDefaults()
	if err := nextCfg.Validate(); err != nil {
		return PolicyReloadResult{}, fmt.Errorf("validate policy: %w", err)
	}

	nextEng, err := policy.NewEngineWithConfig(nextCfg)
	if err != nil {
		return PolicyReloadResult{}, fmt.Errorf("compile policy: %w", err)
	}
	if err := p.reg.UpdatePolicy(nextCfg); err != nil {
		return PolicyReloadResult{}, fmt.Errorf("update tool registry: %w", err)
	}

	nextDLP, dlpErr := dlp.NewPipeline(nextCfg.DLP, p.handleStore)
	if dlpErr != nil {
		return PolicyReloadResult{}, fmt.Errorf("init dlp pipeline: %w", dlpErr)
	}
	// Atomic activation (Arch-2): publish cfg, eng, and dlpPipeline in ONE coherent snapshot.
	p.policySnap.Store(buildRuntimePolicy(nextCfg, nextEng, nextDLP))
	if !nextCfg.Auth.ModeBEnabled {
		for aid, sc := range nextCfg.Agents {
			if sc.Mode == config.ModeObserve {
				p.logger.Printf("WARN per-agent mode=observe configured for agent=%s without auth.mode_b_enabled=true (X-Agent-ID header is spoofable by local callers)", aid)
			}
		}
	}
	if p.mcpInterceptor != nil {
		p.mcpInterceptor.ConfigureDLP(nextDLP)
		p.mcpInterceptor.SwapPolicy(nextCfg, nextEng)
	}
	if p.dag != nil {
		p.dag.SetTrustedTargets(nextCfg.TrustedTargets)
		p.dag.SetTraceCorrelationEnabled(nextCfg.Auth.CorrelateByTraceparent)
	}

	res := PolicyReloadResult{
		PolicyVersion:      nextEng.PolicyVersion(),
		Mode:               mode,
		Preset:             nextCfg.Preset,
		DefaultAgentPolicy: nextCfg.DefaultAgentPolicy,
		MaxCallsPerSession: nextCfg.MaxCallsPerSession,
		MaxRepeatToolCalls: nextCfg.MaxRepeatToolCalls,
		AgentsCount:        len(nextCfg.Agents),
		RulesCount:         len(nextCfg.Rules),
		ReloadedAtUnixMs:   time.Now().UnixMilli(),
	}
	p.logger.Printf("INFO policy reloaded mode=%s version=%s preset=%s agents=%d rules=%d",
		mode, res.PolicyVersion, res.Preset, res.AgentsCount, res.RulesCount)
	return res, nil
}

func clonePolicyConfig(c config.Config) config.Config {
	cp := c
	cp.HITLEnabled = cloneBoolPtr(c.HITLEnabled)
	cp.AllowedOutputDomains = append([]string(nil), c.AllowedOutputDomains...)
	cp.TrustedTargets = append([]string(nil), c.TrustedTargets...)
	cp.Rules = append([]config.CustomRule(nil), c.Rules...)

	if c.Profiles != nil {
		cp.Profiles = make(map[string]config.AgentScopeConfig, len(c.Profiles))
		for k, v := range c.Profiles {
			cp.Profiles[k] = cloneAgentScopeConfig(v)
		}
	}
	if c.Agents != nil {
		cp.Agents = make(map[string]config.AgentScopeConfig, len(c.Agents))
		for k, v := range c.Agents {
			cp.Agents[k] = cloneAgentScopeConfig(v)
		}
	}
	if c.Upstreams.LLM != nil {
		cp.Upstreams.LLM = make(map[string]config.LLMUpstream, len(c.Upstreams.LLM))
		for k, v := range c.Upstreams.LLM {
			cp.Upstreams.LLM[k] = v
		}
	}
	if c.Upstreams.MCP != nil {
		cp.Upstreams.MCP = make(map[string]config.MCPUpstream, len(c.Upstreams.MCP))
		for k, v := range c.Upstreams.MCP {
			srv := v
			if v.Pins != nil {
				srv.Pins = make(map[string]string, len(v.Pins))
				for pk, pv := range v.Pins {
					srv.Pins[pk] = pv
				}
			}
			if v.Aliases != nil {
				srv.Aliases = make(map[string]string, len(v.Aliases))
				for ak, av := range v.Aliases {
					srv.Aliases[ak] = av
				}
			}
			if v.Tools != nil {
				srv.Tools = make(map[string]config.MCPToolConfig, len(v.Tools))
				for tk, tv := range v.Tools {
					tvCopy := tv
					tvCopy.Sources = append([]string(nil), tv.Sources...)
					tvCopy.Sinks = append([]string(nil), tv.Sinks...)
					srv.Tools[tk] = tvCopy
				}
			}
			if v.Resources != nil {
				srv.Resources = make(map[string]config.MCPResourceConfig, len(v.Resources))
				for rk, rv := range v.Resources {
					srv.Resources[rk] = config.MCPResourceConfig{Sources: append([]string(nil), rv.Sources...)}
				}
			}
			if v.Prompts != nil {
				srv.Prompts = make(map[string]config.MCPResourceConfig, len(v.Prompts))
				for pk, pv := range v.Prompts {
					srv.Prompts[pk] = config.MCPResourceConfig{Sources: append([]string(nil), pv.Sources...)}
				}
			}
			cp.Upstreams.MCP[k] = srv
		}
	}
	return cp
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneAgentScopeConfig(v config.AgentScopeConfig) config.AgentScopeConfig {
	out := config.AgentScopeConfig{
		Extends:              v.Extends,
		Mode:                 v.Mode,
		Preset:               v.Preset,
		HITLEnabled:          cloneBoolPtr(v.HITLEnabled),
		AllowServers:         append([]string(nil), v.AllowServers...),
		AllowTools:           append([]string(nil), v.AllowTools...),
		DenyTools:            append([]string(nil), v.DenyTools...),
		TrustedTargets:       append([]string(nil), v.TrustedTargets...),
		AllowedOutputDomains: append([]string(nil), v.AllowedOutputDomains...),
		AllowCitedURLs:       cloneBoolPtr(v.AllowCitedURLs),
		MaxCallsPerSession:   v.MaxCallsPerSession,
		MaxRepeatToolCalls:   v.MaxRepeatToolCalls,
		RequiresPrior:        cloneStringSliceMap(v.RequiresPrior),
		AllowedTransitions:   cloneStringSliceMap(v.AllowedTransitions),
	}
	if len(v.AllowFlows) > 0 {
		out.AllowFlows = make([]config.FlowGrantConfig, len(v.AllowFlows))
		for i, g := range v.AllowFlows {
			out.AllowFlows[i] = config.FlowGrantConfig{
				ID:            g.ID,
				From:          append([]string(nil), g.From...),
				To:            append([]string(nil), g.To...),
				MaxCalls:      g.MaxCalls,
				TargetDomains: append([]string(nil), g.TargetDomains...),
				Effect:        g.Effect,
			}
		}
	}
	out.UntrustedUserInput = cloneBoolPtr(v.UntrustedUserInput)
	out.DefaultPrincipalTier = v.DefaultPrincipalTier
	if len(v.AllowNativeTools) > 0 {
		out.AllowNativeTools = append([]string(nil), v.AllowNativeTools...)
	}
	if len(v.AllowHandoffTools) > 0 {
		out.AllowHandoffTools = append([]string(nil), v.AllowHandoffTools...)
	}
	if len(v.AllowResources) > 0 {
		out.AllowResources = append([]string(nil), v.AllowResources...)
	}
	if len(v.DenyResources) > 0 {
		out.DenyResources = append([]string(nil), v.DenyResources...)
	}
	if len(v.ToolOverrides) > 0 {
		out.ToolOverrides = make(map[string]config.MCPToolConfig, len(v.ToolOverrides))
		for k, tv := range v.ToolOverrides {
			out.ToolOverrides[k] = config.MCPToolConfig{
				Sources:         append([]string(nil), tv.Sources...),
				Sinks:           append([]string(nil), tv.Sinks...),
				MemoryOp:        tv.MemoryOp,
				MemoryNamespace: tv.MemoryNamespace,
				MemoryKeyArg:    tv.MemoryKeyArg,
				MemoryTTL:       tv.MemoryTTL,
			}
		}
	}
	return out
}

func applyAgentScopePatch(merged config.AgentScopeConfig, sp agentScopePatch) config.AgentScopeConfig {
	if sp.Extends != nil {
		merged.Extends = *sp.Extends
	}
	if sp.Mode != nil {
		merged.Mode = *sp.Mode
	}
	if sp.Preset != nil {
		merged.Preset = *sp.Preset
	}
	if sp.HITLEnabled != nil {
		merged.HITLEnabled = cloneBoolPtr(sp.HITLEnabled)
	}
	if sp.AllowServers != nil {
		merged.AllowServers = append([]string(nil), (*sp.AllowServers)...)
	}
	if sp.AllowTools != nil {
		merged.AllowTools = append([]string(nil), (*sp.AllowTools)...)
	}
	if sp.DenyTools != nil {
		merged.DenyTools = append([]string(nil), (*sp.DenyTools)...)
	}
	if sp.TrustedTargets != nil {
		merged.TrustedTargets = append([]string(nil), (*sp.TrustedTargets)...)
	}
	if sp.AllowedOutputDomains != nil {
		merged.AllowedOutputDomains = append([]string(nil), (*sp.AllowedOutputDomains)...)
	}
	if sp.AllowCitedURLs != nil {
		merged.AllowCitedURLs = cloneBoolPtr(sp.AllowCitedURLs)
	}
	if sp.MaxCallsPerSession != nil {
		merged.MaxCallsPerSession = *sp.MaxCallsPerSession
	}
	if sp.MaxRepeatToolCalls != nil {
		merged.MaxRepeatToolCalls = *sp.MaxRepeatToolCalls
	}
	if sp.RequiresPrior != nil {
		merged.RequiresPrior = cloneStringSliceMap(*sp.RequiresPrior)
	}
	if sp.AllowedTransitions != nil {
		merged.AllowedTransitions = cloneStringSliceMap(*sp.AllowedTransitions)
	}
	if sp.AllowFlows != nil {
		grants := make([]config.FlowGrantConfig, len(*sp.AllowFlows))
		for i, g := range *sp.AllowFlows {
			grants[i] = config.FlowGrantConfig{
				ID:            g.ID,
				From:          append([]string(nil), g.From...),
				To:            append([]string(nil), g.To...),
				MaxCalls:      g.MaxCalls,
				TargetDomains: append([]string(nil), g.TargetDomains...),
				Effect:        g.Effect,
			}
		}
		merged.AllowFlows = grants
	}
	if sp.UntrustedUserInput != nil {
		merged.UntrustedUserInput = cloneBoolPtr(sp.UntrustedUserInput)
	}
	if sp.DefaultPrincipalTier != nil {
		merged.DefaultPrincipalTier = strings.ToLower(strings.TrimSpace(*sp.DefaultPrincipalTier))
	}
	if sp.AllowNativeTools != nil {
		merged.AllowNativeTools = append([]string(nil), (*sp.AllowNativeTools)...)
	}
	if sp.AllowHandoffTools != nil {
		merged.AllowHandoffTools = append([]string(nil), (*sp.AllowHandoffTools)...)
	}
	if sp.AllowResources != nil {
		merged.AllowResources = append([]string(nil), (*sp.AllowResources)...)
	}
	if sp.DenyResources != nil {
		merged.DenyResources = append([]string(nil), (*sp.DenyResources)...)
	}
	if sp.ToolOverrides != nil {
		if len(*sp.ToolOverrides) == 0 {
			merged.ToolOverrides = nil
		} else {
			merged.ToolOverrides = make(map[string]config.MCPToolConfig, len(*sp.ToolOverrides))
			for k, tv := range *sp.ToolOverrides {
				merged.ToolOverrides[k] = config.MCPToolConfig{
					Sources:         append([]string(nil), tv.Sources...),
					Sinks:           append([]string(nil), tv.Sinks...),
					MemoryOp:        tv.MemoryOp,
					MemoryNamespace: tv.MemoryNamespace,
					MemoryKeyArg:    tv.MemoryKeyArg,
					MemoryTTL:       tv.MemoryTTL,
				}
			}
		}
	}
	return merged
}

func cloneStringSliceMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string][]string, len(src))
	for k, vals := range src {
		out[k] = append([]string(nil), vals...)
	}
	return out
}
