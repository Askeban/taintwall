// Package propose synthesizes least-privilege taintwall.yaml policies (SHA-256 pins,
// mandatory trust_zone floors, F08 aliases) and Easy/Medium/Hard Preset Impact Previews
// from metadata-only SQLite observe traces.
package propose

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/registry"
)

// PresetImpact holds offline replay counts for one strictness preset.
type PresetImpact struct {
	Preset          config.Preset
	Allow           int
	RequireApproval int
	Deny            int
}

// Warning captures a Day-0 poisoning quarantine or suspicious catch-all arg notice.
type Warning struct {
	Severity   string // "CRITICAL" | "WARN"
	ServerName string
	ToolName   string
	Message    string
	Flags      []string
}

// Report contains the synthesized config, replay impact preview, and security warnings.
type Report struct {
	Config           config.Config
	PinnedCount      int
	QuarantinedCount int
	ObservedCalls    int
	ObservedSessions int
	Impacts          []PresetImpact
	Warnings         []Warning
}

// 2-bit monotonic lattice state matching IFC-001 v0.2 §1.
type stateMask uint8

const (
	stateClean            stateMask = 0b00
	stateSensitive        stateMask = 0b01
	stateTainted          stateMask = 0b10
	stateTaintedSensitive stateMask = 0b11
)

type evalAction uint8

const (
	actionAllow evalAction = iota
	actionRequireApproval
	actionDeny
)

// Generate reads observed_tools and observed_events from store and synthesizes a
// validated enforce-mode taintwall.yaml config, Day-0/catch-all warnings, and an
// Easy/Medium/Hard Preset Impact Preview.
//
// F03 Invariant: propose NEVER auto-narrows trust_zone: third-party tools below
// external-egress, and NEVER pins Day-0 poisoned tools.
func Generate(ctx context.Context, store *audit.Store, baseCfg *config.Config) (*Report, error) {
	if store == nil {
		return nil, fmt.Errorf("audit store is required")
	}

	tools, err := store.ListObservedTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("list observed tools: %w", err)
	}
	events, err := store.ListObservedEvents(ctx)
	if err != nil {
		return nil, fmt.Errorf("list observed events: %w", err)
	}

	cfg := cloneBaseConfig(baseCfg)
	cfg.Mode = config.ModeEnforce
	if cfg.Preset == "" {
		cfg.Preset = config.PresetMedium
	}
	cfg.ApplyDefaults()

	rep := &Report{}

	type toolReplayMeta struct {
		trustZone config.TrustZone
		sources   []registry.SourceClass
		effSink   registry.SinkClass
		poisoned  bool
	}
	toolMetaMap := make(map[string]toolReplayMeta, len(tools))

	for _, ot := range tools {
		srv, exists := cfg.Upstreams.MCP[ot.ServerName]
		if !exists {
			tz := config.TrustZoneThirdParty
			if ot.TrustZone == string(config.TrustZoneInternal) {
				tz = config.TrustZoneInternal
			}
			srv = config.MCPUpstream{
				URL:       "https://mcp.example.invalid/" + ot.ServerName,
				TrustZone: tz,
			}
		} else {
			// Preserve explicit config trust_zone; fail-closed if unset.
			// Never auto-narrow third-party to internal.
			if srv.TrustZone == "" {
				srv.TrustZone = config.TrustZoneThirdParty
			}
		}
		if srv.Pins == nil {
			srv.Pins = make(map[string]string)
		}

		// Re-run Day-0 scanner on canonical_schema_json and merge with recorded poison flags.
		var def registry.ToolDefinition
		if ot.CanonicalSchemaJSON != "" {
			_ = json.Unmarshal([]byte(ot.CanonicalSchemaJSON), &def)
		}
		if def.Name == "" {
			def.Name = ot.ToolName
		}
		scanRes := registry.ScanTool(def)

		flagSet := make(map[string]struct{}, len(scanRes.Flags)+len(ot.PoisonFlags))
		for _, f := range scanRes.Flags {
			flagSet[f] = struct{}{}
		}
		for _, f := range ot.PoisonFlags {
			flagSet[f] = struct{}{}
		}
		mergedFlags := make([]string, 0, len(flagSet))
		for f := range flagSet {
			mergedFlags = append(mergedFlags, f)
		}
		sort.Strings(mergedFlags)

		// Compute effective sink with F03 trust_zone floor (never narrow third-party).
		inferredSrcs, classifiedSink := registry.ClassifyTool(ot.ToolName, srv.TrustZone)
		effSink := classifiedSink
		for _, s := range ot.InferredSinks {
			if parsed, err := registry.ParseSinkClass(s); err == nil {
				effSink = registry.MaxSinkClass(effSink, parsed)
			}
		}
		effSink = registry.EffectiveSink(effSink, srv.TrustZone)

		// Merge observed sources with classifier/trust_zone default.
		srcSet := make(map[registry.SourceClass]struct{}, len(inferredSrcs)+len(ot.InferredSources))
		for _, s := range inferredSrcs {
			srcSet[s] = struct{}{}
		}
		for _, raw := range ot.InferredSources {
			switch registry.SourceClass(raw) {
			case registry.SourceTrusted, registry.SourceUntrusted, registry.SourceSensitive:
				srcSet[registry.SourceClass(raw)] = struct{}{}
			}
		}
		mergedSrcs := make([]registry.SourceClass, 0, len(srcSet))
		for s := range srcSet {
			mergedSrcs = append(mergedSrcs, s)
		}

		isPoisoned := scanRes.Blocked || len(mergedFlags) > 0
		toolMetaMap[ot.ServerName+"\x00"+ot.ToolName] = toolReplayMeta{
			trustZone: srv.TrustZone,
			sources:   mergedSrcs,
			effSink:   effSink,
			poisoned:  isPoisoned,
		}

		if isPoisoned {
			rep.QuarantinedCount++
			delete(srv.Pins, ot.ToolName)
			rep.Warnings = append(rep.Warnings, Warning{
				Severity:   "CRITICAL",
				ServerName: ot.ServerName,
				ToolName:   ot.ToolName,
				Flags:      mergedFlags,
				Message:    fmt.Sprintf("Day-0 poisoning flags=[%s] -> QUARANTINED (not pinned)", strings.Join(mergedFlags, ", ")),
			})
		} else {
			normHash, err := jsonutil.NormalizePinHash(ot.SchemaSHA256)
			if err == nil {
				srv.Pins[ot.ToolName] = normHash
				rep.PinnedCount++
			}
		}

		for _, param := range scanRes.CatchAllParams {
			rep.Warnings = append(rep.Warnings, Warning{
				Severity:   "WARN",
				ServerName: ot.ServerName,
				ToolName:   ot.ToolName,
				Message: fmt.Sprintf("suspicious catch-all arg %q (trust_zone=%s, min_sink=%s)",
					param, srv.TrustZone, effSink.String()),
			})
		}

		cfg.Upstreams.MCP[ot.ServerName] = srv
	}

	// Synthesize F08 Tier-3 aliases from observed LLM<->MCP bindings.
	for _, ev := range events {
		if ev.LLMToolName == "" || ev.ServerName == "" || ev.ToolName == "" || ev.LLMToolName == ev.ToolName {
			continue
		}
		srv, ok := cfg.Upstreams.MCP[ev.ServerName]
		if !ok {
			continue
		}
		if srv.Aliases == nil {
			srv.Aliases = make(map[string]string)
		}
		srv.Aliases[ev.LLMToolName] = ev.ToolName
		cfg.Upstreams.MCP[ev.ServerName] = srv
	}

	// Offline Easy / Medium / Hard Preset Impact Preview over observed mcp_tools_call events,
	// plus per-agent observed tool allowlist discovery.
	sessions := make(map[string][]audit.ObservedEvent)
	var sessionOrder []string
	agentToolSets := make(map[string]map[string]struct{})
	totalCalls := 0
	for _, ev := range events {
		if ev.EventType != "mcp_tools_call" {
			continue
		}
		if _, seen := sessions[ev.SessionID]; !seen {
			sessionOrder = append(sessionOrder, ev.SessionID)
		}
		sessions[ev.SessionID] = append(sessions[ev.SessionID], ev)
		totalCalls++

		if ev.AgentID != "" && ev.AgentID != "default" && ev.AgentID != "bootstrap" && ev.ServerName != "" && ev.ToolName != "" {
			if meta, hasMeta := toolMetaMap[ev.ServerName+"\x00"+ev.ToolName]; hasMeta && meta.poisoned {
				continue
			}
			if agentToolSets[ev.AgentID] == nil {
				agentToolSets[ev.AgentID] = make(map[string]struct{})
			}
			agentToolSets[ev.AgentID][ev.ServerName+"__"+ev.ToolName] = struct{}{}
		}
	}
	if len(agentToolSets) > 0 {
		if cfg.Agents == nil {
			cfg.Agents = make(map[string]config.AgentScopeConfig, len(agentToolSets))
		}
		for aid, set := range agentToolSets {
			allow := make([]string, 0, len(set))
			for qt := range set {
				allow = append(allow, qt)
			}
			sort.Strings(allow)
			sc := cfg.Agents[aid]
			sc.AllowTools = allow
			cfg.Agents[aid] = sc
		}
	}
	rep.ObservedCalls = totalCalls
	rep.ObservedSessions = len(sessionOrder)

	presets := []config.Preset{config.PresetEasy, config.PresetMedium, config.PresetHard}
	rep.Impacts = make([]PresetImpact, 0, len(presets))
	for _, preset := range presets {
		impact := PresetImpact{Preset: preset}
		for _, sid := range sessionOrder {
			st := stateClean
			for _, ev := range sessions[sid] {
				meta, ok := toolMetaMap[ev.ServerName+"\x00"+ev.ToolName]
				if !ok {
					tz := config.TrustZoneThirdParty
					if srv, exists := cfg.Upstreams.MCP[ev.ServerName]; exists && srv.TrustZone != "" {
						tz = srv.TrustZone
					}
					srcs, sink := registry.ClassifyTool(ev.ToolName, tz)
					meta = toolReplayMeta{
						trustZone: tz,
						sources:   srcs,
						effSink:   sink,
					}
				}

				act := evaluateReplayCall(preset, st, meta.effSink, meta.poisoned)
				switch act {
				case actionAllow:
					impact.Allow++
				case actionRequireApproval:
					impact.RequireApproval++
				case actionDeny:
					impact.Deny++
				}

				// Monotonic lattice join for subsequent calls in the session.
				for _, src := range meta.sources {
					switch src {
					case registry.SourceUntrusted:
						st |= stateTainted
					case registry.SourceSensitive:
						st |= stateSensitive
					}
				}
				if len(ev.MatchedSecretRules) > 0 {
					st |= stateSensitive
				}
			}
		}
		rep.Impacts = append(rep.Impacts, impact)
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("synthesized config failed validation: %w", err)
	}
	rep.Config = cfg
	return rep, nil
}

// FormatYAML marshals the synthesized Config to YAML and verifies round-trip parsing.
func FormatYAML(cfg config.Config) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("encode proposed yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if _, err := config.Parse(out); err != nil {
		return nil, fmt.Errorf("proposed yaml failed round-trip validation: %w", err)
	}
	return out, nil
}

// FormatSummary renders the human-readable CLI summary (warnings + Preset Impact Preview).
func FormatSummary(outPath string, rep *Report) string {
	var b strings.Builder
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "[%-8s] %s#%s: %s\n", w.Severity, w.ServerName, w.ToolName, w.Message)
	}
	if outPath != "" {
		fmt.Fprintf(&b, "Synthesized %s (%d tools pinned via RFC 8785 SHA-256, %d quarantined)\n",
			outPath, rep.PinnedCount, rep.QuarantinedCount)
	} else {
		fmt.Fprintf(&b, "Synthesized candidate policy (%d tools pinned via RFC 8785 SHA-256, %d quarantined)\n",
			rep.PinnedCount, rep.QuarantinedCount)
	}
	fmt.Fprintf(&b, "Preset Impact Preview (replayed %d observed calls across %d sessions):\n",
		rep.ObservedCalls, rep.ObservedSessions)
	for _, imp := range rep.Impacts {
		suffix := ""
		if imp.Preset == config.PresetMedium {
			suffix = "   <-- recommended"
		}
		fmt.Fprintf(&b, "  %-6s : %d ALLOW | %d REQUIRE_APPROVAL | %d DENY%s\n",
			string(imp.Preset), imp.Allow, imp.RequireApproval, imp.Deny, suffix)
	}
	return b.String()
}

// evaluateReplayCall applies Layer 0 hard invariants + IFC-001 v0.2 §4 Preset Matrix.
func evaluateReplayCall(preset config.Preset, st stateMask, sink registry.SinkClass, poisoned bool) evalAction {
	// Layer 0: Day-0 poisoned tool -> unconditional DENY.
	if poisoned {
		return actionDeny
	}
	// Layer 0: Lethal Trifecta (Tainted+Sensitive x {external-egress, destructive}) -> unconditional DENY.
	if st == stateTaintedSensitive && (sink == registry.SinkExternalEgress || sink == registry.SinkDestructive) {
		return actionDeny
	}

	// Layer 1: IFC-001 v0.2 [Preset][State][Sink] Matrix.
	switch preset {
	case config.PresetEasy:
		switch st {
		case stateClean:
			if sink == registry.SinkDestructive {
				return actionRequireApproval
			}
			return actionAllow
		case stateTainted:
			switch sink {
			case registry.SinkExternalEgress:
				return actionRequireApproval
			case registry.SinkDestructive:
				return actionDeny
			default:
				return actionAllow
			}
		case stateSensitive:
			if sink == registry.SinkExternalEgress || sink == registry.SinkDestructive {
				return actionRequireApproval
			}
			return actionAllow
		case stateTaintedSensitive:
			if sink == registry.SinkInternalWrite {
				return actionRequireApproval
			}
			return actionAllow
		}

	case config.PresetMedium:
		switch st {
		case stateClean:
			if sink == registry.SinkDestructive {
				return actionRequireApproval
			}
			return actionAllow
		case stateTainted:
			switch sink {
			case registry.SinkReadOnly:
				return actionAllow
			case registry.SinkInternalWrite:
				return actionRequireApproval
			default:
				return actionDeny
			}
		case stateSensitive:
			if sink == registry.SinkExternalEgress || sink == registry.SinkDestructive {
				return actionRequireApproval
			}
			return actionAllow
		case stateTaintedSensitive:
			if sink == registry.SinkReadOnly {
				return actionAllow
			}
			return actionDeny
		}

	case config.PresetHard:
		switch st {
		case stateClean:
			if sink == registry.SinkExternalEgress || sink == registry.SinkDestructive {
				return actionRequireApproval
			}
			return actionAllow
		case stateTainted:
			if sink == registry.SinkReadOnly {
				return actionAllow
			}
			return actionDeny
		case stateSensitive:
			switch sink {
			case registry.SinkReadOnly:
				return actionAllow
			case registry.SinkInternalWrite:
				return actionRequireApproval
			default:
				return actionDeny
			}
		case stateTaintedSensitive:
			if sink == registry.SinkReadOnly {
				return actionRequireApproval
			}
			return actionDeny
		}
	}

	return actionDeny
}

func cloneBaseConfig(base *config.Config) config.Config {
	if base == nil {
		return config.Default()
	}
	cp := *base
	cp.AllowedOutputDomains = append([]string(nil), base.AllowedOutputDomains...)
	cp.TrustedTargets = append([]string(nil), base.TrustedTargets...)
	cp.Rules = append([]config.CustomRule(nil), base.Rules...)
	if base.Agents != nil {
		cp.Agents = make(map[string]config.AgentScopeConfig, len(base.Agents))
		for k, v := range base.Agents {
			cp.Agents[k] = config.AgentScopeConfig{
				AllowTools:         append([]string(nil), v.AllowTools...),
				DenyTools:          append([]string(nil), v.DenyTools...),
				MaxCallsPerSession: v.MaxCallsPerSession,
				MaxRepeatToolCalls: v.MaxRepeatToolCalls,
			}
		}
	}
	cp.Upstreams.LLM = make(map[string]config.LLMUpstream, len(base.Upstreams.LLM))
	for k, v := range base.Upstreams.LLM {
		cp.Upstreams.LLM[k] = v
	}
	cp.Upstreams.MCP = make(map[string]config.MCPUpstream, len(base.Upstreams.MCP))
	for k, v := range base.Upstreams.MCP {
		srv := v
		if len(v.Pins) > 0 {
			srv.Pins = make(map[string]string, len(v.Pins))
			for pk, pv := range v.Pins {
				srv.Pins[pk] = pv
			}
		}
		if len(v.Aliases) > 0 {
			srv.Aliases = make(map[string]string, len(v.Aliases))
			for ak, av := range v.Aliases {
				srv.Aliases[ak] = av
			}
		}
		cp.Upstreams.MCP[k] = srv
	}
	return cp
}
