// Package propose synthesizes least-privilege taintwall.yaml policies (SHA-256 pins,
// mandatory trust_zone floors, F08 aliases) and Easy/Medium/Hard Preset Impact Previews
// from metadata-only SQLite observe traces.
package propose

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/policy"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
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

// ProposeOptions configures `taintwall propose` synthesis behavior.
type ProposeOptions struct {
	PerAgent            bool
	MinSessionsForGrant int
}

// AgentImpactPreview summarizes Baseline Medium vs. Proposed Per-Agent grants for one agent.
type AgentImpactPreview struct {
	AgentID        string
	Calls          int
	Sessions       int
	BaselineMedium PresetImpact
	ProposedMedium PresetImpact
}

// Report contains the synthesized config, replay impact preview, and security warnings.
type Report struct {
	Config              config.Config
	PinnedCount         int
	QuarantinedCount    int
	ObservedCalls       int
	ObservedSessions    int
	Impacts             []PresetImpact
	AgentImpacts        map[string]AgentImpactPreview
	Warnings            []Warning
	ReviewRequired      map[string]string // "server\x00tool" -> review comment
	AgentReviewComments map[string]string // "agentID\x00grantID" -> review comment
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
	return GenerateWithOptions(ctx, store, baseCfg, ProposeOptions{})
}

// GenerateWithOptions synthesizes a validated enforce-mode config with optional
// per-agent workflow grant synthesis (--per-agent).
func GenerateWithOptions(ctx context.Context, store *audit.Store, baseCfg *config.Config, opts ProposeOptions) (*Report, error) {
	if store == nil {
		return nil, fmt.Errorf("audit store is required")
	}
	if opts.MinSessionsForGrant <= 0 {
		opts.MinSessionsForGrant = 2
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

	rep := &Report{
		ReviewRequired:      make(map[string]string),
		AgentReviewComments: make(map[string]string),
		AgentImpacts:        make(map[string]AgentImpactPreview),
	}

	// Pre-aggregate observe-mode call signals per (server, tool) in one O(E) pass.
	obsByTool := make(map[string]registry.ObserveSignal)
	for _, ev := range events {
		if ev.EventType != "mcp_tools_call" || ev.ServerName == "" || ev.ToolName == "" {
			continue
		}
		k := ev.ServerName + "\x00" + ev.ToolName
		sig := obsByTool[k]
		sig.EgressHosts = append(sig.EgressHosts, ev.EgressHosts...)
		sig.MatchedSecretRules = append(sig.MatchedSecretRules, ev.MatchedSecretRules...)
		sig.ArgKeys = append(sig.ArgKeys, ev.ArgKeys...)
		obsByTool[k] = sig
	}

	type toolReplayMeta struct {
		trustZone config.TrustZone
		sources   []registry.SourceClass
		effSink   registry.SinkClass
		poisoned  bool
	}
	siblingsByServer := make(map[string][]string)
	for _, ot := range tools {
		if ot.ServerName != "" && ot.ToolName != "" {
			siblingsByServer[ot.ServerName] = append(siblingsByServer[ot.ServerName], ot.ToolName)
		}
	}
	siblingIdxByServer := make(map[string]*registry.SiblingIndex, len(siblingsByServer))
	for srvName, names := range siblingsByServer {
		siblingIdxByServer[srvName] = registry.BuildSiblingIndex(names)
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
		scanRes := registry.ScanToolWithIndex(def, siblingIdxByServer[ot.ServerName])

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
		obsSig := obsByTool[ot.ServerName+"\x00"+ot.ToolName]
		inferredSrcs, classifiedSink, conf := registry.ClassifyToolDef(def, srv.TrustZone, obsSig)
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
		// Never keep "trusted" if untrusted/sensitive is also present.
		if _, hasU := srcSet[registry.SourceUntrusted]; hasU {
			delete(srcSet, registry.SourceTrusted)
		}
		if _, hasS := srcSet[registry.SourceSensitive]; hasS {
			delete(srcSet, registry.SourceTrusted)
		}
		mergedSrcs := make([]registry.SourceClass, 0, len(srcSet))
		for s := range srcSet {
			mergedSrcs = append(mergedSrcs, s)
		}
		sort.Slice(mergedSrcs, func(i, j int) bool { return mergedSrcs[i] < mergedSrcs[j] })

		// Emit explicit per-tool sources/sinks into upstreams.mcp.<srv>.tools.<tool>
		// while preserving existing MemoryOp/MemoryNamespace and never downgrading baseCfg.
		if srv.Tools == nil {
			srv.Tools = make(map[string]config.MCPToolConfig)
		}
		prevTCfg := srv.Tools[ot.ToolName]
		finalSink := effSink
		for _, bs := range prevTCfg.Sinks {
			if parsed, pErr := registry.ParseSinkClass(bs); pErr == nil {
				finalSink = registry.MaxSinkClass(finalSink, registry.EffectiveSink(parsed, srv.TrustZone))
			}
		}
		finalSrcSet := make(map[registry.SourceClass]struct{}, len(mergedSrcs)+len(prevTCfg.Sources))
		for _, s := range mergedSrcs {
			finalSrcSet[s] = struct{}{}
		}
		for _, bs := range prevTCfg.Sources {
			switch registry.SourceClass(strings.ToLower(strings.TrimSpace(bs))) {
			case registry.SourceTrusted, registry.SourceUntrusted, registry.SourceSensitive:
				finalSrcSet[registry.SourceClass(strings.ToLower(strings.TrimSpace(bs)))] = struct{}{}
			}
		}
		if _, hasU := finalSrcSet[registry.SourceUntrusted]; hasU {
			delete(finalSrcSet, registry.SourceTrusted)
		}
		if _, hasS := finalSrcSet[registry.SourceSensitive]; hasS {
			delete(finalSrcSet, registry.SourceTrusted)
		}
		finalSrcStrs := make([]string, 0, len(finalSrcSet))
		for s := range finalSrcSet {
			finalSrcStrs = append(finalSrcStrs, string(s))
		}
		sort.Strings(finalSrcStrs)

		isPoisoned := scanRes.Blocked || len(mergedFlags) > 0
		if !isPoisoned && ot.ToolName != "" {
			srv.Tools[ot.ToolName] = config.MCPToolConfig{
				Sources:         finalSrcStrs,
				Sinks:           []string{finalSink.String()},
				MemoryOp:        prevTCfg.MemoryOp,
				MemoryNamespace: prevTCfg.MemoryNamespace,
				MemoryKeyArg:    prevTCfg.MemoryKeyArg,
				MemoryTTL:       prevTCfg.MemoryTTL,
			}
			if conf == registry.ConfidenceLow {
				rep.ReviewRequired[ot.ServerName+"\x00"+ot.ToolName] = "REVIEW_REQUIRED: low-confidence opaque tool — verify sources/sinks"
				rep.Warnings = append(rep.Warnings, Warning{
					Severity:   "WARN",
					ServerName: ot.ServerName,
					ToolName:   ot.ToolName,
					Message:    "low-confidence opaque tool classification — review synthesized sources/sinks",
				})
			}
		}

		toolMetaMap[ot.ServerName+"\x00"+ot.ToolName] = toolReplayMeta{
			trustZone: srv.TrustZone,
			sources:   mergedSrcs,
			effSink:   finalSink,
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
	agentServerSets := make(map[string]map[string]struct{})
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
			if agentServerSets[ev.AgentID] == nil {
				agentServerSets[ev.AgentID] = make(map[string]struct{})
			}
			agentServerSets[ev.AgentID][ev.ServerName] = struct{}{}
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
			if opts.PerAgent && len(agentServerSets[aid]) > 0 {
				srvs := make([]string, 0, len(agentServerSets[aid]))
				for srv := range agentServerSets[aid] {
					srvs = append(srvs, srv)
				}
				sort.Strings(srvs)
				sc.AllowServers = srvs
			}
			cfg.Agents[aid] = sc
		}
	}

	if opts.PerAgent {
		type edgeCand struct {
			agentID    string
			from       []string
			to         string
			effSink    registry.SinkClass
			sessions   map[string]struct{}
			totalCount int
			maxPerSess int
			hosts      map[string]struct{}
		}
		edgeMap := make(map[string]*edgeCand)
		agentSessions := make(map[string]map[string]struct{})
		agentCalls := make(map[string]int)

		lookupToolMeta := func(ev audit.ObservedEvent) toolReplayMeta {
			if m, ok := toolMetaMap[ev.ServerName+"\x00"+ev.ToolName]; ok {
				return m
			}
			tz := config.TrustZoneThirdParty
			if srv, exists := cfg.Upstreams.MCP[ev.ServerName]; exists && srv.TrustZone != "" {
				tz = srv.TrustZone
			}
			srcs, sink := registry.ClassifyTool(ev.ToolName, tz)
			return toolReplayMeta{trustZone: tz, sources: srcs, effSink: sink}
		}

		for _, sid := range sessionOrder {
			evs := sessions[sid]
			if len(evs) == 0 {
				continue
			}
			// Anti-poisoning filter: ignore sessions with Day-0 poisoning, matched secret rules, or unsafe hosts.
			sessionClean := true
			for _, ev := range evs {
				meta := lookupToolMeta(ev)
				if meta.poisoned || len(ev.MatchedSecretRules) > 0 {
					sessionClean = false
					break
				}
				for _, h := range ev.EgressHosts {
					lh := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
					if lh == "" {
						continue
					}
					if _, ipErr := netip.ParseAddr(lh); ipErr == nil ||
						strings.Contains(lh, "xn--") || lh == "localhost" || lh == "metadata" ||
						strings.HasSuffix(lh, ".localhost") || strings.HasSuffix(lh, ".local") ||
						strings.HasSuffix(lh, ".internal") || strings.HasSuffix(lh, ".ngrok.io") ||
						strings.HasSuffix(lh, ".ngrok.app") || strings.HasSuffix(lh, ".ngrok-free.app") ||
						lh == "webhook.site" || lh == "oastify.com" || lh == "pipedream.net" {
						sessionClean = false
						break
					}
				}
				if !sessionClean {
					break
				}
			}

			st := stateClean
			srcSet := make(map[string]struct{})
			edgeCountInSess := make(map[string]int)
			for _, ev := range evs {
				aid := ev.AgentID
				if aid == "" || aid == "default" || aid == "bootstrap" {
					aid = "default"
				}
				if agentSessions[aid] == nil {
					agentSessions[aid] = make(map[string]struct{})
				}
				agentSessions[aid][sid] = struct{}{}
				agentCalls[aid]++

				meta := lookupToolMeta(ev)
				qual := ev.ServerName + "__" + ev.ToolName

				if sessionClean && aid != "default" && st != stateClean &&
					meta.trustZone == config.TrustZoneInternal && !meta.poisoned &&
					(meta.effSink == registry.SinkInternalWrite || meta.effSink == registry.SinkExternalEgress) &&
					len(srcSet) > 0 {
					fromSlice := make([]string, 0, len(srcSet))
					for s := range srcSet {
						fromSlice = append(fromSlice, s)
					}
					sort.Strings(fromSlice)
					edgeKey := aid + "|" + strings.Join(fromSlice, ",") + "->" + qual
					cand, exists := edgeMap[edgeKey]
					if !exists {
						cand = &edgeCand{
							agentID:  aid,
							from:     fromSlice,
							to:       qual,
							effSink:  meta.effSink,
							sessions: make(map[string]struct{}),
							hosts:    make(map[string]struct{}),
						}
						edgeMap[edgeKey] = cand
					}
					cand.sessions[sid] = struct{}{}
					cand.totalCount++
					edgeCountInSess[edgeKey]++
					if edgeCountInSess[edgeKey] > cand.maxPerSess {
						cand.maxPerSess = edgeCountInSess[edgeKey]
					}
					for _, h := range ev.EgressHosts {
						if normH := normalizeSafeProposedDomain(h); normH != "" {
							cand.hosts[normH] = struct{}{}
						}
					}
				}

				isTaintSource := false
				for _, src := range meta.sources {
					switch src {
					case registry.SourceUntrusted:
						st |= stateTainted
						isTaintSource = true
					case registry.SourceSensitive:
						st |= stateSensitive
						isTaintSource = true
					}
				}
				if len(ev.MatchedSecretRules) > 0 {
					st |= stateSensitive
					isTaintSource = true
				}
				if isTaintSource && ev.ServerName != "" && ev.ToolName != "" {
					srcSet[qual] = struct{}{}
				}
			}
		}

		// Assemble sorted FlowGrantConfig slices per agent when distinctSessions >= MinSessionsForGrant.
		edgeKeys := make([]string, 0, len(edgeMap))
		for k := range edgeMap {
			edgeKeys = append(edgeKeys, k)
		}
		sort.Strings(edgeKeys)
		grantIdxByAgent := make(map[string]int)
		for _, ek := range edgeKeys {
			cand := edgeMap[ek]
			if len(cand.sessions) < opts.MinSessionsForGrant {
				rep.Warnings = append(rep.Warnings, Warning{
					Severity:   "WARN",
					ServerName: cand.agentID,
					ToolName:   cand.to,
					Message: fmt.Sprintf("candidate flow %v -> %s seen in %d/%d sessions (below min_sessions threshold; omitted)",
						cand.from, cand.to, len(cand.sessions), opts.MinSessionsForGrant),
				})
				continue
			}
			maxCalls := cand.maxPerSess
			if maxCalls < 1 {
				maxCalls = 1
			}
			if maxCalls > 5 {
				maxCalls = 5
			}
			eff := "allow"
			if cand.effSink == registry.SinkExternalEgress {
				eff = "require_approval"
			}
			var doms []string
			if len(cand.hosts) > 0 {
				doms = make([]string, 0, len(cand.hosts))
				for d := range cand.hosts {
					doms = append(doms, d)
				}
				sort.Strings(doms)
			}
			grantIdxByAgent[cand.agentID]++
			gid := fmt.Sprintf("flow_%d", grantIdxByAgent[cand.agentID])
			grant := config.FlowGrantConfig{
				ID:            gid,
				From:          cand.from,
				To:            []string{cand.to},
				MaxCalls:      maxCalls,
				TargetDomains: doms,
				Effect:        eff,
			}
			sc := cfg.Agents[cand.agentID]
			sc.AllowFlows = append(sc.AllowFlows, grant)
			cfg.Agents[cand.agentID] = sc
			rep.AgentReviewComments[cand.agentID+"\x00"+gid] = fmt.Sprintf(
				"REVIEW_REQUIRED: observed %dx across %d clean sessions (max %d/session)",
				cand.totalCount, len(cand.sessions), cand.maxPerSess)
		}

		// Compute per-agent Before (Baseline Medium) vs After (Proposed Medium) Impact Preview.
		for aid, sessSet := range agentSessions {
			if aid == "default" {
				continue
			}
			sc := cfg.Agents[aid]
			prev := AgentImpactPreview{
				AgentID:        aid,
				Calls:          agentCalls[aid],
				Sessions:       len(sessSet),
				BaselineMedium: PresetImpact{Preset: config.PresetMedium},
				ProposedMedium: PresetImpact{Preset: config.PresetMedium},
			}
			for sid := range sessSet {
				st := stateClean
				srcSet := make(map[string]struct{})
				grantUsed := make(map[string]int)
				for _, ev := range sessions[sid] {
					if ev.AgentID != aid {
						continue
					}
					meta := lookupToolMeta(ev)
					qual := ev.ServerName + "__" + ev.ToolName
					baseAct := evaluateReplayCall(config.PresetMedium, st, meta.effSink, meta.poisoned)
					switch baseAct {
					case actionAllow:
						prev.BaselineMedium.Allow++
					case actionRequireApproval:
						prev.BaselineMedium.RequireApproval++
					default:
						prev.BaselineMedium.Deny++
					}

					propAct := baseAct
					if !meta.poisoned && meta.trustZone == config.TrustZoneInternal && st != stateClean && len(srcSet) > 0 {
						for _, g := range sc.AllowFlows {
							if len(g.To) == 0 || g.To[0] != qual {
								continue
							}
							if g.MaxCalls > 0 && grantUsed[g.ID] >= g.MaxCalls {
								continue
							}
							if len(srcSet) != len(g.From) {
								continue
							}
							allMatch := true
							for _, gf := range g.From {
								if _, ok := srcSet[gf]; !ok {
									allMatch = false
									break
								}
							}
							if !allMatch {
								continue
							}
							if g.Effect == "allow" {
								propAct = actionAllow
							} else {
								propAct = actionRequireApproval
							}
							grantUsed[g.ID]++
							break
						}
					}
					switch propAct {
					case actionAllow:
						prev.ProposedMedium.Allow++
					case actionRequireApproval:
						prev.ProposedMedium.RequireApproval++
					default:
						prev.ProposedMedium.Deny++
					}

					isTaintSource := false
					for _, src := range meta.sources {
						switch src {
						case registry.SourceUntrusted:
							st |= stateTainted
							isTaintSource = true
						case registry.SourceSensitive:
							st |= stateSensitive
							isTaintSource = true
						}
					}
					if len(ev.MatchedSecretRules) > 0 {
						st |= stateSensitive
						isTaintSource = true
					}
					if isTaintSource && ev.ServerName != "" && ev.ToolName != "" {
						srcSet[qual] = struct{}{}
					}
				}
			}
			rep.AgentImpacts[aid] = prev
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
	return FormatYAMLWithReport(&Report{Config: cfg})
}

// FormatYAMLWithReport marshals the synthesized Config to YAML, annotating any
// low-confidence opaque tools with `# REVIEW_REQUIRED: ...` comments, and verifies round-trip parsing.
func FormatYAMLWithReport(rep *Report) ([]byte, error) {
	if rep == nil {
		return nil, fmt.Errorf("report is required")
	}
	var root yaml.Node
	if err := root.Encode(rep.Config); err != nil {
		return nil, fmt.Errorf("encode proposed yaml node: %w", err)
	}
	if len(rep.ReviewRequired) > 0 {
		annotateReviewComments(&root, rep.ReviewRequired)
	}
	if len(rep.AgentReviewComments) > 0 {
		annotateAgentReviewComments(&root, rep.AgentReviewComments)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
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

func annotateReviewComments(root *yaml.Node, review map[string]string) {
	doc := root
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		doc = doc.Content[0]
	}
	upstreams := findYAMLMapValue(doc, "upstreams")
	mcpMap := findYAMLMapValue(upstreams, "mcp")
	if mcpMap == nil || mcpMap.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(mcpMap.Content); i += 2 {
		srvName := mcpMap.Content[i].Value
		toolsMap := findYAMLMapValue(mcpMap.Content[i+1], "tools")
		if toolsMap == nil || toolsMap.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(toolsMap.Content); j += 2 {
			toolKeyNode := toolsMap.Content[j]
			if comment, ok := review[srvName+"\x00"+toolKeyNode.Value]; ok && comment != "" {
				toolKeyNode.LineComment = comment
			}
		}
	}
}

func annotateAgentReviewComments(root *yaml.Node, review map[string]string) {
	doc := root
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		doc = doc.Content[0]
	}
	agentsMap := findYAMLMapValue(doc, "agents")
	if agentsMap == nil || agentsMap.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(agentsMap.Content); i += 2 {
		aid := agentsMap.Content[i].Value
		flowsSeq := findYAMLMapValue(agentsMap.Content[i+1], "allow_flows")
		if flowsSeq == nil || flowsSeq.Kind != yaml.SequenceNode {
			continue
		}
		for _, item := range flowsSeq.Content {
			idNode := findYAMLMapValue(item, "id")
			if idNode == nil {
				continue
			}
			if comment, ok := review[aid+"\x00"+idNode.Value]; ok && comment != "" {
				item.HeadComment = comment
			}
		}
	}
}

func findYAMLMapValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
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
	if len(rep.AgentImpacts) > 0 {
		aids := make([]string, 0, len(rep.AgentImpacts))
		for aid := range rep.AgentImpacts {
			aids = append(aids, aid)
		}
		sort.Strings(aids)
		b.WriteString("Per-Agent Workflow Impact Preview:\n")
		for _, aid := range aids {
			ap := rep.AgentImpacts[aid]
			fmt.Fprintf(&b, "Agent: %s (%d calls across %d sessions)\n", ap.AgentID, ap.Calls, ap.Sessions)
			fmt.Fprintf(&b, "  Baseline medium           : %d ALLOW | %d REQUIRE_APPROVAL | %d DENY\n",
				ap.BaselineMedium.Allow, ap.BaselineMedium.RequireApproval, ap.BaselineMedium.Deny)
			fmt.Fprintf(&b, "  + Proposed workflow grants: %d ALLOW | %d REQUIRE_APPROVAL | %d DENY  <-- recommended\n",
				ap.ProposedMedium.Allow, ap.ProposedMedium.RequireApproval, ap.ProposedMedium.Deny)
		}
		fmt.Fprintf(&b, "Invariant check: 0 C2-secret flows granted | 0 untrusted external-domain flows auto-allowed | %d tools quarantined.\n",
			rep.QuarantinedCount)
	}
	return b.String()
}

// evaluateReplayCall delegates to policy.PresetMatrixAction (single source of truth).
func evaluateReplayCall(preset config.Preset, st stateMask, sink registry.SinkClass, poisoned bool) evalAction {
	if poisoned {
		return actionDeny
	}
	var tState taint.State
	switch st {
	case stateClean:
		tState = taint.StateClean
	case stateSensitive:
		tState = taint.StateSensitive
	case stateTainted:
		tState = taint.StateTainted
	case stateTaintedSensitive:
		tState = taint.StateTaintedSensitive
	default:
		tState = taint.StateTaintedSensitive
	}
	switch policy.PresetMatrixAction(preset, tState, sink) {
	case policy.ActionAllow:
		return actionAllow
	case policy.ActionRequireApproval:
		return actionRequireApproval
	default:
		return actionDeny
	}
}

func cloneBaseConfig(base *config.Config) config.Config {
	if base == nil {
		return config.Default()
	}
	cp := *base
	cp.AllowedOutputDomains = append([]string(nil), base.AllowedOutputDomains...)
	cp.TrustedTargets = append([]string(nil), base.TrustedTargets...)
	cp.Rules = append([]config.CustomRule(nil), base.Rules...)
	if base.Profiles != nil {
		cp.Profiles = make(map[string]config.AgentScopeConfig, len(base.Profiles))
		for k, v := range base.Profiles {
			cp.Profiles[k] = cloneAgentScopeLocal(v)
		}
	}
	if base.Agents != nil {
		cp.Agents = make(map[string]config.AgentScopeConfig, len(base.Agents))
		for k, v := range base.Agents {
			cp.Agents[k] = cloneAgentScopeLocal(v)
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
		if len(v.Tools) > 0 {
			srv.Tools = make(map[string]config.MCPToolConfig, len(v.Tools))
			for tk, tv := range v.Tools {
				srv.Tools[tk] = config.MCPToolConfig{
					Sources:         append([]string(nil), tv.Sources...),
					Sinks:           append([]string(nil), tv.Sinks...),
					MemoryOp:        tv.MemoryOp,
					MemoryNamespace: tv.MemoryNamespace,
					MemoryKeyArg:    tv.MemoryKeyArg,
					MemoryTTL:       tv.MemoryTTL,
				}
			}
		}
		if len(v.Resources) > 0 {
			srv.Resources = make(map[string]config.MCPResourceConfig, len(v.Resources))
			for rk, rv := range v.Resources {
				srv.Resources[rk] = config.MCPResourceConfig{
					Sources: append([]string(nil), rv.Sources...),
				}
			}
		}
		if len(v.Prompts) > 0 {
			srv.Prompts = make(map[string]config.MCPResourceConfig, len(v.Prompts))
			for pk, pv := range v.Prompts {
				srv.Prompts[pk] = config.MCPResourceConfig{
					Sources: append([]string(nil), pv.Sources...),
				}
			}
		}
		cp.Upstreams.MCP[k] = srv
	}
	return cp
}

func cloneStrSliceMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func cloneAgentScopeLocal(v config.AgentScopeConfig) config.AgentScopeConfig {
	out := config.AgentScopeConfig{
		Extends:              v.Extends,
		Mode:                 v.Mode,
		Preset:               v.Preset,
		AllowServers:         append([]string(nil), v.AllowServers...),
		AllowTools:           append([]string(nil), v.AllowTools...),
		DenyTools:            append([]string(nil), v.DenyTools...),
		TrustedTargets:       append([]string(nil), v.TrustedTargets...),
		AllowedOutputDomains: append([]string(nil), v.AllowedOutputDomains...),
		MaxCallsPerSession:   v.MaxCallsPerSession,
		MaxRepeatToolCalls:   v.MaxRepeatToolCalls,
		RequiresPrior:        cloneStrSliceMap(v.RequiresPrior),
		AllowedTransitions:   cloneStrSliceMap(v.AllowedTransitions),
	}
	if v.HITLEnabled != nil {
		b := *v.HITLEnabled
		out.HITLEnabled = &b
	}
	if v.AllowCitedURLs != nil {
		b := *v.AllowCitedURLs
		out.AllowCitedURLs = &b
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
	if v.UntrustedUserInput != nil {
		b := *v.UntrustedUserInput
		out.UntrustedUserInput = &b
	}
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

var blockedProposedHosts = map[string]struct{}{
	"gmail.com": {}, "yahoo.com": {}, "hotmail.com": {}, "outlook.com": {},
	"aol.com": {}, "proton.me": {}, "protonmail.com": {}, "webhook.site": {},
	"pastebin.com": {}, "requestbin.com": {}, "requestbin.net": {}, "oastify.com": {},
	"pipedream.net": {}, "discord.com": {}, "t.me": {},
}

func isUnsafeProposedHost(raw string) bool {
	return normalizeSafeProposedDomain(raw) == ""
}

func normalizeSafeProposedDomain(raw string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if h == "" || len(h) < 4 || !strings.Contains(h, ".") {
		return ""
	}
	if strings.ContainsAny(h, " \t\n\r/*?@") || strings.Contains(h, "xn--") {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	if h == "localhost" || h == "metadata" || h == "metadata.google.internal" ||
		strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".ngrok.io") || strings.HasSuffix(h, ".ngrok.app") || strings.HasSuffix(h, ".ngrok-free.app") {
		return ""
	}
	if _, blocked := blockedProposedHosts[h]; blocked {
		return ""
	}
	return h
}
