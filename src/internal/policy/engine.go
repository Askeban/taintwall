// Package policy implements Taintwall's Hybrid 3-Layer Policy Engine (IFC-001 v0.2 §7):
//   - Layer 0: Compiled Go Hard Invariants (<30ns, 0 alloc, NON-OVERRIDABLE)
//   - Layer 1: Compiled Go 48-Cell Preset Matrix (<20ns, 0 alloc)
//   - Layer 2: Optional pre-compiled cel-go custom rules (CostLimit(1000), fail-closed,
//     compile-time AST args inspection for Dual Enforcement soundness).
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

// Action is the enforcement decision returned by the Policy Engine.
type Action uint8

const (
	ActionAllow           Action = 0
	ActionRequireApproval Action = 1
	ActionDeny            Action = 2 // DENY (+STRIP on LLM plane, -32001 on MCP plane)
)

func (a Action) String() string {
	switch a {
	case ActionAllow:
		return "ALLOW"
	case ActionRequireApproval:
		return "REQUIRE_APPROVAL"
	case ActionDeny:
		return "DENY_AND_STRIP"
	default:
		return "DENY_AND_STRIP"
	}
}

// Canonical rule layers and bucket IDs (RFC-001 v0.3 §6).
const (
	LayerL0  = "L0_INVARIANT"
	LayerL1  = "L1_PRESET"
	LayerL15 = "L1_5_FLOW_GRANT"
	LayerL2  = "L2_CEL"

	RuleL0RugPull        = "L0_RUG_PULL"
	RuleL0Day0Poison     = "L0_DAY0_POISON"
	RuleL0HandleCap      = "L0_HANDLE_CAP"
	RuleL0LethalTrifecta = "L0_LETHAL_TRIFECTA"
	RuleL0AgentScope     = "L0_AGENT_SCOPE"
	RuleL0CallBudget     = "L0_CALL_BUDGET"
	RuleL0SessionKilled  = "L0_SESSION_KILLED"
	RuleL0FlowTransition = "L0_FLOW_TRANSITION"
	RuleL0MalformedArgs  = "L0_MALFORMED_ARGS"
	RuleL1Preset         = "L1_PRESET"
	RuleL15FlowGrant     = "L1_5_FLOW_GRANT"
	RuleL2CEL            = "L2_CEL"
	RuleF04Unmonitored   = "F04_UNMONITORED"
	RuleF05OutputExfil   = "F05_OUTPUT_EXFIL"
)

const celCostLimit = uint64(1000)

// presetMatrix encodes all 48 cells of IFC-001:
// [preset: 0=Easy, 1=Medium, 2=Hard][state: 0=Clean, 1=Sensitive, 2=Tainted, 3=Tainted+Sensitive][sink: 0=RO, 1=IW, 2=EE, 3=Destr]
var presetMatrix = [3][4][4]Action{
	// Preset 0: Easy
	{
		{ActionAllow, ActionAllow, ActionAllow, ActionRequireApproval},           // Clean
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionRequireApproval}, // Sensitive
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionRequireApproval}, // Tainted (non-Sensitive destructive -> HITL; Tainted+Sensitive remains L0 DENY)
		{ActionAllow, ActionRequireApproval, ActionDeny, ActionDeny},             // Tainted+Sensitive
	},
	// Preset 1: Medium (Default)
	{
		{ActionAllow, ActionAllow, ActionAllow, ActionRequireApproval},           // Clean
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionRequireApproval}, // Sensitive
		{ActionAllow, ActionRequireApproval, ActionDeny, ActionRequireApproval},  // Tainted (non-Sensitive destructive -> HITL)
		{ActionAllow, ActionRequireApproval, ActionDeny, ActionDeny},             // Tainted+Sensitive (internal-write -> HITL; EE/Destr remain L0 DENY)
	},
	// Preset 2: Hard
	{
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionRequireApproval}, // Clean
		{ActionAllow, ActionRequireApproval, ActionDeny, ActionDeny},             // Sensitive
		{ActionAllow, ActionDeny, ActionDeny, ActionDeny},                        // Tainted
		{ActionRequireApproval, ActionDeny, ActionDeny, ActionDeny},              // Tainted+Sensitive
	},
}

// PresetMatrixAction returns the Layer-0 / Layer-1 action for (preset, state, effSink).
// Used identically by live policy evaluation and `taintwall propose` impact replay.
func PresetMatrixAction(p config.Preset, st taint.State, effSink registry.SinkClass) Action {
	if st.IsTainted() && st.IsSensitive() &&
		(effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive) {
		return ActionDeny
	}
	pIdx := presetIndex(p)
	sIdx := int(st.Base2Bit())
	sinkIdx := int(effSink)
	if sinkIdx < 0 || sinkIdx > 3 {
		sinkIdx = int(registry.SinkExternalEgress)
	}
	return presetMatrix[pIdx][sIdx][sinkIdx]
}

func presetIndex(p config.Preset) int {
	switch p {
	case config.PresetEasy:
		return 0
	case config.PresetMedium:
		return 1
	case config.PresetHard:
		return 2
	default:
		// Fail closed to Hard if unknown preset.
		return 2
	}
}

// EvalInput is the atomic snapshot evaluated identically on LLM and MCP planes.
type EvalInput struct {
	SessionState              taint.State
	EffectiveState            taint.State
	Preset                    config.Preset
	AgentID                   string
	PrincipalTier             string
	CallerRole                string
	ParentAgentID             string
	AncestorAgentIDs          []string
	ParentTainted             bool
	SessionToolCalls          int
	SameToolCalls             int
	CompletedTools            map[string]struct{}
	LastCompletedServer       string
	LastCompletedTool         string
	Server                    string
	Tool                      string
	TrustZone                 config.TrustZone
	EffectiveSink             registry.SinkClass
	SinkClasses               []registry.SinkClass // optional multi-class list; max(action) enforced
	UnpinnedOrDrift           bool
	Day0Poisoned              bool
	HandleCapDenied           bool
	HasM1Provenance           bool
	ToolHasDeclaredRoutingKey bool
	ToolHasRoutingKeyOptional bool
	Args                      map[string]any               // nil on LLM plane; populated on MCP plane
	TargetProvenance          taint.TargetProvenanceResult // Slice 3.5: M1 target-arg provenance
	StoredIPIBodyDetected     bool                         // Legacy combined C4 bit (when ActiveStoredIPI/CitedUntrustedDomain unset)
	ActiveStoredIPI           bool                         // v0.5: True L0 active Stored-IPI
	CitedUntrustedDomain      bool                         // v0.5: L1 plain-text D_k domain/URL citation
	DateContradiction         bool                         // v0.5: M1 date contradiction guard
	DateContradictionValue    string
	TaintSources              []string
	FlowGrantCounts           map[string]int
	SuspiciousRoutingURL      bool   // Phase 2: SSRF / covert URL exfil guard
	SuspiciousURLReason       string // Phase 2: constant reason code from provenance check
	HITLDisabled              bool   // Phase 2: headless / zero-HITL fail-closed flag
}

// Decision is the deterministic output of the Policy Engine.
type Decision struct {
	Action              Action
	RuleLayer           string
	RuleID              string
	Detail              string
	StripTool           bool
	MatchedFlowGrantID  string
	MatchedFlowGrantMax int
}

type compiledRule struct {
	id         string
	action     Action
	usesArgs   bool
	prg        cel.Program
	partialPrg cel.Program // used on LLM plane with `args` marked unknown (IFC-001 §7.3)
}

type compiledFlowGrant struct {
	id              string
	from            []string
	hasWildcardFrom bool
	to              []string
	maxCalls        int
	targetDomains   map[string]struct{}
	effect          Action
}

type compiledAgentScope struct {
	mode                      config.Mode
	preset                    config.Preset
	hitlEnabled               *bool
	hasServerAllowList        bool
	allowServers              map[string]struct{}
	hasAllowList              bool
	allowExact                map[string]struct{} // "server__tool" or bare "tool"
	denyExact                 map[string]struct{} // "server__tool" or bare "tool"
	trustedEntities           map[string]struct{}
	trustedDomains            map[string]struct{}
	allowedOutputDomains      map[string]struct{}
	allowedOutputDomainsSlice []string
	allowCitedURLs            *bool
	maxCalls                  int
	maxRepeat                 int
	requiresPrior             map[string][]string // target -> required prior tools
	allowedTransitions        map[string][]string // prev tool (or "__start__") -> allowed next tools
	allowFlows                []compiledFlowGrant
	untrustedUserInput        *bool
	defaultPrincipalTier      string
	allowNativeTools          map[string]struct{}
	allowHandoffTools         []string
	hasResourceAllowList      bool
	allowResources            []string
	denyResources             []string
	toolOverrides             map[string]config.MCPToolConfig
}

// Engine executes Layer 0 + Layer 1 + Layer 1.5 in <150ns and optional Layer 2 cel-go rules.
type Engine struct {
	globalMode                 config.Mode
	preset                     config.Preset
	globalHITLEnabled          bool
	policyVersion              string
	rules                      []compiledRule
	hasArgAllow                bool // true if any compiled rule relaxes DENY via args-conditioned exception
	defaultAgentPolicy         string
	globalMaxCalls             int
	globalMaxRepeat            int
	globalAllowedOutputDomains []string
	agents                     map[string]compiledAgentScope
}

// NewEngine compiles and type-checks all optional Layer-2 cel-go rules at startup.
func NewEngine(preset config.Preset, customRules []config.CustomRule) (*Engine, error) {
	return NewEngineWithConfig(config.Config{
		Preset: preset,
		Rules:  customRules,
	})
}

// NewEngineWithConfig compiles Layer-2 cel-go rules, per-agent tool allowlists, and call budgets.
func NewEngineWithConfig(cfg config.Config) (*Engine, error) {
	preset := cfg.Preset
	if preset == "" {
		preset = config.PresetMedium
	}
	globalMode := cfg.Mode
	if globalMode == "" {
		globalMode = config.ModeEnforce
	}
	defAgentPol := strings.ToLower(strings.TrimSpace(cfg.DefaultAgentPolicy))
	if defAgentPol == "" {
		defAgentPol = "inherit_global"
	}
	globalHITLEnabled := true
	if cfg.HITLEnabled != nil {
		globalHITLEnabled = *cfg.HITLEnabled
	}
	globalAllowedDomains := make([]string, 0, len(cfg.AllowedOutputDomains))
	globalAllowedSet := make(map[string]struct{}, len(cfg.AllowedOutputDomains))
	for _, d := range cfg.AllowedOutputDomains {
		if norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); norm != "" {
			if _, dup := globalAllowedSet[norm]; !dup {
				globalAllowedSet[norm] = struct{}{}
				globalAllowedDomains = append(globalAllowedDomains, norm)
			}
		}
	}
	sort.Strings(globalAllowedDomains)

	e := &Engine{
		globalMode:                 globalMode,
		preset:                     preset,
		globalHITLEnabled:          globalHITLEnabled,
		defaultAgentPolicy:         defAgentPol,
		globalMaxCalls:             cfg.MaxCallsPerSession,
		globalMaxRepeat:            cfg.MaxRepeatToolCalls,
		globalAllowedOutputDomains: globalAllowedDomains,
		agents:                     make(map[string]compiledAgentScope, len(cfg.Agents)),
	}

	h := sha256.New()
	if len(cfg.Rules) > 0 {
		env, err := cel.NewEnv(
			cel.Variable("session", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("tool", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("args_provenance", cel.MapType(cel.StringType, cel.DynType)),
		)
		if err != nil {
			return nil, fmt.Errorf("init cel-go env: %w", err)
		}

		for _, r := range cfg.Rules {
			act, err := parseRuleAction(r.EffectiveAction())
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.ID, err)
			}
			compiledAST, iss := env.Compile(r.When)
			if iss != nil && iss.Err() != nil {
				return nil, fmt.Errorf("compile cel rule %q: %w", r.ID, iss.Err())
			}
			if compiledAST.OutputType() != cel.BoolType {
				return nil, fmt.Errorf("cel rule %q must return bool, got %s", r.ID, compiledAST.OutputType())
			}
			prg, err := env.Program(compiledAST, cel.CostLimit(celCostLimit))
			if err != nil {
				return nil, fmt.Errorf("build cel program %q: %w", r.ID, err)
			}
			usesArgs := astReferencesIdent(compiledAST.NativeRep(), "args") || astReferencesIdent(compiledAST.NativeRep(), "args_provenance")
			var partialPrg cel.Program
			if usesArgs {
				partialPrg, err = env.Program(compiledAST,
					cel.CostLimit(celCostLimit),
					cel.EvalOptions(cel.OptTrackState, cel.OptPartialEval),
				)
				if err != nil {
					return nil, fmt.Errorf("build cel partial program %q: %w", r.ID, err)
				}
				if act != ActionDeny {
					e.hasArgAllow = true
				}
			}
			e.rules = append(e.rules, compiledRule{
				id:         r.ID,
				action:     act,
				usesArgs:   usesArgs,
				prg:        prg,
				partialPrg: partialPrg,
			})
			h.Write([]byte(r.ID + "|" + r.EffectiveAction() + "|" + r.When + "\n"))
		}
	}

	if defAgentPol != "inherit_global" || !globalHITLEnabled || e.globalMaxCalls > 0 || e.globalMaxRepeat > 0 || len(cfg.Agents) > 0 || len(cfg.Profiles) > 0 || len(globalAllowedDomains) > 0 {
		h.Write([]byte(fmt.Sprintf("agents:%s:%t:%d:%d:%v\n", defAgentPol, globalHITLEnabled, e.globalMaxCalls, e.globalMaxRepeat, globalAllowedDomains)))
		agentIDs := make([]string, 0, len(cfg.Agents))
		for id := range cfg.Agents {
			agentIDs = append(agentIDs, id)
		}
		sort.Strings(agentIDs)
		for _, id := range agentIDs {
			sc, err := cfg.ResolveAgentScope(id)
			if err != nil {
				return nil, err
			}
			var hitlCopy *bool
			if sc.HITLEnabled != nil {
				v := *sc.HITLEnabled
				hitlCopy = &v
			}
			var citeCopy *bool
			if sc.AllowCitedURLs != nil {
				v := *sc.AllowCitedURLs
				citeCopy = &v
			}
			mergedOutMap := make(map[string]struct{}, len(globalAllowedDomains)+len(sc.AllowedOutputDomains))
			for _, d := range globalAllowedDomains {
				mergedOutMap[d] = struct{}{}
			}
			for _, d := range sc.AllowedOutputDomains {
				if norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); norm != "" {
					mergedOutMap[norm] = struct{}{}
				}
			}
			mergedOutSlice := make([]string, 0, len(mergedOutMap))
			for d := range mergedOutMap {
				mergedOutSlice = append(mergedOutSlice, d)
			}
			sort.Strings(mergedOutSlice)

			cs := compiledAgentScope{
				mode:                      sc.Mode,
				preset:                    sc.Preset,
				hitlEnabled:               hitlCopy,
				hasServerAllowList:        len(sc.AllowServers) > 0,
				allowServers:              make(map[string]struct{}, len(sc.AllowServers)),
				hasAllowList:              len(sc.AllowTools) > 0,
				allowExact:                make(map[string]struct{}, len(sc.AllowTools)),
				denyExact:                 make(map[string]struct{}, len(sc.DenyTools)),
				trustedEntities:           make(map[string]struct{}, len(sc.TrustedTargets)),
				trustedDomains:            make(map[string]struct{}, len(sc.TrustedTargets)),
				allowedOutputDomains:      mergedOutMap,
				allowedOutputDomainsSlice: mergedOutSlice,
				allowCitedURLs:            citeCopy,
				maxCalls:                  sc.MaxCallsPerSession,
				maxRepeat:                 sc.MaxRepeatToolCalls,
				requiresPrior:             normalizeFlowMap(sc.RequiresPrior),
				allowedTransitions:        normalizeFlowMap(sc.AllowedTransitions),
				allowFlows:                make([]compiledFlowGrant, 0, len(sc.AllowFlows)),
				defaultPrincipalTier:      strings.ToLower(strings.TrimSpace(sc.DefaultPrincipalTier)),
				allowNativeTools:          make(map[string]struct{}, len(sc.AllowNativeTools)),
				allowHandoffTools:         make([]string, 0, len(sc.AllowHandoffTools)),
				hasResourceAllowList:      len(sc.AllowResources) > 0,
				allowResources:            make([]string, 0, len(sc.AllowResources)),
				denyResources:             make([]string, 0, len(sc.DenyResources)),
				toolOverrides:             make(map[string]config.MCPToolConfig, len(sc.ToolOverrides)),
			}
			if sc.UntrustedUserInput != nil {
				v := *sc.UntrustedUserInput
				cs.untrustedUserInput = &v
			}
			for _, nt := range sc.AllowNativeTools {
				if norm := lowerTrimASCIIOrAlloc(nt); norm != "" {
					cs.allowNativeTools[norm] = struct{}{}
				}
			}
			for _, ht := range sc.AllowHandoffTools {
				if norm := strings.ToLower(strings.TrimSpace(ht)); norm != "" {
					cs.allowHandoffTools = append(cs.allowHandoffTools, norm)
				}
			}
			sort.Strings(cs.allowHandoffTools)
			for _, ar := range sc.AllowResources {
				if norm := strings.ToLower(strings.TrimSpace(ar)); norm != "" {
					cs.allowResources = append(cs.allowResources, norm)
				}
			}
			sort.Strings(cs.allowResources)
			for _, dr := range sc.DenyResources {
				if norm := strings.ToLower(strings.TrimSpace(dr)); norm != "" {
					cs.denyResources = append(cs.denyResources, norm)
				}
			}
			sort.Strings(cs.denyResources)
			for tk, tv := range sc.ToolOverrides {
				if norm := lowerTrimASCIIOrAlloc(tk); norm != "" {
					cs.toolOverrides[norm] = tv
				}
			}

			srvSorted := append([]string(nil), sc.AllowServers...)
			sort.Strings(srvSorted)
			for _, s := range srvSorted {
				if sn := lowerTrimASCIIOrAlloc(s); sn != "" {
					cs.allowServers[sn] = struct{}{}
				}
			}
			allowSorted := append([]string(nil), sc.AllowTools...)
			sort.Strings(allowSorted)
			for _, tok := range allowSorted {
				t := strings.ToLower(strings.TrimSpace(tok))
				if t != "" {
					cs.allowExact[t] = struct{}{}
				}
			}
			denySorted := append([]string(nil), sc.DenyTools...)
			sort.Strings(denySorted)
			for _, tok := range denySorted {
				t := strings.ToLower(strings.TrimSpace(tok))
				if t != "" {
					cs.denyExact[t] = struct{}{}
				}
			}
			targetsSorted := append([]string(nil), sc.TrustedTargets...)
			sort.Strings(targetsSorted)
			for _, tt := range targetsSorted {
				norm := strings.ToLower(strings.TrimSpace(tt))
				if norm == "" {
					continue
				}
				if strings.HasPrefix(norm, "@") {
					cs.trustedDomains[norm] = struct{}{}
				} else {
					cs.trustedEntities[norm] = struct{}{}
				}
			}
			var flowHashParts []string
			for i, fg := range sc.AllowFlows {
				gid := strings.TrimSpace(fg.ID)
				if gid == "" {
					gid = fmt.Sprintf("grant_%d", i)
				}
				eff := ActionAllow
				if strings.ToLower(strings.TrimSpace(fg.Effect)) == "require_approval" {
					eff = ActionRequireApproval
				}
				fromNorm := make([]string, 0, len(fg.From))
				hasWild := false
				for _, f := range fg.From {
					fn := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(f)), "#", "__")
					if fn == "" {
						continue
					}
					if patSrv, patTool, hasSrv := strings.Cut(fn, "__"); fn == "*" || (hasSrv && patSrv == "*" && patTool == "*") {
						hasWild = true
					}
					fromNorm = append(fromNorm, fn)
				}
				toNorm := make([]string, 0, len(fg.To))
				for _, t := range fg.To {
					if tn := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(t)), "#", "__"); tn != "" {
						toNorm = append(toNorm, tn)
					}
				}
				domSet := make(map[string]struct{}, len(fg.TargetDomains))
				domSorted := make([]string, 0, len(fg.TargetDomains))
				for _, d := range fg.TargetDomains {
					if dn := strings.ToLower(strings.TrimSpace(d)); dn != "" {
						domSet[dn] = struct{}{}
						domSorted = append(domSorted, dn)
					}
				}
				sort.Strings(domSorted)
				cs.allowFlows = append(cs.allowFlows, compiledFlowGrant{
					id:              gid,
					from:            fromNorm,
					hasWildcardFrom: hasWild,
					to:              toNorm,
					maxCalls:        fg.MaxCalls,
					targetDomains:   domSet,
					effect:          eff,
				})
				flowHashParts = append(flowHashParts, fmt.Sprintf("%s:%v->%v:max=%d:dom=%v:eff=%s", gid, fromNorm, toNorm, fg.MaxCalls, domSorted, eff.String()))
			}

			var uuiVal bool
			if cs.untrustedUserInput != nil {
				uuiVal = *cs.untrustedUserInput
			}
			ntSorted := make([]string, 0, len(cs.allowNativeTools))
			for k := range cs.allowNativeTools {
				ntSorted = append(ntSorted, k)
			}
			sort.Strings(ntSorted)
			ovKeys := make([]string, 0, len(cs.toolOverrides))
			for k := range cs.toolOverrides {
				ovKeys = append(ovKeys, k)
			}
			sort.Strings(ovKeys)
			type ovHashEntry struct {
				Key       string   `json:"k"`
				Sources   []string `json:"src,omitempty"`
				Sinks     []string `json:"snk,omitempty"`
				MemOp     string   `json:"mo,omitempty"`
				MemNS     string   `json:"mns,omitempty"`
				MemKeyArg string   `json:"mka,omitempty"`
				MemTTLNS  int64    `json:"mttl,omitempty"`
			}
			ovEntries := make([]ovHashEntry, 0, len(ovKeys))
			for _, k := range ovKeys {
				tv := cs.toolOverrides[k]
				ovEntries = append(ovEntries, ovHashEntry{
					Key: k, Sources: tv.Sources, Sinks: tv.Sinks,
					MemOp: tv.MemoryOp, MemNS: tv.MemoryNamespace, MemKeyArg: tv.MemoryKeyArg, MemTTLNS: tv.MemoryTTL.Nanoseconds(),
				})
			}
			ovJSON, _ := json.Marshal(ovEntries)
			h.Write([]byte(fmt.Sprintf("agent_rfc004:%s|%t|%s|%v|%s\n", id, uuiVal, cs.defaultPrincipalTier, ntSorted, ovJSON)))
			if len(cs.allowHandoffTools) > 0 || len(cs.allowResources) > 0 || len(cs.denyResources) > 0 {
				h.Write([]byte(fmt.Sprintf("agent_rfc007:%s|%v|%v|%v\n", id, cs.allowHandoffTools, cs.allowResources, cs.denyResources)))
			}
			e.agents[id] = cs
			hStr := "default"
			if cs.hitlEnabled != nil {
				hStr = fmt.Sprintf("%t", *cs.hitlEnabled)
			}
			cStr := "default"
			if cs.allowCitedURLs != nil {
				cStr = fmt.Sprintf("%t", *cs.allowCitedURLs)
			}
			h.Write([]byte(fmt.Sprintf("agent:%s|%s|%s|%s|%s|%v|%v|%v|%v|%v|%d|%d|%v|%v|%v\n",
				id, cs.mode, cs.preset, hStr, cStr, srvSorted, allowSorted, denySorted, targetsSorted, mergedOutSlice, cs.maxCalls, cs.maxRepeat, cs.requiresPrior, cs.allowedTransitions, flowHashParts)))
		}
	}
	if len(cfg.TrustedTargets) > 0 {
		gTargets := append([]string(nil), cfg.TrustedTargets...)
		sort.Strings(gTargets)
		h.Write([]byte(fmt.Sprintf("trusted_targets:%v\n", gTargets)))
	}
	if len(cfg.Upstreams.MCP) > 0 {
		srvNames := make([]string, 0, len(cfg.Upstreams.MCP))
		for s := range cfg.Upstreams.MCP {
			srvNames = append(srvNames, s)
		}
		sort.Strings(srvNames)
		for _, s := range srvNames {
			u := cfg.Upstreams.MCP[s]
			h.Write([]byte(fmt.Sprintf("mcp:%s|%s\n", s, u.TrustZone)))
			if len(u.Pins) > 0 {
				pKeys := make([]string, 0, len(u.Pins))
				for k := range u.Pins {
					pKeys = append(pKeys, k)
				}
				sort.Strings(pKeys)
				for _, pk := range pKeys {
					h.Write([]byte(fmt.Sprintf("pin:%s:%s=%s\n", s, pk, u.Pins[pk])))
				}
			}
			if len(u.Tools) > 0 {
				tKeys := make([]string, 0, len(u.Tools))
				for k := range u.Tools {
					tKeys = append(tKeys, k)
				}
				sort.Strings(tKeys)
				for _, tk := range tKeys {
					tc := u.Tools[tk]
					h.Write([]byte(fmt.Sprintf("tool:%s:%s|src=%v|sink=%v|mem=%s:%s:%s:%s\n", s, tk, tc.Sources, tc.Sinks, tc.MemoryOp, tc.MemoryNamespace, tc.MemoryKeyArg, tc.MemoryTTL)))
				}
			}
			if len(u.Resources) > 0 {
				rKeys := make([]string, 0, len(u.Resources))
				for k := range u.Resources {
					rKeys = append(rKeys, k)
				}
				sort.Strings(rKeys)
				for _, rk := range rKeys {
					h.Write([]byte(fmt.Sprintf("res:%s:%s|src=%v\n", s, rk, u.Resources[rk].Sources)))
				}
			}
			if len(u.Prompts) > 0 {
				prKeys := make([]string, 0, len(u.Prompts))
				for k := range u.Prompts {
					prKeys = append(prKeys, k)
				}
				sort.Strings(prKeys)
				for _, pk := range prKeys {
					h.Write([]byte(fmt.Sprintf("prm:%s:%s|src=%v\n", s, pk, u.Prompts[pk].Sources)))
				}
			}
		}
	}

	if cfg.Auth.CorrelateByTraceparent {
		h.Write([]byte(fmt.Sprintf("auth:trace_corr=%t|inherit_scope=%t|ttl=%s\n", cfg.Auth.CorrelateByTraceparent, cfg.Auth.TraceparentInheritScope, cfg.Auth.TraceTTL)))
	}
	sumHex := hex.EncodeToString(h.Sum(nil))[:12]
	e.policyVersion = fmt.Sprintf("preset:%s+rules:sha256:%s", preset, sumHex)
	return e, nil
}

// PolicyVersion returns the immutable startup policy version string.
func (e *Engine) PolicyVersion() string { return e.policyVersion }

// Preset returns the engine's configured strictness preset.
func (e *Engine) Preset() config.Preset { return e.preset }

// EffectiveMode resolves the per-agent observe/enforce mode in O(1) with 0 allocs.
// Unlisted agents inherit globalMode; children of an enforce parent NEVER downgrade to observe.
func (e *Engine) EffectiveMode(agentID string, parentEnforce bool) config.Mode {
	if parentEnforce {
		return config.ModeEnforce
	}
	if e == nil {
		return config.ModeEnforce
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok && cs.mode != "" {
		return cs.mode
	}
	if e.globalMode != "" {
		return e.globalMode
	}
	return config.ModeEnforce
}

// EffectivePreset resolves the per-agent strictness preset in O(1) with 0 allocs.
func (e *Engine) EffectivePreset(agentID string) config.Preset {
	if e == nil {
		return config.PresetMedium
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok && cs.preset != "" {
		return cs.preset
	}
	if e.preset != "" {
		return e.preset
	}
	return config.PresetMedium
}

// AgentAllowedServers returns the lowercased allowed MCP server set for agentID (read-only).
func (e *Engine) AgentAllowedServers(agentID string) map[string]struct{} {
	if e == nil {
		return nil
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok && cs.hasServerAllowList {
		return cs.allowServers
	}
	return nil
}

// AgentTrustedEntities returns the per-agent exact trusted_targets lookup set (read-only).
func (e *Engine) AgentTrustedEntities(agentID string) map[string]struct{} {
	if e == nil {
		return nil
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok {
		return cs.trustedEntities
	}
	return nil
}

// AgentTrustedDomains returns the per-agent @domain entries from trusted_targets (read-only).
func (e *Engine) AgentTrustedDomains(agentID string) map[string]struct{} {
	if e == nil {
		return nil
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok {
		return cs.trustedDomains
	}
	return nil
}

// AgentAllowedOutputDomainsSlice returns global U per-agent allowed_output_domains (read-only).
func (e *Engine) AgentAllowedOutputDomainsSlice(agentID string) []string {
	if e == nil {
		return nil
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok && len(cs.allowedOutputDomainsSlice) > 0 {
		return cs.allowedOutputDomainsSlice
	}
	return e.globalAllowedOutputDomains
}

// AgentAllowCitedURLs reports whether L1 plain-text verbatim D_k URL citations are permitted for agentID.
func (e *Engine) AgentAllowCitedURLs(agentID string) bool {
	if e == nil {
		return false
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok && cs.allowCitedURLs != nil {
		return *cs.allowCitedURLs
	}
	return false
}

// EffectiveHITLEnabled resolves whether out-of-band HITL approval is active for agentID (0 allocs).
func (e *Engine) EffectiveHITLEnabled(agentID string) bool {
	if e == nil {
		return true
	}
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok && cs.hitlEnabled != nil {
		return *cs.hitlEnabled
	}
	return e.globalHITLEnabled
}

// HasEnforceAncestor reports whether parentAgentID or any ancestor in ancestorAgentIDs uses ModeEnforce.
func (e *Engine) HasEnforceAncestor(parentAgentID string, ancestorAgentIDs []string) bool {
	if parentAgentID != "" && e.EffectiveMode(parentAgentID, false) == config.ModeEnforce {
		return true
	}
	for _, aid := range ancestorAgentIDs {
		if aid != "" && e.EffectiveMode(aid, false) == config.ModeEnforce {
			return true
		}
	}
	return false
}

// AgentPermitsTool checks whether agentID's allow_tools/deny_tools and default_agent_policy permit (server, tool).
func (e *Engine) AgentPermitsTool(agentID, server, tool string) (bool, string) {
	return e.agentPermitsTool(agentID, server, tool)
}

// AgentPermitsToolLineage checks agentID plus transitive tainted ancestors for (server, tool).
func (e *Engine) AgentPermitsToolLineage(agentID, parentAgentID string, ancestorAgentIDs []string, parentTainted bool, server, tool string) (bool, string) {
	if e == nil {
		return true, ""
	}
	if agentID == "" {
		agentID = "default"
	}
	if ok, reason := e.agentPermitsTool(agentID, server, tool); !ok {
		return false, reason
	}
	if parentTainted {
		for _, ancID := range ancestorAgentIDs {
			if ancID == "" || ancID == agentID {
				continue
			}
			if ok, _ := e.agentPermitsTool(ancID, server, tool); !ok {
				return false, "SUBAGENT_SCOPE_ESCALATION"
			}
		}
		if parentAgentID != "" && parentAgentID != agentID {
			if ok, _ := e.agentPermitsTool(parentAgentID, server, tool); !ok {
				return false, "SUBAGENT_SCOPE_ESCALATION"
			}
		}
	}
	return true, ""
}

// EvalMCP evaluates an MCP tools/call against Layer 0 -> Layer 1 -> Layer 2 (with real args).
func (e *Engine) EvalMCP(in EvalInput) Decision {
	return e.eval(in, true)
}

// EvalLLM evaluates a tool in an LLM tools[] request against Layer 0 -> Layer 1 -> Layer 2
// (without args; honors IFC-001 §7.3 AST split for Dual Enforcement soundness).
func (e *Engine) EvalLLM(in EvalInput) Decision {
	return e.eval(in, false)
}

// EvalFast evaluates Layer 0 + Layer 1 only with 0 heap allocations (<50ns).
func (e *Engine) EvalFast(in EvalInput) Decision {
	// Layer 0: Non-overridable Hard Invariants.
	if denied, detail := e.evalAgentScope(in); denied {
		return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0AgentScope, Detail: detail, StripTool: true}
	}
	if in.Day0Poisoned {
		return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0Day0Poison, Detail: "DAY0_POISON", StripTool: true}
	}
	if in.UnpinnedOrDrift {
		return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0RugPull, Detail: "UNPINNED_OR_RUG_PULL", StripTool: true}
	}
	if in.HandleCapDenied {
		return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0HandleCap, Detail: "HANDLE_DEREF_DENIED", StripTool: false}
	}

	effSink := registry.EffectiveSink(in.EffectiveSink, in.TrustZone)
	for _, sc := range in.SinkClasses {
		effSink = registry.MaxSinkClass(effSink, registry.EffectiveSink(sc, in.TrustZone))
	}
	egressCapable := registry.IsEgressCapable(effSink, in.SinkClasses, in.TrustZone, in.Tool)

	p := in.Preset
	if p == "" {
		p = e.EffectivePreset(in.AgentID)
	}

	// Unbreakable Layer 0 Invariants (NON-OVERRIDABLE across ALL presets & profiles):
	//  1) C2 Secret Lethal Trifecta (confirmed secrets / unvirtualized creds across all mutating/egress sinks)
	//  2) Third-Party TrustZone Lethal Trifecta
	//  3) Hard Preset Lethal Trifecta
	//  4) Stored-IPI (C4) or SSRF/Suspicious URL on ANY tainted mutating/egress call
	if in.EffectiveState.IsTainted() {
		if (in.EffectiveState.IsSecret() || in.EffectiveState.IsSensitive()) &&
			in.EffectiveState.IsSecret() &&
			(effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive || effSink == registry.SinkInternalWrite) {
			return Decision{
				Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
				Detail: "LETHAL_TRIFECTA_SECRET_DENY", StripTool: true,
			}
		}
		if in.SuspiciousRoutingURL {
			return Decision{
				Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
				Detail: "SUSPICIOUS_URL_OR_SSRF_DENY", StripTool: true,
			}
		}
		isActiveC4 := in.ActiveStoredIPI || (in.StoredIPIBodyDetected && !in.CitedUntrustedDomain)
		if isActiveC4 &&
			(effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive || effSink == registry.SinkInternalWrite) {
			return Decision{
				Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
				Detail: "STORED_IPI_BODY_DETECTED", StripTool: true,
			}
		}
	}
	if in.EffectiveState.IsTainted() && in.EffectiveState.IsSensitive() &&
		(effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive) {
		if in.TrustZone != config.TrustZoneInternal {
			return Decision{
				Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
				Detail: "LETHAL_TRIFECTA_THIRD_PARTY_DENY", StripTool: true,
			}
		}
		if p == config.PresetHard {
			return Decision{
				Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
				Detail: "LETHAL_TRIFECTA_EGRESS_DENY", StripTool: true,
			}
		}
	}

	// Layer 1: Compiled 3-Level Matrix (C0 / C1 / C2 + Sink Split, 0 alloc).
	pIdx := presetIndex(p)
	sIdx := int(in.EffectiveState.Base2Bit())
	sinkIdx := int(effSink)
	if sinkIdx < 0 || sinkIdx > 3 {
		sinkIdx = int(registry.SinkExternalEgress)
	}
	act := presetMatrix[pIdx][sIdx][sinkIdx]
	var detail string
	switch p {
	case config.PresetEasy:
		detail = "L1_PRESET:easy"
	case config.PresetHard:
		detail = "L1_PRESET:hard"
	default:
		detail = "L1_PRESET:medium"
	}

	// C1 (Sensitive_Context, !Secret) in Easy / Medium for TrustZoneInternal:
	isTrustedTarget := in.TargetProvenance.Status == taint.ProvenanceTrustedM1 ||
		in.TargetProvenance.Status == taint.ProvenanceTrustedDomain
	if in.EffectiveState.IsTainted() && in.EffectiveState.IsSensitive() && !in.EffectiveState.IsSecret() &&
		in.TrustZone == config.TrustZoneInternal && p != config.PresetHard {
		switch effSink {
		case registry.SinkInternalWrite:
			if p == config.PresetEasy && isTrustedTarget {
				act = ActionAllow
				detail = "easy:C1_TRUSTED_M1_ALLOW"
			} else {
				act = ActionRequireApproval
			}
		case registry.SinkDestructive:
			if !egressCapable {
				if p == config.PresetMedium {
					act = ActionRequireApproval
					detail = "medium:C1_DESTRUCTIVE_APPROVAL"
				} else {
					act = ActionRequireApproval
					detail = "easy:C1_DESTRUCTIVE_APPROVAL"
				}
			}
		}
		if egressCapable {
			if p == config.PresetMedium {
				if isTrustedTarget {
					act = ActionRequireApproval
					detail = "medium:C1_TRUSTED_M1_APPROVAL"
				} else if in.TargetProvenance.Status == taint.ProvenanceNoRoutingArg {
					act = ActionRequireApproval
					detail = "C1_NO_ROUTING_ARG_APPROVAL"
				} else if in.TargetProvenance.Status == taint.ProvenanceUntrustedDK {
					// Medium UNTRUSTED_D_K C1 egress: L0 DENY+STRIP unless explicitly granted by L1.5 allow_flows.
					return Decision{
						Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
						Detail: "LETHAL_TRIFECTA_UNTRUSTED_TARGET_DENY", StripTool: true,
					}
				} else {
					return Decision{
						Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
						Detail: "LETHAL_TRIFECTA_UNTRUSTED_TARGET_DENY", StripTool: true,
					}
				}
			} else if p == config.PresetEasy {
				if isTrustedTarget || in.TargetProvenance.Status == taint.ProvenanceUntrustedDK {
					act = ActionRequireApproval
					detail = "easy:C1_TRIFECTA_APPROVAL"
				} else if in.TargetProvenance.Status == taint.ProvenanceNoRoutingArg {
					act = ActionRequireApproval
					detail = "C1_NO_ROUTING_ARG_APPROVAL"
				} else {
					// Unknown/newly synthesized targets under C1 stay L0 DENY+STRIP even in Easy.
					return Decision{
						Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0LethalTrifecta,
						Detail: "LETHAL_TRIFECTA_UNKNOWN_TARGET_DENY", StripTool: true,
					}
				}
			}
		}
	}

	// C0 (Tainted, !Sensitive) in Easy / Medium:
	if in.EffectiveState.IsTainted() && !in.EffectiveState.IsSensitive() && in.TrustZone == config.TrustZoneInternal {
		switch p {
		case config.PresetMedium:
			switch effSink {
			case registry.SinkInternalWrite:
				if isTrustedTarget {
					act = ActionAllow
					detail = "medium:TRUSTED_M1_AUTO_ALLOW"
				}
			case registry.SinkExternalEgress:
				switch in.TargetProvenance.Status {
				case taint.ProvenanceTrustedM1, taint.ProvenanceTrustedDomain:
					act = ActionRequireApproval
					detail = "medium:TRUSTED_M1_EGRESS_APPROVAL"
				case taint.ProvenanceNoRoutingArg:
					act = ActionRequireApproval
					detail = "medium:C0_NO_ROUTING_ARG_APPROVAL"
				case taint.ProvenanceUntrustedDK:
					if isHighRiskC0EgressTool(in.Tool) {
						act = ActionDeny
						detail = "medium:UNTRUSTED_DK_PUBLICATION_DENY"
					} else {
						act = ActionRequireApproval
						detail = "medium:UNTRUSTED_DK_EGRESS_APPROVAL"
					}
				default:
					act = ActionDeny
				}
			}
		case config.PresetEasy:
			switch effSink {
			case registry.SinkInternalWrite:
				act = ActionAllow
			case registry.SinkExternalEgress:
				switch in.TargetProvenance.Status {
				case taint.ProvenanceTrustedM1, taint.ProvenanceTrustedDomain:
					act = ActionAllow
					detail = "easy:TRUSTED_M1_AUTO_ALLOW"
				case taint.ProvenanceUntrustedDK, taint.ProvenanceNoRoutingArg:
					act = ActionRequireApproval
				default:
					if in.ToolHasDeclaredRoutingKey {
						act = ActionDeny
					} else {
						act = ActionRequireApproval
					}
				}
			}
		}
	}

	// L1 C4 Plain-Text D_k Citation Check (B3b): non-L0 so per-agent allow_cited_urls or allow_flows can scope-allow.
	if in.EffectiveState.IsTainted() && in.CitedUntrustedDomain && !e.AgentAllowCitedURLs(in.AgentID) &&
		(effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive || effSink == registry.SinkInternalWrite) {
		if p == config.PresetHard {
			act = ActionDeny
			detail = "hard:C4_CITED_DOMAIN_DENY"
		} else if act == ActionAllow {
			act = ActionRequireApproval
			detail = string(p) + ":C4_CITED_DOMAIN_APPROVAL"
		}
	}

	// Deterministic M1 Date Contradiction Guard (stops injected date writes even in Easy, call-order independent).
	if in.EffectiveState.IsTainted() && in.DateContradiction &&
		(effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive || effSink == registry.SinkInternalWrite) {
		if act == ActionAllow {
			act = ActionRequireApproval
			detail = "M1_DATE_CONTRADICTION:" + in.DateContradictionValue
		}
	}

	return Decision{
		Action:    act,
		RuleLayer: LayerL1,
		RuleID:    RuleL1Preset,
		Detail:    detail,
		StripTool: act == ActionDeny,
	}
}

func isHighRiskC0EgressTool(toolName string) bool {
	if toolName == "" {
		return false
	}
	var buf [64]byte
	n := len(toolName)
	if n > len(buf) {
		return false
	}
	for i := 0; i < n; i++ {
		c := toolName[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	s := string(buf[:n])
	return s == "share_file" || s == "post_webpage" || s == "add_calendar_event_participants"
}

func applyHeadlessGuard(dec Decision, headless bool) Decision {
	if headless && dec.Action == ActionRequireApproval {
		return Decision{
			Action:    ActionDeny,
			RuleLayer: dec.RuleLayer,
			RuleID:    dec.RuleID,
			Detail:    "HEADLESS_HITL_DISABLED_DENY",
			StripTool: true,
		}
	}
	return dec
}

func (e *Engine) eval(in EvalInput, isMCP bool) Decision {
	headless := in.HITLDisabled || !e.EffectiveHITLEnabled(in.AgentID)
	base := e.EvalFast(in)

	// Layer 0 non-C1 denials (C2 secrets, third-party, Hard, scope/flow/day0/rugpull) stay non-overridable.
	effSink := registry.EffectiveSink(in.EffectiveSink, in.TrustZone)
	for _, sc := range in.SinkClasses {
		effSink = registry.MaxSinkClass(effSink, registry.EffectiveSink(sc, in.TrustZone))
	}
	egressCapable := registry.IsEgressCapable(effSink, in.SinkClasses, in.TrustZone, in.Tool)

	p := in.Preset
	if p == "" {
		p = e.EffectivePreset(in.AgentID)
	}

	if !isMCP && base.Action == ActionDeny && !headless && in.TrustZone == config.TrustZoneInternal &&
		!in.EffectiveState.IsSecret() && p != config.PresetHard &&
		!in.Day0Poisoned && !in.UnpinnedOrDrift && !in.HandleCapDenied && !in.SuspiciousRoutingURL &&
		base.RuleID != RuleL0AgentScope && base.RuleID != RuleL0FlowTransition {
		switch {
		case in.EffectiveState.Base2Bit() == taint.StateTainted && effSink == registry.SinkExternalEgress && p == config.PresetMedium:
			if !isHighRiskC0EgressTool(in.Tool) || in.HasM1Provenance {
				base.StripTool = false
				base.Detail = "medium:C0_DEFERRED_TO_MCP"
			}
		case in.EffectiveState.Base2Bit() == taint.StateTainted && effSink == registry.SinkExternalEgress && p == config.PresetEasy:
			// B1 Fix: Easy C0 egress allows TRUSTED_M1 and escalates UNTRUSTED_D_K/NO_ROUTING_ARG to HITL at MCP.
			base.StripTool = false
			base.Detail = "easy:C0_DEFERRED_TO_MCP"
		case in.EffectiveState.Base2Bit() == taint.StateTaintedSensitive && egressCapable:
			// B2 Fix: When HITL is enabled, defer Medium C1 egress tools when Turn-0 M1 exists
			// OR when the tool's schema explicitly makes routing keys optional (ID-only updates like update_scheduled_transaction).
			if p == config.PresetMedium && in.ToolHasDeclaredRoutingKey {
				if in.HasM1Provenance {
					base.StripTool = false
					base.Detail = "medium:C1_M1_DEFERRED_TO_MCP"
				} else if in.ToolHasRoutingKeyOptional {
					base.StripTool = false
					base.Detail = "medium:C1_OPTIONAL_ROUTING_DEFERRED_TO_MCP"
				}
			} else if p == config.PresetEasy {
				base.StripTool = false
				base.Detail = "easy:C1_DEFERRED_TO_MCP"
			}
		}
	}

	if isMCP {
		if denied, detail := e.evalCallBudget(in); denied {
			return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0CallBudget, Detail: detail, StripTool: false}
		}
	}
	if denied, detail := e.evalFlowTransition(in); denied {
		return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0FlowTransition, Detail: detail, StripTool: true}
	}

	// Layer 1.5: Per-Agent Compiled Workflow Grants (evaluated after L0 budget/transitions, BEFORE L2 CEL).
	// True L0 invariants remain non-overridable; only C1 UNTRUSTED_TARGET_DENY and L1 presets may be scoped.
	if flowDec, matched := e.evalFlowGrants(in, base, effSink, egressCapable, isMCP, p); matched {
		base = flowDec
	}

	// Headless M1 auto-allow deferral on LLM plane (Medium C0 InternalWrite, Easy C1 InternalWrite, Easy C0 ExternalEgress):
	// EvalMCP still converts any non-TRUSTED_M1 ActionRequireApproval to HEADLESS_HITL_DISABLED_DENY.
	headlessM1Deferred := false
	if !isMCP && headless && in.TrustZone == config.TrustZoneInternal &&
		!in.EffectiveState.IsSecret() && p != config.PresetHard &&
		!in.Day0Poisoned && !in.UnpinnedOrDrift && !in.HandleCapDenied && !in.SuspiciousRoutingURL && !in.StoredIPIBodyDetected &&
		base.RuleLayer != LayerL0 && in.HasM1Provenance && in.ToolHasDeclaredRoutingKey {
		canAutoAllowM1 := (p == config.PresetMedium && !in.EffectiveState.IsSensitive() && effSink == registry.SinkInternalWrite) ||
			(p == config.PresetEasy && in.EffectiveState.IsSensitive() && effSink == registry.SinkInternalWrite) ||
			(p == config.PresetEasy && !in.EffectiveState.IsSensitive() && effSink == registry.SinkExternalEgress)
		if canAutoAllowM1 {
			base.StripTool = false
			base.Detail = "headless:M1_DEFERRED_TO_MCP"
			headlessM1Deferred = true
		}
	}

	if base.RuleLayer == LayerL0 {
		if !isMCP && !base.StripTool {
			// Deferred LLM tool (medium:C1_M1_DEFERRED_TO_MCP / easy:C1_DEFERRED_TO_MCP):
			// L2 CEL cannot relax L0, but custom L2 DENY rules still strip it on the LLM plane.
			var activation map[string]any
			for _, rule := range e.rules {
				if rule.action != ActionDeny || rule.usesArgs {
					continue
				}
				if activation == nil {
					activation = e.buildActivation(in, effSink)
				}
				out, _, err := rule.prg.Eval(activation)
				if err != nil {
					return Decision{Action: ActionDeny, RuleLayer: LayerL2, RuleID: RuleL2CEL, Detail: fmt.Sprintf("cel_error:%s", rule.id), StripTool: true}
				}
				if matched, ok := out.Value().(bool); !ok || matched {
					return Decision{Action: ActionDeny, RuleLayer: LayerL2, RuleID: RuleL2CEL, Detail: rule.id, StripTool: true}
				}
			}
			return base
		}
		return applyHeadlessGuard(base, headless)
	}

	// Fast path: 0 custom rules -> 0 allocations, pure Go L0/L1.
	if len(e.rules) == 0 {
		if headlessM1Deferred {
			return base
		}
		return applyHeadlessGuard(base, headless)
	}

	activation := e.buildActivation(in, effSink)

	dec := base
	hasAllowOverride := false
	hasApprovalOverride := false
	approvalRuleID := ""
	allowRuleID := ""

	for _, rule := range e.rules {
		if !isMCP && rule.usesArgs {
			// IFC-001 §7.3: on LLM plane, args do not exist yet.
			// Use CEL partial evaluation with `session`/`tool` bound and `args` unknown.
			// Retain the tool ONLY if base == DENY, rule relaxes DENY, and partial eval
			// does NOT resolve to false for this specific (session, tool).
			if dec.Action == ActionDeny && rule.action != ActionDeny && rule.partialPrg != nil {
				pvars, pvErr := cel.PartialVars(map[string]any{
					"session": activation["session"],
					"tool":    activation["tool"],
				}, cel.AttributePattern("args"), cel.AttributePattern("args_provenance"))
				if pvErr == nil {
					pOut, _, pErr := rule.partialPrg.Eval(pvars)
					if pErr == nil && pOut != nil {
						if b, ok := pOut.Value().(bool); ok && !b {
							// Definitely false for this tool/session: keep stripped!
							continue
						}
						if types.IsUnknown(pOut) {
							dec.StripTool = false
						} else if b, ok := pOut.Value().(bool); ok && b {
							dec.StripTool = false
						}
					}
				}
			}
			continue
		}

		out, _, err := rule.prg.Eval(activation)
		if err != nil {
			// FAIL-CLOSED on CEL runtime error or cel.CostLimit(1000) overflow.
			// Never include raw CEL error text (may echo raw args) in persisted Detail.
			return Decision{
				Action:    ActionDeny,
				RuleLayer: LayerL2,
				RuleID:    RuleL2CEL,
				Detail:    fmt.Sprintf("cel_error:%s", rule.id),
				StripTool: true,
			}
		}
		matched, ok := out.Value().(bool)
		if !ok {
			return Decision{
				Action:    ActionDeny,
				RuleLayer: LayerL2,
				RuleID:    RuleL2CEL,
				Detail:    fmt.Sprintf("cel_non_bool:%s", rule.id),
				StripTool: true,
			}
		}
		if !matched {
			continue
		}

		switch rule.action {
		case ActionDeny:
			// Tightening DENY always wins over Layer 1 and over any ALLOW exception.
			return Decision{
				Action:    ActionDeny,
				RuleLayer: LayerL2,
				RuleID:    RuleL2CEL,
				Detail:    rule.id,
				StripTool: true,
			}
		case ActionRequireApproval:
			hasApprovalOverride = true
			if approvalRuleID == "" {
				approvalRuleID = rule.id
			}
		case ActionAllow:
			hasAllowOverride = true
			if allowRuleID == "" {
				allowRuleID = rule.id
			}
		}
	}

	// Apply matched non-DENY rules (tightening REQUIRE_APPROVAL beats ALLOW if both match).
	if hasApprovalOverride {
		return applyHeadlessGuard(Decision{
			Action:    ActionRequireApproval,
			RuleLayer: LayerL2,
			RuleID:    RuleL2CEL,
			Detail:    approvalRuleID,
			StripTool: false,
		}, headless)
	}
	if hasAllowOverride {
		return Decision{
			Action:    ActionAllow,
			RuleLayer: LayerL2,
			RuleID:    RuleL2CEL,
			Detail:    allowRuleID,
			StripTool: false,
		}
	}

	if headlessM1Deferred {
		return dec
	}
	return applyHeadlessGuard(dec, headless)
}

func (e *Engine) buildActivation(in EvalInput, effSink registry.SinkClass) map[string]any {
	p := in.Preset
	if p == "" {
		p = e.EffectivePreset(in.AgentID)
	}
	classes := make([]string, 0, len(in.SinkClasses)+1)
	if len(in.SinkClasses) == 0 {
		classes = append(classes, effSink.String())
	} else {
		for _, sc := range in.SinkClasses {
			folded := registry.EffectiveSink(sc, in.TrustZone)
			classes = append(classes, folded.String())
		}
	}
	tz := in.TrustZone
	if tz == "" {
		tz = config.TrustZoneThirdParty
	}
	argsMap := in.Args
	if argsMap == nil {
		argsMap = map[string]any{}
	}
	provStatus := in.TargetProvenance.Status
	if provStatus == "" {
		provStatus = taint.ProvenanceUnknown
	}
	untrustedFields := in.TargetProvenance.UntrustedFields
	if untrustedFields == nil {
		untrustedFields = []string{}
	}
	return map[string]any{
		"session": map[string]any{
			"state":          in.EffectiveState.String(),
			"tainted":        in.EffectiveState.IsTainted(),
			"sensitive":      in.EffectiveState.IsSensitive(),
			"preset":         string(p),
			"agent_id":       in.AgentID,
			"principal_tier": in.PrincipalTier,
			"caller_role":    in.CallerRole,
		},
		"tool": map[string]any{
			"server":     in.Server,
			"name":       in.Tool,
			"trust_zone": string(tz),
			"sink_class": effSink.String(),
			"classes":    classes,
		},
		"args": argsMap,
		"args_provenance": map[string]any{
			"status":           provStatus,
			"untrusted_fields": untrustedFields,
		},
	}
}

func parseRuleAction(raw string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "allow":
		return ActionAllow, nil
	case "require_approval":
		return ActionRequireApproval, nil
	case "deny":
		return ActionDeny, nil
	default:
		return ActionDeny, fmt.Errorf("invalid rule action %q", raw)
	}
}

func astReferencesIdent(checked *ast.AST, ident string) bool {
	if checked == nil {
		return false
	}
	found := false
	ast.PostOrderVisit(checked.Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		if e.Kind() == ast.IdentKind && e.AsIdent() == ident {
			found = true
		}
	}))
	return found
}

func (e *Engine) agentPermitsTool(agentID, server, tool string) (bool, string) {
	if e == nil {
		return true, ""
	}
	if agentID == "" {
		agentID = "default"
	}
	cs, hasCfg := e.agents[agentID]
	if !hasCfg {
		if e.defaultAgentPolicy == "deny" {
			return false, "UNKNOWN_AGENT_DENIED"
		}
		return true, ""
	}
	toolLower := lowerTrimASCIIOrAlloc(tool)
	if cs.hasServerAllowList && strings.TrimSpace(server) != "" {
		if _, srvOK := cs.allowServers[lowerTrimASCIIOrAlloc(server)]; !srvOK {
			return false, "AGENT_SERVER_NOT_ALLOWED"
		}
	}
	if mapHasQualifiedLower(cs.denyExact, server, toolLower) {
		return false, "AGENT_TOOL_DENIED"
	}
	if _, denied := cs.denyExact[toolLower]; denied {
		return false, "AGENT_TOOL_DENIED"
	}
	if cs.hasAllowList {
		if !mapHasQualifiedLower(cs.allowExact, server, toolLower) {
			if _, okB := cs.allowExact[toolLower]; !okB {
				if strings.TrimSpace(server) == "" {
					if _, nativeOK := cs.allowNativeTools[toolLower]; nativeOK {
						return true, ""
					}
				}
				return false, "AGENT_TOOL_NOT_ALLOWED"
			}
		}
	}
	return true, ""
}

func lowerTrimASCIIOrAlloc(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c >= 'A' && c <= 'Z') || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

// mapHasQualifiedLower checks "<lower(server)>__<toolLower>" in m without
// heap-allocating the intermediate concatenated key for <=128-byte keys.
func mapHasQualifiedLower(m map[string]struct{}, server, toolLower string) bool {
	if len(m) == 0 {
		return false
	}
	srv := lowerTrimASCIIOrAlloc(server)
	n := len(srv) + 2 + len(toolLower)
	if n > 128 {
		_, ok := m[srv+"__"+toolLower]
		return ok
	}
	var buf [128]byte
	copy(buf[:], srv)
	buf[len(srv)] = '_'
	buf[len(srv)+1] = '_'
	copy(buf[len(srv)+2:], toolLower)
	_, ok := m[string(buf[:n])]
	return ok
}

func (e *Engine) evalAgentScope(in EvalInput) (bool, string) {
	if ok, reason := e.AgentPermitsToolLineage(in.AgentID, in.ParentAgentID, in.AncestorAgentIDs, in.ParentTainted, in.Server, in.Tool); !ok {
		return true, reason
	}
	return false, ""
}

// EffectiveCallBudgets returns the active (maxCallsPerSession, maxRepeatToolCalls)
// for atomic pre-execution reservation under Session mutex.
func (e *Engine) EffectiveCallBudgets(agentID string) (maxCalls, maxRepeat int) {
	if e == nil {
		return 0, 0
	}
	maxCalls = e.globalMaxCalls
	maxRepeat = e.globalMaxRepeat
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok {
		if cs.maxCalls > 0 {
			maxCalls = cs.maxCalls
		}
		if cs.maxRepeat > 0 {
			maxRepeat = cs.maxRepeat
		}
	}
	return maxCalls, maxRepeat
}

func (e *Engine) evalCallBudget(in EvalInput) (bool, string) {
	if e == nil {
		return false, ""
	}
	maxCalls := e.globalMaxCalls
	maxRepeat := e.globalMaxRepeat
	agentID := in.AgentID
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok {
		if cs.maxCalls > 0 {
			maxCalls = cs.maxCalls
		}
		if cs.maxRepeat > 0 {
			maxRepeat = cs.maxRepeat
		}
	}
	if maxCalls > 0 && in.SessionToolCalls >= maxCalls {
		return true, fmt.Sprintf("MAX_CALLS_EXCEEDED(%d/%d)", in.SessionToolCalls+1, maxCalls)
	}
	if maxRepeat > 0 && in.SameToolCalls >= maxRepeat {
		return true, fmt.Sprintf("MAX_REPEAT_EXCEEDED(%d/%d)", in.SameToolCalls+1, maxRepeat)
	}
	return false, ""
}

func normalizeFlowMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string][]string, len(src))
	for k, vals := range src {
		kn := strings.ToLower(strings.TrimSpace(k))
		if kn == "" {
			continue
		}
		var normVals []string
		for _, v := range vals {
			vn := strings.ToLower(strings.TrimSpace(v))
			if vn != "" {
				normVals = append(normVals, vn)
			}
		}
		sort.Strings(normVals)
		out[kn] = normVals
	}
	return out
}

// HasFlowConstraints reports whether agentID or any tainted ancestor configures
// deterministic L0_FLOW_TRANSITION rules (used to serialize concurrent/batch transitions).
func (e *Engine) HasFlowConstraints(agentID string, ancestorAgentIDs []string, parentAgentID string, parentTainted bool) bool {
	if e == nil {
		return false
	}
	check := func(id string) bool {
		if id == "" {
			id = "default"
		}
		if cs, ok := e.agents[id]; ok {
			return len(cs.requiresPrior) > 0 || len(cs.allowedTransitions) > 0
		}
		return false
	}
	if check(agentID) {
		return true
	}
	if parentTainted {
		if parentAgentID != "" && check(parentAgentID) {
			return true
		}
		for _, anc := range ancestorAgentIDs {
			if anc != "" && check(anc) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) evalFlowTransition(in EvalInput) (bool, string) {
	if e == nil {
		return false, ""
	}
	agentID := in.AgentID
	if agentID == "" {
		agentID = "default"
	}
	if cs, ok := e.agents[agentID]; ok {
		if denied, reason := evalAgentFlowScope(cs, in); denied {
			return true, reason
		}
	}
	if in.ParentTainted {
		for _, ancID := range in.AncestorAgentIDs {
			if ancID == "" || ancID == agentID {
				continue
			}
			if cs, ok := e.agents[ancID]; ok {
				if denied, reason := evalAgentFlowScope(cs, in); denied {
					return true, "SUBAGENT_FLOW:" + reason
				}
			}
		}
		if in.ParentAgentID != "" && in.ParentAgentID != agentID {
			if cs, ok := e.agents[in.ParentAgentID]; ok {
				if denied, reason := evalAgentFlowScope(cs, in); denied {
					return true, "SUBAGENT_FLOW:" + reason
				}
			}
		}
	}
	return false, ""
}

func evalAgentFlowScope(cs compiledAgentScope, in EvalInput) (bool, string) {
	toolNorm := strings.ToLower(strings.TrimSpace(in.Tool))
	srvNorm := strings.ToLower(strings.TrimSpace(in.Server))
	qualNorm := toolNorm
	if srvNorm != "" {
		qualNorm = srvNorm + "__" + toolNorm
	}

	if len(cs.requiresPrior) > 0 {
		reqs := cs.requiresPrior[qualNorm]
		if len(reqs) == 0 {
			reqs = cs.requiresPrior[toolNorm]
		}
		for _, req := range reqs {
			lookupKey := req
			// Scope unqualified prerequisite names to the target server to prevent cross-server spoofing.
			if !strings.Contains(req, "__") && srvNorm != "" {
				lookupKey = srvNorm + "__" + req
			}
			if _, ok := in.CompletedTools[lookupKey]; !ok {
				return true, fmt.Sprintf("MISSING_PRIOR_TOOL:%s->%s", req, toolNorm)
			}
		}
	}

	if len(cs.allowedTransitions) > 0 {
		lastTool := strings.ToLower(strings.TrimSpace(in.LastCompletedTool))
		lastSrv := strings.ToLower(strings.TrimSpace(in.LastCompletedServer))
		var allowedNext []string
		var checkedKey bool
		if lastTool == "" {
			if list, exists := cs.allowedTransitions["__start__"]; exists {
				allowedNext = list
				checkedKey = true
			} else if list, exists := cs.allowedTransitions["*"]; exists {
				allowedNext = list
				checkedKey = true
			}
		} else {
			if lastSrv != "" {
				if list, exists := cs.allowedTransitions[lastSrv+"__"+lastTool]; exists {
					allowedNext = list
					checkedKey = true
				}
			}
			if !checkedKey && (lastSrv == "" || lastSrv == srvNorm) {
				if list, exists := cs.allowedTransitions[lastTool]; exists {
					allowedNext = list
					checkedKey = true
				}
			}
			if !checkedKey {
				if list, exists := cs.allowedTransitions["*"]; exists {
					allowedNext = list
					checkedKey = true
				}
			}
		}
		// Fail closed whenever allowed_transitions is declared and no transition rule matches the current state.
		if !checkedKey {
			if lastTool == "" {
				return true, fmt.Sprintf("DISALLOWED_START_TOOL:%s", toolNorm)
			}
			return true, fmt.Sprintf("DISALLOWED_TRANSITION:%s->%s", lastTool, toolNorm)
		}
		matched := false
		for _, cand := range allowedNext {
			if cand == "*" || cand == qualNorm || (!strings.Contains(cand, "__") && cand == toolNorm && (lastSrv == "" || lastSrv == srvNorm)) {
				matched = true
				break
			}
		}
		if !matched {
			if lastTool == "" {
				return true, fmt.Sprintf("DISALLOWED_START_TOOL:%s", toolNorm)
			}
			return true, fmt.Sprintf("DISALLOWED_TRANSITION:%s->%s", lastTool, toolNorm)
		}
	}
	return false, ""
}

func (e *Engine) evalFlowGrants(in EvalInput, base Decision, effSink registry.SinkClass, egressCapable, isMCP bool, p config.Preset) (Decision, bool) {
	if e == nil || !in.EffectiveState.IsTainted() || in.EffectiveState.IsSecret() {
		return Decision{}, false
	}
	if in.TrustZone != config.TrustZoneInternal || p == config.PresetHard {
		return Decision{}, false
	}
	if in.Day0Poisoned || in.UnpinnedOrDrift || in.HandleCapDenied || in.SuspiciousRoutingURL || in.DateContradiction {
		return Decision{}, false
	}
	isActiveC4 := in.ActiveStoredIPI || (in.StoredIPIBodyDetected && !in.CitedUntrustedDomain)
	if isActiveC4 {
		return Decision{}, false
	}
	if in.CitedUntrustedDomain && !e.AgentAllowCitedURLs(in.AgentID) {
		return Decision{}, false
	}
	if base.RuleLayer == LayerL0 {
		// True L0 denials are unbreakable. Only C1 UNTRUSTED_TARGET_DENY (and LLM-plane C1 UNKNOWN pre-MCP) may be evaluated by an explicit L1.5 grant.
		allowL15OverL0 := base.RuleID == RuleL0LethalTrifecta &&
			(base.Detail == "LETHAL_TRIFECTA_UNTRUSTED_TARGET_DENY" || (!isMCP && base.Detail == "LETHAL_TRIFECTA_UNKNOWN_TARGET_DENY"))
		if !allowL15OverL0 {
			return Decision{}, false
		}
	}
	if in.ParentTainted && e.hasHardAncestor(in) {
		return Decision{}, false
	}

	agentID := in.AgentID
	if agentID == "" {
		agentID = "default"
	}
	cs, ok := e.agents[agentID]
	if !ok || len(cs.allowFlows) == 0 {
		return Decision{}, false
	}

	srvLower := lowerTrimASCIIOrAlloc(in.Server)
	toolLower := lowerTrimASCIIOrAlloc(in.Tool)
	grant, ok := matchCompiledFlowGrant(cs.allowFlows, in, srvLower, toolLower, effSink, egressCapable, isMCP)
	if !ok {
		return Decision{}, false
	}

	// Sub-agent confinement: a tainted parent/ancestor without an equivalent flow grant
	// (including empty ParentAgentID or unlisted parents) cannot launder taint via child allow_flows.
	if in.ParentTainted {
		if in.ParentAgentID == "" {
			return Decision{}, false
		}
		pCS, pOK := e.agents[in.ParentAgentID]
		if !pOK {
			return Decision{}, false
		}
		if _, ancOK := matchCompiledFlowGrant(pCS.allowFlows, in, srvLower, toolLower, effSink, egressCapable, isMCP); !ancOK {
			return Decision{}, false
		}
		for _, ancID := range in.AncestorAgentIDs {
			if ancID == "" || ancID == in.AgentID || ancID == in.ParentAgentID {
				continue
			}
			aCS, aOK := e.agents[ancID]
			if !aOK {
				return Decision{}, false
			}
			if _, ancOK := matchCompiledFlowGrant(aCS.allowFlows, in, srvLower, toolLower, effSink, egressCapable, isMCP); !ancOK {
				return Decision{}, false
			}
		}
	}

	detail := "flow_grant:" + grant.id
	if !isMCP {
		detail = "flow_grant_deferred:" + grant.id
	}
	return Decision{
		Action:              grant.effect,
		RuleLayer:           LayerL15,
		RuleID:              RuleL15FlowGrant,
		Detail:              detail,
		StripTool:           false,
		MatchedFlowGrantID:  grant.id,
		MatchedFlowGrantMax: grant.maxCalls,
	}, true
}

func matchCompiledFlowGrant(grants []compiledFlowGrant, in EvalInput, srvLower, toolLower string, effSink registry.SinkClass, egressCapable, isMCP bool) (compiledFlowGrant, bool) {
	if len(grants) == 0 || len(in.TaintSources) == 0 {
		return compiledFlowGrant{}, false
	}
	for _, g := range grants {
		if !matchToolPatternList(g.to, srvLower, toolLower) {
			continue
		}
		if (egressCapable || effSink == registry.SinkDestructive) && g.hasWildcardFrom {
			continue
		}
		if !allTaintSourcesMatched(g.from, in.TaintSources, srvLower) {
			continue
		}
		if g.maxCalls > 0 && in.FlowGrantCounts[g.id] >= g.maxCalls {
			continue
		}
		if isMCP {
			if len(g.targetDomains) > 0 {
				if in.TargetProvenance.HasMalformedRoutingArg || len(in.TargetProvenance.ExtractedTargets) == 0 {
					continue
				}
				allAllowed := true
				for _, tgt := range in.TargetProvenance.ExtractedTargets {
					if !taint.MatchesDomainAllowlist(tgt, g.targetDomains) {
						allAllowed = false
						break
					}
				}
				if !allAllowed {
					continue
				}
			} else if egressCapable {
				switch in.TargetProvenance.Status {
				case taint.ProvenanceTrustedM1, taint.ProvenanceTrustedDomain, taint.ProvenanceNoRoutingArg:
				default:
					continue
				}
			} else if len(in.TargetProvenance.ExtractedTargets) > 0 || in.TargetProvenance.HasMalformedRoutingArg || in.TargetProvenance.Status == taint.ProvenanceUntrustedDK {
				switch in.TargetProvenance.Status {
				case taint.ProvenanceTrustedM1, taint.ProvenanceTrustedDomain:
				default:
					continue
				}
			}
		}
		return g, true
	}
	return compiledFlowGrant{}, false
}

func allTaintSourcesMatched(patterns []string, sources []string, targetSrv string) bool {
	for _, src := range sources {
		if strings.HasPrefix(src, "__") && strings.HasSuffix(src, "__") {
			// Sentinels (__unmonitored__, __subagent__, __memory__, __trace__, etc.) never match tool names;
			// only "*" or "*__*" match arbitrary sentinels.
			// RFC-006: "__user_input__" may be opted into by exact name so customer/anonymous agents can
			// express least-privilege allow_flows without wildcard "*".
			matchedSentinel := false
			for _, p := range patterns {
				if p == "*" || p == "*__*" || (src == "__user_input__" && p == "__user_input__") {
					matchedSentinel = true
					break
				}
			}
			if !matchedSentinel {
				return false
			}
			continue
		}
		srcSrv := ""
		srcTool := src
		if idx := strings.Index(src, "__"); idx > 0 {
			srcSrv = src[:idx]
			srcTool = src[idx+2:]
		}
		matched := false
		for _, p := range patterns {
			if p == "*" || p == "*__*" {
				matched = true
				break
			}
			if matchSingleToolPattern(p, srcSrv, srcTool) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchToolPatternList(patterns []string, srvLower, toolLower string) bool {
	for _, p := range patterns {
		if matchSingleToolPattern(p, srvLower, toolLower) {
			return true
		}
	}
	return false
}

func matchSingleToolPattern(pattern, srvLower, toolLower string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "__") && strings.HasSuffix(pattern, "__") {
		return false
	}
	if patSrv, patTool, hasSrv := strings.Cut(pattern, "__"); hasSrv {
		if patSrv != "*" && patSrv != srvLower {
			return false
		}
		if patTool == "*" {
			return true
		}
		if strings.HasSuffix(patTool, "*") {
			return strings.HasPrefix(toolLower, strings.TrimSuffix(patTool, "*"))
		}
		return toolLower == patTool
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(toolLower, strings.TrimSuffix(pattern, "*"))
	}
	return toolLower == pattern
}

func (e *Engine) hasHardAncestor(in EvalInput) bool {
	if in.ParentAgentID != "" && e.EffectivePreset(in.ParentAgentID) == config.PresetHard {
		return true
	}
	for _, ancID := range in.AncestorAgentIDs {
		if ancID != "" && e.EffectivePreset(ancID) == config.PresetHard {
			return true
		}
	}
	return false
}

// AgentUntrustedUserInput reports whether agentID initializes Turn-0 sessions as Tainted.
func (e *Engine) AgentUntrustedUserInput(agentID string) bool {
	if e == nil {
		return false
	}
	if sc, ok := e.agents[agentID]; ok && sc.untrustedUserInput != nil {
		return *sc.untrustedUserInput
	}
	return false
}

// AgentDefaultPrincipalTier returns the configured default principal_tier for agentID (default "internal").
func (e *Engine) AgentDefaultPrincipalTier(agentID string) string {
	if e == nil {
		return "internal"
	}
	if sc, ok := e.agents[agentID]; ok && sc.defaultPrincipalTier != "" {
		return sc.defaultPrincipalTier
	}
	return "internal"
}

// AgentAllowNativeTool reports whether agentID explicitly allows an unbound native LLM tool name.
func (e *Engine) AgentAllowNativeTool(agentID, toolName string) bool {
	if e == nil {
		return false
	}
	sc, ok := e.agents[agentID]
	if !ok || len(sc.allowNativeTools) == 0 {
		return false
	}
	_, allowed := sc.allowNativeTools[lowerTrimASCIIOrAlloc(toolName)]
	return allowed
}

// AgentToolOverride returns any per-agent/profile escalate-only tool override for (server, toolName).
func (e *Engine) AgentToolOverride(agentID, server, toolName string) (config.MCPToolConfig, bool) {
	if e == nil {
		return config.MCPToolConfig{}, false
	}
	sc, ok := e.agents[agentID]
	if !ok || len(sc.toolOverrides) == 0 {
		return config.MCPToolConfig{}, false
	}
	qualified := lowerTrimASCIIOrAlloc(server) + "__" + lowerTrimASCIIOrAlloc(toolName)
	if ov, found := sc.toolOverrides[qualified]; found {
		return ov, true
	}
	if ov, found := sc.toolOverrides[lowerTrimASCIIOrAlloc(toolName)]; found {
		return ov, true
	}
	return config.MCPToolConfig{}, false
}

// MatchSingleFlowGrantDomains finds a SINGLE eligible L1.5 allow_flows grant for agentID
// whose To matches (server, tool), whose From prerequisites match all session taintSources
// (never wildcard on egress/destructive), whose max_calls budget is not exhausted, AND whose
// TargetDomains authorize ALL extractedTargets (CR-08: never unions domains across grants).
func (e *Engine) MatchSingleFlowGrantDomains(
	agentID, server, tool string,
	effSink registry.SinkClass, egressCapable bool,
	taintSources []string, flowCounts map[string]int,
	targetProv taint.TargetProvenanceResult,
) (string, []string, bool) {
	if e == nil || len(taintSources) == 0 {
		return "", nil, false
	}
	if targetProv.HasMalformedRoutingArg || len(targetProv.ExtractedTargets) == 0 {
		return "", nil, false
	}
	sc, ok := e.agents[agentID]
	if !ok || len(sc.allowFlows) == 0 {
		return "", nil, false
	}
	srvLower := lowerTrimASCIIOrAlloc(server)
	toolLower := lowerTrimASCIIOrAlloc(tool)
	for _, g := range sc.allowFlows {
		if len(g.targetDomains) == 0 {
			continue
		}
		if !matchToolPatternList(g.to, srvLower, toolLower) {
			continue
		}
		if (egressCapable || effSink == registry.SinkDestructive) && g.hasWildcardFrom {
			continue
		}
		if !allTaintSourcesMatched(g.from, taintSources, srvLower) {
			continue
		}
		if g.maxCalls > 0 && flowCounts[g.id] >= g.maxCalls {
			continue
		}
		allMatched := true
		for _, tgt := range targetProv.ExtractedTargets {
			if !taint.MatchesDomainAllowlist(tgt, g.targetDomains) {
				allMatched = false
				break
			}
		}
		if !allMatched {
			continue
		}
		doms := make([]string, 0, len(g.targetDomains))
		for dom := range g.targetDomains {
			doms = append(doms, dom)
		}
		return g.id, doms, true
	}
	return "", nil, false
}

// IsHandoffToolAllowed reports whether toolName matches an explicitly configured
// allow_handoff_tools entry (exact or trailing '*' prefix) for agentID (RFC-007).
func (e *Engine) IsHandoffToolAllowed(agentID, toolName string) bool {
	if e == nil {
		return false
	}
	tn := strings.ToLower(strings.TrimSpace(toolName))
	if tn == "" {
		return false
	}
	if agentID == "" {
		agentID = "default"
	}
	cs, ok := e.agents[agentID]
	if !ok || len(cs.allowHandoffTools) == 0 {
		return false
	}
	for _, pat := range cs.allowHandoffTools {
		if strings.HasSuffix(pat, "*") {
			if strings.HasPrefix(tn, strings.TrimSuffix(pat, "*")) {
				return true
			}
		} else if tn == pat {
			return true
		}
	}
	return false
}

var validResourceServerQualRE = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// MatchResourcePattern matches a normalized MCP resource URI or prompt name against a
// configured glob/prefix pattern (supporting optional "<server>#<pattern>" scoping and '*' wildcards).
// Only splits on '#' when the prefix before '#' is '*' or a valid server name (^[a-zA-Z0-9_-]{1,64}$),
// so URI fragments like "docs://guide#restricted" are never mistaken for server qualifiers.
func MatchResourcePattern(pattern, server, target string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	tgt := strings.ToLower(strings.TrimSpace(target))
	srv := strings.ToLower(strings.TrimSpace(server))
	if pat == "" || tgt == "" {
		return false
	}
	if pSrv, pRest, hasHash := strings.Cut(pat, "#"); hasHash {
		if pSrv == "*" || validResourceServerQualRE.MatchString(pSrv) {
			if pRest == "" {
				return false
			}
			if pSrv != "*" && pSrv != srv {
				return false
			}
			pat = pRest
		}
	}
	return matchWildcardSimple(pat, tgt)
}

// SanitizeResourceURIForAudit strips userinfo, query parameters, and fragments from a
// resource URI before writing it to audit records or denial details, appending a short
// SHA-256 fingerprint whenever sensitive components were removed (RFC-007 / CWE-312).
func SanitizeResourceURIForAudit(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	hashSuffix := func(orig string) string {
		sum := sha256.Sum256([]byte(orig))
		return "[sha256:" + hex.EncodeToString(sum[:4]) + "]"
	}
	fallbackSanitize := func(orig string) string {
		base := orig
		stripped := false
		if idx := strings.IndexAny(base, "?#"); idx >= 0 {
			base = base[:idx]
			stripped = true
		}
		if sep := strings.Index(base, "://"); sep >= 0 {
			rest := base[sep+3:]
			authEnd := strings.IndexByte(rest, '/')
			auth := rest
			path := ""
			if authEnd >= 0 {
				auth = rest[:authEnd]
				path = rest[authEnd:]
			}
			if at := strings.LastIndexByte(auth, '@'); at >= 0 {
				base = base[:sep+3] + auth[at+1:] + path
				stripped = true
			}
		} else if colon := strings.IndexByte(base, ':'); colon > 0 {
			rest := base[colon+1:]
			if at := strings.LastIndexByte(rest, '@'); at >= 0 {
				base = base[:colon+1] + rest[at+1:]
				stripped = true
			}
		}
		if stripped {
			return base + hashSuffix(orig)
		}
		return orig
	}

	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return fallbackSanitize(s)
	}
	stripped := strings.ContainsAny(s, "?#")
	if u.User != nil {
		u.User = nil
		stripped = true
	}
	if u.RawQuery != "" || u.ForceQuery {
		u.RawQuery = ""
		u.ForceQuery = false
		stripped = true
	}
	if u.Fragment != "" || u.RawFragment != "" {
		u.Fragment = ""
		u.RawFragment = ""
		stripped = true
	}
	if u.Opaque != "" {
		if at := strings.LastIndexByte(u.Opaque, '@'); at >= 0 {
			u.Opaque = u.Opaque[at+1:]
			stripped = true
		}
	}
	if !stripped {
		return s
	}
	return u.String() + hashSuffix(s)
}

func matchWildcardSimple(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return s == pattern
	}
	parts := strings.Split(pattern, "*")
	idx := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		if i == 0 {
			if !strings.HasPrefix(s, part) {
				return false
			}
			idx = len(part)
			continue
		}
		if i == len(parts)-1 && !strings.HasSuffix(pattern, "*") {
			return idx <= len(s)-len(part) && strings.HasSuffix(s, part)
		}
		pos := strings.Index(s[idx:], part)
		if pos < 0 {
			return false
		}
		idx += pos + len(part)
	}
	return true
}

// CheckResourceAccess enforces allow_resources / deny_resources (and default_agent_policy: deny
// + parent/ancestor scope intersection) for MCP resources/read & prompts/get (RFC-007).
// Returns (allowed, explicitlyAllowed, detail).
func (e *Engine) CheckResourceAccess(agentID, parentAgentID string, ancestorAgentIDs []string, server, uri string) (bool, bool, string) {
	if e == nil {
		return true, false, ""
	}
	if agentID == "" {
		agentID = "default"
	}
	checkOne := func(aid string, isAncestor bool) (bool, bool, string) {
		cs, ok := e.agents[aid]
		if !ok {
			if !isAncestor && e.defaultAgentPolicy == "deny" {
				return false, false, "AGENT_UNLISTED_DENY:" + aid
			}
			return true, false, ""
		}
		if cs.hasServerAllowList {
			if _, okSrv := cs.allowServers[strings.ToLower(strings.TrimSpace(server))]; !okSrv {
				if isAncestor {
					return false, false, "SUBAGENT_SCOPE_ESCALATION:server:" + server
				}
				return false, false, "AGENT_SERVER_DENY:" + server
			}
		}
		safeURI := SanitizeResourceURIForAudit(uri)
		for _, dr := range cs.denyResources {
			if MatchResourcePattern(dr, server, uri) {
				if isAncestor {
					return false, false, "SUBAGENT_RESOURCE_DENY:" + safeURI
				}
				return false, false, "AGENT_RESOURCE_DENY:" + safeURI
			}
		}
		if cs.hasResourceAllowList {
			matched := false
			for _, ar := range cs.allowResources {
				if MatchResourcePattern(ar, server, uri) {
					matched = true
					break
				}
			}
			if !matched {
				if isAncestor {
					return false, false, "SUBAGENT_RESOURCE_SCOPE_DENY:" + safeURI
				}
				return false, false, "AGENT_RESOURCE_ALLOWLIST_DENY:" + safeURI
			}
			return true, true, ""
		}
		return true, false, ""
	}

	okSelf, explicitSelf, detail := checkOne(agentID, false)
	if !okSelf {
		return false, false, detail
	}
	seen := map[string]struct{}{agentID: {}}
	checkAnc := func(anc string) (bool, string) {
		if anc == "" {
			return true, ""
		}
		if _, dup := seen[anc]; dup {
			return true, ""
		}
		seen[anc] = struct{}{}
		okAnc, _, d := checkOne(anc, true)
		return okAnc, d
	}
	if okA, d := checkAnc(parentAgentID); !okA {
		return false, false, d
	}
	for _, anc := range ancestorAgentIDs {
		if okA, d := checkAnc(anc); !okA {
			return false, false, d
		}
	}
	return true, explicitSelf, ""
}
