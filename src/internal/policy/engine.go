// Package policy implements Taintwall's Hybrid 3-Layer Policy Engine (IFC-001 v0.2 §7):
//   - Layer 0: Compiled Go Hard Invariants (<30ns, 0 alloc, NON-OVERRIDABLE)
//   - Layer 1: Compiled Go 48-Cell Preset Matrix (<20ns, 0 alloc)
//   - Layer 2: Optional pre-compiled cel-go custom rules (CostLimit(1000), fail-closed,
//     compile-time AST args inspection for Dual Enforcement soundness).
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	LayerL0 = "L0_INVARIANT"
	LayerL1 = "L1_PRESET"
	LayerL2 = "L2_CEL"

	RuleL0RugPull        = "L0_RUG_PULL"
	RuleL0Day0Poison     = "L0_DAY0_POISON"
	RuleL0HandleCap      = "L0_HANDLE_CAP"
	RuleL0LethalTrifecta = "L0_LETHAL_TRIFECTA"
	RuleL0AgentScope     = "L0_AGENT_SCOPE"
	RuleL0CallBudget     = "L0_CALL_BUDGET"
	RuleL0SessionKilled  = "L0_SESSION_KILLED"
	RuleL0FlowTransition = "L0_FLOW_TRANSITION"
	RuleL1Preset         = "L1_PRESET"
	RuleL2CEL            = "L2_CEL"
	RuleF04Unmonitored   = "F04_UNMONITORED"
	RuleF05OutputExfil   = "F05_OUTPUT_EXFIL"
)

const celCostLimit = uint64(1000)

// presetMatrix encodes all 48 cells of IFC-001 v0.2 §4:
// [preset: 0=Easy, 1=Medium, 2=Hard][state: 0=Clean, 1=Sensitive, 2=Tainted, 3=Tainted+Sensitive][sink: 0=RO, 1=IW, 2=EE, 3=Destr]
var presetMatrix = [3][4][4]Action{
	// Preset 0: Easy
	{
		{ActionAllow, ActionAllow, ActionAllow, ActionRequireApproval},             // Clean
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionRequireApproval},   // Sensitive
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionDeny},              // Tainted
		{ActionAllow, ActionRequireApproval, ActionDeny, ActionDeny},               // Tainted+Sensitive
	},
	// Preset 1: Medium (Default)
	{
		{ActionAllow, ActionAllow, ActionAllow, ActionRequireApproval},             // Clean
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionRequireApproval},   // Sensitive
		{ActionAllow, ActionRequireApproval, ActionDeny, ActionDeny},               // Tainted
		{ActionAllow, ActionDeny, ActionDeny, ActionDeny},                          // Tainted+Sensitive
	},
	// Preset 2: Hard
	{
		{ActionAllow, ActionAllow, ActionRequireApproval, ActionRequireApproval},   // Clean
		{ActionAllow, ActionRequireApproval, ActionDeny, ActionDeny},               // Sensitive
		{ActionAllow, ActionDeny, ActionDeny, ActionDeny},                          // Tainted
		{ActionRequireApproval, ActionDeny, ActionDeny, ActionDeny},                // Tainted+Sensitive
	},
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
	SessionState    taint.State
	EffectiveState  taint.State
	Preset          config.Preset
	AgentID          string
	ParentAgentID    string
	AncestorAgentIDs []string
	ParentTainted    bool
	SessionToolCalls int
	SameToolCalls   int
	CompletedTools      map[string]struct{}
	LastCompletedServer string
	LastCompletedTool   string
	Server          string
	Tool            string
	TrustZone       config.TrustZone
	EffectiveSink   registry.SinkClass
	SinkClasses     []registry.SinkClass // optional multi-class list; max(action) enforced
	UnpinnedOrDrift       bool
	Day0Poisoned          bool
	HandleCapDenied       bool
	Args                  map[string]any               // nil on LLM plane; populated on MCP plane
	TargetProvenance      taint.TargetProvenanceResult // Slice 3.5: M1 target-arg provenance
	StoredIPIBodyDetected bool                         // Slice 3.5: IFC-001 v0.3 §10.4 C4 body guard
}

// Decision is the deterministic output of the 3-Layer Policy Engine.
type Decision struct {
	Action    Action
	RuleLayer string
	RuleID    string
	Detail    string
	StripTool bool
}

type compiledRule struct {
	id         string
	action     Action
	usesArgs   bool
	prg        cel.Program
	partialPrg cel.Program // used on LLM plane with `args` marked unknown (IFC-001 §7.3)
}

type compiledAgentScope struct {
	hasAllowList       bool
	allowExact         map[string]struct{} // "server__tool" or bare "tool"
	denyExact          map[string]struct{} // "server__tool" or bare "tool"
	maxCalls           int
	maxRepeat          int
	requiresPrior      map[string][]string // target -> required prior tools
	allowedTransitions map[string][]string // prev tool (or "__start__") -> allowed next tools
}

// Engine executes Layer 0 + Layer 1 in <50ns (0 alloc) and optional Layer 2 cel-go rules.
type Engine struct {
	preset             config.Preset
	policyVersion      string
	rules              []compiledRule
	hasArgAllow        bool // true if any compiled rule relaxes DENY via args-conditioned exception
	defaultAgentPolicy string
	globalMaxCalls     int
	globalMaxRepeat    int
	agents             map[string]compiledAgentScope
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
	defAgentPol := strings.ToLower(strings.TrimSpace(cfg.DefaultAgentPolicy))
	if defAgentPol == "" {
		defAgentPol = "inherit_global"
	}
	e := &Engine{
		preset:             preset,
		defaultAgentPolicy: defAgentPol,
		globalMaxCalls:     cfg.MaxCallsPerSession,
		globalMaxRepeat:    cfg.MaxRepeatToolCalls,
		agents:             make(map[string]compiledAgentScope, len(cfg.Agents)),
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

	if defAgentPol != "inherit_global" || e.globalMaxCalls > 0 || e.globalMaxRepeat > 0 || len(cfg.Agents) > 0 {
		h.Write([]byte(fmt.Sprintf("agents:%s:%d:%d\n", defAgentPol, e.globalMaxCalls, e.globalMaxRepeat)))
		agentIDs := make([]string, 0, len(cfg.Agents))
		for id := range cfg.Agents {
			agentIDs = append(agentIDs, id)
		}
		sort.Strings(agentIDs)
		for _, id := range agentIDs {
			sc := cfg.Agents[id]
			cs := compiledAgentScope{
				hasAllowList:       len(sc.AllowTools) > 0,
				allowExact:         make(map[string]struct{}, len(sc.AllowTools)),
				denyExact:          make(map[string]struct{}, len(sc.DenyTools)),
				maxCalls:           sc.MaxCallsPerSession,
				maxRepeat:          sc.MaxRepeatToolCalls,
				requiresPrior:      normalizeFlowMap(sc.RequiresPrior),
				allowedTransitions: normalizeFlowMap(sc.AllowedTransitions),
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
			e.agents[id] = cs
			h.Write([]byte(fmt.Sprintf("agent:%s|%v|%v|%d|%d|%v|%v\n",
				id, allowSorted, denySorted, cs.maxCalls, cs.maxRepeat, cs.requiresPrior, cs.allowedTransitions)))
		}
	}

	sumHex := hex.EncodeToString(h.Sum(nil))[:12]
	e.policyVersion = fmt.Sprintf("preset:%s+rules:sha256:%s", preset, sumHex)
	return e, nil
}

// PolicyVersion returns the immutable startup policy version string.
func (e *Engine) PolicyVersion() string { return e.policyVersion }

// Preset returns the engine's configured strictness preset.
func (e *Engine) Preset() config.Preset { return e.preset }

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

	// Lethal Trifecta Invariant (NON-OVERRIDABLE across all presets).
	if in.EffectiveState == taint.StateTaintedSensitive &&
		(effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive) {
		return Decision{
			Action:    ActionDeny,
			RuleLayer: LayerL0,
			RuleID:    RuleL0LethalTrifecta,
			Detail:    "LETHAL_TRIFECTA_EGRESS_DENY",
			StripTool: true,
		}
	}

	// Layer 1: Compiled Go 48-Cell Preset Matrix (<20ns, 0 alloc).
	p := in.Preset
	if p == "" {
		p = e.preset
	}
	pIdx := presetIndex(p)
	sIdx := int(in.EffectiveState & taint.StateTaintedSensitive)
	sinkIdx := int(effSink)
	if sinkIdx < 0 || sinkIdx > 3 {
		sinkIdx = int(registry.SinkExternalEgress)
	}
	act := presetMatrix[pIdx][sIdx][sinkIdx]
	detail := string(p)

	// IFC-001 v0.3 §10.4: Medium (Tainted(untrusted), internal-write) Auto-Allow Gate.
	// Requires ALL 5 conditions:
	//   C1: Preset == Medium && EffectiveState == Tainted(untrusted) (!Sensitive) && effSink == internal-write (internal trust_zone)
	//   C2: Zero Layer 0 violations (guaranteed here — Layer 0 already returned above)
	//   C3: TargetProvenance.Status == "TRUSTED_M1"
	//   C4: !StoredIPIBodyDetected (else fail closed to REQUIRE_APPROVAL with STORED_IPI_BODY_DETECTED)
	//   C5: Layer 2 cel-go tightening runs after EvalFast and always overrides auto-allow
	if p == config.PresetMedium &&
		in.EffectiveState == taint.StateTainted &&
		effSink == registry.SinkInternalWrite &&
		in.TargetProvenance.Status == taint.ProvenanceTrustedM1 {
		if in.StoredIPIBodyDetected {
			act = ActionRequireApproval
			detail = "STORED_IPI_BODY_DETECTED"
		} else {
			act = ActionAllow
			detail = "medium:TRUSTED_M1_AUTO_ALLOW"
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

func (e *Engine) eval(in EvalInput, isMCP bool) Decision {
	base := e.EvalFast(in)

	// Layer 0 is strictly NON-OVERRIDABLE on both LLM and MCP planes.
	if base.RuleLayer == LayerL0 {
		return base
	}
	if isMCP {
		if denied, detail := e.evalCallBudget(in); denied {
			return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0CallBudget, Detail: detail, StripTool: false}
		}
	}
	if denied, detail := e.evalFlowTransition(in); denied {
		return Decision{Action: ActionDeny, RuleLayer: LayerL0, RuleID: RuleL0FlowTransition, Detail: detail, StripTool: true}
	}

	// Fast path: 0 custom rules -> 0 allocations, pure Go L0/L1.
	if len(e.rules) == 0 {
		return base
	}

	effSink := registry.EffectiveSink(in.EffectiveSink, in.TrustZone)
	classes := make([]string, 0, len(in.SinkClasses)+1)
	if len(in.SinkClasses) == 0 {
		classes = append(classes, effSink.String())
	} else {
		for _, sc := range in.SinkClasses {
			folded := registry.EffectiveSink(sc, in.TrustZone)
			effSink = registry.MaxSinkClass(effSink, folded)
			classes = append(classes, folded.String())
		}
	}

	p := in.Preset
	if p == "" {
		p = e.preset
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

	activation := map[string]any{
		"session": map[string]any{
			"state":     in.EffectiveState.String(),
			"tainted":   in.EffectiveState.IsTainted(),
			"sensitive": in.EffectiveState.IsSensitive(),
			"preset":    string(p),
			"agent_id":  in.AgentID,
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
		return Decision{
			Action:    ActionRequireApproval,
			RuleLayer: LayerL2,
			RuleID:    RuleL2CEL,
			Detail:    approvalRuleID,
			StripTool: false,
		}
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

	return dec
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
	toolLower := strings.ToLower(strings.TrimSpace(tool))
	qualifiedLower := strings.ToLower(strings.TrimSpace(server)) + "__" + toolLower
	if hasCfg {
		if _, denied := cs.denyExact[qualifiedLower]; denied {
			return false, "AGENT_TOOL_DENIED"
		}
		if _, denied := cs.denyExact[toolLower]; denied {
			return false, "AGENT_TOOL_DENIED"
		}
		if cs.hasAllowList {
			if _, okQ := cs.allowExact[qualifiedLower]; !okQ {
				if _, okB := cs.allowExact[toolLower]; !okB {
					return false, "AGENT_TOOL_NOT_ALLOWED"
				}
			}
		}
		return true, ""
	}
	if e.defaultAgentPolicy == "deny" {
		return false, "UNKNOWN_AGENT_DENIED"
	}
	return true, ""
}

func (e *Engine) evalAgentScope(in EvalInput) (bool, string) {
	if e == nil {
		return false, ""
	}
	agentID := in.AgentID
	if agentID == "" {
		agentID = "default"
	}
	if ok, reason := e.agentPermitsTool(agentID, in.Server, in.Tool); !ok {
		return true, reason
	}
	if in.ParentTainted {
		for _, ancID := range in.AncestorAgentIDs {
			if ancID == "" || ancID == agentID {
				continue
			}
			if ok, _ := e.agentPermitsTool(ancID, in.Server, in.Tool); !ok {
				return true, "SUBAGENT_SCOPE_ESCALATION"
			}
		}
		if in.ParentAgentID != "" && in.ParentAgentID != agentID {
			if ok, _ := e.agentPermitsTool(in.ParentAgentID, in.Server, in.Tool); !ok {
				return true, "SUBAGENT_SCOPE_ESCALATION"
			}
		}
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
