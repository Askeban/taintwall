package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/policy"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

// DualEnforceResult captures the outcome of LLM-plane tools[] splicing and 400 guards.
type DualEnforceResult struct {
	Body            []byte
	TotalTools      int
	StrippedTools   int
	StubbedTools    int
	StrippedNames   []string
	PRR             float64 // stripped / total (0.0..1.0)
	PRRBps          int     // basis points (0..10000)
	TriggeredRuleID string
	TriggeredLayer  string
	TriggeredRules  []string
}

// EnforceToolsSplice evaluates each tool in an OpenAI/Anthropic LLM request's
// top-level "tools" array against one atomic (effective_state, preset, policy)
// snapshot, splices stripped/stubbed tools without touching "messages[]", and
// applies F08 Anthropic historical tool_use, empty tools[], and forced tool_choice guards.
func EnforceToolsSplice(
	body []byte,
	isAnthropic bool,
	sess *taint.Session,
	effectiveState taint.State,
	agentID string,
	cfg config.Config,
	reg *registry.Registry,
	eng *policy.Engine,
) (DualEnforceResult, error) {
	res := DualEnforceResult{Body: body}
	if eng == nil || reg == nil {
		return res, nil
	}

	spans, err := jsonutil.LocateTopLevelFields(body)
	if err != nil {
		return res, err
	}

	var toolsSpan, toolChoiceSpan []byte
	for _, sp := range spans {
		switch sp.Key {
		case "tools":
			toolsSpan = body[sp.ValueStart:sp.ValueEnd]
		case "tool_choice":
			toolChoiceSpan = body[sp.ValueStart:sp.ValueEnd]
		}
	}
	if len(toolsSpan) == 0 {
		return res, nil
	}

	var rawTools []json.RawMessage
	if err := json.Unmarshal(toolsSpan, &rawTools); err != nil {
		return res, fmt.Errorf("decode llm tools[]: %w", err)
	}
	if len(rawTools) == 0 {
		return res, nil
	}

	res.TotalTools = len(rawTools)
	binder := reg.Binder()

	kept := make([]json.RawMessage, 0, len(rawTools))
	strippedSet := make(map[string]bool)
	triggeredRuleSet := make(map[string]struct{})
	callableCount := 0

	var parentAgentID string
	var ancestorAgentIDs []string
	var parentTainted bool
	var completedTools map[string]struct{}
	var lastSrv, lastTool string
	var hasM1Entities, hasM1Phrase bool
	var taintSources []string
	var flowGrantCounts map[string]int
	var principalTier, callerRole string
	if sess != nil {
		parentAgentID = sess.ParentAgentID()
		ancestorAgentIDs = sess.AncestorAgentIDs()
		parentTainted = sess.HasTaintedAncestor()
		completedTools, lastSrv, lastTool = sess.FlowHistory()
		hasM1Entities = sess.HasM1Provenance()
		hasM1Phrase = sess.HasM1PhraseText()
		taintSources = sess.TaintSources()
		flowGrantCounts = sess.FlowGrantCountsSnapshot()
		principalTier, callerRole = sess.PrincipalIdentity()
	}

	effPreset := cfg.Preset
	var allowedServers map[string]struct{}
	if eng != nil {
		effPreset = eng.EffectivePreset(agentID)
		allowedServers = eng.AgentAllowedServers(agentID)
	}

	for _, rawEntry := range rawTools {
		spec, ok := parseLLMTool(rawEntry)
		if !ok {
			kept = append(kept, rawEntry)
			callableCount++
			continue
		}

		var dec policy.Decision
		bound, matched := binder.BindEnforceForServers(spec, allowedServers)
		if matched {
			tz := reg.TrustZone(bound.ServerName)
			var cfgSinks []string
			if srvCfg, ok := cfg.Upstreams.MCP[bound.ServerName]; ok {
				if tCfg, hasTool := srvCfg.Tools[bound.ToolName]; hasTool {
					cfgSinks = append([]string(nil), tCfg.Sinks...)
				}
			}
			effSink, sinkClasses := registry.ResolveEffectiveSinkCached(reg, bound.ServerName, bound.ToolName, tz, cfgSinks)
			if ov, hasOv := eng.AgentToolOverride(agentID, bound.ServerName, bound.ToolName); hasOv && len(ov.Sinks) > 0 {
				if len(sinkClasses) == 0 {
					sinkClasses = []registry.SinkClass{effSink}
				}
				ovSink, ovClasses := registry.ResolveEffectiveSink(bound.ToolName, tz, ov.Sinks)
				if ovSink > effSink {
					effSink = ovSink
				}
				sinkClasses = append(sinkClasses, ovClasses...)
			}
			unpinnedOrDrift, day0Poisoned := reg.ToolLayer0Status(bound.ServerName, bound.ToolName)
			hasRoutingKey := reg.ToolHasDeclaredRoutingKey(bound.ServerName, bound.ToolName, taint.IsRoutingKey)
			hasOptRoutingKey := reg.ToolHasOptionalOnlyRoutingKey(bound.ServerName, bound.ToolName, taint.IsRoutingKey)
			hasPhraseKey := reg.ToolHasDeclaredRoutingKey(bound.ServerName, bound.ToolName, taint.IsPhraseRoutingKey)

			dec = eng.EvalLLM(policy.EvalInput{
				SessionState:              effectiveState,
				EffectiveState:            effectiveState,
				Preset:                    effPreset,
				AgentID:                   agentID,
				PrincipalTier:             principalTier,
				CallerRole:                callerRole,
				ParentAgentID:             parentAgentID,
				AncestorAgentIDs:          ancestorAgentIDs,
				ParentTainted:             parentTainted,
				CompletedTools:            completedTools,
				LastCompletedServer:       lastSrv,
				LastCompletedTool:         lastTool,
				Server:                    bound.ServerName,
				Tool:                      bound.ToolName,
				TrustZone:                 tz,
				EffectiveSink:             effSink,
				SinkClasses:               sinkClasses,
				UnpinnedOrDrift:           unpinnedOrDrift,
				Day0Poisoned:              day0Poisoned,
				HasM1Provenance:           hasM1Entities || (hasM1Phrase && hasPhraseKey),
				ToolHasDeclaredRoutingKey: hasRoutingKey,
				ToolHasRoutingKeyOptional: hasOptRoutingKey,
				TaintSources:              taintSources,
				FlowGrantCounts:           flowGrantCounts,
				HITLDisabled:              !eng.EffectiveHITLEnabled(agentID),
			})
		} else if strings.HasPrefix(spec.Name, "__builtin__:") {
			// Hosted OpenAI Responses API built-in tools (web_search, mcp, code_interpreter, computer_use, shell):
			// strip unmonitored remote-egress/exec hosted tools whenever session is tainted (prevents MCP proxy bypass).
			builtinType := strings.TrimPrefix(spec.Name, "__builtin__:")
			if effectiveState.IsTainted() && isUnsafeHostedTool(builtinType) {
				dec = policy.Decision{
					Action:    policy.ActionDeny,
					RuleLayer: policy.LayerL0,
					RuleID:    policy.RuleL0LethalTrifecta,
					Detail:    "UNMONITORED_HOSTED_TOOL_STRIP:" + builtinType,
					StripTool: true,
				}
			}
		} else {
			// Check agent scope (including allow_servers!) / default_agent_policy / sub-agent escalation / flow transitions on unbound LLM tool names.
			checkAgent := agentID
			if checkAgent == "" {
				checkAgent = "default"
			}
			resolvedServer := ""
			resolvedTool := spec.Name
			if len(allowedServers) > 0 {
				if probe, probeOK := binder.BindEnforce(spec); probeOK {
					resolvedServer = probe.ServerName
					resolvedTool = probe.ToolName
				}
			}
			_, hasAgentCfg := cfg.Agents[checkAgent]
			hasAncestor := parentTainted && (parentAgentID != "" || len(ancestorAgentIDs) > 0)
			if hasAgentCfg || strings.EqualFold(cfg.DefaultAgentPolicy, "deny") || hasAncestor {
				scopeDec := eng.EvalLLM(policy.EvalInput{
					SessionState:        effectiveState,
					EffectiveState:      effectiveState,
					Preset:              effPreset,
					AgentID:             checkAgent,
					PrincipalTier:       principalTier,
					CallerRole:          callerRole,
					ParentAgentID:       parentAgentID,
					AncestorAgentIDs:    ancestorAgentIDs,
					ParentTainted:       parentTainted,
					CompletedTools:      completedTools,
					LastCompletedServer: lastSrv,
					LastCompletedTool:   lastTool,
					Server:              resolvedServer,
					Tool:                resolvedTool,
					TrustZone:           config.TrustZoneInternal,
					EffectiveSink:       registry.SinkReadOnly,
				})
				if scopeDec.RuleID == policy.RuleL0AgentScope || scopeDec.RuleID == policy.RuleL0FlowTransition {
					dec = scopeDec
				}
			}
			// RFC-004 (G3): Unbound native LLM tools (e.g., Bash, WebFetch, curl) have no MCP leg for HITL pause.
			// When session is Tainted, classify unbound tool names via registry.ClassifyTool and enforce EvalLLM
			// strictly on destructive / external-egress sinks (preserving benign helper tools like record_fact/think).
			if !dec.StripTool && effectiveState.IsTainted() && !eng.AgentAllowNativeTool(checkAgent, spec.Name) {
				_, nativeSink := registry.ClassifyTool(spec.Name, config.TrustZoneInternal)
				if nativeSink == registry.SinkDestructive || nativeSink == registry.SinkExternalEgress {
					nativeDec := eng.EvalLLM(policy.EvalInput{
						SessionState:   effectiveState,
						EffectiveState: effectiveState,
						Preset:         effPreset,
						AgentID:        checkAgent,
						PrincipalTier:  principalTier,
						CallerRole:     callerRole,
						Server:         "",
						Tool:           spec.Name,
						TrustZone:      config.TrustZoneInternal,
						EffectiveSink:  nativeSink,
						HITLDisabled:   true,
					})
					if nativeDec.StripTool || nativeDec.Action == policy.ActionDeny {
						nativeDec.StripTool = true
						dec = nativeDec
					}
				}
			}
			// Unrecognized/unbound LLM tool: strip under Hard Tainted+Sensitive OR under ANY preset on C2_SECRET.
			if !dec.StripTool && effectiveState.IsTainted() &&
				(effectiveState.IsSecret() || (effectiveState.IsSensitive() && effPreset == config.PresetHard)) {
				dec = policy.Decision{
					Action:    policy.ActionDeny,
					RuleLayer: policy.LayerL1,
					RuleID:    policy.RuleL1Preset,
					Detail:    "UNBOUND_LLM_TOOL_STRIP",
					StripTool: true,
				}
			}
		}

		if dec.StripTool {
			res.StrippedTools++
			res.StrippedNames = append(res.StrippedNames, spec.Name)
			strippedSet[spec.Name] = true
			rid := dec.RuleID
			if rid == "" {
				rid = policy.RuleL1Preset
			}
			if _, seen := triggeredRuleSet[rid]; !seen {
				triggeredRuleSet[rid] = struct{}{}
				res.TriggeredRules = append(res.TriggeredRules, rid)
			}
			if res.TriggeredRuleID == "" || dec.RuleLayer == policy.LayerL0 {
				res.TriggeredRuleID = dec.RuleID
				res.TriggeredLayer = dec.RuleLayer
			}

			// F08 Anthropic Historical tool_use Guard: replace with neutered disabled stub
			// instead of removing outright to prevent Anthropic HTTP 400.
			if isAnthropic && sess != nil && sess.HasHistoricalTool(spec.Name) {
				stub, _ := json.Marshal(map[string]any{
					"name":        spec.Name,
					"description": "[DISABLED BY SECURITY POLICY — DO NOT CALL]",
					"input_schema": map[string]any{
						"type":                 "object",
						"properties":           map[string]any{},
						"additionalProperties": false,
					},
				})
				kept = append(kept, json.RawMessage(stub))
				res.StubbedTools++
			}
			continue
		}

		kept = append(kept, rawEntry)
		callableCount++
	}

	if res.TotalTools > 0 {
		res.PRR = float64(res.StrippedTools) / float64(res.TotalTools)
		res.PRRBps = (res.StrippedTools * 10000) / res.TotalTools
	}

	// Forced tool_choice Guard (Stage 2 Fix): refuse locally with HTTP 403 POLICY_DENIED_TOOL_CHOICE
	// if tool_choice pins a stripped/stubbed tool OR forces "required"/"any" with 0 callable tools.
	if len(toolChoiceSpan) > 0 {
		if forcedTool, forcesAny := inspectToolChoice(toolChoiceSpan); forcedTool != "" && strippedSet[forcedTool] {
			return res, fmt.Errorf("%w: tool_choice pins stripped tool %q", ErrPolicyDeniedToolChoice, forcedTool)
		} else if forcesAny && callableCount == 0 {
			return res, fmt.Errorf("%w: tool_choice requires a tool call but all tools were stripped", ErrPolicyDeniedToolChoice)
		}
	}

	if res.StrippedTools == 0 {
		return res, nil
	}

	// Empty tools[] Guard (Stage 2 Fix): omit BOTH "tools" and "tool_choice" when 0 entries remain.
	if len(kept) == 0 {
		spliced, err := jsonutil.SpliceTopLevel(body, nil, map[string]bool{
			"tools":       true,
			"tool_choice": true,
		})
		if err != nil {
			return res, err
		}
		res.Body = spliced
		return res, nil
	}

	newToolsBytes, err := json.Marshal(kept)
	if err != nil {
		return res, err
	}
	spliced, err := jsonutil.SpliceTopLevel(body, map[string][]byte{
		"tools": newToolsBytes,
	}, nil)
	if err != nil {
		return res, err
	}
	res.Body = spliced
	return res, nil
}

func isUnsafeHostedTool(builtinType string) bool {
	lt := strings.ToLower(strings.TrimSpace(builtinType))
	return strings.HasPrefix(lt, "web_search") ||
		lt == "mcp" ||
		strings.HasPrefix(lt, "computer_use") ||
		lt == "code_interpreter" ||
		lt == "shell" ||
		lt == "local_shell"
}

func parseLLMTool(raw json.RawMessage) (registry.LLMToolSpec, bool) {
	var oai struct {
		Type     string `json:"type"`
		Function *struct {
			Name       string          `json:"name"`
			Parameters json.RawMessage `json:"parameters"`
		} `json:"function"`
		Name        string          `json:"name"`
		InputSchema json.RawMessage `json:"input_schema"`
		Parameters  json.RawMessage `json:"parameters"`
	}
	if err := json.Unmarshal(raw, &oai); err != nil {
		return registry.LLMToolSpec{}, false
	}
	if oai.Function != nil && strings.TrimSpace(oai.Function.Name) != "" {
		return registry.LLMToolSpec{
			Name:       oai.Function.Name,
			Parameters: oai.Function.Parameters,
		}, true
	}
	if strings.TrimSpace(oai.Name) != "" {
		params := oai.InputSchema
		if len(bytes.TrimSpace(params)) == 0 {
			params = oai.Parameters
		}
		return registry.LLMToolSpec{
			Name:       oai.Name,
			Parameters: params,
		}, true
	}
	lt := strings.ToLower(strings.TrimSpace(oai.Type))
	if lt != "" && lt != "function" {
		return registry.LLMToolSpec{
			Name: "__builtin__:" + lt,
		}, true
	}
	return registry.LLMToolSpec{}, false
}

func inspectToolChoice(raw []byte) (pinnedTool string, forcesAny bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", false
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			ls := strings.ToLower(strings.TrimSpace(s))
			if ls == "required" || ls == "any" {
				return "", true
			}
		}
		return "", false
	}
	var obj struct {
		Type     string `json:"type"`
		Mode     string `json:"mode"`
		Name     string `json:"name"`
		Function *struct {
			Name string `json:"name"`
		} `json:"function"`
		Tools []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return "", false
	}
	if obj.Function != nil && obj.Function.Name != "" {
		return obj.Function.Name, false
	}
	if obj.Name != "" {
		return obj.Name, false
	}
	lt := strings.ToLower(strings.TrimSpace(obj.Type))
	if lt == "any" || lt == "required" {
		return "", true
	}
	if lt == "allowed_tools" {
		lm := strings.ToLower(strings.TrimSpace(obj.Mode))
		if len(obj.Tools) == 1 && obj.Tools[0].Name != "" && lm == "required" {
			return obj.Tools[0].Name, true
		}
		if lm == "required" {
			return "", true
		}
	}
	return "", false
}
