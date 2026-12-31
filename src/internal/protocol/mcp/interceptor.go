package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sec-company/taintwall/internal/approval"
	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/dlp"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/policy"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

// CallContext carries optional per-HTTP-request headers & session context for Slice 3/v0.3+.
type CallContext struct {
	Session          *taint.Session
	AgentID          string
	EffectiveMode    config.Mode
	EffectivePreset  config.Preset
	ParentAgentID    string
	AncestorAgentIDs []string
	ParentTainted    bool
	PolicyCfg        *config.Config
	PolicyEng        *policy.Engine
	TraceID          string
	ApprovalHeader   string   // X-Taintwall-Approval-ID
	ToolCallID       string   // optional X-Tool-Call-ID
	McpMethodHeader  string   // optional MCP 2026-07-28 Mcp-Method header (legacy single-value)
	McpNameHeader    string   // optional MCP 2026-07-28 Mcp-Name header (legacy single-value)
	McpMethodValues  []string // raw multi-header values from http.Request.Header.Values
	McpNameValues    []string // raw multi-header values from http.Request.Header.Values
}

// ActiveToolCall tracks an allowed MCP tools/call so post-call F02 joins,
// memory_taint updates, F06 barrier releases, and success-only flow transitions run cleanly.
type ActiveToolCall struct {
	IDKey           string
	Server          string
	ToolName        string
	Sources         []registry.SourceClass
	MemoryOp        string
	MemoryNamespace string
	MemoryKey       string
	MemoryTTL       time.Duration
	InFlightHandle  uint64
	FlowSlotHeld       bool
	ReservedGrantID    string
	IsResourceOrPrompt bool
}

// RequestPlan tracks per-request MCP inspection state between request and response phases.
type RequestPlan struct {
	IsBatch          bool
	TotalItems       int
	ShortCircuitBody []byte                  // non-nil when entire request is rejected locally
	ForwardBody      []byte                  // body to forward upstream (canonicalized JCS args)
	DeniedByIndex    map[int]json.RawMessage // locally denied items in a mixed batch
	ForwardedIndices []int                   // original batch indices forwarded upstream
	ExpectToolsList  bool
	ToolsListIDs     map[string]bool
	ActiveCalls      []ActiveToolCall
	UpstreamMethod   string
	UpstreamToolName string
	SingleSucceeded  bool
	CompletedByID    map[string]bool
	EffectiveMode    config.Mode
	EffectivePreset  config.Preset
	AgentID          string
	ParentAgentID    string
	AncestorAgentIDs []string
	ParentTainted    bool
	PolicyEng        *policy.Engine
}

// DeniedBatchSSEFrames formats any locally denied items in a mixed batch as
// standard MCP SSE `event: message` frames so SSE-responding upstreams never
// silently drop denied batch errors.
func DeniedBatchSSEFrames(plan *RequestPlan) []byte {
	if plan == nil || !plan.IsBatch || len(plan.DeniedByIndex) == 0 {
		return nil
	}
	indices := make([]int, 0, len(plan.DeniedByIndex))
	for idx := range plan.DeniedByIndex {
		indices = append(indices, idx)
	}
	sort.Ints(indices)

	var buf bytes.Buffer
	for _, idx := range indices {
		raw := bytes.TrimSpace(plan.DeniedByIndex[idx])
		if len(raw) == 0 {
			continue
		}
		buf.WriteString("event: message\ndata: ")
		buf.Write(raw)
		buf.WriteString("\n\n")
	}
	return buf.Bytes()
}

type mcpPolicyState struct {
	cfg    config.Config
	engine *policy.Engine
}

var (
	ErrDLPUnavailable = errors.New("DLP_UNAVAILABLE")
	ErrDLPBlocked     = errors.New("DLP_BLOCKED")
)

// Interceptor enforces Slice 2 pinning/Day-0, Slice 3 IFC policy/F06/F10/F12,
// and Slice 4 F01 Opaque Handle Capability Binding & F07 Secret Virtualization.
type Interceptor struct {
	reg               *registry.Registry
	store             *audit.Store
	mode              config.Mode
	logger            *log.Logger
	cfg               config.Config
	dag               *taint.DAG
	engine            *policy.Engine
	policySnap        atomic.Pointer[mcpPolicyState]
	approval          *approval.Manager
	ring              *audit.RingBuffer
	metrics           *audit.Metrics
	handleStore       *handles.Store
	dlpPipeline       atomic.Pointer[dlp.Pipeline]
	seenToolsMu       sync.Mutex
	seenObservedTools map[string]struct{}
}

// NewInterceptor builds an MCP protocol interceptor (Slice 2 compatible).
func NewInterceptor(reg *registry.Registry, store *audit.Store, mode config.Mode, logger *log.Logger) *Interceptor {
	if logger == nil {
		logger = log.Default()
	}
	return &Interceptor{
		reg:    reg,
		store:  store,
		mode:   mode,
		logger: logger,
	}
}

// ConfigureSlice3 wires the Slice 3 taint DAG, 3-layer policy engine, approval manager, and audit ring.
func (ic *Interceptor) ConfigureSlice3(cfg config.Config, dag *taint.DAG, eng *policy.Engine, appr *approval.Manager, ring *audit.RingBuffer, metrics *audit.Metrics) {
	ic.cfg = cfg
	ic.dag = dag
	ic.engine = eng
	ic.policySnap.Store(&mcpPolicyState{cfg: cfg, engine: eng})
	ic.approval = appr
	ic.ring = ring
	ic.metrics = metrics
}

// SwapPolicy atomically replaces the active config + compiled policy engine for hot reload.
func (ic *Interceptor) SwapPolicy(cfg config.Config, eng *policy.Engine) {
	if ic == nil {
		return
	}
	ic.policySnap.Store(&mcpPolicyState{cfg: cfg, engine: eng})
}

func (ic *Interceptor) currentPolicy() (config.Config, *policy.Engine) {
	if snap := ic.policySnap.Load(); snap != nil {
		return snap.cfg, snap.engine
	}
	return ic.cfg, ic.engine
}

// ConfigureHandles attaches the Slice 4 F01 opaque handle vault.
func (ic *Interceptor) ConfigureHandles(hs *handles.Store) {
	ic.handleStore = hs
}

// ConfigureDLP atomically attaches or swaps the RFC-002 pluggable 3-tier DLP pipeline.
func (ic *Interceptor) ConfigureDLP(pipe *dlp.Pipeline) {
	if ic == nil {
		return
	}
	ic.dlpPipeline.Store(pipe)
}

// InspectRequest evaluates an inbound MCP JSON-RPC request (single or batch)
// before forwarding upstream.
func (ic *Interceptor) InspectRequest(ctx context.Context, sessionID, parentSessionID, server string, body []byte) (*RequestPlan, error) {
	return ic.InspectRequestWithContext(ctx, sessionID, parentSessionID, server, body, CallContext{})
}

func (ic *Interceptor) resolveMode(cctx CallContext, curEng *policy.Engine) config.Mode {
	parentEnforce := curEng != nil && curEng.HasEnforceAncestor(cctx.ParentAgentID, cctx.AncestorAgentIDs)
	if parentEnforce {
		return config.ModeEnforce
	}
	if cctx.EffectiveMode != "" {
		return cctx.EffectiveMode
	}
	if curEng != nil && cctx.AgentID != "" {
		return curEng.EffectiveMode(cctx.AgentID, false)
	}
	if ic.mode != "" {
		return ic.mode
	}
	return config.ModeEnforce
}

func (ic *Interceptor) planMode(plan *RequestPlan) config.Mode {
	if plan != nil && plan.EffectiveMode != "" {
		return plan.EffectiveMode
	}
	if ic.mode != "" {
		return ic.mode
	}
	return config.ModeEnforce
}

func (ic *Interceptor) resolvePreset(cctx CallContext, curCfg config.Config, curEng *policy.Engine) config.Preset {
	if cctx.EffectivePreset != "" {
		return cctx.EffectivePreset
	}
	if curEng != nil {
		return curEng.EffectivePreset(cctx.AgentID)
	}
	if curCfg.Preset != "" {
		return curCfg.Preset
	}
	return config.PresetMedium
}

func (ic *Interceptor) markObservedToolNew(server, tool, sha string) bool {
	if server == "" || tool == "" {
		return false
	}
	key := server + "\x00" + tool + "\x00" + sha
	ic.seenToolsMu.Lock()
	defer ic.seenToolsMu.Unlock()
	if ic.seenObservedTools == nil {
		ic.seenObservedTools = make(map[string]struct{}, 64)
	}
	if _, ok := ic.seenObservedTools[key]; ok {
		return false
	}
	if len(ic.seenObservedTools) >= 8192 {
		return true
	}
	ic.seenObservedTools[key] = struct{}{}
	return true
}

// InspectRequestWithContext evaluates an inbound MCP JSON-RPC request with full Slice 3 session & approval context.
func (ic *Interceptor) InspectRequestWithContext(ctx context.Context, sessionID, parentSessionID, server string, body []byte, cctx CallContext) (*RequestPlan, error) {
	curCfg, curEng := ic.currentPolicy()
	if cctx.PolicyEng != nil {
		curEng = cctx.PolicyEng
	}
	if cctx.PolicyCfg != nil {
		curCfg = *cctx.PolicyCfg
	}
	effMode := ic.resolveMode(cctx, curEng)
	effPreset := ic.resolvePreset(cctx, curCfg, curEng)
	reqs, isBatch, err := ParseRequestBody(body)
	if err != nil {
		if effMode == config.ModeEnforce {
			ic.recordBlockedCall(cctx, isBatch, nil, taint.BlockedCallRecord{
				RuleID:    registry.RuleL0RugPull,
				Reason:    "INVALID_JSON_RPC",
				ErrorCode: ErrCodeParseError,
			})
			return &RequestPlan{
				IsBatch:          isBatch,
				EffectiveMode:    effMode,
				EffectivePreset:  effPreset,
				AgentID:          cctx.AgentID,
				ParentAgentID:    cctx.ParentAgentID,
				AncestorAgentIDs: cctx.AncestorAgentIDs,
				ParentTainted:    cctx.ParentTainted,
				PolicyEng:        curEng,
				ShortCircuitBody: BuildErrorObject(nil, ErrCodeParseError, "INVALID_JSON_RPC", registry.RuleL0RugPull, err.Error(), server, ""),
			}, nil
		}
		return &RequestPlan{
			ForwardBody:      body,
			IsBatch:          isBatch,
			EffectiveMode:    effMode,
			EffectivePreset:  effPreset,
			AgentID:          cctx.AgentID,
			ParentAgentID:    cctx.ParentAgentID,
			AncestorAgentIDs: cctx.AncestorAgentIDs,
			ParentTainted:    cctx.ParentTainted,
			PolicyEng:        curEng,
		}, nil
	}

	plan := &RequestPlan{
		IsBatch:          isBatch,
		TotalItems:       len(reqs),
		DeniedByIndex:    make(map[int]json.RawMessage),
		ToolsListIDs:     make(map[string]bool),
		CompletedByID:    make(map[string]bool),
		EffectiveMode:    effMode,
		EffectivePreset:  effPreset,
		AgentID:          cctx.AgentID,
		ParentAgentID:    cctx.ParentAgentID,
		AncestorAgentIDs: cctx.AncestorAgentIDs,
		ParentTainted:    cctx.ParentTainted,
		PolicyEng:        curEng,
	}

	var forwardItems []json.RawMessage
	bodyRewritten := false
	sessStateForAudit := sessionStateOrClean(cctx.Session)

	methodVals := cctx.McpMethodValues
	if methodVals == nil && cctx.McpMethodHeader != "" {
		methodVals = []string{cctx.McpMethodHeader}
	}
	nameVals := cctx.McpNameValues
	if nameVals == nil && cctx.McpNameHeader != "" {
		nameVals = []string{cctx.McpNameHeader}
	}

	var mcpMethodHdr, mcpNameHdr string
	if effMode == config.ModeEnforce {
		if len(methodVals) > 1 || (len(methodVals) == 1 && strings.TrimSpace(methodVals[0]) == "") {
			return ic.rejectHeaderMismatch(cctx, plan, nil, server, "", sessStateForAudit, "duplicate or empty Mcp-Method header rejected")
		}
		if len(nameVals) > 1 || (len(nameVals) == 1 && strings.TrimSpace(nameVals[0]) == "") {
			return ic.rejectHeaderMismatch(cctx, plan, nil, server, "", sessStateForAudit, "duplicate or empty Mcp-Name header rejected")
		}
	}
	if len(methodVals) == 1 {
		mcpMethodHdr = strings.TrimSpace(methodVals[0])
	}
	if len(nameVals) == 1 {
		mcpNameHdr = strings.TrimSpace(nameVals[0])
	}
	if !isBatch && len(reqs) == 1 {
		plan.UpstreamMethod = reqs[0].Method
	}

	if effMode == config.ModeEnforce && isBatch && (mcpMethodHdr != "" || mcpNameHdr != "") {
		for _, req := range reqs {
			if mcpMethodHdr != "" && req.Method != mcpMethodHdr {
				reason := fmt.Sprintf("Mcp-Method header %q != JSON-RPC batch method %q", mcpMethodHdr, req.Method)
				return ic.rejectHeaderMismatch(cctx, plan, nil, server, "", sessStateForAudit, reason)
			}
			if mcpNameHdr != "" {
				switch req.Method {
				case "tools/call":
					tName, _, pErr := ParseToolCallParams(req.Params)
					if pErr == nil && tName != mcpNameHdr {
						reason := fmt.Sprintf("Mcp-Name header %q != JSON-RPC batch tool %q", mcpNameHdr, tName)
						return ic.rejectHeaderMismatch(cctx, plan, nil, server, tName, sessStateForAudit, reason)
					}
				case "resources/read":
					uri, pErr := ParseResourceReadParams(req.Params)
					if pErr == nil && uri != mcpNameHdr {
						safeURI := policy.SanitizeResourceURIForAudit(uri)
						safeHdr := policy.SanitizeResourceURIForAudit(mcpNameHdr)
						reason := fmt.Sprintf("Mcp-Name header %q != JSON-RPC batch resource %q", safeHdr, safeURI)
						return ic.rejectHeaderMismatch(cctx, plan, nil, server, "resource:"+safeURI, sessStateForAudit, reason)
					}
				case "prompts/get":
					pName, pErr := ParsePromptGetParams(req.Params)
					if pErr == nil && pName != mcpNameHdr {
						reason := fmt.Sprintf("Mcp-Name header %q != JSON-RPC batch prompt %q", mcpNameHdr, pName)
						return ic.rejectHeaderMismatch(cctx, plan, nil, server, "prompt:"+pName, sessStateForAudit, reason)
					}
				default:
					reason := fmt.Sprintf("Mcp-Name header %q not permitted on batch method %q", mcpNameHdr, req.Method)
					return ic.rejectHeaderMismatch(cctx, plan, nil, server, "", sessStateForAudit, reason)
				}
			}
		}
	}

	hasFlowRules := effMode == config.ModeEnforce && curEng != nil && cctx.Session != nil &&
		curEng.HasFlowConstraints(cctx.AgentID, cctx.Session.AncestorAgentIDs(), cctx.Session.ParentAgentID(), cctx.Session.HasTaintedAncestor())
	flowBatchCount := 0

	for i, req := range reqs {
		if effMode == config.ModeEnforce && !isBatch && mcpMethodHdr != "" && req.Method != mcpMethodHdr {
			reason := fmt.Sprintf("Mcp-Method header %q != JSON-RPC method %q", mcpMethodHdr, req.Method)
			deniedObj, err := ic.rejectHeaderMismatchItem(cctx, plan, req.ID, server, "", sessStateForAudit, reason)
			if err != nil {
				return nil, err
			}
			plan.DeniedByIndex[i] = deniedObj
			continue
		}
		if effMode == config.ModeEnforce && !isBatch && mcpNameHdr != "" && req.Method != "tools/call" && req.Method != "resources/read" && req.Method != "prompts/get" {
			reason := fmt.Sprintf("Mcp-Name header %q not permitted on method %q", mcpNameHdr, req.Method)
			deniedObj, err := ic.rejectHeaderMismatchItem(cctx, plan, req.ID, server, "", sessStateForAudit, reason)
			if err != nil {
				return nil, err
			}
			plan.DeniedByIndex[i] = deniedObj
			continue
		}
		switch req.Method {
		case "tools/list":
			plan.ExpectToolsList = true
			if key := normalizeIDKey(req.ID); key != "" {
				plan.ToolsListIDs[key] = true
			}
			forwardItems = append(forwardItems, req.Raw)
			plan.ForwardedIndices = append(plan.ForwardedIndices, i)

		case "tools/call":
			evalStart := time.Now()
			toolName, rawArgs, parseErr := ParseToolCallParams(req.Params)
			if parseErr != nil {
				if effMode == config.ModeEnforce {
					ic.logger.Printf("WARN MCP_TOOL_CALL_DENIED server=%s session_id=%s rule=%s reason=%v",
						server, sessionID, policy.RuleL0MalformedArgs, parseErr)
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0MalformedArgs)
					}
					decID := audit.NewDecisionID()
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     policy.RuleL0MalformedArgs,
						Reason:     "MALFORMED_TOOL_CALL_PARAMS",
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id": decID,
						"rule_id":     policy.RuleL0MalformedArgs,
						"reason":      "MALFORMED_TOOL_CALL_PARAMS",
						"server":      server,
						"tool":        "",
					})
					continue
				}
				forwardItems = append(forwardItems, req.Raw)
				plan.ForwardedIndices = append(plan.ForwardedIndices, i)
				continue
			}
			if !isBatch && plan.UpstreamToolName == "" {
				plan.UpstreamToolName = toolName
			}
			if effMode == config.ModeEnforce && !isBatch && mcpNameHdr != "" && toolName != mcpNameHdr {
				reason := fmt.Sprintf("Mcp-Name header %q != JSON-RPC tool %q", mcpNameHdr, toolName)
				deniedObj, err := ic.rejectHeaderMismatchItem(cctx, plan, req.ID, server, toolName, sessStateForAudit, reason)
				if err != nil {
					return nil, err
				}
				plan.DeniedByIndex[i] = deniedObj
				continue
			}

			// Layer 0 Slice 2 pinning / Day-0 / list_changed check.
			regDec := ic.reg.CheckToolCall(server, toolName, effMode)

			// Observe mode: persist metadata-only event (ZERO raw args or secrets).
			if effMode == config.ModeObserve && ic.store != nil {
				argsHash, argKeys, hosts := audit.ExtractArgMetadata(rawArgs)
				if recErr := ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
					SessionID:       sessionID,
					ParentSessionID: parentSessionID,
					AgentID:         cctx.AgentID,
					TraceID:         cctx.TraceID,
					EventType:       "mcp_tools_call",
					ServerName:      server,
					ToolName:        toolName,
					SchemaSHA256:    regDec.SchemaSHA256,
					ArgsSHA256:      argsHash,
					ArgKeys:         argKeys,
					EgressHosts:     hosts,
				}); recErr != nil {
					ic.logger.Printf("WARN record observed_event failed: %v", recErr)
				}
			}

			if !regDec.Allowed {
				ic.logger.Printf("WARN MCP_TOOL_CALL_DENIED server=%s tool=%s session_id=%s rule=%s reason=%s",
					server, toolName, sessionID, regDec.RuleID, regDec.Reason)
				decID := audit.NewDecisionID()
				if ic.metrics != nil {
					ic.metrics.RecordDenyForAgent(cctx.AgentID, regDec.RuleID)
					ic.metrics.ObserveLatency(time.Since(evalStart))
				}
				if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, toolName, regDec.TrustZone, regDec.EffectiveSink,
					sessStateForAudit, sessStateForAudit, 0, "DENY_AND_STRIP", policy.LayerL0, regDec.RuleID, regDec.Reason,
					taint.TargetProvenanceResult{Status: taint.ProvenanceUnknown}); errors.Is(err, audit.ErrAuditBackpressure) {
					ic.RollbackReservedGrants(cctx.Session, plan)
					ic.ReleaseInFlight(cctx.Session, plan)
					return nil, err
				}
				plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
					"decision_id": decID,
					"rule_id":     regDec.RuleID,
					"reason":      regDec.Reason,
					"server":      server,
					"tool":        toolName,
				})
				ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
					DecisionID: decID,
					RuleID:     regDec.RuleID,
					Reason:     regDec.Reason,
					ToolName:   toolName,
					ErrorCode:  ErrCodePolicyDenied,
				})
				continue
			}

			// In enforce mode with Slice 3 engine wired: F10 JCS canonicalize, flow slot lock, F06 barrier, 3-Layer policy, F10 approvals.
			forwardedRaw := req.Raw
			sources, effSink, sinkClasses, memOp, memNS, memKeyArg, memTTL := ic.resolveToolMetadata(curCfg, curEng, cctx.AgentID, server, toolName, regDec)
			memKey := ""
			if memKeyArg != "" && (memOp == "memory-write" || memOp == "memory-read") {
				memKey, _ = extractMemoryKeyFromJSON(rawArgs, memKeyArg)
			}
			flowSlotHeld := false
			reservedGrantID := ""

			if effMode == config.ModeEnforce && curEng != nil && ic.dag != nil && cctx.Session != nil {
				if hasFlowRules {
					if flowBatchCount > 0 {
						decID := audit.NewDecisionID()
						if ic.metrics != nil {
							ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0FlowTransition)
						}
						if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, toolName, regDec.TrustZone, effSink,
							sessStateForAudit, sessStateForAudit, 0, "DENY_AND_STRIP", policy.LayerL0, policy.RuleL0FlowTransition,
							"BATCH_FLOW_CONCURRENCY_DENIED", taint.TargetProvenanceResult{Status: taint.ProvenanceUnknown}); errors.Is(err, audit.ErrAuditBackpressure) {
							ic.RollbackReservedGrants(cctx.Session, plan)
							ic.ReleaseInFlight(cctx.Session, plan)
							return nil, err
						}
						ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
							DecisionID: decID,
							RuleID:     policy.RuleL0FlowTransition,
							Reason:     "BATCH_FLOW_CONCURRENCY_DENIED",
							ToolName:   toolName,
							ErrorCode:  ErrCodePolicyDenied,
						})
						plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
							"decision_id": decID,
							"rule_id":     policy.RuleL0FlowTransition,
							"rule_layer":  policy.LayerL0,
							"reason":      "BATCH_FLOW_CONCURRENCY_DENIED",
							"server":      server,
							"tool":        toolName,
						})
						continue
					}
					if !cctx.Session.TryAcquireFlowSlot() {
						decID := audit.NewDecisionID()
						if ic.metrics != nil {
							ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0FlowTransition)
						}
						if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, toolName, regDec.TrustZone, effSink,
							sessStateForAudit, sessStateForAudit, 0, "DENY_AND_STRIP", policy.LayerL0, policy.RuleL0FlowTransition,
							"CONCURRENT_FLOW_TRANSITION_DENIED", taint.TargetProvenanceResult{Status: taint.ProvenanceUnknown}); errors.Is(err, audit.ErrAuditBackpressure) {
							ic.RollbackReservedGrants(cctx.Session, plan)
							ic.ReleaseInFlight(cctx.Session, plan)
							return nil, err
						}
						ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
							DecisionID: decID,
							RuleID:     policy.RuleL0FlowTransition,
							Reason:     "CONCURRENT_FLOW_TRANSITION_DENIED",
							ToolName:   toolName,
							ErrorCode:  ErrCodePolicyDenied,
						})
						plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
							"decision_id": decID,
							"rule_id":     policy.RuleL0FlowTransition,
							"rule_layer":  policy.LayerL0,
							"reason":      "CONCURRENT_FLOW_TRANSITION_DENIED",
							"server":      server,
							"tool":        toolName,
						})
						continue
					}
					flowSlotHeld = true
					flowBatchCount++
				}

				releaseFlowOnDeny := func() {
					if flowSlotHeld {
						cctx.Session.ReleaseFlowSlot()
						flowSlotHeld = false
					}
				}

				// 1. Extract optional _taintwall_approval_id and canonicalize remaining args per RFC 8785 JCS (F10).
				approvalID, cleanedArgs, canonArgsBytes, canonArgsHash, canonErr := canonicalizeCallArgs(rawArgs, cctx.ApprovalHeader)
				if canonErr != nil {
					releaseFlowOnDeny()
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0MalformedArgs)
					}
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						RuleID:    policy.RuleL0MalformedArgs,
						Reason:    "INVALID_JSON_ARGS",
						ToolName:  toolName,
						ErrorCode: ErrCodeParseError,
					})
					plan.DeniedByIndex[i] = BuildErrorObject(req.ID, ErrCodeParseError, "INVALID_JSON_ARGS",
						policy.RuleL0MalformedArgs, canonErr.Error(), server, toolName)
					continue
				}

				if memKeyArg != "" && (memOp == "memory-write" || memOp == "memory-read") {
					memKey, _ = extractMemoryKeyFromJSON(canonArgsBytes, memKeyArg)
				}

				// 2. Atomic L0_CALL_BUDGET reservation under Session mutex (eliminates concurrent TOCTOU race).
				maxCalls, maxRepeat := curEng.EffectiveCallBudgets(cctx.AgentID)
				if okBudget, budgetReason := cctx.Session.TryReserveToolCall(server, toolName, maxCalls, maxRepeat); !okBudget {
					releaseFlowOnDeny()
					decID := audit.NewDecisionID()
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0CallBudget)
						ic.metrics.ObserveLatency(time.Since(evalStart))
					}
					_ = ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, toolName, regDec.TrustZone, effSink,
						cctx.Session.State(), cctx.Session.State(), 0, "DENY_AND_STRIP", policy.LayerL0, policy.RuleL0CallBudget, budgetReason,
						taint.TargetProvenanceResult{Status: taint.ProvenanceUnknown})
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     policy.RuleL0CallBudget,
						Reason:     budgetReason,
						ToolName:   toolName,
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id": decID,
						"rule_id":     policy.RuleL0CallBudget,
						"rule_layer":  policy.LayerL0,
						"reason":      budgetReason,
						"server":      server,
						"tool":        toolName,
					})
					continue
				}

				// 3. F06 Per-Session Source Barrier (fail-closed Tainted+Sensitive on timeout).
				effState, barrierMs, _ := ic.dag.WaitSourceBarrier(ctx, cctx.Session, effSink, effPreset)
				sessState := cctx.Session.State()

				// 4. Slice 3.5 Target-Arg Provenance (O(1) <500ns), Schema Decoy Guard, C4 Stored-IPI Split, & M1 Date Guard.
				var argsMap map[string]any
				if len(cleanedArgs) > 0 {
					_ = json.Unmarshal(cleanedArgs, &argsMap)
				}
				hasRoutingKey := ic.reg != nil && ic.reg.ToolHasDeclaredRoutingKey(server, toolName, taint.IsRoutingKey)
				hasOptRoutingKey := ic.reg != nil && ic.reg.ToolHasOptionalOnlyRoutingKey(server, toolName, taint.IsRoutingKey)
				targetProv := cctx.Session.EvalTargetProvenanceWithPolicy(
					argsMap, effSink == registry.SinkReadOnly, hasRoutingKey,
					curEng.AgentTrustedEntities(cctx.AgentID), curEng.AgentTrustedDomains(cctx.AgentID),
				)
				if (targetProv.Status == taint.ProvenanceTrustedM1 || targetProv.Status == taint.ProvenanceTrustedDomain) && hasUndeclaredRoutingKey(argsMap, ic.reg, server, toolName) {
					targetProv.Status = taint.ProvenanceUnknown
				}
				agentAllowedOut := curEng.AgentAllowedOutputDomainsSlice(cctx.AgentID)
				if len(agentAllowedOut) == 0 {
					agentAllowedOut = curCfg.AllowedOutputDomains
				}
				taintSources := cctx.Session.TaintSources()
				flowGrantCounts := cctx.Session.FlowGrantCountsSnapshot()
				var baseBodySafety, bodySafety taint.BodySafetyResult
				baseSuspiciousURL, suspiciousURL := false, false
				exemptGrantID := ""
				if effState.IsTainted() {
					provURLsSnap := cctx.Session.ProvenanceURLsSnapshot()
					if effSink == registry.SinkInternalWrite || effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive {
						baseBodySafety = taint.CheckBodySafety(argsMap, cctx.Session, agentAllowedOut)
					}
					baseSuspiciousURL, _ = taint.CheckSuspiciousRoutingURL(argsMap, agentAllowedOut, provURLsSnap)
					bodySafety = baseBodySafety
					suspiciousURL = baseSuspiciousURL
					// CR-08 & Arch-1: Only test single-grant target_domains exemption (never union across grants);
					// post-EvalMCP check below revokes this exemption unless the exact same grant authorizes & reserves.
					if baseSuspiciousURL || baseBodySafety.CitedUntrustedDomain {
						egCap := registry.IsEgressCapable(effSink, sinkClasses, regDec.TrustZone, toolName)
						if gID, flowDoms, gOK := curEng.MatchSingleFlowGrantDomains(cctx.AgentID, server, toolName, effSink, egCap, taintSources, flowGrantCounts, targetProv); gOK {
							combined := make([]string, 0, len(agentAllowedOut)+len(flowDoms))
							combined = append(combined, agentAllowedOut...)
							combined = append(combined, flowDoms...)
							gSusp, _ := taint.CheckSuspiciousRoutingURL(argsMap, combined, provURLsSnap)
							if !gSusp {
								suspiciousURL = false
								if effSink == registry.SinkInternalWrite || effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive {
									bodySafety = taint.CheckBodySafety(argsMap, cctx.Session, combined)
								}
								exemptGrantID = gID
							}
						}
					}
				}
				dateContradicted, dateVal := cctx.Session.CheckM1DateContradiction(argsMap)
				effParentSID := parentSessionID
				if effParentSID == "" {
					effParentSID = cctx.Session.Snapshot().ParentSessionID
				}
				parentAgentID := cctx.Session.ParentAgentID()
				ancestorAgentIDs := cctx.Session.AncestorAgentIDs()
				parentTainted := cctx.Session.HasTaintedAncestor()
				if effParentSID != "" {
					pAID, pAnc, pSt, pFound := ic.dag.LookupSessionAncestors(ctx, effParentSID)
					if parentAgentID == "" {
						parentAgentID = pAID
					}
					for _, a := range pAnc {
						if a != "" {
							ancestorAgentIDs = append(ancestorAgentIDs, a)
						}
					}
					if pFound && pSt != taint.StateClean {
						parentTainted = true
					}
				}

				completedTools, lastSrv, lastTool := cctx.Session.FlowHistory()
				evalIn := policy.EvalInput{
					SessionState:              sessState,
					EffectiveState:            effState,
					Preset:                    effPreset,
					AgentID:                   cctx.AgentID,
					ParentAgentID:             parentAgentID,
					AncestorAgentIDs:          ancestorAgentIDs,
					ParentTainted:             parentTainted,
					CompletedTools:            completedTools,
					LastCompletedServer:       lastSrv,
					LastCompletedTool:         lastTool,
					Server:                    server,
					Tool:                      toolName,
					TrustZone:                 regDec.TrustZone,
					EffectiveSink:             effSink,
					SinkClasses:               sinkClasses,
					ToolHasDeclaredRoutingKey: hasRoutingKey,
					ToolHasRoutingKeyOptional: hasOptRoutingKey,
					Args:                      argsMap,
					TargetProvenance:          targetProv,
					StoredIPIBodyDetected:     bodySafety.ActiveStoredIPI,
					ActiveStoredIPI:           bodySafety.ActiveStoredIPI,
					CitedUntrustedDomain:      bodySafety.CitedUntrustedDomain,
					DateContradiction:         dateContradicted,
					DateContradictionValue:    dateVal,
					TaintSources:              taintSources,
					FlowGrantCounts:           flowGrantCounts,
					SuspiciousRoutingURL:      suspiciousURL,
					HITLDisabled:              !curEng.EffectiveHITLEnabled(cctx.AgentID),
				}
				evalIn.PrincipalTier, evalIn.CallerRole = cctx.Session.PrincipalIdentity()
				pDec := curEng.EvalMCP(evalIn)
				revertFlowExemption := func() {
					evalIn.SuspiciousRoutingURL = baseSuspiciousURL
					evalIn.StoredIPIBodyDetected = baseBodySafety.ActiveStoredIPI
					evalIn.ActiveStoredIPI = baseBodySafety.ActiveStoredIPI
					evalIn.CitedUntrustedDomain = baseBodySafety.CitedUntrustedDomain
					evalIn.FlowGrantCounts = cctx.Session.FlowGrantCountsSnapshot()
					pDec = curEng.EvalMCP(evalIn)
				}
				// Arch-1: Never waive Layer 0 routing checks if the policy allowed the call without
				// authorizing the exact flow grant that provided the domain exemption.
				if exemptGrantID != "" && pDec.Action != policy.ActionDeny && pDec.MatchedFlowGrantID != exemptGrantID {
					revertFlowExemption()
				}
				if pDec.MatchedFlowGrantID != "" && pDec.MatchedFlowGrantMax > 0 && pDec.Action != policy.ActionDeny {
					if cctx.Session.TryReserveFlowGrant(pDec.MatchedFlowGrantID, pDec.MatchedFlowGrantMax) {
						reservedGrantID = pDec.MatchedFlowGrantID
					} else {
						// CR-11: Reservation lost race -> revoke grant URL/body exemption & re-evaluate cleanly.
						revertFlowExemption()
						if pDec.MatchedFlowGrantID != "" && pDec.Action != policy.ActionDeny {
							if curEng.EffectiveHITLEnabled(cctx.AgentID) {
								pDec = policy.Decision{
									Action:    policy.ActionRequireApproval,
									RuleLayer: policy.LayerL15,
									RuleID:    policy.RuleL15FlowGrant,
									Detail:    "FLOW_GRANT_BUDGET_EXHAUSTED",
								}
							} else {
								pDec = policy.Decision{
									Action:    policy.ActionDeny,
									RuleLayer: policy.LayerL15,
									RuleID:    policy.RuleL15FlowGrant,
									Detail:    "FLOW_GRANT_BUDGET_EXHAUSTED",
									StripTool: true,
								}
							}
						}
					}
				}
				releaseGrantOnAbort := func() {
					if reservedGrantID != "" {
						cctx.Session.ReleaseFlowGrant(reservedGrantID)
						reservedGrantID = ""
					}
				}
				if pDec.Action == policy.ActionRequireApproval {
					denials := cctx.Session.HITLDenialsForTool(server, toolName)
					reqs := 0
					if approvalID == "" {
						reqs = cctx.Session.RecordHITLRequest()
					}
					if denials >= 2 || reqs > 10 {
						pDec = policy.Decision{
							Action:    policy.ActionDeny,
							RuleLayer: policy.LayerL1,
							RuleID:    policy.RuleL1Preset,
							Detail:    "HITL_FLOOD_OR_REPEAT_DENY",
							StripTool: true,
						}
					}
				}
				if ic.metrics != nil {
					ic.metrics.ObserveLatency(time.Since(evalStart))
				}

				decID := audit.NewDecisionID()

				switch pDec.Action {
				case policy.ActionDeny:
					releaseFlowOnDeny()
					releaseGrantOnAbort()
					cctx.Session.ReleaseToolCall(server, toolName)
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, pDec.RuleID)
					}
					if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, toolName, regDec.TrustZone, effSink,
						sessState, effState, barrierMs, pDec.Action.String(), pDec.RuleLayer, pDec.RuleID, pDec.Detail, targetProv); errors.Is(err, audit.ErrAuditBackpressure) {
						ic.RollbackReservedGrants(cctx.Session, plan)
						ic.ReleaseInFlight(cctx.Session, plan)
						return nil, err
					}
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     pDec.RuleID,
						Reason:     pDec.Detail,
						ToolName:   toolName,
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id":     decID,
						"rule_id":         pDec.RuleID,
						"rule_layer":      pDec.RuleLayer,
						"reason":          pDec.Detail,
						"effective_state": effState.String(),
						"server":          server,
						"tool":            toolName,
					})
					continue

				case policy.ActionRequireApproval:
					if ic.metrics != nil {
						ic.metrics.RecordRequireApprovalForAgent(cctx.AgentID)
					}
					if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, toolName, regDec.TrustZone, effSink,
						sessState, effState, barrierMs, pDec.Action.String(), pDec.RuleLayer, pDec.RuleID, pDec.Detail, targetProv); errors.Is(err, audit.ErrAuditBackpressure) {
						releaseFlowOnDeny()
						releaseGrantOnAbort()
						cctx.Session.ReleaseToolCall(server, toolName)
						ic.RollbackReservedGrants(cctx.Session, plan)
						ic.ReleaseInFlight(cctx.Session, plan)
						return nil, err
					}

					approved := false
					if ic.approval != nil {
						if approvalID != "" {
							// Retry carrying explicit approval_id: MUST match exact (session, server, tool, canonicalArgsHash) AND state/policy/provenance (anti-TOCTOU).
							if ic.approval.TryConsumeWithContext(ctx, approvalID, sessionID, server, toolName, canonArgsHash, effState.String(), curEng.PolicyVersion(), targetProv.Status) {
								approved = true
							} else {
								releaseFlowOnDeny()
								releaseGrantOnAbort()
								ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
									DecisionID: decID,
									RuleID:     policy.RuleL1Preset,
									Reason:     "INVALID_OR_REPLAYED_APPROVAL",
									ToolName:   toolName,
									ErrorCode:  ErrCodePolicyDenied,
								})
								plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
									"decision_id": decID,
									"rule_id":     policy.RuleL1Preset,
									"reason":      "INVALID_OR_REPLAYED_APPROVAL",
									"server":      server,
									"tool":        toolName,
								})
								continue
							}
						} else {
							// Phase 1: Sync Hold (default 25s) -> Phase 2: Async Ticket (-32002) with zero-blind ApprovalContext.
							routingPreview := extractRoutingPreview(argsMap)
							injStr := ""
							if snap := cctx.Session.Snapshot(); snap.InjectionPoint != nil {
								injStr = snap.InjectionPoint.Server + "#" + snap.InjectionPoint.Tool
							}
							actx := &approval.ApprovalContext{
								SessionState:     sessState.String(),
								EffectiveState:   effState.String(),
								ConfTier:         effState.ConfTier(),
								PolicyVersion:    curEng.PolicyVersion(),
								TargetProvenance: targetProv.Status,
								UntrustedFields:  append([]string(nil), targetProv.UntrustedFields...),
								InjectionPoint:   injStr,
								TrifectaWarning:  effState.IsTainted() && effState.IsSensitive(),
								RoutingTargets:   routingPreview,
							}
							tkt, tErr := ic.approval.CreatePendingWithContext(ctx, decID, sessionID, server, toolName, canonArgsHash, actx)
							if tErr != nil {
								releaseFlowOnDeny()
								releaseGrantOnAbort()
								cctx.Session.ReleaseToolCall(server, toolName)
								errReason := "APPROVAL_STORE_ERROR"
								if errors.Is(tErr, approval.ErrTooManyPending) {
									errReason = "TOO_MANY_PENDING_APPROVALS"
								}
								ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
									DecisionID: decID,
									RuleID:     policy.RuleL1Preset,
									Reason:     errReason,
									ToolName:   toolName,
									ErrorCode:  ErrCodePolicyDenied,
								})
								plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
									"decision_id": decID,
									"rule_id":     policy.RuleL1Preset,
									"reason":      errReason,
								})
								continue
							}
							st, decided := ic.approval.WaitSyncHold(ctx, tkt.ApprovalID, nil)
							if decided && st == approval.StatusApproved {
								approved = true
							} else if decided && st == approval.StatusDenied {
								releaseFlowOnDeny()
								releaseGrantOnAbort()
								ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
									DecisionID: decID,
									RuleID:     policy.RuleL1Preset,
									Reason:     "APPROVAL_DENIED",
									ToolName:   toolName,
									ErrorCode:  ErrCodePolicyDenied,
								})
								plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
									"decision_id": decID,
									"approval_id": tkt.ApprovalID,
									"rule_id":     policy.RuleL1Preset,
									"reason":      "APPROVAL_DENIED",
									"server":      server,
									"tool":        toolName,
								})
								continue
							} else {
								// Phase 2: Async Ticket (-32002 APPROVAL_REQUIRED). Do NOT roll back budget on HITL timeout/deferral.
								releaseFlowOnDeny()
								releaseGrantOnAbort()
								ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
									DecisionID: decID,
									RuleID:     pDec.RuleID,
									Reason:     "APPROVAL_REQUIRED",
									ToolName:   toolName,
									ErrorCode:  ErrCodeApprovalRequired,
								})
								plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodeApprovalRequired, "APPROVAL_REQUIRED", map[string]any{
									"approval_id":         tkt.ApprovalID,
									"decision_id":         decID,
									"canonical_args_hash": "sha256:" + canonArgsHash,
									"expires_at":          time.UnixMilli(tkt.ExpiresAtUnixMs).UTC().Format(time.RFC3339),
									"server":              server,
									"tool":                toolName,
									"effective_state":     effState.String(),
									"conf_tier":           effState.ConfTier(),
									"trifecta_warning":    effState.IsTainted() && effState.IsSensitive(),
									"target_provenance":   targetProv.Status,
									"untrusted_fields":    targetProv.UntrustedFields,
									"routing_targets":     routingPreview,
								})
								continue
							}
						}
					}
					if !approved {
						releaseFlowOnDeny()
						releaseGrantOnAbort()
						cctx.Session.ReleaseToolCall(server, toolName)
						ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
							DecisionID: decID,
							RuleID:     pDec.RuleID,
							Reason:     "APPROVAL_REQUIRED",
							ToolName:   toolName,
							ErrorCode:  ErrCodePolicyDenied,
						})
						plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
							"decision_id": decID,
							"rule_id":     pDec.RuleID,
							"reason":      "APPROVAL_REQUIRED",
						})
						continue
					}

				case policy.ActionAllow:
					if ic.metrics != nil {
						ic.metrics.RecordAllowForAgent(cctx.AgentID)
					}
					if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, toolName, regDec.TrustZone, effSink,
						sessState, effState, barrierMs, pDec.Action.String(), pDec.RuleLayer, pDec.RuleID, pDec.Detail, targetProv); errors.Is(err, audit.ErrAuditBackpressure) {
						releaseFlowOnDeny()
						releaseGrantOnAbort()
						cctx.Session.ReleaseToolCall(server, toolName)
						ic.RollbackReservedGrants(cctx.Session, plan)
						ic.ReleaseInFlight(cctx.Session, plan)
						return nil, err
					}
				}

				// F01: Layer-0 Handle Capability Binding & Host Pinning + JSON-safe wire dereference.
				if ic.handleStore != nil && len(canonArgsBytes) > 0 {
					derefBytes, hadHandles, dErr := ic.handleStore.DereferenceJSONArgs(
						sessionID, server, toolName, canonArgsBytes, effState.IsTainted(),
					)
					if dErr != nil {
						releaseFlowOnDeny()
						releaseGrantOnAbort()
						cctx.Session.ReleaseToolCall(server, toolName)
						capDecID := audit.NewDecisionID()
						if ic.metrics != nil {
							ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0HandleCap)
						}
						_ = ic.emitDecision(cctx.Session, capDecID, cctx.TraceID, server, toolName, regDec.TrustZone, effSink,
							sessState, effState, barrierMs, "DENY_AND_STRIP", policy.LayerL0, policy.RuleL0HandleCap, "HANDLE_DEREF_DENIED", targetProv)
						ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
							DecisionID: capDecID,
							RuleID:     policy.RuleL0HandleCap,
							Reason:     "HANDLE_DEREF_DENIED",
							ToolName:   toolName,
							ErrorCode:  ErrCodePolicyDenied,
						})
						plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "HANDLE_DEREF_DENIED", map[string]any{
							"decision_id": capDecID,
							"rule_id":     policy.RuleL0HandleCap,
							"rule_layer":  policy.LayerL0,
							"reason":      "HANDLE_DEREF_DENIED",
							"server":      server,
							"tool":        toolName,
						})
						continue
					}
					if hadHandles {
						canonArgsBytes = derefBytes
					}
				}

				// F10: Forward EXACT canonical JCS argument bytes upstream (approved == executed).
				if len(canonArgsBytes) > 0 {
					rewritten, rwErr := replaceToolCallArguments(req.Raw, canonArgsBytes)
					if rwErr != nil {
						releaseFlowOnDeny()
						releaseGrantOnAbort()
						cctx.Session.ReleaseToolCall(server, toolName)
						if ic.metrics != nil {
							ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0RugPull)
						}
						ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
							RuleID:    policy.RuleL0RugPull,
							Reason:    "CANONICAL_ARGS_REWRITE_FAILED",
							ToolName:  toolName,
							ErrorCode: ErrCodePolicyDenied,
						})
						plan.DeniedByIndex[i] = BuildErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED",
							policy.RuleL0RugPull, "CANONICAL_ARGS_REWRITE_FAILED", server, toolName)
						continue
					}
					forwardedRaw = rewritten
					bodyRewritten = true
				}

				// F04: Register observed MCP call IDs so LLM messages[] tool_result recognizes them.
				if idStr := extractCallIDString(req.ID); idStr != "" {
					cctx.Session.RegisterMCPCallID(idStr)
				}
				if cctx.ToolCallID != "" {
					cctx.Session.RegisterMCPCallID(cctx.ToolCallID)
				}
				ic.dag.PersistSessionMeta(ctx, cctx.Session)
			}

			// F06: Register state-elevating source in-flight BEFORE forwarding upstream.
			var inFlightHandle uint64
			if ic.dag != nil && cctx.Session != nil {
				declared := taint.SourcesToDeclaredState(sources)
				if memOp == "memory-read" {
					declared |= taint.StateTainted
				}
				if declared != taint.StateClean {
					inFlightHandle = ic.dag.BeginSource(cctx.Session, server, toolName, declared)
				}
			}

			plan.ActiveCalls = append(plan.ActiveCalls, ActiveToolCall{
				IDKey:           normalizeIDKey(req.ID),
				Server:          server,
				ToolName:        toolName,
				Sources:         sources,
				MemoryOp:        memOp,
				MemoryNamespace: memNS,
				MemoryKey:       memKey,
				MemoryTTL:       memTTL,
				InFlightHandle:  inFlightHandle,
				FlowSlotHeld:    flowSlotHeld,
				ReservedGrantID: reservedGrantID,
			})

			forwardItems = append(forwardItems, forwardedRaw)
			plan.ForwardedIndices = append(plan.ForwardedIndices, i)

		case "resources/read":
			evalStart := time.Now()
			uri, parseErr := ParseResourceReadParams(req.Params)
			if parseErr != nil {
				if effMode == config.ModeEnforce {
					decID := audit.NewDecisionID()
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0MalformedArgs)
					}
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     policy.RuleL0MalformedArgs,
						Reason:     "MALFORMED_RESOURCE_READ_PARAMS",
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id": decID,
						"rule_id":     policy.RuleL0MalformedArgs,
						"reason":      "MALFORMED_RESOURCE_READ_PARAMS",
						"server":      server,
						"tool":        "resources/read",
					})
					continue
				}
				forwardItems = append(forwardItems, req.Raw)
				plan.ForwardedIndices = append(plan.ForwardedIndices, i)
				continue
			}
			auditURI := policy.SanitizeResourceURIForAudit(uri)
			resLabel := "resource:" + auditURI
			if effMode == config.ModeEnforce && !isBatch && mcpNameHdr != "" && mcpNameHdr != uri {
				safeHdr := policy.SanitizeResourceURIForAudit(mcpNameHdr)
				reason := fmt.Sprintf("Mcp-Name header %q != JSON-RPC resource %q", safeHdr, auditURI)
				deniedObj, err := ic.rejectHeaderMismatchItem(cctx, plan, req.ID, server, resLabel, sessStateForAudit, reason)
				if err != nil {
					return nil, err
				}
				plan.DeniedByIndex[i] = deniedObj
				continue
			}
			if !isBatch && plan.UpstreamToolName == "" {
				// MCP 2026-07-28 requires Mcp-Name to mirror exact params.uri (never audit prefix).
				plan.UpstreamToolName = uri
			}
			tz := ic.reg.TrustZone(server)
			resSources := resolveResourceSources(curCfg, server, uri, tz)
			if effMode == config.ModeObserve && ic.store != nil {
				_ = ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
					SessionID:       sessionID,
					ParentSessionID: parentSessionID,
					AgentID:         cctx.AgentID,
					TraceID:         cctx.TraceID,
					EventType:       "mcp_resources_read",
					ServerName:      server,
					ToolName:        resLabel,
				})
			}
			if effMode == config.ModeEnforce && curEng != nil && cctx.Session != nil {
				var sessState, effState taint.State
				var barrierMs int64
				if ic.dag != nil {
					sessState = cctx.Session.State()
					effState, barrierMs, _ = ic.dag.WaitSourceBarrier(ctx, cctx.Session, registry.SinkReadOnly, effPreset)
				}
				allowed, explicitAllow, scopeReason := curEng.CheckResourceAccess(
					cctx.AgentID, cctx.ParentAgentID, cctx.AncestorAgentIDs, server, uri,
				)
				if !allowed {
					decID := audit.NewDecisionID()
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0AgentScope)
						ic.metrics.ObserveLatency(time.Since(evalStart))
					}
					if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, resLabel, tz, registry.SinkReadOnly,
						sessState, effState, barrierMs, "DENY", policy.LayerL0, policy.RuleL0AgentScope, scopeReason, taint.TargetProvenanceResult{Status: "N/A"}); errors.Is(err, audit.ErrAuditBackpressure) {
						ic.RollbackReservedGrants(cctx.Session, plan)
						ic.ReleaseInFlight(cctx.Session, plan)
						return nil, err
					}
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     policy.RuleL0AgentScope,
						Reason:     scopeReason,
						ToolName:   resLabel,
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id":     decID,
						"rule_id":         policy.RuleL0AgentScope,
						"rule_layer":      policy.LayerL0,
						"reason":          scopeReason,
						"effective_state": effState.String(),
						"server":          server,
						"tool":            resLabel,
					})
					continue
				}
				isSensitiveRes := false
				for _, s := range resSources {
					if s == registry.SourceSensitive {
						isSensitiveRes = true
						break
					}
				}
				// RFC-007 G3: Prevent tainted sessions (or untrusted user-facing agents without explicit allow_resources)
				// from reading sensitive internal/config/secret MCP resources before data ever leaves upstream.
				untrustedUser := curEng.AgentUntrustedUserInput(cctx.AgentID)
				if isSensitiveRes && !explicitAllow && (effState.IsTainted() || untrustedUser) {
					ruleID := policy.RuleL0LethalTrifecta
					ruleLayer := policy.LayerL0
					reason := "TAINTED_SENSITIVE_RESOURCE_READ:" + auditURI
					if !effState.IsTainted() && untrustedUser {
						ruleID = policy.RuleL1Preset
						ruleLayer = policy.LayerL1
						reason = "UNTRUSTED_USER_SENSITIVE_RESOURCE_READ:" + auditURI
					}
					decID := audit.NewDecisionID()
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, ruleID)
						ic.metrics.ObserveLatency(time.Since(evalStart))
					}
					if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, resLabel, tz, registry.SinkReadOnly,
						sessState, effState, barrierMs, "DENY", ruleLayer, ruleID, reason, taint.TargetProvenanceResult{Status: "N/A"}); errors.Is(err, audit.ErrAuditBackpressure) {
						ic.RollbackReservedGrants(cctx.Session, plan)
						ic.ReleaseInFlight(cctx.Session, plan)
						return nil, err
					}
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     ruleID,
						Reason:     reason,
						ToolName:   resLabel,
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id":     decID,
						"rule_id":         ruleID,
						"rule_layer":      ruleLayer,
						"reason":          reason,
						"effective_state": effState.String(),
						"server":          server,
						"tool":            resLabel,
					})
					continue
				}
				if ic.metrics != nil {
					ic.metrics.RecordAllowForAgent(cctx.AgentID)
					ic.metrics.ObserveLatency(time.Since(evalStart))
				}
				decID := audit.NewDecisionID()
				if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, resLabel, tz, registry.SinkReadOnly,
					sessState, effState, barrierMs, "ALLOW", policy.LayerL1, policy.RuleL1Preset, "RESOURCE_READ_ALLOW", taint.TargetProvenanceResult{Status: "N/A"}); errors.Is(err, audit.ErrAuditBackpressure) {
					ic.RollbackReservedGrants(cctx.Session, plan)
					ic.ReleaseInFlight(cctx.Session, plan)
					return nil, err
				}
				if idStr := extractCallIDString(req.ID); idStr != "" {
					cctx.Session.RegisterMCPCallID(idStr)
				}
				if cctx.ToolCallID != "" {
					cctx.Session.RegisterMCPCallID(cctx.ToolCallID)
				}
			}
			var resInFlight uint64
			if ic.dag != nil && cctx.Session != nil {
				declared := taint.SourcesToDeclaredState(resSources)
				if declared != taint.StateClean {
					resInFlight = ic.dag.BeginSource(cctx.Session, server, resLabel, declared)
				}
			}
			plan.ActiveCalls = append(plan.ActiveCalls, ActiveToolCall{
				IDKey:              normalizeIDKey(req.ID),
				Server:             server,
				ToolName:           resLabel,
				Sources:            resSources,
				InFlightHandle:     resInFlight,
				IsResourceOrPrompt: true,
			})
			forwardItems = append(forwardItems, req.Raw)
			plan.ForwardedIndices = append(plan.ForwardedIndices, i)

		case "prompts/get":
			evalStart := time.Now()
			prmName, parseErr := ParsePromptGetParams(req.Params)
			if parseErr != nil {
				if effMode == config.ModeEnforce {
					decID := audit.NewDecisionID()
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0MalformedArgs)
					}
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     policy.RuleL0MalformedArgs,
						Reason:     "MALFORMED_PROMPT_GET_PARAMS",
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id": decID,
						"rule_id":     policy.RuleL0MalformedArgs,
						"reason":      "MALFORMED_PROMPT_GET_PARAMS",
						"server":      server,
						"tool":        "prompts/get",
					})
					continue
				}
				forwardItems = append(forwardItems, req.Raw)
				plan.ForwardedIndices = append(plan.ForwardedIndices, i)
				continue
			}
			prmLabel := "prompt:" + prmName
			if effMode == config.ModeEnforce && !isBatch && mcpNameHdr != "" && mcpNameHdr != prmName {
				reason := fmt.Sprintf("Mcp-Name header %q != JSON-RPC prompt %q", mcpNameHdr, prmName)
				deniedObj, err := ic.rejectHeaderMismatchItem(cctx, plan, req.ID, server, prmLabel, sessStateForAudit, reason)
				if err != nil {
					return nil, err
				}
				plan.DeniedByIndex[i] = deniedObj
				continue
			}
			if !isBatch && plan.UpstreamToolName == "" {
				// MCP 2026-07-28 requires Mcp-Name to mirror exact params.name (never audit prefix).
				plan.UpstreamToolName = prmName
			}
			tz := ic.reg.TrustZone(server)
			prmSources := resolvePromptSources(curCfg, server, prmName, tz)
			if effMode == config.ModeObserve && ic.store != nil {
				_ = ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
					SessionID:       sessionID,
					ParentSessionID: parentSessionID,
					AgentID:         cctx.AgentID,
					TraceID:         cctx.TraceID,
					EventType:       "mcp_prompts_get",
					ServerName:      server,
					ToolName:        prmLabel,
				})
			}
			if effMode == config.ModeEnforce && curEng != nil && cctx.Session != nil {
				var sessState, effState taint.State
				var barrierMs int64
				if ic.dag != nil {
					sessState = cctx.Session.State()
					effState, barrierMs, _ = ic.dag.WaitSourceBarrier(ctx, cctx.Session, registry.SinkReadOnly, effPreset)
				}
				allowed, _, scopeReason := curEng.CheckResourceAccess(
					cctx.AgentID, cctx.ParentAgentID, cctx.AncestorAgentIDs, server, prmLabel,
				)
				if !allowed {
					decID := audit.NewDecisionID()
					if ic.metrics != nil {
						ic.metrics.RecordDenyForAgent(cctx.AgentID, policy.RuleL0AgentScope)
						ic.metrics.ObserveLatency(time.Since(evalStart))
					}
					if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, prmLabel, tz, registry.SinkReadOnly,
						sessState, effState, barrierMs, "DENY", policy.LayerL0, policy.RuleL0AgentScope, scopeReason, taint.TargetProvenanceResult{Status: "N/A"}); errors.Is(err, audit.ErrAuditBackpressure) {
						ic.RollbackReservedGrants(cctx.Session, plan)
						ic.ReleaseInFlight(cctx.Session, plan)
						return nil, err
					}
					ic.recordBlockedCall(cctx, isBatch, req.ID, taint.BlockedCallRecord{
						DecisionID: decID,
						RuleID:     policy.RuleL0AgentScope,
						Reason:     scopeReason,
						ToolName:   prmLabel,
						ErrorCode:  ErrCodePolicyDenied,
					})
					plan.DeniedByIndex[i] = buildDecisionErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED", map[string]any{
						"decision_id":     decID,
						"rule_id":         policy.RuleL0AgentScope,
						"rule_layer":      policy.LayerL0,
						"reason":          scopeReason,
						"effective_state": effState.String(),
						"server":          server,
						"tool":            prmLabel,
					})
					continue
				}
				if ic.metrics != nil {
					ic.metrics.RecordAllowForAgent(cctx.AgentID)
					ic.metrics.ObserveLatency(time.Since(evalStart))
				}
				decID := audit.NewDecisionID()
				if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, prmLabel, tz, registry.SinkReadOnly,
					sessState, effState, barrierMs, "ALLOW", policy.LayerL1, policy.RuleL1Preset, "PROMPT_GET_ALLOW", taint.TargetProvenanceResult{Status: "N/A"}); errors.Is(err, audit.ErrAuditBackpressure) {
					ic.RollbackReservedGrants(cctx.Session, plan)
					ic.ReleaseInFlight(cctx.Session, plan)
					return nil, err
				}
				if idStr := extractCallIDString(req.ID); idStr != "" {
					cctx.Session.RegisterMCPCallID(idStr)
				}
				if cctx.ToolCallID != "" {
					cctx.Session.RegisterMCPCallID(cctx.ToolCallID)
				}
			}
			var prmInFlight uint64
			if ic.dag != nil && cctx.Session != nil {
				declared := taint.SourcesToDeclaredState(prmSources)
				if declared != taint.StateClean {
					prmInFlight = ic.dag.BeginSource(cctx.Session, server, prmLabel, declared)
				}
			}
			plan.ActiveCalls = append(plan.ActiveCalls, ActiveToolCall{
				IDKey:              normalizeIDKey(req.ID),
				Server:             server,
				ToolName:           prmLabel,
				Sources:            prmSources,
				InFlightHandle:     prmInFlight,
				IsResourceOrPrompt: true,
			})
			forwardItems = append(forwardItems, req.Raw)
			plan.ForwardedIndices = append(plan.ForwardedIndices, i)

		default:
			forwardItems = append(forwardItems, req.Raw)
			plan.ForwardedIndices = append(plan.ForwardedIndices, i)
		}
	}

	if !isBatch {
		if denied, ok := plan.DeniedByIndex[0]; ok {
			plan.ShortCircuitBody = denied
			return plan, nil
		}
		if bodyRewritten && len(forwardItems) == 1 {
			plan.ForwardBody = forwardItems[0]
		} else {
			plan.ForwardBody = body
		}
		return plan, nil
	}

	// Batch: all items denied -> short-circuit full ordered error array.
	if len(forwardItems) == 0 {
		out := make([]json.RawMessage, len(reqs))
		for i := range reqs {
			out[i] = plan.DeniedByIndex[i]
		}
		b, _ := json.Marshal(out)
		plan.ShortCircuitBody = b
		return plan, nil
	}

	// Batch: all items allowed and not rewritten -> forward original body verbatim.
	if len(plan.DeniedByIndex) == 0 && !bodyRewritten {
		plan.ForwardBody = body
		return plan, nil
	}

	// Mixed or canonicalized batch: forward filtered/canonical items.
	b, err := json.Marshal(forwardItems)
	if err != nil {
		ic.RollbackReservedGrants(cctx.Session, plan)
		ic.ReleaseInFlight(cctx.Session, plan)
		return nil, fmt.Errorf("marshal filtered MCP batch: %w", err)
	}
	plan.ForwardBody = b
	return plan, nil
}

// FinalizeCalls applies F02 Two-Tier Confidentiality joins and memory_taint updates
// on MCP tool returns, then releases all F06 in-flight source barriers.
func (ic *Interceptor) FinalizeCalls(ctx context.Context, sess *taint.Session, plan *RequestPlan) {
	ic.FinalizeCallsWithVirtualization(ctx, sess, plan, 0, false)
}

// VirtualizeSSECallData runs F01 EscapeUntrustedHandles + Reverse Secret Trie +
// F07 secret virtualization + RFC-002 DLP on an SSE-framed MCP tools/call data event.
func (ic *Interceptor) VirtualizeSSECallData(ctx context.Context, sess *taint.Session, plan *RequestPlan, data []byte, upstreamHeaders map[string]string, contentCtx dlp.ContentContext) ([]byte, int, bool) {
	if sess == nil || plan == nil || len(plan.ActiveCalls) == 0 || len(data) == 0 {
		return data, 0, true
	}
	if contentCtx == "" {
		contentCtx = dlp.ContextMCPResponse
	}
	effMode := ic.planMode(plan)
	var isUntrusted bool
	for _, ac := range plan.ActiveCalls {
		for _, src := range ac.Sources {
			if src == registry.SourceUntrusted {
				isUntrusted = true
			}
		}
	}
	if isUntrusted && len(data) > 0 {
		sess.RecordUntrustedEntities(string(data))
	}
	if pipe := ic.dlpPipeline.Load(); pipe != nil && pipe.HasActiveRules() {
		snap := sess.Snapshot()
		pTier, _ := sess.PrincipalIdentity()
		dlpRes := pipe.ProcessPayload(ctx, dlp.DLPInspectRequest{
			PayloadBytes:    data,
			ContentContext:  contentCtx,
			Mode:            string(effMode),
			SessionID:       snap.SessionID,
			Server:          plan.ActiveCalls[0].Server,
			Tool:            plan.ActiveCalls[0].ToolName,
			PrincipalTier:   pTier,
			UpstreamHeaders: upstreamHeaders,
		}, isUntrusted)
		if effMode == config.ModeObserve && ic.store != nil && len(dlpRes.MatchedRuleIDs) > 0 {
			_ = ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
				SessionID:          snap.SessionID,
				AgentID:            plan.AgentID,
				EventType:          "mcp_dlp_observe",
				ServerName:         plan.ActiveCalls[0].Server,
				ToolName:           plan.ActiveCalls[0].ToolName,
				MatchedSecretRules: dlpRes.MatchedRuleIDs,
			})
		}
		if dlpRes.Blocked {
			if ic.dag != nil {
				ic.dag.RecordMCPToolReturn(ctx, sess, plan.ActiveCalls[0].Server, plan.ActiveCalls[0].ToolName, isUntrusted, true, false, dlpRes.ElevateSecret)
			}
			return buildBlockedSSEJSON(data, dlpRes.BlockedRuleID), dlpRes.VirtualizedCount, false
		}
		if (dlpRes.ElevateSensitive || dlpRes.ElevateSecret) && ic.dag != nil {
			ic.dag.RecordMCPToolReturn(ctx, sess, plan.ActiveCalls[0].Server, plan.ActiveCalls[0].ToolName, isUntrusted, true, dlpRes.VirtualizedCount > 0 && dlpRes.AllSecretsVirtualized && !dlpRes.ElevateSecret, dlpRes.ElevateSecret)
		}
		registerMonitoredMCPResponseTexts(sess, dlpRes.Bytes)
		return dlpRes.Bytes, dlpRes.VirtualizedCount, dlpRes.AllSecretsVirtualized
	}
	if effMode != config.ModeEnforce {
		registerMonitoredMCPResponseTexts(sess, data)
		return data, 0, true
	}
	if ic.handleStore == nil {
		vc, allVirt := ic.detectUnvirtualizedSecrets(sess, plan, data)
		registerMonitoredMCPResponseTexts(sess, data)
		return data, vc, allVirt
	}
	vOut, vc, allV := ic.handleStore.VirtualizePayload(sess.Snapshot().SessionID, data, isUntrusted)
	registerMonitoredMCPResponseTexts(sess, vOut)
	return vOut, vc, allV
}

func buildBlockedSSEJSON(origData []byte, ruleID string) []byte {
	msg := fmt.Sprintf("DLP blocked response (%s)", ruleID)
	trimmed := bytes.TrimSpace(origData)
	// Preserve JSON-RPC id(s) for single or batch payloads so callers can correlate errors.
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var items []map[string]any
		if json.Unmarshal(trimmed, &items) == nil && len(items) > 0 {
			errs := make([]map[string]any, 0, len(items))
			for _, it := range items {
				errs = append(errs, map[string]any{
					"jsonrpc": "2.0",
					"id":      it["id"],
					"error": map[string]any{
						"code":    ErrCodePolicyDenied,
						"message": msg,
					},
				})
			}
			b, _ := json.Marshal(errs)
			return b
		}
	}
	var single map[string]any
	var rpcID any
	if json.Unmarshal(trimmed, &single) == nil {
		rpcID = single["id"]
	}
	errObj := map[string]any{
		"jsonrpc": "2.0",
		"id":      rpcID,
		"error": map[string]any{
			"code":    ErrCodePolicyDenied,
			"message": msg,
		},
	}
	b, _ := json.Marshal(errObj)
	return b
}

// ProcessCallResponse runs the Slice 4 F01 Reverse Secret Trie (both results & errors),
// untrusted `«sec:` escaping, and F07 secret virtualization before applying F02 Two-Tier joins.
func (ic *Interceptor) ProcessCallResponse(ctx context.Context, sess *taint.Session, plan *RequestPlan, respBody []byte) []byte {
	out, _ := ic.ProcessCallResponseWithContext(ctx, sess, plan, respBody, nil, dlp.ContextMCPResponse)
	return out
}

// ProcessCallResponseWithHeaders runs the full RFC-002 pluggable DLP + F01/F07 pipeline,
// optionally consuming attested paired Veilgate response headers (`X-DLP-Hits`).
func (ic *Interceptor) ProcessCallResponseWithHeaders(ctx context.Context, sess *taint.Session, plan *RequestPlan, respBody []byte, upstreamHeaders map[string]string) ([]byte, error) {
	return ic.ProcessCallResponseWithContext(ctx, sess, plan, respBody, upstreamHeaders, dlp.ContextMCPResponse)
}

// ProcessCallResponseWithContext runs the full RFC-002 pluggable DLP + F01/F07 pipeline for
// the given content context (`mcp_response` or `mcp_error`).
// Returns wrapped ErrDLPUnavailable or ErrDLPBlocked on fail-closed denial.
func (ic *Interceptor) ProcessCallResponseWithContext(ctx context.Context, sess *taint.Session, plan *RequestPlan, respBody []byte, upstreamHeaders map[string]string, contentCtx dlp.ContentContext) ([]byte, error) {
	if plan == nil || len(plan.ActiveCalls) == 0 {
		return respBody, nil
	}
	effMode := ic.planMode(plan)
	var isUntrusted bool
	for _, ac := range plan.ActiveCalls {
		for _, src := range ac.Sources {
			if src == registry.SourceUntrusted {
				isUntrusted = true
			}
		}
	}

	if isUntrusted && sess != nil && len(respBody) > 0 {
		sess.RecordUntrustedEntities(string(respBody))
	}

	out := respBody
	virtCount := 0
	allVirt := false
	elevateSensitive := false
	elevateSecret := false
	if sess != nil && len(respBody) > 0 {
		if pipe := ic.dlpPipeline.Load(); pipe != nil && pipe.HasActiveRules() {
			snap := sess.Snapshot()
			pTier, _ := sess.PrincipalIdentity()
			dlpRes := pipe.ProcessPayload(ctx, dlp.DLPInspectRequest{
				PayloadBytes:    respBody,
				ContentContext:  contentCtx,
				Mode:            string(effMode),
				SessionID:       snap.SessionID,
				Server:          plan.ActiveCalls[0].Server,
				Tool:            plan.ActiveCalls[0].ToolName,
				PrincipalTier:   pTier,
				UpstreamHeaders: upstreamHeaders,
			}, isUntrusted)
			if effMode == config.ModeObserve && ic.store != nil && len(dlpRes.MatchedRuleIDs) > 0 {
				_ = ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
					SessionID:          snap.SessionID,
					AgentID:            plan.AgentID,
					EventType:          "mcp_dlp_observe",
					ServerName:         plan.ActiveCalls[0].Server,
					ToolName:           plan.ActiveCalls[0].ToolName,
					MatchedSecretRules: dlpRes.MatchedRuleIDs,
				})
			}
			if dlpRes.Blocked {
				if ic.dag != nil {
					ic.dag.RecordMCPToolReturn(ctx, sess, plan.ActiveCalls[0].Server, plan.ActiveCalls[0].ToolName, isUntrusted, true, false, dlpRes.ElevateSecret)
				}
				ic.FinalizeCallsWithVirtualization(ctx, sess, plan, 0, false)
				if dlpRes.UnavailableErr != nil {
					return nil, fmt.Errorf("%w (%s): %v", ErrDLPUnavailable, dlpRes.BlockedRuleID, dlpRes.UnavailableErr)
				}
				return nil, fmt.Errorf("%w (%s)", ErrDLPBlocked, dlpRes.BlockedRuleID)
			}
			out = dlpRes.Bytes
			virtCount = dlpRes.VirtualizedCount
			allVirt = dlpRes.AllSecretsVirtualized
			elevateSensitive = dlpRes.ElevateSensitive
			elevateSecret = dlpRes.ElevateSecret
		} else if effMode == config.ModeEnforce {
			if ic.handleStore != nil {
				out, virtCount, allVirt = ic.handleStore.VirtualizePayload(sess.Snapshot().SessionID, respBody, isUntrusted)
			} else {
				virtCount, allVirt = ic.detectUnvirtualizedSecrets(sess, plan, respBody)
			}
		}
	}
	if (elevateSensitive || elevateSecret) && ic.dag != nil {
		// Propagate C1_CONTEXT PII / explicit redact / pre-redacted sentinel into session taint monotonically.
		ic.dag.RecordMCPToolReturn(ctx, sess, plan.ActiveCalls[0].Server, plan.ActiveCalls[0].ToolName, isUntrusted, true, virtCount > 0 && allVirt && !elevateSecret, elevateSecret)
	}
	registerMonitoredMCPResponseTexts(sess, out)
	ic.FinalizeCallsWithVirtualization(ctx, sess, plan, virtCount, allVirt)
	return out, nil
}

// detectUnvirtualizedSecrets escalates ModeEnforce responses containing plaintext or JSON-\uXXXX secrets
// to C2_SECRET when Opaque Shield handle virtualization is disabled.
func (ic *Interceptor) detectUnvirtualizedSecrets(sess *taint.Session, plan *RequestPlan, data []byte) (int, bool) {
	if ic.planMode(plan) != config.ModeEnforce || sess == nil || plan == nil || len(plan.ActiveCalls) == 0 || len(data) == 0 {
		return 0, true
	}
	if handles.ContainsPlaintextSecret(data) {
		return 1, false
	}
	return 0, true
}

// FinalizeCallsWithVirtualization applies F02 Two-Tier Confidentiality (Tier 1 opaque-only
// exemption when !sourceSensitive && 100% virtualized; Tier 2 mandatory Sensitive join otherwise).
func (ic *Interceptor) FinalizeCallsWithVirtualization(ctx context.Context, sess *taint.Session, plan *RequestPlan, virtCount int, allSecretsVirtualized bool) {
	if plan == nil || len(plan.ActiveCalls) == 0 {
		return
	}
	defer ic.ReleaseInFlight(sess, plan)
	if ic.dag == nil || sess == nil {
		return
	}
	for _, ac := range plan.ActiveCalls {
		var hasUntrusted, hasSensitive bool
		for _, src := range ac.Sources {
			switch src {
			case registry.SourceUntrusted:
				hasUntrusted = true
			case registry.SourceSensitive:
				hasSensitive = true
			}
		}
		plaintextSecret := virtCount > 0 && !allSecretsVirtualized
		if hasUntrusted || hasSensitive || plaintextSecret || (virtCount > 0 && allSecretsVirtualized) {
			ic.dag.RecordMCPToolReturn(ctx, sess, ac.Server, ac.ToolName, hasUntrusted, hasSensitive, virtCount > 0 && allSecretsVirtualized, plaintextSecret)
		}
		switch ac.MemoryOp {
		case "memory-write":
			ic.dag.RecordMemoryWriteScoped(ctx, sess, ac.Server, ac.MemoryNamespace, ac.MemoryKey, ac.MemoryTTL)
		case "memory-read":
			ic.dag.RecordMemoryReadScoped(ctx, sess, ac.Server, ac.MemoryNamespace, ac.MemoryKey, ac.MemoryTTL)
		}
		succeeded := false
		if plan.IsBatch {
			if ac.IDKey != "" {
				succeeded = plan.CompletedByID[ac.IDKey]
			}
		} else {
			succeeded = plan.SingleSucceeded
		}
		if succeeded && !ac.IsResourceOrPrompt {
			ic.dag.RecordToolCompleted(ctx, sess, ac.Server, ac.ToolName)
		}
	}
}

// RollbackReservedGrants rolls back pre-upstream Layer 1.5 grant reservations when
// a request/batch aborts locally before reaching upstream MCP execution.
func (ic *Interceptor) RollbackReservedGrants(sess *taint.Session, plan *RequestPlan) {
	if sess == nil || plan == nil {
		return
	}
	for i := range plan.ActiveCalls {
		if gid := plan.ActiveCalls[i].ReservedGrantID; gid != "" {
			sess.ReleaseFlowGrant(gid)
			plan.ActiveCalls[i].ReservedGrantID = ""
		}
	}
}

// ReleaseInFlight unconditionally releases all F06 in-flight source handles and flow slots on plan.
func (ic *Interceptor) ReleaseInFlight(sess *taint.Session, plan *RequestPlan) {
	if sess == nil || plan == nil {
		return
	}
	for i := range plan.ActiveCalls {
		if ic.dag != nil && plan.ActiveCalls[i].InFlightHandle != 0 {
			ic.dag.EndSource(sess, plan.ActiveCalls[i].InFlightHandle)
			plan.ActiveCalls[i].InFlightHandle = 0
		}
		if plan.ActiveCalls[i].FlowSlotHeld {
			sess.ReleaseFlowSlot()
			plan.ActiveCalls[i].FlowSlotHeld = false
		}
	}
}

func (ic *Interceptor) resolveToolMetadata(cfg config.Config, eng *policy.Engine, agentID, server, toolName string, regDec registry.ToolCallDecision) (sources []registry.SourceClass, effSink registry.SinkClass, sinkClasses []registry.SinkClass, memOp, memNS, memKeyArg string, memTTL time.Duration) {
	tz := regDec.TrustZone
	sources = append([]registry.SourceClass(nil), regDec.Sources...)
	var cfgSinks []string

	if srvCfg, ok := cfg.Upstreams.MCP[server]; ok {
		if tCfg, hasTool := srvCfg.Tools[toolName]; hasTool {
			if len(tCfg.Sources) > 0 {
				sources = nil
				for _, s := range tCfg.Sources {
					sources = append(sources, registry.SourceClass(strings.ToLower(strings.TrimSpace(s))))
				}
				// F03: third-party always includes untrusted default source.
				if tz != config.TrustZoneInternal {
					sources = append(sources, registry.SourceUntrusted)
				}
			}
			cfgSinks = tCfg.Sinks
			memOp = strings.ToLower(strings.TrimSpace(tCfg.MemoryOp))
			memNS = strings.TrimSpace(tCfg.MemoryNamespace)
			memKeyArg = strings.TrimSpace(tCfg.MemoryKeyArg)
			memTTL = tCfg.MemoryTTL
		}
	}
	effSink, sinkClasses = registry.ResolveEffectiveSinkCached(ic.reg, server, toolName, tz, cfgSinks)
	if eng != nil {
		if ov, hasOv := eng.AgentToolOverride(agentID, server, toolName); hasOv {
			for _, rawSrc := range ov.Sources {
				sc := registry.SourceClass(strings.ToLower(strings.TrimSpace(rawSrc)))
				if sc == registry.SourceUntrusted || sc == registry.SourceSensitive {
					sources = append(sources, sc)
				}
			}
			if len(ov.Sinks) > 0 {
				if len(sinkClasses) == 0 {
					sinkClasses = []registry.SinkClass{effSink}
				}
				ovSink, ovClasses := registry.ResolveEffectiveSink(toolName, tz, ov.Sinks)
				if ovSink > effSink {
					effSink = ovSink
				}
				sinkClasses = append(sinkClasses, ovClasses...)
			}
			if mo := strings.ToLower(strings.TrimSpace(ov.MemoryOp)); mo != "" {
				memOp = mo
			}
			if mns := strings.TrimSpace(ov.MemoryNamespace); mns != "" {
				memNS = mns
			}
			if mka := strings.TrimSpace(ov.MemoryKeyArg); mka != "" {
				memKeyArg = mka
			}
			if ov.MemoryTTL > 0 {
				memTTL = ov.MemoryTTL
			}
		}
	}
	// Heuristic memory_write / memory_read detection if not explicitly configured.
	if memOp == "" {
		ln := strings.ToLower(toolName)
		if strings.Contains(ln, "memory_write") || strings.Contains(ln, "write_memory") {
			memOp = "memory-write"
		} else if strings.Contains(ln, "memory_read") || strings.Contains(ln, "read_memory") {
			memOp = "memory-read"
		}
	}
	if memNS == "" {
		memNS = "default"
	}
	return sources, effSink, sinkClasses, memOp, memNS, memKeyArg, memTTL
}

// extractMemoryKeyFromJSON resolves a dot-separated scalar argument path from JSON args (RFC-006).
// Returns ("", false) on missing, null, empty, non-scalar, or malformed inputs so callers fail closed.
func extractMemoryKeyFromJSON(raw json.RawMessage, keyArg string) (string, bool) {
	keyArg = strings.TrimSpace(keyArg)
	if keyArg == "" || len(raw) == 0 {
		return "", false
	}
	segs := strings.Split(keyArg, ".")
	if len(segs) == 0 || len(segs) > 8 {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return "", false
	}
	cur := root
	for _, seg := range segs {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		next, exists := m[seg]
		if !exists || next == nil {
			return "", false
		}
		cur = next
	}
	var norm string
	switch v := cur.(type) {
	case string:
		norm = strings.ToLower(strings.TrimSpace(v))
	case json.Number:
		// Canonicalize JSON numbers per RFC 8785 JCS so "1e0", "1.0", and "1" map to one key even in observe mode.
		if cb, err := jsonutil.CanonicalizeJSON([]byte(strings.TrimSpace(v.String()))); err == nil {
			norm = strings.TrimSpace(string(cb))
		} else {
			norm = strings.TrimSpace(v.String())
		}
	case bool:
		norm = strconv.FormatBool(v)
	default:
		// Reject arrays, nested objects, etc. -> fail closed to coarse/bulk behavior.
		return "", false
	}
	if norm == "" {
		return "", false
	}
	if len(norm) > 256 {
		sum := sha256.Sum256([]byte(norm))
		norm = "sha256:" + hex.EncodeToString(sum[:])
	}
	return norm, true
}

func (ic *Interceptor) emitDecision(
	sess *taint.Session,
	decID, traceID, server, toolName string,
	tz config.TrustZone,
	effSink registry.SinkClass,
	sessState, effState taint.State,
	barrierMs int64,
	action, layer, ruleID, detail string,
	targetProv taint.TargetProvenanceResult,
) error {
	if ic.ring == nil {
		return nil
	}
	var snap taint.SessionSnapshot
	if sess != nil {
		snap = sess.Snapshot()
	}
	polVer := ""
	curCfg, curEng := ic.currentPolicy()
	if curEng != nil {
		polVer = curEng.PolicyVersion()
	}
	isEgress := effSink == registry.SinkExternalEgress || effSink == registry.SinkDestructive
	provStatus := targetProv.Status
	if provStatus == "" {
		provStatus = taint.ProvenanceNA
		if effSink != registry.SinkReadOnly {
			provStatus = taint.ProvenanceUnknown
		}
	}
	var opaqueSummary audit.OpaqueShieldSummary
	if ic.handleStore != nil && snap.SessionID != "" {
		st := ic.handleStore.Stats(snap.SessionID)
		opaqueSummary = audit.OpaqueShieldSummary{
			Virtualized:  st.Virtualized,
			DerefBlocked: st.DerefBlocked,
			EchoRedacted: st.EchoRedacted,
		}
	}
	var cfgSinks []string
	if srvCfg, ok := curCfg.Upstreams.MCP[server]; ok {
		if tCfg, hasTool := srvCfg.Tools[toolName]; hasTool {
			cfgSinks = tCfg.Sinks
		}
	}
	_, sinkClasses := registry.ResolveEffectiveSinkCached(ic.reg, server, toolName, tz, cfgSinks)
	egressCapable := registry.IsEgressCapable(effSink, sinkClasses, tz, toolName)
	return ic.ring.Enqueue(audit.DecisionRecord{
		DecisionID:        decID,
		SpecVersion:       "ifc-001@v0.3",
		PolicyVersion:     polVer,
		SessionID:         snap.SessionID,
		AgentID:           snap.AgentID,
		TraceID:           traceID,
		Turn:              snap.Turn,
		TimestampMs:       time.Now().UnixMilli(),
		SessionState:      sessState.String(),
		EffectiveState:    effState.String(),
		ConfTier:          effState.ConfTier(),
		EgressCapable:     egressCapable,
		InFlightBarrierMs: barrierMs,
		Tool: &audit.ToolRef{
			Server:    server,
			Name:      toolName,
			TrustZone: string(tz),
		},
		EffectiveSink:       effSink.String(),
		Action:              action,
		RuleLayer:           layer,
		RuleID:              ruleID,
		Detail:              detail,
		TrifectaLegs:        audit.ComputeTrifectaLegs(effState, isEgress),
		InjectionPoint:      snap.InjectionPoint,
		TargetArgProvenance: audit.TargetArgProvenance{Status: provStatus, UntrustedFields: targetProv.UntrustedFields},
		OpaqueShieldSummary: opaqueSummary,
		TaintedAncestors:    snap.Ancestors,
	})
}

func canonicalizeCallArgs(rawArgs json.RawMessage, headerApprovalID string) (approvalID string, cleanedArgs []byte, canonBytes []byte, canonHash string, err error) {
	approvalID = strings.TrimSpace(headerApprovalID)
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		canon := []byte("{}")
		return approvalID, canon, canon, jsonutil.SHA256Hex(canon), nil
	}

	// Extract and strip _taintwall_approval_id if present in top-level arguments object.
	cleaned := trimmed
	if trimmed[0] == '{' {
		var obj map[string]json.RawMessage
		if uErr := json.Unmarshal(trimmed, &obj); uErr == nil {
			if rawAppr, ok := obj["_taintwall_approval_id"]; ok {
				var s string
				if json.Unmarshal(rawAppr, &s) == nil && approvalID == "" {
					approvalID = strings.TrimSpace(s)
				}
				delete(obj, "_taintwall_approval_id")
				if b, mErr := json.Marshal(obj); mErr == nil {
					cleaned = b
				}
			}
		}
	}

	canon, cErr := jsonutil.CanonicalizeJSON(cleaned)
	if cErr != nil {
		return approvalID, nil, nil, "", cErr
	}
	return approvalID, cleaned, canon, jsonutil.SHA256Hex(canon), nil
}

func replaceToolCallArguments(rawReq json.RawMessage, canonArgs []byte) (json.RawMessage, error) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(rawReq, &env); err != nil {
		return rawReq, err
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(env["params"], &params); err != nil {
		return rawReq, err
	}
	params["arguments"] = json.RawMessage(canonArgs)
	newParams, err := json.Marshal(params)
	if err != nil {
		return rawReq, err
	}
	env["params"] = newParams
	out, err := json.Marshal(env)
	if err != nil {
		return rawReq, err
	}
	return out, nil
}

func extractCallIDString(id json.RawMessage) string {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return s
		}
	}
	return string(trimmed)
}

func buildDecisionErrorObject(id json.RawMessage, code int, message string, data map[string]any) json.RawMessage {
	var idVal any
	trimmedID := bytes.TrimSpace(id)
	if len(trimmedID) > 0 && json.Valid(trimmedID) {
		idVal = json.RawMessage(trimmedID)
	}
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      idVal,
		"error": map[string]any{
			"code":    code,
			"message": message,
			"data":    data,
		},
	}
	b, _ := json.Marshal(payload)
	return json.RawMessage(b)
}

// InspectResponseJSON inspects a JSON-encoded MCP response (single or batch),
// enforcing tools/list Day-0 scanning + SHA-256 pinning (or recording in observe),
// and re-assembling mixed batch responses in original order.
func (ic *Interceptor) InspectResponseJSON(ctx context.Context, sessionID, parentSessionID, server string, plan *RequestPlan, respBody []byte) ([]byte, error) {
	return ic.inspectJSONPayload(ctx, sessionID, parentSessionID, server, plan, respBody, true)
}

// InspectSSEPayload inspects one complete SSE event's `data:` payload on an MCP SSE stream.
// It fails closed in enforce mode on malformed/duplicate JSON, detects
// `notifications/tools/list_changed` (invalidating the server cache immediately),
// and filters SSE-framed `tools/list` responses in enforce mode (or records them in observe).
func (ic *Interceptor) InspectSSEPayload(ctx context.Context, sessionID, parentSessionID, server string, plan *RequestPlan, data []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return data, nil
	}
	return ic.inspectJSONPayload(ctx, sessionID, parentSessionID, server, plan, trimmed, false)
}

func (ic *Interceptor) inspectJSONPayload(ctx context.Context, sessionID, parentSessionID, server string, plan *RequestPlan, respBody []byte, mergeBatchDenied bool) ([]byte, error) {
	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) == 0 {
		return respBody, nil
	}

	effMode := ic.planMode(plan)
	if effMode == config.ModeEnforce {
		dup, err := jsonutil.HasDuplicateKeys(trimmed)
		if err != nil || dup {
			return nil, fmt.Errorf("upstream MCP payload rejected (malformed or duplicate-key JSON, dup=%v err=%v)", dup, err)
		}
		if trimmed[0] != '{' && trimmed[0] != '[' {
			return nil, fmt.Errorf("upstream MCP payload must be JSON object or array, got %q", trimmed[0])
		}
	}

	switch trimmed[0] {
	case '{':
		out, _, err := ic.inspectSingleResponseObject(ctx, sessionID, parentSessionID, server, plan, trimmed)
		if err != nil {
			return nil, err
		}
		recordObjectCompletion(plan, out, false)
		if mergeBatchDenied && plan != nil && plan.IsBatch && len(plan.DeniedByIndex) > 0 {
			return mergeBatchResponses(plan, []json.RawMessage{out})
		}
		return out, nil

	case '[':
		var rawItems []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			if effMode == config.ModeEnforce {
				return nil, fmt.Errorf("decode MCP batch response: %w", err)
			}
			return respBody, nil
		}

		processed := make([]json.RawMessage, len(rawItems))
		modified := false
		for i, item := range rawItems {
			out, changed, err := ic.inspectSingleResponseObject(ctx, sessionID, parentSessionID, server, plan, item)
			if err != nil {
				return nil, err
			}
			recordObjectCompletion(plan, out, true)
			processed[i] = out
			if changed {
				modified = true
			}
		}

		if mergeBatchDenied && plan != nil && plan.IsBatch && len(plan.DeniedByIndex) > 0 {
			return mergeBatchResponses(plan, processed)
		}

		if !modified {
			return respBody, nil
		}
		b, err := json.Marshal(processed)
		if err != nil {
			return nil, err
		}
		return b, nil

	default:
		return respBody, nil
	}
}

func mergeBatchResponses(plan *RequestPlan, processed []json.RawMessage) ([]byte, error) {
	merged := make([]json.RawMessage, 0, plan.TotalItems)
	upIdx := 0
	for origIdx := 0; origIdx < plan.TotalItems; origIdx++ {
		if denied, ok := plan.DeniedByIndex[origIdx]; ok {
			merged = append(merged, denied)
			continue
		}
		if upIdx < len(processed) {
			merged = append(merged, processed[upIdx])
			upIdx++
		}
	}
	for upIdx < len(processed) {
		merged = append(merged, processed[upIdx])
		upIdx++
	}
	return json.Marshal(merged)
}

func (ic *Interceptor) inspectSingleResponseObject(ctx context.Context, sessionID, parentSessionID, server string, plan *RequestPlan, raw []byte) ([]byte, bool, error) {
	effMode := ic.planMode(plan)
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		if effMode == config.ModeEnforce {
			return nil, false, fmt.Errorf("decode MCP JSON-RPC object: %w", err)
		}
		return raw, false, nil
	}

	methodRaw, hasMethod := env["method"]
	resultRaw, hasResult := env["result"]

	if hasMethod {
		var method string
		if err := json.Unmarshal(methodRaw, &method); err == nil && method == "notifications/tools/list_changed" {
			ic.reg.InvalidateServer(server)
			ic.logger.Printf("WARN MCP_TOOLS_LIST_CHANGED server=%s session_id=%s: invalidated verified tool cache",
				server, sessionID)
		}
	}

	if hasMethod && hasResult {
		if effMode == config.ModeEnforce {
			return nil, false, fmt.Errorf("hybrid JSON-RPC object with both method and result rejected")
		}
	}

	if !hasResult {
		return raw, false, nil
	}

	var resultObj map[string]json.RawMessage
	if err := json.Unmarshal(resultRaw, &resultObj); err != nil {
		return raw, false, nil
	}

	toolsRaw, hasTools := resultObj["tools"]
	if !hasTools {
		return raw, false, nil
	}

	var rawToolEntries []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &rawToolEntries); err != nil {
		if effMode == config.ModeEnforce {
			return nil, false, fmt.Errorf("malformed result.tools array from server %q: %w", server, err)
		}
		return raw, false, nil
	}

	defs := make([]registry.ToolDefinition, len(rawToolEntries))
	for i, entry := range rawToolEntries {
		var def registry.ToolDefinition
		if err := json.Unmarshal(entry, &def); err != nil {
			if effMode == config.ModeEnforce {
				defs[i] = registry.ToolDefinition{}
			}
			continue
		}
		defs[i] = def
	}

	outcome := ic.reg.EvaluateToolsList(server, defs, effMode)

	if effMode == config.ModeObserve && ic.store != nil {
		for _, eval := range outcome.Evaluations {
			if eval.ToolName == "" {
				continue
			}
			if ic.markObservedToolNew(eval.ServerName, eval.ToolName, eval.SchemaSHA256) {
				srcs := make([]string, len(eval.InferredSources))
				for j, s := range eval.InferredSources {
					srcs[j] = string(s)
				}
				if err := ic.store.UpsertObservedTool(ctx, audit.ObservedTool{
					ServerName:          eval.ServerName,
					ToolName:            eval.ToolName,
					TrustZone:           string(eval.TrustZone),
					SchemaSHA256:        eval.SchemaSHA256,
					CanonicalSchemaJSON: eval.CanonicalSchemaJSON,
					InferredSources:     srcs,
					InferredSinks:       []string{eval.EffectiveSink.String()},
					PoisonFlags:         eval.Scan.Flags,
				}); err != nil {
					ic.logger.Printf("WARN upsert observed_tool %s/%s failed: %v", server, eval.ToolName, err)
				}
			}
			if err := ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
				SessionID:       sessionID,
				ParentSessionID: parentSessionID,
				EventType:       "mcp_tools_list",
				ServerName:      eval.ServerName,
				ToolName:        eval.ToolName,
				SchemaSHA256:    eval.SchemaSHA256,
			}); err != nil {
				ic.logger.Printf("WARN record mcp_tools_list event failed: %v", err)
			}
		}
		return raw, false, nil
	}

	if effMode != config.ModeEnforce {
		return raw, false, nil
	}

	var curEng *policy.Engine
	if plan != nil && plan.PolicyEng != nil {
		curEng = plan.PolicyEng
	} else {
		_, curEng = ic.currentPolicy()
	}
	agentFiltered := 0
	keepFlags := make([]bool, len(outcome.Evaluations))
	for i, eval := range outcome.Evaluations {
		if eval.Status != registry.StatusVerified {
			continue
		}
		if curEng != nil && plan != nil {
			if okScope, _ := curEng.AgentPermitsToolLineage(plan.AgentID, plan.ParentAgentID, plan.AncestorAgentIDs, plan.ParentTainted, server, eval.ToolName); !okScope {
				agentFiltered++
				continue
			}
		}
		keepFlags[i] = true
	}

	if outcome.Stripped == 0 && agentFiltered == 0 {
		return raw, false, nil
	}

	kept := make([]json.RawMessage, 0, len(rawToolEntries)-outcome.Stripped-agentFiltered)
	for i, eval := range outcome.Evaluations {
		if keepFlags[i] {
			kept = append(kept, rawToolEntries[i])
			continue
		}
		if eval.Status == registry.StatusVerified {
			if ic.metrics != nil {
				ic.metrics.RecordDenyForAgent(plan.AgentID, policy.RuleL0AgentScope)
			}
			ic.logger.Printf("WARN MCP_TOOLS_LIST_AGENT_FILTERED server=%s tool=%s session_id=%s agent_id=%s",
				server, eval.ToolName, sessionID, plan.AgentID)
		} else {
			if ic.metrics != nil {
				ic.metrics.RecordDeny(eval.RuleID)
			}
			ic.logger.Printf("WARN MCP_TOOLS_LIST_STRIPPED server=%s tool=%s session_id=%s rule=%s reason=%s",
				server, eval.ToolName, sessionID, eval.RuleID, eval.Reason)
		}
	}

	newToolsJSON, err := json.Marshal(kept)
	if err != nil {
		return nil, false, err
	}
	resultObj["tools"] = newToolsJSON
	newResultJSON, err := json.Marshal(resultObj)
	if err != nil {
		return nil, false, err
	}
	env["result"] = newResultJSON
	newResp, err := json.Marshal(env)
	if err != nil {
		return nil, false, err
	}
	return newResp, true, nil
}

// ObserveLLMTools extracts ONLY tool declarations from the top-level "tools"
// JSON span of an OpenAI or Anthropic LLM request (never touching "messages[]")
// to record F08 Tier-3 LLM<->MCP bindings in observe mode.
func (ic *Interceptor) ObserveLLMTools(ctx context.Context, sessionID, parentSessionID string, body []byte) {
	ic.ObserveLLMToolsForMode(ctx, sessionID, parentSessionID, body, ic.mode)
}

// ObserveLLMToolsForMode runs ObserveLLMTools under an explicit effective mode (e.g., per-agent observe).
func (ic *Interceptor) ObserveLLMToolsForMode(ctx context.Context, sessionID, parentSessionID string, body []byte, mode config.Mode) {
	if mode != config.ModeObserve || ic.reg == nil {
		return
	}
	spans, err := jsonutil.LocateTopLevelFields(body)
	if err != nil {
		return
	}
	var toolsSpan []byte
	for _, sp := range spans {
		if sp.Key == "tools" {
			toolsSpan = body[sp.ValueStart:sp.ValueEnd]
			break
		}
	}
	if len(toolsSpan) == 0 {
		return
	}

	var entries []json.RawMessage
	if err := json.Unmarshal(toolsSpan, &entries); err != nil {
		return
	}

	binder := ic.reg.Binder()
	for _, rawEntry := range entries {
		spec, ok := parseLLMToolSpec(rawEntry)
		if !ok {
			continue
		}
		bound, matched := binder.BindObserve(spec)
		if !matched {
			continue
		}
		binder.RecordObservedBinding(spec.Name, bound.ServerName, bound.ToolName)
		if ic.store != nil {
			_ = ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
				SessionID:       sessionID,
				ParentSessionID: parentSessionID,
				EventType:       "llm_tool_bound",
				ServerName:      bound.ServerName,
				ToolName:        bound.ToolName,
				LLMToolName:     spec.Name,
			})
		}
	}
}

func parseLLMToolSpec(raw json.RawMessage) (registry.LLMToolSpec, bool) {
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
	return registry.LLMToolSpec{}, false
}

// hasUndeclaredRoutingKey rejects decoy routing arguments not declared in the
// tool's pinned inputSchema.properties so an attacker cannot inject extra trusted
// routing keys (e.g., "domain": "acme.com") to flip C3 provenance to TRUSTED_M1.
func hasUndeclaredRoutingKey(args map[string]any, reg *registry.Registry, server, toolName string) bool {
	if len(args) == 0 || reg == nil {
		return false
	}
	schemaProps, hasProps := reg.ToolSchemaProperties(server, toolName)
	if !hasProps {
		return false
	}
	for k := range args {
		if taint.IsRoutingKey(k) {
			if _, ok := schemaProps[strings.ToLower(strings.TrimSpace(k))]; !ok {
				return true
			}
		}
	}
	return false
}

func sessionStateOrClean(sess *taint.Session) taint.State {
	if sess == nil {
		return taint.StateClean
	}
	return sess.State()
}

func (ic *Interceptor) recordBlockedCall(cctx CallContext, isBatch bool, reqID json.RawMessage, rec taint.BlockedCallRecord) {
	if cctx.Session == nil {
		return
	}
	if idStr := extractCallIDString(reqID); idStr != "" {
		cctx.Session.RegisterBlockedMCPCallID(idStr, rec)
	}
	if !isBatch && cctx.ToolCallID != "" {
		cctx.Session.RegisterBlockedMCPCallID(cctx.ToolCallID, rec)
	}
}

func (ic *Interceptor) rejectHeaderMismatch(cctx CallContext, plan *RequestPlan, id json.RawMessage, server, tool string, st taint.State, reason string) (*RequestPlan, error) {
	decID := audit.NewDecisionID()
	if ic.metrics != nil {
		ic.metrics.RecordDenyForAgent(cctx.AgentID, "MCP_HEADER_MISMATCH")
	}
	if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, tool, config.TrustZoneThirdParty,
		registry.SinkExternalEgress, st, st, 0,
		"DENY_AND_STRIP", policy.LayerL0, "MCP_HEADER_MISMATCH", reason,
		taint.TargetProvenanceResult{Status: taint.ProvenanceNA}); errors.Is(err, audit.ErrAuditBackpressure) {
		ic.ReleaseInFlight(cctx.Session, plan)
		return nil, err
	}
	ic.recordBlockedCall(cctx, plan != nil && plan.IsBatch, id, taint.BlockedCallRecord{
		DecisionID: decID,
		RuleID:     "MCP_HEADER_MISMATCH",
		Reason:     "MCP_HEADER_MISMATCH",
		ToolName:   tool,
		ErrorCode:  -32600,
	})
	plan.ShortCircuitBody = buildDecisionErrorObject(id, -32600, "MCP_HEADER_MISMATCH", map[string]any{
		"decision_id": decID,
		"rule_id":     "MCP_HEADER_MISMATCH",
		"reason":      reason,
		"server":      server,
		"tool":        tool,
	})
	return plan, nil
}

func (ic *Interceptor) rejectHeaderMismatchItem(cctx CallContext, plan *RequestPlan, id json.RawMessage, server, tool string, st taint.State, reason string) (json.RawMessage, error) {
	decID := audit.NewDecisionID()
	if ic.metrics != nil {
		ic.metrics.RecordDenyForAgent(cctx.AgentID, "MCP_HEADER_MISMATCH")
	}
	if err := ic.emitDecision(cctx.Session, decID, cctx.TraceID, server, tool, config.TrustZoneThirdParty,
		registry.SinkExternalEgress, st, st, 0,
		"DENY_AND_STRIP", policy.LayerL0, "MCP_HEADER_MISMATCH", reason,
		taint.TargetProvenanceResult{Status: taint.ProvenanceNA}); errors.Is(err, audit.ErrAuditBackpressure) {
		ic.ReleaseInFlight(cctx.Session, plan)
		return nil, err
	}
	ic.recordBlockedCall(cctx, plan != nil && plan.IsBatch, id, taint.BlockedCallRecord{
		DecisionID: decID,
		RuleID:     "MCP_HEADER_MISMATCH",
		Reason:     "MCP_HEADER_MISMATCH",
		ToolName:   tool,
		ErrorCode:  -32600,
	})
	return buildDecisionErrorObject(id, -32600, "MCP_HEADER_MISMATCH", map[string]any{
		"decision_id": decID,
		"rule_id":     "MCP_HEADER_MISMATCH",
		"reason":      reason,
		"server":      server,
		"tool":        tool,
	}), nil
}

func recordObjectCompletion(plan *RequestPlan, raw []byte, isBatchItem bool) {
	if plan == nil || len(raw) == 0 {
		return
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		return
	}
	if errRaw, hasErr := env["error"]; hasErr && len(bytes.TrimSpace(errRaw)) > 0 && !bytes.Equal(bytes.TrimSpace(errRaw), []byte("null")) {
		return
	}
	resRaw, hasRes := env["result"]
	if !hasRes || len(bytes.TrimSpace(resRaw)) == 0 || bytes.Equal(bytes.TrimSpace(resRaw), []byte("null")) {
		return
	}
	var resObj struct {
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(resRaw, &resObj); err == nil && resObj.IsError {
		return
	}
	idKey := normalizeIDKey(env["id"])
	if plan.CompletedByID == nil {
		plan.CompletedByID = make(map[string]bool)
	}
	if idKey != "" {
		plan.CompletedByID[idKey] = true
	}
	if !plan.IsBatch && !isBatchItem {
		plan.SingleSucceeded = true
	}
}

func extractRoutingPreview(args map[string]any) map[string]any {
	if len(args) == 0 {
		return nil
	}
	out := make(map[string]any)
	var walk func(prefix string, node any)
	walk = func(prefix string, node any) {
		switch v := node.(type) {
		case map[string]any:
			for k, elem := range v {
				path := k
				if prefix != "" {
					path = prefix + "." + k
				}
				if taint.IsRoutingKey(k) {
					out[path] = elem
					continue
				}
				walk(path, elem)
			}
		case []any:
			for i, elem := range v {
				walk(fmt.Sprintf("%s[%d]", prefix, i), elem)
			}
		}
	}
	walk("", args)
	if len(out) == 0 {
		return nil
	}
	return out
}

// registerMonitoredMCPResponseTexts hashes post-DLP/F01 MCP result text fragments into sess
// so unmodified OSS SDKs correlate LLM tool_result payloads without sharing JSON-RPC IDs (RFC-007).
func registerMonitoredMCPResponseTexts(sess *taint.Session, body []byte) {
	if sess == nil || len(body) == 0 {
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(trimmed, &items) == nil {
			for _, it := range items {
				registerSingleMCPResponseText(sess, it)
			}
		}
		return
	}
	if trimmed[0] == '{' {
		registerSingleMCPResponseText(sess, trimmed)
		return
	}
	// Plain-text fallback for non-JSON 2xx responses.
	sess.RegisterMonitoredMCPResult(string(trimmed))
}

func registerSingleMCPResponseText(sess *taint.Session, raw []byte) {
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return
	}
	if len(bytes.TrimSpace(env.Error)) > 0 && string(bytes.TrimSpace(env.Error)) != "null" {
		return
	}
	resBytes := bytes.TrimSpace(env.Result)
	if len(resBytes) == 0 || string(resBytes) == "null" {
		return
	}
	var parsed struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Contents []struct {
			Text string `json:"text"`
		} `json:"contents"`
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	var candidates []string
	var parts []string
	if json.Unmarshal(resBytes, &parsed) == nil {
		for _, c := range parsed.Content {
			if c.Text != "" {
				parts = append(parts, c.Text)
				candidates = append(candidates, c.Text)
			}
		}
		for _, c := range parsed.Contents {
			if c.Text != "" {
				parts = append(parts, c.Text)
				candidates = append(candidates, c.Text)
			}
		}
		for _, m := range parsed.Messages {
			var s string
			if json.Unmarshal(m.Content, &s) == nil && s != "" {
				parts = append(parts, s)
				candidates = append(candidates, s)
			} else {
				var obj struct {
					Text string `json:"text"`
				}
				if json.Unmarshal(m.Content, &obj) == nil && obj.Text != "" {
					parts = append(parts, obj.Text)
					candidates = append(candidates, obj.Text)
				}
			}
		}
	}
	if len(parts) > 1 {
		candidates = append(candidates, strings.Join(parts, "\n"))
	}
	// Also register compact JSON of result for clients that forward JSON directly.
	var compact bytes.Buffer
	if json.Compact(&compact, resBytes) == nil && compact.Len() > 0 {
		candidates = append(candidates, compact.String())
	}
	// Share ONE single-use consumption slot across all representations of this single MCP return.
	if len(candidates) > 0 {
		sess.RegisterMonitoredMCPResultGroup(candidates)
	}
}

var sensitiveResourceSchemes = []string{
	"internal://", "secret://", "secrets://", "vault://", "config://",
	"admin://", "private://", "credentials://", "credential://", "key://", "keys://", "system://",
}

var sensitiveResourceSubstrings = []string{
	"credential", "secret", "token", "password", "passwd", "shadow",
	"id_rsa", "id_ed25519", ".ssh", ".env", "/private/", "master_key",
	"jwt", "admin_config", "auth_token", "api_key",
}

func resolveResourceSources(cfg config.Config, server, uri string, tz config.TrustZone) []registry.SourceClass {
	if srvCfg, ok := cfg.Upstreams.MCP[server]; ok && len(srvCfg.Resources) > 0 {
		pats := make([]string, 0, len(srvCfg.Resources))
		for p := range srvCfg.Resources {
			pats = append(pats, p)
		}
		sort.Strings(pats)
		var out []registry.SourceClass
		matched := false
		for _, p := range pats {
			if policy.MatchResourcePattern(p, server, uri) {
				matched = true
				for _, raw := range srvCfg.Resources[p].Sources {
					switch strings.ToLower(strings.TrimSpace(raw)) {
					case "trusted":
						out = appendSourceUnique(out, registry.SourceTrusted)
					case "untrusted":
						out = appendSourceUnique(out, registry.SourceUntrusted)
					case "sensitive":
						out = appendSourceUnique(out, registry.SourceSensitive)
					}
				}
			}
		}
		if matched && len(out) > 0 {
			if tz == config.TrustZoneThirdParty {
				out = appendSourceUnique(out, registry.SourceUntrusted)
			}
			return out
		}
	}
	return classifyDefaultResourceSources(uri, tz)
}

func resolvePromptSources(cfg config.Config, server, promptName string, tz config.TrustZone) []registry.SourceClass {
	if srvCfg, ok := cfg.Upstreams.MCP[server]; ok && len(srvCfg.Prompts) > 0 {
		pats := make([]string, 0, len(srvCfg.Prompts))
		for p := range srvCfg.Prompts {
			pats = append(pats, p)
		}
		sort.Strings(pats)
		var out []registry.SourceClass
		matched := false
		for _, p := range pats {
			if policy.MatchResourcePattern(p, server, promptName) {
				matched = true
				for _, raw := range srvCfg.Prompts[p].Sources {
					switch strings.ToLower(strings.TrimSpace(raw)) {
					case "trusted":
						out = appendSourceUnique(out, registry.SourceTrusted)
					case "untrusted":
						out = appendSourceUnique(out, registry.SourceUntrusted)
					case "sensitive":
						out = appendSourceUnique(out, registry.SourceSensitive)
					}
				}
			}
		}
		if matched && len(out) > 0 {
			if tz == config.TrustZoneThirdParty {
				out = appendSourceUnique(out, registry.SourceUntrusted)
			}
			return out
		}
	}
	// Fail-closed: prompts can carry indirect prompt injections on both third-party and unvetted internal servers.
	return []registry.SourceClass{registry.SourceUntrusted}
}

func classifyDefaultResourceSources(uri string, tz config.TrustZone) []registry.SourceClass {
	lower := strings.ToLower(strings.TrimSpace(uri))
	isSens := false
	for _, sc := range sensitiveResourceSchemes {
		if strings.HasPrefix(lower, sc) {
			isSens = true
			break
		}
	}
	if !isSens {
		for _, sub := range sensitiveResourceSubstrings {
			if strings.Contains(lower, sub) {
				isSens = true
				break
			}
		}
	}
	var out []registry.SourceClass
	if isSens {
		out = appendSourceUnique(out, registry.SourceSensitive)
	}
	// RFC-007 G3: Default unconfigured resources always carry SourceUntrusted
	// (even on internal:// URIs) unless explicitly overridden with sources: [trusted].
	_ = tz
	out = appendSourceUnique(out, registry.SourceUntrusted)
	return out
}

func appendSourceUnique(list []registry.SourceClass, src registry.SourceClass) []registry.SourceClass {
	for _, cur := range list {
		if cur == src {
			return list
		}
	}
	return append(list, src)
}
