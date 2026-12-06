package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/registry"
)

// RequestPlan tracks per-request MCP inspection state between request and response phases.
type RequestPlan struct {
	IsBatch          bool
	TotalItems       int
	ShortCircuitBody []byte                  // non-nil when entire request is rejected locally
	ForwardBody      []byte                  // body to forward upstream
	DeniedByIndex    map[int]json.RawMessage // locally denied items in a mixed batch
	ForwardedIndices []int                   // original batch indices forwarded upstream
	ExpectToolsList  bool
	ToolsListIDs     map[string]bool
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

// Interceptor enforces Slice 2 MCP pinning, Day-0 poisoning protection,
// notifications/tools/list_changed cache invalidation, and observe-mode telemetry.
type Interceptor struct {
	reg    *registry.Registry
	store  *audit.Store
	mode   config.Mode
	logger *log.Logger
}

// NewInterceptor builds an MCP protocol interceptor.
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

// InspectRequest evaluates an inbound MCP JSON-RPC request (single or batch)
// before forwarding upstream.
func (ic *Interceptor) InspectRequest(ctx context.Context, sessionID, parentSessionID, server string, body []byte) (*RequestPlan, error) {
	reqs, isBatch, err := ParseRequestBody(body)
	if err != nil {
		if ic.mode == config.ModeEnforce {
			return &RequestPlan{
				IsBatch:          isBatch,
				ShortCircuitBody: BuildErrorObject(nil, ErrCodeParseError, "INVALID_JSON_RPC", registry.RuleL0RugPull, err.Error(), server, ""),
			}, nil
		}
		return &RequestPlan{ForwardBody: body, IsBatch: isBatch}, nil
	}

	plan := &RequestPlan{
		IsBatch:       isBatch,
		TotalItems:    len(reqs),
		DeniedByIndex: make(map[int]json.RawMessage),
		ToolsListIDs:  make(map[string]bool),
	}

	var forwardItems []json.RawMessage

	for i, req := range reqs {
		switch req.Method {
		case "tools/list":
			plan.ExpectToolsList = true
			if key := normalizeIDKey(req.ID); key != "" {
				plan.ToolsListIDs[key] = true
			}
			forwardItems = append(forwardItems, req.Raw)
			plan.ForwardedIndices = append(plan.ForwardedIndices, i)

		case "tools/call":
			toolName, rawArgs, parseErr := ParseToolCallParams(req.Params)
			if parseErr != nil {
				if ic.mode == config.ModeEnforce {
					ic.logger.Printf("WARN MCP_TOOL_CALL_DENIED server=%s session_id=%s rule=%s reason=%v",
						server, sessionID, registry.RuleL0RugPull, parseErr)
					plan.DeniedByIndex[i] = BuildErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED",
						registry.RuleL0RugPull, "MALFORMED_TOOL_CALL_PARAMS", server, "")
					continue
				}
				forwardItems = append(forwardItems, req.Raw)
				plan.ForwardedIndices = append(plan.ForwardedIndices, i)
				continue
			}

			dec := ic.reg.CheckToolCall(server, toolName, ic.mode)

			// Observe mode: persist metadata-only event (ZERO raw args or secrets).
			if ic.mode == config.ModeObserve && ic.store != nil {
				argsHash, argKeys, hosts := audit.ExtractArgMetadata(rawArgs)
				if recErr := ic.store.RecordObservedEvent(ctx, audit.ObservedEvent{
					SessionID:       sessionID,
					ParentSessionID: parentSessionID,
					EventType:       "mcp_tools_call",
					ServerName:      server,
					ToolName:        toolName,
					SchemaSHA256:    dec.SchemaSHA256,
					ArgsSHA256:      argsHash,
					ArgKeys:         argKeys,
					EgressHosts:     hosts,
				}); recErr != nil {
					ic.logger.Printf("WARN record observed_event failed: %v", recErr)
				}
			}

			if !dec.Allowed {
				ic.logger.Printf("WARN MCP_TOOL_CALL_DENIED server=%s tool=%s session_id=%s rule=%s reason=%s",
					server, toolName, sessionID, dec.RuleID, dec.Reason)
				plan.DeniedByIndex[i] = BuildErrorObject(req.ID, ErrCodePolicyDenied, "POLICY_DENIED",
					dec.RuleID, dec.Reason, server, toolName)
				continue
			}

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
		plan.ForwardBody = body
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

	// Batch: all items allowed -> forward original body verbatim.
	if len(plan.DeniedByIndex) == 0 {
		plan.ForwardBody = body
		return plan, nil
	}

	// Mixed batch: forward only allowed items; merge denied responses on return.
	b, err := json.Marshal(forwardItems)
	if err != nil {
		return nil, fmt.Errorf("marshal filtered MCP batch: %w", err)
	}
	plan.ForwardBody = b
	return plan, nil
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
	// On SSE responses, mixed-batch denied items are emitted via DeniedBatchSSEFrames preamble.
	return ic.inspectJSONPayload(ctx, sessionID, parentSessionID, server, plan, trimmed, false)
}

func (ic *Interceptor) inspectJSONPayload(ctx context.Context, sessionID, parentSessionID, server string, plan *RequestPlan, respBody []byte, mergeBatchDenied bool) ([]byte, error) {
	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) == 0 {
		return respBody, nil
	}

	// Fail closed in enforce mode on ANY malformed JSON, trailing tokens, or duplicate keys.
	if ic.mode == config.ModeEnforce {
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
		out, _, err := ic.inspectSingleResponseObject(ctx, sessionID, parentSessionID, server, trimmed)
		if err != nil {
			return nil, err
		}
		return out, nil

	case '[':
		var rawItems []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			if ic.mode == config.ModeEnforce {
				return nil, fmt.Errorf("decode MCP batch response: %w", err)
			}
			return respBody, nil
		}

		processed := make([]json.RawMessage, len(rawItems))
		modified := false
		for i, item := range rawItems {
			out, changed, err := ic.inspectSingleResponseObject(ctx, sessionID, parentSessionID, server, item)
			if err != nil {
				return nil, err
			}
			processed[i] = out
			if changed {
				modified = true
			}
		}

		// Merge locally denied items back into original batch order on HTTP JSON batch responses.
		if mergeBatchDenied && plan != nil && plan.IsBatch && len(plan.DeniedByIndex) > 0 {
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
			b, err := json.Marshal(merged)
			if err != nil {
				return nil, err
			}
			return b, nil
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

func (ic *Interceptor) inspectSingleResponseObject(ctx context.Context, sessionID, parentSessionID, server string, raw []byte) ([]byte, bool, error) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		if ic.mode == config.ModeEnforce {
			return nil, false, fmt.Errorf("decode MCP JSON-RPC object: %w", err)
		}
		return raw, false, nil
	}

	methodRaw, hasMethod := env["method"]
	resultRaw, hasResult := env["result"]

	// Always check notifications/tools/list_changed first.
	if hasMethod {
		var method string
		if err := json.Unmarshal(methodRaw, &method); err == nil && method == "notifications/tools/list_changed" {
			ic.reg.InvalidateServer(server)
			ic.logger.Printf("WARN MCP_TOOLS_LIST_CHANGED server=%s session_id=%s: invalidated verified tool cache",
				server, sessionID)
		}
	}

	// Reject hybrid JSON-RPC objects carrying both "method" and "result" in enforce mode
	// to prevent smuggling tools/list payloads inside list_changed notifications.
	if hasMethod && hasResult {
		if ic.mode == config.ModeEnforce {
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
		if ic.mode == config.ModeEnforce {
			return nil, false, fmt.Errorf("malformed result.tools array from server %q: %w", server, err)
		}
		return raw, false, nil
	}

	defs := make([]registry.ToolDefinition, len(rawToolEntries))
	for i, entry := range rawToolEntries {
		var def registry.ToolDefinition
		if err := json.Unmarshal(entry, &def); err != nil {
			if ic.mode == config.ModeEnforce {
				// Leave Name empty so EvaluateToolsList blocks & strips fail-closed.
				defs[i] = registry.ToolDefinition{}
			}
			continue
		}
		defs[i] = def
	}

	outcome := ic.reg.EvaluateToolsList(server, defs, ic.mode)

	// In observe mode, persist observed_tools and metadata-only observed_events to SQLite.
	if ic.mode == config.ModeObserve && ic.store != nil {
		for _, eval := range outcome.Evaluations {
			if eval.ToolName == "" {
				continue
			}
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

	if ic.mode != config.ModeEnforce {
		return raw, false, nil
	}

	// Enforce mode: keep ONLY tools whose evaluation status is StatusVerified (by index, preventing duplicate-name smuggling).
	if outcome.Stripped == 0 {
		return raw, false, nil
	}

	kept := make([]json.RawMessage, 0, len(rawToolEntries)-outcome.Stripped)
	for i, eval := range outcome.Evaluations {
		if eval.Status == registry.StatusVerified {
			kept = append(kept, rawToolEntries[i])
		} else {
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
	if ic.mode != config.ModeObserve || ic.reg == nil {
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
		bound, matched := binder.Bind(spec)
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
	// OpenAI format: {"type":"function","function":{"name":"...","parameters":{...}}}
	var oai struct {
		Type     string `json:"type"`
		Function *struct {
			Name       string          `json:"name"`
			Parameters json.RawMessage `json:"parameters"`
		} `json:"function"`
		// Anthropic format: {"name":"...","input_schema":{...}}
		Name        string          `json:"name"`
		InputSchema json.RawMessage `json:"input_schema"`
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
		return registry.LLMToolSpec{
			Name:       oai.Name,
			Parameters: oai.InputSchema,
		}, true
	}
	return registry.LLMToolSpec{}, false
}
