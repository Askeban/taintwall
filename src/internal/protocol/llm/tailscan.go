// Package llm implements the OpenAI/Anthropic LLM protocol adapter:
//   - F04 incremental messages[] tail byte-scan (UNMONITORED_TOOL_RESULT)
//   - Dual Enforcement raw-byte tools[] splicing + F08 400 guards
//   - F05 bounded streaming Output Exfil FSM (MAX_BUF = 2048 B, fail-closed)
package llm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/taint"
)

var (
	ErrUnmonitoredToolResult  = errors.New("UNMONITORED_TOOL_RESULT")
	ErrPolicyDeniedToolChoice = errors.New("POLICY_DENIED_TOOL_CHOICE")
)

var urlTokenRE = regexp.MustCompile(`https?://[^\s"'<>\]\)]+`)

// TailScanResult summarizes findings from an F04 incremental messages[] scan.
type TailScanResult struct {
	ScannedMessages      int
	UnmonitoredCallIDs   []string
	PlaintextSecretFound bool
	InputTaintHeader     taint.State
	CleanedBody          []byte // non-nil when stealth Unicode Tags/BiDi were stripped on ingress
}

// ScanMessagesTail performs an F04 incremental byte-span scan over ONLY newly
// appended elements of the top-level "messages" array (never unmarshaling prior history).
func ScanMessagesTail(
	ctx context.Context,
	dag *taint.DAG,
	sess *taint.Session,
	body []byte,
	inputTaintHeader string,
	preset config.Preset,
	mode config.Mode,
) (TailScanResult, error) {
	return ScanMessagesTailWithTrustedTargets(ctx, dag, sess, body, inputTaintHeader, preset, mode, nil)
}

// TailScanOptions configures F04 incremental tail scanning with RFC-007 content-hash
// correlation and gated handoff tool verification.
type TailScanOptions struct {
	InputTaintHeader     string
	Preset               config.Preset
	Mode                 config.Mode
	ExtraTrustedTargets  map[string]struct{}
	TraceID              string
	CanCorrelateTrace    bool
	IsHandoffToolAllowed func(toolName string) bool
}

// ScanMessagesTailWithTrustedTargets performs an F04 incremental byte-span scan over ONLY newly
// appended elements of the top-level "messages" array, merging global + per-agent trusted_targets for M1.
func ScanMessagesTailWithTrustedTargets(
	ctx context.Context,
	dag *taint.DAG,
	sess *taint.Session,
	body []byte,
	inputTaintHeader string,
	preset config.Preset,
	mode config.Mode,
	extraTrusted map[string]struct{},
) (TailScanResult, error) {
	return ScanMessagesTailWithOptions(ctx, dag, sess, body, TailScanOptions{
		InputTaintHeader:    inputTaintHeader,
		Preset:              preset,
		Mode:                mode,
		ExtraTrustedTargets: extraTrusted,
	})
}

// ScanMessagesTailWithOptions performs F04 incremental tail scanning with RFC-007 monitored
// MCP result content-hash binding and Gate-D handoff tool checks.
func ScanMessagesTailWithOptions(
	ctx context.Context,
	dag *taint.DAG,
	sess *taint.Session,
	body []byte,
	opts TailScanOptions,
) (TailScanResult, error) {
	inputTaintHeader := opts.InputTaintHeader
	mode := opts.Mode
	extraTrusted := opts.ExtraTrustedTargets
	var res TailScanResult

	// Honor optional X-Taintwall-Input-Taint: untrusted|sensitive header for app-side RAG.
	if hdr := strings.ToLower(strings.TrimSpace(inputTaintHeader)); hdr != "" {
		for _, part := range strings.Split(hdr, ",") {
			switch strings.TrimSpace(part) {
			case "untrusted", "tainted":
				res.InputTaintHeader |= taint.StateTainted
			case "sensitive":
				res.InputTaintHeader |= taint.StateSensitive
			}
		}
		if res.InputTaintHeader != taint.StateClean && dag != nil && sess != nil {
			dag.JoinState(ctx, sess, res.InputTaintHeader, "user_input", "llm", "X-Taintwall-Input-Taint", "")
		}
	}

	spans, err := jsonutil.LocateTopLevelFields(body)
	if err != nil {
		return res, nil
	}
	var msgSpan []byte
	var inputSpan []byte
	var sysSpan []byte
	var instrSpan []byte
	var hasPrevRespID bool
	for _, sp := range spans {
		switch sp.Key {
		case "messages":
			msgSpan = body[sp.ValueStart:sp.ValueEnd]
		case "input":
			inputSpan = body[sp.ValueStart:sp.ValueEnd]
		case "system":
			sysSpan = body[sp.ValueStart:sp.ValueEnd]
		case "instructions":
			instrSpan = body[sp.ValueStart:sp.ValueEnd]
		case "previous_response_id":
			trimmedPrev := bytes.TrimSpace(body[sp.ValueStart:sp.ValueEnd])
			if len(trimmedPrev) > 0 && string(trimmedPrev) != "null" && string(trimmedPrev) != `""` {
				hasPrevRespID = true
			}
		}
	}
	if len(sysSpan) > 0 && sess != nil && sess.State() == taint.StateClean {
		inspectUserOrSystemText(ctx, dag, sess, "system", extractTextContent(sysSpan), extraTrusted, &res)
	}
	if len(instrSpan) > 0 && sess != nil && sess.State() == taint.StateClean {
		inspectUserOrSystemText(ctx, dag, sess, "system", extractTextContent(instrSpan), extraTrusted, &res)
	}

	// OpenAI Responses API supports "input" as either a plain string OR an array of items.
	fieldKey := "messages"
	activeSpan := msgSpan
	if len(activeSpan) == 0 && len(inputSpan) > 0 {
		fieldKey = "input"
		activeSpan = inputSpan
		trimmedIn := bytes.TrimSpace(activeSpan)
		if len(trimmedIn) > 0 && trimmedIn[0] == '"' {
			res.ScannedMessages++
			inspectUserOrSystemText(ctx, dag, sess, "user", extractTextContent(trimmedIn), extraTrusted, &res)
			if mode == config.ModeEnforce {
				if cleanedIn := StripUnicodeStealth(string(activeSpan)); cleanedIn != string(activeSpan) {
					if spliced, spErr := jsonutil.SpliceTopLevel(body, map[string][]byte{"input": []byte(cleanedIn)}, nil); spErr == nil {
						res.CleanedBody = spliced
					}
				}
			}
			return res, nil
		}
	}
	if len(activeSpan) == 0 {
		return res, nil
	}

	elems, err := locateJSONArrayElements(activeSpan)
	if err != nil {
		if mode == config.ModeEnforce {
			return res, fmt.Errorf("malformed %s[] array: %w", fieldKey, err)
		}
		return res, nil
	}
	if len(elems) == 0 {
		return res, nil
	}

	startIdx := 0
	if sess != nil && !hasPrevRespID {
		lastCount, prevHash := sess.GetTailScanState()
		if lastCount > 0 && lastCount <= len(elems) {
			prefixEnd := elems[lastCount-1][1]
			curPrefixHash := sha256.Sum256(activeSpan[:prefixEnd])
			if curPrefixHash == prevHash {
				startIdx = lastCount
			}
		}
	}

	for i := startIdx; i < len(elems); i++ {
		elemBytes := activeSpan[elems[i][0]:elems[i][1]]
		res.ScannedMessages++
		if err := inspectMessageElement(ctx, dag, sess, elemBytes, opts, &res); err != nil {
			return res, err
		}
	}

	if sess != nil && !hasPrevRespID {
		fullEnd := elems[len(elems)-1][1]
		sess.SetTailScanState(len(elems), sha256.Sum256(activeSpan[:fullEnd]))
	}

	// IFC-001 §5: Strip stealth Unicode Tags / BiDi on ingress messages[] / input[] when present.
	if mode == config.ModeEnforce {
		if cleanedMsg := StripUnicodeStealth(string(activeSpan)); cleanedMsg != string(activeSpan) {
			if spliced, spErr := jsonutil.SpliceTopLevel(body, map[string][]byte{fieldKey: []byte(cleanedMsg)}, nil); spErr == nil {
				res.CleanedBody = spliced
			}
		}
	}
	return res, nil
}

func inspectMessageElement(
	ctx context.Context,
	dag *taint.DAG,
	sess *taint.Session,
	elem []byte,
	opts TailScanOptions,
	res *TailScanResult,
) error {
	mode := opts.Mode
	extraTrusted := opts.ExtraTrustedTargets
	var msg struct {
		Type       string          `json:"type"`
		Role       string          `json:"role"`
		Name       string          `json:"name"`
		CallID     string          `json:"call_id"`
		ToolCallID string          `json:"tool_call_id"`
		Content    json.RawMessage `json:"content"`
		Output     json.RawMessage `json:"output"`
		ToolCalls  []struct {
			ID       string `json:"id"`
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(elem, &msg); err != nil {
		if mode == config.ModeEnforce {
			return fmt.Errorf("malformed message element in messages[]: %w", err)
		}
		return nil
	}

	// OpenAI Responses API item types: function_call, function_call_output, computer_call_output, etc.
	switch msg.Type {
	case "function_call":
		if sess != nil && msg.Name != "" {
			sess.RecordHistoricalToolName(msg.Name)
			if cid := msg.CallID; cid != "" {
				sess.RecordLLMToolCallName(cid, msg.Name)
			} else if msg.ToolCallID != "" {
				sess.RecordLLMToolCallName(msg.ToolCallID, msg.Name)
			}
		}
		return nil
	case "function_call_output", "computer_call_output", "local_shell_call_output", "mcp_call", "web_search_call":
		cid := msg.CallID
		if cid == "" {
			cid = msg.ToolCallID
		}
		trimOut := bytes.TrimSpace(msg.Output)
		trimCnt := bytes.TrimSpace(msg.Content)
		hasOut := len(trimOut) > 0 && !bytes.Equal(trimOut, []byte("null"))
		hasCnt := len(trimCnt) > 0 && !bytes.Equal(trimCnt, []byte("null"))
		outText := extractTextContent(msg.Output)
		if outText == "" {
			outText = extractTextContent(msg.Content)
		}
		pureText := false
		if msg.Type == "function_call_output" && isPureTextEnvelope(elem, allowedResponsesFuncOutputKeys) {
			if hasOut && !hasCnt {
				pureText = isPureTextToolContent(msg.Output)
			} else if !hasOut && hasCnt {
				pureText = isPureTextToolContent(msg.Content)
			}
		}
		if err := handleToolResult(ctx, dag, sess, cid, outText, pureText, opts, res); err != nil {
			return err
		}
		return nil
	}

	// Track OpenAI assistant tool_calls names for F08 historical guard and RFC-007 handoff verification.
	for _, tc := range msg.ToolCalls {
		if sess != nil && tc.Function.Name != "" {
			sess.RecordHistoricalToolName(tc.Function.Name)
			if tc.ID != "" {
				sess.RecordLLMToolCallName(tc.ID, tc.Function.Name)
			}
		}
	}

	// OpenAI tool result: role == "tool"
	if msg.Role == "tool" {
		pureText := isPureTextEnvelope(elem, allowedOpenAIToolMsgKeys) && isPureTextToolContent(msg.Content)
		if err := handleToolResult(ctx, dag, sess, msg.ToolCallID, extractTextContent(msg.Content), pureText, opts, res); err != nil {
			return err
		}
		return nil
	}

	// Check Anthropic content blocks individually via []json.RawMessage so one
	// non-string block (e.g. "text": 123) cannot cause typed slice unmarshal to skip tool_result!
	trimmedContent := bytes.TrimSpace(msg.Content)
	if len(trimmedContent) > 0 && trimmedContent[0] == '[' {
		var rawBlocks []json.RawMessage
		if err := json.Unmarshal(trimmedContent, &rawBlocks); err != nil {
			if mode == config.ModeEnforce {
				return fmt.Errorf("malformed content[] array in messages[]: %w", err)
			}
			return nil
		}
		for _, rawBlk := range rawBlocks {
			var blk map[string]json.RawMessage
			if err := json.Unmarshal(rawBlk, &blk); err != nil {
				if mode == config.ModeEnforce {
					return fmt.Errorf("malformed content block in messages[]: %w", err)
				}
				continue
			}
			var blkType string
			if rawT, ok := blk["type"]; ok {
				_ = json.Unmarshal(rawT, &blkType)
			}
			switch blkType {
			case "tool_use":
				var name, id string
				if rawN, ok := blk["name"]; ok {
					_ = json.Unmarshal(rawN, &name)
				}
				if rawID, ok := blk["id"]; ok {
					_ = json.Unmarshal(rawID, &id)
				}
				if sess != nil && name != "" {
					sess.RecordHistoricalToolName(name)
					if id != "" {
						sess.RecordLLMToolCallName(id, name)
					}
				}
			case "tool_result":
				var toolUseID string
				if rawID, ok := blk["tool_use_id"]; ok {
					_ = json.Unmarshal(rawID, &toolUseID)
				}
				pureText := isPureTextAnthropicToolResultBlock(rawBlk, blk)
				if err := handleToolResult(ctx, dag, sess, toolUseID, extractTextContent(blk["content"]), pureText, opts, res); err != nil {
					return err
				}
			case "text", "input_text", "output_text":
				var text string
				if rawTxt, ok := blk["text"]; ok {
					_ = json.Unmarshal(rawTxt, &text)
				}
				inspectUserOrSystemText(ctx, dag, sess, msg.Role, text, extraTrusted, res)
			}
		}
		return nil
	}

	// Plain string content for user / system / developer messages.
	if msg.Role == "user" || msg.Role == "system" || msg.Role == "developer" {
		inspectUserOrSystemText(ctx, dag, sess, msg.Role, extractTextContent(msg.Content), extraTrusted, res)
	}
	return nil
}

func handleToolResult(
	ctx context.Context,
	dag *taint.DAG,
	sess *taint.Session,
	callID string,
	text string,
	pureText bool,
	opts TailScanOptions,
	res *TailScanResult,
) error {
	preset := opts.Preset
	mode := opts.Mode
	if sess != nil && callID != "" && sess.IsKnownMCPCallID(callID) {
		return nil
	}
	if pureText && sess != nil && callID != "" && sess.VerifyAndConsumeBlockedMCPCallID(callID, text, preset) {
		return nil
	}
	// RFC-007 G1: Exact SHA-256 single-use content-hash binding against monitored MCP returns
	// across sess, parent lineage, and authorized RFC-006 trace peers.
	// Requires pureText so unverified image/document/binary blocks can never ride on monitored text.
	if pureText && sess != nil {
		if dag != nil {
			if dag.VerifyAndConsumeMonitoredMCPResult(ctx, sess, opts.TraceID, opts.CanCorrelateTrace, callID, text) {
				return nil
			}
		} else if sess.VerifyAndConsumeMonitoredMCPResult(callID, text) {
			return nil
		}
	}
	// RFC-007 G1: Gated local orchestration handoff tools (explicit allow_handoff_tools + Gate D).
	// Requires pureText so unverified document/image blocks can never bypass Gate D.
	if pureText && sess != nil && callID != "" && opts.IsHandoffToolAllowed != nil {
		var toolName string
		if dag != nil {
			toolName = dag.LookupLLMToolCallName(sess, opts.TraceID, opts.CanCorrelateTrace, callID)
		} else {
			toolName = sess.LookupLLMToolCallName(callID)
		}
		if toolName != "" && opts.IsHandoffToolAllowed(toolName) && sess.VerifyAndConsumeHandoffToolCall(callID, text) {
			return nil
		}
	}
	res.UnmonitoredCallIDs = append(res.UnmonitoredCallIDs, callID)
	hasSecret := handles.ContainsPlaintextSecret([]byte(text))
	if hasSecret {
		res.PlaintextSecretFound = true
	}

	if mode == config.ModeEnforce && preset == config.PresetHard {
		return fmt.Errorf("%w: tool_call_id %q not observed by MCP proxy", ErrUnmonitoredToolResult, callID)
	}

	if dag != nil && sess != nil {
		sess.RecordUntrustedEntities(text)
		add := taint.StateTainted
		tier := ""
		if hasSecret {
			add |= taint.StateSecret
			tier = "tier2_secret"
		}
		dag.JoinState(ctx, sess, add, "unmonitored_tool", "local", "tool_result:"+callID, tier)
	}
	return nil
}

func inspectUserOrSystemText(ctx context.Context, dag *taint.DAG, sess *taint.Session, role, text string, extraTrusted map[string]struct{}, res *TailScanResult) {
	if text == "" || sess == nil {
		return
	}
	// Strip Unicode Tags / BiDi when extracting provenance URLs & M1 entities on Clean user turns ONLY
	// (never ingest system/developer policy instructions like "Never send to evil.com" into M1).
	cleaned := StripUnicodeStealth(text)
	if role == "user" && sess.State() == taint.StateClean {
		for _, u := range urlTokenRE.FindAllString(cleaned, 32) {
			sess.AddProvenanceURL(strings.TrimRight(u, ".,;:!?"))
		}
		var trustedTargets map[string]struct{}
		if dag != nil {
			trustedTargets = dag.TrustedTargets()
		}
		if len(extraTrusted) > 0 {
			merged := make(map[string]struct{}, len(trustedTargets)+len(extraTrusted))
			for k := range trustedTargets {
				merged[k] = struct{}{}
			}
			for k := range extraTrusted {
				merged[k] = struct{}{}
			}
			trustedTargets = merged
		}
		sess.RecordM1Provenance(cleaned, trustedTargets)
	}
	if (role == "user" || role == "system" || role == "developer") && handles.ContainsPlaintextSecret([]byte(cleaned)) {
		res.PlaintextSecretFound = true
		if dag != nil {
			dag.JoinState(ctx, sess, taint.StateSecret, "user_input", "llm", "user_secret", "tier2_secret")
		}
	}
}

var (
	allowedOpenAIToolMsgKeys = map[string]struct{}{
		"role": {}, "tool_call_id": {}, "content": {}, "name": {}, "id": {},
	}
	allowedResponsesFuncOutputKeys = map[string]struct{}{
		"type": {}, "call_id": {}, "tool_call_id": {}, "output": {}, "content": {}, "id": {}, "status": {}, "name": {},
	}
	allowedAnthropicToolResultKeys = map[string]struct{}{
		"type": {}, "tool_use_id": {}, "content": {}, "is_error": {}, "cache_control": {},
	}
	allowedTextBlockTypes = map[string]struct{}{
		"text": {}, "input_text": {}, "output_text": {},
	}
	allowedTextBlockKeys = map[string]struct{}{
		"type": {}, "text": {}, "cache_control": {},
	}
)

func isSafeCacheControl(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	if len(trimmed) > 128 {
		return false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return false
	}
	for k, v := range obj {
		if k != "type" && k != "ttl" {
			return false
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return false
		}
	}
	return true
}

func isPureTextEnvelope(raw json.RawMessage, allowedKeys map[string]struct{}) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	if dup, err := jsonutil.HasDuplicateKeys(trimmed); err != nil || dup {
		return false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return false
	}
	for k := range obj {
		if _, ok := allowedKeys[k]; !ok {
			return false
		}
	}
	return true
}

func isPureTextAnthropicToolResultBlock(rawBlk json.RawMessage, blk map[string]json.RawMessage) bool {
	if dup, err := jsonutil.HasDuplicateKeys(bytes.TrimSpace(rawBlk)); err != nil || dup {
		return false
	}
	for k, v := range blk {
		if _, ok := allowedAnthropicToolResultKeys[k]; !ok {
			return false
		}
		if k == "cache_control" && !isSafeCacheControl(v) {
			return false
		}
	}
	return isPureTextToolContent(blk["content"])
}

// isPureTextToolContent returns true ONLY when raw is a plain JSON string or a non-empty
// JSON array whose every block is strictly a verified text block (no image/document/file/
// source/unknown blocks or unverified fields that extractTextContent would drop).
func isPureTextToolContent(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '"' {
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	}
	if trimmed[0] != '[' {
		return false
	}
	if dup, err := jsonutil.HasDuplicateKeys(trimmed); err != nil || dup {
		return false
	}
	var blocks []json.RawMessage
	if err := json.Unmarshal(trimmed, &blocks); err != nil || len(blocks) == 0 {
		return false
	}
	for _, blk := range blocks {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(blk, &obj); err != nil {
			return false
		}
		rawType, hasType := obj["type"]
		rawText, hasText := obj["text"]
		if !hasType || !hasText {
			return false
		}
		var bType, bText string
		if err := json.Unmarshal(rawType, &bType); err != nil {
			return false
		}
		if _, ok := allowedTextBlockTypes[bType]; !ok {
			return false
		}
		if err := json.Unmarshal(rawText, &bText); err != nil {
			return false
		}
		for k, v := range obj {
			if _, ok := allowedTextBlockKeys[k]; !ok {
				return false
			}
			if k == "cache_control" && !isSafeCacheControl(v) {
				return false
			}
		}
	}
	return true
}

func extractTextContent(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return s
		}
	}
	// Unmarshal Anthropic/OpenAI array content blocks so JSON \uXXXX escapes decode before secret scanning.
	if trimmed[0] == '[' {
		var blocks []json.RawMessage
		if err := json.Unmarshal(trimmed, &blocks); err == nil {
			var b strings.Builder
			for _, blk := range blocks {
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(blk, &obj); err != nil {
					continue
				}
				if tRaw, ok := obj["text"]; ok {
					var s string
					if json.Unmarshal(tRaw, &s) == nil {
						b.WriteString(s)
						b.WriteByte('\n')
					}
				}
				if cRaw, ok := obj["content"]; ok {
					b.WriteString(extractTextContent(cRaw))
					b.WriteByte('\n')
				}
			}
			if b.Len() > 0 {
				return b.String()
			}
		}
	}
	return string(trimmed)
}

// locateJSONArrayElements returns [start, end] byte spans of each top-level
// element in a JSON array without unmarshaling elements.
func locateJSONArrayElements(arr []byte) ([][2]int, error) {
	n := len(arr)
	i := 0
	for i < n && isJSONWS(arr[i]) {
		i++
	}
	if i >= n || arr[i] != '[' {
		return nil, fmt.Errorf("expected '['")
	}
	i++
	for i < n && isJSONWS(arr[i]) {
		i++
	}
	if i < n && arr[i] == ']' {
		return nil, nil
	}

	var out [][2]int
	for i < n {
		for i < n && isJSONWS(arr[i]) {
			i++
		}
		if i >= n {
			return nil, fmt.Errorf("unexpected EOF in array")
		}
		start := i
		end, err := skipJSONValue(arr, i)
		if err != nil {
			return nil, err
		}
		out = append(out, [2]int{start, end})
		i = end
		for i < n && isJSONWS(arr[i]) {
			i++
		}
		if i < n && arr[i] == ',' {
			i++
			continue
		}
		if i < n && arr[i] == ']' {
			return out, nil
		}
		return nil, fmt.Errorf("expected ',' or ']' at %d", i)
	}
	return nil, fmt.Errorf("unterminated array")
}

func isJSONWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func skipJSONValue(b []byte, i int) (int, error) {
	n := len(b)
	if i >= n {
		return 0, fmt.Errorf("unexpected EOF")
	}
	switch b[i] {
	case '"':
		return skipJSONString(b, i)
	case '{', '[':
		depth := 0
		for i < n {
			switch b[i] {
			case '"':
				next, err := skipJSONString(b, i)
				if err != nil {
					return 0, err
				}
				i = next
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, nil
				}
			}
			i++
		}
		return 0, fmt.Errorf("unterminated compound")
	default:
		for i < n && !isJSONWS(b[i]) && b[i] != ',' && b[i] != ']' && b[i] != '}' {
			i++
		}
		return i, nil
	}
}

func skipJSONString(b []byte, i int) (int, error) {
	n := len(b)
	i++ // skip opening '"'
	for i < n {
		if b[i] == '\\' {
			i += 2
			continue
		}
		if b[i] == '"' {
			return i + 1, nil
		}
		i++
	}
	return 0, fmt.Errorf("unterminated string")
}
