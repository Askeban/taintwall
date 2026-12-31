// Package mcp implements MCP JSON-RPC 2.0 request/response inspection,
// tools/list Day-0 & SHA-256 pinning enforcement, tools/call blocking (-32001),
// batch array item-by-item enforcement, and notifications/tools/list_changed watch.
package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
)

const (
	ErrCodePolicyDenied     = -32001
	ErrCodeApprovalRequired = -32002
	ErrCodeParseError       = -32700
)

// RPCRequest represents one JSON-RPC 2.0 request or notification object.
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	Raw     json.RawMessage `json:"-"`
}

// ParseRequestBody parses a single JSON-RPC 2.0 object or batch array `[...]`.
func ParseRequestBody(body []byte) ([]RPCRequest, bool, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, false, fmt.Errorf("empty JSON-RPC body")
	}

	switch trimmed[0] {
	case '{':
		var req RPCRequest
		if err := json.Unmarshal(trimmed, &req); err != nil {
			return nil, false, fmt.Errorf("decode JSON-RPC request: %w", err)
		}
		req.Raw = append(json.RawMessage(nil), trimmed...)
		return []RPCRequest{req}, false, nil
	case '[':
		var rawItems []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			return nil, true, fmt.Errorf("decode JSON-RPC batch: %w", err)
		}
		if len(rawItems) == 0 {
			return nil, true, fmt.Errorf("empty JSON-RPC batch array")
		}
		reqs := make([]RPCRequest, len(rawItems))
		for i, item := range rawItems {
			var req RPCRequest
			if err := json.Unmarshal(item, &req); err != nil {
				return nil, true, fmt.Errorf("decode JSON-RPC batch item %d: %w", i, err)
			}
			req.Raw = append(json.RawMessage(nil), item...)
			reqs[i] = req
		}
		return reqs, true, nil
	default:
		return nil, false, fmt.Errorf("unexpected JSON-RPC root byte %q", trimmed[0])
	}
}

// ParseToolCallParams extracts the tool name and raw arguments object from tools/call params.
func ParseToolCallParams(params json.RawMessage) (string, json.RawMessage, error) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil, fmt.Errorf("missing tools/call params")
	}
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return "", nil, fmt.Errorf("decode tools/call params: %w", err)
	}
	if p.Name == "" {
		return "", nil, fmt.Errorf("missing tools/call params.name")
	}
	return p.Name, p.Arguments, nil
}

// ParseResourceReadParams extracts params.uri from MCP resources/read requests (RFC-007).
func ParseResourceReadParams(params json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", fmt.Errorf("missing resources/read params")
	}
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return "", fmt.Errorf("decode resources/read params: %w", err)
	}
	uri := string(bytes.TrimSpace([]byte(p.URI)))
	if uri == "" {
		return "", fmt.Errorf("missing resources/read params.uri")
	}
	return uri, nil
}

// ParsePromptGetParams extracts params.name from MCP prompts/get requests (RFC-007).
func ParsePromptGetParams(params json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", fmt.Errorf("missing prompts/get params")
	}
	var p struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return "", fmt.Errorf("decode prompts/get params: %w", err)
	}
	name := string(bytes.TrimSpace([]byte(p.Name)))
	if name == "" {
		return "", fmt.Errorf("missing prompts/get params.name")
	}
	return name, nil
}

// BuildErrorObject constructs a JSON-RPC 2.0 error response preserving the request ID.
func BuildErrorObject(id json.RawMessage, code int, message, ruleID, reason, server, tool string) json.RawMessage {
	var idVal any
	trimmedID := bytes.TrimSpace(id)
	if len(trimmedID) > 0 && json.Valid(trimmedID) {
		idVal = json.RawMessage(trimmedID)
	} else {
		idVal = nil
	}

	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      idVal,
		"error": map[string]any{
			"code":    code,
			"message": message,
			"data": map[string]any{
				"rule_id": ruleID,
				"reason":  reason,
				"server":  server,
				"tool":    tool,
			},
		},
	}
	b, _ := json.Marshal(payload)
	return json.RawMessage(b)
}

func normalizeIDKey(id json.RawMessage) string {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return ""
	}
	return string(trimmed)
}
