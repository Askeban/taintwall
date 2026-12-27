package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/dlp"
)

// LLMOutputDLPResult aggregates BYO-DLP outcomes across all assistant text blocks
// in a non-streaming LLM JSON response (RFC-005).
type LLMOutputDLPResult struct {
	Body             []byte
	Changed          bool
	Blocked          bool
	BlockedRuleID    string
	UnavailableErr   error
	ElevateSensitive bool
	ElevateSecret    bool
	ElevateTainted   bool
	RedactedCount    int
	MatchedRuleIDs   []string
}

// ApplyDLPToLLMJSONResponse inspects assistant text content in non-streaming OpenAI Chat,
// Anthropic Messages, and OpenAI Responses JSON payloads via pipe.ProcessLLMText.
// Tool-call arguments and protocol metadata are NEVER mutated.
func ApplyDLPToLLMJSONResponse(
	ctx context.Context,
	body []byte,
	pipe *dlp.Pipeline,
	baseReq dlp.DLPInspectRequest,
	placeholder string,
) LLMOutputDLPResult {
	out := LLMOutputDLPResult{Body: body}
	if pipe == nil || !pipe.HasLLMOutputRules() || len(bytes.TrimSpace(body)) == 0 {
		return out
	}
	if strings.TrimSpace(placeholder) == "" {
		placeholder = config.DefaultRedactionPlaceholder
	}
	// CR-09: UseNumber preserves 64-bit integer precision (e.g. tool_use.input.id) on re-marshal.
	// CR-10: Fail closed on JSON decode errors in enforce mode rather than releasing uninspected output.
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		if baseReq.Mode == string(config.ModeEnforce) {
			out.Blocked = true
			out.BlockedRuleID = "DLP_OUTPUT_DECODE_ERROR"
		}
		return out
	}

	seenRules := make(map[string]struct{})
	inspectText := func(text string) (string, bool) {
		if text == "" {
			return text, false
		}
		req := baseReq
		req.ContentContext = dlp.ContextLLMOutput
		req.PayloadBytes = []byte(text)
		res := pipe.ProcessLLMText(ctx, req, placeholder)
		if res.ElevateSensitive {
			out.ElevateSensitive = true
		}
		if res.ElevateSecret {
			out.ElevateSecret = true
		}
		if res.ElevateTainted {
			out.ElevateTainted = true
		}
		out.RedactedCount += res.RedactedCount
		for _, rid := range res.MatchedRuleIDs {
			if _, ok := seenRules[rid]; !ok {
				seenRules[rid] = struct{}{}
				out.MatchedRuleIDs = append(out.MatchedRuleIDs, rid)
			}
		}
		if res.Blocked {
			out.Blocked = true
			if out.BlockedRuleID == "" {
				out.BlockedRuleID = res.BlockedRuleID
			}
			if out.UnavailableErr == nil {
				out.UnavailableErr = res.UnavailableErr
			}
			return text, false
		}
		newText := string(res.Bytes)
		if newText != text {
			out.Changed = true
			return newText, true
		}
		return text, false
	}

	// 1. OpenAI Chat Completions: choices[].message.content
	if choices, ok := root["choices"].([]any); ok {
		for _, c := range choices {
			if out.Blocked {
				break
			}
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			msg, ok := cm["message"].(map[string]any)
			if !ok {
				continue
			}
			if content, ok := msg["content"].(string); ok && content != "" {
				if updated, ch := inspectText(content); ch {
					msg["content"] = updated
				}
			}
		}
	}

	// 2. Anthropic Messages: content[].text (text blocks only; never tool_use.input)
	if !out.Blocked {
		if contentArr, ok := root["content"].([]any); ok {
			for _, blk := range contentArr {
				if out.Blocked {
					break
				}
				bm, ok := blk.(map[string]any)
				if !ok {
					continue
				}
				if typ, ok := bm["type"].(string); ok && typ != "" && typ != "text" {
					continue
				}
				if text, ok := bm["text"].(string); ok && text != "" {
					if updated, ch := inspectText(text); ch {
						bm["text"] = updated
					}
				}
			}
		}
	}

	// 3. OpenAI Responses API: output[].content[].text / refusal and top-level output_text
	if !out.Blocked {
		if outArr, ok := root["output"].([]any); ok {
			for _, item := range outArr {
				if out.Blocked {
					break
				}
				im, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if cArr, ok := im["content"].([]any); ok {
					for _, cb := range cArr {
						if out.Blocked {
							break
						}
						cm, ok := cb.(map[string]any)
						if !ok {
							continue
						}
						for _, field := range []string{"text", "refusal"} {
							if s, ok := cm[field].(string); ok && s != "" {
								if updated, ch := inspectText(s); ch {
									cm[field] = updated
								}
							}
						}
					}
				}
			}
		}
		if !out.Blocked {
			if ot, ok := root["output_text"].(string); ok && ot != "" {
				if updated, ch := inspectText(ot); ch {
					root["output_text"] = updated
				}
			}
		}
	}

	if out.Blocked || !out.Changed {
		return out
	}
	marshaled, err := json.Marshal(root)
	if err != nil {
		out.Changed = false
		return out
	}
	out.Body = marshaled
	return out
}
