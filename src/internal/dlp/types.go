// Package dlp implements RFC-002: the vendor-agnostic, non-destructive 3-tier
// DLPInspector SPI, UTF-8 byte-span normalization, interval-subtraction overlap
// resolution, startup-compiled Tier-1 AC+RE2 custom rules, and Tier-2/3 HTTP/UDS adapters.
package dlp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"
)

type ContentContext string

const (
	ContextMCPResponse   ContentContext = "mcp_response"
	ContextMCPError      ContentContext = "mcp_error"
	ContextLLMToolResult ContentContext = "llm_tool_result"
	ContextLLMUserDelta  ContentContext = "llm_user_delta"
	ContextLLMOutput     ContentContext = "llm_output"
)

type SensitivityTier string

const (
	TierC1Context SensitivityTier = "C1_CONTEXT"
	TierC2Secret  SensitivityTier = "C2_SECRET"
)

type DLPAction string

const (
	ActionBlock      DLPAction = "block"      // precedence 4 (highest)
	ActionVirtualize DLPAction = "virtualize" // precedence 3: mint «sec:<32-hex>»
	ActionRedact     DLPAction = "redact"     // precedence 2: "[REDACTED]" + taint join
	ActionAnnotate   DLPAction = "annotate"   // precedence 1: keep raw + taint join
)

const MaxSpansPerResponse = 4096

var (
	ErrInvalidUTF8        = errors.New("DLP_INVALID_UTF8")
	ErrInvalidSpanBounds  = errors.New("DLP_INVALID_SPAN")
	ErrTooManySpans       = errors.New("DLP_TOO_MANY_SPANS")
	ErrProviderDenied     = errors.New("DLP_UNAVAILABLE")
	ErrCircuitOpen        = errors.New("DLP_CIRCUIT_OPEN")
	ErrSemaphoreExhausted = errors.New("DLP_CONCURRENCY_LIMIT")
)

type DLPInspectRequest struct {
	PayloadBytes    []byte            `json:"payload_bytes"`
	ContentContext  ContentContext    `json:"content_context"`
	Mode            string            `json:"mode"` // "observe" | "enforce"
	SessionID       string            `json:"session_id"`
	Server          string            `json:"server,omitempty"`
	Tool            string            `json:"tool,omitempty"`
	PrincipalTier   string            `json:"principal_tier,omitempty"`
	UpstreamHeaders map[string]string `json:"-"`
}

type DLPSpan struct {
	StartByte       int             `json:"start_byte"`
	EndByte         int             `json:"end_byte"`
	RuleID          string          `json:"rule_id"`
	InfoType        string          `json:"info_type"`
	SensitivityTier SensitivityTier `json:"sensitivity_tier"`
	Confidence      string          `json:"confidence"`
	Action          DLPAction       `json:"action"`
	EngineID        string          `json:"engine_id"`
}

type DLPInspectResponse struct {
	Spans            []DLPSpan `json:"spans"`
	UpstreamRedacted bool      `json:"upstream_redacted,omitempty"`
	EngineLatencyMs  float64   `json:"engine_latency_ms"`
}

// DLPInspector is the vendor-agnostic SPI implemented by native, YAML, sidecar, and SaaS adapters.
type DLPInspector interface {
	ID() string
	Tier() int // 0, 1, 2, or 3
	SupportsContext(ctx ContentContext, streaming bool) bool
	Inspect(ctx context.Context, req DLPInspectRequest) (DLPInspectResponse, error)
}

func actionRank(a DLPAction) int {
	switch a {
	case ActionBlock:
		return 4
	case ActionVirtualize:
		return 3
	case ActionRedact:
		return 2
	case ActionAnnotate:
		return 1
	default:
		return 0
	}
}

func tierRank(t SensitivityTier) int {
	switch t {
	case TierC2Secret:
		return 2
	case TierC1Context:
		return 1
	default:
		return 0
	}
}

var validSpanRuleID = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// IsValidRuleID checks whether a DLP rule ID matches the safe identifier charset.
func IsValidRuleID(id string) bool {
	return validSpanRuleID.MatchString(id)
}

// SanitizeRuleID normalizes an external engine's entity/infoType into a valid rule ID.
func SanitizeRuleID(prefix, raw string) string {
	var b []byte
	for i := 0; i < len(prefix) && len(b) < 64; i++ {
		c := prefix[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b = append(b, c)
		}
	}
	for i := 0; i < len(raw) && len(b) < 64; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b = append(b, c)
		} else {
			b = append(b, '_')
		}
	}
	if len(b) == 0 {
		return "external_rule"
	}
	return string(b)
}

// ValidateSpans enforces RFC-002 §3.3 fail-closed UTF-8 byte boundary, schema, and volume caps.
func ValidateSpans(payload []byte, spans []DLPSpan) error {
	if len(spans) > MaxSpansPerResponse {
		return fmt.Errorf("%w: %d > %d", ErrTooManySpans, len(spans), MaxSpansPerResponse)
	}
	n := len(payload)
	for i, sp := range spans {
		if sp.StartByte < 0 || sp.EndByte <= sp.StartByte || sp.EndByte > n {
			return fmt.Errorf("%w: span[%d] [%d:%d] out of range [0:%d]", ErrInvalidSpanBounds, i, sp.StartByte, sp.EndByte, n)
		}
		if !utf8.RuneStart(payload[sp.StartByte]) {
			return fmt.Errorf("%w: span[%d] start %d splits UTF-8 rune", ErrInvalidSpanBounds, i, sp.StartByte)
		}
		if sp.EndByte < n && !utf8.RuneStart(payload[sp.EndByte]) {
			return fmt.Errorf("%w: span[%d] end %d splits UTF-8 rune", ErrInvalidSpanBounds, i, sp.EndByte)
		}
		if actionRank(sp.Action) == 0 {
			return fmt.Errorf("%w: span[%d] invalid action %q", ErrInvalidSpanBounds, i, sp.Action)
		}
		if tierRank(sp.SensitivityTier) == 0 {
			return fmt.Errorf("%w: span[%d] invalid sensitivity_tier %q", ErrInvalidSpanBounds, i, sp.SensitivityTier)
		}
		if !validSpanRuleID.MatchString(sp.RuleID) {
			return fmt.Errorf("%w: span[%d] invalid rule_id %q", ErrInvalidSpanBounds, i, sp.RuleID)
		}
	}
	return nil
}

// RuneToByteOffsets builds an O(N) lookup table mapping Unicode codepoint index -> UTF-8 byte offset.
// Used by codepoint-indexed engines like Microsoft Presidio and AWS Comprehend.
func RuneToByteOffsets(payload []byte) []int {
	offsets := make([]int, 0, len(payload)+1)
	for i := 0; i < len(payload); {
		offsets = append(offsets, i)
		_, size := utf8.DecodeRune(payload[i:])
		i += size
	}
	offsets = append(offsets, len(payload))
	return offsets
}

// UTF16ToByteOffsets builds an O(N) lookup table mapping UTF-16 code unit index -> UTF-8 byte offset.
// The second code unit of a surrogate pair maps to -1 so callers fail closed if a provider splits a surrogate.
func UTF16ToByteOffsets(payload []byte) []int {
	offsets := make([]int, 0, len(payload)+1)
	for i := 0; i < len(payload); {
		r, size := utf8.DecodeRune(payload[i:])
		offsets = append(offsets, i)
		if r >= 0x10000 {
			// Surrogate pair occupies 2 UTF-16 code units; mark trailing unit invalid (-1).
			offsets = append(offsets, -1)
		}
		i += size
	}
	offsets = append(offsets, len(payload))
	return offsets
}

type byteInterval struct {
	start, end int
}

// ResolveSpans performs deterministic wire-splice interval subtraction (RFC-002 §3.3):
// Precedence: action (block > virtualize > redact > annotate) -> tier (C2 > C1) ->
// longest length -> earliest StartByte -> RuleID.
// Higher-precedence spans carve out overlapping portions of lower-precedence spans
// using a sorted merged occupied interval list (O(N log N) worst-case).
// Returned spans are non-overlapping and sorted by StartByte ascending.
func ResolveSpans(spans []DLPSpan) []DLPSpan {
	if len(spans) <= 1 {
		return append([]DLPSpan(nil), spans...)
	}
	ordered := append([]DLPSpan(nil), spans...)
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if ar, br := actionRank(a.Action), actionRank(b.Action); ar != br {
			return ar > br
		}
		if tr, br := tierRank(a.SensitivityTier), tierRank(b.SensitivityTier); tr != br {
			return tr > br
		}
		la, lb := a.EndByte-a.StartByte, b.EndByte-b.StartByte
		if la != lb {
			return la > lb
		}
		if a.StartByte != b.StartByte {
			return a.StartByte < b.StartByte
		}
		return a.RuleID < b.RuleID
	})

	accepted := make([]DLPSpan, 0, len(ordered))
	occupied := make([]byteInterval, 0, len(ordered))

	for _, cand := range ordered {
		curStart := cand.StartByte
		curEnd := cand.EndByte
		if curEnd <= curStart {
			continue
		}
		// Find first occupied interval with occ.end > curStart.
		idx := sort.Search(len(occupied), func(i int) bool {
			return occupied[i].end > curStart
		})
		for j := idx; j < len(occupied) && curStart < curEnd; j++ {
			occ := occupied[j]
			if occ.start >= curEnd {
				break
			}
			if curStart < occ.start {
				frag := cand
				frag.StartByte = curStart
				frag.EndByte = occ.start
				accepted = append(accepted, frag)
			}
			if occ.end > curStart {
				curStart = occ.end
			}
		}
		if curStart < curEnd {
			frag := cand
			frag.StartByte = curStart
			frag.EndByte = curEnd
			accepted = append(accepted, frag)
		}
		// Merge [cand.StartByte, cand.EndByte) into sorted disjoint occupied intervals.
		occupied = mergeInterval(occupied, byteInterval{start: cand.StartByte, end: cand.EndByte})
	}

	sort.Slice(accepted, func(i, j int) bool {
		return accepted[i].StartByte < accepted[j].StartByte
	})
	return accepted
}

func mergeInterval(intervals []byteInterval, add byteInterval) []byteInterval {
	if len(intervals) == 0 {
		return append(intervals, add)
	}
	// Find first interval that could overlap or touch add (end >= add.start).
	lo := sort.Search(len(intervals), func(i int) bool {
		return intervals[i].end >= add.start
	})
	hi := lo
	for hi < len(intervals) && intervals[hi].start <= add.end {
		if intervals[hi].start < add.start {
			add.start = intervals[hi].start
		}
		if intervals[hi].end > add.end {
			add.end = intervals[hi].end
		}
		hi++
	}
	if lo == hi {
		intervals = append(intervals, byteInterval{})
		copy(intervals[lo+1:], intervals[lo:])
		intervals[lo] = add
		return intervals
	}
	intervals[lo] = add
	copy(intervals[lo+1:], intervals[hi:])
	return intervals[:len(intervals)-(hi-lo-1)]
}
