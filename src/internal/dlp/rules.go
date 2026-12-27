package dlp

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/config"
)

const maxCustomACRules = 256

type bitset256 [4]uint64

func (b *bitset256) set(idx int) {
	if idx >= 0 && idx < maxCustomACRules {
		b[idx/64] |= uint64(1) << uint(idx%64)
	}
}

func (b bitset256) has(idx int) bool {
	if idx < 0 || idx >= maxCustomACRules {
		return false
	}
	return (b[idx/64] & (uint64(1) << uint(idx%64))) != 0
}

func (b *bitset256) or(other bitset256) {
	b[0] |= other[0]
	b[1] |= other[1]
	b[2] |= other[2]
	b[3] |= other[3]
}

type acNode struct {
	next [128]int32
	fail int32
	mask bitset256
}

type compiledCustomRule struct {
	id         string
	infoType   string
	tier       SensitivityTier
	action     DLPAction
	re         *regexp.Regexp
	hasPrefix  bool
	contexts     map[ContentContext]bool // nil = all contexts
	onlyForTiers map[string]bool         // nil = all principal tiers
}

// CustomRuleEngine executes startup-compiled Tier-1 YAML rules using a branchless
// 256-bit Aho-Corasick pre-filter + Go RE2 patterns (<0.5ms p95 on <=64KB).
type CustomRuleEngine struct {
	rules        []compiledCustomRule
	ac           []acNode
	unprefixed   []int // indices of rules with no literal prefix (always evaluated)
	hasAC        bool
}

// NewCustomRuleEngine compiles dlp.custom_rules at startup (zero hot-path regex compilation).
func NewCustomRuleEngine(cfgs []config.DLPCustomRuleConfig) (*CustomRuleEngine, error) {
	if len(cfgs) > maxCustomACRules {
		return nil, fmt.Errorf("dlp.custom_rules exceeds max inline AC capacity (%d > %d)", len(cfgs), maxCustomACRules)
	}
	eng := &CustomRuleEngine{
		rules: make([]compiledCustomRule, 0, len(cfgs)),
	}
	nodes := []acNode{{}}
	addPrefix := func(pat string, ruleIdx int) bool {
		if pat == "" {
			return false
		}
		for i := 0; i < len(pat); i++ {
			if pat[i] >= 128 {
				return false
			}
		}
		cur := int32(0)
		for i := 0; i < len(pat); i++ {
			c := pat[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if nodes[cur].next[c] == 0 {
				nodes[cur].next[c] = int32(len(nodes))
				nodes = append(nodes, acNode{})
			}
			cur = nodes[cur].next[c]
		}
		nodes[cur].mask.set(ruleIdx)
		return true
	}

	for _, rc := range cfgs {
		re, err := regexp.Compile(rc.Pattern)
		if err != nil {
			return nil, fmt.Errorf("dlp.custom_rules[%q]: %w", rc.ID, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("dlp.custom_rules[%q]: pattern must not match empty string", rc.ID)
		}
		tier := TierC2Secret
		if strings.EqualFold(strings.TrimSpace(rc.SensitivityTier), string(TierC1Context)) {
			tier = TierC1Context
		}
		act := ActionVirtualize
		switch strings.ToLower(strings.TrimSpace(rc.Action)) {
		case "annotate":
			act = ActionAnnotate
		case "redact":
			act = ActionRedact
		case "block":
			act = ActionBlock
		}
		infoType := strings.TrimSpace(rc.InfoType)
		if infoType == "" {
			if tier == TierC2Secret {
				infoType = "SECRET_CREDENTIAL"
			} else {
				infoType = "CUSTOM"
			}
		}
		var ctxMap map[ContentContext]bool
		if len(rc.Contexts) > 0 {
			ctxMap = make(map[ContentContext]bool, len(rc.Contexts))
			for _, cn := range rc.Contexts {
				ctxMap[ContentContext(strings.ToLower(strings.TrimSpace(cn)))] = true
			}
		}

		idx := len(eng.rules)
		allPrefixed := len(rc.Prefixes) > 0
		for _, pfx := range rc.Prefixes {
			if !addPrefix(pfx, idx) {
				allPrefixed = false
			} else {
				eng.hasAC = true
			}
		}
		if !allPrefixed {
			eng.unprefixed = append(eng.unprefixed, idx)
		}
		var tierMap map[string]bool
		if len(rc.OnlyForTiers) > 0 {
			tierMap = make(map[string]bool, len(rc.OnlyForTiers))
			for _, tn := range rc.OnlyForTiers {
				if nt := strings.ToLower(strings.TrimSpace(tn)); nt != "" {
					tierMap[nt] = true
				}
			}
		}
		eng.rules = append(eng.rules, compiledCustomRule{
			id:           strings.TrimSpace(rc.ID),
			infoType:     infoType,
			tier:         tier,
			action:       act,
			re:           re,
			hasPrefix:    allPrefixed,
			contexts:     ctxMap,
			onlyForTiers: tierMap,
		})
	}

	if eng.hasAC {
		queue := make([]int32, 0, len(nodes))
		for c := 0; c < 128; c++ {
			if nxt := nodes[0].next[c]; nxt != 0 {
				queue = append(queue, nxt)
			}
		}
		for len(queue) > 0 {
			u := queue[0]
			queue = queue[1:]
			f := nodes[u].fail
			nodes[u].mask.or(nodes[f].mask)
			for c := 0; c < 128; c++ {
				v := nodes[u].next[c]
				if v != 0 {
					nodes[v].fail = nodes[f].next[c]
					queue = append(queue, v)
				} else {
					nodes[u].next[c] = nodes[f].next[c]
				}
			}
		}
		eng.ac = nodes
	}
	return eng, nil
}

func (e *CustomRuleEngine) ID() string { return "taintwall.custom_rules" }
func (e *CustomRuleEngine) Tier() int  { return 1 }
func (e *CustomRuleEngine) SupportsContext(cc ContentContext, _ bool) bool {
	if e == nil || len(e.rules) == 0 {
		return false
	}
	for _, r := range e.rules {
		if r.contexts == nil || r.contexts[cc] {
			return true
		}
	}
	return false
}

// SupportsExplicitContext reports whether any custom rule explicitly lists cc in its contexts.
func (e *CustomRuleEngine) SupportsExplicitContext(cc ContentContext) bool {
	if e == nil || len(e.rules) == 0 {
		return false
	}
	for _, r := range e.rules {
		if r.contexts != nil && r.contexts[cc] {
			return true
		}
	}
	return false
}

func (e *CustomRuleEngine) runAC(input []byte) bitset256 {
	var state int32
	var hit bitset256
	ac := e.ac
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c >= 128 {
			state = 0
			continue
		}
		state = ac[state].next[c]
		hit.or(ac[state].mask)
	}
	return hit
}

func (e *CustomRuleEngine) Inspect(ctx context.Context, req DLPInspectRequest) (DLPInspectResponse, error) {
	return e.inspectWithFilter(ctx, req, false)
}

// InspectExplicitContext evaluates ONLY rules that explicitly list req.ContentContext
// in their contexts slice, skipping non-matching rules before regex matching and span accounting.
func (e *CustomRuleEngine) InspectExplicitContext(ctx context.Context, req DLPInspectRequest) (DLPInspectResponse, error) {
	return e.inspectWithFilter(ctx, req, true)
}

func (e *CustomRuleEngine) inspectWithFilter(_ context.Context, req DLPInspectRequest, requireExplicitContext bool) (DLPInspectResponse, error) {
	if e == nil || len(e.rules) == 0 || len(req.PayloadBytes) == 0 {
		return DLPInspectResponse{}, nil
	}
	start := time.Now()
	var hit bitset256
	if e.hasAC {
		hit = e.runAC(req.PayloadBytes)
	}
	for _, idx := range e.unprefixed {
		hit.set(idx)
	}

	var spans []DLPSpan
	for idx, rule := range e.rules {
		if !hit.has(idx) {
			continue
		}
		if requireExplicitContext {
			if rule.contexts == nil || !rule.contexts[req.ContentContext] {
				continue
			}
		} else if rule.contexts != nil && !rule.contexts[req.ContentContext] {
			continue
		}
		if rule.onlyForTiers != nil {
			nt := strings.ToLower(strings.TrimSpace(req.PrincipalTier))
			if nt == "" {
				nt = "internal"
			}
			if !rule.onlyForTiers[nt] {
				continue
			}
		}
		remaining := MaxSpansPerResponse - len(spans)
		locs := rule.re.FindAllIndex(req.PayloadBytes, remaining+1)
		for _, loc := range locs {
			if loc[1] <= loc[0] {
				continue // skip zero-length matches
			}
			if len(spans) >= MaxSpansPerResponse {
				return DLPInspectResponse{}, fmt.Errorf("%w: custom rules exceeded %d spans", ErrTooManySpans, MaxSpansPerResponse)
			}
			spans = append(spans, DLPSpan{
				StartByte:       loc[0],
				EndByte:         loc[1],
				RuleID:          rule.id,
				InfoType:        rule.infoType,
				SensitivityTier: rule.tier,
				Confidence:      "HIGH",
				Action:          rule.action,
				EngineID:        e.ID(),
			})
		}
	}
	return DLPInspectResponse{
		Spans:           spans,
		EngineLatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
	}, nil
}
