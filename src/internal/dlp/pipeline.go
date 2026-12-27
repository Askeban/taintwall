package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/handles"
)

const (
	maxJSONWalkDepth      = 64
	maxNestedJSONUnescape = 2
	maxAttestedDLPHits    = 64
)

// PipelineResult holds the canonical non-destructive + virtualized outcome of running
// Tier 0 (native handles.ScanSecrets), Tier 1 (YAML CustomRuleEngine), Paired Veilgate
// X-DLP-Hits sentinel, and Tier 2/3 external DLPInspectors.
type PipelineResult struct {
	Bytes                 []byte
	VirtualizedCount      int
	RedactedCount         int
	AllSecretsVirtualized bool
	Blocked               bool
	BlockedRuleID         string
	UnavailableErr        error
	ElevateSensitive      bool // C1_CONTEXT hit or explicit redact/pre-redacted sentinel
	ElevateSecret         bool // C2_SECRET unvirtualized hit or fail_policy=escalate_taint
	ElevateTainted        bool // RFC-002 fail_policy=escalate_taint provider outage/error
	MatchedRuleIDs        []string
}

// Pipeline orchestrates the 3-tier RFC-002 DLP inspection pipeline.
type Pipeline struct {
	cfg         config.DLPConfig
	custom      *CustomRuleEngine
	providers   []*HTTPProvider
	handleStore *handles.Store
}

// NewPipeline compiles Tier-1 custom rules and initializes Tier-2/3 HTTP/UDS providers.
func NewPipeline(cfg config.DLPConfig, store *handles.Store) (*Pipeline, error) {
	var custom *CustomRuleEngine
	var err error
	if len(cfg.CustomRules) > 0 {
		custom, err = NewCustomRuleEngine(cfg.CustomRules)
		if err != nil {
			return nil, err
		}
	}
	provs := make([]*HTTPProvider, 0, len(cfg.Providers))
	for _, pc := range cfg.Providers {
		p, err := NewHTTPProvider(pc)
		if err != nil {
			return nil, err
		}
		provs = append(provs, p)
	}
	return &Pipeline{
		cfg:         cfg,
		custom:      custom,
		providers:   provs,
		handleStore: store,
	}, nil
}

// HasActiveRules reports whether any Tier-1 custom rules, Tier-2/3 providers, or
// paired Veilgate header trust are configured.
func (p *Pipeline) HasActiveRules() bool {
	if p == nil {
		return false
	}
	return p.custom != nil || len(p.providers) > 0 || p.cfg.PairedVeilgate.Enabled
}

// HasLLMOutputRules reports whether any Tier-1 custom rule explicitly opts into llm_output
// or any Tier-2/3 provider supports non-streaming ContextLLMOutput.
func (p *Pipeline) HasLLMOutputRules() bool {
	if p == nil {
		return false
	}
	if p.custom != nil && p.custom.SupportsExplicitContext(ContextLLMOutput) {
		return true
	}
	for _, prov := range p.providers {
		if prov.SupportsContext(ContextLLMOutput, false) {
			return true
		}
	}
	return false
}

// ProcessLLMText runs the pluggable DLP pipeline over an extracted non-streaming LLM assistant
// text block (RFC-005). Detection comes from Tier-1 custom rules and/or Tier-2/3 providers
// (e.g. Presidio, GCP DLP, Nightfall). On llm_output, ActionVirtualize safely downgrades to
// ActionRedact (never emitting raw «sec:...» tokens to callers).
func (p *Pipeline) ProcessLLMText(ctx context.Context, req DLPInspectRequest, placeholder string) PipelineResult {
	req.ContentContext = ContextLLMOutput
	res := PipelineResult{
		Bytes:                 req.PayloadBytes,
		AllSecretsVirtualized: true,
	}
	if p == nil || len(req.PayloadBytes) == 0 || !p.HasLLMOutputRules() {
		return res
	}
	if strings.TrimSpace(placeholder) == "" {
		placeholder = config.DefaultRedactionPlaceholder
	}
	enforce := req.Mode == string(config.ModeEnforce)
	work := req.PayloadBytes

	allSpans, aborted := p.runLLMOutputTiers(ctx, req, work, enforce, &res)
	if aborted {
		return res
	}

	// CR-02 & CR-03: Aggregate ALL raw detection rule IDs and C1/C2 classifications BEFORE
	// overlap resolution and BEFORE the observe-mode early return so an overlapping C1 redact
	// never drops a C2 detection and observe mode never loses C2_SECRET annotate elevation.
	p.aggregateLattice(allSpans, &res)
	for _, sp := range allSpans {
		if sp.SensitivityTier == TierC2Secret {
			res.ElevateSensitive = true
			res.ElevateSecret = true
			res.AllSecretsVirtualized = false
		}
	}

	resolved := ResolveSpans(allSpans)
	for _, sp := range resolved {
		if sp.Action == ActionBlock {
			if enforce {
				res.Blocked = true
				res.BlockedRuleID = sp.RuleID
				return res
			}
			res.ElevateSensitive = true
			if sp.SensitivityTier == TierC2Secret {
				res.ElevateSecret = true
				res.AllSecretsVirtualized = false
			}
		}
	}
	if !enforce || len(resolved) == 0 {
		return res
	}
	// Never emit raw «sec:...» handles to end users on llm_output; downgrade virtualize -> redact.
	downgraded := make([]DLPSpan, len(resolved))
	for i, sp := range resolved {
		if sp.Action == ActionVirtualize {
			sp.Action = ActionRedact
		}
		downgraded[i] = sp
	}
	spliced, changed := p.spliceBytesWithPlaceholder(req.SessionID, work, downgraded, placeholder, &res)
	if changed {
		res.Bytes = spliced
	}
	return res
}

func (p *Pipeline) runLLMOutputTiers(ctx context.Context, req DLPInspectRequest, work []byte, enforce bool, res *PipelineResult) ([]DLPSpan, bool) {
	validUTF8 := utf8.Valid(work)
	var allSpans []DLPSpan

	// CR-04: Evaluate ONLY custom rules explicitly configured for llm_output BEFORE regex
	// execution and 4096-span accounting so unrestricted MCP rules cannot cause false 503s.
	if p.custom != nil && p.custom.SupportsExplicitContext(ContextLLMOutput) {
		t1Req := req
		t1Req.PayloadBytes = work
		t1Res, err := p.custom.InspectExplicitContext(ctx, t1Req)
		if err != nil {
			if enforce {
				res.Blocked = true
				res.BlockedRuleID = "DLP_TIER1_ERROR"
				res.UnavailableErr = err
				return nil, true
			}
		} else {
			allSpans = append(allSpans, t1Res.Spans...)
		}
	}

	// Collect eligible Tier-2/3 providers for this principal tier.
	var eligibleProvs []*HTTPProvider
	anyProvBlocks := false
	for _, prov := range p.providers {
		if !prov.SupportsContext(ContextLLMOutput, false) || !prov.MatchesTier(req.PrincipalTier) {
			continue
		}
		eligibleProvs = append(eligibleProvs, prov)
		if prov.DefaultAction() == ActionBlock {
			anyProvBlocks = true
		}
	}

	// Tier 2/3 external HTTP/UDS providers (Presidio, GCP DLP, Nightfall, canonical_span).
	if len(eligibleProvs) > 0 && len(work) > 0 {
		if !validUTF8 {
			if enforce {
				for _, prov := range eligibleProvs {
					if prov.FailPolicy() == "deny" {
						res.Blocked = true
						res.BlockedRuleID = "DLP_INVALID_UTF8"
						res.UnavailableErr = ErrInvalidUTF8
						return nil, true
					}
					// CR-06: RFC-002 escalate_taint MUST escalate to StateTaintedSecret.
					res.ElevateTainted = true
					res.ElevateSensitive = true
					res.ElevateSecret = true
					res.AllSecretsVirtualized = false
				}
			}
			return allSpans, false
		}
		// CR-05: Native Tier-0 secrets masked before egress to external providers MUST ALSO be
		// added to allSpans so masking never lets a bare credential slip past a blocking/redacting provider.
		nativeAction := ActionRedact
		if anyProvBlocks {
			nativeAction = ActionBlock
		}
		var c2Mask []DLPSpan
		for _, m := range handles.ScanSecrets(work) {
			sp := DLPSpan{
				StartByte:       m.Start,
				EndByte:         m.End,
				RuleID:          "native." + m.RuleID,
				InfoType:        "SECRET_CREDENTIAL",
				SensitivityTier: TierC2Secret,
				Confidence:      "HIGH",
				Action:          nativeAction,
				EngineID:        "taintwall.stage1",
			}
			c2Mask = append(c2Mask, sp)
			allSpans = append(allSpans, sp)
		}
		maskedWork := maskTier01Secrets(work, append(c2Mask, allSpans...))
		extReq := req
		extReq.PayloadBytes = maskedWork
		for _, prov := range eligibleProvs {
			pRes, pErr := prov.Inspect(ctx, extReq)
			if pErr != nil {
				if enforce && prov.FailPolicy() == "deny" {
					res.Blocked = true
					res.BlockedRuleID = "DLP_UNAVAILABLE"
					res.UnavailableErr = pErr
					return nil, true
				}
				// CR-06: RFC-002 escalate_taint -> StateTaintedSecret.
				res.ElevateTainted = true
				res.ElevateSensitive = true
				res.ElevateSecret = true
				res.AllSecretsVirtualized = false
				continue
			}
			if vErr := ValidateSpans(work, pRes.Spans); vErr != nil {
				if enforce && prov.FailPolicy() == "deny" {
					res.Blocked = true
					res.BlockedRuleID = "DLP_INVALID_SPAN"
					res.UnavailableErr = vErr
					return nil, true
				}
				res.ElevateTainted = true
				res.ElevateSensitive = true
				res.ElevateSecret = true
				res.AllSecretsVirtualized = false
				continue
			}
			allSpans = append(allSpans, pRes.Spans...)
		}
	}
	return allSpans, false
}

// PairedVeilgateEnabled reports whether Taintwall should honor attested Veilgate X-DLP-Hits headers.
func (p *Pipeline) PairedVeilgateEnabled() bool {
	return p != nil && p.cfg.PairedVeilgate.Enabled
}

// InspectOnly runs Tier-0 native + Tier-1 custom rules (and optional Tier-2 providers)
// without mutating bytes or minting handles — used by `taintwall check`.
// Also inspects decoded JSON string leaves so `\uXXXX` escapes cannot bypass Tier-1 rules.
func (p *Pipeline) InspectOnly(ctx context.Context, req DLPInspectRequest, runProviders bool) ([]DLPSpan, error) {
	if len(req.PayloadBytes) == 0 {
		return nil, nil
	}
	spans, err := p.inspectBuffer(ctx, req, req.PayloadBytes, runProviders)
	if err != nil {
		return spans, err
	}
	// Stage-2 parity: if payload is JSON, also inspect decoded string leaves so `\uXXXX` escapes are caught.
	if root, ok := decodeJSONStrict(req.PayloadBytes); ok {
		var leaves []string
		collectJSONStrings(root, 0, 0, &leaves)
		if len(leaves) > 0 {
			joined := []byte(strings.Join(leaves, "\n"))
			if !bytes.Equal(joined, req.PayloadBytes) {
				leafSpans, lerr := p.inspectBuffer(ctx, req, joined, runProviders)
				if lerr != nil {
					return spans, lerr
				}
				seen := make(map[string]bool, len(spans))
				for _, sp := range spans {
					seen[sp.RuleID] = true
				}
				for _, lsp := range leafSpans {
					// Add any decoded-only rule detections not already caught on raw bytes.
					if !seen[lsp.RuleID] {
						seen[lsp.RuleID] = true
						// Clamp synthetic offset to valid raw payload range for reporting.
						lsp.StartByte = 0
						lsp.EndByte = len(req.PayloadBytes)
						spans = append(spans, lsp)
					}
				}
			}
		}
	}
	return spans, nil
}

func (p *Pipeline) inspectBuffer(ctx context.Context, req DLPInspectRequest, buf []byte, runProviders bool) ([]DLPSpan, error) {
	var all []DLPSpan
	for _, m := range handles.ScanSecrets(buf) {
		all = append(all, DLPSpan{
			StartByte:       m.Start,
			EndByte:         m.End,
			RuleID:          "native." + m.RuleID,
			InfoType:        "SECRET_CREDENTIAL",
			SensitivityTier: TierC2Secret,
			Confidence:      "HIGH",
			Action:          ActionVirtualize,
			EngineID:        "taintwall.stage1",
		})
	}
	if p != nil && p.custom != nil {
		t1Req := req
		t1Req.PayloadBytes = buf
		res, err := p.custom.Inspect(ctx, t1Req)
		if err != nil {
			return nil, err
		}
		all = append(all, res.Spans...)
	}
	if runProviders && p != nil && len(p.providers) > 0 {
		maskedPayload := maskTier01Secrets(buf, all)
		extReq := req
		extReq.PayloadBytes = maskedPayload
		for _, prov := range p.providers {
			if !prov.SupportsContext(req.ContentContext, false) || !prov.MatchesTier(req.PrincipalTier) {
				continue
			}
			res, err := prov.Inspect(ctx, extReq)
			if err != nil {
				return all, err
			}
			if err := ValidateSpans(buf, res.Spans); err != nil {
				return all, err
			}
			all = append(all, res.Spans...)
		}
	}
	if len(all) > MaxSpansPerResponse {
		return nil, fmt.Errorf("%w: total spans %d > %d", ErrTooManySpans, len(all), MaxSpansPerResponse)
	}
	return ResolveSpans(all), nil
}

// ProcessPayload executes the full non-destructive 3-tier pipeline over a buffered payload:
//   - For valid JSON payloads (all MCP JSON-RPC & SSE JSON data), parses into a JSON AST,
//     runs Stage-2 `\uXXXX` leaf unescaping + unconditional `EscapeUntrustedHandles`, coalesces
//     all string leaves into a single inspection buffer (1 round-trip per external provider),
//     splices replacements cleanly into decoded Go strings (zero JSON breakout!), and re-encodes.
//   - For non-JSON payloads, operates on raw UTF-8 byte offsets with identical fail-closed guarantees.
func (p *Pipeline) ProcessPayload(ctx context.Context, req DLPInspectRequest, _ bool) PipelineResult {
	res := PipelineResult{
		Bytes:                 req.PayloadBytes,
		AllSecretsVirtualized: true,
	}
	if len(req.PayloadBytes) == 0 {
		return res
	}

	if root, ok := decodeJSONStrict(req.PayloadBytes); ok {
		return p.processJSONPayload(ctx, req, root)
	}
	return p.processRawPayload(ctx, req)
}

type jsonLeafRef struct {
	parentKey string
	set       func(string)
	val       string
	start     int
	end       int
}

type nestedJSONFrame struct {
	root  *any
	set   func(any)
	dirty bool
}

func (p *Pipeline) processJSONPayload(ctx context.Context, req DLPInspectRequest, root any) PipelineResult {
	res := PipelineResult{
		Bytes:                 req.PayloadBytes,
		AllSecretsVirtualized: true,
	}
	enforce := req.Mode == string(config.ModeEnforce)

	var leaves []*jsonLeafRef
	var nestedFrames []*nestedJSONFrame
	leafModified := false

	var collect func(v any, parentKey string, depth, nestedDepth int, setFn func(any), ownerFrame *nestedJSONFrame)
	collect = func(v any, parentKey string, depth, nestedDepth int, setFn func(any), ownerFrame *nestedJSONFrame) {
		if depth > maxJSONWalkDepth {
			return
		}
		switch typed := v.(type) {
		case string:
			// Stage-2 parity: descend into serialized JSON strings BEFORE running RevirtualizeEchoes
			// so large 64-bit integers inside nested JSON are preserved via json.Decoder.UseNumber().
			if nestedDepth < maxNestedJSONUnescape {
				if inner, ok := decodeJSONStrict([]byte(typed)); ok {
					innerRoot := inner
					frame := &nestedJSONFrame{root: &innerRoot, set: setFn}
					startLeafIdx := len(leaves)
					collect(innerRoot, "", depth+1, nestedDepth+1, func(nv any) { innerRoot = nv }, frame)
					if len(leaves) > startLeafIdx {
						nestedFrames = append(nestedFrames, frame)
						return
					}
				}
			}
			// Unconditionally escape spoofed «sec:...» handles on final decoded strings (fixes H6).
			clean := string(handles.EscapeUntrustedHandles([]byte(typed)))
			if enforce && p != nil && p.handleStore != nil {
				rev, echoCount := p.handleStore.RevirtualizeEchoes(req.SessionID, []byte(clean))
				if echoCount > 0 {
					clean = string(rev)
					res.VirtualizedCount += echoCount
				}
			}
			if clean != typed && enforce && setFn != nil {
				setFn(clean)
				leafModified = true
				if ownerFrame != nil {
					ownerFrame.dirty = true
				}
			}
			ref := &jsonLeafRef{
				parentKey: parentKey,
				val:       clean,
				set: func(s string) {
					if setFn != nil {
						setFn(s)
					}
					if ownerFrame != nil {
						ownerFrame.dirty = true
					}
				},
			}
			leaves = append(leaves, ref)
		case []any:
			for i := range typed {
				idx := i
				collect(typed[idx], "", depth+1, nestedDepth, func(nv any) {
					typed[idx] = nv
				}, ownerFrame)
			}
		case map[string]any:
			keys := make([]string, 0, len(typed))
			for k := range typed {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				curKey := k
				// Inspect object property names too (RFC-002 key-inspection requirement).
				cleanKey := string(handles.EscapeUntrustedHandles([]byte(curKey)))
				if enforce && p != nil && p.handleStore != nil {
					rev, echoCount := p.handleStore.RevirtualizeEchoes(req.SessionID, []byte(cleanKey))
					if echoCount > 0 {
						cleanKey = string(rev)
						res.VirtualizedCount += echoCount
					}
				}
				if cleanKey != curKey && enforce {
					val := typed[curKey]
					delete(typed, curKey)
					typed[cleanKey] = val
					curKey = cleanKey
					leafModified = true
					if ownerFrame != nil {
						ownerFrame.dirty = true
					}
				}
				keyName := curKey
				keyRef := &jsonLeafRef{
					val: keyName,
					set: func(newKey string) {
						if newKey == keyName {
							return
						}
						if val, exists := typed[keyName]; exists {
							delete(typed, keyName)
							typed[newKey] = val
							keyName = newKey
						}
						if ownerFrame != nil {
							ownerFrame.dirty = true
						}
					},
				}
				leaves = append(leaves, keyRef)
				collect(typed[keyName], keyName, depth+1, nestedDepth, func(nv any) {
					typed[keyName] = nv
				}, ownerFrame)
			}
		}
	}

	rootVal := root
	collect(rootVal, "", 0, 0, func(nv any) { rootVal = nv }, nil)

	// Coalesce all decoded string leaves into a single newline-delimited buffer so Tier-2/3
	// external providers perform a SINGLE HTTP/UDS round-trip per MCP response.
	var joinedBuf bytes.Buffer
	var keyCtxBuf bytes.Buffer
	type keyCtxLeaf struct {
		leaf     *jsonLeafRef
		valStart int
		valEnd   int
	}
	var keyCtxLeaves []keyCtxLeaf
	for i, lf := range leaves {
		if i > 0 {
			joinedBuf.WriteByte('\n')
		}
		lf.start = joinedBuf.Len()
		joinedBuf.WriteString(lf.val)
		lf.end = joinedBuf.Len()
		if lf.parentKey != "" && lf.val != "" {
			if keyCtxBuf.Len() > 0 {
				keyCtxBuf.WriteByte('\n')
			}
			keyCtxBuf.WriteString(lf.parentKey)
			keyCtxBuf.WriteString(": ")
			vs := keyCtxBuf.Len()
			keyCtxBuf.WriteString(lf.val)
			ve := keyCtxBuf.Len()
			keyCtxLeaves = append(keyCtxLeaves, keyCtxLeaf{leaf: lf, valStart: vs, valEnd: ve})
		}
	}
	work := joinedBuf.Bytes()

	allSpans, earlyStop := p.runAllTiers(ctx, req, work, enforce, &res)
	if earlyStop {
		return res
	}
	if keyCtxBuf.Len() > 0 {
		kcMatches := handles.ScanSecrets(keyCtxBuf.Bytes())
		for _, m := range kcMatches {
			for _, kl := range keyCtxLeaves {
				if m.Start >= kl.valStart && m.End <= kl.valEnd {
					allSpans = append(allSpans, DLPSpan{
						StartByte:       kl.leaf.start + (m.Start - kl.valStart),
						EndByte:         kl.leaf.start + (m.End - kl.valStart),
						RuleID:          "native." + m.RuleID,
						InfoType:        "SECRET_CREDENTIAL",
						SensitivityTier: TierC2Secret,
						Confidence:      "HIGH",
						Action:          ActionVirtualize,
						EngineID:        "taintwall.stage1",
					})
					break
				}
			}
		}
	}

	// Attested paired Veilgate X-DLP-Hits sentinel + pre-redacted "[REDACTED]" sentinel.
	p.applyPairedVeilgateHeaders(req, req.PayloadBytes, len(allSpans), &res)

	// Monotonic lattice aggregation over ALL raw spans before truncation.
	p.aggregateLattice(allSpans, &res)

	// Observe mode: zero wire mutation, zero Mint(), zero blocking!
	if !enforce {
		res.Bytes = req.PayloadBytes
		return res
	}

	// Clamp/split spans to individual leaf boundaries so no span crosses a synthetic '\n' separator.
	leafSpans := make([][]DLPSpan, len(leaves))
	for _, sp := range allSpans {
		for li, lf := range leaves {
			if sp.EndByte <= lf.start || sp.StartByte >= lf.end {
				continue
			}
			s := sp.StartByte
			if s < lf.start {
				s = lf.start
			}
			e := sp.EndByte
			if e > lf.end {
				e = lf.end
			}
			if e > s {
				local := sp
				local.StartByte = s - lf.start
				local.EndByte = e - lf.start
				leafSpans[li] = append(leafSpans[li], local)
			}
		}
	}

	modified := leafModified || res.VirtualizedCount > 0
	for li, lf := range leaves {
		if len(leafSpans[li]) == 0 {
			continue
		}
		resolved := ResolveSpans(leafSpans[li])
		for _, sp := range resolved {
			if sp.Action == ActionBlock {
				res.Blocked = true
				res.BlockedRuleID = sp.RuleID
				res.ElevateSensitive = true
				if sp.SensitivityTier == TierC2Secret {
					res.ElevateSecret = true
				}
				return res
			}
		}
		newVal, changed := p.spliceBytes(req.SessionID, []byte(lf.val), resolved, &res)
		if changed {
			lf.set(string(newVal))
			modified = true
		}
	}

	// Re-encode modified nested JSON strings ONCE each in bottom-up order.
	for _, nf := range nestedFrames {
		if !nf.dirty || nf.set == nil {
			continue
		}
		var nb bytes.Buffer
		nenc := json.NewEncoder(&nb)
		nenc.SetEscapeHTML(false)
		if err := nenc.Encode(*nf.root); err == nil {
			nf.set(strings.TrimSuffix(nb.String(), "\n"))
		}
	}

	if !modified {
		res.Bytes = req.PayloadBytes
		return res
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rootVal); err != nil {
		res.Blocked = true
		res.BlockedRuleID = "DLP_JSON_REENCODE_ERROR"
		res.UnavailableErr = err
		return res
	}
	encoded := out.Bytes()
	// json.Encoder appends a trailing '\n'; preserve original trailing-newline convention.
	if len(encoded) > 0 && encoded[len(encoded)-1] == '\n' && req.PayloadBytes[len(req.PayloadBytes)-1] != '\n' {
		encoded = encoded[:len(encoded)-1]
	}
	res.Bytes = encoded
	return res
}

func (p *Pipeline) processRawPayload(ctx context.Context, req DLPInspectRequest) PipelineResult {
	res := PipelineResult{
		Bytes:                 req.PayloadBytes,
		AllSecretsVirtualized: true,
	}
	enforce := req.Mode == string(config.ModeEnforce)

	// Unconditionally escape untrusted delimiter spoofing (fixes H6).
	work := handles.EscapeUntrustedHandles(req.PayloadBytes)
	if enforce && p != nil && p.handleStore != nil {
		var echoCount int
		work, echoCount = p.handleStore.RevirtualizeEchoes(req.SessionID, work)
		res.VirtualizedCount += echoCount
	}

	allSpans, earlyStop := p.runAllTiers(ctx, req, work, enforce, &res)
	if earlyStop {
		return res
	}

	p.applyPairedVeilgateHeaders(req, work, len(allSpans), &res)
	p.aggregateLattice(allSpans, &res)

	if !enforce {
		res.Bytes = req.PayloadBytes
		return res
	}

	resolved := ResolveSpans(allSpans)
	for _, sp := range resolved {
		if sp.Action == ActionBlock {
			res.Blocked = true
			res.BlockedRuleID = sp.RuleID
			res.ElevateSensitive = true
			if sp.SensitivityTier == TierC2Secret {
				res.ElevateSecret = true
			}
			return res
		}
	}

	if len(resolved) == 0 {
		res.Bytes = work
		return res
	}
	spliced, _ := p.spliceBytes(req.SessionID, work, resolved, &res)
	res.Bytes = spliced
	return res
}

func (p *Pipeline) runAllTiers(ctx context.Context, req DLPInspectRequest, work []byte, enforce bool, res *PipelineResult) ([]DLPSpan, bool) {
	validUTF8 := utf8.Valid(work)

	var allSpans []DLPSpan
	// Tier 0: Native Stage-1 secret scanner
	for _, m := range handles.ScanSecrets(work) {
		allSpans = append(allSpans, DLPSpan{
			StartByte:       m.Start,
			EndByte:         m.End,
			RuleID:          "native." + m.RuleID,
			InfoType:        "SECRET_CREDENTIAL",
			SensitivityTier: TierC2Secret,
			Confidence:      "HIGH",
			Action:          ActionVirtualize,
			EngineID:        "taintwall.stage1",
		})
	}

	// Tier 1: Startup-compiled YAML custom rules
	if p != nil && p.custom != nil {
		t1Req := req
		t1Req.PayloadBytes = work
		t1Res, err := p.custom.Inspect(ctx, t1Req)
		if err != nil {
			if enforce {
				res.Blocked = true
				res.BlockedRuleID = "DLP_TIER1_ERROR"
				res.UnavailableErr = err
				return nil, true
			}
		} else {
			allSpans = append(allSpans, t1Res.Spans...)
		}
	}

	// Tier 2/3 external HTTP/UDS providers (masking Tier-0/1 C2_SECRET & ActionVirtualize spans BEFORE egress!)
	if p != nil && len(p.providers) > 0 && len(work) > 0 {
		if !validUTF8 {
			if enforce {
				for _, prov := range p.providers {
					if !prov.SupportsContext(req.ContentContext, false) {
						continue
					}
					if prov.FailPolicy() == "deny" {
						res.Blocked = true
						res.BlockedRuleID = "DLP_INVALID_UTF8"
						res.UnavailableErr = ErrInvalidUTF8
						return nil, true
					}
					res.ElevateSensitive = true
					res.ElevateSecret = true
					res.AllSecretsVirtualized = false
				}
			}
		} else {
			// Mask Tier-0/1 secrets in the original coordinate space first (preserves 1:1 byte offsets).
			// In observe mode, also scrub any active-session echoes on the outbound external copy
			// (observe never splices returned spans back into work, so echo scrubbing cannot misalign wire bytes).
			maskedWork := maskTier01Secrets(work, allSpans)
			observeEchoShifted := false
			if !enforce && p.handleStore != nil {
				scrubbed, echoCount := p.handleStore.RevirtualizeEchoes(req.SessionID, maskedWork)
				if echoCount > 0 {
					maskedWork = scrubbed
					observeEchoShifted = true
				}
			}
			extReq := req
			extReq.PayloadBytes = maskedWork
			for _, prov := range p.providers {
				if !prov.SupportsContext(req.ContentContext, false) || !prov.MatchesTier(req.PrincipalTier) {
					continue
				}
				pRes, err := prov.Inspect(ctx, extReq)
				if err == nil && !observeEchoShifted {
					// Re-validate spans against original unmasked `work` so multi-byte runes cannot be split.
					err = ValidateSpans(work, pRes.Spans)
				}
				if err != nil {
					if enforce {
						if prov.FailPolicy() == "deny" {
							res.Blocked = true
							res.BlockedRuleID = "DLP_UNAVAILABLE:" + prov.ID()
							res.UnavailableErr = err
							return nil, true
						}
						// annotate-only provider with fail_policy: escalate_taint
						res.ElevateSensitive = true
						res.ElevateSecret = true
						res.AllSecretsVirtualized = false
					}
					continue
				}
				allSpans = append(allSpans, pRes.Spans...)
			}
		}
	}

	// Global span cap across all tiers (fixes H7).
	if len(allSpans) > MaxSpansPerResponse {
		if enforce {
			res.Blocked = true
			res.BlockedRuleID = "DLP_TOO_MANY_SPANS"
			res.UnavailableErr = ErrTooManySpans
			return nil, true
		}
		allSpans = allSpans[:MaxSpansPerResponse]
	}

	return allSpans, false
}

func (p *Pipeline) applyPairedVeilgateHeaders(req DLPInspectRequest, rawPayload []byte, localSpanCount int, res *PipelineResult) {
	// RFC-002 confidentiality fallback: elevate sensitivity on literal "[REDACTED]" sentinel
	// even when paired_veilgate is disabled or no attested X-DLP-Hits header was received.
	hasRedactedSentinel := bytes.Contains(rawPayload, []byte("[REDACTED]"))
	if hasRedactedSentinel {
		res.ElevateSensitive = true
	}
	if p == nil || !p.cfg.PairedVeilgate.Enabled || req.UpstreamHeaders == nil {
		return
	}
	hits := strings.TrimSpace(req.UpstreamHeaders["X-DLP-Hits"])
	if hits == "" {
		return
	}
	validCount := 0
	for _, h := range strings.Split(hits, ",") {
		if validCount >= maxAttestedDLPHits {
			break
		}
		id := strings.TrimSpace(h)
		if id == "" || !IsValidRuleID(id) {
			continue
		}
		res.MatchedRuleIDs = append(res.MatchedRuleIDs, "veilgate."+id)
		validCount++
	}
	if validCount == 0 {
		return
	}
	res.ElevateSensitive = true
	// Fail closed (C2_SECRET) if Veilgate flagged DLP hits and either bytes were pre-redacted
	// OR Taintwall found 0 local spans (e.g., custom Veilgate pattern or custom replacement string).
	if localSpanCount == 0 || hasRedactedSentinel {
		res.ElevateSecret = true
		res.AllSecretsVirtualized = false
	}
}

func (p *Pipeline) aggregateLattice(allSpans []DLPSpan, res *PipelineResult) {
	seenRule := make(map[string]bool, len(allSpans))
	for _, id := range res.MatchedRuleIDs {
		seenRule[id] = true
	}
	for _, sp := range allSpans {
		if !seenRule[sp.RuleID] {
			seenRule[sp.RuleID] = true
			res.MatchedRuleIDs = append(res.MatchedRuleIDs, sp.RuleID)
		}
		if sp.SensitivityTier == TierC1Context {
			res.ElevateSensitive = true
		}
		if sp.Action == ActionRedact {
			res.ElevateSensitive = true
			if sp.SensitivityTier == TierC2Secret {
				res.ElevateSecret = true
			}
		}
	}
}

func (p *Pipeline) spliceBytes(sessionID string, src []byte, resolved []DLPSpan, res *PipelineResult) ([]byte, bool) {
	return p.spliceBytesWithPlaceholder(sessionID, src, resolved, config.DefaultRedactionPlaceholder, res)
}

func (p *Pipeline) spliceBytesWithPlaceholder(sessionID string, src []byte, resolved []DLPSpan, placeholder string, res *PipelineResult) ([]byte, bool) {
	if len(resolved) == 0 {
		return src, false
	}
	if strings.TrimSpace(placeholder) == "" {
		placeholder = config.DefaultRedactionPlaceholder
	}
	var out bytes.Buffer
	out.Grow(len(src) + len(resolved)*24)
	cursor := 0
	changed := false
	for _, sp := range resolved {
		if sp.StartByte < cursor || sp.EndByte > len(src) {
			continue
		}
		out.Write(src[cursor:sp.StartByte])
		rawSpan := src[sp.StartByte:sp.EndByte]
		switch sp.Action {
		case ActionVirtualize:
			if p != nil && p.handleStore != nil {
				rec := p.handleStore.Mint(sessionID, rawSpan, nil, nil)
				if rec != nil {
					out.WriteString(rec.WireToken())
					res.VirtualizedCount++
					changed = true
				} else {
					out.WriteString(placeholder)
					res.AllSecretsVirtualized = false
					res.ElevateSecret = true
					changed = true
				}
			} else {
				out.Write(rawSpan)
				res.AllSecretsVirtualized = false
				res.ElevateSecret = true
			}
		case ActionRedact:
			out.WriteString(placeholder)
			res.RedactedCount++
			res.ElevateSensitive = true
			changed = true
			if sp.SensitivityTier == TierC2Secret {
				res.ElevateSecret = true
				res.AllSecretsVirtualized = false
			}
		case ActionAnnotate:
			out.Write(rawSpan)
			res.ElevateSensitive = true
			if sp.SensitivityTier == TierC2Secret {
				res.ElevateSecret = true
				res.AllSecretsVirtualized = false
			}
		default:
			out.Write(rawSpan)
		}
		cursor = sp.EndByte
	}
	out.Write(src[cursor:])
	return out.Bytes(), changed
}

// maskTier01Secrets replaces C2_SECRET and ActionVirtualize spans with exact-same-byte-length
// inert 'X' characters BEFORE sending payload bytes to external Tier-2/3 sidecars or SaaS DLP engines.
func maskTier01Secrets(payload []byte, spans []DLPSpan) []byte {
	if len(spans) == 0 {
		return payload
	}
	masked := append([]byte(nil), payload...)
	for _, sp := range spans {
		if sp.SensitivityTier != TierC2Secret && sp.Action != ActionVirtualize {
			continue
		}
		if sp.StartByte >= 0 && sp.EndByte <= len(masked) && sp.StartByte < sp.EndByte {
			for i := sp.StartByte; i < sp.EndByte; i++ {
				masked[i] = 'X'
			}
		}
	}
	return masked
}

func decodeJSONStrict(data []byte) (any, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	// Ensure no trailing garbage after the root JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return root, true
}

func collectJSONStrings(v any, depth, nestedDepth int, out *[]string) {
	if depth > maxJSONWalkDepth {
		return
	}
	switch typed := v.(type) {
	case string:
		*out = append(*out, typed)
		if nestedDepth < maxNestedJSONUnescape {
			if inner, ok := decodeJSONStrict([]byte(typed)); ok {
				collectJSONStrings(inner, depth+1, nestedDepth+1, out)
			}
		}
	case []any:
		for _, elem := range typed {
			collectJSONStrings(elem, depth+1, nestedDepth, out)
		}
	case map[string]any:
		for k, val := range typed {
			*out = append(*out, k)
			collectJSONStrings(val, depth+1, nestedDepth, out)
		}
	}
}
