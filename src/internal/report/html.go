// Package report generates self-contained HTML + interactive SVG Execution-Flow
// and EU AI Act Art. 12 compliance reports strictly from SQLite metadata.
package report

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/graph"
)

// Options configures report generation (filtering, Ed25519 verification, zero-JS mode).
type Options struct {
	SessionFilter string
	AgentFilter   string
	PubKey        ed25519.PublicKey
	NoJS          bool
	MaxDecisions  int // 0 = unlimited in graph.json; bottom audit table remains capped at 500 for page size
}

// OWASPRow summarizes OWASP Agentic Top 10 (2026) control hits.
type OWASPRow struct {
	Code  string
	Title string
	Hits  int
}

// ToxicFlowRow highlights observed or blocked source->sink chains in plain English.
type ToxicFlowRow struct {
	SessionID   string
	AgentID     string
	DecisionID  string
	Headline    string
	Explanation string
	SourceLabel string
	StateLabel  string
	SinkLabel   string
	Chain       string
	Action      string
	ActionLabel string
	RuleID      string
	OWASPTags   string
	Severity    string
	ShortHash   string
	Count       int
}

// StaticSessionView powers the pure-Go zero-JS (<details> / --no-js) vertical per-session SVG fallback.
type StaticSessionView struct {
	Summary graph.SessionSummary
	Nodes   []staticNodeView
	Edges   []staticEdgeView
	SVGW    int
	SVGH    int
}

type staticNodeView struct {
	ID         string
	Label      string
	Sublabel   string
	Crypto     string
	ActionTag  string
	Accent     string
	X          int
	Y          int
	Fill       string
	Stroke     string
	Dashed     bool
}

type staticEdgeView struct {
	Path   string
	Color  string
	Dashed bool
	Label  string
	LabelX int
	LabelY int
}

// ReportData is the XSS-safe template model (metadata + cryptographic hashes only).
type ReportData struct {
	GeneratedAt    string
	SessionFilter  string
	AgentFilter    string
	NoJS           bool
	Chain          audit.ChainVerifyResult
	ChainIntegrity graph.ChainIntegrity
	GraphSummary   graph.GraphSummary
	TotalDecisions int
	TruncatedRows  bool
	ShownDecisions int
	DenyCount      int
	ApprovalCount  int
	TrifectaCount  int
	AuditGapCount  int
	ObservedTools  int
	UniqueSessions int
	GraphJSON      template.JS // strictly JSON-escaped (\u003c / \u003e / \u0026) for <script type="application/json">
	StaticSessions []StaticSessionView
	OWASPRows      []OWASPRow
	ToxicFlows     []ToxicFlowRow
	Kills          []audit.KilledEntity
	Decisions      []decisionView
}

type decisionView struct {
	Seq           int64
	DecisionID    string
	SessionID     string
	AgentID       string
	TraceID       string
	ToolLabel     string
	Action        string
	RuleID        string
	OWASPTags     string
	Trifecta      int
	ShortHash     string
	SigStatus     string
	ChainVerified bool
	TimestampMs   int64
}

// GenerateHTML compiles a self-contained Execution-Flow & EU AI Act Art. 12 HTML/SVG report.
func GenerateHTML(ctx context.Context, store *audit.Store, sessionFilter string) ([]byte, error) {
	return GenerateHTMLWithOptions(ctx, store, Options{SessionFilter: sessionFilter})
}

// GenerateHTMLWithOptions compiles a self-contained HTML report from canonical taintwall.graph.v1 data.
func GenerateHTMLWithOptions(ctx context.Context, store *audit.Store, opts Options) ([]byte, error) {
	if store == nil {
		return nil, fmt.Errorf("audit store is required")
	}

	sessionFilter := strings.TrimSpace(opts.SessionFilter)
	agentFilter := strings.TrimSpace(opts.AgentFilter)

	doc, err := graph.Build(ctx, store, graph.BuildOptions{
		SessionFilter: sessionFilter,
		AgentFilter:   agentFilter,
		PubKey:        opts.PubKey,
		MaxDecisions:  opts.MaxDecisions,
	})
	if err != nil {
		return nil, fmt.Errorf("build execution graph: %w", err)
	}

	chain, err := store.VerifyDecisionChain(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify decision chain: %w", err)
	}
	decisions, err := store.ListDecisionsFiltered(ctx, sessionFilter, agentFilter, 500)
	if err != nil {
		return nil, fmt.Errorf("list decisions: %w", err)
	}
	stats, err := store.DecisionStats(ctx, sessionFilter)
	if err != nil {
		return nil, fmt.Errorf("aggregate decision stats: %w", err)
	}
	tools, err := store.ListObservedTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("list observed tools: %w", err)
	}
	obsCalls, obsSessCount, err := store.DistinctObservedToolCalls(ctx, sessionFilter, 200)
	if err != nil {
		return nil, fmt.Errorf("list distinct observed tool calls: %w", err)
	}
	toxicSinkMap, err := store.ToxicSinkLabels(ctx, sessionFilter)
	if err != nil {
		return nil, fmt.Errorf("list toxic sink labels: %w", err)
	}
	kills, err := store.LoadKills(ctx)
	if err != nil {
		return nil, fmt.Errorf("load kills: %w", err)
	}

	if sessionFilter != "" {
		filteredKills := make([]audit.KilledEntity, 0, len(kills))
		for _, k := range kills {
			if k.EntityType != "session" || k.EntityID == sessionFilter {
				filteredKills = append(filteredKills, k)
			}
		}
		kills = filteredKills
	}

	nodeByDecID := make(map[string]graph.GraphNode, len(doc.Nodes))
	for _, n := range doc.Nodes {
		if n.DecisionID != "" {
			nodeByDecID[n.DecisionID] = n
		}
	}

	var decViews []decisionView
	var toxicFlows []ToxicFlowRow
	toxicIndex := make(map[string]int)

	for _, d := range decisions {
		tags := d.OWASPASI
		if len(tags) == 0 && d.RuleID != "" {
			tags = audit.OWASPForRule(d.RuleID)
		}
		toolLbl := "llm#tools[]"
		if d.Tool != nil && d.Tool.Name != "" {
			toolLbl = d.Tool.Server + "#" + d.Tool.Name
		}
		shortHash := d.EntryHash
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		traceShort := d.TraceID
		if len(traceShort) > 16 {
			traceShort = traceShort[:16]
		}
		sigStatus := "unsigned"
		chainOK := true
		if gn, ok := nodeByDecID[d.DecisionID]; ok {
			sigStatus = gn.Crypto.SigStatus
			chainOK = gn.Crypto.ChainVerified
		}
		decViews = append(decViews, decisionView{
			Seq:           d.Seq,
			DecisionID:    d.DecisionID,
			SessionID:     d.SessionID,
			AgentID:       d.AgentID,
			TraceID:       traceShort,
			ToolLabel:     toolLbl,
			Action:        d.Action,
			RuleID:        d.RuleID,
			OWASPTags:     strings.Join(tags, ", "),
			Trifecta:      d.TrifectaLegs.Count,
			ShortHash:     shortHash,
			SigStatus:     sigStatus,
			ChainVerified: chainOK,
			TimestampMs:   d.TimestampMs,
		})
		if strings.Contains(d.Action, "DENY") || d.Action == "REQUIRE_APPROVAL" || d.TrifectaLegs.Count >= 3 {
			src := sourceLabelForDecision(d)
			sev := "MEDIUM"
			if d.TrifectaLegs.Count >= 3 || d.RuleID == "L0_LETHAL_TRIFECTA" || d.RuleID == "L0_SESSION_KILLED" {
				sev = "HIGH"
			}
			effState := d.EffectiveState
			if effState == "" {
				effState = "Tainted"
			}
			chainStr := fmt.Sprintf("%s -> [%s] -> %s", src, effState, toolLbl)
			dedupKey := d.SessionID + "|" + chainStr + "|" + d.Action + "|" + d.RuleID
			if idx, exists := toxicIndex[dedupKey]; exists {
				toxicFlows[idx].Count++
			} else {
				headline, explanation, actLbl := describeToxicFlow(d, src, effState, toolLbl)
				toxicIndex[dedupKey] = len(toxicFlows)
				toxicFlows = append(toxicFlows, ToxicFlowRow{
					SessionID:   d.SessionID,
					AgentID:     d.AgentID,
					DecisionID:  d.DecisionID,
					Headline:    headline,
					Explanation: explanation,
					SourceLabel: src,
					StateLabel:  humanStateLabel(effState),
					SinkLabel:   toolLbl,
					Chain:       chainStr,
					Action:      d.Action,
					ActionLabel: actLbl,
					RuleID:      d.RuleID,
					OWASPTags:   strings.Join(tags, ", "),
					Severity:    sev,
					ShortHash:   shortHash,
					Count:       1,
				})
			}
		}
	}

	var owaspRows []OWASPRow
	for i := 1; i <= 10; i++ {
		code := fmt.Sprintf("ASI%02d", i)
		owaspRows = append(owaspRows, OWASPRow{
			Code:  code,
			Title: audit.OWASPTitle(code),
			Hits:  stats.OWASPHits[code],
		})
	}

	observedToolSet := make(map[string]struct{}, len(tools)+len(obsCalls)+len(decisions))
	for _, t := range tools {
		if t.ToolName != "" {
			observedToolSet[t.ServerName+"#"+t.ToolName] = struct{}{}
		}
	}
	for _, lbl := range obsCalls {
		if lbl != "" {
			observedToolSet[lbl] = struct{}{}
		}
	}
	for _, d := range decisions {
		if d.Tool != nil && d.Tool.Name != "" {
			observedToolSet[d.Tool.Server+"#"+d.Tool.Name] = struct{}{}
		}
	}
	for lbl, isToxic := range toxicSinkMap {
		if isToxic && lbl != "" {
			observedToolSet[lbl] = struct{}{}
		}
	}

	uniqSess := stats.UniqueSessions
	if obsSessCount > uniqSess {
		uniqSess = obsSessCount
	}
	if doc.Summary.TotalSessions > uniqSess {
		uniqSess = doc.Summary.TotalSessions
	}

	staticSessions := buildStaticSessionSVGs(doc, opts.NoJS)

	var safeJSON template.JS
	if !opts.NoJS {
		rawJSON, mErr := json.Marshal(doc)
		if mErr != nil {
			return nil, fmt.Errorf("marshal embedded graph json: %w", mErr)
		}
		escaped := strings.NewReplacer(
			"</", "<\\/",
			"\u2028", "\\u2028",
			"\u2029", "\\u2029",
		).Replace(string(rawJSON))
		safeJSON = template.JS(escaped)
	}

	totalDec := stats.TotalDecisions
	if agentFilter != "" {
		totalDec = doc.Summary.TotalDecisions
	}

	data := ReportData{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		SessionFilter:  sessionFilter,
		AgentFilter:    agentFilter,
		NoJS:           opts.NoJS,
		Chain:          chain,
		ChainIntegrity: doc.ChainIntegrity,
		GraphSummary:   doc.Summary,
		TotalDecisions: totalDec,
		TruncatedRows:  totalDec > len(decisions),
		ShownDecisions: len(decisions),
		DenyCount:      stats.DenyCount,
		ApprovalCount:  stats.ApprovalCount,
		TrifectaCount:  stats.TrifectaCount,
		AuditGapCount:  stats.AuditGapCount,
		ObservedTools:  len(observedToolSet),
		UniqueSessions: uniqSess,
		GraphJSON:      safeJSON,
		StaticSessions: staticSessions,
		OWASPRows:      owaspRows,
		ToxicFlows:     toxicFlows,
		Kills:          kills,
		Decisions:      decViews,
	}

	var buf bytes.Buffer
	if err := reportTmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render html report: %w", err)
	}
	return buf.Bytes(), nil
}

func sourceLabelForDecision(d audit.DecisionRecord) string {
	if d.InjectionPoint != nil && d.InjectionPoint.Tool != "" {
		return d.InjectionPoint.Server + "#" + d.InjectionPoint.Tool
	}
	if d.TrifectaLegs.Untrusted {
		return "untrusted_context"
	}
	return "trusted#prompt"
}

func humanStateLabel(st string) string {
	switch st {
	case "Tainted+Secret":
		return "Untrusted Input + Raw Secret (C2)"
	case "Tainted+Sensitive":
		return "Untrusted Input + Sensitive Data"
	case "Tainted(untrusted)":
		return "Untrusted Input in Context"
	case "Sensitive+Secret":
		return "Raw Secret Accessed (C2)"
	case "Sensitive":
		return "Sensitive Internal Data"
	default:
		if st == "" {
			return "Tainted Session"
		}
		return st
	}
}

func describeToxicFlow(d audit.DecisionRecord, _, effState, _ string) (headline, explanation, actionLabel string) {
	switch {
	case d.RuleID == "L0_SESSION_KILLED" || d.Action == "KILL_SWITCH":
		headline = "Session Terminated by Emergency Kill Switch"
		actionLabel = "KILLED"
		explanation = "Session was revoked before this tool could execute; all active secret handles and pending approvals were cleared."
	case d.Action == "REQUIRE_APPROVAL":
		headline = "Paused for Human Approval (Sensitive Action While Tainted)"
		actionLabel = "APPROVAL REQUIRED"
		explanation = "Untrusted input entered a sensitive session before this action was attempted. Taintwall paused execution pending out-of-band human sign-off."
	case d.RuleID == "L0_LETHAL_TRIFECTA" || d.TrifectaLegs.Count >= 3:
		headline = "Blocked Exfiltration / Hijack Attempt (Lethal Trifecta)"
		actionLabel = "BLOCKED & STRIPPED"
		if d.Detail != "" {
			explanation = d.Detail
		} else {
			explanation = fmt.Sprintf("All 3 Lethal Trifecta conditions were met (%s + external/destructive sink). Taintwall blocked the call and stripped the tool from the next LLM turn.", effState)
		}
	default:
		headline = "Blocked Unauthorized Tool Call"
		actionLabel = "BLOCKED"
		if d.Detail != "" {
			explanation = d.Detail
		} else {
			explanation = fmt.Sprintf("Policy rule %s prevented this tool from running while the session was in %s state.", d.RuleID, effState)
		}
	}
	return headline, explanation, actionLabel
}

// buildStaticSessionSVGs renders clean vertical top-to-bottom per-session SVGs for --no-js and <noscript>.
func buildStaticSessionSVGs(doc graph.GraphDocument, includeAll bool) []StaticSessionView {
	bySessNodes := make(map[string][]graph.GraphNode)
	for _, n := range doc.Nodes {
		bySessNodes[n.SessionID] = append(bySessNodes[n.SessionID], n)
	}
	bySessEdges := make(map[string][]graph.GraphEdge)
	for _, e := range doc.Edges {
		if e.SessionID != "" && (e.TargetSessionID == "" || e.TargetSessionID == e.SessionID) {
			bySessEdges[e.SessionID] = append(bySessEdges[e.SessionID], e)
		}
	}

	limit := len(doc.Sessions)
	if !includeAll && limit > 20 {
		limit = 20
	}

	const (
		cardW   = 360
		cardH   = 78
		spineX  = 86
		branchX = 510
		rowStep = 114
		startY  = 24
	)

	out := make([]StaticSessionView, 0, limit)
	for i := 0; i < limit; i++ {
		s := doc.Sessions[i]
		nodes := bySessNodes[s.SessionID]
		edges := bySessEdges[s.SessionID]

		pos := make(map[string][2]int, len(nodes))
		hasBranch := false
		row := 0
		lastSpineY := startY
		// Place main spine vertically and branches (LLM strip / HITL) to the right.
		for _, n := range nodes {
			if n.NodeType == graph.NodeTypeHITLApproval || n.NodeType == graph.NodeTypeLLMCall {
				continue
			}
			y := startY + row*rowStep
			pos[n.ID] = [2]int{spineX, y}
			lastSpineY = y
			row++
		}
		branchRow := 0
		for _, n := range nodes {
			if n.NodeType != graph.NodeTypeHITLApproval && n.NodeType != graph.NodeTypeLLMCall {
				continue
			}
			hasBranch = true
			y := startY + branchRow*rowStep
			for _, e := range edges {
				if e.Source == n.ID {
					if tp, ok := pos[e.Target]; ok {
						y = tp[1]
						break
					}
				}
				if e.Target == n.ID {
					if sp, ok := pos[e.Source]; ok {
						y = sp[1]
						break
					}
				}
			}
			pos[n.ID] = [2]int{branchX, y}
			if y > lastSpineY {
				lastSpineY = y
			}
			branchRow++
		}

		svgW := 520
		if hasBranch {
			svgW = branchX + cardW + 40
		}
		svgH := lastSpineY + cardH + 36
		if svgH < 180 {
			svgH = 180
		}

		sv := StaticSessionView{
			Summary: s,
			SVGW:    svgW,
			SVGH:    svgH,
		}
		for _, n := range nodes {
			p := pos[n.ID]
			fill, stroke, accent, actTag, dashed := staticNodePalette(n)
			sub := n.StateAfter
			if n.Turn > 0 {
				sub = fmt.Sprintf("Turn %d · %s", n.Turn, sub)
			}
			sv.Nodes = append(sv.Nodes, staticNodeView{
				ID:        n.ID,
				Label:     truncateLabel(n.Label, 34),
				Sublabel:  truncateLabel(sub, 44),
				Crypto:    truncateLabel(shortStaticCrypto(n.Crypto), 48),
				ActionTag: actTag,
				Accent:    accent,
				X:         p[0],
				Y:         p[1],
				Fill:      fill,
				Stroke:    stroke,
				Dashed:    dashed,
			})
		}
		for _, e := range edges {
			sp, ok1 := pos[e.Source]
			dp, ok2 := pos[e.Target]
			if !ok1 || !ok2 {
				continue
			}
			path, lx, ly := staticVerticalEdgePath(sp, dp, e.Type, cardW, cardH)
			color, dashed := staticEdgePalette(e)
			sv.Edges = append(sv.Edges, staticEdgeView{
				Path:   path,
				Color:  color,
				Dashed: dashed,
				Label:  truncateLabel(e.Label, 24),
				LabelX: lx,
				LabelY: ly,
			})
		}
		out = append(out, sv)
	}
	return out
}

func staticNodePalette(n graph.GraphNode) (fill, stroke, accent, actTag string, dashed bool) {
	if (!n.Crypto.ChainVerified && (n.Seq != 0 || strings.Contains(n.Crypto.ChainError, "tamper"))) || n.Crypto.SigStatus == "invalid" {
		return "#2a0f14", "#ef4444", "#ef4444", "TAMPERED", true
	}
	if n.NodeType == graph.NodeTypeKillSwitch || n.Action == "KILL_SWITCH" {
		return "#1e132b", "#7e22ce", "#c084fc", "KILLED", false
	}
	if n.NodeType == graph.NodeTypeHITLApproval || n.Action == "REQUIRE_APPROVAL" {
		return "#21190c", "#b45309", "#f59e0b", "APPROVAL", false
	}
	if strings.Contains(n.Action, "DENY") {
		return "#241015", "#b91c1c", "#ef4444", "BLOCKED", false
	}
	if n.NodeType == graph.NodeTypeLLMCall {
		return "#151936", "#4f46e5", "#818cf8", "STRIPPED", false
	}
	return "#111827", "#263248", "#10b981", "ALLOWED", false
}

func staticEdgePalette(e graph.GraphEdge) (color string, dashed bool) {
	if !e.HashLinkVerified {
		return "#ef4444", false
	}
	switch e.Type {
	case graph.EdgeTypeTaintCausal:
		return "#f59e0b", true
	case graph.EdgeTypeDualStrip:
		return "#a855f7", true
	case graph.EdgeTypeApprovalBind:
		return "#eab308", true
	case graph.EdgeTypeSubagentSpawn:
		return "#22d3ee", true
	default:
		return "#475569", false
	}
}

func staticVerticalEdgePath(sp, dp [2]int, edgeType string, w, h int) (path string, lx, ly int) {
	if edgeType == graph.EdgeTypeTaintCausal {
		// Left gutter bezier arc so it never collides with cards.
		x1, y1 := sp[0], sp[1]+h/2
		x2, y2 := dp[0], dp[1]+h/2
		gutterX := 24
		midY := (y1 + y2) / 2
		return fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, gutterX, y1, gutterX, y2, x2, y2), gutterX + 22, midY
	}
	if sp[0] != dp[0] {
		// Horizontal branch connection between spine and right branch card.
		if dp[0] > sp[0] {
			x1, y1 := sp[0]+w, sp[1]+h/2
			x2, y2 := dp[0], dp[1]+h/2
			mx := (x1 + x2) / 2
			return fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, mx, y1, mx, y2, x2, y2), mx, (y1+y2)/2 - 8
		}
		x1, y1 := sp[0], sp[1]+h/2
		x2, y2 := dp[0]+w, dp[1]+h/2
		mx := (x1 + x2) / 2
		return fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, mx, y1, mx, y2, x2, y2), mx, (y1+y2)/2 - 8
	}
	// Standard vertical top-to-bottom sequence edge.
	x := sp[0] + w/2
	y1 := sp[1] + h
	y2 := dp[1]
	return fmt.Sprintf("M%d,%d L%d,%d", x, y1, x, y2), x + 10, (y1 + y2) / 2
}

func shortStaticCrypto(c graph.CryptoProof) string {
	var parts []string
	if c.EntryHash != "" {
		h := c.EntryHash
		if len(h) > 10 {
			h = h[:10]
		}
		if c.ChainVerified {
			parts = append(parts, "SHA:"+h+" OK")
		} else {
			parts = append(parts, "SHA:"+h+" BROKEN")
		}
	} else if c.SchemaSHA256 != "" {
		h := c.SchemaSHA256
		if len(h) > 10 {
			h = h[:10]
		}
		parts = append(parts, "Pin:"+h)
	}
	if c.SigStatus == "verified" {
		parts = append(parts, "Ed25519 Verified")
	} else if c.SigStatus == "invalid" {
		parts = append(parts, "Ed25519 Invalid")
	} else if c.SigStatus == "signed_unverified" {
		parts = append(parts, "Ed25519 Signed")
	}
	return strings.Join(parts, " · ")
}

func truncateLabel(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}
