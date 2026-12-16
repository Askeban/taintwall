// Package report generates self-contained static HTML + inline SVG Toxic-Flow
// discovery and compliance reports strictly from SQLite metadata.
package report

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
)

// GraphNode renders one SVG node in the toxic-flow DAG.
type GraphNode struct {
	ID       string
	Label    string
	Sublabel string
	X        int
	Y        int
	Fill     string
	Stroke   string
}

// GraphEdge renders one directed SVG edge in the toxic-flow DAG.
type GraphEdge struct {
	X1     int
	Y1     int
	X2     int
	Y2     int
	Color  string
	Dashed bool
	Label  string
}

// OWASPRow summarizes OWASP Agentic Top 10 (2026) control hits.
type OWASPRow struct {
	Code  string
	Title string
	Hits  int
}

// ToxicFlowRow highlights observed or blocked source->sink chains in a session.
type ToxicFlowRow struct {
	SessionID string
	AgentID   string
	Chain     string
	Action    string
	RuleID    string
	OWASPTags string
	Severity  string
	ShortHash string
	Count     int
}

// ReportData is the XSS-safe template model (metadata only, zero raw prompts/args/secrets).
type ReportData struct {
	GeneratedAt    string
	SessionFilter  string
	Chain          audit.ChainVerifyResult
	TotalDecisions int
	TruncatedRows  bool
	ShownDecisions int
	DenyCount      int
	ApprovalCount  int
	TrifectaCount  int
	AuditGapCount  int
	ObservedTools  int
	UniqueSessions int
	SVGWidth       int
	SVGHeight      int
	Nodes          []GraphNode
	Edges          []GraphEdge
	OWASPRows      []OWASPRow
	ToxicFlows     []ToxicFlowRow
	Tools          []audit.ObservedTool
	Kills          []audit.KilledEntity
	Decisions      []decisionView
}

type decisionView struct {
	Seq         int64
	DecisionID  string
	SessionID   string
	AgentID     string
	TraceID     string
	ToolLabel   string
	Action      string
	RuleID      string
	OWASPTags   string
	Trifecta    int
	ShortHash   string
	TimestampMs int64
}

// GenerateHTML compiles a self-contained Toxic-Flow & EU AI Act Art. 12 HTML/SVG report.
func GenerateHTML(ctx context.Context, store *audit.Store, sessionFilter string) ([]byte, error) {
	if store == nil {
		return nil, fmt.Errorf("audit store is required")
	}
	chain, err := store.VerifyDecisionChain(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify decision chain: %w", err)
	}
	decisions, err := store.ListDecisionsFiltered(ctx, sessionFilter, "", 500)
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
		decViews = append(decViews, decisionView{
			Seq:         d.Seq,
			DecisionID:  d.DecisionID,
			SessionID:   d.SessionID,
			AgentID:     d.AgentID,
			TraceID:     traceShort,
			ToolLabel:   toolLbl,
			Action:      d.Action,
			RuleID:      d.RuleID,
			OWASPTags:   strings.Join(tags, ", "),
			Trifecta:    d.TrifectaLegs.Count,
			ShortHash:   shortHash,
			TimestampMs: d.TimestampMs,
		})
		if strings.Contains(d.Action, "DENY") || d.Action == "REQUIRE_APPROVAL" || d.TrifectaLegs.Count >= 3 {
			src := sourceLabelForDecision(d)
			sev := "MEDIUM"
			if d.TrifectaLegs.Count >= 3 || d.RuleID == "L0_LETHAL_TRIFECTA" || d.RuleID == "L0_SESSION_KILLED" {
				sev = "HIGH"
			}
			chainStr := fmt.Sprintf("%s -> [%s] -> %s", src, d.EffectiveState, toolLbl)
			dedupKey := d.SessionID + "|" + chainStr + "|" + d.Action + "|" + d.RuleID
			if idx, exists := toxicIndex[dedupKey]; exists {
				toxicFlows[idx].Count++
			} else {
				toxicIndex[dedupKey] = len(toxicFlows)
				toxicFlows = append(toxicFlows, ToxicFlowRow{
					SessionID: d.SessionID,
					AgentID:   d.AgentID,
					Chain:     chainStr,
					Action:    d.Action,
					RuleID:    d.RuleID,
					OWASPTags: strings.Join(tags, ", "),
					Severity:  sev,
					ShortHash: shortHash,
					Count:     1,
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

	observedToolSet := make(map[string]struct{}, len(tools)+len(obsCalls))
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

	nodes, edges, svgW, svgH := buildFlowSVG(tools, decisions, obsCalls, toxicSinkMap)
	uniqSess := stats.UniqueSessions
	if obsSessCount > uniqSess {
		uniqSess = obsSessCount
	}

	data := ReportData{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		SessionFilter:  sessionFilter,
		Chain:          chain,
		TotalDecisions: stats.TotalDecisions,
		TruncatedRows:  stats.TotalDecisions > len(decisions),
		ShownDecisions: len(decisions),
		DenyCount:      stats.DenyCount,
		ApprovalCount:  stats.ApprovalCount,
		TrifectaCount:  stats.TrifectaCount,
		AuditGapCount:  stats.AuditGapCount,
		ObservedTools:  len(observedToolSet),
		UniqueSessions: uniqSess,
		SVGWidth:       svgW,
		SVGHeight:      svgH,
		Nodes:          nodes,
		Edges:          edges,
		OWASPRows:      owaspRows,
		ToxicFlows:     toxicFlows,
		Tools:          tools,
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

type causalChain struct {
	source   string
	state    string
	rule     string
	sink     string
	action   string
	priority int
}

func buildFlowSVG(tools []audit.ObservedTool, decisions []audit.DecisionRecord, obsToolCalls []string, preToxic map[string]bool) ([]GraphNode, []GraphEdge, int, int) {
	seen := make(map[string]int)
	seenToxicSinks := make(map[string]bool)
	var chains []causalChain

	addDecisionChain := func(d audit.DecisionRecord, prio int) {
		sink := "llm#tools[]"
		if d.Tool != nil && d.Tool.Name != "" {
			sink = d.Tool.Server + "#" + d.Tool.Name
		}
		if prio == 1 {
			seenToxicSinks[sink] = true
		}
		src := sourceLabelForDecision(d)
		st := d.EffectiveState
		if st == "" {
			st = "Clean"
		}
		rule := d.RuleID
		if rule == "" {
			rule = "IFC_GATE"
		}
		key := src + "|" + st + "|" + rule + "|" + sink + "|" + d.Action
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = len(chains)
		chains = append(chains, causalChain{
			source:   src,
			state:    st,
			rule:     rule,
			sink:     sink,
			action:   d.Action,
			priority: prio,
		})
	}

	for _, d := range decisions {
		switch {
		case strings.Contains(d.Action, "DENY") || d.RuleID == "L0_LETHAL_TRIFECTA":
			addDecisionChain(d, 1)
		case d.Action == "REQUIRE_APPROVAL":
			addDecisionChain(d, 2)
		case d.TrifectaLegs.Count >= 3:
			addDecisionChain(d, 3)
		}
	}
	// Preserve historical toxic/blocked sinks even if flooded out of the latest 500-decision window.
	for _, lbl := range sortedKeys(preToxic) {
		if preToxic[lbl] && lbl != "" && !seenToxicSinks[lbl] {
			chains = append(chains, causalChain{
				source:   "audited#history",
				state:    "L0_TOXIC_FLOW",
				rule:     "L0_LETHAL_TRIFECTA",
				sink:     lbl,
				action:   "DENY_AND_STRIP",
				priority: 1,
			})
		}
	}
	if len(chains) == 0 {
		for _, d := range decisions {
			if d.Tool != nil && d.Tool.Name != "" {
				addDecisionChain(d, 4)
			}
		}
	}

	sort.SliceStable(chains, func(i, j int) bool {
		if chains[i].priority != chains[j].priority {
			return chains[i].priority < chains[j].priority
		}
		return chains[i].source+chains[i].sink < chains[j].source+chains[j].sink
	})
	if len(chains) > 8 {
		chains = chains[:8]
	}

	svgW := 880
	var nodes []GraphNode
	var edges []GraphEdge

	if len(chains) == 0 {
		// Clean observe-only session with no flagged causal chains: render observed tools cleanly with zero cross-tool edges.
		labelSet := make(map[string]bool)
		for _, t := range tools {
			if t.ToolName != "" {
				labelSet[t.ServerName+"#"+t.ToolName] = true
			}
		}
		for _, lbl := range obsToolCalls {
			if lbl != "" {
				labelSet[lbl] = true
			}
		}
		labels := sortedKeys(labelSet)
		if len(labels) == 0 {
			labels = []string{"mcp#no_tools_observed"}
		}
		if len(labels) > 9 {
			labels = labels[:9]
		}
		for i, lbl := range labels {
			col, row := i%3, i/3
			nodes = append(nodes, GraphNode{
				ID:       fmt.Sprintf("obs_%d", i),
				Label:    truncateLabel(lbl, 24),
				Sublabel: "Observed Tool (Clean)",
				X:        30 + col*270,
				Y:        32 + row*68,
				Fill:     "#0f172a",
				Stroke:   "#38bdf8",
			})
		}
		rows := (len(labels) + 2) / 3
		svgH := 80 + rows*68
		if svgH < 180 {
			svgH = 180
		}
		return nodes, edges, svgW, svgH
	}

	for i, ch := range chains {
		y := 28 + i*66
		isDeny := strings.Contains(ch.action, "DENY") || ch.rule == "L0_LETHAL_TRIFECTA"
		gateFill, gateStroke, edgeColor, edgeLbl := "#172554", "#60a5fa", "#60a5fa", ch.action
		sinkFill, sinkStroke := "#172554", "#60a5fa"
		dashed := false
		if isDeny {
			gateFill, gateStroke = "#1e293b", "#f59e0b"
			sinkFill, sinkStroke, edgeColor, edgeLbl = "#450a0a", "#ef4444", "#ef4444", "BLOCKED"
			dashed = true
		} else if ch.action == "REQUIRE_APPROVAL" {
			gateFill, gateStroke = "#1e293b", "#f59e0b"
			sinkFill, sinkStroke, edgeColor, edgeLbl = "#422006", "#f59e0b", "#f59e0b", "HITL"
			dashed = true
		}

		nodes = append(nodes,
			GraphNode{
				ID:       fmt.Sprintf("src_%d", i),
				Label:    truncateLabel(ch.source, 24),
				Sublabel: "Injection / Source",
				X:        24,
				Y:        y,
				Fill:     "#3b2f1e",
				Stroke:   "#f59e0b",
			},
			GraphNode{
				ID:       fmt.Sprintf("gate_%d", i),
				Label:    truncateLabel(ch.state, 24),
				Sublabel: truncateLabel(ch.rule, 28),
				X:        324,
				Y:        y,
				Fill:     gateFill,
				Stroke:   gateStroke,
			},
			GraphNode{
				ID:       fmt.Sprintf("snk_%d", i),
				Label:    truncateLabel(ch.sink, 24),
				Sublabel: truncateLabel(ch.action, 28),
				X:        624,
				Y:        y,
				Fill:     sinkFill,
				Stroke:   sinkStroke,
			},
		)
		edges = append(edges,
			GraphEdge{
				X1:    224,
				Y1:    y + 23,
				X2:    324,
				Y2:    y + 23,
				Color: "#f59e0b",
				Label: "taint",
			},
			GraphEdge{
				X1:     524,
				Y1:     y + 23,
				X2:     624,
				Y2:     y + 23,
				Color:  edgeColor,
				Dashed: dashed,
				Label:  edgeLbl,
			},
		)
	}

	svgH := 56 + len(chains)*66
	if svgH < 180 {
		svgH = 180
	}
	return nodes, edges, svgW, svgH
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func truncateLabel(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}

var reportTmpl = template.Must(template.New("toxic_flow_report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>Taintwall Toxic-Flow & Compliance Report</title>
<style>
  :root { --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --red:#ef4444; --green:#10b981; --amber:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,monospace; background:var(--bg); color:var(--text); }
  h1,h2 { margin:0 0 12px 0; font-weight:600; }
  h1 { font-size:22px; color:#f8fafc; }
  h2 { font-size:15px; color:var(--accent); text-transform:uppercase; letter-spacing:0.06em; margin-top:24px; }
  .meta { color:var(--muted); font-size:12px; margin-bottom:20px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; }
  .kpi-val { font-size:24px; font-weight:700; margin-top:4px; }
  .kpi-lbl { font-size:11px; color:var(--muted); text-transform:uppercase; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }
  .ok { background:#064e3b; color:#6ee7b7; }
  .bad { background:#7f1d1d; color:#fca5a5; }
  .warn { background:#78350f; color:#fcd34d; }
  .panel { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:16px; overflow-x:auto; margin-bottom:16px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th,td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase; }
  code { background:#1e293b; padding:1px 5px; border-radius:4px; font-size:11px; }
</style>
</head>
<body>
  <h1>Taintwall Execution-Flow &amp; Compliance Report</h1>
  <div class="meta">
    Generated: <code>{{.GeneratedAt}}</code>
    {{if .SessionFilter}} | Session Filter: <code>{{.SessionFilter}}</code>{{end}}
    | Metadata-only report (zero raw prompts, arguments, or secrets)
  </div>

  <div class="grid">
    <div class="card"><div class="kpi-lbl">Audit Chain (EU AI Act Art. 12)</div><div class="kpi-val">{{if .Chain.Valid}}<span class="badge ok">VALID</span>{{else}}<span class="badge bad">TAMPERED</span>{{end}}</div><div class="meta">{{.Chain.ChainedRows}} chained / {{.Chain.LegacyRows}} legacy</div></div>
    <div class="card"><div class="kpi-lbl">Decisions Audited</div><div class="kpi-val">{{.TotalDecisions}}</div><div class="meta">{{.UniqueSessions}} unique sessions{{if .TruncatedRows}} (table capped at latest {{.ShownDecisions}}){{end}}</div></div>
    <div class="card"><div class="kpi-lbl">Blocked / Denies</div><div class="kpi-val" style="color:var(--red)">{{.DenyCount}}</div><div class="meta">{{.ApprovalCount}} HITL approvals{{if gt .AuditGapCount 0}} | <span class="badge bad">{{.AuditGapCount}} AUDIT GAPS</span>{{end}}</div></div>
    <div class="card"><div class="kpi-lbl">Lethal Trifecta Hits</div><div class="kpi-val" style="color:var(--amber)">{{.TrifectaCount}}</div><div class="meta">Observed tools: {{.ObservedTools}}</div></div>
  </div>

  <h2>Toxic-Flow &amp; Session Taint DAG</h2>
  <div class="panel">
    <svg width="{{.SVGWidth}}" height="{{.SVGHeight}}" viewBox="0 0 {{.SVGWidth}} {{.SVGHeight}}" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
          <path d="M0,0 L8,4 L0,8 z" fill="#94a3b8"/>
        </marker>
      </defs>
      {{range .Edges}}
      <line x1="{{.X1}}" y1="{{.Y1}}" x2="{{.X2}}" y2="{{.Y2}}" stroke="{{.Color}}" stroke-width="2" {{if .Dashed}}stroke-dasharray="5,4"{{end}} marker-end="url(#arrow)"/>
      {{end}}
      {{range .Nodes}}
      <rect x="{{.X}}" y="{{.Y}}" width="200" height="46" rx="6" fill="{{.Fill}}" stroke="{{.Stroke}}" stroke-width="1.5"/>
      <text x="{{.X}}" y="{{.Y}}" dx="10" dy="20" fill="#f8fafc" font-size="12" font-weight="600">{{.Label}}</text>
      <text x="{{.X}}" y="{{.Y}}" dx="10" dy="36" fill="#9ca3af" font-size="10">{{.Sublabel}}</text>
      {{end}}
    </svg>
  </div>

  <h2>Detected Toxic-Flow &amp; Blocked Chains</h2>
  <div class="panel">
    <table>
      <thead><tr><th>Severity</th><th>Session</th><th>Agent</th><th>Flow Chain</th><th>Action</th><th>Rule</th><th>OWASP ASI</th><th>Chain Hash</th></tr></thead>
      <tbody>
        {{range .ToxicFlows}}
        <tr>
          <td><span class="badge {{if eq .Severity "HIGH"}}bad{{else}}warn{{end}}">{{.Severity}}</span></td>
          <td><code>{{.SessionID}}</code></td>
          <td><code>{{.AgentID}}</code></td>
          <td><code>{{.Chain}}</code></td>
          <td><code>{{.Action}}</code>{{if gt .Count 1}} <span class="badge warn">×{{.Count}}</span>{{end}}</td>
          <td><code>{{.RuleID}}</code></td>
          <td>{{.OWASPTags}}</td>
          <td><code>{{.ShortHash}}</code></td>
        </tr>
        {{else}}
        <tr><td colspan="8">No toxic flows or blocked actions recorded.</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>

  <h2>OWASP Agentic Top 10 (2026) Control Coverage</h2>
  <div class="panel">
    <table>
      <thead><tr><th>Code</th><th>Category</th><th>Triggered Hits</th></tr></thead>
      <tbody>
        {{range .OWASPRows}}
        <tr><td><code>{{.Code}}</code></td><td>{{.Title}}</td><td>{{.Hits}}</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>

  <h2>Emergency Kill Switches</h2>
  <div class="panel">
    <table>
      <thead><tr><th>Type</th><th>ID</th><th>Reason</th><th>Timestamp (ms)</th></tr></thead>
      <tbody>
        {{range .Kills}}
        <tr><td><code>{{.EntityType}}</code></td><td><code>{{.EntityID}}</code></td><td>{{.Reason}}</td><td>{{.KilledAtMs}}</td></tr>
        {{else}}
        <tr><td colspan="4">No killed sessions or agents.</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>

  <h2>Recent Hash-Chained Audit Decisions</h2>
  <div class="panel">
    <table>
      <thead><tr><th>Seq</th><th>Decision</th><th>Session</th><th>Agent</th><th>TraceID</th><th>Tool</th><th>Action</th><th>Rule</th><th>OWASP</th><th>Hash</th></tr></thead>
      <tbody>
        {{range .Decisions}}
        <tr>
          <td>{{.Seq}}</td>
          <td><code>{{.DecisionID}}</code></td>
          <td><code>{{.SessionID}}</code></td>
          <td><code>{{.AgentID}}</code></td>
          <td><code>{{.TraceID}}</code></td>
          <td><code>{{.ToolLabel}}</code></td>
          <td><code>{{.Action}}</code></td>
          <td><code>{{.RuleID}}</code></td>
          <td>{{.OWASPTags}}</td>
          <td><code>{{.ShortHash}}</code></td>
        </tr>
        {{else}}
        <tr><td colspan="10">No decisions recorded.</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>
</body>
</html>
`))
