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
	SessionID  string
	AgentID    string
	Chain      string
	Action     string
	RuleID     string
	OWASPTags  string
	Severity   string
	ShortHash  string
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
		if d.TrifectaLegs.Count >= 2 || strings.Contains(d.Action, "DENY") || d.Action == "REQUIRE_APPROVAL" {
			src := "clean"
			if d.InjectionPoint != nil {
				src = d.InjectionPoint.Server + "#" + d.InjectionPoint.Tool
			} else if d.TrifectaLegs.Untrusted {
				src = "untrusted_context"
			}
			sev := "MEDIUM"
			if d.TrifectaLegs.Count >= 3 || d.RuleID == "L0_LETHAL_TRIFECTA" || d.RuleID == "L0_SESSION_KILLED" {
				sev = "HIGH"
			}
			toxicFlows = append(toxicFlows, ToxicFlowRow{
				SessionID: d.SessionID,
				AgentID:   d.AgentID,
				Chain:     fmt.Sprintf("%s -> [%s] -> %s", src, d.EffectiveState, toolLbl),
				Action:    d.Action,
				RuleID:    d.RuleID,
				OWASPTags: strings.Join(tags, ", "),
				Severity:  sev,
				ShortHash: shortHash,
			})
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
		ObservedTools:  len(tools),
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

func buildFlowSVG(tools []audit.ObservedTool, decisions []audit.DecisionRecord, obsToolCalls []string, preToxic map[string]bool) ([]GraphNode, []GraphEdge, int, int) {
	sourceLabels := make(map[string]bool)
	sinkLabels := make(map[string]bool)
	toxicSinks := make(map[string]bool, len(preToxic))
	for k, v := range preToxic {
		if v {
			toxicSinks[k] = true
			sinkLabels[k] = true
		}
	}

	for _, t := range tools {
		lbl := t.ServerName + "#" + t.ToolName
		if len(t.InferredSources) > 0 {
			sourceLabels[lbl] = true
		}
		for _, sk := range t.InferredSinks {
			if sk == "external-egress" || sk == "destructive" || sk == "internal-write" {
				sinkLabels[lbl] = true
			}
		}
	}
	for _, d := range decisions {
		if d.InjectionPoint != nil && d.InjectionPoint.Tool != "" {
			sourceLabels[d.InjectionPoint.Server+"#"+d.InjectionPoint.Tool] = true
		}
		if d.Tool != nil && d.Tool.Name != "" {
			lbl := d.Tool.Server + "#" + d.Tool.Name
			sinkLabels[lbl] = true
			if strings.Contains(d.Action, "DENY") || d.TrifectaLegs.Count >= 3 {
				toxicSinks[lbl] = true
			}
		}
	}
	for _, lbl := range obsToolCalls {
		if lbl != "" && !sourceLabels[lbl] {
			sinkLabels[lbl] = true
		}
	}

	sources := sortedKeys(sourceLabels)
	allSinks := sortedKeys(sinkLabels)
	// Prioritize toxic/blocked sinks before alphabetical slice so flooding benign tools never hides attacks.
	sinks := make([]string, 0, len(allSinks))
	for _, sk := range allSinks {
		if toxicSinks[sk] {
			sinks = append(sinks, sk)
		}
	}
	for _, sk := range allSinks {
		if !toxicSinks[sk] {
			sinks = append(sinks, sk)
		}
	}
	if len(sources) == 0 {
		sources = []string{"trusted#user_prompt"}
	}
	if len(sinks) == 0 {
		sinks = []string{"mcp#no_egress_observed"}
	}
	if len(sources) > 8 {
		sources = sources[:8]
	}
	if len(sinks) > 8 {
		sinks = sinks[:8]
	}

	maxRows := len(sources)
	if len(sinks) > maxRows {
		maxRows = len(sinks)
	}
	svgW := 880
	svgH := 100 + maxRows*64
	if svgH < 240 {
		svgH = 240
	}

	var nodes []GraphNode
	var edges []GraphEdge

	hubX, hubY := 365, svgH/2-24
	nodes = append(nodes, GraphNode{
		ID:       "hub",
		Label:    "Session Taint DAG",
		Sublabel: "Deterministic IFC Gate",
		X:        hubX,
		Y:        hubY,
		Fill:     "#1e293b",
		Stroke:   "#38bdf8",
	})

	for i, s := range sources {
		y := 40 + i*62
		nodes = append(nodes, GraphNode{
			ID:       fmt.Sprintf("src_%d", i),
			Label:    truncateLabel(s, 24),
			Sublabel: "Source / Context",
			X:        30,
			Y:        y,
			Fill:     "#3b2f1e",
			Stroke:   "#f59e0b",
		})
		edges = append(edges, GraphEdge{
			X1:    230,
			Y1:    y + 22,
			X2:    hubX,
			Y2:    hubY + 24,
			Color: "#f59e0b",
			Label: "taint",
		})
	}

	for i, sk := range sinks {
		y := 40 + i*62
		fill, stroke, edgeColor, lbl := "#172554", "#60a5fa", "#60a5fa", "eval"
		dashed := false
		if toxicSinks[sk] {
			fill, stroke, edgeColor, lbl = "#450a0a", "#ef4444", "#ef4444", "BLOCKED"
			dashed = true
		}
		nodes = append(nodes, GraphNode{
			ID:       fmt.Sprintf("snk_%d", i),
			Label:    truncateLabel(sk, 24),
			Sublabel: "Sink / Egress",
			X:        640,
			Y:        y,
			Fill:     fill,
			Stroke:   stroke,
		})
		edges = append(edges, GraphEdge{
			X1:     hubX + 200,
			Y1:     hubY + 24,
			X2:     640,
			Y2:     y + 22,
			Color:  edgeColor,
			Dashed: dashed,
			Label:  lbl,
		})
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
          <td><code>{{.Action}}</code></td>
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
