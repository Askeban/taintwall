package graph

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// RenderJSON serializes the canonical taintwall.graph.v1 document as indented JSON.
func RenderJSON(doc GraphDocument) ([]byte, error) {
	return json.MarshalIndent(doc, "", "  ")
}

// CytoscapeDocument follows Cytoscape.js / Cytoscape Desktop JSON import structure.
type CytoscapeDocument struct {
	FormatVersion string            `json:"format_version"`
	GeneratedBy   string            `json:"generated_by"`
	SchemaVersion string            `json:"schema_version"`
	Data          CytoscapeMeta     `json:"data"`
	Elements      CytoscapeElements `json:"elements"`
}

type CytoscapeMeta struct {
	GeneratedAt    string         `json:"generated_at"`
	SessionFilter  string         `json:"session_filter,omitempty"`
	ChainIntegrity ChainIntegrity `json:"chain_integrity"`
	Summary        GraphSummary   `json:"summary"`
}

type CytoscapeElements struct {
	Nodes []CytoscapeNode `json:"nodes"`
	Edges []CytoscapeEdge `json:"edges"`
}

type CytoscapeNode struct {
	Data     GraphNode         `json:"data"`
	Position CytoscapePosition `json:"position"`
	Classes  string            `json:"classes"`
}

type CytoscapePosition struct {
	X int `json:"x"`
	Y int `json:"y"`
}

type CytoscapeEdge struct {
	Data    GraphEdge `json:"data"`
	Classes string    `json:"classes"`
}

// RenderCytoscapeJSON exports the graph (or a single session if sessionID != "")
// in Cytoscape.js compatible elements format with full node/edge crypto metadata.
func RenderCytoscapeJSON(doc GraphDocument, sessionID string) ([]byte, error) {
	nodes, edges := filterNodesEdges(doc, sessionID)
	cy := CytoscapeDocument{
		FormatVersion: "1.0",
		GeneratedBy:   "taintwall",
		SchemaVersion: doc.SchemaVersion,
		Data: CytoscapeMeta{
			GeneratedAt:    doc.GeneratedAt,
			SessionFilter:  strings.TrimSpace(sessionID),
			ChainIntegrity: doc.ChainIntegrity,
			Summary:        doc.Summary,
		},
		Elements: CytoscapeElements{
			Nodes: make([]CytoscapeNode, 0, len(nodes)),
			Edges: make([]CytoscapeEdge, 0, len(edges)),
		},
	}

	// For multi-session Cytoscape export, offset Y by session row so sessions do not overlap.
	sessionOffsetY := make(map[string]int, len(doc.Sessions))
	for i, s := range doc.Sessions {
		sessionOffsetY[s.SessionID] = i * 440
	}
	singleSession := strings.TrimSpace(sessionID) != ""

	for _, n := range nodes {
		y := n.Y
		if !singleSession {
			y += sessionOffsetY[n.SessionID]
		}
		cy.Elements.Nodes = append(cy.Elements.Nodes, CytoscapeNode{
			Data:     n,
			Position: CytoscapePosition{X: n.X, Y: y},
			Classes:  nodeStyleClass(n),
		})
	}
	for _, e := range edges {
		cls := strings.ToLower(e.Type)
		if !e.HashLinkVerified {
			cls += " chain_broken"
		}
		cy.Elements.Edges = append(cy.Elements.Edges, CytoscapeEdge{
			Data:    e,
			Classes: cls,
		})
	}
	return json.MarshalIndent(cy, "", "  ")
}

// RenderMermaid emits a sanitized Mermaid flowchart LR grouped by session subgraphs,
// preserving all calls, taint/strip/subagent edges, and short SHA-256 / Ed25519 badges.
func RenderMermaid(doc GraphDocument, sessionID string) string {
	nodes, edges := filterNodesEdges(doc, sessionID)
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	b.WriteString("  %% Taintwall Execution-Flow Graph (taintwall.graph.v1)\n")
	if len(nodes) == 0 {
		b.WriteString("  EMPTY[\"No calls recorded\"]\n")
		return b.String()
	}

	// Stable safe IDs for Mermaid nodes & subgraphs.
	nodeSafeID := make(map[string]string, len(nodes))
	bySession := make(map[string][]GraphNode)
	var sessOrder []string
	seenSess := make(map[string]bool)
	for _, s := range doc.Sessions {
		if sessionID != "" && s.SessionID != sessionID {
			continue
		}
		seenSess[s.SessionID] = true
		sessOrder = append(sessOrder, s.SessionID)
	}
	for i, n := range nodes {
		nodeSafeID[n.ID] = fmt.Sprintf("N%d", i)
		bySession[n.SessionID] = append(bySession[n.SessionID], n)
		if !seenSess[n.SessionID] {
			seenSess[n.SessionID] = true
			sessOrder = append(sessOrder, n.SessionID)
		}
	}

	sessMeta := make(map[string]SessionSummary, len(doc.Sessions))
	for _, s := range doc.Sessions {
		sessMeta[s.SessionID] = s
	}

	for si, sid := range sessOrder {
		sNodes := bySession[sid]
		if len(sNodes) == 0 {
			continue
		}
		sm := sessMeta[sid]
		title := fmt.Sprintf("Session %s", sanitizeMermaid(sid))
		if sm.AgentID != "" {
			title += fmt.Sprintf(" | agent:%s", sanitizeMermaid(sm.AgentID))
		}
		if sm.ParentSessionID != "" {
			title += fmt.Sprintf(" | parent:%s", sanitizeMermaid(sm.ParentSessionID))
		}
		title += fmt.Sprintf(" | %s", sanitizeMermaid(firstNonEmpty(sm.FinalState, "Clean")))
		fmt.Fprintf(&b, "  subgraph S%d[\"%s\"]\n", si, title)
		for _, n := range sNodes {
			mid := nodeSafeID[n.ID]
			line1 := sanitizeMermaid(n.Label)
			line2 := sanitizeMermaid(n.Action)
			if n.Turn > 0 {
				line2 = fmt.Sprintf("T%d %s", n.Turn, line2)
			}
			if n.StateAfter != "" {
				line2 += " | " + sanitizeMermaid(n.StateAfter)
			}
			line3 := shortCryptoTag(n.Crypto)
			lbl := line1 + "<br/>" + line2
			if line3 != "" {
				lbl += "<br/>" + sanitizeMermaid(line3)
			}
			fmt.Fprintf(&b, "    %s[\"%s\"]:::%s\n", mid, lbl, nodeStyleClass(n))
		}
		b.WriteString("  end\n")
	}

	for _, e := range edges {
		src, ok1 := nodeSafeID[e.Source]
		dst, ok2 := nodeSafeID[e.Target]
		if !ok1 || !ok2 {
			continue
		}
		lbl := sanitizeMermaid(edgeDisplayLabel(e))
		arrow := "-->"
		switch {
		case !e.HashLinkVerified:
			arrow = "--x"
		case e.Type == EdgeTypeSubagentSpawn:
			arrow = "==>"
		case e.Type == EdgeTypeTaintCausal || e.Type == EdgeTypeDualStrip || e.Type == EdgeTypeApprovalBind:
			arrow = "-.->"
		}
		if lbl != "" {
			fmt.Fprintf(&b, "  %s %s|\"%s\"| %s\n", src, arrow, lbl, dst)
		} else {
			fmt.Fprintf(&b, "  %s %s %s\n", src, arrow, dst)
		}
	}

	b.WriteString("  classDef allow fill:#0f172a,stroke:#38bdf8,color:#f8fafc,stroke-width:1.5px;\n")
	b.WriteString("  classDef deny fill:#450a0a,stroke:#ef4444,color:#fecaca,stroke-width:2px;\n")
	b.WriteString("  classDef hitl fill:#422006,stroke:#f59e0b,color:#fde68a,stroke-width:2px;\n")
	b.WriteString("  classDef kill fill:#3b0764,stroke:#c084fc,color:#f3e8ff,stroke-width:2px;\n")
	b.WriteString("  classDef llm fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff,stroke-width:1.5px;\n")
	b.WriteString("  classDef tampered fill:#7f1d1d,stroke:#ff0000,color:#ffffff,stroke-width:3px,stroke-dasharray:4 2;\n")
	return b.String()
}

// RenderDOT emits a Graphviz DOT digraph with session clusters, typed edges,
// and full SHA-256 / Ed25519 metadata embedded in tooltips.
func RenderDOT(doc GraphDocument, sessionID string) string {
	nodes, edges := filterNodesEdges(doc, sessionID)
	var b strings.Builder
	b.WriteString("digraph TaintwallExecutionGraph {\n")
	b.WriteString("  rankdir=LR;\n")
	b.WriteString("  bgcolor=\"#0b1120\";\n")
	b.WriteString("  node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\", fontsize=10, fontcolor=\"#f8fafc\"];\n")
	b.WriteString("  edge [fontname=\"Helvetica\", fontsize=9, fontcolor=\"#9ca3af\"];\n")

	if len(nodes) == 0 {
		b.WriteString("  empty [label=\"No calls recorded\", fillcolor=\"#111827\", color=\"#38bdf8\"];\n")
		b.WriteString("}\n")
		return b.String()
	}

	nodeSafeID := make(map[string]string, len(nodes))
	bySession := make(map[string][]GraphNode)
	var sessOrder []string
	seenSess := make(map[string]bool)
	for _, s := range doc.Sessions {
		if sessionID != "" && s.SessionID != sessionID {
			continue
		}
		seenSess[s.SessionID] = true
		sessOrder = append(sessOrder, s.SessionID)
	}
	for i, n := range nodes {
		nodeSafeID[n.ID] = fmt.Sprintf("n%d", i)
		bySession[n.SessionID] = append(bySession[n.SessionID], n)
		if !seenSess[n.SessionID] {
			seenSess[n.SessionID] = true
			sessOrder = append(sessOrder, n.SessionID)
		}
	}

	sessMeta := make(map[string]SessionSummary, len(doc.Sessions))
	for _, s := range doc.Sessions {
		sessMeta[s.SessionID] = s
	}

	for si, sid := range sessOrder {
		sNodes := bySession[sid]
		if len(sNodes) == 0 {
			continue
		}
		sm := sessMeta[sid]
		clusterLbl := fmt.Sprintf("Session: %s", sid)
		if sm.AgentID != "" {
			clusterLbl += " | agent=" + sm.AgentID
		}
		if sm.ParentSessionID != "" {
			clusterLbl += " | parent=" + sm.ParentSessionID
		}
		fmt.Fprintf(&b, "  subgraph cluster_s%d {\n", si)
		fmt.Fprintf(&b, "    label=\"%s\";\n", escapeDOT(clusterLbl))
		b.WriteString("    color=\"#334155\"; fontcolor=\"#94a3b8\"; style=\"rounded\";\n")
		for _, n := range sNodes {
			id := nodeSafeID[n.ID]
			fill, stroke := dotNodeColors(n)
			shape := "box"
			switch n.NodeType {
			case NodeTypeHITLApproval:
				shape = "diamond"
			case NodeTypeKillSwitch:
				shape = "octagon"
			}
			lbl := fmt.Sprintf("%s\\n%s | %s", escapeDOT(n.Label), escapeDOT(n.Action), escapeDOT(firstNonEmpty(n.StateAfter, "Clean")))
			if tag := shortCryptoTag(n.Crypto); tag != "" {
				lbl += "\\n" + escapeDOT(tag)
			}
			tooltip := fmt.Sprintf("decision=%s seq=%d entry_hash=%s prev_hash=%s schema_sha256=%s args_sha256=%s sig_key_id=%s sig_status=%s",
				n.DecisionID, n.Seq, n.Crypto.EntryHash, n.Crypto.PrevHash, n.Crypto.SchemaSHA256, n.Crypto.ArgsSHA256, n.Crypto.SigKeyID, n.Crypto.SigStatus)
			fmt.Fprintf(&b, "    %s [shape=%s, label=\"%s\", tooltip=\"%s\", fillcolor=\"%s\", color=\"%s\"];\n",
				id, shape, lbl, escapeDOT(tooltip), fill, stroke)
		}
		b.WriteString("  }\n")
	}

	for _, e := range edges {
		src, ok1 := nodeSafeID[e.Source]
		dst, ok2 := nodeSafeID[e.Target]
		if !ok1 || !ok2 {
			continue
		}
		color, style := dotEdgeStyle(e)
		tooltip := fmt.Sprintf("type=%s from_hash=%s to_prev=%s verified=%t",
			e.Type, e.FromEntryHash, e.ToPrevHash, e.HashLinkVerified)
		fmt.Fprintf(&b, "  %s -> %s [label=\"%s\", tooltip=\"%s\", color=\"%s\", style=\"%s\"];\n",
			src, dst, escapeDOT(edgeDisplayLabel(e)), escapeDOT(tooltip), color, style)
	}

	b.WriteString("}\n")
	return b.String()
}

// RenderCSV exports all call nodes (optionally filtered to one session) as an RFC 4180 CSV
// with spreadsheet formula-injection hardening and full cryptographic proof columns.
func RenderCSV(doc GraphDocument, sessionID string) ([]byte, error) {
	nodes, _ := filterNodesEdges(doc, sessionID)
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	header := []string{
		"seq", "decision_id", "node_type", "session_id", "parent_session_id", "agent_id", "trace_id",
		"turn", "ts_ms", "latency_us", "server", "tool", "trust_zone", "action", "rule_layer", "rule_id",
		"state_before", "state_after", "trifecta_legs", "owasp_asi", "arg_keys", "egress_hosts",
		"schema_sha256", "args_sha256", "prev_hash", "entry_hash", "chain_verified", "chain_error",
		"sig_alg", "sig_key_id", "signed_at_ms", "sig_status", "signature_b64",
	}
	if err := w.Write(header); err != nil {
		return nil, err
	}

	// Keep deterministic session + seq/ts ordering.
	sorted := append([]GraphNode(nil), nodes...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Seq > 0 && sorted[j].Seq > 0 && sorted[i].Seq != sorted[j].Seq {
			return sorted[i].Seq < sorted[j].Seq
		}
		if sorted[i].TimestampMs != sorted[j].TimestampMs {
			return sorted[i].TimestampMs < sorted[j].TimestampMs
		}
		return sorted[i].ID < sorted[j].ID
	})

	for _, n := range sorted {
		row := []string{
			strconv.FormatInt(n.Seq, 10),
			sanitizeCSVCell(n.DecisionID),
			sanitizeCSVCell(n.NodeType),
			sanitizeCSVCell(n.SessionID),
			sanitizeCSVCell(n.ParentSessionID),
			sanitizeCSVCell(n.AgentID),
			sanitizeCSVCell(n.TraceID),
			strconv.Itoa(n.Turn),
			strconv.FormatInt(n.TimestampMs, 10),
			strconv.FormatInt(n.LatencyUS, 10),
			sanitizeCSVCell(n.Server),
			sanitizeCSVCell(n.Tool),
			sanitizeCSVCell(n.TrustZone),
			sanitizeCSVCell(n.Action),
			sanitizeCSVCell(n.RuleLayer),
			sanitizeCSVCell(n.RuleID),
			sanitizeCSVCell(n.StateBefore),
			sanitizeCSVCell(n.StateAfter),
			strconv.Itoa(n.TrifectaLegs.Count),
			sanitizeCSVCell(strings.Join(n.OWASPASI, "|")),
			sanitizeCSVCell(strings.Join(n.ArgKeys, "|")),
			sanitizeCSVCell(strings.Join(n.EgressHosts, "|")),
			sanitizeCSVCell(n.Crypto.SchemaSHA256),
			sanitizeCSVCell(n.Crypto.ArgsSHA256),
			sanitizeCSVCell(n.Crypto.PrevHash),
			sanitizeCSVCell(n.Crypto.EntryHash),
			strconv.FormatBool(n.Crypto.ChainVerified),
			sanitizeCSVCell(n.Crypto.ChainError),
			sanitizeCSVCell(n.Crypto.SigAlg),
			sanitizeCSVCell(n.Crypto.SigKeyID),
			strconv.FormatInt(n.Crypto.SignedAtMs, 10),
			sanitizeCSVCell(n.Crypto.SigStatus),
			sanitizeCSVCell(n.Crypto.SignatureB64),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func filterNodesEdges(doc GraphDocument, sessionID string) ([]GraphNode, []GraphEdge) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return doc.Nodes, doc.Edges
	}
	var nodes []GraphNode
	keep := make(map[string]bool)
	for _, n := range doc.Nodes {
		if n.SessionID == sessionID {
			nodes = append(nodes, n)
			keep[n.ID] = true
		}
	}
	var edges []GraphEdge
	for _, e := range doc.Edges {
		if keep[e.Source] && keep[e.Target] {
			edges = append(edges, e)
		}
	}
	return nodes, edges
}

func nodeStyleClass(n GraphNode) string {
	if (!n.Crypto.ChainVerified && (n.Seq != 0 || strings.Contains(n.Crypto.ChainError, "tamper"))) || n.Crypto.SigStatus == "invalid" {
		return "tampered"
	}
	if n.NodeType == NodeTypeKillSwitch || n.Action == "KILL_SWITCH" {
		return "kill"
	}
	if n.NodeType == NodeTypeHITLApproval || n.Action == "REQUIRE_APPROVAL" {
		return "hitl"
	}
	if strings.Contains(n.Action, "DENY") {
		return "deny"
	}
	if n.NodeType == NodeTypeLLMCall {
		return "llm"
	}
	return "allow"
}

func dotNodeColors(n GraphNode) (fill, stroke string) {
	switch nodeStyleClass(n) {
	case "tampered":
		return "#7f1d1d", "#ff0000"
	case "deny":
		return "#450a0a", "#ef4444"
	case "hitl":
		return "#422006", "#f59e0b"
	case "kill":
		return "#3b0764", "#c084fc"
	case "llm":
		return "#1e1b4b", "#818cf8"
	default:
		return "#0f172a", "#38bdf8"
	}
}

func dotEdgeStyle(e GraphEdge) (color, style string) {
	if !e.HashLinkVerified {
		return "#ef4444", "bold"
	}
	switch e.Type {
	case EdgeTypeTaintCausal:
		return "#f59e0b", "dashed"
	case EdgeTypeDualStrip:
		return "#a855f7", "dashed"
	case EdgeTypeSubagentSpawn:
		return "#22d3ee", "bold"
	case EdgeTypeApprovalBind:
		return "#eab308", "dotted"
	default:
		return "#64748b", "solid"
	}
}

func shortCryptoTag(c CryptoProof) string {
	var parts []string
	if c.EntryHash != "" {
		h := c.EntryHash
		if len(h) > 8 {
			h = h[:8]
		}
		mark := "OK"
		if !c.ChainVerified {
			mark = "BROKEN"
		}
		parts = append(parts, fmt.Sprintf("sha:%s[%s]", h, mark))
	} else if c.SchemaSHA256 != "" {
		h := c.SchemaSHA256
		if len(h) > 8 {
			h = h[:8]
		}
		parts = append(parts, "pin:"+h)
	}
	if c.SigStatus == "verified" {
		parts = append(parts, "Ed25519:VERIFIED")
	} else if c.SigStatus == "invalid" {
		parts = append(parts, "Ed25519:INVALID")
	} else if c.SigStatus == "signed_unverified" {
		parts = append(parts, "Ed25519:SIGNED")
	}
	return strings.Join(parts, " ")
}

func edgeDisplayLabel(e GraphEdge) string {
	if !e.HashLinkVerified {
		return "CHAIN_BROKEN"
	}
	if e.Type == EdgeTypeSequence && e.DeltaMs > 0 {
		if e.Label != "" {
			return fmt.Sprintf("%s +%dms", e.Label, e.DeltaMs)
		}
		return fmt.Sprintf("+%dms", e.DeltaMs)
	}
	if e.Label != "" {
		return e.Label
	}
	return e.Type
}

// sanitizeMermaid strips syntax-breaking & directive-injection characters from labels.
func sanitizeMermaid(s string) string {
	repl := strings.NewReplacer(
		"\r", " ",
		"\n", " ",
		"\"", "'",
		"`", "'",
		"[", "(",
		"]", ")",
		"{", "(",
		"}", ")",
		"<", "&lt;",
		">", "&gt;",
		";", ",",
		"|", "/",
	)
	out := strings.TrimSpace(repl.Replace(s))
	if len([]rune(out)) > 72 {
		out = string([]rune(out)[:69]) + "..."
	}
	return out
}

func escapeDOT(s string) string {
	repl := strings.NewReplacer(
		"\\", "\\\\",
		"\"", "\\\"",
		"\r", " ",
		"\n", " ",
	)
	return repl.Replace(s)
}

func sanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
