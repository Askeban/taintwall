package graph

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/taint"
)

const (
	nodeColStep = 250
	nodeStartX  = 40
	lane0Y      = 40  // HITL approvals
	lane1Y      = 170 // Primary MCP / observed / kill execution spine
	lane2Y      = 300 // LLM tools[] dual-enforcement lane
)

// Build constructs a canonical, cryptographically verifiable GraphDocument from SQLite.
func Build(ctx context.Context, store *audit.Store, opts BuildOptions) (GraphDocument, error) {
	if store == nil {
		return GraphDocument{}, fmt.Errorf("audit store is required")
	}
	if len(opts.PubKey) > 0 && len(opts.PubKey) != ed25519.PublicKeySize {
		return GraphDocument{}, fmt.Errorf("invalid Ed25519 public key length %d", len(opts.PubKey))
	}

	snap, err := store.LoadGraphSnapshot(ctx, opts.SessionFilter, opts.AgentFilter, opts.MaxDecisions)
	if err != nil {
		return GraphDocument{}, fmt.Errorf("load graph snapshot: %w", err)
	}

	doc := GraphDocument{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Filters: GraphFilters{
			SessionID:    strings.TrimSpace(opts.SessionFilter),
			AgentID:      strings.TrimSpace(opts.AgentFilter),
			MaxDecisions: opts.MaxDecisions,
		},
		ChainIntegrity: ChainIntegrity{
			Valid:            snap.Chain.Valid,
			TotalRows:        snap.Chain.TotalRows,
			ChainedRows:      snap.Chain.ChainedRows,
			LegacyRows:       snap.Chain.LegacyRows,
			BrokenSeq:        snap.Chain.BrokenSeq,
			BrokenDecisionID: snap.Chain.BrokenDecisionID,
			Reason:           snap.Chain.Reason,
			HeadHash:         snap.Chain.HeadHash,
		},
		Summary: GraphSummary{
			TotalDecisions: snap.TotalDecisions,
			Truncated:      snap.Truncated,
		},
		Agents:   []AgentSummary{},
		Sessions: []SessionSummary{},
		Nodes:    []GraphNode{},
		Edges:    []GraphEdge{},
	}
	if len(opts.PubKey) == ed25519.PublicKeySize {
		doc.ChainIntegrity.SigAlg = audit.ReceiptAlg
		doc.ChainIntegrity.PubKeyFingerprint = audit.KeyID(opts.PubKey)
	}

	// Index observed tools for schema_sha256 & trust_zone enrichment.
	toolSchemaMap := make(map[string]audit.ObservedTool, len(snap.ObservedTools))
	observedToolSet := make(map[string]struct{}, len(snap.ObservedTools))
	for _, t := range snap.ObservedTools {
		if t.ToolName == "" {
			continue
		}
		key := t.ServerName + "#" + t.ToolName
		toolSchemaMap[key] = t
		observedToolSet[key] = struct{}{}
	}

	// Index session_states by session_id.
	sessionStateMap := make(map[string]audit.SessionStateRow, len(snap.SessionStates))
	for _, ss := range snap.SessionStates {
		if ss.SessionID != "" {
			sessionStateMap[ss.SessionID] = ss
		}
	}

	// Index kills by session_id and agent_id.
	sessionKills := make(map[string]audit.KilledEntity)
	agentKills := make(map[string]audit.KilledEntity)
	for _, k := range snap.Kills {
		switch k.EntityType {
		case "session":
			sessionKills[k.EntityID] = k
		case "agent":
			agentKills[k.EntityID] = k
		}
	}

	// Index observed mcp_tools_call events for 1:1 enrichment & observe-only sessions.
	type obsQueue struct {
		events []audit.ObservedEvent
		used   []bool
	}
	obsBySessTool := make(map[string]*obsQueue)
	obsBySess := make(map[string][]audit.ObservedEvent)
	for _, ev := range snap.ObservedEvents {
		sid := normalizeSessionID(ev.SessionID)
		if ev.EventType == "mcp_tools_call" && ev.ToolName != "" {
			lbl := ev.ServerName + "#" + ev.ToolName
			observedToolSet[lbl] = struct{}{}
			key := sid + "|" + lbl
			q := obsBySessTool[key]
			if q == nil {
				q = &obsQueue{}
				obsBySessTool[key] = q
			}
			q.events = append(q.events, ev)
			q.used = append(q.used, false)
			obsBySess[sid] = append(obsBySess[sid], ev)
		}
	}

	// Build session buckets.
	type sessionBucket struct {
		summary          SessionSummary
		spineNodes       []int // indices into doc.Nodes in chronological order
		hitlNodes        []int
		lastState        string
		firstToolNode    map[string]string // "server#tool" -> first node ID in this session
		lastDenyStripID  string
		lastDenyStripIdx int
	}
	buckets := make(map[string]*sessionBucket)
	var sessionOrder []string
	ensureBucket := func(sid string) *sessionBucket {
		sid = normalizeSessionID(sid)
		if b, ok := buckets[sid]; ok {
			return b
		}
		ss, hasSS := sessionStateMap[sid]
		parentID := ""
		agentID := ""
		var ancAgents []string
		stateMask := uint8(0)
		finalState := "Clean"
		if hasSS {
			parentID = ss.ParentSessionID
			agentID = ss.AgentID
			ancAgents = ss.AncestorAgents
			stateMask = ss.StateMask
			finalState = taint.State(ss.StateMask).String()
		}
		b := &sessionBucket{
			summary: SessionSummary{
				SessionID:       sid,
				ParentSessionID: parentID,
				AgentID:         agentID,
				AncestorAgents:  ancAgents,
				StateMask:       stateMask,
				FinalState:      finalState,
				ChainValid:      true,
				SigStatus:       "unsigned",
			},
			lastState:        "Clean",
			firstToolNode:    make(map[string]string),
			lastDenyStripIdx: -1,
		}
		buckets[sid] = b
		sessionOrder = append(sessionOrder, sid)
		return b
	}

	// Seed buckets from session_states so parent/child sessions without decisions still appear when filtered/linked.
	for _, ss := range snap.SessionStates {
		if ss.SessionID != "" {
			ensureBucket(ss.SessionID)
		}
	}

	// Helper to consume next matching observed event for a decision.
	matchObservedEvent := func(sid, server, tool string, tsMs int64) (audit.ObservedEvent, bool) {
		key := sid + "|" + server + "#" + tool
		q := obsBySessTool[key]
		if q == nil {
			return audit.ObservedEvent{}, false
		}
		bestIdx := -1
		bestDiff := int64(1<<62 - 1)
		for i, ev := range q.events {
			if q.used[i] {
				continue
			}
			diff := tsMs - ev.TimestampMs
			if diff < 0 {
				diff = -diff
			}
			if diff < bestDiff {
				bestDiff = diff
				bestIdx = i
			}
		}
		if bestIdx < 0 {
			return audit.ObservedEvent{}, false
		}
		q.used[bestIdx] = true
		return q.events[bestIdx], true
	}

	nodeIndexByID := make(map[string]int, len(snap.Decisions)+len(snap.Approvals))

	// 1. Convert every DecisionGraphRow into a GraphNode.
	for _, row := range snap.Decisions {
		rec := row.Record
		sid := normalizeSessionID(rec.SessionID)
		b := ensureBucket(sid)
		if b.summary.AgentID == "" && rec.AgentID != "" {
			b.summary.AgentID = rec.AgentID
		}

		nodeType := NodeTypeMCPCall
		server, tool, trustZone := "", "", ""
		label := "llm#tools[]"
		if rec.Tool != nil && rec.Tool.Name != "" {
			server = rec.Tool.Server
			tool = rec.Tool.Name
			trustZone = rec.Tool.TrustZone
			label = server + "#" + tool
			observedToolSet[label] = struct{}{}
		} else {
			nodeType = NodeTypeLLMCall
			server = "llm"
			tool = "tools[]"
			if rec.StrippedTools.Stripped > 0 {
				label = fmt.Sprintf("llm#tools[] (-%d/%d)", rec.StrippedTools.Stripped, rec.StrippedTools.Total)
			}
		}

		tags := rec.OWASPASI
		if len(tags) == 0 && rec.RuleID != "" {
			tags = audit.OWASPForRule(rec.RuleID)
		}

		stateBefore := b.lastState
		stateAfter := firstNonEmpty(rec.EffectiveState, rec.SessionState, stateBefore)
		b.lastState = stateAfter
		b.summary.FinalState = stateAfter

		// Enrich with observed event + observed tool hashes.
		var schemaSHA, argsSHA string
		var argKeys, egressHosts, secretRules []string
		if nodeType == NodeTypeMCPCall {
			if ev, ok := matchObservedEvent(sid, server, tool, rec.TimestampMs); ok {
				schemaSHA = ev.SchemaSHA256
				argsSHA = ev.ArgsSHA256
				argKeys = ev.ArgKeys
				egressHosts = ev.EgressHosts
				secretRules = ev.MatchedSecretRules
				if b.summary.ParentSessionID == "" && ev.ParentSessionID != "" {
					b.summary.ParentSessionID = ev.ParentSessionID
				}
			}
			if ot, ok := toolSchemaMap[server+"#"+tool]; ok {
				if schemaSHA == "" {
					schemaSHA = ot.SchemaSHA256
				}
				if trustZone == "" {
					trustZone = ot.TrustZone
				}
			}
		}

		sigStatus, sigErr := audit.VerifyInlineDecisionSignature(row, opts.PubKey)
		sigAlg := ""
		if row.SigKeyID != "" || row.SignatureB64 != "" {
			sigAlg = audit.ReceiptAlg
			if doc.ChainIntegrity.SigAlg == "" {
				doc.ChainIntegrity.SigAlg = audit.ReceiptAlg
			}
		}
		switch sigStatus {
		case "verified":
			doc.ChainIntegrity.SignedNodes++
			doc.ChainIntegrity.VerifiedSigs++
		case "signed_unverified":
			doc.ChainIntegrity.SignedNodes++
			doc.ChainIntegrity.UnverifiedSigs++
		case "invalid":
			doc.ChainIntegrity.SignedNodes++
			doc.ChainIntegrity.FailedSigs++
		default:
			doc.ChainIntegrity.UnsignedNodes++
		}

		if !row.ChainVerified && (rec.Seq != 0 || row.ChainError != "") {
			// Legacy seq=0 rows are marked unverified on the node; only mark session chain invalid on actual tamper/broken seq.
			if rec.Seq != 0 || strings.Contains(row.ChainError, "tamper") {
				b.summary.ChainValid = false
			}
		}
		updateSessionSigStatus(&b.summary.SigStatus, sigStatus)

		injSrc := ""
		if rec.InjectionPoint != nil && rec.InjectionPoint.Tool != "" {
			injSrc = rec.InjectionPoint.Server + "#" + rec.InjectionPoint.Tool
		}

		nodeID := "dec:" + rec.DecisionID
		if _, dup := nodeIndexByID[nodeID]; dup {
			nodeID = fmt.Sprintf("dec:%s:%d", rec.DecisionID, len(doc.Nodes))
		}

		node := GraphNode{
			ID:                  nodeID,
			NodeType:            nodeType,
			SessionID:           sid,
			ParentSessionID:     b.summary.ParentSessionID,
			AgentID:             firstNonEmpty(rec.AgentID, b.summary.AgentID),
			TraceID:             rec.TraceID,
			DecisionID:          rec.DecisionID,
			Seq:                 rec.Seq,
			Turn:                rec.Turn,
			TimestampMs:         rec.TimestampMs,
			LatencyUS:           rec.LatencyUS,
			Label:               label,
			Server:              server,
			Tool:                tool,
			TrustZone:           trustZone,
			Action:              rec.Action,
			RuleLayer:           rec.RuleLayer,
			RuleID:              rec.RuleID,
			Detail:              rec.Detail,
			StateBefore:         stateBefore,
			StateAfter:          stateAfter,
			EffectiveState:      rec.EffectiveState,
			ConfTier:            rec.ConfTier,
			TrifectaLegs:        rec.TrifectaLegs,
			OWASPASI:            tags,
			StrippedTools:       rec.StrippedTools,
			PRR:                 rec.PrivilegeReductionRatio,
			HijackConfidence:    rec.HijackConfidence,
			TargetArgProvenance: rec.TargetArgProvenance,
			OpaqueShield:        rec.OpaqueShieldSummary,
			ArgKeys:             argKeys,
			EgressHosts:         egressHosts,
			MatchedSecretRules:  secretRules,
			InjectionSource:     injSrc,
			Crypto: CryptoProof{
				SchemaSHA256:  schemaSHA,
				ArgsSHA256:    argsSHA,
				PrevHash:      rec.PrevHash,
				EntryHash:     rec.EntryHash,
				ChainVerified: row.ChainVerified,
				ChainError:    row.ChainError,
				SigAlg:        sigAlg,
				SigKeyID:      row.SigKeyID,
				SignedAtMs:    row.SignedAtMs,
				SignatureB64:  row.SignatureB64,
				SigStatus:     sigStatus,
				SigError:      sigErr,
			},
		}

		idx := len(doc.Nodes)
		doc.Nodes = append(doc.Nodes, node)
		nodeIndexByID[nodeID] = idx
		b.spineNodes = append(b.spineNodes, idx)

		if nodeType == NodeTypeMCPCall {
			toolKey := server + "#" + tool
			if _, exists := b.firstToolNode[toolKey]; !exists {
				b.firstToolNode[toolKey] = nodeID
			}
		}

		// Update counters.
		b.summary.CallCount++
		updateSessionTimeRange(&b.summary, rec.TimestampMs)
		switch {
		case strings.Contains(rec.Action, "DENY") || rec.Action == "KILL_SWITCH":
			b.summary.DenyCount++
			doc.Summary.DenyCount++
		case rec.Action == "REQUIRE_APPROVAL":
			b.summary.HITLCount++
			doc.Summary.ApprovalCount++
		default:
			b.summary.AllowCount++
			doc.Summary.AllowCount++
		}
		if rec.TrifectaLegs.Count >= 3 || rec.RuleID == "L0_LETHAL_TRIFECTA" {
			b.summary.TrifectaCount++
			doc.Summary.TrifectaCount++
		}
	}

	// 2. Add observe-only tool calls for sessions that have observed_events with no decision rows.
	for sid, evs := range obsBySess {
		b := ensureBucket(sid)
		if len(b.spineNodes) > 0 {
			continue
		}
		for i, ev := range evs {
			if b.summary.AgentID == "" && ev.AgentID != "" {
				b.summary.AgentID = ev.AgentID
			}
			if b.summary.ParentSessionID == "" && ev.ParentSessionID != "" {
				b.summary.ParentSessionID = ev.ParentSessionID
			}
			lbl := ev.ServerName + "#" + ev.ToolName
			schemaSHA := ev.SchemaSHA256
			trustZone := ""
			if ot, ok := toolSchemaMap[lbl]; ok {
				if schemaSHA == "" {
					schemaSHA = ot.SchemaSHA256
				}
				trustZone = ot.TrustZone
			}
			nodeID := fmt.Sprintf("obs:%d", ev.ID)
			node := GraphNode{
				ID:                 nodeID,
				NodeType:           NodeTypeObservedCall,
				SessionID:          sid,
				ParentSessionID:    b.summary.ParentSessionID,
				AgentID:            firstNonEmpty(ev.AgentID, b.summary.AgentID),
				TraceID:            ev.TraceID,
				Seq:                ev.Seq,
				Turn:               i + 1,
				TimestampMs:        ev.TimestampMs,
				Label:              lbl,
				Server:             ev.ServerName,
				Tool:               ev.ToolName,
				TrustZone:          trustZone,
				Action:             "OBSERVE",
				RuleLayer:          "OBSERVE",
				RuleID:             "OBSERVE_ONLY",
				StateBefore:        b.lastState,
				StateAfter:         b.lastState,
				EffectiveState:     b.lastState,
				ArgKeys:            ev.ArgKeys,
				EgressHosts:        ev.EgressHosts,
				MatchedSecretRules: ev.MatchedSecretRules,
				Crypto: CryptoProof{
					SchemaSHA256:  schemaSHA,
					ArgsSHA256:    ev.ArgsSHA256,
					ChainVerified: true,
					SigStatus:     "unsigned",
				},
			}
			idx := len(doc.Nodes)
			doc.Nodes = append(doc.Nodes, node)
			nodeIndexByID[nodeID] = idx
			b.spineNodes = append(b.spineNodes, idx)
			if _, exists := b.firstToolNode[lbl]; !exists {
				b.firstToolNode[lbl] = nodeID
			}
			b.summary.CallCount++
			b.summary.AllowCount++
			doc.Summary.AllowCount++
			updateSessionTimeRange(&b.summary, ev.TimestampMs)
		}
	}

	// 3. Attach kill-switch flags & kill nodes.
	for _, sid := range sessionOrder {
		b := buckets[sid]
		var killRec audit.KilledEntity
		killed := false
		if k, ok := sessionKills[sid]; ok {
			killRec = k
			killed = true
		} else if b.summary.AgentID != "" {
			if k, ok := agentKills[b.summary.AgentID]; ok {
				killRec = k
				killed = true
			}
		}
		if !killed {
			continue
		}
		b.summary.Killed = true
		b.summary.KillReason = killRec.Reason
		doc.Summary.KillCount++

		nodeID := fmt.Sprintf("kill:%s:%s:%s", killRec.EntityType, killRec.EntityID, sid)
		node := GraphNode{
			ID:              nodeID,
			NodeType:        NodeTypeKillSwitch,
			SessionID:       sid,
			ParentSessionID: b.summary.ParentSessionID,
			AgentID:         b.summary.AgentID,
			TimestampMs:     killRec.KilledAtMs,
			Label:           fmt.Sprintf("KILL (%s)", killRec.EntityType),
			Action:          "KILL_SWITCH",
			RuleLayer:       "L0_INVARIANT",
			RuleID:          "L0_SESSION_KILLED",
			Detail:          killRec.Reason,
			StateBefore:     b.lastState,
			StateAfter:      b.lastState,
			OWASPASI:        audit.OWASPForRule("L0_SESSION_KILLED"),
			Crypto: CryptoProof{
				ChainVerified: true,
				SigStatus:     "unsigned",
			},
		}
		idx := len(doc.Nodes)
		doc.Nodes = append(doc.Nodes, node)
		nodeIndexByID[nodeID] = idx
		b.spineNodes = append(b.spineNodes, idx)
		updateSessionTimeRange(&b.summary, killRec.KilledAtMs)
	}

	// 4. Add HITL approval nodes & bind them to matching tool calls.
	edgeCounter := 0
	nextEdgeID := func(prefix string) string {
		edgeCounter++
		return fmt.Sprintf("e:%s:%d", prefix, edgeCounter)
	}

	approvalBindTargets := make(map[string]int) // approval nodeID -> target spine node index
	for _, ap := range snap.Approvals {
		sid := normalizeSessionID(ap.SessionID)
		b, ok := buckets[sid]
		if !ok {
			if opts.SessionFilter != "" && sid != opts.SessionFilter {
				continue
			}
			b = ensureBucket(sid)
		}
		targetIdx := -1
		for _, idx := range b.spineNodes {
			n := doc.Nodes[idx]
			if n.Server == ap.ServerName && n.Tool == ap.ToolName && (n.Action == "REQUIRE_APPROVAL" || n.Action == "ALLOW") {
				targetIdx = idx
				if n.Action == "REQUIRE_APPROVAL" {
					break
				}
			}
		}
		nodeID := "hitl:" + ap.ApprovalID
		ts := ap.ConsumedAtMs
		if ts == 0 {
			ts = ap.ExpiresAtMs
		}
		node := GraphNode{
			ID:              nodeID,
			NodeType:        NodeTypeHITLApproval,
			SessionID:       sid,
			ParentSessionID: b.summary.ParentSessionID,
			AgentID:         b.summary.AgentID,
			TimestampMs:     ts,
			Label:           fmt.Sprintf("HITL %s (%s)", strings.ToUpper(ap.Status), ap.ToolName),
			Server:          ap.ServerName,
			Tool:            ap.ToolName,
			Action:          "HITL_" + strings.ToUpper(ap.Status),
			RuleLayer:       "HITL",
			RuleID:          "OUT_OF_BAND_APPROVAL",
			ApprovalID:      ap.ApprovalID,
			ApprovalStatus:  ap.Status,
			Crypto: CryptoProof{
				ArgsSHA256:    ap.CanonicalArgsHash,
				ChainVerified: true,
				SigStatus:     "unsigned",
			},
		}
		idx := len(doc.Nodes)
		doc.Nodes = append(doc.Nodes, node)
		nodeIndexByID[nodeID] = idx
		b.hitlNodes = append(b.hitlNodes, idx)
		if targetIdx >= 0 {
			approvalBindTargets[nodeID] = targetIdx
			doc.Nodes[targetIdx].ApprovalID = ap.ApprovalID
			doc.Nodes[targetIdx].ApprovalStatus = ap.Status
			if doc.Nodes[targetIdx].Crypto.ArgsSHA256 == "" {
				doc.Nodes[targetIdx].Crypto.ArgsSHA256 = ap.CanonicalArgsHash
			}
			doc.Edges = append(doc.Edges, GraphEdge{
				ID:                nextEdgeID("hitl"),
				Type:              EdgeTypeApprovalBind,
				Source:            nodeID,
				Target:            doc.Nodes[targetIdx].ID,
				SessionID:         sid,
				Label:             "HITL:" + ap.Status,
				ApprovalID:        ap.ApprovalID,
				CanonicalArgsHash: ap.CanonicalArgsHash,
				HashLinkVerified:  true,
			})
		}
	}

	// 5. Assign deterministic 3-lane layout + build per-session SEQUENCE, TAINT_CAUSAL, and DUAL_STRIP edges.
	for _, sid := range sessionOrder {
		b := buckets[sid]
		// Assign spine coordinates.
		for col, idx := range b.spineNodes {
			n := &doc.Nodes[idx]
			n.Col = col
			n.X = nodeStartX + col*nodeColStep
			if n.NodeType == NodeTypeLLMCall {
				n.Lane = 2
				n.Y = lane2Y
			} else {
				n.Lane = 1
				n.Y = lane1Y
			}
		}
		// Assign HITL approval coordinates on Lane 0 above their bound target column.
		colHitlCount := make(map[int]int)
		for i, idx := range b.hitlNodes {
			n := &doc.Nodes[idx]
			targetCol := i
			if tIdx, ok := approvalBindTargets[n.ID]; ok {
				targetCol = doc.Nodes[tIdx].Col
			}
			offset := colHitlCount[targetCol]
			colHitlCount[targetCol]++
			n.Lane = 0
			n.Col = targetCol
			n.X = nodeStartX + targetCol*nodeColStep + offset*32
			n.Y = lane0Y
		}

		maxCols := len(b.spineNodes)
		if len(b.hitlNodes) > maxCols {
			maxCols = len(b.hitlNodes)
		}
		if maxCols < 1 {
			maxCols = 1
		}
		b.summary.NodeCount = len(b.spineNodes) + len(b.hitlNodes)
		b.summary.CanvasWidth = nodeStartX*2 + maxCols*nodeColStep
		if b.summary.CanvasWidth < 880 {
			b.summary.CanvasWidth = 880
		}
		b.summary.CanvasHeight = 410

		// Build SEQUENCE, TAINT_CAUSAL, and DUAL_STRIP edges along the spine.
		var lastDenyStripNodeID string
		for i, idx := range b.spineNodes {
			cur := doc.Nodes[idx]

			if i > 0 {
				prev := doc.Nodes[b.spineNodes[i-1]]
				deltaMs := cur.TimestampMs - prev.TimestampMs
				if deltaMs < 0 {
					deltaMs = 0
				}
				linkOK := true
				interleaved := false
				tamperReason := ""
				if prev.Seq > 0 && cur.Seq > 0 {
					if cur.Seq == prev.Seq+1 {
						if prev.Crypto.EntryHash == "" || cur.Crypto.PrevHash != prev.Crypto.EntryHash {
							linkOK = false
							tamperReason = "prev_hash != prior entry_hash (broken SHA-256 chain)"
						}
					} else if cur.Seq > prev.Seq+1 {
						interleaved = true
					} else {
						linkOK = false
						tamperReason = fmt.Sprintf("non-monotonic sequence (%d -> %d)", prev.Seq, cur.Seq)
					}
					if !prev.Crypto.ChainVerified || !cur.Crypto.ChainVerified {
						linkOK = false
						if tamperReason == "" {
							tamperReason = firstNonEmpty(cur.Crypto.ChainError, prev.Crypto.ChainError, "endpoint chain verification failed")
						}
					}
				}
				seqLbl := fmt.Sprintf("T%d", cur.Turn)
				if cur.Turn == 0 {
					seqLbl = fmt.Sprintf("#%d", i+1)
				}
				if !linkOK {
					seqLbl = "CHAIN_BROKEN"
				}
				doc.Edges = append(doc.Edges, GraphEdge{
					ID:               nextEdgeID("seq"),
					Type:             EdgeTypeSequence,
					Source:           prev.ID,
					Target:           cur.ID,
					SessionID:        sid,
					Label:            seqLbl,
					DeltaMs:          deltaMs,
					StateBefore:      prev.StateAfter,
					StateAfter:       cur.StateAfter,
					FromEntryHash:    prev.Crypto.EntryHash,
					ToPrevHash:       cur.Crypto.PrevHash,
					Interleaved:      interleaved,
					HashLinkVerified: linkOK,
					TamperReason:     tamperReason,
				})
			}

			// TAINT_CAUSAL edge from injection point -> flagged sink.
			isFlagged := strings.Contains(cur.Action, "DENY") || cur.Action == "REQUIRE_APPROVAL" || cur.TrifectaLegs.Count >= 3
			if isFlagged && cur.InjectionSource != "" {
				srcID := b.firstToolNode[cur.InjectionSource]
				if srcID == "" && b.summary.ParentSessionID != "" {
					if pb, ok := buckets[b.summary.ParentSessionID]; ok {
						srcID = pb.firstToolNode[cur.InjectionSource]
					}
				}
				if srcID != "" && srcID != cur.ID {
					doc.Edges = append(doc.Edges, GraphEdge{
						ID:               nextEdgeID("taint"),
						Type:             EdgeTypeTaintCausal,
						Source:           srcID,
						Target:           cur.ID,
						SessionID:        sid,
						Label:            fmt.Sprintf("%s (%s)", cur.Action, cur.RuleID),
						StateBefore:      cur.StateBefore,
						StateAfter:       cur.StateAfter,
						RuleID:           cur.RuleID,
						TrifectaCount:    cur.TrifectaLegs.Count,
						HashLinkVerified: cur.Crypto.ChainVerified,
					})
				}
			}

			// DUAL_STRIP edge from DENY_AND_STRIP -> subsequent LLM tools[] strip.
			if cur.NodeType == NodeTypeMCPCall && strings.Contains(cur.Action, "DENY") {
				lastDenyStripNodeID = cur.ID
			} else if cur.NodeType == NodeTypeLLMCall && cur.StrippedTools.Stripped > 0 && lastDenyStripNodeID != "" {
				doc.Edges = append(doc.Edges, GraphEdge{
					ID:               nextEdgeID("strip"),
					Type:             EdgeTypeDualStrip,
					Source:           lastDenyStripNodeID,
					Target:           cur.ID,
					SessionID:        sid,
					Label:            fmt.Sprintf("STRIP -%d/%d", cur.StrippedTools.Stripped, cur.StrippedTools.Total),
					RuleID:           cur.RuleID,
					StrippedCount:    cur.StrippedTools.Stripped,
					HashLinkVerified: cur.Crypto.ChainVerified,
				})
			}
		}
	}

	// 6. Wire parent -> child SUBAGENT_SPAWN lineage across sessions.
	for _, sid := range sessionOrder {
		b := buckets[sid]
		pid := strings.TrimSpace(b.summary.ParentSessionID)
		if pid == "" || pid == sid {
			continue
		}
		pb, ok := buckets[pid]
		if !ok {
			continue
		}
		pb.summary.ChildSessions = appendUnique(pb.summary.ChildSessions, sid)
		if len(pb.spineNodes) > 0 && len(b.spineNodes) > 0 {
			parentSrcIdx := pb.spineNodes[len(pb.spineNodes)-1]
			childFirstTs := doc.Nodes[b.spineNodes[0]].TimestampMs
			for _, idx := range pb.spineNodes {
				if childFirstTs > 0 && doc.Nodes[idx].TimestampMs <= childFirstTs {
					parentSrcIdx = idx
				}
			}
			doc.Edges = append(doc.Edges, GraphEdge{
				ID:               nextEdgeID("spawn"),
				Type:             EdgeTypeSubagentSpawn,
				Source:           doc.Nodes[parentSrcIdx].ID,
				Target:           doc.Nodes[b.spineNodes[0]].ID,
				SessionID:        pid,
				TargetSessionID:  sid,
				Label:            "SPAWN " + sid,
				StateBefore:      doc.Nodes[parentSrcIdx].StateAfter,
				StateAfter:       doc.Nodes[b.spineNodes[0]].StateBefore,
				HashLinkVerified: doc.Nodes[parentSrcIdx].Crypto.ChainVerified && doc.Nodes[b.spineNodes[0]].Crypto.ChainVerified,
			})
			doc.Summary.SubagentLinks++
		}
	}

	// 7. Sort sessions deterministically (highest risk / most recent first, keeping parents grouped nicely).
	for _, sid := range sessionOrder {
		b := buckets[sid]
		if b.summary.NodeCount == 0 && len(b.summary.ChildSessions) == 0 && b.summary.ParentSessionID == "" {
			continue
		}
		sort.Strings(b.summary.ChildSessions)
		doc.Sessions = append(doc.Sessions, b.summary)
	}
	sort.SliceStable(doc.Sessions, func(i, j int) bool {
		a, b := doc.Sessions[i], doc.Sessions[j]
		if a.ChainValid != b.ChainValid {
			return !a.ChainValid // tampered first
		}
		if a.DenyCount != b.DenyCount {
			return a.DenyCount > b.DenyCount
		}
		if a.HITLCount != b.HITLCount {
			return a.HITLCount > b.HITLCount
		}
		if a.LastTsMs != b.LastTsMs {
			return a.LastTsMs > b.LastTsMs
		}
		return a.SessionID < b.SessionID
	})

	// 8. Roll up sessions under canonical Agent / SPIFFE identities.
	agentMap := make(map[string]*AgentSummary)
	var agentOrder []string
	sessAgent := make(map[string]string, len(doc.Sessions))
	for _, s := range doc.Sessions {
		aid := normalizeAgentID(s.AgentID)
		sessAgent[s.SessionID] = aid
		ag, ok := agentMap[aid]
		if !ok {
			spiffe := ""
			if strings.HasPrefix(aid, "spiffe://") {
				spiffe = aid
			}
			killed := false
			killReason := ""
			if k, ok := agentKills[aid]; ok {
				killed = true
				killReason = k.Reason
			}
			ag = &AgentSummary{
				AgentID:     aid,
				DisplayName: shortAgentDisplayName(aid),
				SPIFFEID:    spiffe,
				Killed:      killed,
				KillReason:  killReason,
				ChainValid:  true,
				SigStatus:   "unsigned",
			}
			agentMap[aid] = ag
			agentOrder = append(agentOrder, aid)
		}
		ag.SessionCount++
		ag.CallCount += s.CallCount
		ag.AllowCount += s.AllowCount
		ag.DenyCount += s.DenyCount
		ag.HITLCount += s.HITLCount
		ag.TrifectaCount += s.TrifectaCount
		if !s.ChainValid {
			ag.ChainValid = false
		}
		updateSessionSigStatus(&ag.SigStatus, s.SigStatus)
		ag.SessionIDs = append(ag.SessionIDs, s.SessionID)
	}
	for _, s := range doc.Sessions {
		if s.ParentSessionID == "" {
			continue
		}
		pAgent := sessAgent[s.ParentSessionID]
		cAgent := sessAgent[s.SessionID]
		if pAgent != "" && cAgent != "" && pAgent != cAgent {
			if ag, ok := agentMap[pAgent]; ok {
				ag.DelegatedAgents = appendUnique(ag.DelegatedAgents, cAgent)
			}
		}
	}
	for _, aid := range agentOrder {
		ag := agentMap[aid]
		sort.Strings(ag.DelegatedAgents)
		doc.Agents = append(doc.Agents, *ag)
	}
	sort.SliceStable(doc.Agents, func(i, j int) bool {
		a, b := doc.Agents[i], doc.Agents[j]
		if a.ChainValid != b.ChainValid {
			return !a.ChainValid
		}
		if a.DenyCount != b.DenyCount {
			return a.DenyCount > b.DenyCount
		}
		if a.HITLCount != b.HITLCount {
			return a.HITLCount > b.HITLCount
		}
		return a.DisplayName < b.DisplayName
	})

	doc.Summary.TotalAgents = len(doc.Agents)
	doc.Summary.TotalSessions = len(doc.Sessions)
	doc.Summary.TotalNodes = len(doc.Nodes)
	doc.Summary.TotalEdges = len(doc.Edges)
	doc.Summary.ObservedTools = len(observedToolSet)

	return doc, nil
}

func normalizeAgentID(aid string) string {
	aid = strings.TrimSpace(aid)
	if aid == "" {
		return "(default-agent)"
	}
	return aid
}

func shortAgentDisplayName(aid string) string {
	if strings.HasPrefix(aid, "spiffe://") {
		trimmed := strings.TrimRight(aid, "/")
		if idx := strings.LastIndex(trimmed, "/"); idx >= 0 && idx+1 < len(trimmed) {
			return trimmed[idx+1:]
		}
	}
	return aid
}

func normalizeSessionID(sid string) string {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return "(no-session)"
	}
	return sid
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func updateSessionTimeRange(s *SessionSummary, ts int64) {
	if ts <= 0 {
		return
	}
	if s.FirstTsMs == 0 || ts < s.FirstTsMs {
		s.FirstTsMs = ts
	}
	if ts > s.LastTsMs {
		s.LastTsMs = ts
	}
}

func updateSessionSigStatus(cur *string, next string) {
	if *cur == "invalid" || next == "invalid" {
		*cur = "invalid"
		return
	}
	if next == "unsigned" {
		return
	}
	if *cur == "unsigned" {
		*cur = next
		return
	}
	if *cur == "verified" && next == "signed_unverified" {
		*cur = "signed_unverified"
	}
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
