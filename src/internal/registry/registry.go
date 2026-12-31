package registry

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

type blockedEntry struct {
	status ToolStatus
	ruleID string
	reason string
}

type cachedClassification struct {
	sources       []SourceClass
	effSink       SinkClass
	confidence    ClassificationConfidence
	schemaProps   map[string]struct{}
	requiredProps map[string]struct{}
	hasSchema     bool
}

const maxObservedServerEntries = 8192

type serverState struct {
	trustZone          config.TrustZone
	pins               map[string]string // tool_name -> normalized 64-hex sha256
	aliases            map[string]string // llm_tool_name -> mcp_tool_name
	dirty              bool              // true after notifications/tools/list_changed until next tools/list
	listSeen           bool              // true once tools/list has been evaluated since start/invalidation
	verified           map[string]*ToolEvaluation
	blocked            map[string]blockedEntry
	known              map[string]ToolDefinition // ONLY StatusVerified enforce tools
	classified         map[string]cachedClassification
	observedHashes     map[string]string // isolated observe-mode schema_sha256 lookup (never used for enforce)
	observedClassified map[string]cachedClassification
	observedKnown      map[string]ToolDefinition
}

// ToolsListOutcome summarizes evaluation of a server's tools/list response.
type ToolsListOutcome struct {
	Evaluations  []ToolEvaluation
	AllowedNames map[string]bool
	Stripped     int
	RugPullCount int
	Day0Count    int
}

// ToolCallDecision is the Registry's Layer-0 verdict for an MCP tools/call.
type ToolCallDecision struct {
	Allowed       bool
	RuleID        string // L0_RUG_PULL or L0_DAY0_POISON when denied
	Reason        string
	TrustZone     config.TrustZone
	EffectiveSink SinkClass
	Sources       []SourceClass
	SchemaSHA256  string
}

// Registry maintains per-MCP-server SHA-256 tool pins, trust_zone floors,
// Day-0 poisoning quarantine state, and list_changed cache invalidation.
type Registry struct {
	mu               sync.RWMutex
	servers          map[string]*serverState
	binder           *Binder
	rugPullBlocked   atomic.Int64
	day0Blocked      atomic.Int64
	listChangedCount atomic.Int64
}

// New initializes a fail-closed Registry from a validated Config.
func New(cfg config.Config) (*Registry, error) {
	cfg.ApplyDefaults()
	r := &Registry{
		servers: make(map[string]*serverState, len(cfg.Upstreams.MCP)),
	}
	r.binder = NewBinder()

	for srvName, mcpCfg := range cfg.Upstreams.MCP {
		tz := mcpCfg.TrustZone
		if tz == "" {
			tz = config.TrustZoneThirdParty
		}
		pins := make(map[string]string, len(mcpCfg.Pins))
		for toolName, rawHash := range mcpCfg.Pins {
			norm, err := jsonutil.NormalizePinHash(rawHash)
			if err != nil {
				return nil, fmt.Errorf("upstreams.mcp[%q].pins[%q]: %w", srvName, toolName, err)
			}
			pins[toolName] = norm
		}
		aliases := make(map[string]string, len(mcpCfg.Aliases))
		for llmName, mcpTool := range mcpCfg.Aliases {
			aliases[llmName] = mcpTool
			r.binder.AddConfiguredAlias(llmName, srvName, mcpTool)
		}
		r.servers[srvName] = &serverState{
			trustZone:      tz,
			pins:           pins,
			aliases:        aliases,
			verified:       make(map[string]*ToolEvaluation),
			blocked:        make(map[string]blockedEntry),
			known:          make(map[string]ToolDefinition),
			classified:     make(map[string]cachedClassification),
			observedHashes: make(map[string]string),
		}
		// Register pinned tool names so Tier 1 prefix matching knows them even before tools/list.
		for toolName := range pins {
			r.binder.RegisterPinnedTool(srvName, toolName)
		}
	}

	return r, nil
}

// Binder returns the registry's F08 3-tier normalized LLM<->MCP tool binder.
func (r *Registry) Binder() *Binder {
	return r.binder
}

// TrustZone returns the configured trust_zone for a server (fail-closed third-party if unknown).
func (r *Registry) TrustZone(server string) config.TrustZone {
	r.mu.RLock()
	defer r.mu.RUnlock()
	srv, ok := r.servers[server]
	if !ok || srv.trustZone == "" {
		return config.TrustZoneThirdParty
	}
	return srv.trustZone
}

// EvaluateToolsList canonicalizes, Day-0 scans, classifies, and pin-checks every
// tool in an MCP server's tools/list response.
//
// In observe mode, all tools remain in AllowedNames (no blocking) while metadata
// and poison flags are computed and cached for F08 binding and SQLite recording.
// In enforce mode, any unpinned, rug-pulled (hash mismatch), or Day-0 poisoned
// tool is stripped from AllowedNames and marked blocked in the server cache.
func (r *Registry) EvaluateToolsList(server string, tools []ToolDefinition, mode config.Mode) ToolsListOutcome {
	// Snapshot trustZone under a brief read lock so CPU-bound scanning, sibling lookup,
	// and JCS canonicalization run completely lock-free without blocking other servers.
	r.mu.RLock()
	snapshotTZ := config.TrustZoneThirdParty
	if srv, ok := r.servers[server]; ok && srv.trustZone != "" {
		snapshotTZ = srv.trustZone
	}
	r.mu.RUnlock()

	// Count occurrences of each tool name so duplicate-name smuggling within a
	// single tools/list response fails closed across all copies, and build O(N) sibling index.
	nameCounts := make(map[string]int, len(tools))
	siblingNames := make([]string, 0, len(tools))
	for _, tool := range tools {
		if tn := strings.TrimSpace(tool.Name); tn != "" {
			if nameCounts[tn] == 0 {
				siblingNames = append(siblingNames, tn)
			}
			nameCounts[tn]++
		}
	}
	siblingIdx := BuildSiblingIndex(siblingNames)

	type preparedTool struct {
		tool        ToolDefinition
		rawName     string
		toolName    string
		hasEdgeWS   bool
		scanRes     ScanResult
		sources     []SourceClass
		effSink     SinkClass
		conf        ClassificationConfidence
		canonBytes  []byte
		shaHex      string
		schemaProps map[string]struct{}
		reqProps    map[string]struct{}
		hasSchema   bool
	}
	prepared := make([]preparedTool, len(tools))
	for i, tool := range tools {
		rawName := tool.Name
		toolName := strings.TrimSpace(rawName)
		hasEdgeWS := rawName != toolName
		scanRes := ScanToolWithIndex(tool, siblingIdx)
		sources, effSink, conf := ClassifyToolDef(tool, snapshotTZ)
		canonBytes, shaHex, canonErr := jsonutil.CanonicalizeToolSchema(tool.Name, tool.Description, tool.InputSchema)
		if canonErr != nil {
			scanRes.Blocked = true
			scanRes.Flags = append(scanRes.Flags, "INVALID_TOOL_SCHEMA")
		}
		if hasEdgeWS {
			scanRes.Blocked = true
			scanRes.Flags = append(scanRes.Flags, "INVALID_TOOL_NAME_WHITESPACE")
		}
		if toolName != "" && nameCounts[toolName] > 1 {
			scanRes.Blocked = true
			scanRes.Flags = append(scanRes.Flags, "DUPLICATE_TOOL_NAME")
		}
		schemaProps, reqProps, hasSchema := parseTopLevelSchemaPropsWithReq(tool.InputSchema)
		prepared[i] = preparedTool{
			tool:        tool,
			rawName:     rawName,
			toolName:    toolName,
			hasEdgeWS:   hasEdgeWS,
			scanRes:     scanRes,
			sources:     sources,
			effSink:     effSink,
			conf:        conf,
			canonBytes:  canonBytes,
			shaHex:      shaHex,
			schemaProps: schemaProps,
			reqProps:    reqProps,
			hasSchema:   hasSchema,
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	srv, ok := r.servers[server]
	if !ok {
		// Fail-closed unknown server: treat as third-party with zero pins.
		srv = &serverState{
			trustZone:          config.TrustZoneThirdParty,
			pins:               map[string]string{},
			aliases:            map[string]string{},
			verified:           make(map[string]*ToolEvaluation),
			blocked:            make(map[string]blockedEntry),
			known:              make(map[string]ToolDefinition),
			classified:         make(map[string]cachedClassification),
			observedHashes:     make(map[string]string),
			observedClassified: make(map[string]cachedClassification),
			observedKnown:      make(map[string]ToolDefinition),
		}
		r.servers[server] = srv
	}
	if srv.classified == nil {
		srv.classified = make(map[string]cachedClassification, len(tools))
	}
	if srv.observedClassified == nil {
		srv.observedClassified = make(map[string]cachedClassification)
	}
	if srv.observedKnown == nil {
		srv.observedKnown = make(map[string]ToolDefinition)
	}
	tzChanged := srv.trustZone != snapshotTZ

	outcome := ToolsListOutcome{
		Evaluations:  make([]ToolEvaluation, 0, len(tools)),
		AllowedNames: make(map[string]bool, len(tools)),
	}

	newVerified := make(map[string]*ToolEvaluation, len(tools))
	newBlocked := make(map[string]blockedEntry)

	for i := range prepared {
		pt := &prepared[i]
		if tzChanged {
			pt.sources, pt.effSink, pt.conf = ClassifyToolDef(pt.tool, srv.trustZone)
		}
		pinHash, isPinned := srv.pins[pt.rawName]
		eval := ToolEvaluation{
			ServerName:          server,
			ToolName:            pt.toolName,
			TrustZone:           srv.trustZone,
			SchemaSHA256:        pt.shaHex,
			PinnedSHA256:        pinHash,
			CanonicalSchemaJSON: string(pt.canonBytes),
			InferredSources:     pt.sources,
			EffectiveSink:       pt.effSink,
			Confidence:          pt.conf,
			Scan:                pt.scanRes,
		}

		switch {
		case pt.toolName == "":
			eval.Status = StatusBlockedDay0
			eval.RuleID = RuleL0Day0Poison
			eval.Reason = "EMPTY_TOOL_NAME"
		case pt.scanRes.Blocked:
			eval.Status = StatusBlockedDay0
			eval.RuleID = RuleL0Day0Poison
			eval.Reason = "DAY0_POISON:" + strings.Join(pt.scanRes.Flags, ",")
		case !isPinned:
			eval.Status = StatusBlockedUnpinned
			eval.RuleID = RuleL0RugPull
			eval.Reason = "UNPINNED_TOOL"
		case pt.shaHex != pinHash:
			eval.Status = StatusBlockedRugPull
			eval.RuleID = RuleL0RugPull
			eval.Reason = "RUG_PULL_HASH_MISMATCH"
		default:
			eval.Status = StatusVerified
		}

		outcome.Evaluations = append(outcome.Evaluations, eval)

		// Observe mode writes ONLY to isolated observed* maps (capped at maxObservedServerEntries)
		// and NEVER populates enforce caches (classified/known/verified/binder).
		if mode == config.ModeObserve {
			if pt.toolName != "" && !pt.hasEdgeWS {
				if pt.shaHex != "" {
					if _, exists := srv.observedHashes[pt.rawName]; exists || len(srv.observedHashes) < maxObservedServerEntries {
						srv.observedHashes[pt.rawName] = pt.shaHex
					}
				}
				if _, exists := srv.observedKnown[pt.rawName]; exists || len(srv.observedKnown) < maxObservedServerEntries {
					srv.observedKnown[pt.rawName] = pt.tool
				}
				if _, exists := srv.observedClassified[pt.toolName]; exists || len(srv.observedClassified) < maxObservedServerEntries {
					srv.observedClassified[pt.toolName] = cachedClassification{
						sources: pt.sources, effSink: pt.effSink, confidence: pt.conf, schemaProps: pt.schemaProps, requiredProps: pt.reqProps, hasSchema: pt.hasSchema,
					}
				}
				r.binder.RegisterObservedMCPTool(server, pt.tool)
			}
			outcome.AllowedNames[pt.tool.Name] = true
			continue
		}

		// Enforce mode: only StatusVerified (unpoisoned, pinned, unique-name, trimmed) tools enter enforce caches & binder.
		if eval.Status == StatusVerified {
			evalCopy := eval
			newVerified[pt.rawName] = &evalCopy
			outcome.AllowedNames[pt.tool.Name] = true
			srv.classified[pt.toolName] = cachedClassification{
				sources: pt.sources, effSink: pt.effSink, confidence: pt.conf, schemaProps: pt.schemaProps, requiredProps: pt.reqProps, hasSchema: pt.hasSchema,
			}
			srv.known[pt.rawName] = pt.tool
			r.binder.RegisterMCPTool(server, pt.tool)
		} else {
			outcome.Stripped++
			if pt.rawName != "" {
				newBlocked[pt.rawName] = blockedEntry{
					status: eval.Status,
					ruleID: eval.RuleID,
					reason: eval.Reason,
				}
			}
			if pt.toolName != "" && pt.toolName != pt.rawName {
				newBlocked[pt.toolName] = blockedEntry{
					status: eval.Status,
					ruleID: eval.RuleID,
					reason: eval.Reason,
				}
			}
			if eval.RuleID == RuleL0Day0Poison {
				outcome.Day0Count++
				r.day0Blocked.Add(1)
			} else {
				outcome.RugPullCount++
				r.rugPullBlocked.Add(1)
			}
		}
	}

	if mode == config.ModeEnforce {
		srv.verified = newVerified
		srv.blocked = newBlocked
		srv.listSeen = true
		srv.dirty = false
	}

	return outcome
}

// CheckToolCall enforces Layer-0 pinning, Day-0 poison quarantine, and
// list_changed cache invalidation on an MCP tools/call request.
func (r *Registry) CheckToolCall(server, toolName string, mode config.Mode) ToolCallDecision {
	r.mu.RLock()
	srv, ok := r.servers[server]
	if !ok {
		r.mu.RUnlock()
		sources, effSink := ClassifyTool(toolName, config.TrustZoneThirdParty)
		if mode == config.ModeObserve {
			return ToolCallDecision{
				Allowed:       true,
				TrustZone:     config.TrustZoneThirdParty,
				EffectiveSink: effSink,
				Sources:       sources,
			}
		}
		r.rugPullBlocked.Add(1)
		return ToolCallDecision{
			Allowed:       false,
			RuleID:        RuleL0RugPull,
			Reason:        "UNKNOWN_MCP_SERVER",
			TrustZone:     config.TrustZoneThirdParty,
			EffectiveSink: effSink,
			Sources:       sources,
		}
	}

	tz := srv.trustZone
	var sources []SourceClass
	var effSink SinkClass
	if cached, hasCached := srv.classified[toolName]; hasCached {
		sources = cached.sources
		effSink = cached.effSink
	} else if mode == config.ModeObserve && srv.observedClassified != nil {
		if obsC, hasObs := srv.observedClassified[toolName]; hasObs {
			sources = obsC.sources
			effSink = obsC.effSink
		} else {
			sources, effSink = ClassifyTool(toolName, tz)
		}
	} else {
		sources, effSink = ClassifyTool(toolName, tz)
	}
	pinHash, isPinned := srv.pins[toolName]
	dirty := srv.dirty
	listSeen := srv.listSeen
	blk, isBlocked := srv.blocked[toolName]
	ver, isVerified := srv.verified[toolName]
	obsHash := srv.observedHashes[toolName]
	r.mu.RUnlock()

	if mode == config.ModeObserve {
		sha := obsHash
		if sha == "" {
			sha = pinHash
		}
		if sha == "" && isVerified {
			sha = ver.SchemaSHA256
		}
		return ToolCallDecision{
			Allowed:       true,
			TrustZone:     tz,
			EffectiveSink: effSink,
			Sources:       sources,
			SchemaSHA256:  sha,
		}
	}

	if strings.TrimSpace(toolName) == "" {
		r.rugPullBlocked.Add(1)
		return ToolCallDecision{
			Allowed:       false,
			RuleID:        RuleL0RugPull,
			Reason:        "MISSING_TOOL_NAME",
			TrustZone:     tz,
			EffectiveSink: effSink,
			Sources:       sources,
		}
	}
	if toolName != strings.TrimSpace(toolName) {
		r.rugPullBlocked.Add(1)
		return ToolCallDecision{
			Allowed:       false,
			RuleID:        RuleL0RugPull,
			Reason:        "INVALID_TOOL_NAME_WHITESPACE",
			TrustZone:     tz,
			EffectiveSink: effSink,
			Sources:       sources,
		}
	}

	// Explicit Day-0 poison or rug-pull block from prior tools/list takes precedence.
	if isBlocked {
		if blk.ruleID == RuleL0Day0Poison {
			r.day0Blocked.Add(1)
		} else {
			r.rugPullBlocked.Add(1)
		}
		return ToolCallDecision{
			Allowed:       false,
			RuleID:        blk.ruleID,
			Reason:        blk.reason,
			TrustZone:     tz,
			EffectiveSink: effSink,
			Sources:       sources,
			SchemaSHA256:  pinHash,
		}
	}

	// Cache invalidated by notifications/tools/list_changed -> fail closed until re-verified.
	if dirty {
		r.rugPullBlocked.Add(1)
		return ToolCallDecision{
			Allowed:       false,
			RuleID:        RuleL0RugPull,
			Reason:        "CACHE_INVALIDATED_LIST_CHANGED",
			TrustZone:     tz,
			EffectiveSink: effSink,
			Sources:       sources,
			SchemaSHA256:  pinHash,
		}
	}

	// Unpinned tool -> fail closed.
	if !isPinned {
		r.rugPullBlocked.Add(1)
		return ToolCallDecision{
			Allowed:       false,
			RuleID:        RuleL0RugPull,
			Reason:        "UNPINNED_TOOL",
			TrustZone:     tz,
			EffectiveSink: effSink,
			Sources:       sources,
		}
	}

	// If tools/list was already evaluated, the tool MUST be present and verified.
	if listSeen && !isVerified {
		r.rugPullBlocked.Add(1)
		return ToolCallDecision{
			Allowed:       false,
			RuleID:        RuleL0RugPull,
			Reason:        "TOOL_NOT_VERIFIED_IN_TOOLS_LIST",
			TrustZone:     tz,
			EffectiveSink: effSink,
			Sources:       sources,
			SchemaSHA256:  pinHash,
		}
	}

	sha := pinHash
	if isVerified {
		sha = ver.SchemaSHA256
	}
	return ToolCallDecision{
		Allowed:       true,
		TrustZone:     tz,
		EffectiveSink: effSink,
		Sources:       sources,
		SchemaSHA256:  sha,
	}
}

// InvalidateServer marks an MCP server's verified tool cache dirty immediately
// upon receiving `notifications/tools/list_changed` on an SSE stream, requiring
// fail-closed re-verification on the next tools/list before tools/call succeeds.
func (r *Registry) InvalidateServer(server string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	srv, ok := r.servers[server]
	if !ok {
		return
	}
	srv.dirty = true
	srv.verified = make(map[string]*ToolEvaluation)
	r.listChangedCount.Add(1)
}

// IsServerDirty reports whether a server's cache is currently invalidated pending
// a fresh tools/list re-verification.
func (r *Registry) IsServerDirty(server string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	srv, ok := r.servers[server]
	if !ok {
		return false
	}
	return srv.dirty
}

// ToolLayer0Status returns the read-only Layer-0 supply-chain status of (server, tool)
// for Dual Enforcement on the LLM tools[] plane without mutating counters.
func (r *Registry) ToolLayer0Status(server, toolName string) (unpinnedOrDrift, day0Poisoned bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	srv, ok := r.servers[server]
	if !ok {
		return true, false
	}
	if strings.TrimSpace(toolName) == "" || toolName != strings.TrimSpace(toolName) {
		return true, false
	}
	if blk, isBlocked := srv.blocked[toolName]; isBlocked {
		if blk.ruleID == RuleL0Day0Poison {
			return false, true
		}
		return true, false
	}
	if srv.dirty {
		return true, false
	}
	if _, isPinned := srv.pins[toolName]; !isPinned {
		return true, false
	}
	if srv.listSeen {
		if _, isVerified := srv.verified[toolName]; !isVerified {
			return true, false
		}
	}
	return false, false
}

// Counters returns atomic Layer-0 supply-chain block and invalidation counters.
func (r *Registry) Counters() (rugPullBlocked, day0Blocked, listChangedInvalidations int64) {
	return r.rugPullBlocked.Load(), r.day0Blocked.Load(), r.listChangedCount.Load()
}

// UpdatePolicy atomically updates MCP pins, aliases, and trust zones from a validated config
// without resetting active session taints or F03 third-party trust floors.
func (r *Registry) UpdatePolicy(cfg config.Config) error {
	if r == nil {
		return nil
	}
	cfg.ApplyDefaults()

	type preparedServer struct {
		trustZone config.TrustZone
		pins      map[string]string
		aliases   map[string]string
	}
	prep := make(map[string]preparedServer, len(cfg.Upstreams.MCP))
	for srvName, mcpCfg := range cfg.Upstreams.MCP {
		tz := mcpCfg.TrustZone
		if tz == "" {
			tz = config.TrustZoneThirdParty
		}
		pins := make(map[string]string, len(mcpCfg.Pins))
		for toolName, rawHash := range mcpCfg.Pins {
			norm, err := jsonutil.NormalizePinHash(rawHash)
			if err != nil {
				return fmt.Errorf("upstreams.mcp[%q].pins[%q]: %w", srvName, toolName, err)
			}
			pins[toolName] = norm
		}
		aliases := make(map[string]string, len(mcpCfg.Aliases))
		for llmName, mcpTool := range mcpCfg.Aliases {
			aliases[llmName] = mcpTool
		}
		prep[srvName] = preparedServer{
			trustZone: tz,
			pins:      pins,
			aliases:   aliases,
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for srvName, pSrv := range prep {
		srv, exists := r.servers[srvName]
		if !exists {
			srv = &serverState{
				trustZone:      pSrv.trustZone,
				pins:           pSrv.pins,
				aliases:        pSrv.aliases,
				verified:       make(map[string]*ToolEvaluation),
				blocked:        make(map[string]blockedEntry),
				known:          make(map[string]ToolDefinition),
				classified:     make(map[string]cachedClassification),
				observedHashes: make(map[string]string),
			}
			r.servers[srvName] = srv
		} else {
			// F03 invariant: never downgrade an existing third-party server to internal on reload.
			if srv.trustZone == config.TrustZoneThirdParty {
				pSrv.trustZone = config.TrustZoneThirdParty
			}
			srv.trustZone = pSrv.trustZone
			srv.pins = pSrv.pins
			srv.aliases = pSrv.aliases
			srv.classified = make(map[string]cachedClassification, len(srv.known))
			for tName, def := range srv.known {
				srcs, effSink, conf := ClassifyToolDef(def, srv.trustZone)
				schemaProps, reqProps, hasSchema := parseTopLevelSchemaPropsWithReq(def.InputSchema)
				srv.classified[strings.TrimSpace(tName)] = cachedClassification{
					sources: srcs, effSink: effSink, confidence: conf, schemaProps: schemaProps, requiredProps: reqProps, hasSchema: hasSchema,
				}
			}
			for toolName, eval := range srv.verified {
				newPin, pinned := pSrv.pins[toolName]
				if !pinned || eval.SchemaSHA256 != newPin {
					delete(srv.verified, toolName)
				}
			}
			for toolName := range srv.blocked {
				if newPin, pinned := pSrv.pins[toolName]; pinned {
					// If newly pinned cleanly (and not Day-0 poisoned), allow fresh verification on next list/call.
					if srv.blocked[toolName].ruleID != RuleL0Day0Poison {
						delete(srv.blocked, toolName)
						if def, ok := srv.known[toolName]; ok {
							_, shaHex, err := jsonutil.CanonicalizeToolSchema(def.Name, def.Description, def.InputSchema)
							if err == nil && shaHex == newPin && !ScanTool(def).Blocked {
								srcs, effSink, _ := ClassifyToolDef(def, pSrv.trustZone)
								srv.verified[toolName] = &ToolEvaluation{
									ServerName:    srvName,
									ToolName:      toolName,
									TrustZone:     pSrv.trustZone,
									SchemaSHA256:  shaHex,
									PinnedSHA256:  newPin,
									InferredSources: srcs,
									EffectiveSink: effSink,
									Status:        StatusVerified,
								}
							}
						}
					}
				}
			}
		}
	}

	// Atomically replace configured aliases & pinned sets in binder so removed items are pruned.
	allAliases := make(map[string]BoundTool)
	allPinned := make(map[string]map[string]bool, len(prep))
	for srvName, pSrv := range prep {
		for llmName, mcpTool := range pSrv.aliases {
			if name := strings.TrimSpace(llmName); name != "" && mcpTool != "" {
				allAliases[name] = BoundTool{ServerName: srvName, ToolName: mcpTool, Tier: Tier1Alias}
			}
		}
		pm := make(map[string]bool, len(pSrv.pins))
		for toolName := range pSrv.pins {
			pm[toolName] = true
		}
		allPinned[srvName] = pm
	}
	r.binder.ResetConfigured(allAliases, allPinned)
	return nil
}

// ToolSchemaProperties returns declared top-level `inputSchema.properties` keys
// for (server, toolName) when known (verified enforce tools), used to reject decoy routing arguments.
func (r *Registry) ToolSchemaProperties(server, toolName string) (map[string]struct{}, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	srv, ok := r.servers[server]
	if !ok {
		r.mu.RUnlock()
		return nil, false
	}
	if cached, okC := srv.classified[toolName]; okC && cached.hasSchema {
		r.mu.RUnlock()
		return cached.schemaProps, true
	}
	def, known := srv.known[toolName]
	r.mu.RUnlock()
	if !known {
		return nil, false
	}
	return parseTopLevelSchemaProps(def.InputSchema)
}

func parseTopLevelSchemaProps(raw json.RawMessage) (map[string]struct{}, bool) {
	props, _, ok := parseTopLevelSchemaPropsWithReq(raw)
	return props, ok
}

func parseTopLevelSchemaPropsWithReq(raw json.RawMessage) (map[string]struct{}, map[string]struct{}, bool) {
	if len(raw) == 0 {
		return nil, nil, false
	}
	var schemaObj struct {
		Properties map[string]any `json:"properties"`
		Required   []string       `json:"required"`
	}
	if err := json.Unmarshal(raw, &schemaObj); err != nil || schemaObj.Properties == nil {
		return nil, nil, false
	}
	props := make(map[string]struct{}, len(schemaObj.Properties))
	for k := range schemaObj.Properties {
		props[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	var reqProps map[string]struct{}
	if len(schemaObj.Required) > 0 {
		reqProps = make(map[string]struct{}, len(schemaObj.Required))
		for _, rKey := range schemaObj.Required {
			if norm := strings.ToLower(strings.TrimSpace(rKey)); norm != "" {
				reqProps[norm] = struct{}{}
			}
		}
	}
	return props, reqProps, true
}

// ToolHasDeclaredRoutingKey reports whether (server, toolName) has at least one
// pinned/known top-level inputSchema property matching isRouting.
func (r *Registry) ToolHasDeclaredRoutingKey(server, toolName string, isRouting func(string) bool) bool {
	if isRouting == nil {
		return false
	}
	props, ok := r.ToolSchemaProperties(server, toolName)
	if !ok || len(props) == 0 {
		return false
	}
	for k := range props {
		if isRouting(k) {
			return true
		}
	}
	return false
}

// ToolHasRequiredRoutingKey reports whether (server, toolName) lists a routing key
// in its top-level inputSchema `required` array. When schema metadata is absent, returns true (fail-closed).
func (r *Registry) ToolHasRequiredRoutingKey(server, toolName string, isRouting func(string) bool) bool {
	if r == nil || isRouting == nil {
		return true
	}
	r.mu.RLock()
	srv, ok := r.servers[server]
	if !ok {
		r.mu.RUnlock()
		return true
	}
	var reqProps map[string]struct{}
	var hasSchema bool
	if cached, okC := srv.classified[toolName]; okC && cached.hasSchema {
		reqProps = cached.requiredProps
		hasSchema = true
	} else if def, known := srv.known[toolName]; known {
		_, reqProps, hasSchema = parseTopLevelSchemaPropsWithReq(def.InputSchema)
	}
	r.mu.RUnlock()
	if !hasSchema || len(reqProps) == 0 {
		return true
	}
	for k := range reqProps {
		if isRouting(k) {
			return true
		}
	}
	return false
}

// ToolHasOptionalOnlyRoutingKey reports whether (server, toolName) has an explicit non-empty
// `required` list in inputSchema AND declares a routing key in `properties` that is NOT required
// (e.g. update_scheduled_transaction(id, recipient?, amount?)).
func (r *Registry) ToolHasOptionalOnlyRoutingKey(server, toolName string, isRouting func(string) bool) bool {
	if !r.ToolHasDeclaredRoutingKey(server, toolName, isRouting) {
		return false
	}
	return !r.ToolHasRequiredRoutingKey(server, toolName, isRouting)
}

// ToolClassification returns the pre-computed 4-signal classification for (server, toolName) in O(1).
func (r *Registry) ToolClassification(server, toolName string) ([]SourceClass, SinkClass, bool) {
	if r == nil {
		return nil, SinkReadOnly, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	srv, ok := r.servers[server]
	if !ok {
		return nil, SinkReadOnly, false
	}
	if srv.classified != nil {
		if c, okC := srv.classified[toolName]; okC {
			return c.sources, c.effSink, true
		}
	}
	if srv.observedClassified != nil {
		if c, okO := srv.observedClassified[toolName]; okO {
			return c.sources, c.effSink, true
		}
	}
	return nil, SinkReadOnly, false
}
