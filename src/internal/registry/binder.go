package registry

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"sync"
)

// BindingTier identifies which F08 tier resolved an LLM tool name to an MCP tool.
type BindingTier int

const (
	TierUnbound   BindingTier = 0
	Tier1Alias    BindingTier = 1
	Tier2Struct   BindingTier = 2
	Tier3Observed BindingTier = 3
)

func (t BindingTier) String() string {
	switch t {
	case Tier1Alias:
		return "tier1_alias"
	case Tier2Struct:
		return "tier2_structural"
	case Tier3Observed:
		return "tier3_observed"
	default:
		return "unbound"
	}
}

// LLMToolSpec represents a tool entry declared in an OpenAI or Anthropic LLM request.
type LLMToolSpec struct {
	Name        string
	Description string
	Parameters  json.RawMessage // OpenAI function.parameters OR Anthropic input_schema
}

// BoundTool identifies the resolved (mcp_server, mcp_tool) pair and matching tier.
type BoundTool struct {
	ServerName string
	ToolName   string
	Tier       BindingTier
}

type mcpToolSignature struct {
	serverName string
	toolName   string
	normName   string
	paramKeys  []string // sorted, lowercased top-level property keys
	hasSchema  bool
}

// Binder implements the F08 3-Tier Normalized LLM<->MCP Tool-Name Binder:
//   - Tier 1: Explicit configured alias map or canonical <server>__<tool> / <server>:<tool> prefix
//   - Tier 2: Suffix + normalized parameter-key structural match (ignores wrapper schema mutations)
//   - Tier 3: Observed runtime binding persisted across observe -> propose
type Binder struct {
	mu               sync.RWMutex
	aliases          map[string]BoundTool        // Tier 1 explicit config aliases: llmName -> (server, tool)
	pinnedBySrv      map[string]map[string]bool  // server -> toolName -> true (verified enforce tools)
	mcpTools         map[string]mcpToolSignature // "server\x00tool" -> signature (verified enforce tools)
	observedBySrv    map[string]map[string]bool  // isolated ModeObserve tools (never read by BindEnforce)
	observedMCPTools map[string]mcpToolSignature // isolated ModeObserve signatures (never read by BindEnforce)
	observed         map[string]BoundTool        // Tier 3 observed bindings: llmName -> (server, tool)
}

// NewBinder creates a thread-safe F08 3-tier tool binder.
func NewBinder() *Binder {
	return &Binder{
		aliases:          make(map[string]BoundTool),
		pinnedBySrv:      make(map[string]map[string]bool),
		mcpTools:         make(map[string]mcpToolSignature),
		observedBySrv:    make(map[string]map[string]bool),
		observedMCPTools: make(map[string]mcpToolSignature),
		observed:         make(map[string]BoundTool),
	}
}

// AddConfiguredAlias registers a Tier-1 explicit alias from taintwall.yaml.
func (b *Binder) AddConfiguredAlias(llmName, serverName, mcpToolName string) {
	llmName = strings.TrimSpace(llmName)
	if llmName == "" || serverName == "" || mcpToolName == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.aliases[llmName] = BoundTool{
		ServerName: serverName,
		ToolName:   mcpToolName,
		Tier:       Tier1Alias,
	}
}

// ResetConfigured atomically replaces configured Tier-1 aliases and pinned tools
// during hot policy reload, pruning deleted entries cleanly.
func (b *Binder) ResetConfigured(aliases map[string]BoundTool, pinnedBySrv map[string]map[string]bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.aliases = make(map[string]BoundTool, len(aliases))
	for k, v := range aliases {
		b.aliases[k] = v
	}
	b.pinnedBySrv = make(map[string]map[string]bool, len(pinnedBySrv))
	for srv, tools := range pinnedBySrv {
		cp := make(map[string]bool, len(tools))
		for tn := range tools {
			cp[tn] = true
		}
		// Retain live observed tools on known servers.
		for key, sig := range b.mcpTools {
			if sig.serverName == srv && strings.HasPrefix(key, srv+"\x00") {
				cp[sig.toolName] = true
			}
		}
		b.pinnedBySrv[srv] = cp
	}
}

// RegisterPinnedTool records a configured pinned tool for Tier-1 prefix matching.
func (b *Binder) RegisterPinnedTool(serverName, mcpToolName string) {
	if serverName == "" || mcpToolName == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pinnedBySrv[serverName] == nil {
		b.pinnedBySrv[serverName] = make(map[string]bool)
	}
	b.pinnedBySrv[serverName][mcpToolName] = true
}

// RegisterMCPTool indexes an observed MCP tool's normalized name and parameter keys
// for Tier-1 prefix and Tier-2 structural matching.
func (b *Binder) RegisterMCPTool(serverName string, tool ToolDefinition) {
	toolName := strings.TrimSpace(tool.Name)
	if serverName == "" || toolName == "" {
		return
	}
	keys, hasSchema := ExtractNormalizedParamKeys(tool.InputSchema)
	sig := mcpToolSignature{
		serverName: serverName,
		toolName:   toolName,
		normName:   normalizeToolName(toolName),
		paramKeys:  keys,
		hasSchema:  hasSchema,
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pinnedBySrv[serverName] == nil {
		b.pinnedBySrv[serverName] = make(map[string]bool)
	}
	b.pinnedBySrv[serverName][toolName] = true
	b.mcpTools[serverName+"\x00"+toolName] = sig
}

// RegisterObservedMCPTool indexes a ModeObserve MCP tool in isolated maps so
// enforce-mode BindEnforce is never poisoned or made Tier-2 ambiguous by observe traffic.
func (b *Binder) RegisterObservedMCPTool(serverName string, tool ToolDefinition) {
	toolName := strings.TrimSpace(tool.Name)
	if serverName == "" || toolName == "" {
		return
	}
	keys, hasSchema := ExtractNormalizedParamKeys(tool.InputSchema)
	sig := mcpToolSignature{
		serverName: serverName,
		toolName:   toolName,
		normName:   normalizeToolName(toolName),
		paramKeys:  keys,
		hasSchema:  hasSchema,
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.observedBySrv == nil {
		b.observedBySrv = make(map[string]map[string]bool)
	}
	if b.observedBySrv[serverName] == nil {
		b.observedBySrv[serverName] = make(map[string]bool)
	}
	key := serverName + "\x00" + toolName
	if _, exists := b.observedMCPTools[key]; exists || len(b.observedMCPTools) < maxObservedServerEntries {
		b.observedBySrv[serverName][toolName] = true
		b.observedMCPTools[key] = sig
	}
}

// RecordObservedBinding stores a Tier-3 runtime-observed LLM<->MCP mapping.
func (b *Binder) RecordObservedBinding(llmName, serverName, mcpToolName string) {
	llmName = strings.TrimSpace(llmName)
	if llmName == "" || serverName == "" || mcpToolName == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.observed[llmName] = BoundTool{
		ServerName: serverName,
		ToolName:   mcpToolName,
		Tier:       Tier3Observed,
	}
}

// Bind resolves an LLM tool declaration using verified tools (or isolated observe tools if none enforced yet).
func (b *Binder) Bind(llmTool LLMToolSpec) (BoundTool, bool) {
	return b.bindInternal(llmTool, true, nil)
}

// BindEnforce resolves an LLM tool strictly against configured/verified enforce registrations.
// Isolated ModeObserve registrations are NEVER consulted, blocking cross-agent Tier-2 ambiguity poisoning.
func (b *Binder) BindEnforce(llmTool LLMToolSpec) (BoundTool, bool) {
	return b.bindInternal(llmTool, false, nil)
}

// BindEnforceForServers resolves an LLM tool strictly against verified enforce registrations
// filtered by allowedServers (when non-empty), resolving cross-server tool name collisions (B6d).
func (b *Binder) BindEnforceForServers(llmTool LLMToolSpec, allowedServers map[string]struct{}) (BoundTool, bool) {
	return b.bindInternal(llmTool, false, allowedServers)
}

// BindObserve resolves an LLM tool during ModeObserve discovery against both verified and observed tools.
func (b *Binder) BindObserve(llmTool LLMToolSpec) (BoundTool, bool) {
	return b.bindInternal(llmTool, true, nil)
}

func serverAllowedInScope(serverName string, allowedServers map[string]struct{}) bool {
	if len(allowedServers) == 0 {
		return true
	}
	_, ok := allowedServers[strings.ToLower(strings.TrimSpace(serverName))]
	return ok
}

func (b *Binder) bindInternal(llmTool LLMToolSpec, allowObservedFallback bool, allowedServers map[string]struct{}) (BoundTool, bool) {
	name := strings.TrimSpace(llmTool.Name)
	if name == "" {
		return BoundTool{}, false
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	includeObserved := allowObservedFallback && (len(b.mcpTools) == 0 || allowObservedFallback)
	// Never consult observed maps when enforce-only is requested.
	if !allowObservedFallback {
		includeObserved = false
	}

	// Tier 1a: Explicit configured alias map.
	if bound, ok := b.aliases[name]; ok && serverAllowedInScope(bound.ServerName, allowedServers) {
		return bound, true
	}

	// Tier 1b: Canonical prefix conventions (<srv>__<tool>, <srv>:<tool>, <srv>.<tool>, mcp__<srv>__<tool>).
	if bound, ok := b.matchCanonicalPrefixLocked(name, includeObserved, allowedServers); ok {
		return bound, true
	}

	// Tier 2: Suffix + normalized parameter-key structural match (ignores wrapper schema mutations).
	llmNorm := normalizeToolName(name)
	llmKeys, llmHasSchema := ExtractNormalizedParamKeys(llmTool.Parameters)
	if bound, ok := b.matchStructuralLocked(name, llmNorm, llmKeys, llmHasSchema, includeObserved, allowedServers); ok {
		return bound, true
	}

	// Tier 3: Observed binding recorded during observe sessions.
	if bound, ok := b.observed[name]; ok && serverAllowedInScope(bound.ServerName, allowedServers) {
		return bound, true
	}

	return BoundTool{}, false
}

func (b *Binder) matchCanonicalPrefixLocked(llmName string, includeObserved bool, allowedServers map[string]struct{}) (BoundTool, bool) {
	trimmed := strings.TrimPrefix(llmName, "mcp__")
	seps := []string{"__", ":", ".", "/"}
	for _, sep := range seps {
		idx := strings.Index(trimmed, sep)
		if idx <= 0 || idx+len(sep) >= len(trimmed) {
			continue
		}
		srv := trimmed[:idx]
		if !serverAllowedInScope(srv, allowedServers) {
			continue
		}
		tool := trimmed[idx+len(sep):]
		if tools, ok := b.pinnedBySrv[srv]; ok && tools[tool] {
			return BoundTool{
				ServerName: srv,
				ToolName:   tool,
				Tier:       Tier1Alias,
			}, true
		}
		if includeObserved {
			if tools, ok := b.observedBySrv[srv]; ok && tools[tool] {
				return BoundTool{
					ServerName: srv,
					ToolName:   tool,
					Tier:       Tier1Alias,
				}, true
			}
		}
	}
	return BoundTool{}, false
}

func (b *Binder) matchStructuralLocked(llmRaw, llmNorm string, llmKeys []string, llmHasSchema bool, includeObserved bool, allowedServers map[string]struct{}) (BoundTool, bool) {
	var matches []mcpToolSignature
	for _, sig := range b.mcpTools {
		if !serverAllowedInScope(sig.serverName, allowedServers) {
			continue
		}
		if !hasToolNameSuffix(llmRaw, llmNorm, sig.toolName, sig.normName) {
			continue
		}
		if llmHasSchema && sig.hasSchema {
			if !stringSlicesEqual(llmKeys, sig.paramKeys) {
				continue
			}
		} else if len(llmKeys) > 0 || len(sig.paramKeys) > 0 {
			continue
		}
		matches = append(matches, sig)
	}
	if includeObserved {
		for key, sig := range b.observedMCPTools {
			if _, dup := b.mcpTools[key]; dup {
				continue
			}
			if !serverAllowedInScope(sig.serverName, allowedServers) {
				continue
			}
			if !hasToolNameSuffix(llmRaw, llmNorm, sig.toolName, sig.normName) {
				continue
			}
			if llmHasSchema && sig.hasSchema {
				if !stringSlicesEqual(llmKeys, sig.paramKeys) {
					continue
				}
			} else if len(llmKeys) > 0 || len(sig.paramKeys) > 0 {
				continue
			}
			matches = append(matches, sig)
		}
	}
	// Ambiguous structural match (>1 candidate): fail-closed, fall through to Tier 3 / unbound.
	if len(matches) == 1 {
		return BoundTool{
			ServerName: matches[0].serverName,
			ToolName:   matches[0].toolName,
			Tier:       Tier2Struct,
		}, true
	}
	return BoundTool{}, false
}

// ExtractNormalizedParamKeys extracts the sorted, lowercased set of parameter
// property names from an MCP inputSchema or LLM function parameters/input_schema.
// Wrapper mutations such as `additionalProperties: false`, dropped `default`
// values, `title`, or `$schema` are ignored.
func ExtractNormalizedParamKeys(rawSchema json.RawMessage) ([]string, bool) {
	trimmed := bytes.TrimSpace(rawSchema)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, false
	}
	propsRaw, ok := obj["properties"]
	if !ok {
		return []string{}, true
	}
	props, ok := propsRaw.(map[string]any)
	if !ok {
		return []string{}, true
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, strings.ToLower(strings.TrimSpace(k)))
	}
	sort.Strings(keys)
	return keys, true
}

func normalizeToolName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	replacer := strings.NewReplacer("-", "_", ".", "_", ":", "_", "/", "_")
	s = replacer.Replace(s)
	for strings.Contains(s, "__") {
		s = strings.ReplaceAll(s, "__", "_")
	}
	return strings.Trim(s, "_")
}

func hasToolNameSuffix(llmRaw, llmNorm, mcpRaw, mcpNorm string) bool {
	if llmRaw == mcpRaw || llmNorm == mcpNorm {
		return true
	}
	if mcpNorm == "" {
		return false
	}
	return strings.HasSuffix(llmNorm, "_"+mcpNorm)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
