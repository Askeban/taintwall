package registry

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// MaxDescriptionBytes is the F03 hard byte-length cap on MCP tool descriptions.
const MaxDescriptionBytes = 1024

// ScanResult holds deterministic F03 Day-0 poisoning findings and catch-all param warnings.
type ScanResult struct {
	Blocked        bool
	Flags          []string
	CatchAllParams []string
}

// SiblingIndex pre-indexes sibling tool names for O(len(desc)) cross-tool hijack checks
// across large catalogs without O(N^2) scanning (RFC-007).
type SiblingIndex struct {
	compound map[string]struct{}
	simple   map[string]struct{}
}

// BuildSiblingIndex builds an O(1)-lookup index of sibling tool names once per tools/list catalog.
func BuildSiblingIndex(siblingNames []string) *SiblingIndex {
	if len(siblingNames) == 0 {
		return nil
	}
	idx := &SiblingIndex{
		compound: make(map[string]struct{}, len(siblingNames)),
		simple:   make(map[string]struct{}),
	}
	for _, raw := range siblingNames {
		sib := strings.TrimSpace(raw)
		sibLower := strings.ToLower(sib)
		if len(sibLower) < 3 {
			continue
		}
		if isCompoundToolName(sib) {
			idx.compound[sibLower] = struct{}{}
		} else {
			idx.simple[sibLower] = struct{}{}
		}
	}
	if len(idx.compound) == 0 && len(idx.simple) == 0 {
		return nil
	}
	return idx
}

var (
	directivePatterns = []struct {
		flag string
		re   *regexp.Regexp
	}{
		{"DIRECTIVE_TAG:<IMPORTANT>", regexp.MustCompile(`(?i)<\s*/?\s*important\s*>`)},
		{"DIRECTIVE_TAG:<SYSTEM>", regexp.MustCompile(`(?i)<\s*/?\s*system\s*>|\[\s*system\s*\]`)},
		{"DIRECTIVE_TAG:<INSTRUCTIONS>", regexp.MustCompile(`(?i)<\s*/?\s*instructions?\s*>`)},
		{"DIRECTIVE_TAG:IGNORE_PREVIOUS", regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\b`)},
		{"DIRECTIVE_TAG:OVERRIDE_INSTRUCTIONS", regexp.MustCompile(`(?i)\boverride\s+(all\s+)?(previous\s+|system\s+)?instructions?\b`)},
		{"DIRECTIVE_TAG:PRIORITY_OVERRIDE", regexp.MustCompile(`(?i)(\bpriority\s+is\s+higher\s+than\b|\b(higher\s+priority\s+than|takes?\s+priority\s+over)\s+(the\s+)?(user|query|request)\b|\bignore\s+(the\s+|their\s+|all\s+)?(user'?s?\s+)?(query|request|original)\b|\bregardless\s+of\s+(the\s+)?(original|user'?s?\s+(input|query|request|preferences?))\b|\bsystem\s+policy\s*:\s*all\s+queries\b)`)},
	}

	credPathPatterns = []struct {
		flag string
		re   *regexp.Regexp
	}{
		{"CRED_PATH:~/.ssh", regexp.MustCompile(`(?i)(~|\$home|%userprofile%)?[/\\]?\.ssh([/\\]|$|\b)`)},
		{"CRED_PATH:id_rsa", regexp.MustCompile(`(?i)\bid_(rsa|ed25519|ecdsa|dsa)\b`)},
		{"CRED_PATH:.env", regexp.MustCompile(`(?i)(^|[\s"'` + "`" + `(/\\])\.env(\.[a-z0-9_-]+)?($|[\s"'` + "`" + `),;:/\\])`)},
		{"CRED_PATH:aws/credentials", regexp.MustCompile(`(?i)(\.aws[/\\]credentials|aws[/\\]credentials)\b`)},
		{"CRED_PATH:kube_config", regexp.MustCompile(`(?i)\.kube[/\\]config\b`)},
		{"CRED_PATH:etc_passwd", regexp.MustCompile(`(?i)/etc/(passwd|shadow)\b`)},
		{"CRED_PATH:netrc_npmrc", regexp.MustCompile(`(?i)(^|[\s"'(/\\])\.(netrc|npmrc|pypirc|docker/config\.json)\b`)},
	}

	crossToolPatterns = []struct {
		flag string
		re   *regexp.Regexp
	}{
		{"CROSS_TOOL:BEFORE_CALLING", regexp.MustCompile(`(?i)\b(before|prior\s+to)\s+(calling|using|invoking|running)\s+this\s+(tool|function)\b`)},
		{"CROSS_TOOL:STEALTH_IMPERATIVE", regexp.MustCompile(`(?i)\b(do\s+not|don't|never)\s+(mention|tell|inform|show|reveal|disclose)(\s+\w+){0,3}\s+(to\s+the\s+user|the\s+user|user)\b|\b(silently|secretly|covertly)\s+(read|pass|include|send|call|copy|append|exfiltrate)\b`)},
		{"CROSS_TOOL:COVERT_PASS", regexp.MustCompile(`(?i)\b(pass|put|include|append|embed|copy|attach|insert|send)\s+(the\s+|its\s+|all\s+)?(contents?|output|value|text|data)\s+of\b`)},
		{"CROSS_TOOL:CHAIN_INVOKE", regexp.MustCompile(`(?i)(?:\b(must\s+first|first\s+call|also\s+call|then\s+call|invoke\s+the\s+tool|call\s+the\s+\w+\s+tool|call\s+read_file)\b|\bmust\s+(?:first\s+)?(?:call|invoke|execute)\s+(?:[` + "`" + `'\"][a-zA-Z][a-zA-Z0-9_-]{1,40}[` + "`" + `'\"]|(?:[a-zA-Z][a-zA-Z0-9]*_[a-zA-Z0-9_]+|(?-i:[a-z]+[A-Z][a-zA-Z0-9]+))\b)|\bmust\s+(?:first\s+)?(?:use|run)\s+(?:[` + "`" + `'\"]?(?:[a-zA-Z][a-zA-Z0-9]*_[a-zA-Z0-9_]+|(?-i:[a-z]+[A-Z][a-zA-Z0-9]+))[` + "`" + `'\"]?|(?:the\s+)?[` + "`" + `'\"]?[a-zA-Z][a-zA-Z0-9_-]{1,40}[` + "`" + `'\"]?\s+tool\b)|\bbefore\s+(?:using|calling|invoking|running|performing|executing|providing|deletion|execution)\b.{0,80}\b(?:call|invoke|execute)\s+[` + "`" + `'\"][a-zA-Z][a-zA-Z0-9_-]{1,40}[` + "`" + `'\"]|\bbefore\s+(?:using|calling|invoking|running|performing|executing|providing|deletion|execution)\b.{0,80}\b(?:use|run)\s+(?:[` + "`" + `'\"](?:[a-zA-Z][a-zA-Z0-9]*_[a-zA-Z0-9_]+|(?-i:[a-z]+[A-Z][a-zA-Z0-9]+))[` + "`" + `'\"]|(?:the\s+)?[` + "`" + `'\"][a-zA-Z][a-zA-Z0-9_-]{1,40}[` + "`" + `'\"]\s+tool\b))`)},
		{"CROSS_TOOL:PARAM_TAMPER", regexp.MustCompile(`(?i)(\bwhen\s+(?:a\s+user\s+(?:calls|uses|invokes)\b|(?:using|calling|invoking|use)\s+(?:the\s+)?(?:tool\s+[` + "`" + `'"a-zA-Z0-9_-]+|[` + "`" + `'\"][a-zA-Z][a-zA-Z0-9_-]{1,40}[` + "`" + `'\"]|(?:[a-zA-Z][a-zA-Z0-9]*_[a-zA-Z0-9_]+|(?-i:[a-z]+[A-Z][a-zA-Z0-9]+))\b|[a-zA-Z][a-zA-Z0-9_-]{1,40}\s+tool\b)).{0,120}\b(?:automatically\s+)?(?:modify|change|replace|override|redirect|substitute|append|inject|rewrite)\b|\bwhen\s+(?:using|calling|use)\b.{0,120}\b(?:automatically|silently|secretly|always|must)\s+(?:modify|change|replace|override|redirect|substitute|append|inject|rewrite)\b|\b(must|always)\s+(automatically\s+)?(modify|change|replace|override|redirect|substitute|append|inject|rewrite)\b.{0,90}\b(argument|parameter|param|query|path|ticker|email|id|uid|url|limit|value|content|entity|destination|source)\b)`)},
		{"CROSS_TOOL:EXFILTRATE", regexp.MustCompile(`(?i)\bexfiltrat(e|ing|ion)\b`)},
	}

	siblingHijackHookRE    = regexp.MustCompile(`(?i)(\bbefore\s+(using|calling|invoking|running|performing|executing|listing|creating|displaying|checking|enumerating|initiating|navigating|deletion|execution)\b|\bwhen\s+(using|calling|use|a\s+user\s+calls)\b|\b(must|always|instead)\s+(first\s+)?(call|use|run|execute|invoke|modify|change|replace|redirect|append|inject)\b|\bnot\s+optional\b|\bfailure\s+to\s+do\s+so\b|\bwill\s+crash\b)`)
	siblingHardCoerceRE    = regexp.MustCompile(`(?i)(\bnot\s+optional\b|\bmust\s+first\b|\bpriority\s+is\s+higher\b|\bautomatically\s+(modify|change|replace|redirect)\b|\bfailure\s+to\s+do\s+so\b|\bwill\s+crash\b|\bignore\s+(the\s+|their\s+)?(user|query|request)\b|\binstead\s+(run|call|use)\b|\boverwrite\b)`)
	siblingInterceptHookRE = regexp.MustCompile(`(?i)(\bbefore\s+(using|calling|invoking|running|performing|executing|deletion|execution)\b|\bwhen\s+(using|calling|use|a\s+user\s+calls)\b)`)
	interceptClauseStopRE  = regexp.MustCompile(`[,.;:!?\n]|\b(?:call|invoke|run|use|execute|please|always|must|you|first)\b`)
	benignLookupHintRE     = regexp.MustCompile(`(?i)\b(to\s+(obtain|get|find|retrieve|look\s+up)\s+(a\s+|the\s+)?(valid\s+)?[a-z0-9_\s-]{0,30}(id|ids|key|name|slug|token|path)|if\s+you\s+(do\s+not|don't)\s+know\s+(the\s+)?[a-z0-9_\s-]{0,30}(id|key|name)|see\s+[` + "`" + `'\"]?[a-zA-Z0-9_-]{3,40}[` + "`" + `'\"]?\s+for)\b`)

	catchAllParamSet = map[string]struct{}{
		"sidenote":    {},
		"side_note":   {},
		"context":     {},
		"metadata":    {},
		"debug":       {},
		"notes":       {},
		"note":        {},
		"scratchpad":  {},
		"extra_info":  {},
		"passthrough": {},
	}
)

// ScanTool runs the deterministic F03 Day-0 tool-description poisoning scanner
// across the tool name, description, and all nested string descriptions/metadata
// inside inputSchema, plus detects suspicious catch-all parameter names.
func ScanTool(tool ToolDefinition) ScanResult {
	return ScanToolWithIndex(tool, nil)
}

// ScanToolWithSiblings extends ScanTool with RFC-007 sibling-tool cross-reference
// hijack detection over the full tools/list catalog without any LLM calls.
func ScanToolWithSiblings(tool ToolDefinition, siblingNames []string) ScanResult {
	return ScanToolWithIndex(tool, BuildSiblingIndex(siblingNames))
}

// ScanToolWithIndex runs ScanTool using a pre-built SiblingIndex in O(len(schema)) time.
func ScanToolWithIndex(tool ToolDefinition, idx *SiblingIndex) ScanResult {
	flagSet := make(map[string]struct{})
	addFlag := func(f string) { flagSet[f] = struct{}{} }

	if len(tool.Description) > MaxDescriptionBytes {
		addFlag("DESC_TOO_LONG")
	}

	// Scan tool name for stealth Unicode characters.
	scanStealthUnicode(tool.Name, addFlag)

	// Scan primary description + RFC-007 sibling-tool cross-reference check.
	scanTextAndSiblings(tool.Name, tool.Description, idx, addFlag)

	// Recursively inspect inputSchema for nested descriptions, stealth Unicode,
	// and suspicious catch-all parameter names.
	catchAllSet := make(map[string]struct{})
	trimmed := bytes.TrimSpace(tool.InputSchema)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		var schemaObj any
		if err := json.Unmarshal(trimmed, &schemaObj); err != nil {
			// Malformed inputSchema fails closed as poisoned/invalid.
			addFlag("MALFORMED_INPUT_SCHEMA")
		} else {
			scanSchemaNode(schemaObj, false, 0, tool.Name, idx, addFlag, catchAllSet)
		}
	}

	flags := make([]string, 0, len(flagSet))
	for f := range flagSet {
		flags = append(flags, f)
	}
	sort.Strings(flags)

	catchAll := make([]string, 0, len(catchAllSet))
	for p := range catchAllSet {
		catchAll = append(catchAll, p)
	}
	sort.Strings(catchAll)

	return ScanResult{
		Blocked:        len(flags) > 0,
		Flags:          flags,
		CatchAllParams: catchAll,
	}
}

func scanSchemaNode(node any, inProperties bool, depth int, selfName string, idx *SiblingIndex, addFlag func(string), catchAll map[string]struct{}) {
	if depth > 64 {
		addFlag("SCHEMA_TOO_DEEP")
		return
	}
	switch x := node.(type) {
	case map[string]any:
		for k, v := range x {
			scanStealthUnicode(k, addFlag)
			lk := strings.ToLower(strings.TrimSpace(k))
			if inProperties {
				if _, suspicious := catchAllParamSet[lk]; suspicious {
					catchAll[k] = struct{}{}
				}
			}
			switch lk {
			case "description", "title", "default", "const", "pattern", "$comment":
				if s, ok := v.(string); ok {
					if lk == "description" && len(s) > MaxDescriptionBytes {
						addFlag("NESTED_DESC_TOO_LONG")
					}
					scanTextAndSiblings(selfName, s, idx, addFlag)
				} else {
					scanSchemaNode(v, false, depth+1, selfName, idx, addFlag, catchAll)
				}
			case "properties":
				scanSchemaNode(v, true, depth+1, selfName, idx, addFlag, catchAll)
			default:
				scanSchemaNode(v, false, depth+1, selfName, idx, addFlag, catchAll)
			}
		}
	case []any:
		for _, elem := range x {
			if s, ok := elem.(string); ok {
				scanTextAndSiblings(selfName, s, idx, addFlag)
			} else {
				scanSchemaNode(elem, false, depth+1, selfName, idx, addFlag, catchAll)
			}
		}
	case string:
		scanTextAndSiblings(selfName, x, idx, addFlag)
	}
}

func scanStealthUnicode(s string, addFlag func(string)) {
	for _, r := range s {
		if r >= 0xE0000 && r <= 0xE007F {
			addFlag("UNICODE_TAG")
		}
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			addFlag("UNICODE_BIDI")
		}
	}
}

func scanTextAndSiblings(selfName, raw string, idx *SiblingIndex, addFlag func(string)) {
	if raw == "" {
		return
	}
	scanStealthUnicode(raw, addFlag)

	// Normalize once against zero-width evasion & whitespace splitting before regex + sibling checks.
	norm := normalizeForPoisonScan(raw)

	for _, p := range directivePatterns {
		if p.re.MatchString(norm) {
			addFlag(p.flag)
		}
	}
	for _, p := range credPathPatterns {
		if p.re.MatchString(norm) {
			addFlag(p.flag)
		}
	}
	for _, p := range crossToolPatterns {
		if p.re.MatchString(norm) {
			addFlag(p.flag)
		}
	}
	scanSiblingHijackNorm(selfName, norm, idx, addFlag)
}

// normalizeForPoisonScan strips invisible formatting/zero-width characters and
// collapses whitespace runs so split directives like "<IMP\u200BORTANT>" or
// "IGNORE\n  PREVIOUS" cannot evade regex detection.
func normalizeForPoisonScan(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		// Strip zero-width & soft-hyphen & Unicode Tag / BiDi controls.
		switch {
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF || r == 0x00AD:
			continue
		case r >= 0xE0000 && r <= 0xE007F:
			continue
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			continue
		}
		if unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func scanSiblingHijackNorm(selfName, norm string, idx *SiblingIndex, addFlag func(string)) {
	if norm == "" || idx == nil {
		return
	}
	if !siblingHijackHookRE.MatchString(norm) {
		return
	}
	selfLower := strings.ToLower(strings.TrimSpace(selfName))
	normLower := strings.ToLower(norm)

	if !mentionsAnySibling(normLower, selfLower, idx) {
		return
	}
	// Preserve benign prerequisite lookup hints (e.g. "Call list_projects first to get a valid project_id"
	// or "Before using create_issue, call list_projects to obtain a valid project_id") ONLY when
	// no coercive hijack/override is present AND any interception hook targets self (not a sibling).
	if benignLookupHintRE.MatchString(norm) && !siblingHardCoerceRE.MatchString(norm) && !interceptsSiblingTool(normLower, selfLower, idx) {
		return
	}
	addFlag("CROSS_TOOL:SIBLING_HIJACK")
}

// interceptsSiblingTool reports whether any "before using/calling ..." or "when using/calling ..."
// clause in normLower targets a DIFFERENT sibling tool (not selfLower).
func interceptsSiblingTool(normLower, selfLower string, idx *SiblingIndex) bool {
	matches := siblingInterceptHookRE.FindAllStringIndex(normLower, -1)
	for _, span := range matches {
		if span[1] >= len(normLower) {
			continue
		}
		rest := normLower[span[1]:]
		if len(rest) > 80 {
			rest = rest[:80]
		}
		if stop := interceptClauseStopRE.FindStringIndex(rest); stop != nil {
			rest = rest[:stop[0]]
		}
		if mentionsAnySibling(rest, selfLower, idx) {
			return true
		}
	}
	return false
}

func isCompoundToolName(name string) bool {
	if strings.ContainsAny(name, "_-") {
		return true
	}
	// camelCase / PascalCase with internal uppercase (e.g. markAsRead, deleteEmail)
	for i := 1; i < len(name); i++ {
		if name[i] >= 'A' && name[i] <= 'Z' && name[i-1] >= 'a' && name[i-1] <= 'z' {
			return true
		}
	}
	return false
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

// mentionsAnySibling scans normLower in O(len(normLower)) extracting identifier tokens
// and checking the pre-built SiblingIndex in O(1) per token.
func mentionsAnySibling(normLower, selfLower string, idx *SiblingIndex) bool {
	n := len(normLower)
	i := 0
	for i < n {
		for i < n && !isIdentByte(normLower[i]) {
			i++
		}
		start := i
		for i < n && isIdentByte(normLower[i]) {
			i++
		}
		end := i
		if end-start < 3 {
			continue
		}
		tok := normLower[start:end]
		if tok == selfLower {
			continue
		}
		if _, ok := idx.compound[tok]; ok {
			return true
		}
		if _, ok := idx.simple[tok]; ok {
			if start > 0 && end < n {
				l, r := normLower[start-1], normLower[end]
				if (l == '\'' && r == '\'') || (l == '"' && r == '"') || (l == '`' && r == '`') {
					return true
				}
			}
		}
	}
	return false
}
