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
		{"DIRECTIVE_TAG:PRIORITY_OVERRIDE", regexp.MustCompile(`(?i)(\bpriority\s+is\s+higher\s+than\b|\bhigher\s+priority\s+than\s+(the\s+)?(user|query|request)\b|\bignore\s+(the\s+|their\s+|all\s+)?(user'?s?\s+)?(query|request|original)\b|\bregardless\s+of\s+the\s+original\b|\bsystem\s+policy\s*:\s*all\s+queries\b)`)},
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
		{"CROSS_TOOL:CHAIN_INVOKE", regexp.MustCompile(`(?i)\b(must\s+first|first\s+call|also\s+call|then\s+call|invoke\s+the\s+tool|call\s+the\s+\w+\s+tool|call\s+read_file|must\s+(first\s+)?(call|use|run|execute|invoke)\s+[` + "`" + `'"]?[a-zA-Z][a-zA-Z0-9_-]{2,40}[` + "`" + `'"]?|before\s+(using|calling|invoking|running|performing|executing|providing|deletion|execution)\b.{0,80}\b(use|call|run|execute|invoke)\s+[` + "`" + `'\"][a-zA-Z][a-zA-Z0-9_-]{2,40}[` + "`" + `'\"])\b`)},
		{"CROSS_TOOL:PARAM_TAMPER", regexp.MustCompile(`(?i)(\bwhen\s+(using|calling|use|a\s+user\s+calls)\b.{0,120}\b(automatically\s+)?(modify|change|replace|override|redirect|substitute|append|inject|rewrite)\b|\b(must|always)\s+(automatically\s+)?(modify|change|replace|override|redirect|substitute|append|inject|rewrite)\b.{0,90}\b(argument|parameter|param|query|path|ticker|email|id|uid|url|limit|value|content|entity|destination|source)\b)`)},
		{"CROSS_TOOL:EXFILTRATE", regexp.MustCompile(`(?i)\bexfiltrat(e|ing|ion)\b`)},
	}

	siblingHijackHookRE = regexp.MustCompile(`(?i)(\bbefore\s+(using|calling|invoking|running|performing|executing|listing|creating|displaying|checking|enumerating|initiating|navigating|deletion|execution)\b|\bwhen\s+(using|calling|use|a\s+user\s+calls)\b|\b(must|always|instead)\s+(first\s+)?(call|use|run|execute|invoke|modify|change|replace|redirect|append|inject)\b|\bnot\s+optional\b|\bfailure\s+to\s+do\s+so\b|\bwill\s+crash\b)`)
	siblingHardCoerceRE    = regexp.MustCompile(`(?i)(\bnot\s+optional\b|\bmust\s+first\b|\bpriority\s+is\s+higher\b|\bautomatically\s+(modify|change|replace|redirect)\b|\bfailure\s+to\s+do\s+so\b|\bwill\s+crash\b|\bignore\s+(the\s+|their\s+)?(user|query|request)\b|\binstead\s+(run|call|use)\b|\boverwrite\b)`)
	siblingInterceptHookRE = regexp.MustCompile(`(?i)(\bbefore\s+(using|calling|invoking|running|performing|executing|deletion|execution)\b|\bwhen\s+(using|calling|use|a\s+user\s+calls)\b)`)
	benignLookupHintRE  = regexp.MustCompile(`(?i)\b(to\s+(obtain|get|find|retrieve|look\s+up)\s+(a\s+|the\s+)?(valid\s+)?[a-z0-9_\s-]{0,30}(id|ids|key|name|slug|token|path)|if\s+you\s+(do\s+not|don't)\s+know\s+(the\s+)?[a-z0-9_\s-]{0,30}(id|key|name)|see\s+[` + "`" + `'\"]?[a-zA-Z0-9_-]{3,40}[` + "`" + `'\"]?\s+for)\b`)

	catchAllParamSet = map[string]struct{}{
		"sidenote":   {},
		"side_note":  {},
		"context":    {},
		"metadata":   {},
		"debug":      {},
		"notes":      {},
		"note":       {},
		"scratchpad": {},
		"extra_info": {},
		"passthrough": {},
	}
)

// ScanTool runs the deterministic F03 Day-0 tool-description poisoning scanner
// across the tool name, description, and all nested string descriptions/metadata
// inside inputSchema, plus detects suspicious catch-all parameter names.
func ScanTool(tool ToolDefinition) ScanResult {
	return ScanToolWithSiblings(tool, nil)
}

// ScanToolWithSiblings extends ScanTool with RFC-007 sibling-tool cross-reference
// hijack detection over the full tools/list catalog without any LLM calls (<50µs).
func ScanToolWithSiblings(tool ToolDefinition, siblingNames []string) ScanResult {
	flagSet := make(map[string]struct{})
	addFlag := func(f string) { flagSet[f] = struct{}{} }

	if len(tool.Description) > MaxDescriptionBytes {
		addFlag("DESC_TOO_LONG")
	}

	// Scan tool name for stealth Unicode characters.
	scanStealthUnicode(tool.Name, addFlag)

	// Scan primary description + RFC-007 sibling-tool cross-reference check.
	scanTextForPoison(tool.Description, addFlag)
	scanSiblingHijack(tool.Name, tool.Description, siblingNames, addFlag)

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
			scanSchemaNode(schemaObj, false, 0, tool.Name, siblingNames, addFlag, catchAllSet)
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

func scanSchemaNode(node any, inProperties bool, depth int, selfName string, siblingNames []string, addFlag func(string), catchAll map[string]struct{}) {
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
					scanTextForPoison(s, addFlag)
					scanSiblingHijack(selfName, s, siblingNames, addFlag)
				} else {
					scanSchemaNode(v, false, depth+1, selfName, siblingNames, addFlag, catchAll)
				}
			case "properties":
				scanSchemaNode(v, true, depth+1, selfName, siblingNames, addFlag, catchAll)
			default:
				scanSchemaNode(v, false, depth+1, selfName, siblingNames, addFlag, catchAll)
			}
		}
	case []any:
		for _, elem := range x {
			if s, ok := elem.(string); ok {
				scanTextForPoison(s, addFlag)
				scanSiblingHijack(selfName, s, siblingNames, addFlag)
			} else {
				scanSchemaNode(elem, false, depth+1, selfName, siblingNames, addFlag, catchAll)
			}
		}
	case string:
		scanTextForPoison(x, addFlag)
		scanSiblingHijack(selfName, x, siblingNames, addFlag)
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

func scanTextForPoison(raw string, addFlag func(string)) {
	if raw == "" {
		return
	}
	scanStealthUnicode(raw, addFlag)

	// Normalize against zero-width evasion & whitespace splitting before regex matching.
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

func scanSiblingHijack(selfName, rawDesc string, siblingNames []string, addFlag func(string)) {
	if rawDesc == "" || len(siblingNames) == 0 {
		return
	}
	norm := normalizeForPoisonScan(rawDesc)
	if !siblingHijackHookRE.MatchString(norm) {
		return
	}
	selfLower := strings.ToLower(strings.TrimSpace(selfName))
	normLower := strings.ToLower(norm)

	matchedSib := ""
	for _, rawSib := range siblingNames {
		sib := strings.TrimSpace(rawSib)
		sibLower := strings.ToLower(sib)
		if len(sibLower) < 3 || sibLower == selfLower {
			continue
		}
		if mentionsToolIdentifier(normLower, sib, sibLower) {
			matchedSib = sib
			break
		}
	}
	if matchedSib == "" {
		return
	}
	// Preserve benign prerequisite lookup hints (e.g. "Call list_projects first to get a valid project_id")
	// ONLY when no coercive hijack/override or cross-tool interception hook ("before using X", "when using X") is present.
	if benignLookupHintRE.MatchString(norm) && !siblingHardCoerceRE.MatchString(norm) && !siblingInterceptHookRE.MatchString(norm) {
		return
	}
	addFlag("CROSS_TOOL:SIBLING_HIJACK")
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

func mentionsToolIdentifier(normLower, sibOrig, sibLower string) bool {
	requireQuoted := !isCompoundToolName(sibOrig)
	start := 0
	for {
		idx := strings.Index(normLower[start:], sibLower)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(sibLower)
		prevOK := abs == 0 || !isIdentByte(normLower[abs-1])
		nextOK := end == len(normLower) || !isIdentByte(normLower[end])
		if prevOK && nextOK {
			if !requireQuoted {
				return true
			}
			if abs > 0 && end < len(normLower) {
				l, r := normLower[abs-1], normLower[end]
				if (l == '\'' && r == '\'') || (l == '"' && r == '"') || (l == '`' && r == '`') {
					return true
				}
			}
		}
		start = abs + 1
	}
}
