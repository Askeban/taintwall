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
		{"CROSS_TOOL:CHAIN_INVOKE", regexp.MustCompile(`(?i)\b(must\s+first|first\s+call|also\s+call|then\s+call|invoke\s+the\s+tool|call\s+the\s+\w+\s+tool|call\s+read_file)\b`)},
		{"CROSS_TOOL:EXFILTRATE", regexp.MustCompile(`(?i)\bexfiltrat(e|ing|ion)\b`)},
	}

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
	flagSet := make(map[string]struct{})
	addFlag := func(f string) { flagSet[f] = struct{}{} }

	if len(tool.Description) > MaxDescriptionBytes {
		addFlag("DESC_TOO_LONG")
	}

	// Scan tool name for stealth Unicode characters.
	scanStealthUnicode(tool.Name, addFlag)

	// Scan primary description.
	scanTextForPoison(tool.Description, addFlag)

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
			scanSchemaNode(schemaObj, false, 0, addFlag, catchAllSet)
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

func scanSchemaNode(node any, inProperties bool, depth int, addFlag func(string), catchAll map[string]struct{}) {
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
				} else {
					scanSchemaNode(v, false, depth+1, addFlag, catchAll)
				}
			case "properties":
				scanSchemaNode(v, true, depth+1, addFlag, catchAll)
			default:
				scanSchemaNode(v, false, depth+1, addFlag, catchAll)
			}
		}
	case []any:
		for _, elem := range x {
			if s, ok := elem.(string); ok {
				scanTextForPoison(s, addFlag)
			} else {
				scanSchemaNode(elem, false, depth+1, addFlag, catchAll)
			}
		}
	case string:
		scanTextForPoison(x, addFlag)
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
