package dlp

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
)

// GitleaksImportReport summarizes rules translated from a Gitleaks TOML file
// into Taintwall Tier-1 RE2 custom rules (Locked Decision #4: zero Gitleaks library dep).
type GitleaksImportReport struct {
	Imported []config.DLPCustomRuleConfig
	Skipped  []GitleaksSkippedRule
	Warnings []string
}

type GitleaksSkippedRule struct {
	ID     string
	Reason string
}

var (
	pcreLookaroundRE = regexp.MustCompile(`\(\?[=!<]`)
	pcreBackrefRE    = regexp.MustCompile(`\\[1-9]`)
)

// TranslateGitleaksTOML parses `[[rules]]` blocks from a Gitleaks TOML config into
// validated Go RE2 `DLPCustomRuleConfig` entries. Uses a spec-safe state-machine TOML
// scanner supporting multi-line `'''`/`"""` strings, multi-line `[...]` keyword arrays,
// inline comments, and nested `[rules.allowlist]` isolation with zero external dependencies.
func TranslateGitleaksTOML(tomlData []byte) GitleaksImportReport {
	type rawRule struct {
		id       string
		regex    string
		keywords []string
	}
	var parsed []rawRule
	var cur *rawRule

	s := string(tomlData)
	pos := 0
	n := len(s)

	skipWSAndComments := func() {
		for pos < n {
			c := s[pos]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				pos++
				continue
			}
			if c == '#' {
				for pos < n && s[pos] != '\n' {
					pos++
				}
				continue
			}
			break
		}
	}

	skipHorizontalWS := func() {
		for pos < n && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
	}

	skipToEOL := func() {
		for pos < n && s[pos] != '\n' {
			pos++
		}
		if pos < n && s[pos] == '\n' {
			pos++
		}
	}

	parseTOMLString := func() (string, bool) {
		if pos >= n {
			return "", false
		}
		// Multi-line literal string '''...'''
		if strings.HasPrefix(s[pos:], "'''") {
			pos += 3
			// TOML spec: trim immediate newline right after opening delimiter.
			if pos < n && s[pos] == '\r' {
				pos++
			}
			if pos < n && s[pos] == '\n' {
				pos++
			}
			end := strings.Index(s[pos:], "'''")
			if end < 0 {
				pos = n
				return "", false
			}
			val := s[pos : pos+end]
			pos += end + 3
			return val, true
		}
		// Multi-line basic string """..."""
		if strings.HasPrefix(s[pos:], `"""`) {
			pos += 3
			if pos < n && s[pos] == '\r' {
				pos++
			}
			if pos < n && s[pos] == '\n' {
				pos++
			}
			var b strings.Builder
			for pos < n {
				if strings.HasPrefix(s[pos:], `"""`) {
					pos += 3
					return b.String(), true
				}
				if s[pos] == '\\' && pos+1 < n {
					pos++
					ch := decodeTOMLEscape(s, &pos)
					b.WriteString(ch)
					continue
				}
				b.WriteByte(s[pos])
				pos++
			}
			return "", false
		}
		// Single-line literal string '...'
		if s[pos] == '\'' {
			pos++
			start := pos
			for pos < n && s[pos] != '\'' && s[pos] != '\n' {
				pos++
			}
			if pos >= n || s[pos] != '\'' {
				return "", false
			}
			val := s[start:pos]
			pos++
			return val, true
		}
		// Single-line basic string "..."
		if s[pos] == '"' {
			pos++
			var b strings.Builder
			for pos < n && s[pos] != '\n' {
				if s[pos] == '"' {
					pos++
					return b.String(), true
				}
				if s[pos] == '\\' && pos+1 < n {
					pos++
					b.WriteString(decodeTOMLEscape(s, &pos))
					continue
				}
				b.WriteByte(s[pos])
				pos++
			}
			return "", false
		}
		return "", false
	}

	parseTOMLArray := func() []string {
		if pos >= n || s[pos] != '[' {
			return nil
		}
		pos++ // consume '['
		var out []string
		for pos < n {
			skipWSAndComments()
			if pos >= n {
				break
			}
			if s[pos] == ']' {
				pos++
				break
			}
			if s[pos] == ',' {
				pos++
				continue
			}
			val, ok := parseTOMLString()
			if ok {
				if val != "" {
					out = append(out, val)
				}
			} else {
				// Skip non-string token until comma or ']'
				for pos < n && s[pos] != ',' && s[pos] != ']' && s[pos] != '\n' {
					pos++
				}
			}
		}
		return out
	}

	skipValue := func() {
		skipHorizontalWS()
		if pos >= n {
			return
		}
		if strings.HasPrefix(s[pos:], "'''") || strings.HasPrefix(s[pos:], `"""`) || s[pos] == '\'' || s[pos] == '"' {
			_, _ = parseTOMLString()
			skipToEOL()
			return
		}
		if s[pos] == '[' {
			_ = parseTOMLArray()
			skipToEOL()
			return
		}
		skipToEOL()
	}

	for pos < n {
		skipWSAndComments()
		if pos >= n {
			break
		}
		// Table header: [[...]] or [...]
		if s[pos] == '[' {
			lineEnd := strings.IndexByte(s[pos:], '\n')
			var headerLine string
			if lineEnd < 0 {
				headerLine = s[pos:]
				pos = n
			} else {
				headerLine = s[pos : pos+lineEnd]
				pos += lineEnd + 1
			}
			if hash := strings.IndexByte(headerLine, '#'); hash >= 0 {
				headerLine = headerLine[:hash]
			}
			headerLine = strings.TrimSpace(headerLine)
			if headerLine == "[[rules]]" {
				if cur != nil {
					parsed = append(parsed, *cur)
				}
				cur = &rawRule{}
			} else {
				// Nested table like [rules.allowlist] or [[rules.allowlists]] -> finalize current rule header capture
				if cur != nil {
					parsed = append(parsed, *cur)
					cur = nil
				}
			}
			continue
		}

		// Parse key = value
		keyStart := pos
		for pos < n && s[pos] != '=' && s[pos] != '\n' {
			pos++
		}
		if pos >= n || s[pos] != '=' {
			skipToEOL()
			continue
		}
		key := strings.TrimSpace(s[keyStart:pos])
		pos++ // consume '='
		skipHorizontalWS()

		if cur == nil {
			skipValue()
			continue
		}

		switch key {
		case "id":
			if val, ok := parseTOMLString(); ok {
				cur.id = val
			}
			skipToEOL()
		case "regex":
			if val, ok := parseTOMLString(); ok {
				cur.regex = val
			}
			skipToEOL()
		case "keywords":
			if pos < n && s[pos] == '[' {
				cur.keywords = parseTOMLArray()
			}
			skipToEOL()
		default:
			skipValue()
		}
	}
	if cur != nil {
		parsed = append(parsed, *cur)
	}

	var report GitleaksImportReport
	seen := make(map[string]bool)
	for _, r := range parsed {
		id := sanitizeRuleID(r.id)
		if id == "" || r.regex == "" {
			report.Skipped = append(report.Skipped, GitleaksSkippedRule{ID: r.id, Reason: "missing id or regex"})
			continue
		}
		fullID := "gitleaks." + id
		if len(fullID) > 64 {
			fullID = fullID[:64]
		}
		if seen[fullID] {
			report.Skipped = append(report.Skipped, GitleaksSkippedRule{ID: r.id, Reason: "duplicate rule id"})
			continue
		}
		if pcreLookaroundRE.MatchString(r.regex) || pcreBackrefRE.MatchString(r.regex) {
			report.Skipped = append(report.Skipped, GitleaksSkippedRule{ID: r.id, Reason: "unsupported PCRE lookaround/backreference (incompatible with Go RE2)"})
			continue
		}
		re, err := regexp.Compile(r.regex)
		if err != nil {
			report.Skipped = append(report.Skipped, GitleaksSkippedRule{ID: r.id, Reason: fmt.Sprintf("RE2 compile failed: %v", err)})
			continue
		}
		if re.MatchString("") {
			report.Skipped = append(report.Skipped, GitleaksSkippedRule{ID: r.id, Reason: "regex matches empty string (unsafe for inline DLP)"})
			continue
		}
		seen[fullID] = true
		report.Imported = append(report.Imported, config.DLPCustomRuleConfig{
			ID:              fullID,
			Prefixes:        r.keywords,
			Pattern:         r.regex,
			InfoType:        "SECRET_CREDENTIAL",
			SensitivityTier: string(TierC2Secret),
			Action:          string(ActionVirtualize),
		})
	}
	if len(report.Imported) > maxCustomACRules {
		report.Warnings = append(report.Warnings, fmt.Sprintf("imported %d rules, which exceeds Taintwall's inline AC limit of %d; trim rules before serving", len(report.Imported), maxCustomACRules))
	}
	return report
}

func decodeTOMLEscape(s string, pos *int) string {
	if *pos >= len(s) {
		return ""
	}
	c := s[*pos]
	*pos++
	switch c {
	case '\\':
		return `\`
	case '"':
		return `"`
	case 'n':
		return "\n"
	case 'r':
		return "\r"
	case 't':
		return "\t"
	case 'b':
		return "\b"
	case 'f':
		return "\f"
	default:
		return `\` + string(c)
	}
}

func sanitizeRuleID(raw string) string {
	raw = strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._-")
}
