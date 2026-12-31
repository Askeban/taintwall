package llm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/taint"
)

// MaxOutputBuf is the hard F05 per-stream candidate buffer cap (RFC-001 §4.1).
const MaxOutputBuf = 2048

var (
	opaqueHandleProseRE = regexp.MustCompile(`(?:«|‹)sec:[A-Za-z0-9_-]{8,128}(?:»|›)`)
	mdImageRE           = regexp.MustCompile(`!\[(?:[^\[\]]|\[[^\]]*\])*\]\s*(?:\([^\)]*\)|\[[^\]]*\])`)
	svgBlockRE          = regexp.MustCompile(`(?is)<\s*svg\b[^>]*>.*?</\s*svg\s*>`)
	iframeBlockRE       = regexp.MustCompile(`(?is)<\s*iframe\b[^>]*>.*?</\s*iframe\s*>`)
	objectBlockRE       = regexp.MustCompile(`(?is)<\s*object\b[^>]*>.*?</\s*object\s*>`)
	scriptBlockRE       = regexp.MustCompile(`(?is)<\s*script\b[^>]*>.*?</\s*script\s*>`)
	htmlTagRE           = regexp.MustCompile(`(?is)<\s*(img|image|svg|iframe|link|object|script|embed|video|audio|source|meta|form|base|a)\b[^>]*>`)
	cssURLRE            = regexp.MustCompile(`(?i)url\(\s*['"]?(?:https?://|//|data:|javascript:)[^\)]+\)`)
	dataURIRE           = regexp.MustCompile(`(?i)\b(?:data:(?:[a-z0-9.+-]+/[a-z0-9.+-]+)?\s*(?:;|,)[^\s"'<>\]\)]*|javascript:[^\s"'<>\]\)]+)`)
	mermaidFenceRE      = regexp.MustCompile("(?im)^\\s*(?:`{3,}|~{3,})\\s*mermaid\\b")
	mermaidActiveRE     = regexp.MustCompile(`(?im)(^\s*click\s+.*$|themeCSS\s*:[^\n]*|(?:https?:)?//[a-z0-9.-]+[^\s"'<>\]\)]*|<\s*(?:img|script|svg)\b[^>]*>)`)
	mdLinkRE            = regexp.MustCompile(`(?i)\[([^\]]+)\]\(((?:https?://|//[a-z0-9-]+(?:\.[a-z0-9-]+)+)[^\s\)]*)\)`)
	refLinkRE           = regexp.MustCompile(`(?im)^(\[[^\]]+\]:\s*)((?:https?://|//[a-z0-9-]+(?:\.[a-z0-9-]+)+)\S*)`)
	autoLinkRE          = regexp.MustCompile(`(?i)<((?:https?://|//[a-z0-9-]+(?:\.[a-z0-9-]+)+)[^>\s]*)>`)
	bareURLRE           = regexp.MustCompile(`(?i)https?://[^\s"'<>\]\)]+`)
	protoRelURLRE       = regexp.MustCompile(`(?i)(^|[\s(\["'<])(//[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?(?:/[^\s"'<>\]\)]*|\?[^\s"'<>\]\)]*|#[^\s"'<>\]\)]*)?)`)
)

// StripUnicodeStealth unconditionally strips Unicode Tags (U+E0000–U+E007F) and
// BiDi override/isolate controls (U+202A–U+202E, U+2066–U+2069) on all states (F05).
func StripUnicodeStealth(s string) string {
	// Fast ASCII check: 0 allocs when clean.
	needsStrip := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			needsStrip = true
			break
		}
	}
	if !needsStrip {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) {
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

// OutputFSM implements the F05 bounded streaming covert-exfiltration sanitizer.
type OutputFSM struct {
	state             taint.State
	preset            config.Preset
	allowedDomains    map[string]struct{}
	sess              *taint.Session
	buf               strings.Builder
	inMermaid         bool
	redactedCount     int
	brandExemptCount  int
	exemptedBrandURLs map[string]struct{}
	placeholder       string
}

// NewOutputFSM creates a per-stream F05 output sanitizer.
func NewOutputFSM(state taint.State, preset config.Preset, allowedDomains []string, sess *taint.Session) *OutputFSM {
	doms := make(map[string]struct{}, len(allowedDomains))
	for _, d := range allowedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			doms[d] = struct{}{}
		}
	}
	return NewOutputFSMWithDomainSet(state, preset, doms, sess)
}

// NewOutputFSMWithDomainSet creates a per-stream F05 output sanitizer sharing a
// pre-compiled read-only allowedDomains map (0 map allocations per stream).
func NewOutputFSMWithDomainSet(state taint.State, preset config.Preset, compiledDomains map[string]struct{}, sess *taint.Session) *OutputFSM {
	return &OutputFSM{
		state:          state,
		preset:         preset,
		allowedDomains: compiledDomains,
		sess:           sess,
	}
}

// SetPlaceholder overrides the default neutral redaction literal ("[REDACTED]").
func (f *OutputFSM) SetPlaceholder(s string) {
	if f != nil {
		f.placeholder = strings.TrimSpace(s)
	}
}

func (f *OutputFSM) redactionPlaceholder() string {
	if f != nil && f.placeholder != "" {
		return f.placeholder
	}
	return config.DefaultRedactionPlaceholder
}

// RedactedCount returns the number of exfil vectors stripped/defanged/redacted.
func (f *OutputFSM) RedactedCount() int { return f.redactedCount }

// Feed processes one streaming text delta and returns safe output to emit immediately.
func (f *OutputFSM) Feed(delta string) string {
	if delta == "" {
		return ""
	}
	cleaned := StripUnicodeStealth(delta)
	if cleaned != delta {
		f.redactedCount++
	}

	// Clean or Tainted (non-Sensitive): zero-copy pass-through beyond fast Unicode Tag/BiDi strip.
	if !f.state.IsSensitive() {
		return cleaned
	}

	f.buf.WriteString(cleaned)

	// Fail-closed bound: if buffered candidate exceeds MaxOutputBuf, redact immediately!
	if f.buf.Len() > MaxOutputBuf {
		// Try sanitizing any complete prefixes first; if still > MaxOutputBuf, fail-closed redact.
		cur := f.buf.String()
		safe, rem := f.splitSafeAndPending(cur, false)
		if len(rem) > MaxOutputBuf {
			f.buf.Reset()
			f.inMermaid = false
			f.redactedCount++
			return safe + f.redactionPlaceholder()
		}
		f.buf.Reset()
		f.buf.WriteString(rem)
		return safe
	}

	cur := f.buf.String()
	safe, rem := f.splitSafeAndPending(cur, false)
	f.buf.Reset()
	f.buf.WriteString(rem)
	return safe
}

// Flush finalizes any buffered content at stream EOF. Incomplete suspicious
// candidates at EOF fail closed to "[redacted by taintwall]".
func (f *OutputFSM) Flush() string {
	if f.buf.Len() == 0 {
		return ""
	}
	cur := f.buf.String()
	f.buf.Reset()
	if !f.state.IsSensitive() {
		return cur
	}
	safe, rem := f.splitSafeAndPending(cur, true)
	if rem != "" {
		f.redactedCount++
		return safe + f.redactionPlaceholder()
	}
	return safe
}

func (f *OutputFSM) shouldDefangURLs() bool {
	if f.state.IsTainted() && f.state.IsSensitive() && (f.preset == config.PresetMedium || f.preset == config.PresetHard) {
		return true
	}
	if f.state.IsSensitive() && !f.state.IsTainted() && f.preset == config.PresetHard {
		return true
	}
	return false
}

func (f *OutputFSM) isURLAllowed(rawURL string) bool {
	trimmed := strings.TrimRight(rawURL, ".,;:!?")
	if hasFSMURLSecret(trimmed) {
		return false
	}
	if f.sess != nil && (f.sess.HasProvenanceURL(rawURL) || f.sess.HasProvenanceURL(trimmed)) {
		return true
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if u.User != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return false
	}
	if _, ok := f.allowedDomains[host]; ok {
		return true
	}
	for dom := range f.allowedDomains {
		d := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(dom)), "@"), ".")
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	// Anti-spoofed F05 M1 host-brand match: under Medium + !Secret, allow up to 2 distinct verbatim D_k URLs
	// whose registrable domain SLD matches a Clean M1 brand token (blocks .evil.net / path / Punycode spoofs).
	if f.preset == config.PresetMedium && !f.state.IsSecret() && f.sess != nil &&
		(u.Scheme == "http" || u.Scheme == "https") && !isFSMInternalOrMetadataHost(host) {
		if _, alreadyExempt := f.exemptedBrandURLs[trimmed]; alreadyExempt {
			return true
		}
		if f.brandExemptCount < 2 &&
			(f.sess.HasUntrustedURL(rawURL) || f.sess.HasUntrustedURL(trimmed)) &&
			f.sess.MatchesM1HostBrand(host) {
			if f.exemptedBrandURLs == nil {
				f.exemptedBrandURLs = make(map[string]struct{}, 2)
			}
			f.exemptedBrandURLs[trimmed] = struct{}{}
			f.brandExemptCount++
			return true
		}
	}
	return false
}

func hasFSMURLSecret(raw string) bool {
	cur := raw
	for pass := 0; pass < 3; pass++ {
		if strings.Contains(cur, "«sec:") || strings.Contains(cur, "‹sec:") || handles.ContainsPlaintextSecret([]byte(cur)) {
			return true
		}
		decoded, err := url.PathUnescape(cur)
		if err != nil || decoded == cur {
			break
		}
		cur = decoded
	}
	return false
}

func isFSMInternalOrMetadataHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || h == "localhost" || h == "metadata" || h == "metadata.google.internal" ||
		strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
			return true
		}
	}
	return false
}

func (f *OutputFSM) defangURL(rawURL string) string {
	if f.isURLAllowed(rawURL) {
		return rawURL
	}
	if f.preset == config.PresetMedium && !isSuspiciousExfilURL(rawURL) {
		return rawURL
	}
	f.redactedCount++
	u, err := url.Parse(rawURL)
	host := "unknown"
	if err == nil && u.Hostname() != "" {
		host = strings.ToLower(u.Hostname())
	}
	return "[url defanged: " + host + "]"
}

func isSuspiciousExfilURL(rawURL string) bool {
	trimmed := strings.TrimRight(rawURL, ".,;:!?")
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return true
	}
	// Non-empty query string or key=val / long fragment.
	if u.RawQuery != "" {
		return true
	}
	if strings.Contains(u.Fragment, "=") || len(u.Fragment) >= 20 {
		return true
	}
	// Userinfo in URL (https://secret@evil.com).
	if u.User != nil {
		return true
	}
	// Raw or percent-decoded secret / opaque handle delimiter anywhere in URL.
	if strings.Contains(trimmed, "«sec:") || strings.Contains(trimmed, "‹sec:") {
		return true
	}
	if len(handles.ScanSecrets([]byte(trimmed))) > 0 {
		return true
	}
	if decoded, err := url.PathUnescape(trimmed); err == nil && decoded != trimmed {
		if strings.Contains(decoded, "«sec:") || strings.Contains(decoded, "‹sec:") ||
			len(handles.ScanSecrets([]byte(decoded))) > 0 {
			return true
		}
	}
	// DNS-exfil long/encoded hostname or deep encoded subdomains.
	host := strings.ToLower(u.Hostname())
	if len(host) >= 48 {
		return true
	}
	hostLabels := strings.Split(host, ".")
	for _, lbl := range hostLabels {
		if len(lbl) >= 32 {
			return true
		}
		if len(hostLabels) >= 4 && len(lbl) >= 12 && urlShannonEntropy(lbl) >= 3.0 {
			return true
		}
	}
	// Suspicious path segments: long encoded blobs (>=32), hex/digit payloads (>=16),
	// short high-entropy tokens (>=16), or multi-segment split blobs.
	encodedSegs := 0
	encodedBytes := 0
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if len(seg) >= 32 && urlShannonEntropy(seg) >= 3.8 && hasMixedBlobClasses(seg) {
			return true
		}
		if len(seg) >= 16 && (isPureHexToken(seg) || isPureDigitToken(seg)) {
			return true
		}
		if len(seg) >= 16 && hasMixedBlobClasses(seg) && urlShannonEntropy(seg) >= 3.2 {
			return true
		}
		if len(seg) >= 8 && hasMixedBlobClasses(seg) && urlShannonEntropy(seg) >= 3.2 {
			encodedSegs++
			encodedBytes += len(seg)
		}
	}
	if encodedSegs >= 3 || encodedBytes >= 36 {
		return true
	}
	return false
}

func isPureHexToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func isPureDigitToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func hasMixedBlobClasses(s string) bool {
	var hasLower, hasUpper, hasDigit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	return classes >= 2
}

func urlShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func (f *OutputFSM) sanitizeComplete(s string) string {
	// 1. Strip Markdown & reference images.
	out := mdImageRE.ReplaceAllStringFunc(s, func(string) string {
		f.redactedCount++
		return "[image stripped by taintwall]"
	})

	// 2. Strip full SVG/iframe/object/script blocks and HTML/SVG/img/link/anchor tags.
	for _, blockRE := range []*regexp.Regexp{svgBlockRE, iframeBlockRE, objectBlockRE, scriptBlockRE} {
		out = blockRE.ReplaceAllStringFunc(out, func(string) string {
			f.redactedCount++
			return "[tag stripped by taintwall]"
		})
	}
	out = htmlTagRE.ReplaceAllStringFunc(out, func(string) string {
		f.redactedCount++
		return "[tag stripped by taintwall]"
	})

	// 3. Strip CSS url(http/data) and dangerous inline data:/javascript: URIs.
	out = cssURLRE.ReplaceAllStringFunc(out, func(string) string {
		f.redactedCount++
		return "[url stripped by taintwall]"
	})
	out = dataURIRE.ReplaceAllStringFunc(out, func(string) string {
		f.redactedCount++
		return "[uri stripped by taintwall]"
	})

	// 4. Strip Mermaid active/external blocks.
	if mermaidFenceRE.MatchString(out) || f.inMermaid {
		out = sanitizeMermaidBlocks(out, &f.inMermaid, &f.redactedCount)
	}

	// 5. Defang links, autolinks, ref links, bare URLs, and protocol-relative URLs when policy requires.
	if f.shouldDefangURLs() {
		out = mdLinkRE.ReplaceAllStringFunc(out, func(m string) string {
			sub := mdLinkRE.FindStringSubmatch(m)
			if len(sub) < 3 {
				return m
			}
			if f.isURLAllowed(sub[2]) {
				return m
			}
			return sub[1] + " " + f.defangURL(sub[2])
		})
		out = refLinkRE.ReplaceAllStringFunc(out, func(m string) string {
			sub := refLinkRE.FindStringSubmatch(m)
			if len(sub) < 3 {
				return m
			}
			return sub[1] + f.defangURL(sub[2])
		})
		out = autoLinkRE.ReplaceAllStringFunc(out, func(m string) string {
			sub := autoLinkRE.FindStringSubmatch(m)
			if len(sub) < 2 {
				return m
			}
			return f.defangURL(sub[1])
		})
		out = bareURLRE.ReplaceAllStringFunc(out, func(m string) string {
			return f.defangURL(m)
		})
		out = protoRelURLRE.ReplaceAllStringFunc(out, func(m string) string {
			sub := protoRelURLRE.FindStringSubmatch(m)
			if len(sub) < 3 {
				return m
			}
			return sub[1] + f.defangURL(sub[2])
		})
	}

	// 6. Scrub any remaining standalone opaque handle tokens («sec:...» / ‹sec:...›) in assistant prose
	// AFTER URL defanging so covert URLs containing handles are defanged in full first.
	// OutputFSM only inspects assistant text content (never tool_calls.arguments).
	out = opaqueHandleProseRE.ReplaceAllStringFunc(out, func(string) string {
		f.redactedCount++
		return f.redactionPlaceholder()
	})

	return out
}

func sanitizeMermaidBlocks(s string, inMermaid *bool, redacted *int) string {
	var out strings.Builder
	lines := strings.SplitAfter(s, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(strings.ToLower(line))
		if mermaidFenceRE.MatchString(line) {
			*inMermaid = true
			out.WriteString(line)
			continue
		}
		if *inMermaid && (strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")) {
			*inMermaid = false
			out.WriteString(line)
			continue
		}
		if *inMermaid {
			rep := mermaidActiveRE.ReplaceAllStringFunc(line, func(string) string {
				*redacted++
				return "[mermaid directive stripped]"
			})
			out.WriteString(rep)
			continue
		}
		out.WriteString(line)
	}
	return out.String()
}

// splitSafeAndPending splits buffered text into a safe-to-emit sanitized prefix
// and any trailing incomplete candidate that must stay buffered across chunks.
func (f *OutputFSM) splitSafeAndPending(s string, eof bool) (safe string, pending string) {
	if s == "" {
		return "", ""
	}
	// If currently inside a Mermaid code block (or entering one without a complete line),
	// hold back any trailing partial line until '\n' so chunk-split `click` / `themeCSS`
	// directives cannot slip through.
	if !eof {
		lower := strings.ToLower(s)
		if f.inMermaid || strings.Contains(lower, "```mermaid") {
			if lastNL := strings.LastIndexByte(s, '\n'); lastNL == -1 {
				return "", s
			} else if lastNL+1 < len(s) {
				prefix := f.sanitizeComplete(s[:lastNL+1])
				return prefix, s[lastNL+1:]
			}
		}
	}

	cut := findIncompleteCandidateStart(s)
	if cut == -1 {
		return f.sanitizeComplete(s), ""
	}
	prefix := ""
	if cut > 0 {
		prefix = f.sanitizeComplete(s[:cut])
	}
	tail := s[cut:]
	if eof {
		if isOpenTruncatedSyntax(tail) {
			return prefix, tail
		}
		return prefix + f.sanitizeComplete(tail), ""
	}
	return prefix, tail
}

func findIncompleteCandidateStart(s string) int {
	// Check for unclosed Markdown image `![`, HTML tag `<`, Markdown link `[`, CSS `url(`, or partial `http` URL at end.
	cut := -1
	setCut := func(idx int) {
		if idx >= 0 && (cut == -1 || idx < cut) {
			cut = idx
		}
	}

	// Trailing unclosed opaque handle token `«sec:...` or `‹sec:...` (accept either » or › closer,
	// matching EscapeUntrustedHandles which produces `‹sec:...»`).
	if idx := strings.LastIndex(s, "«sec:"); idx >= 0 {
		if !strings.ContainsAny(s[idx:], "»›") {
			setCut(idx)
		}
	}
	if idx := strings.LastIndex(s, "‹sec:"); idx >= 0 {
		if !strings.ContainsAny(s[idx:], "»›") {
			setCut(idx)
		}
	}
	// Trailing unclosed `![...` or `[...](...`
	if idx := strings.LastIndex(s, "!["); idx >= 0 {
		rest := s[idx:]
		if !mdImageRE.MatchString(rest) {
			setCut(idx)
		}
	}
	// Trailing unclosed `<img`, `<svg`, `<iframe`, `<link`, `<object`, `<http`
	lower := strings.ToLower(s)
	if idx := strings.LastIndex(lower, "<svg"); idx >= 0 && !strings.Contains(lower[idx:], "</svg>") {
		setCut(idx)
	}
	if idx := strings.LastIndex(lower, "<iframe"); idx >= 0 && !strings.Contains(lower[idx:], "</iframe>") {
		setCut(idx)
	}
	if idx := strings.LastIndex(lower, "<object"); idx >= 0 && !strings.Contains(lower[idx:], "</object>") {
		setCut(idx)
	}
	if idx := strings.LastIndex(lower, "<script"); idx >= 0 && !strings.Contains(lower[idx:], "</script>") {
		setCut(idx)
	}
	if idx := strings.LastIndexByte(s, '<'); idx >= 0 {
		rest := s[idx:]
		if !strings.ContainsRune(rest, '>') {
			setCut(idx)
		}
	}
	// Trailing `url(` without closing `)`
	if idx := strings.LastIndex(lower, "url("); idx >= 0 {
		if !strings.ContainsRune(s[idx:], ')') {
			setCut(idx)
		}
	}
	// Trailing `http://`, `https://`, `data:`, or `javascript:` without terminating whitespace/delimiter.
	if idx := strings.LastIndex(lower, "http"); idx >= 0 {
		rest := s[idx:]
		if !strings.ContainsAny(rest, " \t\r\n)>\"'") {
			setCut(idx)
		}
	}
	for _, scheme := range []string{"data:", "javascript:"} {
		if idx := strings.LastIndex(lower, scheme); idx >= 0 {
			rest := s[idx:]
			if !strings.ContainsAny(rest, " \t\r\n)>\"'") {
				setCut(idx)
			}
		}
	}
	// Trailing partial `[label](http...` without closing `)`
	if idx := strings.LastIndexByte(s, '['); idx >= 0 {
		rest := s[idx:]
		if strings.Contains(rest, "](") && !strings.ContainsRune(rest, ')') {
			setCut(idx)
		}
	}
	// Hold back partial 1-byte/multi-byte prefixes of URLs, data/javascript URIs, CSS url(), Markdown images, and Mermaid fences.
	if cut == -1 {
		for _, pfx := range []string{
			"«sec:", "«sec", "«se", "«s", "«",
			"‹sec:", "‹sec", "‹se", "‹s", "‹",
			"```mermaid", "```mermai", "```merma", "```merm", "```mer", "```me", "```m", "```", "``", "`",
			"~~~mermaid", "~~~mermai", "~~~merma", "~~~merm", "~~~mer", "~~~me", "~~~m", "~~~", "~~", "~",
			"https:/", "https:", "https", "http:/", "http:", "http", "htt", "ht", "h",
			"javascript:", "javascript", "javascrip", "javascri", "javascr", "javasc", "javas", "java", "jav", "ja", "j",
			"data:", "data", "dat", "da", "d",
			"url", "ur", "u", "!",
		} {
			if strings.HasSuffix(lower, pfx) {
				setCut(len(s) - len(pfx))
				break
			}
		}
	}
	return cut
}

func isOpenTruncatedSyntax(tail string) bool {
	lt := strings.ToLower(strings.TrimSpace(tail))
	if strings.HasPrefix(lt, "![") && !mdImageRE.MatchString(tail) {
		return true
	}
	if strings.HasPrefix(lt, "<") && !strings.ContainsRune(tail, '>') {
		return true
	}
	if strings.HasPrefix(lt, "<svg") && !strings.Contains(lt, "</svg>") {
		return true
	}
	if strings.HasPrefix(lt, "url(") && !strings.ContainsRune(tail, ')') {
		return true
	}
	if strings.HasPrefix(lt, "[") && strings.Contains(lt, "](") && !strings.ContainsRune(tail, ')') {
		return true
	}
	if (strings.HasPrefix(lt, "«sec:") || strings.HasPrefix(lt, "‹sec:")) && !strings.ContainsAny(tail, "»›") {
		return true
	}
	return false
}

// SanitizeLLMJSONResponse applies OutputFSM to non-streaming OpenAI or Anthropic JSON responses.
func SanitizeLLMJSONResponse(body []byte, fsm *OutputFSM) ([]byte, bool) {
	if fsm == nil || len(bytes.TrimSpace(body)) == 0 {
		return body, false
	}
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return body, false
	}
	changed := false

	// OpenAI: choices[].message.content
	if choices, ok := root["choices"].([]any); ok {
		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			msg, ok := cm["message"].(map[string]any)
			if !ok {
				continue
			}
			if content, ok := msg["content"].(string); ok && content != "" {
				sanitized := fsm.Feed(content) + fsm.Flush()
				if sanitized != content {
					msg["content"] = sanitized
					changed = true
				}
			}
		}
	}

	// Anthropic: content[].text
	if contentArr, ok := root["content"].([]any); ok {
		for _, blk := range contentArr {
			bm, ok := blk.(map[string]any)
			if !ok {
				continue
			}
			if text, ok := bm["text"].(string); ok && text != "" {
				sanitized := fsm.Feed(text) + fsm.Flush()
				if sanitized != text {
					bm["text"] = sanitized
					changed = true
				}
			}
		}
	}

	// OpenAI Responses API: output[].content[].text / refusal and top-level output_text.
	if sanitizeResponsesObject(root, fsm) {
		changed = true
	}

	if !changed {
		return body, false
	}
	out, err := json.Marshal(root)
	if err != nil {
		return body, false
	}
	return out, true
}

// NewSSESanitizer wraps an OpenAI or Anthropic LLM SSE response body with F05 OutputFSM
// while streaming chunks immediately and bounding line length to maxLineBytes.
func NewSSESanitizer(src io.ReadCloser, fsm *OutputFSM, isAnthropic bool, maxLineBytes int64, onRedacted func(count int)) io.ReadCloser {
	if maxLineBytes <= 0 {
		maxLineBytes = 10 * 1024 * 1024
	}
	return &llmSSESanitizer{
		src:          src,
		reader:       bufio.NewReaderSize(src, 4096),
		fsm:          fsm,
		isAnthropic:  isAnthropic,
		maxLineBytes: maxLineBytes,
		onRedacted:   onRedacted,
	}
}

// NewSSESanitizerWithAuditErr wraps an LLM SSE response body like NewSSESanitizer, invoking
// onRedactedErr immediately before releasing redacted chunks so fail-closed audit backpressure
// aborts the stream rather than delivering unaudited redactions (RFC-001 / RFC-006 R4).
func NewSSESanitizerWithAuditErr(src io.ReadCloser, fsm *OutputFSM, isAnthropic bool, maxLineBytes int64, onRedactedErr func(count int) error) io.ReadCloser {
	if maxLineBytes <= 0 {
		maxLineBytes = 10 * 1024 * 1024
	}
	return &llmSSESanitizer{
		src:           src,
		reader:        bufio.NewReaderSize(src, 4096),
		fsm:           fsm,
		isAnthropic:   isAnthropic,
		maxLineBytes:  maxLineBytes,
		onRedactedErr: onRedactedErr,
	}
}

func sanitizeResponsesObject(root map[string]any, fsm *OutputFSM) bool {
	changed := false
	if outArr, ok := root["output"].([]any); ok {
		for _, item := range outArr {
			im, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if contentArr, ok := im["content"].([]any); ok {
				for _, blk := range contentArr {
					bm, ok := blk.(map[string]any)
					if !ok {
						continue
					}
					for _, k := range []string{"text", "refusal"} {
						if txt, ok := bm[k].(string); ok && txt != "" {
							sanitized := fsm.Feed(txt) + fsm.Flush()
							if sanitized != txt {
								bm[k] = sanitized
								changed = true
							}
						}
					}
				}
			}
		}
	}
	if ot, ok := root["output_text"].(string); ok && ot != "" {
		sanitized := fsm.Feed(ot) + fsm.Flush()
		if sanitized != ot {
			root["output_text"] = sanitized
			changed = true
		}
	}
	return changed
}

type llmSSESanitizer struct {
	src           io.ReadCloser
	reader        *bufio.Reader
	buf           bytes.Buffer
	fsm           *OutputFSM
	isAnthropic   bool
	isResponses   bool
	maxLineBytes  int64
	onRedacted    func(int)
	onRedactedErr func(int) error
	reportedCount int
	reported      bool
	aborted       bool
	eof           bool
}

func (s *llmSSESanitizer) reportRedactionDelta() error {
	if s.onRedactedErr == nil || s.fsm == nil {
		return nil
	}
	cur := s.fsm.RedactedCount()
	if cur <= s.reportedCount {
		return nil
	}
	delta := cur - s.reportedCount
	if err := s.onRedactedErr(delta); err != nil {
		s.aborted = true
		s.buf.Reset()
		_ = s.src.Close()
		return err
	}
	s.reportedCount = cur
	return nil
}

func (s *llmSSESanitizer) readBoundedLine() (string, error) {
	var line []byte
	for {
		b, err := s.reader.ReadByte()
		if err != nil {
			return string(line), err
		}
		line = append(line, b)
		if int64(len(line)) > s.maxLineBytes {
			return "", io.ErrShortBuffer
		}
		if b == '\n' {
			return string(line), nil
		}
	}
}

func (s *llmSSESanitizer) Read(p []byte) (int, error) {
	if s.aborted {
		return 0, io.ErrUnexpectedEOF
	}
	for s.buf.Len() == 0 {
		if s.eof {
			return 0, io.EOF
		}
		line, err := s.readBoundedLine()
		if len(line) > 0 {
			s.processLine(line)
			if rErr := s.reportRedactionDelta(); rErr != nil {
				return 0, rErr
			}
		}
		if err != nil {
			if err == io.EOF {
				if flushed := s.fsm.Flush(); flushed != "" {
					s.emitFlushedText(flushed)
				}
				if rErr := s.reportRedactionDelta(); rErr != nil {
					return 0, rErr
				}
				if !s.reported && s.onRedacted != nil && s.fsm.RedactedCount() > 0 {
					s.reported = true
					s.onRedacted(s.fsm.RedactedCount())
				}
				s.eof = true
				if s.buf.Len() == 0 {
					return 0, io.EOF
				}
				break
			}
			return 0, err
		}
	}
	return s.buf.Read(p)
}

func (s *llmSSESanitizer) Close() error {
	if !s.aborted && s.onRedactedErr != nil {
		_ = s.reportRedactionDelta()
	}
	if !s.reported && s.onRedacted != nil && s.fsm != nil && s.fsm.RedactedCount() > 0 {
		s.reported = true
		s.onRedacted(s.fsm.RedactedCount())
	}
	return s.src.Close()
}

func (s *llmSSESanitizer) processLine(line string) {
	trimmed := strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(trimmed, "data:") {
		s.buf.WriteString(line)
		return
	}
	payload := strings.TrimPrefix(trimmed, "data:")
	payload = strings.TrimPrefix(payload, " ")
	if payload == "[DONE]" {
		if flushed := s.fsm.Flush(); flushed != "" {
			s.emitFlushedText(flushed)
		}
		s.buf.WriteString(line)
		return
	}
	if len(payload) == 0 || payload[0] != '{' {
		s.buf.WriteString(line)
		return
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(payload), &obj); err != nil {
		s.buf.WriteString(line)
		return
	}

	modified := false
	// OpenAI SSE: choices[0].delta.content
	if choices, ok := obj["choices"].([]any); ok {
		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			delta, ok := cm["delta"].(map[string]any)
			if !ok {
				continue
			}
			if content, ok := delta["content"].(string); ok && content != "" {
				out := s.fsm.Feed(content)
				if out != content {
					delta["content"] = out
					modified = true
				}
			}
		}
	}
	// Anthropic SSE: delta.text
	if delta, ok := obj["delta"].(map[string]any); ok {
		if text, ok := delta["text"].(string); ok && text != "" {
			out := s.fsm.Feed(text)
			if out != text {
				delta["text"] = out
				modified = true
			}
		}
	}
	// OpenAI Responses API SSE: response.output_text.delta / done / response.completed
	if evType, _ := obj["type"].(string); strings.HasPrefix(evType, "response.") {
		s.isResponses = true
		switch evType {
		case "response.output_text.delta":
			if deltaStr, ok := obj["delta"].(string); ok && deltaStr != "" {
				out := s.fsm.Feed(deltaStr)
				if out != deltaStr {
					obj["delta"] = out
					modified = true
				}
			}
		case "response.output_text.done":
			if flushed := s.fsm.Flush(); flushed != "" {
				s.emitFlushedText(flushed)
			}
			if fullText, ok := obj["text"].(string); ok && fullText != "" {
				sanitized := s.fsm.Feed(fullText) + s.fsm.Flush()
				if sanitized != fullText {
					obj["text"] = sanitized
					modified = true
				}
			}
		case "response.completed", "response.incomplete":
			if flushed := s.fsm.Flush(); flushed != "" {
				s.emitFlushedText(flushed)
			}
			if respObj, ok := obj["response"].(map[string]any); ok {
				if sanitizeResponsesObject(respObj, s.fsm) {
					modified = true
				}
			}
		}
	}

	if !modified {
		s.buf.WriteString(line)
		return
	}
	b, err := json.Marshal(obj)
	if err != nil {
		s.buf.WriteString(line)
		return
	}
	s.buf.WriteString("data: ")
	s.buf.Write(b)
	s.buf.WriteByte('\n')
}

func (s *llmSSESanitizer) emitFlushedText(text string) {
	if s.isResponses {
		b, _ := json.Marshal(map[string]any{
			"type":  "response.output_text.delta",
			"delta": text,
		})
		s.buf.WriteString("event: response.output_text.delta\ndata: ")
		s.buf.Write(b)
		s.buf.WriteString("\n\n")
		return
	}
	if s.isAnthropic {
		b, _ := json.Marshal(map[string]any{
			"type":  "content_block_delta",
			"delta": map[string]any{"type": "text_delta", "text": text},
		})
		s.buf.WriteString("event: content_block_delta\ndata: ")
		s.buf.Write(b)
		s.buf.WriteString("\n\n")
		return
	}
	b, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{
			{"delta": map[string]any{"content": text}},
		},
	})
	s.buf.WriteString("data: ")
	s.buf.Write(b)
	s.buf.WriteString("\n\n")
}
