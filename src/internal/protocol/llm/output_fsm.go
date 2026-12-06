package llm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/taint"
)

// MaxOutputBuf is the hard F05 per-stream candidate buffer cap (RFC-001 §4.1).
const MaxOutputBuf = 2048

var (
	mdImageRE       = regexp.MustCompile(`!\[[^\]]*\]\([^\)]*\)|!\[[^\]]*\]\[[^\]]*\]`)
	svgBlockRE      = regexp.MustCompile(`(?is)<\s*svg\b[^>]*>.*?</\s*svg\s*>`)
	iframeBlockRE   = regexp.MustCompile(`(?is)<\s*iframe\b[^>]*>.*?</\s*iframe\s*>`)
	objectBlockRE   = regexp.MustCompile(`(?is)<\s*object\b[^>]*>.*?</\s*object\s*>`)
	htmlTagRE       = regexp.MustCompile(`(?is)<\s*(img|image|svg|iframe|link|object)\b[^>]*>`)
	cssURLRE        = regexp.MustCompile(`(?i)url\(\s*['"]?https?://[^\)]+\)`)
	mermaidActiveRE = regexp.MustCompile(`(?im)(^\s*click\s+.*$|themeCSS\s*:[^\n]*|https?://[^\s"'<>\]\)]+|<\s*img\b[^>]*>)`)
	mdLinkRE        = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^\s\)]+)\)`)
	refLinkRE       = regexp.MustCompile(`(?m)^(\[[^\]]+\]:\s*)(https?://\S+)`)
	autoLinkRE      = regexp.MustCompile(`<(https?://[^>\s]+)>`)
	bareURLRE       = regexp.MustCompile(`https?://[^\s"'<>\]\)]+`)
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
	state          taint.State
	preset         config.Preset
	allowedDomains map[string]struct{}
	sess           *taint.Session
	buf            strings.Builder
	inMermaid      bool
	redactedCount  int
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
	return &OutputFSM{
		state:          state,
		preset:         preset,
		allowedDomains: doms,
		sess:           sess,
	}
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
			return safe + "[redacted by taintwall]"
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
		return safe + "[redacted by taintwall]"
	}
	return safe
}

func (f *OutputFSM) shouldDefangURLs() bool {
	if f.state == taint.StateTaintedSensitive && (f.preset == config.PresetMedium || f.preset == config.PresetHard) {
		return true
	}
	if f.state == taint.StateSensitive && f.preset == config.PresetHard {
		return true
	}
	return false
}

func (f *OutputFSM) isURLAllowed(rawURL string) bool {
	trimmed := strings.TrimRight(rawURL, ".,;:!?")
	if f.sess != nil && (f.sess.HasProvenanceURL(rawURL) || f.sess.HasProvenanceURL(trimmed)) {
		return true
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	if _, ok := f.allowedDomains[host]; ok {
		return true
	}
	for dom := range f.allowedDomains {
		if strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}

func (f *OutputFSM) defangURL(rawURL string) string {
	if f.isURLAllowed(rawURL) {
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

func (f *OutputFSM) sanitizeComplete(s string) string {
	// 1. Strip Markdown & reference images.
	out := mdImageRE.ReplaceAllStringFunc(s, func(string) string {
		f.redactedCount++
		return "[image stripped by taintwall]"
	})

	// 2. Strip full SVG/iframe/object blocks (including inner <image href=...>) and HTML/SVG/img/link tags.
	for _, blockRE := range []*regexp.Regexp{svgBlockRE, iframeBlockRE, objectBlockRE} {
		out = blockRE.ReplaceAllStringFunc(out, func(string) string {
			f.redactedCount++
			return "[tag stripped by taintwall]"
		})
	}
	out = htmlTagRE.ReplaceAllStringFunc(out, func(string) string {
		f.redactedCount++
		return "[tag stripped by taintwall]"
	})

	// 3. Strip CSS url(http...).
	out = cssURLRE.ReplaceAllStringFunc(out, func(string) string {
		f.redactedCount++
		return "[url stripped by taintwall]"
	})

	// 4. Strip Mermaid active/external blocks.
	if strings.Contains(strings.ToLower(out), "```mermaid") || f.inMermaid {
		out = sanitizeMermaidBlocks(out, &f.inMermaid, &f.redactedCount)
	}

	// 5. Defang links, autolinks, ref links, and bare URLs when policy requires.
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
	}

	return out
}

func sanitizeMermaidBlocks(s string, inMermaid *bool, redacted *int) string {
	var out strings.Builder
	lines := strings.SplitAfter(s, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(strings.ToLower(line))
		if strings.HasPrefix(trimmed, "```mermaid") {
			*inMermaid = true
			out.WriteString(line)
			continue
		}
		if *inMermaid && strings.HasPrefix(trimmed, "```") {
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
	// Trailing `http://` or `https://` without terminating whitespace/delimiter (URL split across SSE chunks!)
	if idx := strings.LastIndex(lower, "http"); idx >= 0 {
		rest := s[idx:]
		if !strings.ContainsAny(rest, " \t\r\n)>\"'") {
			setCut(idx)
		}
	}
	// Trailing partial `[label](http...` without closing `)`
	if idx := strings.LastIndexByte(s, '['); idx >= 0 {
		rest := s[idx:]
		if strings.Contains(rest, "](") && !strings.ContainsRune(rest, ')') {
			setCut(idx)
		}
	}
	// Hold back partial 1-byte/multi-byte prefixes of URLs, CSS url(), Markdown images, and Mermaid fences.
	if cut == -1 {
		for _, pfx := range []string{
			"```mermaid", "```mermai", "```merma", "```merm", "```mer", "```me", "```m", "```", "``", "`",
			"https:/", "https:", "https", "http:/", "http:", "http", "htt", "ht", "h",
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

type llmSSESanitizer struct {
	src          io.ReadCloser
	reader       *bufio.Reader
	buf          bytes.Buffer
	fsm          *OutputFSM
	isAnthropic  bool
	maxLineBytes int64
	onRedacted   func(int)
	reported     bool
	eof          bool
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
	for s.buf.Len() == 0 {
		if s.eof {
			return 0, io.EOF
		}
		line, err := s.readBoundedLine()
		if len(line) > 0 {
			s.processLine(line)
		}
		if err != nil {
			if err == io.EOF {
				if flushed := s.fsm.Flush(); flushed != "" {
					s.emitFlushedText(flushed)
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
