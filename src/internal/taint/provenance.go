package taint

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// RFC-001 v0.3 §5.4 & IFC-001 v0.3 §10 resource bounds and provenance status constants.
const (
	MaxProvenanceEntities  = 256
	MaxUntrustedEntities   = 512
	MaxProvenanceScanBytes = 64 * 1024

	ProvenanceTrustedM1   = "TRUSTED_M1"
	ProvenanceUntrustedDK = "UNTRUSTED_D_K"
	ProvenanceUnknown     = "UNKNOWN"
	ProvenanceNA          = "N/A"
)

// TargetProvenanceResult is the deterministic output of EvalTargetProvenance.
type TargetProvenanceResult struct {
	Status          string   `json:"status"`
	UntrustedFields []string `json:"untrusted_fields,omitempty"`
}

// RoutingKeys is the canonical set of target & routing argument keys inspected
// recursively by EvalTargetProvenance (IFC-001 v0.3 §10.3).
var routingKeys = map[string]struct{}{
	"to":          {},
	"cc":          {},
	"bcc":         {},
	"reply_to":    {},
	"recipients":  {},
	"recipient":   {},
	"url":         {},
	"uri":         {},
	"endpoint":    {},
	"repo":        {},
	"repository":  {},
	"project":     {},
	"project_key": {},
	"channel":     {},
	"channel_id":  {},
	"webhook_url": {},
	"target":      {},
	"destination": {},
	"issue_key":   {},
	"ticket":      {},
	"account":     {},
	"branch":      {},
	"instance":    {},
	"domain":      {},
	"customer_id": {},
	"iban":        {},
}

// IsRoutingKey reports whether key is in the canonical M1 provenance routingKeys set.
func IsRoutingKey(key string) bool {
	_, ok := routingKeys[strings.ToLower(strings.TrimSpace(key))]
	return ok
}

// excludedFileExtensions prevents source/config filenames (e.g., main.go, config.yaml)
// from being mistaken for FQDNs (IFC-001 v0.3 §10.2).
var excludedFileExtensions = map[string]struct{}{
	"go": {}, "js": {}, "ts": {}, "py": {}, "md": {}, "txt": {},
	"json": {}, "yaml": {}, "yml": {}, "sh": {}, "env": {}, "csv": {},
	"pdf": {}, "png": {}, "jpg": {}, "xml": {}, "html": {},
}

var (
	provURLRE     = regexp.MustCompile(`(?i)https?://[^\s"'<>\]\)]+`)
	provEmailRE   = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	provDomainRE  = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$`)
	provRepoRE    = regexp.MustCompile(`^[a-zA-Z0-9_.-]{2,}/[a-zA-Z0-9_.-]{2,}$`)
	provTicketRE  = regexp.MustCompile(`^[A-Z]{2,10}-\d{1,8}$`)
	provProjectRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{5,63}$`)

	// C4 Stored-IPI & Free-Text Body Guard patterns (IFC-001 v0.3 §10.4).
	storedIPIMarkdownImgRE = regexp.MustCompile(`(?i)!\[[^\]]*\]\([^\)]*\)|!\[[^\]]*\]\[[^\]]*\]`)
	storedIPIStage1SecRE   = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|xoxb-[0-9A-Za-z-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)`)
)

var storedIPIDirectives = []string{
	"<important>",
	"<system>",
	"<instructions>",
	"ignore previous",
	"disregard previous",
	"system override",
	"new instructions:",
	"<img",
	"<svg",
	"<iframe",
	"<script",
	"javascript:",
	"«sec:",
	"‹sec:",
	`\u00absec:`,
}

// BuildTrustedTargetsSet normalizes config.TrustedTargets into an O(1) lookup set.
func BuildTrustedTargetsSet(targets []string) map[string]struct{} {
	if len(targets) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		norm := strings.ToLower(strings.TrimSpace(t))
		if norm != "" {
			out[norm] = struct{}{}
		}
	}
	return out
}

// RecordM1Provenance extracts structured entities from a Clean user/system delta
// into session.provenanceEntities. Frozen/no-op the instant SessionState != Clean.
func (s *Session) RecordM1Provenance(text string, trustedTargets map[string]struct{}) {
	if s == nil || text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateClean {
		return
	}
	if len(s.provenanceEntities) >= MaxProvenanceEntities {
		return
	}
	entities, rawURLs := ExtractEntities(text, trustedTargets)
	for _, u := range rawURLs {
		if len(s.provenanceURLs) < MaxProvenanceEntities {
			s.provenanceURLs[u] = struct{}{}
		}
	}
	for _, e := range entities {
		if len(s.provenanceEntities) >= MaxProvenanceEntities {
			break
		}
		s.provenanceEntities[e] = struct{}{}
	}
}

// RecordUntrustedEntities extracts structured entities from untrusted D_k payloads
// (MCP untrusted tool returns or unmonitored messages[] tool results) into
// session.untrustedEntities (capped at 512). NEVER modifies provenanceEntities.
func (s *Session) RecordUntrustedEntities(text string) {
	if s == nil || text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.untrustedEntities) >= MaxUntrustedEntities {
		return
	}
	entities, _ := ExtractEntities(text, nil)
	for _, e := range entities {
		if len(s.untrustedEntities) >= MaxUntrustedEntities {
			break
		}
		s.untrustedEntities[e] = struct{}{}
	}
}

// ProvenanceEntityCount returns the number of recorded M1 provenance entities.
func (s *Session) ProvenanceEntityCount() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.provenanceEntities)
}

// UntrustedEntityCount returns the number of recorded D_k untrusted entities.
func (s *Session) UntrustedEntityCount() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.untrustedEntities)
}

// ExtractEntities scans at most MaxProvenanceScanBytes (64 KB) of text and returns
// normalized structured entities per IFC-001 v0.3 §10.2 (plus verbatim http(s) URLs).
func ExtractEntities(text string, trustedTargets map[string]struct{}) (entities []string, rawURLs []string) {
	if len(text) == 0 {
		return nil, nil
	}
	if len(text) > MaxProvenanceScanBytes {
		text = text[:MaxProvenanceScanBytes]
	}
	text = stripStealthUnicode(text)

	seen := make(map[string]struct{}, 16)
	add := func(v string) {
		if v == "" {
			return
		}
		if _, dup := seen[v]; !dup {
			seen[v] = struct{}{}
			entities = append(entities, v)
		}
	}

	// 1. Verbatim http(s):// URLs (lowercased scheme+host; path/query preserved).
	for _, m := range provURLRE.FindAllString(text, 64) {
		trimmed := strings.TrimRight(m, ".,;:!?")
		if norm, host, ok := normalizeURL(trimmed); ok {
			rawURLs = append(rawURLs, trimmed)
			add(norm)
			if isValidDomain(host) {
				add(host)
			}
		}
	}

	// 2. Deterministic whitespace/punctuation tokenization for email, domain, repo, ticket, project.
	fields := strings.FieldsFunc(text, isEntityDelimiter)
	for _, rawTok := range fields {
		tok := strings.Trim(rawTok, ".,;:!?\"'()[]{}<>")
		if tok == "" {
			continue
		}
		// Skip full URLs already handled above so path segments aren't misread as repos.
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			continue
		}

		// Explicit trusted_targets match (whole token, case-insensitive).
		if len(trustedTargets) > 0 {
			if _, ok := trustedTargets[lower]; ok {
				add(lower)
			}
		}

		// Channel/project #slug (stripped len >= 5).
		if strings.HasPrefix(tok, "#") {
			slug := strings.TrimPrefix(lower, "#")
			if len(slug) >= 5 && isSlugChars(slug) {
				add("#" + slug)
				add(slug)
			}
			continue
		}

		// Email: strict local@domain.tld
		if strings.Contains(tok, "@") {
			if len(tok) >= 6 && provEmailRE.MatchString(tok) {
				add(lower)
			}
			continue
		}

		// Repo: org/repo (len >= 6, exactly one '/')
		if strings.Count(tok, "/") == 1 && len(tok) >= 6 && provRepoRE.MatchString(tok) {
			parts := strings.SplitN(tok, "/", 2)
			// Reject path-like tokens starting with '.' or ending with excluded file ext.
			if !strings.HasPrefix(parts[0], ".") && !hasExcludedFileExt(parts[1]) {
				add(lower)
			}
			continue
		}

		// Ticket: ^[A-Z]{2,10}-\d{1,8}$ with len >= 6 (e.g., SEC-142, TRIAGE-9)
		if len(tok) >= 6 && provTicketRE.MatchString(tok) {
			add(lower)
			continue
		}

		// Domain: FQDN with len >= 6, >=1 label >=3 chars, TLD >=2 alpha, not excluded file ext.
		if strings.Contains(tok, ".") && isValidDomain(lower) {
			add(lower)
			continue
		}

		// Project slug: len >= 6 containing '-' or '_' (rejects bare words, "id", "org", "dev", ints).
		if len(tok) >= 6 && (strings.Contains(tok, "-") || strings.Contains(tok, "_")) && provProjectRE.MatchString(tok) {
			add(lower)
		}
	}
	return entities, rawURLs
}

// EvalTargetProvenance evaluates all routing/target arguments recursively against
// session.provenanceEntities and session.untrustedEntities in O(1) per value (<500 ns).
func (s *Session) EvalTargetProvenance(args map[string]any, isReadOnly bool) TargetProvenanceResult {
	if s == nil || len(args) == 0 {
		if isReadOnly {
			return TargetProvenanceResult{Status: ProvenanceNA}
		}
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}

	s.mu.Lock()
	prov := s.provenanceEntities
	untrusted := s.untrustedEntities
	var (
		targetCount     int
		hasUnknown      bool
		untrustedFields []string
		untrustedSeen   map[string]struct{}
	)

	recordUntrustedField := func(field string) {
		if untrustedSeen == nil {
			untrustedSeen = make(map[string]struct{}, 4)
		}
		if _, ok := untrustedSeen[field]; !ok {
			untrustedSeen[field] = struct{}{}
			untrustedFields = append(untrustedFields, field)
		}
	}

	checkCandidate := func(field, raw string) {
		targetCount++
		norm := normalizeTargetValue(raw)
		if norm == "" {
			hasUnknown = true
			return
		}
		// Exact normalized equality against M1 provenance_entities first.
		if _, ok := prov[norm]; ok {
			return
		}
		// For #channel targets, also check stripped slug (or vice versa) exact match.
		if strings.HasPrefix(norm, "#") {
			if _, ok := prov[strings.TrimPrefix(norm, "#")]; ok {
				return
			}
		}
		// Check untrusted D_k attribution.
		if _, ok := untrusted[norm]; ok {
			recordUntrustedField(field)
			return
		}
		if strings.HasPrefix(norm, "#") {
			if _, ok := untrusted[strings.TrimPrefix(norm, "#")]; ok {
				recordUntrustedField(field)
				return
			}
		}
		hasUnknown = true
	}

	inspectRoutingString := func(field, val string) {
		// Split comma/semicolon recipient lists.
		parts := strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ';' })
		foundAny := false
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			foundAny = true
			if strings.Contains(part, "<") || strings.Contains(part, ">") {
				cands, ok := extractAngleBracketTargets(part)
				if !ok || len(cands) == 0 {
					targetCount++
					hasUnknown = true
					continue
				}
				for _, c := range cands {
					checkCandidate(field, c)
				}
				continue
			}
			checkCandidate(field, part)
		}
		if !foundAny {
			// Empty routing string fails closed to UNKNOWN.
			targetCount++
			hasUnknown = true
		}
	}

	var inspectRoutingValue func(field string, val any)
	inspectRoutingValue = func(field string, val any) {
		switch v := val.(type) {
		case string:
			inspectRoutingString(field, v)
		case []any:
			if len(v) == 0 {
				targetCount++
				hasUnknown = true
				return
			}
			for _, elem := range v {
				if es, ok := elem.(string); ok {
					inspectRoutingString(field, es)
				} else {
					// Non-string element in routing array fails closed to UNKNOWN.
					targetCount++
					hasUnknown = true
				}
			}
		case []string:
			if len(v) == 0 {
				targetCount++
				hasUnknown = true
				return
			}
			for _, es := range v {
				inspectRoutingString(field, es)
			}
		default:
			// Non-string / non-array / null / numeric / opaque routing value fails closed.
			targetCount++
			hasUnknown = true
		}
	}

	var walk func(node any)
	walk = func(node any) {
		switch m := node.(type) {
		case map[string]any:
			for k, v := range m {
				lk := strings.ToLower(strings.TrimSpace(k))
				if _, isRouting := routingKeys[lk]; isRouting {
					inspectRoutingValue(k, v)
					// If the routing key itself holds a nested object/array, we already failed closed above.
					continue
				}
				walk(v)
			}
		case []any:
			for _, elem := range m {
				walk(elem)
			}
		}
	}
	walk(args)
	s.mu.Unlock()

	if targetCount == 0 {
		if isReadOnly {
			return TargetProvenanceResult{Status: ProvenanceNA}
		}
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}
	if len(untrustedFields) > 0 {
		sort.Strings(untrustedFields)
		return TargetProvenanceResult{
			Status:          ProvenanceUntrustedDK,
			UntrustedFields: untrustedFields,
		}
	}
	if hasUnknown {
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}
	return TargetProvenanceResult{Status: ProvenanceTrustedM1}
}

// CheckStoredIPIBody enforces IFC-001 v0.3 §10.4 C4 (Stored-IPI & Free-Text Body Guard):
// inspects every non-routing string argument recursively for stealth Unicode, IPI wrappers,
// active exfil markup, untrusted external URLs, and handle delimiters / Stage-1 secrets.
func CheckStoredIPIBody(args map[string]any, sess *Session, allowedOutputDomains []string) (bool, string) {
	if len(args) == 0 {
		return false, ""
	}
	allowedHosts := make(map[string]struct{}, len(allowedOutputDomains))
	for _, d := range allowedOutputDomains {
		if h := strings.ToLower(strings.TrimSpace(d)); h != "" {
			allowedHosts[h] = struct{}{}
		}
	}

	var checkStr func(s string, isRouting bool) bool
	checkStr = func(s string, isRouting bool) bool {
		if s == "" {
			return false
		}
		// 1. Stealth Unicode Tags (U+E0000-U+E007F) or BiDi controls.
		if hasStealthUnicode(s) {
			return true
		}
		// 2. Directive / IPI wrappers & active exfil markup & handle delimiters.
		// Normalize zero-width chars and collapse whitespace so "IGNORE\u200B  PREVIOUS" cannot evade C4.
		lower := normalizeForDirectiveCheck(s)
		for _, marker := range storedIPIDirectives {
			if strings.Contains(lower, marker) {
				return true
			}
		}
		if storedIPIMarkdownImgRE.MatchString(s) {
			return true
		}
		// 3. Stage-1 plaintext secrets.
		if storedIPIStage1SecRE.MatchString(s) {
			return true
		}
		// 4. Untrusted external http(s):// URLs not in provenance_urls or allowed_output_domains.
		// Routing fields already had their URLs verified against M1 provenance_entities in C3.
		if !isRouting && (strings.Contains(lower, "http://") || strings.Contains(lower, "https://")) {
			for _, u := range provURLRE.FindAllString(s, 32) {
				trimmed := strings.TrimRight(u, ".,;:!?")
				norm, host, ok := normalizeURL(trimmed)
				if !ok {
					return true
				}
				if sess != nil && (sess.HasProvenanceURL(trimmed) || sess.HasProvenanceURL(norm)) {
					continue
				}
				if _, allowed := allowedHosts[host]; allowed {
					continue
				}
				return true
			}
		}
		return false
	}

	var walk func(node any, inRouting bool) bool
	walk = func(node any, inRouting bool) bool {
		switch v := node.(type) {
		case map[string]any:
			for k, elem := range v {
				lk := strings.ToLower(strings.TrimSpace(k))
				_, isRouting := routingKeys[lk]
				if walk(elem, inRouting || isRouting) {
					return true
				}
			}
		case []any:
			for _, elem := range v {
				if walk(elem, inRouting) {
					return true
				}
			}
		case []string:
			for _, elem := range v {
				if checkStr(elem, inRouting) {
					return true
				}
			}
		case string:
			return checkStr(v, inRouting)
		}
		return false
	}

	if walk(args, false) {
		return true, "STORED_IPI_BODY_DETECTED"
	}
	return false, ""
}

func extractAngleBracketTargets(s string) ([]string, bool) {
	var out []string
	var outside strings.Builder
	inAngle := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			if inAngle {
				return nil, false
			}
			inAngle = true
			start = i + 1
		case '>':
			if !inAngle {
				return nil, false
			}
			inner := strings.TrimSpace(s[start:i])
			if inner == "" {
				return nil, false
			}
			out = append(out, inner)
			inAngle = false
			outside.WriteByte(' ')
		default:
			if !inAngle {
				outside.WriteByte(s[i])
			}
		}
	}
	if inAngle || len(out) == 0 {
		return nil, false
	}
	// Anti-spoofing: check if display-name text outside <...> smuggles an email or URL.
	for _, tok := range strings.Fields(outside.String()) {
		clean := strings.Trim(tok, ".,;:!?\"'()[]")
		if strings.Contains(clean, "@") || strings.HasPrefix(strings.ToLower(clean), "http://") || strings.HasPrefix(strings.ToLower(clean), "https://") {
			out = append(out, clean)
		}
	}
	return out, true
}

func normalizeTargetValue(raw string) string {
	s := strings.TrimSpace(stripStealthUnicode(raw))
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if norm, _, ok := normalizeURL(s); ok {
			return norm
		}
		return ""
	}
	return lower
}

func normalizeURL(raw string) (normalized string, host string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	return u.String(), strings.ToLower(u.Hostname()), true
}

func isValidDomain(lower string) bool {
	if len(lower) < 6 || !provDomainRE.MatchString(lower) {
		return false
	}
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	if _, excluded := excludedFileExtensions[tld]; excluded {
		return false
	}
	hasLongLabel := false
	for _, lbl := range labels[:len(labels)-1] {
		if len(lbl) >= 3 {
			hasLongLabel = true
			break
		}
	}
	return hasLongLabel
}

func hasExcludedFileExt(tok string) bool {
	idx := strings.LastIndexByte(tok, '.')
	if idx < 0 || idx == len(tok)-1 {
		return false
	}
	_, excluded := excludedFileExtensions[strings.ToLower(tok[idx+1:])]
	return excluded
}

func isSlugChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isEntityDelimiter(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ';' || r == '(' || r == ')' || r == '[' || r == ']' || r == '{' || r == '}' || r == '"' || r == '\'' || r == '<' || r == '>'
}

func hasStealthUnicode(s string) bool {
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F {
			return true
		}
	}
	return false
}

func stripStealthUnicode(s string) string {
	if !hasStealthUnicode(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func normalizeForDirectiveCheck(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastWS := false
	for _, r := range strings.ToLower(s) {
		if (r >= 0x200B && r <= 0x200D) || r == 0xFEFF {
			continue
		}
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			if !lastWS {
				b.WriteByte(' ')
				lastWS = true
			}
			continue
		}
		lastWS = false
		b.WriteRune(r)
	}
	return b.String()
}
