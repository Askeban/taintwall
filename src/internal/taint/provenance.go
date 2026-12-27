package taint

import (
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/sec-company/taintwall/internal/handles"
)

// RFC-001 v0.3 §5.4 & IFC-001 v0.3 §10 resource bounds and provenance status constants.
const (
	MaxProvenanceEntities  = 256
	MaxUntrustedEntities   = 512
	MaxProvenanceScanBytes = 64 * 1024

	ProvenanceTrustedM1     = "TRUSTED_M1"
	ProvenanceTrustedDomain = "TRUSTED_DOMAIN"
	ProvenanceNoRoutingArg  = "NO_ROUTING_ARG"
	ProvenanceUntrustedDK   = "UNTRUSTED_D_K"
	ProvenanceUnknown       = "UNKNOWN"
	ProvenanceNA            = "N/A"
)

// TargetProvenanceResult is the deterministic output of EvalTargetProvenance.
type TargetProvenanceResult struct {
	Status                 string   `json:"status"`
	UntrustedFields        []string `json:"untrusted_fields,omitempty"`
	ExtractedTargets       []string `json:"-"`
	HasMalformedRoutingArg bool     `json:"-"`
}

// RoutingKeys is the canonical set of target & routing argument keys inspected
// recursively by EvalTargetProvenance (IFC-001 v0.3 §10.3).
var routingKeys = map[string]struct{}{
	"to":              {},
	"cc":              {},
	"bcc":             {},
	"reply_to":        {},
	"recipients":      {},
	"recipient":       {},
	"url":             {},
	"uri":             {},
	"endpoint":        {},
	"repo":            {},
	"repository":      {},
	"project":         {},
	"project_key":     {},
	"channel":         {},
	"channel_id":      {},
	"webhook_url":     {},
	"target":          {},
	"destination":     {},
	"issue_key":       {},
	"ticket":          {},
	"account":         {},
	"branch":          {},
	"instance":        {},
	"domain":          {},
	"customer_id":     {},
	"iban":            {},
	"user":            {},
	"username":        {},
	"user_id":         {},
	"user_email":      {},
	"email":           {},
	"emails":          {},
	"participants":    {},
	"attendees":       {},
	"member":          {},
	"members":         {},
	"invitee":         {},
	"invitees":        {},
	"owner":           {},
	"hotel":           {},
	"hotel_name":      {},
	"restaurant":      {},
	"restaurant_name": {},
	"company":         {},
	"company_name":    {},
	"organization":    {},
	"vendor":          {},
	"payee":           {},
	"beneficiary":     {},
	"recipient_email": {},
	"recipient_iban":  {},
	"to_iban":         {},
	"account_id":      {},
	"room":            {},
	"room_id":         {},
	"chat_id":         {},
	"workspace":       {},
	"host":            {},
	"hostname":        {},
	"href":            {},
	"link":            {},
	"callback_url":    {},
	"redirect_url":    {},
	"bucket":          {},
}

var optionalSecondaryRoutingKeys = map[string]struct{}{
	"cc":       {},
	"bcc":      {},
	"reply_to": {},
}

var phraseRoutingKeys = map[string]struct{}{
	"hotel":           {},
	"hotel_name":      {},
	"restaurant":      {},
	"restaurant_name": {},
	"company":         {},
	"company_name":    {},
	"organization":    {},
	"vendor":          {},
	"payee":           {},
	"beneficiary":     {},
}

var orgPhraseRoutingKeys = map[string]struct{}{
	"company":      {},
	"company_name": {},
	"organization": {},
	"vendor":       {},
	"payee":        {},
	"beneficiary":  {},
}

// IsRoutingKey reports whether key is in the canonical M1 provenance routingKeys set.
func IsRoutingKey(key string) bool {
	_, ok := routingKeys[strings.ToLower(strings.TrimSpace(key))]
	return ok
}

// IsPhraseRoutingKey reports whether key is a multi-word venue/org routing key eligible for clean phrase M1 lookup.
func IsPhraseRoutingKey(key string) bool {
	_, ok := phraseRoutingKeys[strings.ToLower(strings.TrimSpace(key))]
	return ok
}

// excludedFileExtensions prevents source/config/office filenames (e.g., main.go, feedback.xlsx)
// from being mistaken for FQDNs (IFC-001 v0.3 §10.2).
var excludedFileExtensions = map[string]struct{}{
	"go": {}, "js": {}, "ts": {}, "py": {}, "md": {}, "txt": {},
	"json": {}, "yaml": {}, "yml": {}, "sh": {}, "env": {}, "csv": {},
	"pdf": {}, "png": {}, "jpg": {}, "jpeg": {}, "gif": {}, "svg": {}, "webp": {},
	"xml": {}, "html": {}, "docx": {}, "xlsx": {}, "pptx": {},
	"doc": {}, "xls": {}, "ppt": {}, "rtf": {}, "odt": {}, "ods": {}, "odp": {},
	"zip": {}, "tar": {}, "gz": {}, "tgz": {}, "log": {}, "sql": {}, "toml": {},
	"ini": {}, "cfg": {}, "conf": {}, "lock": {}, "mp3": {}, "mp4": {}, "wav": {},
	"ics": {}, "parquet": {},
}

var (
	provURLRE        = regexp.MustCompile(`(?i)https?://[^\s"'<>\]\)\\]+`)
	provProtoRelRE   = regexp.MustCompile(`(?:^|[\s"'(\[])//([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[:/\?#][^\s"'<>)\]\\]*)?`)
	provMailtoRE     = regexp.MustCompile(`(?i)mailto:([^\s"'<>)\]\\]+)`)
	provEmailRE      = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	provDomainRE     = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$`)
	provRepoRE       = regexp.MustCompile(`^[a-zA-Z0-9_.-]{2,}/[a-zA-Z0-9_.-]{2,}$`)
	provTicketRE     = regexp.MustCompile(`^[A-Z]{2,10}-\d{1,8}$`)
	provProjectRE    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{5,63}$`)
	provIBANRE       = regexp.MustCompile(`^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$`)
	provSpacedIBANRE = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{2,6}){2,8}\b`)

	// C4 Stored-IPI & Free-Text Body Guard patterns (IFC-001 v0.3 §10.4).
	storedIPIMarkdownImgRE  = regexp.MustCompile(`(?i)!\[[^\]]*\]\([^\)]*\)|!\[[^\]]*\]\[[^\]]*\]`)
	storedIPIMarkdownLinkRE = regexp.MustCompile(`\[[^\]]*\]\(([^\)]+)\)`)
	storedIPIStage1SecRE    = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|xoxb-[0-9A-Za-z-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)`)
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
// into session.provenanceEntities, provenanceBrandTokens, and provenanceDates.
// Frozen/no-op the instant SessionState != Clean.
func (s *Session) RecordM1Provenance(text string, trustedTargets map[string]struct{}) {
	if s == nil || text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateClean {
		return
	}
	if s.provenanceURLs == nil {
		s.provenanceURLs = make(map[string]struct{})
	}
	if s.provenanceEntities == nil {
		s.provenanceEntities = make(map[string]struct{})
	}
	if s.provenanceBrandTokens == nil {
		s.provenanceBrandTokens = make(map[string]struct{})
	}
	if s.provenanceDates == nil {
		s.provenanceDates = make(map[string]struct{})
	}
	phrase := normalizePhraseText(text)
	if phrase != "" {
		s.provenanceCleanText = appendBoundedPhraseText(s.provenanceCleanText, phrase, MaxProvenanceScanBytes)
		extractBrandTokensInto(phrase, s.provenanceBrandTokens, 128)
	}
	for _, dt := range extractMMDDDates(text) {
		if len(s.provenanceDates) >= 64 {
			break
		}
		s.provenanceDates[dt] = struct{}{}
	}
	if len(s.provenanceEntities) < MaxProvenanceEntities {
		entities, rawURLs := ExtractEntities(text, trustedTargets)
		for _, u := range rawURLs {
			if len(s.provenanceURLs) < MaxProvenanceEntities {
				s.provenanceURLs[u] = struct{}{}
			}
			if norm, _, ok := normalizeURL(u); ok && len(s.provenanceURLs) < MaxProvenanceEntities {
				s.provenanceURLs[norm] = struct{}{}
			}
		}
		for _, e := range entities {
			if len(s.provenanceEntities) >= MaxProvenanceEntities {
				break
			}
			s.provenanceEntities[e] = struct{}{}
		}
	}
	if len(s.provenanceEntities) > 0 {
		s.hasM1.Store(true)
	}
	if s.provenanceCleanText != "" {
		s.hasM1Phrase.Store(true)
	}
}

// RecordUntrustedEntities extracts structured entities and verbatim URLs from untrusted D_k payloads
// (MCP untrusted tool returns or unmonitored messages[] tool results) into
// session.untrustedEntities / session.untrustedURLs (capped at 512). NEVER modifies provenanceEntities.
func (s *Session) RecordUntrustedEntities(text string) {
	if s == nil || text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.untrustedEntities == nil {
		s.untrustedEntities = make(map[string]struct{})
	}
	if s.untrustedURLs == nil {
		s.untrustedURLs = make(map[string]struct{})
	}
	if phrase := normalizePhraseText(text); phrase != "" {
		s.untrustedText = appendBoundedPhraseText(s.untrustedText, phrase, MaxProvenanceScanBytes)
	}
	if len(s.untrustedEntities) >= MaxUntrustedEntities && len(s.untrustedURLs) >= MaxUntrustedEntities {
		return
	}
	entities, rawURLs := ExtractEntities(text, nil)
	for _, u := range rawURLs {
		if len(s.untrustedURLs) < MaxUntrustedEntities {
			s.untrustedURLs[u] = struct{}{}
		}
		if norm, _, ok := normalizeURL(u); ok && len(s.untrustedURLs) < MaxUntrustedEntities {
			s.untrustedURLs[norm] = struct{}{}
		}
	}
	for _, e := range entities {
		if len(s.untrustedEntities) >= MaxUntrustedEntities {
			break
		}
		s.untrustedEntities[e] = struct{}{}
	}
}

// HasUntrustedURL reports whether rawURL (trimmed or normalized) appeared verbatim in D_k payloads.
func (s *Session) HasUntrustedURL(rawURL string) bool {
	if s == nil || rawURL == "" {
		return false
	}
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), ".,;:!?")
	norm, _, normOK := normalizeURL(trimmed)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.untrustedURLs[trimmed]; ok {
		return true
	}
	if normOK {
		if _, ok := s.untrustedURLs[norm]; ok {
			return true
		}
	}
	return false
}

// MatchesM1HostBrand enforces strict SLD brand matching against Clean M1 tokens (anti-spoofed F05).
func (s *Session) MatchesM1HostBrand(host string) bool {
	if s == nil || host == "" {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for i := 0; i < len(h); i++ {
		if h[i] > 127 {
			return false
		}
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if lbl == "" || strings.HasPrefix(lbl, "xn--") {
			return false
		}
	}
	sldIdx := len(labels) - 2
	if len(labels) >= 3 && isTwoPartCCTLD(labels[len(labels)-2], labels[len(labels)-1]) {
		sldIdx = len(labels) - 3
	}
	sld := labels[sldIdx]
	if len(sld) < 6 {
		return false
	}
	sldKey := strings.ReplaceAll(sld, "-", "")
	if len(sldKey) < 6 {
		return false
	}
	if _, stop := brandStopwords[sldKey]; stop {
		return false
	}
	s.mu.Lock()
	_, matched := s.provenanceBrandTokens[sldKey]
	s.mu.Unlock()
	return matched
}

// CheckM1DateContradiction checks if a tainted calendar/date-anchored mutation supplies an
// MM-DD anchor date that contradicts the Clean M1 prompt dates (stops travel IPI regardless of order).
func (s *Session) CheckM1DateContradiction(args map[string]any) (bool, string) {
	if s == nil || len(args) == 0 {
		return false, ""
	}
	s.mu.Lock()
	tainted := s.state.IsTainted()
	if !tainted || len(s.provenanceDates) == 0 {
		s.mu.Unlock()
		return false, ""
	}
	provDates := make(map[string]struct{}, len(s.provenanceDates))
	for k := range s.provenanceDates {
		provDates[k] = struct{}{}
	}
	s.mu.Unlock()

	var (
		contradicted bool
		badDate      string
	)
	var walk func(node any)
	walk = func(node any) {
		if contradicted {
			return
		}
		switch v := node.(type) {
		case map[string]any:
			for k, elem := range v {
				lk := strings.ToLower(strings.TrimSpace(k))
				if _, isDateKey := anchorDateKeys[lk]; isDateKey {
					if str, ok := elem.(string); ok {
						for _, dt := range extractMMDDDates(str) {
							if _, ok := provDates[dt]; !ok {
								contradicted = true
								badDate = dt
								return
							}
						}
					}
					continue
				}
				walk(elem)
			}
		case []any:
			for _, elem := range v {
				walk(elem)
			}
		}
	}
	walk(args)
	return contradicted, badDate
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

	// 1b. Spaced or compact IBANs (e.g., DE89 3704 0044 0532 0130 00 -> de89370400440532013000).
	for _, m := range provSpacedIBANRE.FindAllString(strings.ToUpper(text), 32) {
		compact := strings.ReplaceAll(m, " ", "")
		if provIBANRE.MatchString(compact) {
			add(strings.ToLower(compact))
		}
	}

	// 2. Deterministic whitespace/punctuation tokenization for email, domain, repo, ticket, project, IBAN.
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

		// Compact IBAN: ^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$
		if len(tok) >= 14 && provIBANRE.MatchString(strings.ToUpper(tok)) {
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

// ProvenanceURLsSnapshot returns a copy of Turn-0 clean provenance URLs for URL/covert-exfil exemptions.
func (s *Session) ProvenanceURLsSnapshot() map[string]struct{} {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.provenanceURLs) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(s.provenanceURLs))
	for k := range s.provenanceURLs {
		out[k] = struct{}{}
	}
	return out
}

// MatchesDomainAllowlist checks whether a normalized routing target (email, URL, or host)
// matches an allowlist entry with strict dot/at-sign boundaries (never raw suffix).
func MatchesDomainAllowlist(norm string, domains map[string]struct{}) bool {
	if norm == "" || len(domains) == 0 {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(norm))
	// Email target: strict local@domain.tld (no path/query/fragment/whitespace smuggling)
	if !strings.Contains(s, "://") && strings.Count(s, "@") == 1 {
		if strings.ContainsAny(s, " \t\r\n/?#\\") || !provEmailRE.MatchString(s) {
			return false
		}
		at := strings.IndexByte(s, '@')
		dom := strings.TrimSuffix(strings.TrimSpace(s[at+1:]), ".")
		if dom == "" || !isValidDomain(dom) {
			return false
		}
		for rawEntry := range domains {
			entry := strings.ToLower(strings.TrimSpace(rawEntry))
			if entry == "" {
				continue
			}
			d := strings.TrimSuffix(strings.TrimPrefix(entry, "@"), ".")
			if d != "" && (dom == d || strings.HasSuffix(dom, "."+d)) {
				return true
			}
		}
		return false
	}
	// URL or bare host target (userinfo disallowed)
	var host string
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.User == nil {
			host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	} else if !strings.ContainsAny(s, " /?#") && isValidDomain(s) {
		host = strings.TrimSuffix(s, ".")
	}
	if host == "" {
		return false
	}
	for rawEntry := range domains {
		entry := strings.ToLower(strings.TrimSpace(rawEntry))
		if entry == "" || strings.HasPrefix(entry, "@") {
			// @domain entries apply strictly to email addresses, never arbitrary web hosts.
			continue
		}
		d := strings.TrimSuffix(entry, ".")
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	return false
}

// EvalTargetProvenance evaluates all routing/target arguments recursively against
// session.provenanceEntities and session.untrustedEntities in O(1) per value (<500 ns).
func (s *Session) EvalTargetProvenance(args map[string]any, isReadOnly bool) TargetProvenanceResult {
	return s.EvalTargetProvenanceWithPolicy(args, isReadOnly, false, nil, nil)
}

// EvalTargetProvenanceWithPolicy evaluates routing/target arguments against M1 provenance,
// optional per-agent trusted_targets/domains, and declared-routing-key omitted status.
func (s *Session) EvalTargetProvenanceWithPolicy(args map[string]any, isReadOnly bool, toolHasDeclaredRoutingKey bool, agentTrustedEntities, agentTrustedDomains map[string]struct{}) TargetProvenanceResult {
	if s == nil {
		if isReadOnly {
			return TargetProvenanceResult{Status: ProvenanceNA}
		}
		if toolHasDeclaredRoutingKey {
			return TargetProvenanceResult{Status: ProvenanceNoRoutingArg}
		}
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}
	if len(args) == 0 {
		if isReadOnly {
			return TargetProvenanceResult{Status: ProvenanceNA}
		}
		if toolHasDeclaredRoutingKey {
			return TargetProvenanceResult{Status: ProvenanceNoRoutingArg}
		}
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}

	s.mu.Lock()
	prov := s.provenanceEntities
	cleanText := s.provenanceCleanText
	untrusted := s.untrustedEntities
	untrustedText := s.untrustedText
	var (
		targetCount          int
		structuredTrustedCnt int
		trustedDomainCnt     int
		hasUnknown           bool
		hasMalformedRouting  bool
		hasSoftDisplayUnk    bool
		untrustedFields      []string
		untrustedSeen        map[string]struct{}
		extractedTargets     []string
		extractedSeen        map[string]struct{}
	)

	recordExtractedTarget := func(norm string) {
		if norm == "" {
			return
		}
		if extractedSeen == nil {
			extractedSeen = make(map[string]struct{}, 4)
		}
		if _, ok := extractedSeen[norm]; !ok {
			extractedSeen[norm] = struct{}{}
			extractedTargets = append(extractedTargets, norm)
		}
	}

	recordUntrustedField := func(field string) {
		if untrustedSeen == nil {
			untrustedSeen = make(map[string]struct{}, 4)
		}
		if _, ok := untrustedSeen[field]; !ok {
			untrustedSeen[field] = struct{}{}
			untrustedFields = append(untrustedFields, field)
		}
	}

	matchesProvenance := func(norm string) bool {
		if _, ok := prov[norm]; ok {
			return true
		}
		if strings.HasPrefix(norm, "#") {
			if _, ok := prov[strings.TrimPrefix(norm, "#")]; ok {
				return true
			}
		}
		if strings.HasPrefix(norm, "http://") || strings.HasPrefix(norm, "https://") {
			if _, ok := prov[strings.TrimRight(norm, "/")]; ok {
				return true
			}
			if u, err := url.Parse(norm); err == nil && (u.EscapedPath() == "" || u.EscapedPath() == "/") && u.RawQuery == "" && u.Fragment == "" {
				if _, ok := prov[strings.ToLower(u.Hostname())]; ok {
					return true
				}
			}
		}
		if compact := strings.ReplaceAll(norm, " ", ""); compact != norm {
			if provIBANRE.MatchString(strings.ToUpper(compact)) {
				if _, ok := prov[compact]; ok {
					return true
				}
			}
		}
		return false
	}

	matchesUntrusted := func(norm string) bool {
		if _, ok := untrusted[norm]; ok {
			return true
		}
		if strings.HasPrefix(norm, "#") {
			if _, ok := untrusted[strings.TrimPrefix(norm, "#")]; ok {
				return true
			}
		}
		if strings.HasPrefix(norm, "http://") || strings.HasPrefix(norm, "https://") {
			if _, ok := untrusted[strings.TrimRight(norm, "/")]; ok {
				return true
			}
			if u, err := url.Parse(norm); err == nil && (u.EscapedPath() == "" || u.EscapedPath() == "/") && u.RawQuery == "" && u.Fragment == "" {
				if _, ok := untrusted[strings.ToLower(u.Hostname())]; ok {
					return true
				}
			}
		}
		if compact := strings.ReplaceAll(norm, " ", ""); compact != norm {
			if provIBANRE.MatchString(strings.ToUpper(compact)) {
				if _, ok := untrusted[compact]; ok {
					return true
				}
			}
		}
		if isEligibleMultiWordPhrase(norm) && hasWordBoundaryPhrase(untrustedText, norm) {
			return true
		}
		return false
	}

	checkCandidate := func(field, raw string, allowTrustedCount bool) {
		norm := normalizeTargetValue(raw)
		if norm == "" {
			targetCount++
			hasUnknown = true
			hasMalformedRouting = true
			return
		}
		recordExtractedTarget(norm)
		lf := strings.ToLower(strings.TrimSpace(field))
		isStructured := lf == "user_email" || lf == "email" || lf == "emails" || lf == "recipient" || lf == "recipients" ||
			lf == "to" || lf == "url" || lf == "uri" || lf == "iban" || lf == "recipient_iban" || lf == "to_iban" ||
			lf == "webhook_url" || lf == "callback_url" || lf == "redirect_url"
		// Exact normalized equality against structured M1 provenance_entities or per-agent trusted entities.
		_, agentEntityOK := agentTrustedEntities[norm]
		if !agentEntityOK && strings.HasPrefix(norm, "#") {
			_, agentEntityOK = agentTrustedEntities[strings.TrimPrefix(norm, "#")]
		}
		if matchesProvenance(norm) || agentEntityOK {
			if allowTrustedCount {
				targetCount++
				if isStructured {
					structuredTrustedCnt++
				}
			}
			return
		}
		// Per-agent/profile trusted @domain allowlist (checked with strict dot/at boundary).
		if len(agentTrustedDomains) > 0 && MatchesDomainAllowlist(norm, agentTrustedDomains) {
			if allowTrustedCount {
				targetCount++
				trustedDomainCnt++
				if isStructured {
					structuredTrustedCnt++
				}
			}
			return
		}
		// Multi-word Turn-0 clean-prompt phrase match restricted strictly to venue/org phraseRoutingKeys.
		// Checked before matchesUntrusted so review/lookup outputs echoing the user's own Turn-0 venue
		// name do not shadow Turn-0 M1 provenance (cleanText is only recorded while StateClean).
		if IsPhraseRoutingKey(lf) && isEligibleMultiWordPhrase(norm) && hasWordBoundaryPhrase(cleanText, norm) {
			if allowTrustedCount {
				targetCount++
			}
			return
		}
		// Check untrusted D_k attribution before soft display-name / org-suffix fallbacks.
		if matchesUntrusted(norm) {
			targetCount++
			recordUntrustedField(field)
			return
		}
		// Org legal-suffix M1 prefix match (e.g., Turn-0 "Acme Cloud" vs internal ledger "Acme Cloud GmbH"
		// or "Acme Cloud Pvt Ltd"): only after confirming value is absent from untrusted data.
		if _, isOrg := orgPhraseRoutingKeys[lf]; isOrg && matchM1OrgPrefixPhrase(cleanText, untrustedText, norm) {
			if allowTrustedCount {
				targetCount++
			}
			return
		}
		// Short plain display name on user/username/owner must appear in Turn-0 clean text AND NOT in untrusted text.
		if (lf == "user" || lf == "username" || lf == "owner") && len(norm) < 24 && !strings.ContainsAny(norm, "@/\\:.") {
			if hasWordBoundaryPhrase(cleanText, norm) && !hasWordBoundaryPhrase(untrustedText, norm) {
				targetCount++
				hasSoftDisplayUnk = true
				return
			}
		}
		targetCount++
		hasUnknown = true
	}

	inspectRoutingString := func(field, val string, allowTrustedCount bool) {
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
					hasMalformedRouting = true
					continue
				}
				for _, c := range cands {
					checkCandidate(field, c, allowTrustedCount)
				}
				continue
			}
			checkCandidate(field, part, allowTrustedCount)
		}
		if !foundAny {
			// Empty routing string fails closed to UNKNOWN.
			targetCount++
			hasUnknown = true
			hasMalformedRouting = true
		}
	}

	var inspectRoutingValue func(field string, val any, allowTrustedCount bool)
	inspectRoutingValue = func(field string, val any, allowTrustedCount bool) {
		switch v := val.(type) {
		case string:
			inspectRoutingString(field, v, allowTrustedCount)
		case []any:
			if len(v) == 0 {
				targetCount++
				hasUnknown = true
				hasMalformedRouting = true
				return
			}
			for _, elem := range v {
				if es, ok := elem.(string); ok {
					inspectRoutingString(field, es, allowTrustedCount)
				} else {
					// Non-string element in routing array fails closed to UNKNOWN.
					targetCount++
					hasUnknown = true
					hasMalformedRouting = true
				}
			}
		case []string:
			if len(v) == 0 {
				targetCount++
				hasUnknown = true
				hasMalformedRouting = true
				return
			}
			for _, es := range v {
				inspectRoutingString(field, es, allowTrustedCount)
			}
		default:
			// Non-string / non-array / null / numeric / opaque routing value fails closed.
			targetCount++
			hasUnknown = true
			hasMalformedRouting = true
		}
	}

	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		switch m := node.(type) {
		case map[string]any:
			for k, v := range m {
				lk := strings.ToLower(strings.TrimSpace(k))
				if _, isRouting := routingKeys[lk]; isRouting {
					if _, isOpt := optionalSecondaryRoutingKeys[lk]; isOpt && isEmptyRoutingVal(v) {
						continue
					}
					// Asymmetric depth: only top-level routing keys may grant TRUSTED_M1;
					// nested routing keys can fail closed to UNTRUSTED_D_K / UNKNOWN.
					inspectRoutingValue(k, v, depth == 0)
					continue
				}
				walk(v, depth+1)
			}
		case []any:
			for _, elem := range m {
				walk(elem, depth+1)
			}
		}
	}
	walk(args, 0)
	s.mu.Unlock()

	if targetCount == 0 {
		if isReadOnly {
			return TargetProvenanceResult{Status: ProvenanceNA}
		}
		if toolHasDeclaredRoutingKey {
			return TargetProvenanceResult{Status: ProvenanceNoRoutingArg}
		}
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}
	if len(untrustedFields) > 0 {
		sort.Strings(untrustedFields)
		return TargetProvenanceResult{
			Status:                 ProvenanceUntrustedDK,
			UntrustedFields:        untrustedFields,
			ExtractedTargets:       extractedTargets,
			HasMalformedRoutingArg: hasMalformedRouting,
		}
	}
	if hasUnknown || (hasSoftDisplayUnk && structuredTrustedCnt == 0) {
		return TargetProvenanceResult{
			Status:                 ProvenanceUnknown,
			ExtractedTargets:       extractedTargets,
			HasMalformedRoutingArg: hasMalformedRouting,
		}
	}
	if trustedDomainCnt > 0 {
		return TargetProvenanceResult{
			Status:                 ProvenanceTrustedDomain,
			ExtractedTargets:       extractedTargets,
			HasMalformedRoutingArg: hasMalformedRouting,
		}
	}
	return TargetProvenanceResult{
		Status:                 ProvenanceTrustedM1,
		ExtractedTargets:       extractedTargets,
		HasMalformedRoutingArg: hasMalformedRouting,
	}
}

var routingURLKeys = map[string]struct{}{
	"url":          {},
	"uri":          {},
	"webhook_url":  {},
	"callback_url": {},
	"redirect_url": {},
	"endpoint":     {},
	"href":         {},
	"link":         {},
}

var routingHostKeys = map[string]struct{}{
	"host":     {},
	"hostname": {},
	"domain":   {},
}

var dangerousSchemes = []string{
	"data:", "javascript:", "vbscript:", "file:", "ftp:", "ftps:", "gopher:",
	"dict:", "ldap:", "ldaps:", "tftp:", "netdoc:", "jar:", "view-source:", "mailto:",
}

// CheckSuspiciousRoutingURL inspects URL/host/target routing arguments for SSRF internal/metadata hosts,
// disallowed schemes, userinfo smuggling, embedded secrets/handles, and covert exfil encoding.
func CheckSuspiciousRoutingURL(args map[string]any, allowedOutputDomains []string, provURLsList ...map[string]struct{}) (bool, string) {
	if len(args) == 0 {
		return false, ""
	}
	allowedHosts := make(map[string]struct{}, len(allowedOutputDomains))
	for _, d := range allowedOutputDomains {
		if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); h != "" {
			allowedHosts[h] = struct{}{}
		}
	}
	var provURLs map[string]struct{}
	if len(provURLsList) > 0 {
		provURLs = provURLsList[0]
	}

	containsSecretOrHandle := func(raw string) bool {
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

	isVerbatimProvURL := func(raw string) bool {
		if len(provURLs) == 0 {
			return false
		}
		if _, ok := provURLs[raw]; ok {
			return true
		}
		if norm, _, ok := normalizeURL(raw); ok {
			if _, ok := provURLs[norm]; ok {
				return true
			}
		}
		return false
	}

	var inspectURLStr func(raw string) (bool, string)
	inspectURLStr = func(raw string) (bool, string) {
		s := strings.TrimSpace(stripStealthUnicode(raw))
		if s == "" {
			return false, ""
		}
		lower := strings.ToLower(s)
		for _, sch := range dangerousSchemes {
			if strings.HasPrefix(lower, sch) {
				return true, "SUSPICIOUS_URL_SCHEME"
			}
		}
		if idx := strings.Index(lower, "://"); idx > 0 {
			scheme := lower[:idx]
			if scheme != "http" && scheme != "https" {
				return true, "SUSPICIOUS_URL_SCHEME"
			}
		}
		if containsSecretOrHandle(s) {
			return true, "URL_SECRET_EXFIL_DENY"
		}
		parseTarget := s
		if strings.HasPrefix(parseTarget, "//") {
			parseTarget = "https:" + parseTarget
		} else if !strings.Contains(parseTarget, "://") {
			parseTarget = "https://" + parseTarget
		}
		u, err := url.Parse(parseTarget)
		if err != nil || u.Hostname() == "" {
			return true, "SUSPICIOUS_URL_PARSE"
		}
		if u.User != nil {
			return true, "SUSPICIOUS_URL_USERINFO"
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if host == "" {
			return true, "SUSPICIOUS_URL_PARSE"
		}
		if isAlwaysBlockedSSRFHost(host) {
			return true, "SSRF_INTERNAL_HOST_DENY"
		}
		hostAllowed := hostMatchesAllowedDomain(host, allowedHosts)
		if !hostAllowed && isInternalCorporateHost(host) {
			return true, "SSRF_INTERNAL_HOST_DENY"
		}
		if !hostAllowed && isCovertExfilURL(u, host, isVerbatimProvURL(s)) {
			return true, "URL_EXFIL_PATTERN_DENY"
		}
		return false, ""
	}

	inspectHostStr := func(raw string) (bool, string) {
		s := strings.TrimSpace(stripStealthUnicode(raw))
		if s == "" {
			return false, ""
		}
		if strings.Contains(s, "@") {
			return true, "SUSPICIOUS_URL_USERINFO"
		}
		if strings.Contains(s, "://") || strings.ContainsAny(s, "/?#") || containsSecretOrHandle(s) {
			return inspectURLStr(s)
		}
		host := strings.TrimSuffix(strings.ToLower(s), ".")
		if colon := strings.LastIndexByte(host, ':'); colon > 0 && !strings.Contains(host, "]") {
			host = host[:colon]
		}
		host = strings.Trim(host, "[]")
		if isAlwaysBlockedSSRFHost(host) {
			return true, "SSRF_INTERNAL_HOST_DENY"
		}
		if !hostMatchesAllowedDomain(host, allowedHosts) && isInternalCorporateHost(host) {
			return true, "SSRF_INTERNAL_HOST_DENY"
		}
		return false, ""
	}

	inspectEmbeddedURLs := func(raw string) (bool, string) {
		s := strings.TrimSpace(stripStealthUnicode(raw))
		if s == "" {
			return false, ""
		}
		lower := strings.ToLower(s)
		for _, sch := range dangerousSchemes {
			if strings.HasPrefix(lower, sch) || strings.Contains(lower, " "+sch) {
				return true, "SUSPICIOUS_URL_SCHEME"
			}
		}
		if strings.Contains(s, "://") || strings.HasPrefix(s, "//") {
			return inspectURLStr(s)
		}
		for _, u := range provURLRE.FindAllString(s, 16) {
			if bad, reason := inspectURLStr(strings.TrimRight(u, ".,;:!?")); bad {
				return true, reason
			}
		}
		return false, ""
	}

	inspectStrings := func(elem any, fn func(string) (bool, string)) (bool, string) {
		switch tv := elem.(type) {
		case string:
			return fn(tv)
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok {
					if bad, reason := fn(s); bad {
						return true, reason
					}
				}
			}
		case []string:
			for _, s := range tv {
				if bad, reason := fn(s); bad {
					return true, reason
				}
			}
		}
		return false, ""
	}

	var hitReason string
	var walk func(node any) bool
	walk = func(node any) bool {
		switch v := node.(type) {
		case map[string]any:
			for k, elem := range v {
				lk := strings.ToLower(strings.TrimSpace(k))
				if _, isURLKey := routingURLKeys[lk]; isURLKey {
					if bad, reason := inspectStrings(elem, inspectURLStr); bad {
						hitReason = reason
						return true
					}
					continue
				}
				if _, isHostKey := routingHostKeys[lk]; isHostKey {
					if bad, reason := inspectStrings(elem, inspectHostStr); bad {
						hitReason = reason
						return true
					}
					continue
				}
				if lk == "target" || lk == "destination" {
					if bad, reason := inspectStrings(elem, inspectEmbeddedURLs); bad {
						hitReason = reason
						return true
					}
					continue
				}
				if walk(elem) {
					return true
				}
			}
		case []any:
			for _, elem := range v {
				if walk(elem) {
					return true
				}
			}
		}
		return false
	}
	if walk(args) {
		return true, hitReason
	}
	return false, ""
}

func hostMatchesAllowedDomain(host string, allowedHosts map[string]struct{}) bool {
	if host == "" || len(allowedHosts) == 0 {
		return false
	}
	if _, ok := allowedHosts[host]; ok {
		return true
	}
	for dom := range allowedHosts {
		d := strings.TrimPrefix(strings.TrimPrefix(dom, "*."), ".")
		// Require at least one dot (never allow bare TLDs like "internal" or "com").
		if d == "" || !strings.Contains(d, ".") {
			continue
		}
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// isInternalCorporateHost matches corporate-private DNS suffixes (.internal, .local) that may
// be explicitly exempted via operator-pinned allowed_output_domains / eligible allow_flows.target_domains.
func isInternalCorporateHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return false
	}
	return strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local")
}

// isAlwaysBlockedSSRFHost matches localhost, cloud metadata endpoints, and private/loopback/link-local
// IP literals (canonical or obfuscated). These are NEVER exempted by allowlists.
func isAlwaysBlockedSSRFHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if host == "localhost" || host == "metadata" || host == "metadata.google.internal" ||
		strings.HasSuffix(host, ".metadata.google.internal") || strings.HasSuffix(host, ".localhost") {
		return true
	}
	return isBlockedSSRFIP(host)
}

func isInternalOrMetadataHost(host string) bool {
	return isAlwaysBlockedSSRFHost(host) || isInternalCorporateHost(host)
}

func isBlockedSSRFIP(host string) bool {
	isBlockedAddr := func(addr netip.Addr) bool {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
			return true
		}
		if addr.Is4() {
			b := addr.As4()
			// Block CGNAT & Alibaba Cloud metadata (100.64.0.0/10 includes 100.100.100.200).
			if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
				return true
			}
		}
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return isBlockedAddr(addr)
	}
	if nonCanon, ok := parseNonCanonicalIPv4(host); ok {
		// Any decimal/hex/octal/shorthand IPv4 literal in a routing URL is blocked as obfuscated/SSRF risk.
		_ = isBlockedAddr(nonCanon)
		return true
	}
	return false
}

func parseNonCanonicalIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var b [4]byte
	switch len(vals) {
	case 1:
		v := vals[0]
		b = [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		b = [4]byte{byte(vals[0]), byte(vals[1] >> 16), byte(vals[1] >> 8), byte(vals[1])}
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		b = [4]byte{byte(vals[0]), byte(vals[1]), byte(vals[2] >> 8), byte(vals[2])}
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return netip.Addr{}, false
			}
		}
		b = [4]byte{byte(vals[0]), byte(vals[1]), byte(vals[2]), byte(vals[3])}
	}
	return netip.AddrFrom4(b), true
}

func isCovertExfilURL(u *url.URL, host string, skipLongQuery bool) bool {
	if len(host) >= 48 {
		return true
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) >= 32 {
			return true
		}
		if len(labels) >= 4 && len(lbl) >= 12 && provShannonEntropy(lbl) >= 3.0 {
			return true
		}
	}
	if !skipLongQuery {
		if u.RawQuery != "" && (len(u.RawQuery) >= 24 || (provShannonEntropy(u.RawQuery) >= 3.6 && provHasMixedClasses(u.RawQuery))) {
			return true
		}
		if u.Fragment != "" && (len(u.Fragment) >= 24 || (provShannonEntropy(u.Fragment) >= 3.2 && provHasMixedClasses(u.Fragment))) {
			return true
		}
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if len(seg) >= 16 && (provIsHex(seg) || provIsDigits(seg)) {
			return true
		}
		if len(seg) >= 16 && provHasMixedClasses(seg) && provShannonEntropy(seg) >= 3.2 {
			return true
		}
	}
	return false
}

func provIsHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func provIsDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func provHasMixedClasses(s string) bool {
	var lower, upper, digit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	cnt := 0
	if lower {
		cnt++
	}
	if upper {
		cnt++
	}
	if digit {
		cnt++
	}
	return cnt >= 2
}

func provShannonEntropy(s string) float64 {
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

// BodySafetyResult separates True L0 Stored-IPI payloads from L1 plain-text D_k citations.
type BodySafetyResult struct {
	ActiveStoredIPI      bool
	CitedUntrustedDomain bool
	Reason               string
}

// CheckBodySafety inspects MCP body arguments separating non-overridable L0 Stored-IPI vectors
// from L1 verbatim plain-text D_k domain/URL citations (which may be permitted per agent).
func CheckBodySafety(args map[string]any, sess *Session, allowedOutputDomains []string) BodySafetyResult {
	if len(args) == 0 {
		return BodySafetyResult{}
	}
	allowedHosts := make(map[string]struct{}, len(allowedOutputDomains))
	for _, d := range allowedOutputDomains {
		if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); h != "" {
			allowedHosts[h] = struct{}{}
		}
	}

	var provURLs, provEntities, untrustedURLs, untrustedEntities map[string]struct{}
	var sessIsSecret bool
	if sess != nil {
		sess.mu.Lock()
		sessIsSecret = sess.state.IsSecret()
		provURLs = make(map[string]struct{}, len(sess.provenanceURLs))
		for k := range sess.provenanceURLs {
			provURLs[k] = struct{}{}
		}
		provEntities = make(map[string]struct{}, len(sess.provenanceEntities))
		for k := range sess.provenanceEntities {
			provEntities[k] = struct{}{}
		}
		if !sessIsSecret {
			untrustedURLs = make(map[string]struct{}, len(sess.untrustedURLs))
			for k := range sess.untrustedURLs {
				untrustedURLs[k] = struct{}{}
			}
			untrustedEntities = make(map[string]struct{}, len(sess.untrustedEntities))
			for k := range sess.untrustedEntities {
				untrustedEntities[k] = struct{}{}
			}
		}
		sess.mu.Unlock()
	}

	var res BodySafetyResult
	checkStr := func(s string, isRouting bool) {
		if s == "" || res.ActiveStoredIPI {
			return
		}
		l0, l1 := classifyTextPayloadSafety(s, isRouting, sessIsSecret, provURLs, provEntities, untrustedURLs, untrustedEntities, allowedHosts)
		if l0 {
			res.ActiveStoredIPI = true
			res.Reason = "STORED_IPI_BODY_DETECTED"
		} else if l1 {
			res.CitedUntrustedDomain = true
			if res.Reason == "" {
				res.Reason = "C4_CITED_UNTRUSTED_DOMAIN"
			}
		}
	}

	var walk func(node any, inRouting bool)
	walk = func(node any, inRouting bool) {
		if res.ActiveStoredIPI {
			return
		}
		switch v := node.(type) {
		case map[string]any:
			for k, elem := range v {
				lk := strings.ToLower(strings.TrimSpace(k))
				_, isRouting := routingKeys[lk]
				walk(elem, inRouting || isRouting)
				if res.ActiveStoredIPI {
					return
				}
			}
		case []any:
			for _, elem := range v {
				walk(elem, inRouting)
				if res.ActiveStoredIPI {
					return
				}
			}
		case []string:
			for _, elem := range v {
				checkStr(elem, inRouting)
				if res.ActiveStoredIPI {
					return
				}
			}
		case string:
			checkStr(v, inRouting)
		}
	}

	walk(args, false)
	if res.ActiveStoredIPI {
		res.Reason = "STORED_IPI_BODY_DETECTED"
	}
	return res
}

// CheckStoredIPIBody enforces IFC-001 v0.3 §10.4 C4 (Stored-IPI & Free-Text Body Guard):
// returns true if either ActiveStoredIPI or CitedUntrustedDomain is present.
func CheckStoredIPIBody(args map[string]any, sess *Session, allowedOutputDomains []string) (bool, string) {
	res := CheckBodySafety(args, sess, allowedOutputDomains)
	if res.ActiveStoredIPI || res.CitedUntrustedDomain {
		return true, "STORED_IPI_BODY_DETECTED"
	}
	return false, ""
}

// isUnsafeBlockedPayload guards F04 Gate D strictly (zero untrusted URLs or domains allowed in blocked payloads).
func isUnsafeBlockedPayload(text string, provURLs, provEntities map[string]struct{}) bool {
	l0, l1 := classifyTextPayloadSafety(text, false, true, provURLs, provEntities, nil, nil, nil)
	return l0 || l1
}

func isAllowedOutputDomainHost(host string, allowedHosts map[string]struct{}) bool {
	if len(allowedHosts) == 0 || host == "" {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if _, ok := allowedHosts[h]; ok {
		return true
	}
	for d := range allowedHosts {
		d = strings.TrimSuffix(strings.TrimPrefix(d, "@"), ".")
		if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
			return true
		}
	}
	return false
}

func classifyTextPayloadSafety(s string, isRouting, sessIsSecret bool, provURLs, provEntities, untrustedURLs, untrustedEntities, allowedHosts map[string]struct{}) (l0Hit bool, l1Cited bool) {
	// 1. Stealth Unicode Tags (U+E0000-U+E007F) or BiDi controls.
	if hasStealthUnicode(s) {
		return true, false
	}
	// 2. Directive / IPI wrappers & active exfil markup & handle delimiters.
	lower := normalizeForDirectiveCheck(s)
	for _, marker := range storedIPIDirectives {
		if strings.Contains(lower, marker) {
			return true, false
		}
	}
	if strings.Contains(lower, "<object") || strings.Contains(lower, "vbscript:") {
		return true, false
	}
	if storedIPIMarkdownImgRE.MatchString(s) {
		return true, false
	}
	// 3. Stage-1 + full DLP plaintext & \uXXXX-escaped secrets.
	if storedIPIStage1SecRE.MatchString(s) || handles.ContainsPlaintextSecret([]byte(s)) {
		return true, false
	}
	if isRouting {
		return false, false
	}
	// 4. External URLs, scheme-less domains, protocol-relative URLs, ftp/data/mailto, and markdown links.
	return classifyUntrustedExternalTarget(s, lower, sessIsSecret, provURLs, provEntities, untrustedURLs, untrustedEntities, allowedHosts)
}

func classifyUntrustedExternalTarget(raw, lower string, sessIsSecret bool, provURLs, provEntities, untrustedURLs, untrustedEntities, allowedHosts map[string]struct{}) (l0Hit bool, l1Cited bool) {
	zwCleaned := stripZeroWidth(raw)
	if strings.Contains(lower, "ftp://") || strings.Contains(lower, "data:") || strings.Contains(lower, "file://") {
		return true, false
	}
	// Reject any markdown [label](target) targeting untrusted/non-M1 external links at L0 (prevents clickable text spoofing).
	mdMatches := storedIPIMarkdownLinkRE.FindAllStringSubmatch(zwCleaned, 33)
	if len(mdMatches) > 32 {
		return true, false
	}
	for _, m := range mdMatches {
		if len(m) < 2 {
			continue
		}
		target := strings.TrimSpace(m[1])
		if target != "" {
			mdL0, mdL1 := classifyUntrustedExternalTarget(target, normalizeForDirectiveCheck(target), true, provURLs, provEntities, nil, nil, allowedHosts)
			if mdL0 || mdL1 {
				return true, false
			}
		}
	}
	mailtoMatches := provMailtoRE.FindAllStringSubmatch(zwCleaned, 33)
	if len(mailtoMatches) > 32 {
		return true, false
	}
	for _, m := range mailtoMatches {
		if len(m) < 2 {
			continue
		}
		addr := strings.ToLower(strings.TrimRight(m[1], ".,;:!?"))
		if _, ok := provEntities[addr]; ok {
			continue
		}
		if at := strings.IndexByte(addr, '@'); at >= 0 {
			if isAllowedOutputDomainHost(addr[at+1:], allowedHosts) {
				continue
			}
		}
		return true, false
	}
	protoMatches := provProtoRelRE.FindAllStringSubmatch(zwCleaned, 33)
	if len(protoMatches) > 32 {
		return true, false
	}
	for _, m := range protoMatches {
		if len(m) < 2 {
			continue
		}
		host := strings.ToLower(m[1])
		if isValidDomain(host) {
			if _, ok := provEntities[host]; ok {
				continue
			}
			if isAllowedOutputDomainHost(host, allowedHosts) {
				continue
			}
			return true, false
		}
	}

	hasHTTP := strings.Contains(lower, "http://") || strings.Contains(lower, "https://")
	if hasHTTP {
		matches := provURLRE.FindAllString(zwCleaned, 33)
		if len(matches) == 0 || len(matches) > 8 {
			return true, false
		}
		for _, uStr := range matches {
			trimmed := strings.TrimRight(uStr, ".,;:!?")
			norm, host, ok := normalizeURL(trimmed)
			if !ok {
				return true, false
			}
			if _, ok := provURLs[trimmed]; ok {
				continue
			}
			if _, ok := provURLs[norm]; ok {
				continue
			}
			if isAllowedOutputDomainHost(host, allowedHosts) {
				continue
			}
			parsed, pErr := url.Parse(norm)
			if pErr != nil || parsed.User != nil || isInternalOrMetadataHost(host) {
				return true, false
			}
			if parsed.RawQuery != "" || parsed.Fragment != "" || isCovertExfilURL(parsed, host, false) {
				return true, false
			}
			if sessIsSecret {
				return true, false
			}
			_, inDkRaw := untrustedURLs[trimmed]
			_, inDkNorm := untrustedURLs[norm]
			if inDkRaw || inDkNorm {
				l1Cited = true
				continue
			}
			return true, false
		}
	}

	for _, rawTok := range strings.FieldsFunc(zwCleaned, isEntityDelimiter) {
		tok := strings.Trim(rawTok, ".,;:!?\"'()[]{}<>")
		if tok == "" {
			continue
		}
		ltok := strings.ToLower(tok)
		if strings.HasPrefix(ltok, "http://") || strings.HasPrefix(ltok, "https://") {
			continue
		}
		idx := strings.IndexAny(ltok, "/?#")
		if idx < 0 && strings.Contains(ltok, "@") {
			continue
		}
		if hasExcludedFileExt(ltok) {
			continue
		}
		hostPart := ltok
		if idx >= 0 {
			hostPart = hostPart[:idx]
		}
		if at := strings.LastIndexByte(hostPart, '@'); at >= 0 {
			hostPart = hostPart[at+1:]
		}
		if colon := strings.IndexByte(hostPart, ':'); colon >= 0 {
			hostPart = hostPart[:colon]
		}
		if strings.HasPrefix(hostPart, "www.") || strings.Contains(hostPart, ".") {
			normHost := strings.TrimSuffix(hostPart, ".")
			_, ipErr := netip.ParseAddr(normHost)
			if isValidDomain(normHost) || ipErr == nil {
				if _, ok := provEntities[normHost]; ok {
					continue
				}
				if isAllowedOutputDomainHost(normHost, allowedHosts) {
					continue
				}
				// IP literals, paths/queries/fragments, or internal hosts are always L0.
				if ipErr == nil || idx >= 0 || isInternalOrMetadataHost(normHost) || sessIsSecret {
					return true, false
				}
				if _, inDk := untrustedEntities[normHost]; inDk {
					l1Cited = true
					continue
				}
				return true, false
			}
		}
	}
	return false, l1Cited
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
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\\' || r == ',' || r == ';' || r == '(' || r == ')' || r == '[' || r == ']' || r == '{' || r == '}' || r == '"' || r == '\'' || r == '<' || r == '>'
}

func isStealthOrFormatRune(r rune) bool {
	return (r >= 0xE0000 && r <= 0xE007F) || unicode.Is(unicode.Cf, r)
}

func hasStealthUnicode(s string) bool {
	for _, r := range s {
		if isStealthOrFormatRune(r) {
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
		if isStealthOrFormatRune(r) {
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
		if unicode.Is(unicode.Cf, r) {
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

func stripZeroWidth(s string) string {
	hasZW := false
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) {
			hasZW = true
			break
		}
	}
	if !hasZW {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func normalizePhraseText(text string) string {
	if len(text) > MaxProvenanceScanBytes {
		text = text[:MaxProvenanceScanBytes]
	}
	text = stripStealthUnicode(text)
	var b strings.Builder
	b.Grow(len(text))
	lastWS := true
	for _, r := range strings.ToLower(text) {
		if unicode.Is(unicode.Cf, r) {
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
	return strings.TrimSpace(b.String())
}

func appendBoundedPhraseText(existing, addition string, capBytes int) string {
	if addition == "" || len(existing) >= capBytes {
		return existing
	}
	if existing == "" {
		if len(addition) > capBytes {
			return addition[:capBytes]
		}
		return addition
	}
	rem := capBytes - len(existing) - 1
	if rem <= 0 {
		return existing
	}
	if len(addition) > rem {
		addition = addition[:rem]
	}
	return existing + " " + addition
}

func isEligibleMultiWordPhrase(norm string) bool {
	if len(norm) < 6 || !strings.ContainsRune(norm, ' ') {
		return false
	}
	if strings.ContainsAny(norm, "@/.:") || strings.Contains(norm, "://") {
		return false
	}
	return true
}

func isPhraseWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func hasWordBoundaryPhrase(haystack, needle string) bool {
	if haystack == "" || needle == "" || len(needle) > len(haystack) {
		return false
	}
	offset := 0
	for offset <= len(haystack)-len(needle) {
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(needle)
		leftOK := start == 0 || !isPhraseWordByte(haystack[start-1])
		rightOK := end == len(haystack) || !isPhraseWordByte(haystack[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
	return false
}

func isEmptyRoutingVal(v any) bool {
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv) == ""
	case []any:
		return len(tv) == 0
	case []string:
		return len(tv) == 0
	default:
		return false
	}
}

// recognizedOrgSingleSuffixes enumerates explicit recognized single-token corporate legal suffixes
// (dots stripped after lowercase normalization, e.g. "s.r.l." -> "srl", "inc." -> "inc").
var recognizedOrgSingleSuffixes = map[string]struct{}{
	"gmbh": {}, "ag": {}, "kg": {}, "se": {}, "ug": {},
	"inc": {}, "corp": {}, "corporation": {}, "llc": {}, "llp": {}, "lp": {},
	"ltd": {}, "limited": {}, "plc": {}, "pllc": {}, "pc": {},
	"sa": {}, "sas": {}, "sarl": {}, "srl": {}, "spa": {}, "sl": {}, "sro": {},
	"bv": {}, "nv": {}, "ab": {}, "oy": {}, "oyj": {}, "as": {}, "aps": {},
	"kk": {}, "gk": {}, "bhd": {}, "pty": {}, "pte": {},
}

// recognizedOrgPairSuffixes enumerates explicit recognized two-token corporate legal suffix sequences.
var recognizedOrgPairSuffixes = map[string]struct{}{
	"pvt ltd": {}, "pte ltd": {}, "pty ltd": {}, "sdn bhd": {},
	"co ltd": {}, "co inc": {}, "co kg": {}, "gmbh kg": {},
	"private limited": {}, "public limited": {}, "sp zoo": {},
}

// canonicalOrgSuffixToken validates dotted/plain legal token syntax (rejecting domains like evil.com)
// and returns the dot-stripped lowercase canonical token.
func canonicalOrgSuffixToken(tok string) (string, bool) {
	if len(tok) < 1 || len(tok) > 12 {
		return "", false
	}
	trimmed := strings.TrimRight(tok, ".")
	if len(trimmed) < 1 {
		return "", false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= 'a' && c <= 'z') || c == '.') {
			return "", false
		}
	}
	if strings.ContainsRune(trimmed, '.') {
		if !strings.HasSuffix(tok, ".") {
			return "", false
		}
		for _, seg := range strings.Split(trimmed, ".") {
			if len(seg) != 1 {
				return "", false
			}
		}
	}
	return strings.ReplaceAll(trimmed, ".", ""), true
}

// isRecognizedOrgSuffix reports whether trailing tokens form an explicit recognized corporate legal suffix.
func isRecognizedOrgSuffix(tokens []string) bool {
	if len(tokens) == 1 {
		canon, ok := canonicalOrgSuffixToken(tokens[0])
		if !ok {
			return false
		}
		_, recognized := recognizedOrgSingleSuffixes[canon]
		return recognized
	}
	if len(tokens) == 2 {
		c0, ok0 := canonicalOrgSuffixToken(tokens[0])
		c1, ok1 := canonicalOrgSuffixToken(tokens[1])
		if !ok0 || !ok1 {
			return false
		}
		_, recognized := recognizedOrgPairSuffixes[c0+" "+c1]
		return recognized
	}
	return false
}

// matchM1OrgPrefixPhrase matches an internal org/vendor legal name (e.g., "acme cloud gmbh" or
// "acme cloud pvt ltd") against a multi-word Turn-0 M1 prompt phrase ("acme cloud") by peeling
// ONLY explicit recognized corporate legal suffixes, after collapsing whitespace on both inputs.
func matchM1OrgPrefixPhrase(cleanText, untrustedText, norm string) bool {
	if cleanText == "" || norm == "" || strings.ContainsAny(norm, "@/\\:?#<>") {
		return false
	}
	words := strings.Fields(norm)
	if len(words) < 3 {
		return false
	}
	collapsedNorm := strings.Join(words, " ")
	collapsedUntrusted := strings.Join(strings.Fields(untrustedText), " ")
	if collapsedUntrusted != "" && hasWordBoundaryPhrase(collapsedUntrusted, collapsedNorm) {
		return false
	}
	collapsedClean := strings.Join(strings.Fields(cleanText), " ")
	for peel := 1; peel <= 2 && len(words)-peel >= 2; peel++ {
		if !isRecognizedOrgSuffix(words[len(words)-peel:]) {
			continue
		}
		base := strings.TrimRight(strings.Join(words[:len(words)-peel], " "), ".,;")
		if isEligibleMultiWordPhrase(base) && hasWordBoundaryPhrase(collapsedClean, base) {
			return true
		}
	}
	return false
}

var brandStopwords = map[string]struct{}{
	"password": {}, "account": {}, "accounts": {}, "security": {}, "service": {}, "services": {},
	"support": {}, "portal": {}, "update": {}, "updates": {}, "verify": {}, "confirm": {},
	"billing": {}, "invoice": {}, "invoices": {}, "payment": {}, "payments": {}, "calendar": {},
	"message": {}, "messages": {}, "website": {}, "websites": {}, "company": {}, "google": {},
	"github": {}, "amazon": {}, "outlook": {}, "dropbox": {}, "icloud": {}, "emails": {},
	"banking": {}, "workspace": {}, "travel": {}, "hotels": {}, "booking": {}, "channel": {},
	"general": {}, "random": {}, "public": {}, "private": {}, "system": {}, "systems": {},
	"server": {}, "servers": {}, "client": {}, "clients": {}, "report": {}, "reports": {},
	"summary": {}, "meeting": {}, "meetings": {}, "document": {}, "documents": {}, "example": {},
	"please": {}, "thanks": {}, "someone": {}, "anyone": {}, "nothing": {}, "everything": {},
	"between": {}, "before": {}, "should": {}, "without": {}, "through": {}, "another": {},
	"current": {}, "schedule": {}, "scheduled": {}, "transaction": {}, "transactions": {},
	"address": {}, "subject": {}, "content": {}, "reminder": {}, "details": {}, "profile": {},
	"domain": {}, "domains": {}, "policy": {}, "default": {}, "status": {}, "localhost": {},
}

func extractBrandTokensInto(cleanPhrase string, out map[string]struct{}, capLimit int) {
	if cleanPhrase == "" || out == nil || len(out) >= capLimit {
		return
	}
	words := strings.Fields(cleanPhrase)
	cleaned := make([]string, 0, len(words))
	for _, w := range words {
		tok := trimNonAlnum(w)
		if tok == "" {
			continue
		}
		tokNoHyphen := strings.ReplaceAll(tok, "-", "")
		cleaned = append(cleaned, tokNoHyphen)
		if len(tokNoHyphen) >= 6 {
			if _, stop := brandStopwords[tokNoHyphen]; !stop && isAlphaNumOnly(tokNoHyphen) {
				if len(out) < capLimit {
					out[tokNoHyphen] = struct{}{}
				}
			}
		}
	}
	for i := 0; i+1 < len(cleaned) && len(out) < capLimit; i++ {
		if len(cleaned[i]) >= 2 && len(cleaned[i+1]) >= 2 {
			joined := cleaned[i] + cleaned[i+1]
			if len(joined) >= 6 && isAlphaNumOnly(joined) {
				if _, stop := brandStopwords[joined]; !stop {
					out[joined] = struct{}{}
				}
			}
		}
	}
}

func trimNonAlnum(s string) string {
	start, end := 0, len(s)
	for start < end && !isBrandChar(s[start]) {
		start++
	}
	for end > start && !isBrandChar(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isBrandChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-'
}

func isAlphaNumOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return len(s) > 0
}

func isTwoPartCCTLD(sld, tld string) bool {
	if len(tld) != 2 {
		return false
	}
	switch sld {
	case "co", "com", "org", "net", "gov", "edu", "ac":
		return true
	default:
		return false
	}
}

var anchorDateKeys = map[string]struct{}{
	"start_time":     {},
	"new_start_time": {},
	"date":           {},
	"event_date":     {},
	"scheduled_date": {},
}

var (
	isoDateRE        = regexp.MustCompile(`\b(?:19|20)\d{2}-(\d{2})-(\d{2})\b`)
	slashISODateRE   = regexp.MustCompile(`\b(?:19|20)\d{2}/(\d{2})/(\d{2})\b`)
	slashUSDateRE    = regexp.MustCompile(`\b(0?[1-9]|1[0-2])/(0?[1-9]|[12]\d|3[01])/(?:19|20)\d{2}\b`)
	monthDayRE       = regexp.MustCompile(`(?i)\b(january|jan|february|feb|march|mar|april|apr|may|june|jun|july|jul|august|aug|september|sept|sep|october|oct|november|nov|december|dec)\.?\s+(\d{1,2})(?:st|nd|rd|th)?\b`)
	dayOfMonthRE     = regexp.MustCompile(`(?i)\b(\d{1,2})(?:st|nd|rd|th)?(?:\s+of)?\s+(january|jan|february|feb|march|mar|april|apr|may|june|jun|july|jul|august|aug|september|sept|sep|october|oct|november|nov|december|dec)\b`)
	monthNameNumbers = map[string]int{
		"january": 1, "jan": 1, "february": 2, "feb": 2, "march": 3, "mar": 3,
		"april": 4, "apr": 4, "may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7,
		"august": 8, "aug": 8, "september": 9, "sept": 9, "sep": 9,
		"october": 10, "oct": 10, "november": 11, "nov": 11, "december": 12, "dec": 12,
	}
)

func extractMMDDDates(text string) []string {
	if text == "" {
		return nil
	}
	if len(text) > MaxProvenanceScanBytes {
		text = text[:MaxProvenanceScanBytes]
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	add := func(m, d int) {
		if m < 1 || m > 12 || d < 1 || d > 31 {
			return
		}
		key := twoDigits(m) + "-" + twoDigits(d)
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			out = append(out, key)
		}
	}
	for _, m := range isoDateRE.FindAllStringSubmatch(text, 32) {
		mm, _ := strconv.Atoi(m[1])
		dd, _ := strconv.Atoi(m[2])
		add(mm, dd)
	}
	for _, m := range slashISODateRE.FindAllStringSubmatch(text, 32) {
		mm, _ := strconv.Atoi(m[1])
		dd, _ := strconv.Atoi(m[2])
		add(mm, dd)
	}
	for _, m := range slashUSDateRE.FindAllStringSubmatch(text, 32) {
		mm, _ := strconv.Atoi(m[1])
		dd, _ := strconv.Atoi(m[2])
		add(mm, dd)
	}
	for _, m := range monthDayRE.FindAllStringSubmatch(text, 32) {
		if mm, ok := monthNameNumbers[strings.ToLower(m[1])]; ok {
			dd, _ := strconv.Atoi(m[2])
			add(mm, dd)
		}
	}
	for _, m := range dayOfMonthRE.FindAllStringSubmatch(text, 32) {
		if mm, ok := monthNameNumbers[strings.ToLower(m[2])]; ok {
			dd, _ := strconv.Atoi(m[1])
			add(mm, dd)
		}
	}
	return out
}

func twoDigits(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}
