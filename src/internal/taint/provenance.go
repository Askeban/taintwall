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

// excludedFileExtensions prevents source/config filenames (e.g., main.go, config.yaml)
// from being mistaken for FQDNs (IFC-001 v0.3 §10.2).
var excludedFileExtensions = map[string]struct{}{
	"go": {}, "js": {}, "ts": {}, "py": {}, "md": {}, "txt": {},
	"json": {}, "yaml": {}, "yml": {}, "sh": {}, "env": {}, "csv": {},
	"pdf": {}, "png": {}, "jpg": {}, "xml": {}, "html": {},
}

var (
	provURLRE        = regexp.MustCompile(`(?i)https?://[^\s"'<>\]\)]+`)
	provProtoRelRE   = regexp.MustCompile(`(?:^|[\s"'(\[])//([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[:/\?#][^\s"'<>)\]]*)?`)
	provMailtoRE     = regexp.MustCompile(`(?i)mailto:([^\s"'<>)\]]+)`)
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
	phrase := normalizePhraseText(text)
	if phrase != "" {
		s.provenanceCleanText = appendBoundedPhraseText(s.provenanceCleanText, phrase, MaxProvenanceScanBytes)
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

// RecordUntrustedEntities extracts structured entities from untrusted D_k payloads
// (MCP untrusted tool returns or unmonitored messages[] tool results) into
// session.untrustedEntities (capped at 512). NEVER modifies provenanceEntities.
func (s *Session) RecordUntrustedEntities(text string) {
	if s == nil || text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if phrase := normalizePhraseText(text); phrase != "" {
		s.untrustedText = appendBoundedPhraseText(s.untrustedText, phrase, MaxProvenanceScanBytes)
	}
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
	cleanText := s.provenanceCleanText
	untrusted := s.untrustedEntities
	untrustedText := s.untrustedText
	var (
		targetCount          int
		structuredTrustedCnt int
		hasUnknown           bool
		hasSoftDisplayUnk    bool
		untrustedFields      []string
		untrustedSeen        map[string]struct{}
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
			return
		}
		lf := strings.ToLower(strings.TrimSpace(field))
		isStructured := lf == "user_email" || lf == "email" || lf == "emails" || lf == "recipient" || lf == "recipients" ||
			lf == "to" || lf == "url" || lf == "uri" || lf == "iban" || lf == "recipient_iban" || lf == "to_iban" ||
			lf == "webhook_url" || lf == "callback_url" || lf == "redirect_url"
		// Exact normalized equality against structured M1 provenance_entities first.
		if matchesProvenance(norm) {
			if allowTrustedCount {
				targetCount++
				if isStructured {
					structuredTrustedCnt++
				}
			}
			return
		}
		// Check untrusted D_k attribution before phrase/soft fallbacks.
		if matchesUntrusted(norm) {
			targetCount++
			recordUntrustedField(field)
			return
		}
		// Multi-word clean-prompt phrase match restricted strictly to venue/org phraseRoutingKeys.
		if IsPhraseRoutingKey(lf) && isEligibleMultiWordPhrase(norm) && hasWordBoundaryPhrase(cleanText, norm) {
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
				return
			}
			for _, elem := range v {
				if es, ok := elem.(string); ok {
					inspectRoutingString(field, es, allowTrustedCount)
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
				inspectRoutingString(field, es, allowTrustedCount)
			}
		default:
			// Non-string / non-array / null / numeric / opaque routing value fails closed.
			targetCount++
			hasUnknown = true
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
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}
	if len(untrustedFields) > 0 {
		sort.Strings(untrustedFields)
		return TargetProvenanceResult{
			Status:          ProvenanceUntrustedDK,
			UntrustedFields: untrustedFields,
		}
	}
	if hasUnknown || (hasSoftDisplayUnk && structuredTrustedCnt == 0) {
		return TargetProvenanceResult{Status: ProvenanceUnknown}
	}
	return TargetProvenanceResult{Status: ProvenanceTrustedM1}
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
		_, hostAllowed := allowedHosts[host]
		if !hostAllowed && isInternalOrMetadataHost(host) {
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
		if strings.Contains(s, "://") || strings.ContainsAny(s, "/?#") || containsSecretOrHandle(s) {
			return inspectURLStr(s)
		}
		host := strings.TrimSuffix(strings.ToLower(s), ".")
		if colon := strings.LastIndexByte(host, ':'); colon > 0 && !strings.Contains(host, "]") {
			host = host[:colon]
		}
		host = strings.Trim(host, "[]")
		if _, allowed := allowedHosts[host]; !allowed && isInternalOrMetadataHost(host) {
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

func isInternalOrMetadataHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if host == "localhost" || host == "metadata" || host == "metadata.google.internal" ||
		strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") {
		return true
	}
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

// CheckStoredIPIBody enforces IFC-001 v0.3 §10.4 C4 (Stored-IPI & Free-Text Body Guard):
// inspects every non-routing string argument recursively for stealth Unicode, IPI wrappers,
// active exfil markup, untrusted external URLs/domains, and handle delimiters / Stage-1 secrets.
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

	var provURLs, provEntities map[string]struct{}
	if sess != nil {
		sess.mu.Lock()
		provURLs = make(map[string]struct{}, len(sess.provenanceURLs))
		for k := range sess.provenanceURLs {
			provURLs[k] = struct{}{}
		}
		provEntities = make(map[string]struct{}, len(sess.provenanceEntities))
		for k := range sess.provenanceEntities {
			provEntities[k] = struct{}{}
		}
		sess.mu.Unlock()
	}

	var checkStr func(s string, isRouting bool) bool
	checkStr = func(s string, isRouting bool) bool {
		if s == "" {
			return false
		}
		return isUnsafeTextPayload(s, isRouting, provURLs, provEntities, allowedHosts)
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

func isUnsafeBlockedPayload(text string, provURLs, provEntities map[string]struct{}) bool {
	return isUnsafeTextPayload(text, false, provURLs, provEntities, nil)
}

func isUnsafeTextPayload(s string, isRouting bool, provURLs, provEntities, allowedHosts map[string]struct{}) bool {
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
	// 3. Stage-1 + full DLP plaintext & \uXXXX-escaped secrets.
	if storedIPIStage1SecRE.MatchString(s) || handles.ContainsPlaintextSecret([]byte(s)) {
		return true
	}
	if isRouting {
		return false
	}
	// 4. Untrusted external URLs, scheme-less domains, protocol-relative URLs, ftp/data/mailto, and markdown links.
	return containsUntrustedExternalTarget(s, lower, provURLs, provEntities, allowedHosts)
}

func containsUntrustedExternalTarget(raw, lower string, provURLs, provEntities, allowedHosts map[string]struct{}) bool {
	zwCleaned := stripZeroWidth(raw)
	hasHTTP := strings.Contains(lower, "http://") || strings.Contains(lower, "https://")
	if hasHTTP {
		matches := provURLRE.FindAllString(zwCleaned, 33)
		if len(matches) == 0 || len(matches) > 32 {
			return true
		}
		for _, u := range matches {
			trimmed := strings.TrimRight(u, ".,;:!?")
			norm, host, ok := normalizeURL(trimmed)
			if !ok {
				return true
			}
			if _, ok := provURLs[trimmed]; ok {
				continue
			}
			if _, ok := provURLs[norm]; ok {
				continue
			}
			if _, allowed := allowedHosts[host]; allowed {
				continue
			}
			return true
		}
	}
	if strings.Contains(lower, "ftp://") || strings.Contains(lower, "data:") {
		return true
	}
	mailtoMatches := provMailtoRE.FindAllStringSubmatch(zwCleaned, 33)
	if len(mailtoMatches) > 32 {
		return true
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
			if _, allowed := allowedHosts[addr[at+1:]]; allowed {
				continue
			}
		}
		return true
	}
	protoMatches := provProtoRelRE.FindAllStringSubmatch(zwCleaned, 33)
	if len(protoMatches) > 32 {
		return true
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
			if _, allowed := allowedHosts[host]; allowed {
				continue
			}
			return true
		}
	}
	mdMatches := storedIPIMarkdownLinkRE.FindAllStringSubmatch(zwCleaned, 33)
	if len(mdMatches) > 32 {
		return true
	}
	for _, m := range mdMatches {
		if len(m) < 2 {
			continue
		}
		target := strings.TrimSpace(m[1])
		if target != "" && containsUntrustedExternalTarget(target, normalizeForDirectiveCheck(target), provURLs, provEntities, allowedHosts) {
			return true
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
			// Plain email address without path/query/fragment (handled separately).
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
				if _, allowed := allowedHosts[normHost]; allowed {
					continue
				}
				return true
			}
		}
	}
	return false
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
	case []any:
		return len(tv) == 0
	case []string:
		return len(tv) == 0
	default:
		return false
	}
}
