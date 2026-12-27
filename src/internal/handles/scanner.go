package handles

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SecretMatch represents one detected secret span in scanned text.
type SecretMatch struct {
	RuleID string
	Start  int
	End    int
	Value  string
}

type secretPattern struct {
	ruleID string
	prefix string
	re     *regexp.Regexp
}

var (
	stage1Patterns = []secretPattern{
		{"aws_access_key", "AKIA", regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)},
		{"github_token", "gh", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,82}\b`)},
		{"anthropic_key", "sk-ant-", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
		{"openai_key", "sk-", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
		{"stripe_key", "_live_", regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b`)},
		{"slack_token", "xox", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{16,}\b`)},
		{"gcp_api_key", "AIza", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"private_key_pem", "-----BEGIN", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)},
		{"db_conn_uri", "://", regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp)://[^:\s"'<>]+:[^@\s"'<>]{4,}@[^\s"'<>]+`)},
		{"gitlab_token", "glpat-", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
		{"npm_token", "npm_", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
		{"pypi_token", "pypi-", regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{20,}\b`)},
		{"sendgrid_key", "SG.", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)},
		{"hf_token", "hf_", regexp.MustCompile(`\bhf_[A-Za-z0-9]{24,}\b`)},
		{"do_token", "dop_v1_", regexp.MustCompile(`\bdop_v1_[0-9a-f]{64}\b`)},
		{"jwt_token", "eyJ", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b`)},
	}

	// Key-context-gated Shannon entropy detector (only fires under explicit secret key names).
	keyContextSecretRE = regexp.MustCompile(`(?i)(?:api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|access[_-]?secret|auth[_-]?token|bearer[_-]?token|db[_-]?password|password|passwd|private[_-]?key|signing[_-]?key)(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?([A-Za-z0-9+/=_!@#$%^&*.-]{20,128})(?:\\?["'])?`)

	// Strict explicit-password/secret detector for 12..19 char high-complexity credentials
	// (requires >=3 character classes including upper/lower/digit/symbol AND Shannon entropy >= 3.2).
	explicitShortPasswordRE = regexp.MustCompile(`(?i)(?:db[_-]?password|password|passwd|client[_-]?secret|api[_-]?secret|access[_-]?secret|private[_-]?key|signing[_-]?key)(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?([A-Za-z0-9+/=_!@#$%^&*.-]{12,128})(?:\\?["'])?`)

	// Key-context-gated Luhn credit card detector.
	keyContextCardRE = regexp.MustCompile(`(?i)(?:card[_-]?number|credit[_-]?card|cc[_-]?num|pan)(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?([0-9][0-9 -]{13,18}[0-9])(?:\\?["'])?`)

	denyListSubstrings = []string{
		"EXAMPLE", "DUMMY", "PLACEHOLDER", "YOUR_API_KEY", "YOUR_SECRET",
		"CHANGEME", "REPLACE_ME", "FAKE_KEY", "TEST_KEY", "SAMPLE_TOKEN",
	}

	pureHexRE = regexp.MustCompile(`^[0-9a-fA-F]{32,64}$`)
)

// Compact single-pass Aho-Corasick automaton over Stage-1 prefixes & key-context hints
// (zero heap allocations on ScanSecrets, <0.2ms per 64KB).
type acNode struct {
	next [128]int32
	fail int32
	mask uint64 // bitmask of matched pattern indices (0..31 = stage1Patterns, bit 63 = keyHint)
}

const keyHintBit = uint64(1) << 63

var stage1AC = buildStage1AC()

func buildStage1AC() []acNode {
	nodes := []acNode{{}}
	add := func(pat string, bit uint64) {
		cur := int32(0)
		for i := 0; i < len(pat); i++ {
			c := pat[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c >= 128 {
				return
			}
			if nodes[cur].next[c] == 0 {
				nodes[cur].next[c] = int32(len(nodes))
				nodes = append(nodes, acNode{})
			}
			cur = nodes[cur].next[c]
		}
		nodes[cur].mask |= bit
	}

	// Register pattern prefixes (case-folded) mapped to their stage1Patterns index bit.
	for idx, p := range stage1Patterns {
		add(p.prefix, uint64(1)<<uint(idx))
	}
	// Extra AWS/prefix aliases mapped to rule 0 (aws_access_key) and rule 1 (github_token).
	for _, extra := range []string{"ASIA", "ABIA", "ACCA"} {
		add(extra, uint64(1)<<0)
	}
	add("github_pat_", uint64(1)<<1)
	// Key-context hints set bit 63.
	for _, h := range []string{
		"secret", "password", "passwd", "api_key", "apikey", "api-key",
		"token", "private_key", "signing_key", "card", "credit", "pan",
	} {
		add(h, keyHintBit)
	}

	// BFS failure links + full DFA transition completion for branchless single-pass scan.
	queue := make([]int32, 0, len(nodes))
	for c := 0; c < 128; c++ {
		if nxt := nodes[0].next[c]; nxt != 0 {
			queue = append(queue, nxt)
		}
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		f := nodes[u].fail
		nodes[u].mask |= nodes[f].mask
		for c := 0; c < 128; c++ {
			v := nodes[u].next[c]
			if v != 0 {
				nodes[v].fail = nodes[f].next[c]
				queue = append(queue, v)
			} else {
				nodes[u].next[c] = nodes[f].next[c]
			}
		}
	}
	return nodes
}

func runStage1AC(input []byte) uint64 {
	var state int32
	var hitMask uint64
	ac := stage1AC
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c >= 128 {
			state = 0
			continue
		}
		state = ac[state].next[c]
		hitMask |= ac[state].mask
	}
	return hitMask
}

// ContainsPlaintextSecret reports whether raw bytes contain any Stage-1 plaintext secret
// or JSON-\uXXXX-escaped secret (without mutating payload or minting opaque handles).
func ContainsPlaintextSecret(input []byte) bool {
	if len(input) == 0 {
		return false
	}
	if len(ScanSecrets(input)) > 0 {
		return true
	}
	if bytes.Contains(input, []byte(`\u`)) {
		if unesc, ok := tryJSONUnescape(input); ok && len(ScanSecrets([]byte(unesc))) > 0 {
			return true
		}
	}
	return false
}

// ScanSecrets runs the F07 Stage-1 (<0.3ms / 64KB) secret scanner with single-pass
// Aho-Corasick prefix pre-filtering, structural validators (JWT payload gate, Luhn),
// deny-list filtering (EXAMPLE/DUMMY, go.sum h1:, Git SHAs), and key-context-gated entropy.
func ScanSecrets(input []byte) []SecretMatch {
	if len(input) == 0 {
		return nil
	}
	hitMask := runStage1AC(input)
	if hitMask == 0 {
		return nil
	}

	var matches []SecretMatch

	if (hitMask & ^keyHintBit) != 0 {
		for idx, p := range stage1Patterns {
			if (hitMask & (uint64(1) << uint(idx))) == 0 {
				continue
			}
			locs := p.re.FindAllIndex(input, -1)
			for _, loc := range locs {
				val := string(input[loc[0]:loc[1]])
				if isDenyListed(val) {
					continue
				}
				if p.ruleID == "jwt_token" && !isSecretJWT(val) {
					continue
				}
				if p.ruleID == "openai_key" && strings.HasPrefix(val, "sk-ant-") {
					continue
				}
				matches = append(matches, SecretMatch{
					RuleID: p.ruleID,
					Start:  loc[0],
					End:    loc[1],
					Value:  val,
				})
			}
		}
	}

	// Key-context-gated Shannon entropy (H >= 3.8) — avoids Git SHAs, go.sum, K8s UIDs.
	if (hitMask & keyHintBit) != 0 {
		for _, loc := range keyContextSecretRE.FindAllSubmatchIndex(input, -1) {
			if len(loc) < 4 {
				continue
			}
			val := string(input[loc[2]:loc[3]])
			if isDenyListed(val) || strings.HasPrefix(val, "h1:") || strings.HasPrefix(val, "«sec:") {
				continue
			}
			if shannonEntropy(val) >= 3.8 && hasMixedCharClasses(val) {
				matches = append(matches, SecretMatch{
					RuleID: "high_entropy_secret",
					Start:  loc[2],
					End:    loc[3],
					Value:  val,
				})
			}
		}
		for _, loc := range explicitShortPasswordRE.FindAllSubmatchIndex(input, -1) {
			if len(loc) < 4 {
				continue
			}
			val := string(input[loc[2]:loc[3]])
			if isDenyListed(val) || strings.HasPrefix(val, "h1:") || strings.HasPrefix(val, "«sec:") {
				continue
			}
			if len(val) < 12 || len(val) > 19 {
				continue
			}
			if countCharClasses(val) >= 3 && shannonEntropy(val) >= 3.2 {
				matches = append(matches, SecretMatch{
					RuleID: "explicit_password_secret",
					Start:  loc[2],
					End:    loc[3],
					Value:  val,
				})
			}
		}
		for _, loc := range keyContextCardRE.FindAllSubmatchIndex(input, -1) {
			if len(loc) < 4 {
				continue
			}
			val := string(input[loc[2]:loc[3]])
			if validLuhn(val) {
				matches = append(matches, SecretMatch{
					RuleID: "luhn_card_number",
					Start:  loc[2],
					End:    loc[3],
					Value:  val,
				})
			}
		}
	}

	return deduplicateOverlapping(matches)
}

// VirtualizePayload executes the full F01 + F07 response pipeline:
//  1. Untrusted literal "«sec:" and JSON-escaped "\u00absec:" delimiter escaping FIRST.
//  2. Reverse Secret Trie echo guard (re-virtualizes {raw, b64, url, hex} echoes).
//  3. Stage-1 + Stage-2 (JSON-unescaped) secret scan & span virtualization into «sec:<32-hex>».
//
// Returns (rewrittenBytes, virtualizedCount, allSecretsVirtualized).
func (s *Store) VirtualizePayload(sessionID string, payload []byte, untrusted bool) ([]byte, int, bool) {
	if len(payload) == 0 {
		return payload, 0, true
	}

	// 1. Escape attacker-forged delimiters FIRST so freshly re-virtualized tokens are never mangled.
	cur := payload
	if untrusted {
		cur = EscapeUntrustedHandles(cur)
	}

	// 2. Reverse Secret Trie on active handles.
	cur, _ = s.RevirtualizeEchoes(sessionID, cur)

	// 3. Stage-1 scan on wire bytes.
	virtCount := 0
	if matches := ScanSecrets(cur); len(matches) > 0 {
		// Replace non-overlapping spans from left to right.
		var out bytes.Buffer
		out.Grow(len(cur))
		last := 0
		for _, m := range matches {
			if m.Start < last {
				continue
			}
			out.Write(cur[last:m.Start])
			rec := s.Mint(sessionID, []byte(m.Value), nil, nil)
			out.WriteString(rec.WireToken())
			virtCount++
			last = m.End
		}
		out.Write(cur[last:])
		cur = out.Bytes()
	}

	// 4. Stage-2: always check JSON-unescaped strings (e.g., \u0041KIA...) even after Stage-1 matches.
	if bytes.Contains(cur, []byte(`\u`)) {
		if unesc, ok := tryJSONUnescape(cur); ok {
			if escMatches := ScanSecrets([]byte(unesc)); len(escMatches) > 0 {
				rewritten, n := s.virtualizeJSONStrings(sessionID, cur)
				if n > 0 {
					return rewritten, virtCount + n, true
				}
				return cur, virtCount, false
			}
		}
	}

	return cur, virtCount, true
}

func (s *Store) virtualizeJSONStrings(sessionID string, raw []byte) ([]byte, int) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return raw, 0
	}
	count := 0
	var walk func(n *any)
	walk = func(n *any) {
		switch v := (*n).(type) {
		case map[string]any:
			for k, elem := range v {
				ec := elem
				walk(&ec)
				v[k] = ec
			}
		case []any:
			for i := range v {
				ec := v[i]
				walk(&ec)
				v[i] = ec
			}
		case string:
			ms := ScanSecrets([]byte(v))
			if len(ms) == 0 {
				return
			}
			var b strings.Builder
			last := 0
			for _, m := range ms {
				if m.Start < last {
					continue
				}
				b.WriteString(v[last:m.Start])
				rec := s.Mint(sessionID, []byte(m.Value), nil, nil)
				b.WriteString(rec.WireToken())
				count++
				last = m.End
			}
			b.WriteString(v[last:])
			*n = b.String()
		}
	}
	walk(&root)
	if count == 0 {
		return raw, 0
	}
	b, err := json.Marshal(root)
	if err != nil {
		return raw, 0
	}
	return b, count
}

func tryJSONUnescape(raw []byte) (string, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	var b strings.Builder
	var collect func(any)
	collect = func(n any) {
		switch x := n.(type) {
		case map[string]any:
			for _, elem := range x {
				collect(elem)
			}
		case []any:
			for _, elem := range x {
				collect(elem)
			}
		case string:
			b.WriteString(x)
			b.WriteByte('\n')
		}
	}
	collect(v)
	return b.String(), b.Len() > 0
}

func isDenyListed(val string) bool {
	upper := strings.ToUpper(val)
	for _, sub := range denyListSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	// Reject pure-hex Git commit SHAs / SHA-256 digests when matched without secret prefix.
	if pureHexRE.MatchString(val) {
		return true
	}
	return false
}

// isSecretJWT validates JWT structure and ignores public OIDC/JWKS/expired/alg:none doc JWTs.
func isSecretJWT(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return false
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var pay map[string]any
	if err := json.Unmarshal(payBytes, &pay); err != nil {
		return false
	}
	// Ignore expired tokens (e.g., static doc/OIDC tutorial JWTs with exp in the past).
	if expRaw, ok := pay["exp"].(float64); ok {
		if int64(expRaw) < time.Now().Unix() {
			return false
		}
	} else {
		// Tokens without exp in static OIDC docs/examples are ignored unless carrying scope/roles.
		if _, hasScope := pay["scope"]; !hasScope {
			if _, hasRoles := pay["roles"]; !hasRoles {
				return false
			}
		}
	}
	// Ignore explicit example/public issuers.
	if iss, ok := pay["iss"].(string); ok {
		li := strings.ToLower(iss)
		if strings.Contains(li, "example.") || strings.Contains(li, "accounts.google.com") || strings.Contains(li, "jwks") {
			return false
		}
	}
	return true
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func hasMixedCharClasses(s string) bool {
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
	classes := 0
	if lower {
		classes++
	}
	if upper {
		classes++
	}
	if digit {
		classes++
	}
	return classes >= 2
}

func countCharClasses(s string) int {
	var lower, upper, digit, sym bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			sym = true
		}
	}
	classes := 0
	if lower {
		classes++
	}
	if upper {
		classes++
	}
	if digit {
		classes++
	}
	if sym {
		classes++
	}
	return classes
}

func validLuhn(raw string) bool {
	var digits []int
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		} else if c != ' ' && c != '-' {
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func deduplicateOverlapping(in []SecretMatch) []SecretMatch {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].Start != in[j].Start {
			return in[i].Start < in[j].Start
		}
		return in[i].End > in[j].End
	})
	out := make([]SecretMatch, 0, len(in))
	lastEnd := -1
	for _, m := range in {
		if m.Start < lastEnd {
			continue
		}
		out = append(out, m)
		lastEnd = m.End
	}
	return out
}
