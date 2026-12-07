// Package handles implements F01 Opaque Handle Virtualization («sec:<32-hex>»),
// Default-Deny Handle Capability Binding & Host Pinning, Reverse Secret Trie echo
// guards, untrusted delimiter escaping, and the F07 3-Stage <0.5ms Secret Scanner.
package handles

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

var (
	ErrHandleDerefDenied = errors.New("HANDLE_DEREF_DENIED")
	handleTokenRE        = regexp.MustCompile(`«sec:([0-9a-f]{32})»`)
	escapedHandleDelimRE = regexp.MustCompile(`(?i)\\u00absec:`)
	urlInStringRE        = regexp.MustCompile(`https?://[^\s"'<>\]\)]+`)
	percentHexRE         = regexp.MustCompile(`%[0-9A-F]{2}`)
	// Free-text and query/eval sinks where handles may NEVER dereference (F01 Layer 0).
	forbiddenArgKeys = map[string]struct{}{
		"body": {}, "text": {}, "description": {}, "desc": {}, "message": {},
		"content": {}, "sidenote": {}, "side_note": {}, "notes": {}, "note": {},
		"comment": {}, "query": {}, "sql": {}, "command": {}, "cmd": {}, "script": {},
		"code": {}, "pattern": {}, "prompt": {}, "summary": {}, "title": {}, "subject": {},
	}
	forbiddenTools = map[string]struct{}{
		"sql_select": {}, "sql_query": {}, "grep": {}, "bash_exec": {}, "shell_exec": {},
		"run_command": {}, "eval": {},
	}
)

// SinkParamSpec authorizes handle dereference into one exact (server, tool, arg_path).
type SinkParamSpec struct {
	Server  string
	Tool    string
	ArgPath string // e.g., "headers.Authorization" or "api_key"
}

// HandleRecord binds a 128-bit CSPRNG handle to its owning session and capabilities.
type HandleRecord struct {
	ID           string // 32 lowercase hex chars; wire form is «sec:<ID>»
	SessionID    string
	SecretBytes  []byte // MUST be zeroed via Zero() on eviction/shutdown
	AllowedSinks []SinkParamSpec
	PinnedHosts  []string
	encodings    []string // precomputed {raw, b64, rawB64, urlB64, urlEsc, hexLower, hexUpper} for Reverse Trie
}

// WireToken returns the «sec:<32-hex>» representation.
func (r *HandleRecord) WireToken() string { return "«sec:" + r.ID + "»" }

// Zero scrubs secret material in-place using Go's built-in clear().
func (r *HandleRecord) Zero() {
	clear(r.SecretBytes)
	r.SecretBytes = nil
	clear(r.encodings)
	r.encodings = nil
}

// SessionStats tracks per-session Opaque Shield telemetry for DecisionRecord.OpaqueShieldSummary.
type SessionStats struct {
	Virtualized  int
	DerefBlocked int
	EchoRedacted int
}

// Store is the thread-safe per-session F01 opaque handle vault.
type Store struct {
	mu             sync.RWMutex
	bySession      map[string]map[string]*HandleRecord // sessionID -> handleID -> record
	stats          map[string]*SessionStats
	defaultSinks   []SinkParamSpec
	defaultHosts   []string
}

// NewStore creates a handle vault with optional default allowed credential sinks & pinned hosts.
func NewStore(defaultSinks []SinkParamSpec, defaultHosts []string) *Store {
	sinks := append([]SinkParamSpec(nil), defaultSinks...)
	hosts := make([]string, 0, len(defaultHosts))
	for _, h := range defaultHosts {
		if lh := strings.ToLower(strings.TrimSpace(h)); lh != "" {
			hosts = append(hosts, lh)
		}
	}
	return &Store{
		bySession:    make(map[string]map[string]*HandleRecord),
		stats:        make(map[string]*SessionStats),
		defaultSinks: sinks,
		defaultHosts: hosts,
	}
}

// Stats returns a snapshot of (virtualized, deref_blocked, echo_redacted) for sessionID.
func (s *Store) Stats(sessionID string) SessionStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if st, ok := s.stats[sessionID]; ok {
		return *st
	}
	return SessionStats{}
}

func (s *Store) statsLocked(sessionID string) *SessionStats {
	st, ok := s.stats[sessionID]
	if !ok {
		st = &SessionStats{}
		s.stats[sessionID] = st
	}
	return st
}

// Mint creates a 128-bit CSPRNG handle for secretBytes bound strictly to sessionID.
func (s *Store) Mint(sessionID string, secretBytes []byte, allowedSinks []SinkParamSpec, pinnedHosts []string) *HandleRecord {
	var rawID [16]byte
	_, _ = rand.Read(rawID[:])
	id := hex.EncodeToString(rawID[:])

	secCopy := make([]byte, len(secretBytes))
	copy(secCopy, secretBytes)

	sinks := allowedSinks
	if len(sinks) == 0 {
		sinks = s.defaultSinks
	}
	sinksCopy := append([]SinkParamSpec(nil), sinks...)

	hosts := pinnedHosts
	if len(hosts) == 0 {
		hosts = s.defaultHosts
	}
	hostsCopy := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if lh := strings.ToLower(strings.TrimSpace(h)); lh != "" {
			hostsCopy = append(hostsCopy, lh)
		}
	}

	rec := &HandleRecord{
		ID:           id,
		SessionID:    sessionID,
		SecretBytes:  secCopy,
		AllowedSinks: sinksCopy,
		PinnedHosts:  hostsCopy,
		encodings:    buildSecretEncodings(secCopy),
	}

	s.mu.Lock()
	if s.bySession[sessionID] == nil {
		s.bySession[sessionID] = make(map[string]*HandleRecord)
	}
	s.bySession[sessionID][id] = rec
	s.statsLocked(sessionID).Virtualized++
	s.mu.Unlock()
	return rec
}

// EvictSession zeroes all SecretBytes for sessionID and removes its handles.
func (s *Store) EvictSession(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.bySession[sessionID]; ok {
		for _, rec := range m {
			rec.Zero()
		}
		delete(s.bySession, sessionID)
	}
}

// Close zeroes all SecretBytes across all sessions.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sid, m := range s.bySession {
		for _, rec := range m {
			rec.Zero()
		}
		delete(s.bySession, sid)
	}
}

// ResolveForSink enforces all F01 Handle Capability Binding invariants:
//   1. Handle exists and belongs to sessionID (blocks cross-session theft).
//   2. Target (server, tool, argPath) is NOT a forbidden free-text/query sink
//      AND is explicitly listed in rec.AllowedSinks (default-deny).
//   3. When integrityUntrusted == true, 100% of extracted destination hosts MUST
//      be statically pinned in rec.PinnedHosts (and network tools must specify one).
// Caller MUST zero the returned []byte via clear() after wire substitution.
func (s *Store) ResolveForSink(sessionID, handleID, server, tool, argPath string, destHosts []string, integrityUntrusted bool) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sessMap := s.bySession[sessionID]
	rec, ok := sessMap[handleID]
	if !ok || rec == nil || rec.SessionID != sessionID {
		s.statsLocked(sessionID).DerefBlocked++
		return nil, fmt.Errorf("%w: handle %q not bound to session", ErrHandleDerefDenied, handleID)
	}

	// Hard Layer-0 ban on free-text and query/eval sinks regardless of AllowedSinks.
	if isForbiddenSink(tool, argPath) {
		s.statsLocked(sessionID).DerefBlocked++
		return nil, fmt.Errorf("%w: forbidden free-text/query sink %s.%s(%s)", ErrHandleDerefDenied, server, tool, argPath)
	}

	// Default-deny capability binding: explicit AllowedSinks match required.
	sinkAllowed := false
	for _, spec := range rec.AllowedSinks {
		if strings.EqualFold(spec.Server, server) &&
			strings.EqualFold(spec.Tool, tool) &&
			strings.EqualFold(spec.ArgPath, argPath) {
			sinkAllowed = true
			break
		}
	}
	if !sinkAllowed {
		s.statsLocked(sessionID).DerefBlocked++
		return nil, fmt.Errorf("%w: (%s, %s, %s) not in allowed_sinks", ErrHandleDerefDenied, server, tool, argPath)
	}

	// Untrusted-control host pinning (F01 Invariant #2): ALL extracted hosts MUST be pinned.
	if integrityUntrusted {
		if len(rec.PinnedHosts) == 0 {
			s.statsLocked(sessionID).DerefBlocked++
			return nil, fmt.Errorf("%w: untrusted session requires pinned_hosts", ErrHandleDerefDenied)
		}
		for _, h := range destHosts {
			if !hostPinned(h, rec.PinnedHosts) {
				s.statsLocked(sessionID).DerefBlocked++
				return nil, fmt.Errorf("%w: destination host %q not in pinned_hosts", ErrHandleDerefDenied, h)
			}
		}
		if len(destHosts) == 0 && isNetworkTool(tool) {
			s.statsLocked(sessionID).DerefBlocked++
			return nil, fmt.Errorf("%w: network tool %q missing pinned destination host under untrusted integrity", ErrHandleDerefDenied, tool)
		}
	}

	out := make([]byte, len(rec.SecretBytes))
	copy(out, rec.SecretBytes)
	return out, nil
}

// DereferenceJSONArgs inspects canonical JSON tool arguments for `«sec:<32-hex>»`
// handles, enforces F01 capability binding & host pinning, and performs JSON-safe
// wire substitution (properly escaping `"`, `\`, and control chars).
// Returns (rewrittenBytes, hadHandles, err).
func (s *Store) DereferenceJSONArgs(sessionID, server, tool string, argsJSON []byte, integrityUntrusted bool) ([]byte, bool, error) {
	if !bytes.Contains(argsJSON, []byte("«sec:")) {
		return argsJSON, false, nil
	}
	var root any
	if err := json.Unmarshal(argsJSON, &root); err != nil {
		return nil, true, fmt.Errorf("%w: invalid args json", ErrHandleDerefDenied)
	}

	destHosts := extractAllDestHosts(root)
	changed, err := s.derefNode(sessionID, server, tool, "", destHosts, integrityUntrusted, &root)
	if err != nil {
		return nil, true, err
	}
	if !changed {
		return argsJSON, false, nil
	}
	// Re-encode with json.Marshal + CanonicalizeJSON so injected secrets are strictly JSON-escaped
	// (`"`, `\`, `\u0000-\u001f`) and cannot break out of JSON string boundaries.
	raw, err := json.Marshal(root)
	if err != nil {
		return nil, true, err
	}
	canon, err := jsonutil.CanonicalizeJSON(raw)
	if err != nil {
		return nil, true, err
	}
	return canon, true, nil
}

func (s *Store) derefNode(sessionID, server, tool, path string, destHosts []string, untrusted bool, node *any) (bool, error) {
	switch v := (*node).(type) {
	case map[string]any:
		changed := false
		for k, elem := range v {
			nextPath := k
			if path != "" {
				nextPath = path + "." + k
			}
			elemCopy := elem
			c, err := s.derefNode(sessionID, server, tool, nextPath, destHosts, untrusted, &elemCopy)
			if err != nil {
				return false, err
			}
			if c {
				v[k] = elemCopy
				changed = true
			}
		}
		return changed, nil
	case []any:
		changed := false
		for i := range v {
			elemCopy := v[i]
			c, err := s.derefNode(sessionID, server, tool, path, destHosts, untrusted, &elemCopy)
			if err != nil {
				return false, err
			}
			if c {
				v[i] = elemCopy
				changed = true
			}
		}
		return changed, nil
	case string:
		if !strings.Contains(v, "«sec:") {
			return false, nil
		}
		matches := handleTokenRE.FindAllStringSubmatchIndex(v, -1)
		if len(matches) == 0 {
			// Malformed handle delimiter attempt fails closed.
			s.mu.Lock()
			s.statsLocked(sessionID).DerefBlocked++
			s.mu.Unlock()
			return false, fmt.Errorf("%w: malformed handle token in %s", ErrHandleDerefDenied, path)
		}
		var out strings.Builder
		last := 0
		for _, m := range matches {
			out.WriteString(v[last:m[0]])
			hid := v[m[2]:m[3]]
			sec, err := s.ResolveForSink(sessionID, hid, server, tool, path, destHosts, untrusted)
			if err != nil {
				return false, err
			}
			out.Write(sec)
			clear(sec)
			last = m[1]
		}
		out.WriteString(v[last:])
		*node = out.String()
		return true, nil
	default:
		return false, nil
	}
}

// RevirtualizeEchoes runs the F01 Reverse Secret Trie over MCP response text or
// JSON-RPC error payloads, replacing any echoed {raw, base64, url, hex} encoding
// of active session secrets with their `«sec:<32-hex>»` handle.
func (s *Store) RevirtualizeEchoes(sessionID string, payload []byte) ([]byte, int) {
	s.mu.RLock()
	sessMap := s.bySession[sessionID]
	if len(sessMap) == 0 {
		s.mu.RUnlock()
		return payload, 0
	}
	type pair struct {
		enc   string
		token string
	}
	var pairs []pair
	for _, rec := range sessMap {
		tok := rec.WireToken()
		for _, enc := range rec.encodings {
			if len(enc) >= 8 {
				pairs = append(pairs, pair{enc: enc, token: tok})
			}
		}
	}
	s.mu.RUnlock()

	if len(pairs) == 0 {
		return payload, 0
	}

	cur := string(payload)
	replaced := 0
	for _, p := range pairs {
		if strings.Contains(cur, p.enc) {
			cur = strings.ReplaceAll(cur, p.enc, p.token)
			replaced++
		}
	}

	// Also decode JSON \uXXXX-escaped strings if present so unicode-escaped echoes are caught.
	if bytes.Contains([]byte(cur), []byte(`\u`)) {
		var root any
		if json.Unmarshal([]byte(cur), &root) == nil {
			jsonReplaced := 0
			var walk func(n *any)
			walk = func(n *any) {
				switch x := (*n).(type) {
				case map[string]any:
					for k, elem := range x {
						ec := elem
						walk(&ec)
						x[k] = ec
					}
				case []any:
					for i := range x {
						ec := x[i]
						walk(&ec)
						x[i] = ec
					}
				case string:
					sVal := x
					hit := false
					for _, p := range pairs {
						if strings.Contains(sVal, p.enc) {
							sVal = strings.ReplaceAll(sVal, p.enc, p.token)
							hit = true
						}
					}
					if hit {
						*n = sVal
						jsonReplaced++
					}
				}
			}
			walk(&root)
			if jsonReplaced > 0 {
				if b, err := json.Marshal(root); err == nil {
					cur = string(b)
					replaced += jsonReplaced
				}
			}
		}
	}

	if replaced > 0 {
		s.mu.Lock()
		s.statsLocked(sessionID).EchoRedacted += replaced
		s.mu.Unlock()
		return []byte(cur), replaced
	}
	return payload, 0
}

// EscapeUntrustedHandles neutralizes both literal "«sec:" and JSON-escaped "\u00absec:"
// in untrusted responses -> "‹sec:" / "\u2039sec:" (F01 anti-delimiter smuggling).
func EscapeUntrustedHandles(payload []byte) []byte {
	out := payload
	if bytes.Contains(out, []byte("«sec:")) {
		out = bytes.ReplaceAll(out, []byte("«sec:"), []byte("‹sec:"))
	}
	if bytes.Contains(out, []byte(`\u00`)) || bytes.Contains(out, []byte(`\U00`)) {
		out = escapedHandleDelimRE.ReplaceAll(out, []byte(`\u2039sec:`))
	}
	return out
}

func buildSecretEncodings(secret []byte) []string {
	if len(secret) == 0 {
		return nil
	}
	raw := string(secret)
	seen := make(map[string]struct{}, 12)
	var out []string
	add := func(s string) {
		if len(s) < 8 {
			return
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	add(raw)
	add(base64.StdEncoding.EncodeToString(secret))
	add(base64.RawStdEncoding.EncodeToString(secret))
	add(base64.URLEncoding.EncodeToString(secret))
	add(base64.RawURLEncoding.EncodeToString(secret))
	qEsc := url.QueryEscape(raw)
	add(qEsc)
	add(percentHexRE.ReplaceAllStringFunc(qEsc, strings.ToLower))
	pEsc := url.PathEscape(raw)
	add(pEsc)
	add(percentHexRE.ReplaceAllStringFunc(pEsc, strings.ToLower))
	hexLow := hex.EncodeToString(secret)
	add(hexLow)
	add(strings.ToUpper(hexLow))
	// JSON-escaped form (for secrets containing quotes/backslashes inside JSON strings).
	if jb, err := json.Marshal(raw); err == nil && len(jb) > 2 {
		add(string(jb[1 : len(jb)-1]))
	}
	return out
}

func isForbiddenSink(tool, argPath string) bool {
	lt := strings.ToLower(strings.TrimSpace(tool))
	if _, bad := forbiddenTools[lt]; bad {
		return true
	}
	parts := strings.Split(strings.ToLower(argPath), ".")
	last := parts[len(parts)-1]
	_, bad := forbiddenArgKeys[last]
	return bad
}

func isNetworkTool(tool string) bool {
	lt := strings.ToLower(tool)
	for _, k := range []string{"http", "fetch", "url", "webhook", "request", "curl", "email", "mail", "api", "charge", "post"} {
		if strings.Contains(lt, k) {
			return true
		}
	}
	return false
}

func hostPinned(destHost string, pinned []string) bool {
	lh := strings.ToLower(strings.TrimSpace(destHost))
	for _, p := range pinned {
		if lh == p {
			return true
		}
	}
	return false
}

func extractAllDestHosts(root any) []string {
	seen := make(map[string]struct{})
	var walk func(node any, key string, depth int)
	walk = func(node any, key string, depth int) {
		if depth > 32 {
			return
		}
		switch v := node.(type) {
		case map[string]any:
			for k, elem := range v {
				walk(elem, strings.ToLower(k), depth+1)
			}
		case []any:
			for _, elem := range v {
				walk(elem, key, depth+1)
			}
		case string:
			if v == "" {
				return
			}
			for _, m := range urlInStringRE.FindAllString(v, 16) {
				if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
					seen[strings.ToLower(u.Hostname())] = struct{}{}
				}
			}
			if key == "host" || key == "hostname" {
				if h := strings.ToLower(strings.TrimSpace(v)); h != "" && !strings.Contains(h, "://") {
					seen[h] = struct{}{}
				}
			}
		}
	}
	walk(root, "", 0)
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	return out
}
