package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/taint"
)

func TestVerifier_EdDSA_ES256_AlgPin_AndJTIReplay(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	v := NewVerifier("taintwall-issuer", "taintwall-gw")
	v.AddEd25519Key("k1", edPub)
	v.AddECDSAP256Key("k2", &ecPriv.PublicKey)

	pIn := Principal{
		AgentID:         "worker-1",
		SessionID:       "sess_child_01",
		ParentSessionID: "sess_root_01",
		TokenJTI:        "jti_unique_001",
		ExpiresAt:       time.Now().Add(5 * time.Minute),
	}

	// 1. Valid EdDSA succeeds once, then replay is rejected.
	tokEd, err := SignEdDSA(edPriv, "k1", pIn, "taintwall-issuer", "taintwall-gw")
	if err != nil {
		t.Fatal(err)
	}
	rawEd, ok := ExtractBearerGwTok("Bearer " + tokEd)
	if !ok {
		t.Fatalf("ExtractBearerGwTok failed")
	}
	pOut, err := v.Verify(rawEd)
	if err != nil || pOut.AgentID != "worker-1" || pOut.SessionID != "sess_child_01" || pOut.ParentSessionID != "sess_root_01" {
		t.Fatalf("EdDSA verify failed: p=%+v err=%v", pOut, err)
	}
	if _, err := v.Verify(rawEd); !errors.Is(err, ErrTokenReplayed) {
		t.Fatalf("expected ErrTokenReplayed on jti reuse, got %v", err)
	}

	// 2. Valid ES256 succeeds.
	pIn.TokenJTI = "jti_unique_002"
	tokEC, err := SignES256(ecPriv, "k2", pIn, "taintwall-issuer", "taintwall-gw")
	if err != nil {
		t.Fatal(err)
	}
	rawEC, _ := ExtractBearerGwTok("Bearer " + tokEC)
	if _, err := v.Verify(rawEC); err != nil {
		t.Fatalf("ES256 verify failed: %v", err)
	}

	// 3. Reject alg:none, HS256, RS256 downgrades.
	for _, badAlg := range []string{"none", "HS256", "RS256"} {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + badAlg + `","typ":"JWT"}`))
		c := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"a","sid":"sess_12345678","jti":"j3","exp":9999999999}`))
		if _, err := v.Verify(h + "." + c + ".AAAA"); !errors.Is(err, ErrUnsupportedAlg) {
			t.Fatalf("expected ErrUnsupportedAlg for %s, got %v", badAlg, err)
		}
	}

	// 4. Expired token rejected.
	pExp := pIn
	pExp.TokenJTI = "jti_expired_1"
	pExp.ExpiresAt = time.Now().Add(-1 * time.Minute)
	tokExp, _ := SignEdDSA(edPriv, "k1", pExp, "taintwall-issuer", "taintwall-gw")
	rawExp, _ := ExtractBearerGwTok("Bearer " + tokExp)
	if _, err := v.Verify(rawExp); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
}

func TestEnvBroker_AndCredentialZeroing(t *testing.T) {
	b := &EnvBroker{
		lookupEnv: func(k string) (string, bool) {
			if k == "TAINTWALL_UPSTREAM_OPENAI_KEY" {
				return "sk-prod-real-key-999", true
			}
			return "", false
		},
	}
	cred, err := b.Resolve(context.Background(), Principal{}, UpstreamTarget{Kind: "llm", Name: "openai"}, taint.StateClean)
	if err != nil || cred.HeaderName != "Authorization" || string(cred.HeaderValue) != "Bearer sk-prod-real-key-999" {
		t.Fatalf("unexpected resolved cred: %+v err=%v", cred, err)
	}
	backing := cred.HeaderValue
	cred.Zero()
	for _, bt := range backing {
		if bt != 0 {
			t.Fatalf("expected credential backing bytes zeroed via clear()")
		}
	}
}
