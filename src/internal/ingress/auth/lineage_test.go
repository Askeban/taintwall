package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGwTok_ActChainRoundTripAndFailClosed(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier("veilgate", "taintwall")
	v.AddEd25519Key("k-ed", edPub)
	v.AddECDSAP256Key("k-ec", &ecPriv.PublicKey)

	// 1. EdDSA round-trip
	pEd := Principal{
		AgentID:         "subagent-sql",
		SessionID:       "sess_abc123",
		ParentSessionID: "sess_root00",
		ActChain:        []string{"agent-finance", "alice@corp.internal"},
		TokenJTI:        "jti-lineage-ed-1",
		ExpiresAt:       time.Now().Add(2 * time.Minute),
	}
	tokEd, err := SignEdDSA(edPriv, "k-ed", pEd, "veilgate", "taintwall")
	if err != nil {
		t.Fatal(err)
	}
	rawEd, _ := ExtractBearerGwTok("Bearer " + tokEd)
	gotEd, err := v.Verify(rawEd)
	if err != nil {
		t.Fatalf("EdDSA Verify failed: %v", err)
	}
	if gotEd.OwnerSubject != "alice@corp.internal" || !reflect.DeepEqual(gotEd.ActChain, pEd.ActChain) {
		t.Fatalf("EdDSA lineage mismatch: owner=%q chain=%v", gotEd.OwnerSubject, gotEd.ActChain)
	}

	// 2. ES256 parity round-trip
	pEc := pEd
	pEc.TokenJTI = "jti-lineage-ec-1"
	tokEc, err := SignES256(ecPriv, "k-ec", pEc, "veilgate", "taintwall")
	if err != nil {
		t.Fatal(err)
	}
	rawEc, _ := ExtractBearerGwTok("Bearer " + tokEc)
	gotEc, err := v.Verify(rawEc)
	if err != nil {
		t.Fatalf("ES256 Verify failed: %v", err)
	}
	if gotEc.OwnerSubject != "alice@corp.internal" || !reflect.DeepEqual(gotEc.ActChain, pEc.ActChain) {
		t.Fatalf("ES256 lineage mismatch: owner=%q chain=%v", gotEc.OwnerSubject, gotEc.ActChain)
	}

	// 3. Depth-9 chain must fail closed (never silently truncate root owner)
	var deep map[string]any
	for i := 9; i >= 1; i-- {
		node := map[string]any{"sub": "hop"}
		if deep != nil {
			node["act"] = deep
		}
		deep = node
	}
	if _, err := extractActChain(deep); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("depth-9 chain: got err=%v, want ErrInvalidToken", err)
	}

	// 4. Dirty/oversized/non-string act nodes must fail closed
	for _, tc := range []any{
		map[string]any{"sub": "bad\r\nheader"},
		map[string]any{"sub": strings.Repeat("x", maxClaimValueLen+1)},
		map[string]any{"sub": 42},
		"not-a-map",
	} {
		if _, err := extractActChain(tc); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("dirty act node %v: got err=%v, want ErrInvalidToken", tc, err)
		}
	}
}
