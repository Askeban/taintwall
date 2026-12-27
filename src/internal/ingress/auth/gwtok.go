package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	GwTokPrefix      = "gw_tok."
	defaultMaxJTIs   = 10000
	clockSkewWindow  = 5 * time.Second
	maxActChainDepth = 8
	maxClaimValueLen = 256
)

var (
	ErrInvalidToken   = errors.New("INVALID_GW_TOKEN")
	ErrUnsupportedAlg = errors.New("UNSUPPORTED_JWT_ALG")
	ErrTokenExpired   = errors.New("GW_TOKEN_EXPIRED")
	ErrTokenNotBefore = errors.New("GW_TOKEN_NOT_YET_VALID")
	ErrTokenReplayed  = errors.New("GW_TOKEN_JTI_REPLAYED")
	validCallerRole   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

type jwtClaims struct {
	Sub           string   `json:"sub"`
	Sid           string   `json:"sid"`
	Psid          string   `json:"psid,omitempty"`
	OwnerSub      string   `json:"owner_sub,omitempty"`
	Act           any      `json:"act,omitempty"`
	Jti           string   `json:"jti"`
	Iss           string   `json:"iss,omitempty"`
	Aud           string   `json:"aud,omitempty"`
	Exp           int64    `json:"exp"`
	Nbf           int64    `json:"nbf,omitempty"`
	Scope         []string `json:"scopes,omitempty"`
	PrincipalTier string   `json:"principal_tier,omitempty"`
	Tier          string   `json:"tier,omitempty"`
	CallerRole    string   `json:"caller_role,omitempty"`
	Role          string   `json:"role,omitempty"`
}

func sanitizeLineageToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxClaimValueLen {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

func extractActChain(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	cur, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: act claim must be an object", ErrInvalidToken)
	}
	var chain []string
	for depth := 0; cur != nil; depth++ {
		if depth >= maxActChainDepth {
			return nil, fmt.Errorf("%w: act delegation chain exceeds max depth %d", ErrInvalidToken, maxActChainDepth)
		}
		subRaw, ok := cur["sub"].(string)
		if !ok {
			return nil, fmt.Errorf("%w: act.sub must be a non-empty string", ErrInvalidToken)
		}
		sub := sanitizeLineageToken(subRaw)
		if sub == "" {
			return nil, fmt.Errorf("%w: invalid act.sub", ErrInvalidToken)
		}
		chain = append(chain, sub)
		nextRaw, hasNext := cur["act"]
		if !hasNext || nextRaw == nil {
			break
		}
		next, ok := nextRaw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: nested act claim must be an object", ErrInvalidToken)
		}
		cur = next
	}
	return chain, nil
}

func resolveOwnerSubject(sub string, actChain []string) string {
	if len(actChain) > 0 {
		return actChain[len(actChain)-1]
	}
	return sanitizeLineageToken(sub)
}

func buildActClaim(chain []string) map[string]any {
	if len(chain) == 0 {
		return nil
	}
	var cur map[string]any
	limit := len(chain)
	if limit > maxActChainDepth {
		limit = maxActChainDepth
	}
	for i := limit - 1; i >= 0; i-- {
		sub := sanitizeLineageToken(chain[i])
		if sub == "" {
			continue
		}
		node := map[string]any{"sub": sub}
		if cur != nil {
			node["act"] = cur
		}
		cur = node
	}
	return cur
}

// Verifier verifies Mode B `gw_tok.<jwt>` tokens strictly pinned to EdDSA and ES256 (F11).
type Verifier struct {
	issuer   string
	audience string
	edKeys   map[string]ed25519.PublicKey
	ecKeys   map[string]*ecdsa.PublicKey
	mu       sync.Mutex
	jtiSeen  map[string]int64 // jti -> expiresAtUnix
	jtiOrder []string
	maxJTIs  int
	nowFunc  func() time.Time
}

// NewVerifier creates an F11 Mode B JWT verifier.
func NewVerifier(issuer, audience string) *Verifier {
	return &Verifier{
		issuer:   issuer,
		audience: audience,
		edKeys:   make(map[string]ed25519.PublicKey),
		ecKeys:   make(map[string]*ecdsa.PublicKey),
		jtiSeen:  make(map[string]int64),
		maxJTIs:  defaultMaxJTIs,
		nowFunc:  time.Now,
	}
}

// AddEd25519Key registers a raw Ed25519 public key under kid.
func (v *Verifier) AddEd25519Key(kid string, pub ed25519.PublicKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.edKeys[kid] = pub
}

// AddECDSAP256Key registers an ECDSA P-256 public key under kid.
func (v *Verifier) AddECDSAP256Key(kid string, pub *ecdsa.PublicKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ecKeys[kid] = pub
}

// AddKeyFromString parses either a PEM-encoded SPKI public key or base64 raw 32-byte Ed25519 key.
func (v *Verifier) AddKeyFromString(kid, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		blk, _ := pem.Decode([]byte(trimmed))
		if blk == nil {
			return fmt.Errorf("invalid PEM public key for kid %q", kid)
		}
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return fmt.Errorf("parse SPKI key %q: %w", kid, err)
		}
		switch k := pub.(type) {
		case ed25519.PublicKey:
			v.AddEd25519Key(kid, k)
			return nil
		case *ecdsa.PublicKey:
			if k.Curve != elliptic.P256() {
				return fmt.Errorf("ECDSA key %q must use P-256", kid)
			}
			v.AddECDSAP256Key(kid, k)
			return nil
		default:
			return fmt.Errorf("unsupported key type %T for kid %q (Ed25519 or P-256 only)", pub, kid)
		}
	}
	b, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(trimmed)
		if err != nil {
			return fmt.Errorf("decode base64 Ed25519 key %q: %w", kid, err)
		}
	}
	if len(b) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 key length %d for kid %q", len(b), kid)
	}
	v.AddEd25519Key(kid, ed25519.PublicKey(b))
	return nil
}

// ExtractBearerGwTok returns the raw JWT after "Bearer gw_tok." if present.
func ExtractBearerGwTok(authHeader string) (rawJWT string, isGwTok bool) {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(trimmed[7:])
	if !strings.HasPrefix(tok, GwTokPrefix) {
		return "", false
	}
	return strings.TrimPrefix(tok, GwTokPrefix), true
}

// Verify strictly validates a `gw_tok` JWT:
//   - Pins alg to EdDSA or ES256 ONLY (rejects none, HS*, RS*, PS*)
//   - Enforces exp, nbf, iss, aud, and required sub/sid/jti
//   - Enforces bounded single-use jti replay protection
func (v *Verifier) Verify(rawJWT string) (Principal, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return Principal{}, fmt.Errorf("%w: malformed JWT segments", ErrInvalidToken)
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Principal{}, fmt.Errorf("%w: decode header", ErrInvalidToken)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return Principal{}, fmt.Errorf("%w: parse header", ErrInvalidToken)
	}

	// F11: Strictly pin alg to EdDSA or ES256 ONLY.
	if hdr.Alg != "EdDSA" && hdr.Alg != "ES256" {
		return Principal{}, fmt.Errorf("%w: %q rejected (only EdDSA and ES256 permitted)", ErrUnsupportedAlg, hdr.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Principal{}, fmt.Errorf("%w: decode signature", ErrInvalidToken)
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	if err := v.verifySignature(hdr.Alg, hdr.Kid, signingInput, sigBytes); err != nil {
		return Principal{}, err
	}

	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, fmt.Errorf("%w: decode claims", ErrInvalidToken)
	}
	var claims jwtClaims
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return Principal{}, fmt.Errorf("%w: parse claims", ErrInvalidToken)
	}

	now := v.nowFunc()
	if claims.Exp == 0 || now.After(time.Unix(claims.Exp, 0).Add(clockSkewWindow)) {
		return Principal{}, ErrTokenExpired
	}
	if claims.Nbf != 0 && now.Add(clockSkewWindow).Before(time.Unix(claims.Nbf, 0)) {
		return Principal{}, ErrTokenNotBefore
	}
	if v.issuer != "" && claims.Iss != v.issuer {
		return Principal{}, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}
	if v.audience != "" && claims.Aud != v.audience {
		return Principal{}, fmt.Errorf("%w: audience mismatch", ErrInvalidToken)
	}
	if strings.TrimSpace(claims.Sub) == "" || strings.TrimSpace(claims.Sid) == "" || strings.TrimSpace(claims.Jti) == "" {
		return Principal{}, fmt.Errorf("%w: sub, sid, and jti claims are required", ErrInvalidToken)
	}

	// Bounded jti replay protection.
	if err := v.recordJTI(claims.Jti, claims.Exp, now.Unix()); err != nil {
		return Principal{}, err
	}

	actChain, err := extractActChain(claims.Act)
	if err != nil {
		return Principal{}, err
	}
	ownerSub := resolveOwnerSubject(claims.Sub, actChain)
	if claims.OwnerSub != "" && claims.OwnerSub != ownerSub {
		return Principal{}, fmt.Errorf("%w: owner_sub does not match signed act chain", ErrInvalidToken)
	}

	rawTier := strings.TrimSpace(claims.PrincipalTier)
	if rawTier == "" {
		rawTier = strings.TrimSpace(claims.Tier)
	}
	principalTier := strings.ToLower(sanitizeLineageToken(rawTier))
	if rawTier != "" {
		switch principalTier {
		case "internal", "customer", "partner", "anonymous":
		default:
			return Principal{}, fmt.Errorf("%w: invalid principal_tier %q", ErrInvalidToken, rawTier)
		}
	}
	rawRole := strings.TrimSpace(claims.CallerRole)
	if rawRole == "" {
		rawRole = strings.TrimSpace(claims.Role)
	}
	if rawRole != "" && !validCallerRole.MatchString(rawRole) {
		return Principal{}, fmt.Errorf("%w: invalid caller_role", ErrInvalidToken)
	}
	callerRole := rawRole

	return Principal{
		AgentID:         claims.Sub,
		SessionID:       claims.Sid,
		ParentSessionID: claims.Psid,
		OwnerSubject:    ownerSub,
		ActChain:        actChain,
		AllowedScopes:   claims.Scope,
		TokenJTI:        claims.Jti,
		PrincipalTier:   principalTier,
		CallerRole:      callerRole,
		ExpiresAt:       time.Unix(claims.Exp, 0),
	}, nil
}

func (v *Verifier) verifySignature(alg, kid string, signingInput, sig []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	switch alg {
	case "EdDSA":
		if len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("%w: invalid EdDSA signature length", ErrInvalidToken)
		}
		if kid != "" {
			pub, ok := v.edKeys[kid]
			if !ok || !ed25519.Verify(pub, signingInput, sig) {
				return fmt.Errorf("%w: EdDSA signature verification failed", ErrInvalidToken)
			}
			return nil
		}
		for _, pub := range v.edKeys {
			if ed25519.Verify(pub, signingInput, sig) {
				return nil
			}
		}
		return fmt.Errorf("%w: EdDSA signature verification failed", ErrInvalidToken)

	case "ES256":
		if len(sig) != 64 {
			return fmt.Errorf("%w: invalid ES256 raw signature length", ErrInvalidToken)
		}
		hash := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if kid != "" {
			pub, ok := v.ecKeys[kid]
			if !ok || !ecdsa.Verify(pub, hash[:], r, s) {
				return fmt.Errorf("%w: ES256 signature verification failed", ErrInvalidToken)
			}
			return nil
		}
		for _, pub := range v.ecKeys {
			if ecdsa.Verify(pub, hash[:], r, s) {
				return nil
			}
		}
		return fmt.Errorf("%w: ES256 signature verification failed", ErrInvalidToken)
	}
	return ErrUnsupportedAlg
}

func (v *Verifier) recordJTI(jti string, expUnix, nowUnix int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if prevExp, exists := v.jtiSeen[jti]; exists && prevExp >= nowUnix-int64(clockSkewWindow.Seconds()) {
		return ErrTokenReplayed
	}
	// Evict expired or oldest entries when bounded capacity is reached.
	if len(v.jtiSeen) >= v.maxJTIs {
		kept := v.jtiOrder[:0]
		for _, old := range v.jtiOrder {
			if v.jtiSeen[old] < nowUnix {
				delete(v.jtiSeen, old)
			} else {
				kept = append(kept, old)
			}
		}
		v.jtiOrder = kept
		if len(v.jtiSeen) >= v.maxJTIs && len(v.jtiOrder) > 0 {
			evict := v.jtiOrder[0]
			v.jtiOrder = v.jtiOrder[1:]
			delete(v.jtiSeen, evict)
		}
	}
	v.jtiSeen[jti] = expUnix
	v.jtiOrder = append(v.jtiOrder, jti)
	return nil
}

// SignEdDSA mints a `gw_tok.<jwt>` token signed with Ed25519 (for tests & tooling).
func SignEdDSA(priv ed25519.PrivateKey, kid string, p Principal, iss, aud string) (string, error) {
	hdr, _ := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: kid})
	claims, _ := json.Marshal(jwtClaims{
		Sub:      p.AgentID,
		Sid:      p.SessionID,
		Psid:     p.ParentSessionID,
		OwnerSub: resolveOwnerSubject(p.AgentID, p.ActChain),
		Act:      buildActClaim(p.ActChain),
		Jti:      p.TokenJTI,
		Iss:      iss,
		Aud:      aud,
		Exp:      p.ExpiresAt.Unix(),
		Nbf:      time.Now().Add(-1 * time.Second).Unix(),
		Scope:    p.AllowedScopes,
	})
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sig := ed25519.Sign(priv, []byte(input))
	return GwTokPrefix + input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// SignES256 mints a `gw_tok.<jwt>` token signed with ECDSA P-256 (RFC 7518 raw r||s).
func SignES256(priv *ecdsa.PrivateKey, kid string, p Principal, iss, aud string) (string, error) {
	hdr, _ := json.Marshal(jwtHeader{Alg: "ES256", Typ: "JWT", Kid: kid})
	claims, _ := json.Marshal(jwtClaims{
		Sub:      p.AgentID,
		Sid:      p.SessionID,
		Psid:     p.ParentSessionID,
		OwnerSub: resolveOwnerSubject(p.AgentID, p.ActChain),
		Act:      buildActClaim(p.ActChain),
		Jti:      p.TokenJTI,
		Iss:      iss,
		Aud:      aud,
		Exp:      p.ExpiresAt.Unix(),
		Nbf:      time.Now().Add(-1 * time.Second).Unix(),
		Scope:    p.AllowedScopes,
	})
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
	hash := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, hash[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return GwTokPrefix + input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
