package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

const (
	// ReceiptVersion identifies the signed single-decision receipt envelope schema.
	ReceiptVersion = "taintwall.receipt.v1"
	// ReceiptBundleVersion identifies the multi-receipt bundle envelope schema.
	ReceiptBundleVersion = "taintwall.receipt-bundle.v1"
	// ReceiptDomainPrefix provides domain separation for Ed25519 receipt signatures.
	ReceiptDomainPrefix = "taintwall.receipt.v1\n"
	// ReceiptAlg is the sole supported receipt signing algorithm.
	ReceiptAlg = "Ed25519"

	// MaxReceiptBytes caps a single receipt file read during offline verification.
	MaxReceiptBytes = 16 << 20 // 16 MiB
	// MaxBundleBytes caps a receipt bundle file read during offline verification.
	MaxBundleBytes = 64 << 20 // 64 MiB
	// MaxKeyFileBytes caps a PEM key file read.
	MaxKeyFileBytes = 64 << 10 // 64 KiB
	// MaxReceiptDirFiles bounds directory verification to prevent resource exhaustion.
	MaxReceiptDirFiles = 100000
)

var (
	allowedSignedReceiptKeys = map[string]bool{
		"payload":       true,
		"signature_b64": true,
	}
	allowedReceiptPayloadKeys = map[string]bool{
		"receipt_version": true,
		"alg":             true,
		"key_id":          true,
		"ephemeral_key":   true,
		"chain_seq":       true,
		"prev_hash":       true,
		"entry_hash":      true,
		"signed_at_ms":    true,
		"decision":        true,
	}
	allowedReceiptBundleKeys = map[string]bool{
		"bundle_version": true,
		"scope":          true,
		"session_id":     true,
		"key_id":         true,
		"ephemeral_key":  true,
		"exported_at_ms": true,
		"count":          true,
		"head_seq":       true,
		"head_hash":      true,
		"receipts":       true,
	}
)

// ReceiptPayload is the signed canonical JSON object binding chain metadata and decision record.
type ReceiptPayload struct {
	ReceiptVersion string          `json:"receipt_version"`
	Alg            string          `json:"alg"`
	KeyID          string          `json:"key_id"`
	EphemeralKey   bool            `json:"ephemeral_key"`
	ChainSeq       int64           `json:"chain_seq"`
	PrevHash       string          `json:"prev_hash"`
	EntryHash      string          `json:"entry_hash"`
	SignedAtMs     int64           `json:"signed_at_ms"`
	Decision       json.RawMessage `json:"decision"`
}

// SignedReceipt pairs a ReceiptPayload with its base64-encoded 64-byte Ed25519 signature.
type SignedReceipt struct {
	Payload      ReceiptPayload `json:"payload"`
	SignatureB64 string         `json:"signature_b64"`
}

// ReceiptBundle wraps a verified set of signed receipts exported from SQLite (full chain or single session).
type ReceiptBundle struct {
	BundleVersion string          `json:"bundle_version"`
	Scope         string          `json:"scope"` // "full" | "session"
	SessionID     string          `json:"session_id,omitempty"`
	KeyID         string          `json:"key_id"`
	EphemeralKey  bool            `json:"ephemeral_key"`
	ExportedAtMs  int64           `json:"exported_at_ms"`
	Count         int             `json:"count"`
	HeadSeq       int64           `json:"head_seq"`
	HeadHash      string          `json:"head_hash"`
	Receipts      []SignedReceipt `json:"receipts"`
}

// VerifySummary reports the outcome of offline Ed25519 receipt verification (zero DB / zero network).
type VerifySummary struct {
	Valid          bool     `json:"valid"`
	Mode           string   `json:"mode"` // "single" | "bundle" | "directory"
	Scope          string   `json:"scope,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
	StrictChain    bool     `json:"strict_chain"`
	KeyID          string   `json:"key_id"`
	EphemeralKey   bool     `json:"ephemeral_key"`
	VerifiedCount  int      `json:"verified_count"`
	FirstSeq       int64    `json:"first_seq,omitempty"`
	HeadSeq        int64    `json:"head_seq,omitempty"`
	HeadHash       string   `json:"head_hash,omitempty"`
	PolicyVersions []string `json:"policy_versions,omitempty"`
	Error          string   `json:"error,omitempty"`
}

// KeyID returns the canonical 64-hex SHA-256 fingerprint of a raw 32-byte Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	return jsonutil.SHA256Hex(pub)
}

// GenerateKeypair generates a fresh Ed25519 keypair using crypto/rand.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// MarshalPrivateKeyPEM encodes an Ed25519 private key as PKCS#8 PEM ("PRIVATE KEY").
func MarshalPrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(priv))
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS#8 private key: %w", err)
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// MarshalPublicKeyPEM encodes an Ed25519 public key as PKIX PEM ("PUBLIC KEY").
func MarshalPublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal PKIX public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// WritePublicKeyFile atomically writes an Ed25519 public key in PKIX PEM format (mode 0644).
func WritePublicKeyFile(pubPath string, pub ed25519.PublicKey) error {
	pubPath = strings.TrimSpace(pubPath)
	if pubPath == "" {
		return fmt.Errorf("public key path is required")
	}
	pubPEM, err := MarshalPublicKeyPEM(pub)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(pubPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create public key dir %q: %w", dir, err)
		}
	}
	return writeFileAtomic(pubPath, pubPEM, 0o644)
}

// WriteKeypairFiles generates and writes an Ed25519 private/public keypair safely.
// Private keys are written with mode 0600 (refusing to overwrite unless force=true).
func WriteKeypairFiles(privPath, pubPath string, force bool) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	privPath = strings.TrimSpace(privPath)
	pubPath = strings.TrimSpace(pubPath)
	if privPath == "" || pubPath == "" {
		return nil, nil, fmt.Errorf("private and public key paths are required")
	}
	privAbs, err := filepath.Abs(privPath)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve private key path %q: %w", privPath, err)
	}
	pubAbs, err := filepath.Abs(pubPath)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve public key path %q: %w", pubPath, err)
	}
	if privAbs == pubAbs {
		return nil, nil, fmt.Errorf("private and public key paths must be distinct")
	}

	pub, priv, err := GenerateKeypair()
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	privPEM, err := MarshalPrivateKeyPEM(priv)
	if err != nil {
		return nil, nil, err
	}
	defer clear(privPEM)
	pubPEM, err := MarshalPublicKeyPEM(pub)
	if err != nil {
		return nil, nil, err
	}

	for _, p := range []string{privPath, pubPath} {
		if dir := filepath.Dir(p); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, nil, fmt.Errorf("create directory for %q: %w", p, err)
			}
		}
	}

	if !force {
		if _, err := os.Stat(privPath); err == nil {
			return nil, nil, fmt.Errorf("private key file %q already exists (pass --force to overwrite)", privPath)
		}
		if _, err := os.Stat(pubPath); err == nil {
			return nil, nil, fmt.Errorf("public key file %q already exists (pass --force to overwrite)", pubPath)
		}
		if err := writeFileExclusive(privPath, privPEM, 0o600); err != nil {
			return nil, nil, fmt.Errorf("write private key %q: %w", privPath, err)
		}
		if err := writeFileExclusive(pubPath, pubPEM, 0o644); err != nil {
			_ = os.Remove(privPath)
			return nil, nil, fmt.Errorf("write public key %q: %w", pubPath, err)
		}
		return pub, priv, nil
	}

	// Pre-check that neither target is a directory and stage both temp files before renaming
	// so partial failures never leave mismatched private/public keys on disk.
	for _, p := range []string{privPath, pubPath} {
		if info, sErr := os.Stat(p); sErr == nil && info.IsDir() {
			return nil, nil, fmt.Errorf("target key path %q is a directory", p)
		}
	}
	privTmp, err := stageTempFile(filepath.Dir(privPath), privPEM, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("stage private key %q: %w", privPath, err)
	}
	pubTmp, err := stageTempFile(filepath.Dir(pubPath), pubPEM, 0o644)
	if err != nil {
		_ = os.Remove(privTmp)
		return nil, nil, fmt.Errorf("stage public key %q: %w", pubPath, err)
	}
	if err := os.Rename(pubTmp, pubPath); err != nil {
		_ = os.Remove(privTmp)
		_ = os.Remove(pubTmp)
		return nil, nil, fmt.Errorf("commit public key %q: %w", pubPath, err)
	}
	if err := os.Rename(privTmp, privPath); err != nil {
		_ = os.Remove(privTmp)
		return nil, nil, fmt.Errorf("commit private key %q: %w", privPath, err)
	}
	return pub, priv, nil
}

func writeFileExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

func stageTempFile(dir string, data []byte, perm os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(dir, ".taintwall-key-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return tmpName, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return fmt.Errorf("target path %q is a directory", path)
	}
	tmpName, err := stageTempFile(filepath.Dir(path), data, perm)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ParsePrivateKeyPEM strictly parses a single PKCS#8 Ed25519 PEM block, rejecting trailing data.
func ParsePrivateKeyPEM(raw []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM: no private key block found")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("invalid PEM: unexpected trailing data after private key block")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("unsupported PEM block type %q (expected PKCS#8 \"PRIVATE KEY\")", block.Type)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	edPriv, ok := key.(ed25519.PrivateKey)
	if !ok || len(edPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key is not a valid Ed25519 key")
	}
	return edPriv, nil
}

// ParsePublicKeyPEM strictly parses a single PKIX Ed25519 PEM block, rejecting trailing data.
func ParsePublicKeyPEM(raw []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM: no public key block found")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("invalid PEM: unexpected trailing data after public key block")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("unsupported PEM block type %q (expected PKIX \"PUBLIC KEY\")", block.Type)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	edPub, ok := key.(ed25519.PublicKey)
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key is not a valid Ed25519 key")
	}
	return edPub, nil
}

// LoadPrivateKeyFile opens a PKCS#8 Ed25519 private key once, enforcing regular-file and Unix 0600 permissions on the open fd.
func LoadPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("private key path is required")
	}
	raw, err := readBoundedRegularFile(path, MaxKeyFileBytes, true)
	if err != nil {
		return nil, fmt.Errorf("load private key %q: %w", path, err)
	}
	defer clear(raw)
	return ParsePrivateKeyPEM(raw)
}

// LoadPrivateKeyFromEnv parses an Ed25519 PKCS#8 private key from an env string (PEM, escaped-\n PEM, or base64 DER).
func LoadPrivateKeyFromEnv(val string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return nil, fmt.Errorf("private key environment value is empty")
	}
	if len(trimmed) > MaxKeyFileBytes {
		return nil, fmt.Errorf("private key environment value exceeds %d byte cap", MaxKeyFileBytes)
	}
	normalized := strings.ReplaceAll(trimmed, `\n`, "\n")
	if strings.Contains(normalized, "-----BEGIN ") {
		raw := []byte(normalized)
		defer clear(raw)
		return ParsePrivateKeyPEM(raw)
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, trimmed)
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, fmt.Errorf("decode base64 PKCS#8 private key: %w", err)
	}
	defer clear(der)
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key from env: %w", err)
	}
	edPriv, ok := key.(ed25519.PrivateKey)
	if !ok || len(edPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("env private key is not a valid Ed25519 key")
	}
	return edPriv, nil
}

// LoadPublicKeyFile loads a PKIX Ed25519 public key PEM from a regular file on disk.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("public key path is required")
	}
	raw, err := readBoundedRegularFile(path, MaxKeyFileBytes, false)
	if err != nil {
		return nil, fmt.Errorf("load public key %q: %w", path, err)
	}
	return ParsePublicKeyPEM(raw)
}

// readBoundedRegularFile avoids Stat-then-Open TOCTOU and FIFO/device blocking by validating the open file descriptor.
func readBoundedRegularFile(path string, maxBytes int64, enforce0600 bool) ([]byte, error) {
	// Pre-check via Lstat/Stat for non-regular special files (e.g. FIFOs) that could block on Open before opening.
	preInfo, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !preInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("path is not a regular file (mode=%s)", preInfo.Mode())
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path is not a regular file (mode=%s)", info.Mode())
	}
	if enforce0600 && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("private key has overly permissive mode %04o (expected 0600; run chmod 600 %s)", info.Mode().Perm(), path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	return data, nil
}

// MarshalJSONNoEscape marshals v to JSON without HTML-escaping '<', '>', or '&',
// preserving exact raw Decision bytes for SHA-256 entry_hash consistency.
func MarshalJSONNoEscape(v any, indent bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if !indent && len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isCanonicalEd25519SigB64(s string) ([]byte, bool) {
	sigBytes, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(sigBytes) != s {
		return nil, false
	}
	return sigBytes, true
}

func computeDecisionEntryHash(seq int64, prevHash string, decisionRaw []byte) (string, error) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, decisionRaw); err != nil {
		return "", fmt.Errorf("compact decision JSON: %w", err)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", seq, prevHash, compact.String())))
	return hex.EncodeToString(sum[:]), nil
}

func buildSigningInput(canonicalPayload []byte) []byte {
	msg := make([]byte, 0, len(ReceiptDomainPrefix)+len(canonicalPayload))
	msg = append(msg, ReceiptDomainPrefix...)
	msg = append(msg, canonicalPayload...)
	return msg
}

// SignReceipt canonicalizes payload per RFC 8785 JCS, prepends the ReceiptDomainPrefix,
// and signs it with Ed25519.
func SignReceipt(priv ed25519.PrivateKey, payload ReceiptPayload) (SignedReceipt, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedReceipt{}, fmt.Errorf("invalid Ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return SignedReceipt{}, fmt.Errorf("derive Ed25519 public key failed")
	}
	kid := KeyID(pub)

	if payload.ReceiptVersion == "" {
		payload.ReceiptVersion = ReceiptVersion
	}
	if payload.ReceiptVersion != ReceiptVersion {
		return SignedReceipt{}, fmt.Errorf("unsupported receipt_version %q", payload.ReceiptVersion)
	}
	if payload.Alg == "" {
		payload.Alg = ReceiptAlg
	}
	if payload.Alg != ReceiptAlg {
		return SignedReceipt{}, fmt.Errorf("unsupported signing alg %q", payload.Alg)
	}
	if payload.KeyID == "" {
		payload.KeyID = kid
	} else if payload.KeyID != kid {
		return SignedReceipt{}, fmt.Errorf("payload key_id %q does not match signing key %q", payload.KeyID, kid)
	}
	if payload.SignedAtMs == 0 {
		payload.SignedAtMs = time.Now().UnixMilli()
	}
	if payload.SignedAtMs < 0 {
		return SignedReceipt{}, fmt.Errorf("signed_at_ms must be > 0")
	}
	if payload.ChainSeq <= 0 {
		return SignedReceipt{}, fmt.Errorf("chain_seq must be > 0, got %d", payload.ChainSeq)
	}
	if !isLowerHex64(payload.PrevHash) {
		return SignedReceipt{}, fmt.Errorf("invalid prev_hash %q", payload.PrevHash)
	}
	if payload.ChainSeq == 1 && payload.PrevHash != decisionGenesisHash {
		return SignedReceipt{}, fmt.Errorf("chain_seq=1 requires genesis prev_hash")
	}
	if !isLowerHex64(payload.EntryHash) {
		return SignedReceipt{}, fmt.Errorf("invalid entry_hash %q", payload.EntryHash)
	}
	if len(bytes.TrimSpace(payload.Decision)) == 0 {
		return SignedReceipt{}, fmt.Errorf("decision payload is empty")
	}
	computedHash, err := computeDecisionEntryHash(payload.ChainSeq, payload.PrevHash, payload.Decision)
	if err != nil {
		return SignedReceipt{}, err
	}
	if computedHash != payload.EntryHash {
		return SignedReceipt{}, fmt.Errorf("entry_hash mismatch against decision payload")
	}

	rawPayload, err := MarshalJSONNoEscape(payload, false)
	if err != nil {
		return SignedReceipt{}, fmt.Errorf("marshal receipt payload: %w", err)
	}
	canonPayload, err := jsonutil.CanonicalizeJSON(rawPayload)
	if err != nil {
		return SignedReceipt{}, fmt.Errorf("canonicalize receipt payload: %w", err)
	}
	sig := ed25519.Sign(priv, buildSigningInput(canonPayload))
	return SignedReceipt{
		Payload:      payload,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

type rawSignedReceipt struct {
	Payload      json.RawMessage `json:"payload"`
	SignatureB64 string          `json:"signature_b64"`
}

type rawReceiptBundle struct {
	BundleVersion string            `json:"bundle_version"`
	Scope         string            `json:"scope"`
	SessionID     string            `json:"session_id,omitempty"`
	KeyID         string            `json:"key_id"`
	EphemeralKey  bool              `json:"ephemeral_key"`
	ExportedAtMs  int64             `json:"exported_at_ms"`
	Count         int               `json:"count"`
	HeadSeq       int64             `json:"head_seq"`
	HeadHash      string            `json:"head_hash"`
	Receipts      []json.RawMessage `json:"receipts"`
}

type verifiedReceiptInfo struct {
	seq           int64
	prevHash      string
	entryHash     string
	decisionID    string
	sessionID     string
	policyVersion string
	ephemeralKey  bool
}

func validateExactJSONKeys(raw []byte, allowed map[string]bool) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("expected JSON object: %w", err)
	}
	for k := range obj {
		if !allowed[k] {
			return fmt.Errorf("unknown field or non-canonical JSON key %q", k)
		}
	}
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON token")
	}
	return nil
}

func verifySingleReceiptRaw(raw []byte, pub ed25519.PublicKey, expectedKeyID string) (verifiedReceiptInfo, error) {
	if len(pub) != ed25519.PublicKeySize {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid Ed25519 public key")
	}
	dup, err := jsonutil.HasDuplicateKeys(raw)
	if err != nil {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid receipt JSON: %w", err)
	}
	if dup {
		return verifiedReceiptInfo{}, fmt.Errorf("receipt rejected: duplicate JSON keys detected")
	}
	if err := validateExactJSONKeys(raw, allowedSignedReceiptKeys); err != nil {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid receipt envelope: %w", err)
	}

	var env rawSignedReceipt
	if err := decodeStrictJSON(raw, &env); err != nil {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid receipt envelope: %w", err)
	}
	if len(bytes.TrimSpace(env.Payload)) == 0 {
		return verifiedReceiptInfo{}, fmt.Errorf("receipt missing payload")
	}
	if strings.TrimSpace(env.SignatureB64) == "" {
		return verifiedReceiptInfo{}, fmt.Errorf("receipt missing signature_b64")
	}

	sigBytes, ok := isCanonicalEd25519SigB64(env.SignatureB64)
	if !ok {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid signature_b64: expected canonical 64-byte base64 Ed25519 signature")
	}

	if err := validateExactJSONKeys(env.Payload, allowedReceiptPayloadKeys); err != nil {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid receipt payload: %w", err)
	}
	var payload ReceiptPayload
	if err := decodeStrictJSON(env.Payload, &payload); err != nil {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid receipt payload: %w", err)
	}
	if payload.ReceiptVersion != ReceiptVersion {
		return verifiedReceiptInfo{}, fmt.Errorf("unsupported receipt_version %q (expected %q)", payload.ReceiptVersion, ReceiptVersion)
	}
	if payload.Alg != ReceiptAlg {
		return verifiedReceiptInfo{}, fmt.Errorf("unsupported alg %q (expected %q)", payload.Alg, ReceiptAlg)
	}
	if !isLowerHex64(payload.KeyID) || subtle.ConstantTimeCompare([]byte(payload.KeyID), []byte(expectedKeyID)) != 1 {
		return verifiedReceiptInfo{}, fmt.Errorf("key_id mismatch: receipt=%q pubkey=%q", payload.KeyID, expectedKeyID)
	}
	if payload.ChainSeq <= 0 {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid chain_seq %d (must be > 0)", payload.ChainSeq)
	}
	if payload.SignedAtMs <= 0 {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid signed_at_ms %d (must be > 0)", payload.SignedAtMs)
	}
	if !isLowerHex64(payload.PrevHash) {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid prev_hash %q", payload.PrevHash)
	}
	if !isLowerHex64(payload.EntryHash) {
		return verifiedReceiptInfo{}, fmt.Errorf("invalid entry_hash %q", payload.EntryHash)
	}
	if payload.ChainSeq == 1 && payload.PrevHash != decisionGenesisHash {
		return verifiedReceiptInfo{}, fmt.Errorf("chain_seq=1 prev_hash does not match genesis hash")
	}
	if len(bytes.TrimSpace(payload.Decision)) == 0 {
		return verifiedReceiptInfo{}, fmt.Errorf("receipt missing decision object")
	}

	// Canonicalize the exact payload JSON bytes via RFC 8785 JCS and verify Ed25519 signature.
	canonPayload, err := jsonutil.CanonicalizeJSON(env.Payload)
	if err != nil {
		return verifiedReceiptInfo{}, fmt.Errorf("canonicalize receipt payload: %w", err)
	}
	if !ed25519.Verify(pub, buildSigningInput(canonPayload), sigBytes) {
		return verifiedReceiptInfo{}, fmt.Errorf("Ed25519 signature verification failed (seq=%d)", payload.ChainSeq)
	}

	// Verify SHA-256 entry_hash binds chain_seq + prev_hash + decision JSON.
	computedHash, err := computeDecisionEntryHash(payload.ChainSeq, payload.PrevHash, payload.Decision)
	if err != nil {
		return verifiedReceiptInfo{}, err
	}
	if subtle.ConstantTimeCompare([]byte(computedHash), []byte(payload.EntryHash)) != 1 {
		return verifiedReceiptInfo{}, fmt.Errorf("entry_hash mismatch against decision payload (seq=%d)", payload.ChainSeq)
	}

	var rec DecisionRecord
	if err := json.Unmarshal(payload.Decision, &rec); err != nil {
		return verifiedReceiptInfo{}, fmt.Errorf("unmarshal decision record: %w", err)
	}
	if strings.TrimSpace(rec.DecisionID) == "" || strings.TrimSpace(rec.Action) == "" {
		return verifiedReceiptInfo{}, fmt.Errorf("decision record missing required decision_id or action (seq=%d)", payload.ChainSeq)
	}
	if rec.Seq != 0 || rec.PrevHash != "" || rec.EntryHash != "" {
		return verifiedReceiptInfo{}, fmt.Errorf("decision payload must not embed chain fields (seq=%d)", payload.ChainSeq)
	}

	return verifiedReceiptInfo{
		seq:           payload.ChainSeq,
		prevHash:      payload.PrevHash,
		entryHash:     payload.EntryHash,
		decisionID:    rec.DecisionID,
		sessionID:     rec.SessionID,
		policyVersion: rec.PolicyVersion,
		ephemeralKey:  payload.EphemeralKey,
	}, nil
}

// VerifyReceiptBytes verifies a single receipt JSON or receipt bundle JSON completely offline.
// strictChain defaults to true for bundles (preventing unsigned bundle scope downgrade) and false for single receipts.
func VerifyReceiptBytes(raw []byte, pub ed25519.PublicKey, strictChain *bool) (VerifySummary, error) {
	expectedKeyID := KeyID(pub)
	if expectedKeyID == "" {
		err := fmt.Errorf("invalid Ed25519 public key")
		return VerifySummary{Valid: false, Error: err.Error()}, err
	}
	if int64(len(raw)) > MaxBundleBytes {
		err := fmt.Errorf("receipt input exceeds maximum size (%d bytes)", MaxBundleBytes)
		return VerifySummary{Valid: false, KeyID: expectedKeyID, Error: err.Error()}, err
	}

	dup, err := jsonutil.HasDuplicateKeys(raw)
	if err != nil {
		e := fmt.Errorf("invalid JSON: %w", err)
		return VerifySummary{Valid: false, KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if dup {
		e := fmt.Errorf("JSON rejected: duplicate keys detected")
		return VerifySummary{Valid: false, KeyID: expectedKeyID, Error: e.Error()}, e
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		e := fmt.Errorf("expected JSON object: %w", err)
		return VerifySummary{Valid: false, KeyID: expectedKeyID, Error: e.Error()}, e
	}

	if _, isBundle := probe["bundle_version"]; isBundle {
		return verifyBundleBytes(raw, pub, expectedKeyID, strictChain)
	}
	if int64(len(raw)) > MaxReceiptBytes {
		e := fmt.Errorf("single receipt exceeds maximum size (%d bytes)", MaxReceiptBytes)
		return VerifySummary{Valid: false, Mode: "single", KeyID: expectedKeyID, Error: e.Error()}, e
	}
	info, err := verifySingleReceiptRaw(raw, pub, expectedKeyID)
	if err != nil {
		return VerifySummary{Valid: false, Mode: "single", KeyID: expectedKeyID, Error: err.Error()}, err
	}
	strict := false
	if strictChain != nil {
		strict = *strictChain
	}
	if strict && info.seq != 1 {
		e := fmt.Errorf("strict chain requires first receipt chain_seq=1, got %d", info.seq)
		return VerifySummary{Valid: false, Mode: "single", StrictChain: true, KeyID: expectedKeyID, Error: e.Error()}, e
	}
	var pvs []string
	if info.policyVersion != "" {
		pvs = []string{info.policyVersion}
	}
	return VerifySummary{
		Valid:          true,
		Mode:           "single",
		StrictChain:    strict,
		KeyID:          expectedKeyID,
		EphemeralKey:   info.ephemeralKey,
		VerifiedCount:  1,
		FirstSeq:       info.seq,
		HeadSeq:        info.seq,
		HeadHash:       info.entryHash,
		PolicyVersions: pvs,
	}, nil
}

func verifyBundleBytes(raw []byte, pub ed25519.PublicKey, expectedKeyID string, strictChain *bool) (VerifySummary, error) {
	if err := validateExactJSONKeys(raw, allowedReceiptBundleKeys); err != nil {
		e := fmt.Errorf("invalid receipt bundle envelope: %w", err)
		return VerifySummary{Valid: false, Mode: "bundle", KeyID: expectedKeyID, Error: e.Error()}, e
	}
	var bundle rawReceiptBundle
	if err := decodeStrictJSON(raw, &bundle); err != nil {
		e := fmt.Errorf("invalid receipt bundle envelope: %w", err)
		return VerifySummary{Valid: false, Mode: "bundle", KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if bundle.BundleVersion != ReceiptBundleVersion {
		e := fmt.Errorf("unsupported bundle_version %q (expected %q)", bundle.BundleVersion, ReceiptBundleVersion)
		return VerifySummary{Valid: false, Mode: "bundle", KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if bundle.Scope != "full" && bundle.Scope != "session" {
		e := fmt.Errorf("invalid bundle scope %q (expected \"full\" or \"session\")", bundle.Scope)
		return VerifySummary{Valid: false, Mode: "bundle", KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if bundle.Scope == "session" && strings.TrimSpace(bundle.SessionID) == "" {
		e := fmt.Errorf("session-scoped bundle missing session_id")
		return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if bundle.Scope == "full" && strings.TrimSpace(bundle.SessionID) != "" {
		e := fmt.Errorf("full-scoped bundle must not set session_id")
		return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if subtle.ConstantTimeCompare([]byte(bundle.KeyID), []byte(expectedKeyID)) != 1 {
		e := fmt.Errorf("bundle key_id mismatch: bundle=%q pubkey=%q", bundle.KeyID, expectedKeyID)
		return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if len(bundle.Receipts) == 0 {
		e := fmt.Errorf("receipt bundle contains zero receipts")
		return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if bundle.Count != len(bundle.Receipts) {
		e := fmt.Errorf("bundle count mismatch: header=%d actual=%d", bundle.Count, len(bundle.Receipts))
		return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, KeyID: expectedKeyID, Error: e.Error()}, e
	}

	// Never allow untrusted bundle metadata (scope=="session") to silently downgrade strict_chain.
	// Callers must explicitly pass strictChain=false (--strict-chain=false) to accept non-contiguous partial bundles.
	strict := true
	if strictChain != nil {
		strict = *strictChain
	}

	infos := make([]verifiedReceiptInfo, 0, len(bundle.Receipts))
	for i, rRaw := range bundle.Receipts {
		info, err := verifySingleReceiptRaw(rRaw, pub, expectedKeyID)
		if err != nil {
			e := fmt.Errorf("bundle receipt[%d]: %w", i, err)
			return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, SessionID: bundle.SessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		if bundle.Scope == "session" && info.sessionID != bundle.SessionID {
			e := fmt.Errorf("bundle receipt[%d] session_id=%q does not match bundle session_id=%q", i, info.sessionID, bundle.SessionID)
			return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, SessionID: bundle.SessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		if info.ephemeralKey != bundle.EphemeralKey {
			e := fmt.Errorf("bundle receipt[%d] ephemeral_key=%v does not match bundle ephemeral_key=%v", i, info.ephemeralKey, bundle.EphemeralKey)
			return VerifySummary{Valid: false, Mode: "bundle", Scope: bundle.Scope, SessionID: bundle.SessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		infos = append(infos, info)
	}

	summary, err := validateReceiptSet(infos, "bundle", bundle.Scope, bundle.SessionID, expectedKeyID, strict)
	if err != nil {
		return summary, err
	}
	if bundle.HeadSeq != summary.HeadSeq || bundle.HeadHash != summary.HeadHash {
		e := fmt.Errorf("bundle head mismatch: header=(%d, %s) verified=(%d, %s)", bundle.HeadSeq, bundle.HeadHash, summary.HeadSeq, summary.HeadHash)
		summary.Valid = false
		summary.Error = e.Error()
		return summary, e
	}
	return summary, nil
}

// VerifyReceiptPath verifies a single receipt file, a receipt bundle file, or a directory of *.json receipt files offline.
func VerifyReceiptPath(path string, pub ed25519.PublicKey, strictChain *bool) (VerifySummary, error) {
	expectedKeyID := KeyID(pub)
	if expectedKeyID == "" {
		err := fmt.Errorf("invalid Ed25519 public key")
		return VerifySummary{Valid: false, Error: err.Error()}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		e := fmt.Errorf("stat %q: %w", path, err)
		return VerifySummary{Valid: false, KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if !info.IsDir() {
		raw, err := readBoundedRegularFile(path, MaxBundleBytes, false)
		if err != nil {
			e := fmt.Errorf("read %q: %w", path, err)
			return VerifySummary{Valid: false, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		return VerifyReceiptBytes(raw, pub, strictChain)
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		e := fmt.Errorf("read directory %q: %w", path, err)
		return VerifySummary{Valid: false, Mode: "directory", KeyID: expectedKeyID, Error: e.Error()}, e
	}

	var jsonFiles []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			jsonFiles = append(jsonFiles, filepath.Join(path, entry.Name()))
		}
	}
	sort.Strings(jsonFiles)
	if len(jsonFiles) == 0 {
		e := fmt.Errorf("directory %q contains no .json receipt files", path)
		return VerifySummary{Valid: false, Mode: "directory", KeyID: expectedKeyID, Error: e.Error()}, e
	}
	if len(jsonFiles) > MaxReceiptDirFiles {
		e := fmt.Errorf("directory %q exceeds max %d receipt files", path, MaxReceiptDirFiles)
		return VerifySummary{Valid: false, Mode: "directory", KeyID: expectedKeyID, Error: e.Error()}, e
	}

	strict := true
	if strictChain != nil {
		strict = *strictChain
	}

	infos := make([]verifiedReceiptInfo, 0, len(jsonFiles))
	for _, fp := range jsonFiles {
		raw, err := readBoundedRegularFile(fp, MaxReceiptBytes, false)
		if err != nil {
			e := fmt.Errorf("read receipt %q: %w", filepath.Base(fp), err)
			return VerifySummary{Valid: false, Mode: "directory", StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		vi, err := verifySingleReceiptRaw(raw, pub, expectedKeyID)
		if err != nil {
			e := fmt.Errorf("receipt %q: %w", filepath.Base(fp), err)
			return VerifySummary{Valid: false, Mode: "directory", StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		infos = append(infos, vi)
	}

	return validateReceiptSet(infos, "directory", "full", "", expectedKeyID, strict)
}

func validateReceiptSet(infos []verifiedReceiptInfo, mode, scope, sessionID, expectedKeyID string, strict bool) (VerifySummary, error) {
	if len(infos) == 0 {
		e := errors.New("no receipts to verify")
		return VerifySummary{Valid: false, Mode: mode, Scope: scope, SessionID: sessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
	}

	sort.Slice(infos, func(i, j int) bool {
		if infos[i].seq != infos[j].seq {
			return infos[i].seq < infos[j].seq
		}
		return infos[i].decisionID < infos[j].decisionID
	})

	seenSeq := make(map[int64]struct{}, len(infos))
	seenDec := make(map[string]struct{}, len(infos))
	pvSet := make(map[string]struct{})
	anyEphemeral := false

	for i, cur := range infos {
		if _, dup := seenSeq[cur.seq]; dup {
			e := fmt.Errorf("duplicate chain_seq %d", cur.seq)
			return VerifySummary{Valid: false, Mode: mode, Scope: scope, SessionID: sessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		seenSeq[cur.seq] = struct{}{}
		if _, dup := seenDec[cur.decisionID]; dup {
			e := fmt.Errorf("duplicate decision_id %q", cur.decisionID)
			return VerifySummary{Valid: false, Mode: mode, Scope: scope, SessionID: sessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		seenDec[cur.decisionID] = struct{}{}
		if cur.policyVersion != "" {
			pvSet[cur.policyVersion] = struct{}{}
		}
		if cur.ephemeralKey {
			anyEphemeral = true
		}

		if i == 0 {
			if strict && cur.seq != 1 {
				e := fmt.Errorf("strict chain broken: expected first chain_seq=1, got %d (pass --strict-chain=false only for verified partial/session exports)", cur.seq)
				return VerifySummary{Valid: false, Mode: mode, Scope: scope, SessionID: sessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
			}
			if cur.seq == 1 && cur.prevHash != decisionGenesisHash {
				e := fmt.Errorf("chain_seq=1 prev_hash does not match genesis hash")
				return VerifySummary{Valid: false, Mode: mode, Scope: scope, SessionID: sessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
			}
			continue
		}

		prev := infos[i-1]
		if strict && cur.seq != prev.seq+1 {
			e := fmt.Errorf("strict chain gap: expected chain_seq=%d after %d, got %d (pass --strict-chain=false only for verified partial/session exports)", prev.seq+1, prev.seq, cur.seq)
			return VerifySummary{Valid: false, Mode: mode, Scope: scope, SessionID: sessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
		if cur.seq == prev.seq+1 && cur.prevHash != prev.entryHash {
			e := fmt.Errorf("hash chain link broken between seq=%d and seq=%d", prev.seq, cur.seq)
			return VerifySummary{Valid: false, Mode: mode, Scope: scope, SessionID: sessionID, StrictChain: strict, KeyID: expectedKeyID, Error: e.Error()}, e
		}
	}

	pvs := make([]string, 0, len(pvSet))
	for pv := range pvSet {
		pvs = append(pvs, pv)
	}
	sort.Strings(pvs)

	first := infos[0]
	last := infos[len(infos)-1]
	return VerifySummary{
		Valid:          true,
		Mode:           mode,
		Scope:          scope,
		SessionID:      sessionID,
		StrictChain:    strict,
		KeyID:          expectedKeyID,
		EphemeralKey:   anyEphemeral,
		VerifiedCount:  len(infos),
		FirstSeq:       first.seq,
		HeadSeq:        last.seq,
		HeadHash:       last.entryHash,
		PolicyVersions: pvs,
	}, nil
}
