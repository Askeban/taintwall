// Package auth implements RFC-001 v0.3 §3.2 Mode B zero-secret authentication:
//   - gw_tok JWT verifier strictly pinned to EdDSA & ES256 with bounded jti replay cache (F11)
//   - CredentialBroker interface (Resolve invoked STRICTLY post-ALLOW) + EnvBroker
//   - InjectedCredential with []byte zeroing via clear()
//   - v1.5 RequestSigner interface hook (AWS Bedrock SigV4 / GCP IAM)
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/taint"
)

var (
	ErrCredentialNotFound = errors.New("UPSTREAM_CREDENTIAL_NOT_FOUND")
)

// Principal represents a cryptographically verified Mode B agent identity.
type Principal struct {
	AgentID         string
	SessionID       string
	ParentSessionID string
	OwnerSubject    string
	ActChain        []string
	AllowedScopes   []string
	TokenJTI        string
	PrincipalTier   string
	CallerRole      string
	ExpiresAt       time.Time
}

// UpstreamTarget identifies the downstream LLM provider or MCP server receiving credentials.
type UpstreamTarget struct {
	Kind     string // "llm" | "mcp"
	Name     string // "openai" | "anthropic" | "<mcp_server>"
	Endpoint string
}

// InjectedCredential holds a short-lived upstream credential in mutable []byte
// so the caller MUST invoke Zero() via defer immediately post-write (F11).
type InjectedCredential struct {
	HeaderName  string // "Authorization" | "x-api-key"
	HeaderValue []byte // MUST be []byte (never string)
	ExpiresAt   time.Time
}

// Zero scrubs the credential bytes in-place using Go's built-in clear().
func (c *InjectedCredential) Zero() {
	if c == nil {
		return
	}
	clear(c.HeaderValue)
	c.HeaderValue = nil
}

// CredentialBroker resolves upstream API keys/tokens on behalf of an authenticated Principal.
// INVARIANT (F11): MUST be invoked ONLY AFTER PolicyEngine returns ALLOW.
type CredentialBroker interface {
	Resolve(ctx context.Context, p Principal, t UpstreamTarget, s taint.State) (InjectedCredential, error)
	Health(ctx context.Context) error
}

// RequestSigner is the v1.5 extension hook for post-body-splice request signing
// (e.g., AWS Bedrock SigV4 or GCP IAM).
type RequestSigner interface {
	Sign(ctx context.Context, req *http.Request, body []byte, cred InjectedCredential) error
}

// EnvBroker resolves upstream credentials from TAINTWALL_UPSTREAM_<TARGET>_KEY env vars.
type EnvBroker struct {
	lookupEnv func(string) (string, bool)
}

// NewEnvBroker constructs the OSS Mode B environment-variable credential broker.
func NewEnvBroker() *EnvBroker {
	return &EnvBroker{lookupEnv: os.LookupEnv}
}

// Resolve looks up TAINTWALL_UPSTREAM_<UPPER_NAME>_KEY and returns a mutable []byte
// Authorization (or x-api-key for Anthropic) credential header.
func (b *EnvBroker) Resolve(_ context.Context, _ Principal, t UpstreamTarget, _ taint.State) (InjectedCredential, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(t.Name), "-", "_"))
	envKey := "TAINTWALL_UPSTREAM_" + norm + "_KEY"
	lookup := b.lookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	val, ok := lookup(envKey)
	if !ok || strings.TrimSpace(val) == "" {
		return InjectedCredential{}, fmt.Errorf("%w: %s not set", ErrCredentialNotFound, envKey)
	}
	val = strings.TrimSpace(val)

	hdrName := "Authorization"
	hdrVal := []byte("Bearer " + val)
	if strings.EqualFold(t.Name, "anthropic") {
		hdrName = "x-api-key"
		hdrVal = []byte(val)
	}
	return InjectedCredential{
		HeaderName:  hdrName,
		HeaderValue: hdrVal,
		ExpiresAt:   time.Now().Add(5 * time.Minute),
	}, nil
}

// Health reports broker readiness.
func (b *EnvBroker) Health(_ context.Context) error { return nil }
