// Package httpproxy implements Taintwall's explicit HTTP/SSE reverse proxy,
// session/lineage extraction, and MCP transport adapters.
package httpproxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
)

const MaxLineageDepth = 8

var (
	validSessionSegment = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,64}$`)
	validAgentID        = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

// RouteKind identifies whether a request targets an LLM or MCP upstream.
type RouteKind string

const (
	RouteLLM RouteKind = "llm"
	RouteMCP RouteKind = "mcp"
)

// RouteInfo holds the validated session lineage and upstream routing target.
type RouteInfo struct {
	SessionID       string
	ParentSessionID string
	Lineage         []string
	LineageRaw      string
	AgentID         string
	URLAgentID      string // non-empty when /a/<agent_id>/... prefix was supplied (RFC-007)
	Kind            RouteKind
	UpstreamName    string
	UpstreamPath    string
	MissingSession  bool
	Warning         string
}

// RouteError represents a fail-closed HTTP routing/session validation error.
type RouteError struct {
	Status  int
	Code    string
	Message string
}

func (e *RouteError) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

// ParseRoute extracts session lineage and upstream target from the request path
// and headers, enforcing F09 segment rules, path traversal checks, and missing-session policy.
func ParseRoute(r *http.Request, preset config.Preset, allowIPFallback bool, bodyPrefix []byte) (RouteInfo, error) {
	if hasTraversalSegment(r.URL.Path) || (r.URL.RawPath != "" && hasTraversalSegment(r.URL.RawPath)) {
		return RouteInfo{}, &RouteError{
			Status:  http.StatusBadRequest,
			Code:    "INVALID_PATH",
			Message: "path traversal segment '..' rejected",
		}
	}

	rawAgentID := strings.TrimSpace(r.Header.Get("X-Agent-ID"))
	agentID := "default"
	if rawAgentID != "" {
		if !validAgentID.MatchString(rawAgentID) {
			return RouteInfo{}, &RouteError{
				Status:  http.StatusBadRequest,
				Code:    "INVALID_AGENT_ID",
				Message: "X-Agent-ID must match ^[a-zA-Z0-9._-]{1,64}$",
			}
		}
		agentID = rawAgentID
	}

	// Collapse duplicate slashes while preserving clean segment structure.
	cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	trimmed := strings.TrimPrefix(cleanPath, "/")
	var parts []string
	if trimmed != "" {
		parts = strings.Split(trimmed, "/")
	}

	var info RouteInfo
	if len(parts) >= 4 && parts[0] == "a" {
		urlAgent := strings.TrimSpace(parts[1])
		if !validAgentID.MatchString(urlAgent) {
			return RouteInfo{}, &RouteError{
				Status:  http.StatusBadRequest,
				Code:    "INVALID_AGENT_ID",
				Message: "URL /a/<agent_id> must match ^[a-zA-Z0-9._-]{1,64}$",
			}
		}
		if rawAgentID != "" && rawAgentID != urlAgent {
			return RouteInfo{}, &RouteError{
				Status:  http.StatusForbidden,
				Code:    "AGENT_ID_MISMATCH",
				Message: fmt.Sprintf("X-Agent-ID %q conflicts with URL /a/%s", rawAgentID, urlAgent),
			}
		}
		agentID = urlAgent
		info.URLAgentID = urlAgent
		parts = parts[2:]
	}
	info.AgentID = agentID

	var rest []string
	if len(parts) >= 4 && parts[0] == "s" {
		lineageRaw := parts[1]
		segs, err := parseLineage(lineageRaw)
		if err != nil {
			return RouteInfo{}, &RouteError{
				Status:  http.StatusBadRequest,
				Code:    "INVALID_SESSION_ID",
				Message: err.Error(),
			}
		}
		info.SessionID = segs[len(segs)-1]
		hdrParent := strings.TrimSpace(r.Header.Get("X-Parent-Session-ID"))
		if len(segs) > 1 {
			info.ParentSessionID = segs[len(segs)-2]
			if hdrParent != "" {
				pSegs, pErr := parseLineage(hdrParent)
				if pErr != nil || pSegs[len(pSegs)-1] != info.ParentSessionID {
					return RouteInfo{}, &RouteError{
						Status:  http.StatusBadRequest,
						Code:    "INVALID_SESSION_ID",
						Message: "X-Parent-Session-ID conflicts with URL session lineage",
					}
				}
			}
			info.Lineage = segs
		} else if hdrParent != "" {
			pSegs, pErr := parseLineage(hdrParent)
			if pErr != nil {
				return RouteInfo{}, &RouteError{
					Status:  http.StatusBadRequest,
					Code:    "INVALID_SESSION_ID",
					Message: "invalid X-Parent-Session-ID: " + pErr.Error(),
				}
			}
			if len(pSegs)+1 > MaxLineageDepth {
				return RouteInfo{}, &RouteError{
					Status:  http.StatusBadRequest,
					Code:    "INVALID_SESSION_ID",
					Message: fmt.Sprintf("lineage depth exceeds max %d", MaxLineageDepth),
				}
			}
			info.ParentSessionID = pSegs[len(pSegs)-1]
			info.Lineage = append(pSegs, info.SessionID)
		} else {
			info.Lineage = segs
		}
		info.LineageRaw = strings.Join(info.Lineage, "~")
		rest = parts[2:]
	} else {
		rest = parts
		hdrSID := strings.TrimSpace(r.Header.Get("X-Session-ID"))
		hdrParent := strings.TrimSpace(r.Header.Get("X-Parent-Session-ID"))
		if hdrSID != "" {
			if !validSessionSegment.MatchString(hdrSID) {
				return RouteInfo{}, &RouteError{
					Status:  http.StatusBadRequest,
					Code:    "INVALID_SESSION_ID",
					Message: "X-Session-ID must match ^[a-zA-Z0-9_-]{8,64}$",
				}
			}
			info.SessionID = hdrSID
			if hdrParent != "" {
				segs, err := parseLineage(hdrParent)
				if err != nil {
					return RouteInfo{}, &RouteError{
						Status:  http.StatusBadRequest,
						Code:    "INVALID_SESSION_ID",
						Message: "invalid X-Parent-Session-ID: " + err.Error(),
					}
				}
				if len(segs)+1 > MaxLineageDepth {
					return RouteInfo{}, &RouteError{
						Status:  http.StatusBadRequest,
						Code:    "INVALID_SESSION_ID",
						Message: fmt.Sprintf("lineage depth exceeds max %d", MaxLineageDepth),
					}
				}
				info.ParentSessionID = segs[len(segs)-1]
				info.Lineage = append(segs, hdrSID)
			} else {
				info.Lineage = []string{hdrSID}
			}
			info.LineageRaw = strings.Join(info.Lineage, "~")
		}
	}

	if len(rest) < 2 {
		return RouteInfo{}, &RouteError{
			Status:  http.StatusNotFound,
			Code:    "ROUTE_NOT_FOUND",
			Message: "expected [/a/<agent_id>][/s/<sid>]/{llm|mcp}/<upstream>/...",
		}
	}

	switch rest[0] {
	case string(RouteLLM):
		info.Kind = RouteLLM
	case string(RouteMCP):
		info.Kind = RouteMCP
	default:
		return RouteInfo{}, &RouteError{
			Status:  http.StatusNotFound,
			Code:    "ROUTE_NOT_FOUND",
			Message: "unknown route kind; expected llm or mcp",
		}
	}

	info.UpstreamName = rest[1]
	if info.UpstreamName == "" {
		return RouteInfo{}, &RouteError{
			Status:  http.StatusBadRequest,
			Code:    "INVALID_UPSTREAM",
			Message: "upstream name is required",
		}
	}
	if len(rest) > 2 {
		info.UpstreamPath = path.Clean("/" + strings.Join(rest[2:], "/"))
	}

	if info.SessionID == "" {
		if preset == config.PresetHard {
			return RouteInfo{}, &RouteError{
				Status:  http.StatusBadRequest,
				Code:    "MISSING_SESSION_ID",
				Message: "session_id is required in hard preset",
			}
		}
		info.MissingSession = true
		remoteIP := extractRemoteIP(r.RemoteAddr)
		if allowIPFallback {
			info.SessionID = deriveSessionHash("ipfb", remoteIP, agentID, nil, nil)
			info.Warning = "missing session_id; using explicit dev allow_ip_fallback (unsafe behind K8s NAT)"
		} else {
			authHash := sha256Sum([]byte(r.Header.Get("Authorization") + "|" + r.Header.Get("x-api-key")))
			info.SessionID = deriveSessionHash("anon", remoteIP, agentID, authHash, bodyPrefix)
			info.Warning = "missing session_id; derived isolated hash key (pass /s/<sid>/ or X-Session-ID)"
		}
		info.Lineage = []string{info.SessionID}
		info.LineageRaw = info.SessionID
	}

	return info, nil
}

func parseLineage(raw string) ([]string, error) {
	if raw == "" {
		return nil, errors.New("empty session_id")
	}
	sep := "~"
	if !strings.Contains(raw, "~") && strings.Contains(raw, ":") {
		sep = ":"
	} else if strings.Contains(raw, "~") && strings.Contains(raw, ":") {
		return nil, errors.New("cannot mix '~' and ':' lineage separators")
	}
	segs := strings.Split(raw, sep)
	if len(segs) > MaxLineageDepth {
		return nil, fmt.Errorf("lineage depth %d exceeds max %d", len(segs), MaxLineageDepth)
	}
	for _, s := range segs {
		if !validSessionSegment.MatchString(s) {
			return nil, fmt.Errorf("session segment %q must match ^[a-zA-Z0-9_-]{8,64}$", s)
		}
	}
	return segs, nil
}

func extractRemoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil && host != "" {
		return host
	}
	return addr
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func deriveSessionHash(prefix, remoteIP, agentID string, authHash, bodyPrefix []byte) string {
	h := sha256.New()
	h.Write([]byte(remoteIP))
	h.Write([]byte{0})
	h.Write([]byte(agentID))
	h.Write([]byte{0})
	h.Write(authHash)
	h.Write([]byte{0})
	if len(bodyPrefix) > 512 {
		bodyPrefix = bodyPrefix[:512]
	}
	h.Write(bodyPrefix)
	return prefix + "_" + hex.EncodeToString(h.Sum(nil))[:24]
}

// PeekURLAgentID extracts a syntactically valid URL-embedded /a/<agent_id>/... prefix
// before ParseRoute so per-agent presets (e.g. hard missing_session_id) resolve accurately (RFC-007).
func PeekURLAgentID(urlPath, rawPath string) string {
	if hasTraversalSegment(urlPath) || (rawPath != "" && hasTraversalSegment(rawPath)) {
		return ""
	}
	cleanPath := path.Clean("/" + strings.TrimPrefix(urlPath, "/"))
	trimmed := strings.TrimPrefix(cleanPath, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) >= 4 && parts[0] == "a" {
		cand := strings.TrimSpace(parts[1])
		if validAgentID.MatchString(cand) {
			return cand
		}
	}
	return ""
}
