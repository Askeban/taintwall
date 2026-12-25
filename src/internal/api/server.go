// Package api provides Taintwall's loopback JSON status, metrics, audit, and
// token-gated out-of-band approval API (RFC-001 v0.3 §8).
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/sec-company/taintwall/internal/approval"
	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/graph"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/taint"
)

// MetricsSource exposes runtime proxy health metrics (Slice 1 backward-compatible).
type MetricsSource interface {
	Metrics() httpproxy.HealthMetrics
}

// Slice3Source optionally exposes Slice 3 runtime subsystems for /api/v1/{metrics,sessions,audit,approvals}.
type Slice3Source interface {
	MetricsSource
	DAG() *taint.DAG
	ApprovalManager() *approval.Manager
	AuditMetrics() *audit.Metrics
	AuditRing() *audit.RingBuffer
}

// PolicyController exposes on-the-fly dynamic policy import and active policy inspection.
type PolicyController interface {
	ReloadPolicy(raw []byte, importMode string) (httpproxy.PolicyReloadResult, error)
	PolicySummary() httpproxy.PolicySummary
}

// KillController exposes immediate session/agent kill-switch revocation.
type KillController interface {
	Kill(ctx context.Context, entityType, entityID, reason string) error
}

// GraphSource optionally exposes the SQLite audit store for /api/v1/graph.
type GraphSource interface {
	AuditStore() *audit.Store
}

// NewHandler constructs the read-only v1 JSON API mux plus token-gated approval, policy & kill endpoints.
func NewHandler(cfg config.Config, version string, src MetricsSource) http.Handler {
	mux := http.NewServeMux()
	s3, _ := src.(Slice3Source)
	pc, _ := src.(PolicyController)
	kc, _ := src.(KillController)
	gs, _ := src.(GraphSource)

	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		var m httpproxy.HealthMetrics
		if src != nil {
			m = src.Metrics()
		}
		if m.SessionChurnAlerts == nil {
			m.SessionChurnAlerts = []httpproxy.ChurnAlert{}
		}
		activePreset := cfg.Preset
		if pc != nil {
			if sum := pc.PolicySummary(); sum.Preset != "" {
				activePreset = sum.Preset
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":                      "ok",
			"version":                     version,
			"mode":                        cfg.Mode,
			"preset":                      activePreset,
			"session_churn_alerts":        m.SessionChurnAlerts,
			"unmonitored_responses_count": m.UnmonitoredResponsesCount,
			"ssrf_blocked_count":          m.SSRFBlockedCount,
			"rug_pull_blocked_count":      m.RugPullBlockedCount,
			"day0_poison_blocked_count":   m.Day0PoisonBlockedCount,
			"list_changed_invalidations":  m.ListChangedInvalidations,
			"audit_dropped_events":        m.AuditDroppedEvents,
		})
	})

	mux.HandleFunc("GET /api/v1/metrics", func(w http.ResponseWriter, r *http.Request) {
		var snap audit.MetricsSnapshot
		if s3 != nil && s3.AuditMetrics() != nil {
			snap = s3.AuditMetrics().Snapshot()
		} else {
			snap = audit.NewMetrics().Snapshot()
		}
		agentFilter := strings.TrimSpace(r.URL.Query().Get("agent_id"))
		w.Header().Set("Content-Type", "application/json")
		if agentFilter != "" {
			if am, ok := snap.ByAgent[agentFilter]; ok {
				_ = json.NewEncoder(w).Encode(am)
				return
			}
			_ = json.NewEncoder(w).Encode(audit.AgentMetricsSnapshot{
				BlocksByRule: map[string]uint64{},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(snap)
	})

	mux.HandleFunc("GET /api/v1/sessions", func(w http.ResponseWriter, _ *http.Request) {
		sessions := []taint.SessionSnapshot{}
		if s3 != nil && s3.DAG() != nil {
			sessions = s3.DAG().ListSessions()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sessions": sessions,
		})
	})

	mux.HandleFunc("GET /api/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		sessionID := strings.TrimSpace(r.URL.Query().Get("session"))
		agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
		limit := 50
		if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
			if n, err := strconv.Atoi(rawLim); err == nil && n > 0 && n <= 500 {
				limit = n
			}
		}
		recs := []audit.DecisionRecord{}
		if s3 != nil && s3.AuditRing() != nil {
			if got := s3.AuditRing().RecentFiltered(r.Context(), sessionID, agentID, limit); got != nil {
				recs = got
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decisions": recs,
		})
	})

	mux.HandleFunc("GET /api/v1/graph", func(w http.ResponseWriter, r *http.Request) {
		if gs == nil || gs.AuditStore() == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "GRAPH_STORE_UNAVAILABLE", "audit store not initialized")
			return
		}
		sessionID := strings.TrimSpace(r.URL.Query().Get("session"))
		agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if format == "" {
			format = "json"
		}
		maxNodes := 2000
		if rawMax := strings.TrimSpace(r.URL.Query().Get("max_nodes")); rawMax != "" {
			if n, err := strconv.Atoi(rawMax); err == nil && n > 0 && n <= 10000 {
				maxNodes = n
			}
		}
		doc, err := graph.Build(r.Context(), gs.AuditStore(), graph.BuildOptions{
			SessionFilter: sessionID,
			AgentFilter:   agentID,
			MaxDecisions:  maxNodes,
		})
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "GRAPH_BUILD_ERROR", err.Error())
			return
		}
		switch format {
		case "json":
			payload, err := graph.RenderJSON(doc)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, "GRAPH_ENCODE_ERROR", err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(payload)
		case "cytoscape":
			payload, err := graph.RenderCytoscapeJSON(doc, sessionID)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, "GRAPH_ENCODE_ERROR", err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(payload)
		case "mermaid":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, graph.RenderMermaid(doc, sessionID))
		case "dot":
			w.Header().Set("Content-Type", "text/vnd.graphviz; charset=utf-8")
			_, _ = io.WriteString(w, graph.RenderDOT(doc, sessionID))
		case "csv":
			payload, err := graph.RenderCSV(doc, sessionID)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, "GRAPH_ENCODE_ERROR", err.Error())
				return
			}
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			_, _ = w.Write(payload)
		default:
			writeAPIError(w, http.StatusBadRequest, "INVALID_FORMAT", "supported formats: json, cytoscape, mermaid, dot, csv")
		}
	})

	mux.HandleFunc("GET /api/v1/policy", func(w http.ResponseWriter, _ *http.Request) {
		if pc == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "POLICY_CONTROLLER_UNAVAILABLE", "policy controller not initialized")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pc.PolicySummary())
	})

	mux.HandleFunc("POST /api/v1/policy/import", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdminToken(cfg, w, r, "POLICY_API_TOKEN_NOT_CONFIGURED") {
			return
		}
		if pc == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "POLICY_CONTROLLER_UNAVAILABLE", "policy controller not initialized")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(http.MaxBytesReader(w, r.Body, 1<<20), (1<<20)+1))
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read policy payload (max 1 MiB)")
			return
		}
		mode := strings.TrimSpace(r.URL.Query().Get("mode"))
		res, err := pc.ReloadPolicy(raw, mode)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "POLICY_IMPORT_REJECTED", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})

	mux.HandleFunc("GET /api/v1/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdminToken(cfg, w, r, "APPROVAL_API_TOKEN_NOT_CONFIGURED") {
			return
		}
		if s3 == nil || s3.ApprovalManager() == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "APPROVAL_MANAGER_UNAVAILABLE", "approval manager not initialized")
			return
		}
		approvalID := strings.TrimSpace(r.PathValue("id"))
		if approvalID == "" {
			writeAPIError(w, http.StatusBadRequest, "MISSING_APPROVAL_ID", "approval id is required")
			return
		}
		tkt, ok := s3.ApprovalManager().GetTicket(r.Context(), approvalID)
		if !ok {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "approval ticket not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tkt)
	})

	mux.HandleFunc("POST /api/v1/approvals/{id}/decide", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdminToken(cfg, w, r, "APPROVAL_API_TOKEN_NOT_CONFIGURED") {
			return
		}

		if s3 == nil || s3.ApprovalManager() == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "APPROVAL_MANAGER_UNAVAILABLE", "approval manager not initialized")
			return
		}

		approvalID := strings.TrimSpace(r.PathValue("id"))
		if approvalID == "" {
			writeAPIError(w, http.StatusBadRequest, "MISSING_APPROVAL_ID", "approval id is required")
			return
		}

		var body struct {
			Approve  *bool  `json:"approve"`
			Decision string `json:"decision"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_JSON", "expected JSON body with approve: true|false")
			return
		}
		var approve bool
		switch {
		case body.Approve != nil:
			approve = *body.Approve
		case strings.EqualFold(strings.TrimSpace(body.Decision), "approve"):
			approve = true
		case strings.EqualFold(strings.TrimSpace(body.Decision), "deny"):
			approve = false
		default:
			writeAPIError(w, http.StatusBadRequest, "MISSING_DECISION", "specify approve: true|false or decision: approve|deny")
			return
		}

		tkt, err := s3.ApprovalManager().Decide(r.Context(), approvalID, approve)
		if err != nil {
			switch {
			case errors.Is(err, approval.ErrNotFound):
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
			case errors.Is(err, approval.ErrExpired):
				writeAPIError(w, http.StatusGone, "EXPIRED", err.Error())
			case errors.Is(err, approval.ErrAlreadyFinal):
				writeAPIError(w, http.StatusConflict, "ALREADY_FINAL", err.Error())
			default:
				writeAPIError(w, http.StatusInternalServerError, "APPROVAL_ERROR", err.Error())
			}
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tkt)
	})

	mux.HandleFunc("POST /api/v1/kill", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdminToken(cfg, w, r, "KILL_API_TOKEN_NOT_CONFIGURED") {
			return
		}
		if kc == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "KILL_CONTROLLER_UNAVAILABLE", "kill controller not initialized")
			return
		}
		var body struct {
			SessionID string `json:"session_id"`
			AgentID   string `json:"agent_id"`
			Reason    string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_JSON", "expected JSON body with session_id or agent_id")
			return
		}
		sid := strings.TrimSpace(body.SessionID)
		aid := strings.TrimSpace(body.AgentID)
		if sid == "" && aid == "" {
			writeAPIError(w, http.StatusBadRequest, "MISSING_TARGET", "session_id or agent_id is required")
			return
		}
		reason := strings.TrimSpace(body.Reason)
		if reason == "" {
			reason = "emergency operator kill switch"
		} else if len(reason) > 512 {
			reason = reason[:512]
		}
		if sid != "" {
			if err := kc.Kill(r.Context(), "session", sid, reason); err != nil {
				writeAPIError(w, http.StatusInternalServerError, "KILL_FAILED", err.Error())
				return
			}
		}
		if aid != "" {
			if err := kc.Kill(r.Context(), "agent", aid, reason); err != nil {
				writeAPIError(w, http.StatusInternalServerError, "KILL_FAILED", err.Error())
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     "killed",
			"session_id": sid,
			"agent_id":   aid,
			"reason":     reason,
		})
	})

	return mux
}

func authorizeAdminToken(cfg config.Config, w http.ResponseWriter, r *http.Request, unsetCode string) bool {
	expectedToken := strings.TrimSpace(cfg.APIToken)
	if expectedToken == "" {
		expectedToken = strings.TrimSpace(os.Getenv("TAINTWALL_API_TOKEN"))
	}
	if expectedToken == "" {
		writeAPIError(w, http.StatusForbidden, unsetCode,
			"configure api_token or TAINTWALL_API_TOKEN to access admin control endpoints")
		return false
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authHdr, "Bearer ") {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing Bearer token")
		return false
	}
	provided := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expectedToken)) != 1 {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "invalid admin API token")
		return false
	}
	return true
}

func writeAPIError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
}
