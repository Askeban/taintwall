// Package api provides Taintwall's loopback JSON status and audit API.
package api

import (
	"encoding/json"
	"net/http"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
)

// MetricsSource exposes runtime proxy health metrics.
type MetricsSource interface {
	Metrics() httpproxy.HealthMetrics
}

// NewHandler constructs the read-only v1 JSON API mux.
func NewHandler(cfg config.Config, version string, metrics MetricsSource) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		var m httpproxy.HealthMetrics
		if metrics != nil {
			m = metrics.Metrics()
		}
		if m.SessionChurnAlerts == nil {
			m.SessionChurnAlerts = []httpproxy.ChurnAlert{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":                      "ok",
			"version":                     version,
			"mode":                        cfg.Mode,
			"preset":                      cfg.Preset,
			"session_churn_alerts":        m.SessionChurnAlerts,
			"unmonitored_responses_count": m.UnmonitoredResponsesCount,
			"ssrf_blocked_count":          m.SSRFBlockedCount,
			"rug_pull_blocked_count":      m.RugPullBlockedCount,
			"day0_poison_blocked_count":   m.Day0PoisonBlockedCount,
			"list_changed_invalidations":  m.ListChangedInvalidations,
		})
	})
	return mux
}
