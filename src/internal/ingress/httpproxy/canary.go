package httpproxy

import (
	"strings"
	"sync"
	"time"
)

const (
	canaryMinSessions    = 20
	canaryThresholdRatio = 0.80
	canaryWindowCapacity = 256
	canaryMaxAgents      = 512
)

// ChurnAlert describes an active F09 Session-Churn Canary warning for an agent.
type ChurnAlert struct {
	AgentID          string  `json:"agent_id"`
	Reason           string  `json:"reason"`
	SampledSessions  int     `json:"sampled_sessions"`
	SingleTurnRatio  float64 `json:"single_turn_ratio"`
	MCPOnlyRatio     float64 `json:"mcp_only_ratio"`
	DetectedAtUnixMs int64   `json:"detected_at_unix_ms"`
}

type sessionStats struct {
	llmCalls int
	mcpCalls int
}

type agentCanaryWindow struct {
	order    []string
	sessions map[string]*sessionStats
	alert    *ChurnAlert
}

// SessionChurnCanary detects misconfigured per-turn session IDs or uncorrelated
// MCP traffic that would silently keep sessions Clean (F09).
type SessionChurnCanary struct {
	mu         sync.Mutex
	agentOrder []string
	agents     map[string]*agentCanaryWindow
	onWarn     func(ChurnAlert)
}

// NewSessionChurnCanary creates a thread-safe F09 churn detector.
func NewSessionChurnCanary(onWarn func(ChurnAlert)) *SessionChurnCanary {
	return &SessionChurnCanary{
		agents: make(map[string]*agentCanaryWindow),
		onWarn: onWarn,
	}
}

// Record logs one observed request for (agentID, sessionID, kind) and returns a
// newly triggered ChurnAlert if thresholds cross.
func (c *SessionChurnCanary) Record(agentID, sessionID string, kind RouteKind) *ChurnAlert {
	var notifyAlert *ChurnAlert

	c.mu.Lock()
	win, ok := c.agents[agentID]
	if !ok {
		if len(c.agentOrder) >= canaryMaxAgents {
			evictAgent := c.agentOrder[0]
			c.agentOrder = c.agentOrder[1:]
			delete(c.agents, evictAgent)
		}
		win = &agentCanaryWindow{
			sessions: make(map[string]*sessionStats, canaryWindowCapacity),
		}
		c.agents[agentID] = win
		c.agentOrder = append(c.agentOrder, agentID)
	}

	st, exists := win.sessions[sessionID]
	if !exists {
		if len(win.order) >= canaryWindowCapacity {
			evict := win.order[0]
			win.order = win.order[1:]
			delete(win.sessions, evict)
		}
		st = &sessionStats{}
		win.sessions[sessionID] = st
		win.order = append(win.order, sessionID)
	}

	switch kind {
	case RouteLLM:
		st.llmCalls++
	case RouteMCP:
		st.mcpCalls++
	}

	total := len(win.sessions)
	if total < canaryMinSessions {
		c.mu.Unlock()
		return nil
	}

	var singleTurn, mcpOnly int
	for _, s := range win.sessions {
		if s.llmCalls+s.mcpCalls == 1 {
			singleTurn++
		}
		if s.mcpCalls > 0 && s.llmCalls == 0 {
			mcpOnly++
		}
	}

	singleRatio := float64(singleTurn) / float64(total)
	mcpOnlyRatio := float64(mcpOnly) / float64(total)

	var reasons []string
	if singleRatio > canaryThresholdRatio {
		reasons = append(reasons, ">80% single-turn sessions (likely per-turn UUID churn)")
	}
	if mcpOnlyRatio > canaryThresholdRatio {
		reasons = append(reasons, ">80% MCP sessions have zero correlated LLM requests")
	}

	if len(reasons) == 0 {
		win.alert = nil
		c.mu.Unlock()
		return nil
	}

	wasAlerting := win.alert != nil
	alert := &ChurnAlert{
		AgentID:          agentID,
		Reason:           "SESSION_CHURN_ALERT: " + strings.Join(reasons, "; "),
		SampledSessions:  total,
		SingleTurnRatio:  singleRatio,
		MCPOnlyRatio:     mcpOnlyRatio,
		DetectedAtUnixMs: time.Now().UnixMilli(),
	}
	win.alert = alert

	if !wasAlerting && c.onWarn != nil {
		cp := *alert
		notifyAlert = &cp
	}
	c.mu.Unlock()

	if notifyAlert != nil {
		c.onWarn(*notifyAlert)
	}
	return alert
}

// Alerts returns a snapshot of currently active churn alerts.
func (c *SessionChurnCanary) Alerts() []ChurnAlert {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []ChurnAlert
	for _, win := range c.agents {
		if win.alert != nil {
			out = append(out, *win.alert)
		}
	}
	return out
}
