// Package approval implements RFC-001 v0.3 F10 Two-Phase Out-of-Band Approvals:
//   - Phase 1: Sync Hold (default 25s, optional 5s SSE keepalive callback)
//   - Phase 2: Async Ticket (-32002 APPROVAL_REQUIRED) bound to RFC 8785 JCS
//     canonical_args_hash, single-use, TTL-bounded, never downgrading session taint.
package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusDenied   Status = "denied"
	StatusConsumed Status = "consumed"
	StatusExpired  Status = "expired"
)

var (
	ErrNotFound     = errors.New("approval ticket not found")
	ErrAlreadyFinal = errors.New("approval ticket already decided or consumed")
	ErrExpired      = errors.New("approval ticket expired")
)

// SessionApprovalsCanceller optionally cancels DB-persisted pending/unconsumed tickets for a killed session.
type SessionApprovalsCanceller interface {
	CancelSessionApprovals(ctx context.Context, sessionID string) error
}

// Ticket represents a single-use approval bound to exact RFC 8785 JCS args hash.
type Ticket struct {
	ApprovalID        string `json:"approval_id"`
	DecisionID        string `json:"decision_id,omitempty"`
	SessionID         string `json:"session_id"`
	ServerName        string `json:"server_name"`
	ToolName          string `json:"tool_name"`
	CanonicalArgsHash string `json:"canonical_args_hash"`
	Status            Status `json:"status"`
	ExpiresAtUnixMs   int64  `json:"expires_at_unix_ms"`
	ConsumedAtUnixMs  int64  `json:"consumed_at_unix_ms,omitempty"`
}

// StorePersister persists approval tickets to SQLite `approvals`.
type StorePersister interface {
	InsertApproval(ctx context.Context, approvalID, sessionID, server, tool, argsHash, status string, expiresAtMs int64) error
	UpdateApprovalStatus(ctx context.Context, approvalID, status string, consumedAtMs int64) error
	ConsumeApproval(ctx context.Context, approvalID string, consumedAtMs int64) (bool, error)
	GetApproval(ctx context.Context, approvalID string) (sessionID, server, tool, argsHash, status string, expiresAtMs, consumedAtMs int64, found bool, err error)
}

// Manager coordinates Phase-1 Sync Holds and Phase-2 single-use Async Tickets.
type Manager struct {
	mu           sync.Mutex
	tickets      map[string]*Ticket
	waiters      map[string]chan Status
	syncHold     time.Duration
	ttl          time.Duration
	keepaliveInt time.Duration
	persister    StorePersister
}

// NewManager creates an approval manager.
func NewManager(syncHold, ttl time.Duration, persister StorePersister) *Manager {
	if syncHold <= 0 {
		syncHold = 25 * time.Second
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &Manager{
		tickets:      make(map[string]*Ticket),
		waiters:      make(map[string]chan Status),
		syncHold:     syncHold,
		ttl:          ttl,
		keepaliveInt: 5 * time.Second,
		persister:    persister,
	}
}

// SyncHoldDuration returns the configured Phase-1 sync hold window.
func (m *Manager) SyncHoldDuration() time.Duration { return m.syncHold }

// CreatePending creates a new pending approval ticket bound to exact (session, server, tool, canonicalArgsHash).
func (m *Manager) CreatePending(ctx context.Context, decisionID, sessionID, server, tool, canonicalArgsHash string) (Ticket, error) {
	id := "apr_" + randHex(8)
	expires := time.Now().Add(m.ttl).UnixMilli()
	t := &Ticket{
		ApprovalID:        id,
		DecisionID:        decisionID,
		SessionID:         sessionID,
		ServerName:        server,
		ToolName:          tool,
		CanonicalArgsHash: canonicalArgsHash,
		Status:            StatusPending,
		ExpiresAtUnixMs:   expires,
	}

	m.mu.Lock()
	m.tickets[id] = t
	m.waiters[id] = make(chan Status, 1)
	cp := *t
	m.mu.Unlock()

	if m.persister != nil {
		if err := m.persister.InsertApproval(ctx, id, sessionID, server, tool, canonicalArgsHash, string(StatusPending), expires); err != nil {
			return Ticket{}, fmt.Errorf("persist approval ticket: %w", err)
		}
	}
	return cp, nil
}

// WaitSyncHold blocks up to m.syncHold waiting for an out-of-band Decide() call.
// If approved in time, atomically consumes the ticket (single-use) and returns (StatusApproved, true).
// If denied, returns (StatusDenied, true). On timeout, returns (StatusPending, false).
func (m *Manager) WaitSyncHold(ctx context.Context, approvalID string, onKeepalive func()) (Status, bool) {
	m.mu.Lock()
	ch, ok := m.waiters[approvalID]
	t, exists := m.tickets[approvalID]
	if !ok || !exists {
		m.mu.Unlock()
		return StatusDenied, true
	}
	if t.Status == StatusApproved {
		m.mu.Unlock()
		if m.consumeApproved(ctx, approvalID) {
			return StatusApproved, true
		}
		return StatusDenied, true
	}
	if t.Status == StatusDenied {
		m.mu.Unlock()
		return StatusDenied, true
	}
	m.mu.Unlock()

	holdTimer := time.NewTimer(m.syncHold)
	defer holdTimer.Stop()

	var kaTicker *time.Ticker
	var kaCh <-chan time.Time
	if onKeepalive != nil && m.keepaliveInt > 0 {
		kaTicker = time.NewTicker(m.keepaliveInt)
		defer kaTicker.Stop()
		kaCh = kaTicker.C
	}

	for {
		select {
		case st := <-ch:
			if st == StatusApproved {
				// Atomically consume so this approval can never be replayed.
				if m.consumeApproved(ctx, approvalID) {
					return StatusApproved, true
				}
				return StatusDenied, true
			}
			return StatusDenied, true
		case <-kaCh:
			onKeepalive()
		case <-holdTimer.C:
			return StatusPending, false
		case <-ctx.Done():
			return StatusPending, false
		}
	}
}

func (m *Manager) consumeApproved(ctx context.Context, approvalID string) bool {
	now := time.Now().UnixMilli()
	m.mu.Lock()
	t, ok := m.tickets[approvalID]
	if !ok || t.Status != StatusApproved || t.ConsumedAtUnixMs != 0 || now > t.ExpiresAtUnixMs {
		m.mu.Unlock()
		return false
	}
	t.Status = StatusConsumed
	t.ConsumedAtUnixMs = now
	m.mu.Unlock()

	if m.persister != nil {
		consumed, err := m.persister.ConsumeApproval(ctx, approvalID, now)
		if err != nil || !consumed {
			return false
		}
	}
	return true
}

// TryConsume atomically validates and consumes a single-use approved ticket matching
// (approvalID, sessionID, server, tool, canonicalArgsHash). Reloads from SQLite when
// absent or still pending in RAM so CLI `taintwall audit --approve` works against a live proxy.
func (m *Manager) TryConsume(ctx context.Context, approvalID, sessionID, server, tool, canonicalArgsHash string) bool {
	if approvalID == "" {
		return false
	}
	now := time.Now().UnixMilli()

	m.mu.Lock()
	t, ok := m.tickets[approvalID]
	needDBReload := m.persister != nil && (!ok || t.Status == StatusPending)
	m.mu.Unlock()

	if needDBReload {
		sid, srv, tl, hash, st, exp, cons, found, err := m.persister.GetApproval(ctx, approvalID)
		if err != nil || !found {
			return false
		}
		m.mu.Lock()
		if existing, exists := m.tickets[approvalID]; exists {
			if existing.Status == StatusPending && Status(st) != StatusPending {
				existing.Status = Status(st)
				existing.ConsumedAtUnixMs = cons
			}
			t = existing
		} else {
			t = &Ticket{
				ApprovalID:        approvalID,
				SessionID:         sid,
				ServerName:        srv,
				ToolName:          tl,
				CanonicalArgsHash: hash,
				Status:            Status(st),
				ExpiresAtUnixMs:   exp,
				ConsumedAtUnixMs:  cons,
			}
			m.tickets[approvalID] = t
		}
		ok = true
	} else {
		m.mu.Lock()
		t, ok = m.tickets[approvalID]
	}

	if !ok {
		m.mu.Unlock()
		return false
	}
	if t.Status != StatusApproved || t.ConsumedAtUnixMs != 0 || now > t.ExpiresAtUnixMs {
		m.mu.Unlock()
		return false
	}
	if t.SessionID != sessionID || t.ServerName != server || t.ToolName != tool || t.CanonicalArgsHash != canonicalArgsHash {
		m.mu.Unlock()
		return false
	}
	t.Status = StatusConsumed
	t.ConsumedAtUnixMs = now
	m.mu.Unlock()

	if m.persister != nil {
		consumed, err := m.persister.ConsumeApproval(ctx, approvalID, now)
		if err != nil || !consumed {
			return false
		}
	}
	return true
}

// Decide records an operator's out-of-band approve/deny decision for a pending ticket
// and wakes any waiting Phase-1 Sync Hold goroutine.
func (m *Manager) Decide(ctx context.Context, approvalID string, approve bool) (Ticket, error) {
	now := time.Now().UnixMilli()

	m.mu.Lock()
	t, ok := m.tickets[approvalID]
	if !ok && m.persister != nil {
		m.mu.Unlock()
		sid, srv, tl, hash, st, exp, cons, found, err := m.persister.GetApproval(ctx, approvalID)
		if err != nil || !found {
			return Ticket{}, ErrNotFound
		}
		m.mu.Lock()
		if existing, exists := m.tickets[approvalID]; exists {
			t = existing
		} else {
			t = &Ticket{
				ApprovalID:        approvalID,
				SessionID:         sid,
				ServerName:        srv,
				ToolName:          tl,
				CanonicalArgsHash: hash,
				Status:            Status(st),
				ExpiresAtUnixMs:   exp,
				ConsumedAtUnixMs:  cons,
			}
			m.tickets[approvalID] = t
		}
		ok = true
	}
	if !ok {
		m.mu.Unlock()
		return Ticket{}, ErrNotFound
	}
	if now > t.ExpiresAtUnixMs {
		t.Status = StatusExpired
		m.mu.Unlock()
		return Ticket{}, ErrExpired
	}
	if t.Status != StatusPending {
		m.mu.Unlock()
		return Ticket{}, ErrAlreadyFinal
	}

	next := StatusDenied
	if approve {
		next = StatusApproved
	}
	t.Status = next
	cp := *t
	ch := m.waiters[approvalID]
	m.mu.Unlock()

	if m.persister != nil {
		if err := m.persister.UpdateApprovalStatus(ctx, approvalID, string(next), 0); err != nil {
			return Ticket{}, err
		}
	}
	if ch != nil {
		select {
		case ch <- next:
		default:
		}
	}
	return cp, nil
}

// CancelSession immediately denies all pending or unconsumed tickets belonging to sessionID
// and wakes any waiting Sync Hold goroutines (used by the v0.3 one-click Kill Switch).
func (m *Manager) CancelSession(ctx context.Context, sessionID string) int {
	if m == nil || sessionID == "" {
		return 0
	}
	type wakeTarget struct {
		id string
		ch chan Status
	}
	var toCancel []wakeTarget

	m.mu.Lock()
	for id, t := range m.tickets {
		if t == nil || t.SessionID != sessionID {
			continue
		}
		if t.Status == StatusPending || (t.Status == StatusApproved && t.ConsumedAtUnixMs == 0) {
			t.Status = StatusDenied
			ch := m.waiters[id]
			delete(m.waiters, id)
			toCancel = append(toCancel, wakeTarget{id: id, ch: ch})
		}
	}
	m.mu.Unlock()

	for _, item := range toCancel {
		if m.persister != nil {
			_ = m.persister.UpdateApprovalStatus(ctx, item.id, string(StatusDenied), 0)
		}
		if item.ch != nil {
			select {
			case item.ch <- StatusDenied:
			default:
			}
		}
	}
	if sc, ok := m.persister.(SessionApprovalsCanceller); ok && m.persister != nil {
		_ = sc.CancelSessionApprovals(ctx, sessionID)
	}
	return len(toCancel)
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
