package taint

import (
	"context"
	"strings"
	"time"

	"github.com/sec-company/taintwall/internal/config"
)

const (
	maxMemoryKeyEntries = 10000
	maxTraceEntries     = 10000
	maxTraceSessions    = 128
	maxTraceAgents      = 64
)

// MemoryKeyPersister extends Persister with RFC-006 key-scoped and TTL-aware memory taint storage.
type MemoryKeyPersister interface {
	LoadMemoryTaintWithMeta(ctx context.Context, server, namespace string) (stateMask uint8, updatedAtMs, expiresAtMs int64, found bool, err error)
	SaveMemoryTaintWithTTL(ctx context.Context, server, namespace string, stateMask uint8, expiresAtMs int64) error
	LoadMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string) (stateMask uint8, updatedAtMs, expiresAtMs int64, found bool, err error)
	LoadMemoryAnyKeyTaint(ctx context.Context, server, namespace string, nowMs, maxAgeMs int64) (stateMask uint8, err error)
	SaveMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string, stateMask uint8, expiresAtMs int64) error
}

// PersistedTraceState stores cold-fallback RFC-006 distributed W3C traceparent correlation state.
type PersistedTraceState struct {
	TraceID          string
	StateMask        uint8
	MinPrincipalTier string
	AnyEnforce       bool
	SessionIDs       []string
	AgentIDs         []string
	InjectionPoint   *AncestorNode
	UpdatedAtMs      int64
	ExpiresAtMs      int64
}

// TracePersister persists RFC-006 W3C traceparent correlation state across evictions and restarts.
type TracePersister interface {
	LoadTraceState(ctx context.Context, traceID string) (PersistedTraceState, bool, error)
	SaveTraceState(ctx context.Context, st PersistedTraceState) error
}

type memoryTaintEntry struct {
	state       State
	updatedAtMs int64
	expiresAtMs int64
}

type traceRecord struct {
	state            State
	minPrincipalTier string
	anyEnforce       bool
	sessionIDs       []string
	agentIDs         []string
	injectionPoint   *AncestorNode
	updatedAtMs      int64
	expiresAtMs      int64
}

func entryExpired(updatedAtMs, expiresAtMs, nowMs int64, readerTTL time.Duration) bool {
	if expiresAtMs > 0 && nowMs >= expiresAtMs {
		return true
	}
	if expiresAtMs == 0 && readerTTL > 0 && updatedAtMs > 0 && nowMs >= updatedAtMs+readerTTL.Milliseconds() {
		return true
	}
	return false
}

func mergeMemoryExpiry(existingExp, newExp int64) int64 {
	if existingExp == 0 || newExp == 0 {
		return 0
	}
	if newExp > existingExp {
		return newExp
	}
	return existingExp
}

func (d *DAG) evictExpiredMemoryAndTracesLocked(nowMs int64) {
	for k, e := range d.memoryEntries {
		if e.expiresAtMs > 0 && nowMs >= e.expiresAtMs {
			delete(d.memoryEntries, k)
			delete(d.memoryTaint, k)
		}
	}
	for k, e := range d.memoryKeyTaint {
		if e.expiresAtMs > 0 && nowMs >= e.expiresAtMs {
			delete(d.memoryKeyTaint, k)
		}
	}
	for tid, tr := range d.traceStates {
		if tr != nil && tr.expiresAtMs > 0 && nowMs >= tr.expiresAtMs {
			delete(d.traceStates, tid)
		}
	}
}

func (d *DAG) ensureMemoryKeyCapacityLocked(nowMs int64) {
	if len(d.memoryKeyTaint) < maxMemoryKeyEntries {
		return
	}
	for k, e := range d.memoryKeyTaint {
		if e.expiresAtMs > 0 && nowMs >= e.expiresAtMs {
			delete(d.memoryKeyTaint, k)
		}
	}
	if len(d.memoryKeyTaint) < maxMemoryKeyEntries {
		return
	}
	var oldestKey string
	var oldestTs int64
	first := true
	for k, e := range d.memoryKeyTaint {
		if first || e.updatedAtMs < oldestTs {
			oldestKey = k
			oldestTs = e.updatedAtMs
			first = false
		}
	}
	if !first {
		delete(d.memoryKeyTaint, oldestKey)
	}
}

func (d *DAG) ensureTraceCapacityLocked(nowMs int64) {
	if len(d.traceStates) < maxTraceEntries {
		return
	}
	for tid, tr := range d.traceStates {
		if tr != nil && tr.expiresAtMs > 0 && nowMs >= tr.expiresAtMs {
			delete(d.traceStates, tid)
		}
	}
	if len(d.traceStates) < maxTraceEntries {
		return
	}
	var oldestTID string
	var oldestTs int64
	first := true
	for tid, tr := range d.traceStates {
		ts := int64(0)
		if tr != nil {
			ts = tr.updatedAtMs
		}
		if first || ts < oldestTs {
			oldestTID = tid
			oldestTs = ts
			first = false
		}
	}
	if !first {
		delete(d.traceStates, oldestTID)
	}
}

// RecordMemoryWriteScoped joins sess.State() into either key-scoped memory taint
// (when recordKey != "") or coarse namespace taint (when recordKey == "", fail-closed).
func (d *DAG) RecordMemoryWriteScoped(ctx context.Context, sess *Session, server, namespace, recordKey string, ttl time.Duration) State {
	if d == nil {
		return StateClean
	}
	if namespace == "" {
		namespace = "default"
	}
	sessState := StateClean
	if sess != nil {
		sessState = sess.State()
	}
	nowMs := time.Now().UnixMilli()
	var expiresAtMs int64
	if ttl > 0 {
		expiresAtMs = nowMs + ttl.Milliseconds()
	}
	recordKey = strings.TrimSpace(recordKey)

	if recordKey == "" {
		return d.recordCoarseMemoryWrite(ctx, server, namespace, sessState, nowMs, expiresAtMs)
	}
	return d.recordKeyMemoryWrite(ctx, server, namespace, recordKey, sessState, nowMs, expiresAtMs)
}

func (d *DAG) recordCoarseMemoryWrite(ctx context.Context, server, namespace string, sessState State, nowMs, expiresAtMs int64) State {
	nsKey := server + ":" + namespace
	curEntry, hasRAM := d.getCoarseRAM(nsKey, nowMs, 0)
	if !hasRAM && d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			mask, upd, exp, found, err := mkp.LoadMemoryTaintWithMeta(ctx, server, namespace)
			if err == nil && found && !entryExpired(upd, exp, nowMs, 0) {
				curEntry = memoryTaintEntry{state: State(mask) & StateMaskAll, updatedAtMs: upd, expiresAtMs: exp}
				hasRAM = true
			}
		} else if mask, found, err := d.persister.LoadMemoryTaint(ctx, server, namespace); err == nil && found {
			curEntry = memoryTaintEntry{state: State(mask) & StateMaskAll, updatedAtMs: nowMs}
			hasRAM = true
		}
	}
	if sessState == StateClean {
		return curEntry.state
	}

	d.mu.Lock()
	if e, ok := d.memoryEntries[nsKey]; ok && !entryExpired(e.updatedAtMs, e.expiresAtMs, nowMs, 0) {
		curEntry = e
	} else if st, ok := d.memoryTaint[nsKey]; ok && st != StateClean && curEntry.state == StateClean {
		curEntry = memoryTaintEntry{state: st, updatedAtMs: nowMs}
	}
	nextState := curEntry.state.Join(sessState)
	nextExp := expiresAtMs
	if curEntry.state != StateClean {
		nextExp = mergeMemoryExpiry(curEntry.expiresAtMs, expiresAtMs)
	}
	if d.memoryEntries == nil {
		d.memoryEntries = make(map[string]memoryTaintEntry)
	}
	d.memoryEntries[nsKey] = memoryTaintEntry{state: nextState, updatedAtMs: nowMs, expiresAtMs: nextExp}
	d.memoryTaint[nsKey] = nextState
	d.mu.Unlock()

	if d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			_ = mkp.SaveMemoryTaintWithTTL(ctx, server, namespace, uint8(nextState), nextExp)
		} else {
			_ = d.persister.SaveMemoryTaint(ctx, server, namespace, uint8(nextState))
		}
	}
	return nextState
}

func (d *DAG) recordKeyMemoryWrite(ctx context.Context, server, namespace, recordKey string, sessState State, nowMs, expiresAtMs int64) State {
	fullKey := server + ":" + namespace + "\x00" + recordKey
	curEntry, hasRAM := d.getKeyRAM(fullKey, nowMs, 0)
	if !hasRAM && d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			mask, upd, exp, found, err := mkp.LoadMemoryKeyTaint(ctx, server, namespace, recordKey)
			if err == nil && found && !entryExpired(upd, exp, nowMs, 0) {
				curEntry = memoryTaintEntry{state: State(mask) & StateMaskAll, updatedAtMs: upd, expiresAtMs: exp}
			}
		}
	}
	if sessState == StateClean {
		return curEntry.state
	}

	d.mu.Lock()
	if d.memoryKeyTaint == nil {
		d.memoryKeyTaint = make(map[string]memoryTaintEntry)
	}
	if e, ok := d.memoryKeyTaint[fullKey]; ok && !entryExpired(e.updatedAtMs, e.expiresAtMs, nowMs, 0) {
		curEntry = e
	}
	nextState := curEntry.state.Join(sessState)
	nextExp := expiresAtMs
	if curEntry.state != StateClean {
		nextExp = mergeMemoryExpiry(curEntry.expiresAtMs, expiresAtMs)
	}
	d.ensureMemoryKeyCapacityLocked(nowMs)
	d.memoryKeyTaint[fullKey] = memoryTaintEntry{state: nextState, updatedAtMs: nowMs, expiresAtMs: nextExp}
	d.mu.Unlock()

	if d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			_ = mkp.SaveMemoryKeyTaint(ctx, server, namespace, recordKey, uint8(nextState), nextExp)
		}
	}
	return nextState
}

func (d *DAG) getCoarseRAM(nsKey string, nowMs int64, readerTTL time.Duration) (memoryTaintEntry, bool) {
	d.mu.RLock()
	e, ok := d.memoryEntries[nsKey]
	legacySt, hasLegacy := d.memoryTaint[nsKey]
	d.mu.RUnlock()
	if ok {
		if entryExpired(e.updatedAtMs, e.expiresAtMs, nowMs, readerTTL) {
			return memoryTaintEntry{}, true // known expired
		}
		return e, true
	}
	if hasLegacy && legacySt != StateClean {
		return memoryTaintEntry{state: legacySt}, true
	}
	return memoryTaintEntry{}, false
}

func (d *DAG) getKeyRAM(fullKey string, nowMs int64, readerTTL time.Duration) (memoryTaintEntry, bool) {
	d.mu.RLock()
	e, ok := d.memoryKeyTaint[fullKey]
	d.mu.RUnlock()
	if !ok {
		return memoryTaintEntry{}, false
	}
	if entryExpired(e.updatedAtMs, e.expiresAtMs, nowMs, readerTTL) {
		return memoryTaintEntry{}, true // known expired
	}
	return e, true
}

func (d *DAG) loadCoarseMemoryState(ctx context.Context, server, namespace string, nowMs int64, readerTTL time.Duration) State {
	nsKey := server + ":" + namespace
	if e, ok := d.getCoarseRAM(nsKey, nowMs, readerTTL); ok {
		return e.state
	}
	if d.persister == nil {
		return StateClean
	}
	if mkp, ok := d.persister.(MemoryKeyPersister); ok {
		mask, upd, exp, found, err := mkp.LoadMemoryTaintWithMeta(ctx, server, namespace)
		if err != nil {
			// Fail closed on DB read error so tainted memory is never treated as Clean.
			return StateTaintedSecret
		}
		if !found || entryExpired(upd, exp, nowMs, readerTTL) {
			return StateClean
		}
		st := State(mask) & StateMaskAll
		d.mu.Lock()
		if d.memoryEntries == nil {
			d.memoryEntries = make(map[string]memoryTaintEntry)
		}
		cur := d.memoryEntries[nsKey]
		merged := cur.state.Join(st)
		d.memoryEntries[nsKey] = memoryTaintEntry{state: merged, updatedAtMs: upd, expiresAtMs: exp}
		d.memoryTaint[nsKey] = merged
		d.mu.Unlock()
		return merged
	}
	mask, found, err := d.persister.LoadMemoryTaint(ctx, server, namespace)
	if err != nil {
		return StateTaintedSecret
	}
	if !found {
		return StateClean
	}
	st := State(mask) & StateMaskAll
	d.mu.Lock()
	d.memoryTaint[nsKey] |= st
	st = d.memoryTaint[nsKey]
	d.mu.Unlock()
	return st
}

func (d *DAG) loadKeyMemoryState(ctx context.Context, server, namespace, recordKey string, nowMs int64, readerTTL time.Duration) State {
	fullKey := server + ":" + namespace + "\x00" + recordKey
	if e, ok := d.getKeyRAM(fullKey, nowMs, readerTTL); ok {
		return e.state
	}
	if d.persister == nil {
		return StateClean
	}
	mkp, ok := d.persister.(MemoryKeyPersister)
	if !ok {
		return StateClean
	}
	mask, upd, exp, found, err := mkp.LoadMemoryKeyTaint(ctx, server, namespace, recordKey)
	if err != nil {
		// Fail closed on DB read error.
		return StateTaintedSecret
	}
	if !found || entryExpired(upd, exp, nowMs, readerTTL) {
		return StateClean
	}
	st := State(mask) & StateMaskAll
	d.mu.Lock()
	if d.memoryKeyTaint == nil {
		d.memoryKeyTaint = make(map[string]memoryTaintEntry)
	}
	d.ensureMemoryKeyCapacityLocked(nowMs)
	cur := d.memoryKeyTaint[fullKey]
	merged := cur.state.Join(st)
	d.memoryKeyTaint[fullKey] = memoryTaintEntry{state: merged, updatedAtMs: upd, expiresAtMs: exp}
	d.mu.Unlock()
	return merged
}

func (d *DAG) loadAnyKeyMemoryState(ctx context.Context, server, namespace string, nowMs int64, readerTTL time.Duration) State {
	prefix := server + ":" + namespace + "\x00"
	var acc State
	d.mu.RLock()
	for k, e := range d.memoryKeyTaint {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if entryExpired(e.updatedAtMs, e.expiresAtMs, nowMs, readerTTL) {
			continue
		}
		acc |= e.state
	}
	d.mu.RUnlock()

	if d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			var maxAgeMs int64
			if readerTTL > 0 {
				maxAgeMs = readerTTL.Milliseconds()
			}
			mask, err := mkp.LoadMemoryAnyKeyTaint(ctx, server, namespace, nowMs, maxAgeMs)
			if err != nil {
				// Fail closed on DB read error.
				return StateTaintedSecret
			}
			acc |= State(mask) & StateMaskAll
		}
	}
	return acc
}

// RecordMemoryReadScoped joins applicable memory taint into sess:
//   - recordKey != "": coarse[server:namespace] ⊔ key[server:namespace:recordKey]
//   - recordKey == "" (unkeyed / bulk read): coarse[server:namespace] ⊔ ⊔_{k non-expired} key[server:namespace:k]
func (d *DAG) RecordMemoryReadScoped(ctx context.Context, sess *Session, server, namespace, recordKey string, ttl time.Duration) State {
	if d == nil || sess == nil {
		if sess != nil {
			return sess.State()
		}
		return StateClean
	}
	if namespace == "" {
		namespace = "default"
	}
	nowMs := time.Now().UnixMilli()
	recordKey = strings.TrimSpace(recordKey)

	coarseSt := d.loadCoarseMemoryState(ctx, server, namespace, nowMs, ttl)
	var effState State
	toolLabel := "memory:" + namespace
	if recordKey != "" {
		keySt := d.loadKeyMemoryState(ctx, server, namespace, recordKey, nowMs, ttl)
		effState = coarseSt.Join(keySt)
		if keySt != StateClean {
			toolLabel = "memory:" + namespace + ":" + recordKey
		}
	} else {
		anySt := d.loadAnyKeyMemoryState(ctx, server, namespace, nowMs, ttl)
		effState = coarseSt.Join(anySt)
	}
	if effState == StateClean {
		return sess.State()
	}
	return d.JoinState(ctx, sess, effState, "memory_read", server, toolLabel, "")
}

// ================= RFC-006: W3C traceparent Distributed IFC Correlation =================

func (d *DAG) effectiveTraceTTL(ttl time.Duration) time.Duration {
	if ttl > 0 {
		return ttl
	}
	if d != nil && d.ttl > 0 {
		return d.ttl
	}
	return config.DefaultSessionTTL
}

func appendBoundedUnique(list []string, item string, limit int) []string {
	item = strings.TrimSpace(item)
	if item == "" {
		return list
	}
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	if len(list) >= limit {
		return list
	}
	return append(list, item)
}

func copyAncestorPtr(n *AncestorNode) *AncestorNode {
	if n == nil {
		return nil
	}
	cp := *n
	return &cp
}

func (d *DAG) loadTraceRecord(ctx context.Context, traceID string, nowMs int64) (*traceRecord, bool, error) {
	d.mu.RLock()
	tr, ok := d.traceStates[traceID]
	var snap *traceRecord
	if ok && tr != nil {
		if tr.expiresAtMs == 0 || nowMs < tr.expiresAtMs {
			snap = &traceRecord{
				state:            tr.state,
				minPrincipalTier: tr.minPrincipalTier,
				anyEnforce:       tr.anyEnforce,
				sessionIDs:       append([]string(nil), tr.sessionIDs...),
				agentIDs:         append([]string(nil), tr.agentIDs...),
				injectionPoint:   copyAncestorPtr(tr.injectionPoint),
				updatedAtMs:      tr.updatedAtMs,
				expiresAtMs:      tr.expiresAtMs,
			}
		}
	}
	d.mu.RUnlock()
	if snap != nil {
		return snap, true, nil
	}

	if d.persister != nil {
		if tp, ok := d.persister.(TracePersister); ok {
			pst, found, err := tp.LoadTraceState(ctx, traceID)
			if err != nil {
				return nil, false, err
			}
			if found && (pst.ExpiresAtMs == 0 || nowMs < pst.ExpiresAtMs) {
				rec := &traceRecord{
					state:            State(pst.StateMask) & StateMaskAll,
					minPrincipalTier: pst.MinPrincipalTier,
					anyEnforce:       pst.AnyEnforce,
					sessionIDs:       append([]string(nil), pst.SessionIDs...),
					agentIDs:         append([]string(nil), pst.AgentIDs...),
					injectionPoint:   copyAncestorPtr(pst.InjectionPoint),
					updatedAtMs:      pst.UpdatedAtMs,
					expiresAtMs:      pst.ExpiresAtMs,
				}
				return rec, true, nil
			}
		}
	}
	return nil, false, nil
}

// publishTraceUpdate monotonically merges session taint/tier/enforce/participants into traceStates[traceID]
// and persists to SQLite TracePersister without holding d.mu during I/O.
func (d *DAG) publishTraceUpdate(
	ctx context.Context,
	traceID string,
	addState State,
	tier string,
	enforce bool,
	sessionID, agentID string,
	inj *AncestorNode,
	ttl time.Duration,
) (priorState State, priorInj *AncestorNode, priorAgents []string) {
	if d == nil || traceID == "" {
		return StateClean, nil, nil
	}
	nowMs := time.Now().UnixMilli()
	expMs := nowMs + d.effectiveTraceTTL(ttl).Milliseconds()

	// Pre-load cold fallback from SQLite outside lock if not in RAM.
	d.mu.RLock()
	_, inRAM := d.traceStates[traceID]
	d.mu.RUnlock()
	var coldRec *traceRecord
	if !inRAM {
		if rec, found, err := d.loadTraceRecord(ctx, traceID, nowMs); err != nil {
			// Fail closed on DB error so downstream peers never treat a trace as Clean.
			coldRec = &traceRecord{
				state:            StateTaintedSecret,
				minPrincipalTier: "anonymous",
				anyEnforce:       true,
				updatedAtMs:      nowMs,
				expiresAtMs:      expMs,
			}
		} else if found {
			coldRec = rec
		}
	}

	d.mu.Lock()
	if d.traceStates == nil {
		d.traceStates = make(map[string]*traceRecord)
	}
	tr := d.traceStates[traceID]
	if tr != nil && tr.expiresAtMs > 0 && nowMs >= tr.expiresAtMs {
		tr = nil
	}
	if tr == nil && coldRec != nil {
		tr = coldRec
		d.ensureTraceCapacityLocked(nowMs)
		d.traceStates[traceID] = tr
	}
	if tr == nil {
		d.ensureTraceCapacityLocked(nowMs)
		tr = &traceRecord{updatedAtMs: nowMs, expiresAtMs: expMs}
		d.traceStates[traceID] = tr
	}

	// Capture prior agents BEFORE adding this session's agentID (for optional traceparent_inherit_scope).
	priorState = tr.state
	priorInj = copyAncestorPtr(tr.injectionPoint)
	priorAgents = append([]string(nil), tr.agentIDs...)

	tr.state |= addState
	if tier != "" {
		if tr.minPrincipalTier == "" {
			tr.minPrincipalTier = tier
		} else {
			tr.minPrincipalTier = config.MinTrustTier(tr.minPrincipalTier, tier)
		}
	}
	if enforce {
		tr.anyEnforce = true
	}
	tr.sessionIDs = appendBoundedUnique(tr.sessionIDs, sessionID, maxTraceSessions)
	tr.agentIDs = appendBoundedUnique(tr.agentIDs, agentID, maxTraceAgents)
	if tr.injectionPoint == nil && inj != nil {
		tr.injectionPoint = copyAncestorPtr(inj)
	}
	tr.updatedAtMs = nowMs
	if expMs > tr.expiresAtMs {
		tr.expiresAtMs = expMs
	}

	persistSnap := PersistedTraceState{
		TraceID:          traceID,
		StateMask:        uint8(tr.state),
		MinPrincipalTier: tr.minPrincipalTier,
		AnyEnforce:       tr.anyEnforce,
		SessionIDs:       append([]string(nil), tr.sessionIDs...),
		AgentIDs:         append([]string(nil), tr.agentIDs...),
		InjectionPoint:   copyAncestorPtr(tr.injectionPoint),
		UpdatedAtMs:      tr.updatedAtMs,
		ExpiresAtMs:      tr.expiresAtMs,
	}
	d.mu.Unlock()

	if d.persister != nil {
		if tp, ok := d.persister.(TracePersister); ok {
			_ = tp.SaveTraceState(ctx, persistSnap)
		}
	}
	return priorState, priorInj, priorAgents
}

// CorrelateSessionWithTrace binds sess to a verified W3C traceparent trace_id,
// monotonically imports shared trace taint + causal injection_point into sess,
// and exports sess's existing taint into the shared trace record.
func (d *DAG) CorrelateSessionWithTrace(ctx context.Context, sess *Session, traceID string, inheritScope bool, ttl time.Duration) error {
	if d == nil || sess == nil || traceID == "" {
		return nil
	}

	sess.mu.Lock()
	if sess.traceID != "" && sess.traceID != traceID {
		existing := sess.traceID
		sess.mu.Unlock()
		return ErrTraceIDMismatchWrap(sess.id, existing, traceID)
	}
	sess.traceID = traceID
	sess.traceCorrelated = true
	sessState := sess.state
	sessTier := ""
	if sess.principalLocked {
		sessTier = sess.principalTier
	}
	sessSID := sess.id
	sessAID := sess.agentID
	sessInj := copyAncestorPtr(sess.injectionPoint)
	sess.mu.Unlock()

	priorState, priorInj, priorAgents := d.publishTraceUpdate(ctx, traceID, sessState, sessTier, false, sessSID, sessAID, sessInj, ttl)
	if priorState == StateClean {
		return nil
	}

	sess.mu.Lock()
	if sess.injectionPoint == nil && priorInj != nil {
		sess.injectionPoint = copyAncestorPtr(priorInj)
	}
	metaChanged := false
	if inheritScope {
		addedPeer := false
		for _, pa := range priorAgents {
			if pa != "" && pa != sess.agentID {
				if sess.parentAgentID == "" {
					sess.parentAgentID = pa
				}
				sess.ancestorAgentIDs = mergeUniqueAgents(sess.ancestorAgentIDs, pa, nil)
				addedPeer = true
				metaChanged = true
			}
		}
		if addedPeer && !sess.parentTainted {
			sess.parentTainted = true
			metaChanged = true
		}
	}
	newBits := (priorState &^ sess.traceImportedState) != 0 || (sess.state|priorState) != sess.state
	if newBits {
		sess.traceImportedState |= priorState
	}
	sess.mu.Unlock()

	if newBits {
		d.JoinState(ctx, sess, priorState, "trace_peer", "trace", traceID, "")
	} else if metaChanged {
		d.PersistSessionMeta(ctx, sess)
	}
	return nil
}

// ErrTraceIDMismatchWrap returns an ErrTraceIDMismatch error with session details.
func ErrTraceIDMismatchWrap(sessionID, lockedTraceID, gotTraceID string) error {
	return &traceMismatchError{sessionID: sessionID, locked: lockedTraceID, got: gotTraceID}
}

type traceMismatchError struct {
	sessionID string
	locked    string
	got       string
}

func (e *traceMismatchError) Error() string {
	return "TRACE_ID_MISMATCH: session " + e.sessionID + " locked to trace " + e.locked + ", got " + e.got
}

func (e *traceMismatchError) Unwrap() error { return ErrTraceIDMismatch }

// LookupTraceMinTier returns the monotonic lowest-trust principal_tier observed in traceID.
func (d *DAG) LookupTraceMinTier(ctx context.Context, traceID string) (string, bool) {
	if d == nil || traceID == "" {
		return "", false
	}
	rec, found, err := d.loadTraceRecord(ctx, traceID, time.Now().UnixMilli())
	if err != nil {
		return "anonymous", true // fail closed
	}
	if !found || rec == nil || rec.minPrincipalTier == "" {
		return "", false
	}
	return rec.minPrincipalTier, true
}

// LookupTraceParticipants returns session IDs and agent IDs observed in traceID (for kill propagation).
func (d *DAG) LookupTraceParticipants(ctx context.Context, traceID string) (sessionIDs []string, agentIDs []string) {
	if d == nil || traceID == "" {
		return nil, nil
	}
	rec, found, err := d.loadTraceRecord(ctx, traceID, time.Now().UnixMilli())
	if err != nil || !found || rec == nil {
		return nil, nil
	}
	return rec.sessionIDs, rec.agentIDs
}

// TraceHasEnforce reports whether any prior participant in traceID executed under ModeEnforce.
func (d *DAG) TraceHasEnforce(ctx context.Context, traceID string) bool {
	if d == nil || traceID == "" {
		return false
	}
	rec, found, err := d.loadTraceRecord(ctx, traceID, time.Now().UnixMilli())
	if err != nil {
		return true // fail closed
	}
	return found && rec != nil && rec.anyEnforce
}

// MarkTraceEnforce monotonically sets the enforce floor on traceID.
func (d *DAG) MarkTraceEnforce(ctx context.Context, traceID, sessionID, agentID string, ttl time.Duration) {
	if d == nil || traceID == "" {
		return
	}
	d.publishTraceUpdate(ctx, traceID, StateClean, "", true, sessionID, agentID, nil, ttl)
}
