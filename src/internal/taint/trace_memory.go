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
	durableWriteTimeout = 2 * time.Second
)

// PersistedMemoryTaint stores a durable memory taint entry preserving both positive absolute expiry
// and no-writer-TTL reader anchor independently across evictions and restarts (RFC-006).
type PersistedMemoryTaint struct {
	StateMask        uint8
	UpdatedAtMs      int64
	ExpiresAtMs      int64 // max positive absolute expiry (0 if none)
	NoWriterTTL      bool  // true if any merged/written source had no writer TTL
	NoWriterAnchorMs int64 // max updated_at among no-writer-TTL sources (0 if legacy/unknown)
}

// MemoryKeyPersister extends Persister with RFC-006 key-scoped and TTL-aware memory taint storage.
type MemoryKeyPersister interface {
	LoadMemoryTaintWithMeta(ctx context.Context, server, namespace string) (PersistedMemoryTaint, bool, error)
	SaveMemoryTaintWithTTL(ctx context.Context, server, namespace string, entry PersistedMemoryTaint) error
	LoadMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string) (PersistedMemoryTaint, bool, error)
	LoadMemoryAnyKeyTaint(ctx context.Context, server, namespace string, nowMs, maxAgeMs int64) (stateMask uint8, err error)
	SaveMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string, entry PersistedMemoryTaint) error
}

// PersistedTraceState stores cold-fallback RFC-006 distributed W3C traceparent correlation state.
type PersistedTraceState struct {
	TraceID          string
	StateMask        uint8
	MinPrincipalTier string
	AnyEnforce       bool
	SessionIDs       []string
	AgentIDs         []string
	SessionStates    map[string]uint8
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
	state            State
	updatedAtMs      int64
	expiresAtMs      int64 // max positive absolute expiry across merged/promoted sources (0 if none)
	noWriterTTL      bool  // true if any merged/promoted source had no writer TTL (expiresAtMs == 0)
	noWriterAnchorMs int64 // max updatedAtMs among no-writer-TTL sources (0 if none/unknown)
	gen              uint64
	persisted        bool
	needsColdMerge   bool // true when promoted from unpersisted key without loading durable coarse state
}

type traceRecord struct {
	state            State
	minPrincipalTier string
	anyEnforce       bool
	sessionIDs       []string
	agentIDs         []string
	sessionStates    map[string]State
	injectionPoint   *AncestorNode
	updatedAtMs      int64
	expiresAtMs      int64
}

func detachWriteCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		return context.WithTimeout(context.Background(), durableWriteTimeout)
	}
	return context.WithTimeout(context.WithoutCancel(ctx), durableWriteTimeout)
}

func fromPersistedMemEntry(p PersistedMemoryTaint, persisted bool) memoryTaintEntry {
	st := State(p.StateMask) & StateMaskAll
	noW := p.NoWriterTTL || (p.ExpiresAtMs == 0 && st != StateClean)
	noWAnc := p.NoWriterAnchorMs
	if noW && noWAnc == 0 {
		noWAnc = p.UpdatedAtMs
	}
	return memoryTaintEntry{
		state:            st,
		updatedAtMs:      p.UpdatedAtMs,
		expiresAtMs:      p.ExpiresAtMs,
		noWriterTTL:      noW,
		noWriterAnchorMs: noWAnc,
		persisted:        persisted,
	}
}

// memEntryExpired evaluates expiry preserving the longest lifetime across both positive absolute
// expiries (expiresAtMs) and no-writer-TTL anchors (noWriterTTL + noWriterAnchorMs) (RFC-006 R7).
func memEntryExpired(e memoryTaintEntry, nowMs int64, readerTTL time.Duration) bool {
	if e.state == StateClean {
		return true
	}
	if e.expiresAtMs > 0 && nowMs < e.expiresAtMs {
		return false
	}
	if e.noWriterTTL || e.expiresAtMs == 0 {
		anchor := e.noWriterAnchorMs
		if anchor == 0 {
			anchor = e.updatedAtMs
		}
		if readerTTL <= 0 || anchor == 0 || nowMs < anchor+readerTTL.Milliseconds() {
			return false
		}
	}
	return true
}

func makeMemEntry(st State, upd, exp int64, persisted bool) memoryTaintEntry {
	noW := exp == 0 && st != StateClean
	var noWAnchor int64
	if noW {
		noWAnchor = upd
	}
	return memoryTaintEntry{
		state:            st,
		updatedAtMs:      upd,
		expiresAtMs:      exp,
		noWriterTTL:      noW,
		noWriterAnchorMs: noWAnchor,
		persisted:        persisted,
	}
}

func mergeMemEntryLifetimes(a, b memoryTaintEntry) (upd, absExp int64, noWriterTTL bool, noWriterAnchorMs int64) {
	if a.state == StateClean {
		noW := b.noWriterTTL || (b.state != StateClean && b.expiresAtMs == 0)
		anc := b.noWriterAnchorMs
		if noW && anc == 0 {
			anc = b.updatedAtMs
		}
		return b.updatedAtMs, b.expiresAtMs, noW, anc
	}
	if b.state == StateClean {
		noW := a.noWriterTTL || (a.state != StateClean && a.expiresAtMs == 0)
		anc := a.noWriterAnchorMs
		if noW && anc == 0 {
			anc = a.updatedAtMs
		}
		return a.updatedAtMs, a.expiresAtMs, noW, anc
	}
	upd = maxInt64(a.updatedAtMs, b.updatedAtMs)
	absExp = maxInt64(a.expiresAtMs, b.expiresAtMs)
	aNoW := a.noWriterTTL || a.expiresAtMs == 0
	bNoW := b.noWriterTTL || b.expiresAtMs == 0
	noWriterTTL = aNoW || bNoW
	if aNoW {
		anc := a.noWriterAnchorMs
		if anc == 0 {
			anc = a.updatedAtMs
		}
		noWriterAnchorMs = maxInt64(noWriterAnchorMs, anc)
	}
	if bNoW {
		anc := b.noWriterAnchorMs
		if anc == 0 {
			anc = b.updatedAtMs
		}
		noWriterAnchorMs = maxInt64(noWriterAnchorMs, anc)
	}
	return upd, absExp, noWriterTTL, noWriterAnchorMs
}

func (e memoryTaintEntry) toPersisted() PersistedMemoryTaint {
	noW := e.noWriterTTL || (e.expiresAtMs == 0 && e.state != StateClean)
	noWAnc := e.noWriterAnchorMs
	if noW && noWAnc == 0 {
		noWAnc = e.updatedAtMs
	}
	return PersistedMemoryTaint{
		StateMask:        uint8(e.state & StateMaskAll),
		UpdatedAtMs:      e.updatedAtMs,
		ExpiresAtMs:      e.expiresAtMs,
		NoWriterTTL:      noW,
		NoWriterAnchorMs: noWAnc,
	}
}

func maxInt64(a, b int64) int64 {
	if a >= b {
		return a
	}
	return b
}

func (d *DAG) evictExpiredMemoryAndTracesLocked(nowMs int64) {
	for k, e := range d.memoryEntries {
		if memEntryExpired(e, nowMs, 0) {
			delete(d.memoryEntries, k)
			delete(d.memoryTaint, k)
		}
	}
	for k, e := range d.memoryKeyTaint {
		if memEntryExpired(e, nowMs, 0) {
			delete(d.memoryKeyTaint, k)
		}
	}
	for tid, tr := range d.traceStates {
		if tr != nil && tr.expiresAtMs > 0 && nowMs >= tr.expiresAtMs {
			delete(d.traceStates, tid)
		}
	}
}

// ensureMemoryKeyCapacityLocked bounds RAM key taint entries without ever dropping unpersisted taint.
// If only unpersisted entries exist, the evicted entry's taint is promoted fail-closed to coarse namespace taint.
func (d *DAG) ensureMemoryKeyCapacityLocked(nowMs int64) {
	if len(d.memoryKeyTaint) < maxMemoryKeyEntries {
		return
	}
	for k, e := range d.memoryKeyTaint {
		if memEntryExpired(e, nowMs, 0) {
			delete(d.memoryKeyTaint, k)
		}
	}
	if len(d.memoryKeyTaint) < maxMemoryKeyEntries {
		return
	}
	// Prefer evicting the oldest durably persisted entry (SQLite remains cold fallback).
	var oldestPersistedKey string
	var oldestPersistedTs int64
	hasPersisted := false
	var oldestAnyKey string
	var oldestAnyTs int64
	hasAny := false
	for k, e := range d.memoryKeyTaint {
		if !hasAny || e.updatedAtMs < oldestAnyTs {
			oldestAnyKey = k
			oldestAnyTs = e.updatedAtMs
			hasAny = true
		}
		if e.persisted && (!hasPersisted || e.updatedAtMs < oldestPersistedTs) {
			oldestPersistedKey = k
			oldestPersistedTs = e.updatedAtMs
			hasPersisted = true
		}
	}
	if hasPersisted {
		delete(d.memoryKeyTaint, oldestPersistedKey)
		return
	}
	if hasAny {
		ev := d.memoryKeyTaint[oldestAnyKey]
		delete(d.memoryKeyTaint, oldestAnyKey)
		if ev.state != StateClean {
			// Fail-closed promotion to coarse namespace taint so unpersisted taint is never lost.
			if nsKey, _, ok := strings.Cut(oldestAnyKey, "\x00"); ok && nsKey != "" {
				if d.memoryEntries == nil {
					d.memoryEntries = make(map[string]memoryTaintEntry)
				}
				cur, hadCoarse := d.memoryEntries[nsKey]
				curExpired := hadCoarse && memEntryExpired(cur, nowMs, 0)
				wasCompleteCoarse := hadCoarse && !cur.needsColdMerge && !curExpired
				if curExpired {
					cur = memoryTaintEntry{}
				}
				promoted := cur.state.Join(ev.state)
				upd, absExp, noWTTL, noWAnc := mergeMemEntryLifetimes(cur, ev)
				if upd == 0 {
					upd = nowMs
				}
				d.memWriteGen++
				d.memoryEntries[nsKey] = memoryTaintEntry{
					state:            promoted,
					updatedAtMs:      upd,
					expiresAtMs:      absExp,
					noWriterTTL:      noWTTL,
					noWriterAnchorMs: noWAnc,
					gen:              d.memWriteGen,
					persisted:        false,
					needsColdMerge:   d.persister != nil && !wasCompleteCoarse,
				}
				d.memoryTaint[nsKey] = promoted
			}
		}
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
	dbLoadFailed := false
	if !hasRAM && d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			pRec, found, err := mkp.LoadMemoryTaintWithMeta(ctx, server, namespace)
			if err != nil {
				// Fail closed on DB read error so a weaker write can never hide stronger persisted taint.
				curEntry = makeMemEntry(StateTaintedSecret, nowMs, 0, false)
				dbLoadFailed = true
			} else if found {
				cand := fromPersistedMemEntry(pRec, true)
				if !memEntryExpired(cand, nowMs, 0) {
					curEntry = cand
				}
			}
		} else if mask, found, err := d.persister.LoadMemoryTaint(ctx, server, namespace); err != nil {
			curEntry = makeMemEntry(StateTaintedSecret, nowMs, 0, false)
			dbLoadFailed = true
		} else if found {
			curEntry = makeMemEntry(State(mask)&StateMaskAll, nowMs, 0, true)
		}
	}
	if sessState == StateClean {
		return curEntry.state
	}

	d.mu.Lock()
	if d.memoryEntries == nil {
		d.memoryEntries = make(map[string]memoryTaintEntry)
	}
	if e, hasMeta := d.memoryEntries[nsKey]; hasMeta {
		if !memEntryExpired(e, nowMs, 0) {
			if curEntry.state != StateClean {
				upd, absExp, noWTTL, noWAnc := mergeMemEntryLifetimes(curEntry, e)
				curEntry.state = curEntry.state.Join(e.state)
				curEntry.updatedAtMs = upd
				curEntry.expiresAtMs = absExp
				curEntry.noWriterTTL = noWTTL
				curEntry.noWriterAnchorMs = noWAnc
			} else {
				curEntry = e
			}
		} else {
			// Expired metadata entry must replace, never revive from legacy memoryTaint shadow.
			delete(d.memoryTaint, nsKey)
			if curEntry.state == StateClean {
				curEntry = memoryTaintEntry{}
			}
		}
	} else if st, ok := d.memoryTaint[nsKey]; ok && st != StateClean && curEntry.state == StateClean {
		curEntry = makeMemEntry(st, nowMs, 0, false)
	}
	nextState := curEntry.state.Join(sessState) & StateMaskAll
	newPart := makeMemEntry(sessState, nowMs, expiresAtMs, false)
	upd, absExp, noWTTL, noWAnc := mergeMemEntryLifetimes(curEntry, newPart)
	d.memWriteGen++
	writeGen := d.memWriteGen
	entry := memoryTaintEntry{
		state:            nextState,
		updatedAtMs:      upd,
		expiresAtMs:      absExp,
		noWriterTTL:      noWTTL,
		noWriterAnchorMs: noWAnc,
		gen:              writeGen,
		persisted:        false,
		needsColdMerge:   dbLoadFailed,
	}
	d.memoryEntries[nsKey] = entry
	d.memoryTaint[nsKey] = nextState
	d.mu.Unlock()

	if d.persister != nil {
		wCtx, cancel := detachWriteCtx(ctx)
		var saveErr error
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			saveErr = mkp.SaveMemoryTaintWithTTL(wCtx, server, namespace, entry.toPersisted())
		} else {
			saveErr = d.persister.SaveMemoryTaint(wCtx, server, namespace, uint8(nextState&StateMaskAll))
		}
		cancel()
		if saveErr == nil {
			d.mu.Lock()
			if cur, ok := d.memoryEntries[nsKey]; ok && cur.gen == writeGen {
				cur.persisted = true
				d.memoryEntries[nsKey] = cur
			}
			d.mu.Unlock()
		}
	}
	return nextState
}

func (d *DAG) recordKeyMemoryWrite(ctx context.Context, server, namespace, recordKey string, sessState State, nowMs, expiresAtMs int64) State {
	fullKey := server + ":" + namespace + "\x00" + recordKey
	curEntry, hasRAM := d.getKeyRAM(fullKey, nowMs, 0)
	if !hasRAM && d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			pRec, found, err := mkp.LoadMemoryKeyTaint(ctx, server, namespace, recordKey)
			if err != nil {
				// Fail closed on DB read error so a weaker write can never cache over stronger persisted taint.
				curEntry = makeMemEntry(StateTaintedSecret, nowMs, 0, false)
			} else if found {
				cand := fromPersistedMemEntry(pRec, true)
				if !memEntryExpired(cand, nowMs, 0) {
					curEntry = cand
				}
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
	if e, ok := d.memoryKeyTaint[fullKey]; ok {
		if !memEntryExpired(e, nowMs, 0) {
			if curEntry.state != StateClean {
				upd, absExp, noWTTL, noWAnc := mergeMemEntryLifetimes(curEntry, e)
				curEntry.state = curEntry.state.Join(e.state)
				curEntry.updatedAtMs = upd
				curEntry.expiresAtMs = absExp
				curEntry.noWriterTTL = noWTTL
				curEntry.noWriterAnchorMs = noWAnc
			} else {
				curEntry = e
			}
		} else if curEntry.state == StateClean {
			curEntry = memoryTaintEntry{}
		}
	}
	nextState := curEntry.state.Join(sessState) & StateMaskAll
	newPart := makeMemEntry(sessState, nowMs, expiresAtMs, false)
	upd, absExp, noWTTL, noWAnc := mergeMemEntryLifetimes(curEntry, newPart)
	d.ensureMemoryKeyCapacityLocked(nowMs)
	d.memWriteGen++
	writeGen := d.memWriteGen
	entry := memoryTaintEntry{
		state:            nextState,
		updatedAtMs:      upd,
		expiresAtMs:      absExp,
		noWriterTTL:      noWTTL,
		noWriterAnchorMs: noWAnc,
		gen:              writeGen,
		persisted:        false,
	}
	d.memoryKeyTaint[fullKey] = entry
	d.mu.Unlock()

	if d.persister != nil {
		if mkp, ok := d.persister.(MemoryKeyPersister); ok {
			wCtx, cancel := detachWriteCtx(ctx)
			saveErr := mkp.SaveMemoryKeyTaint(wCtx, server, namespace, recordKey, entry.toPersisted())
			cancel()
			if saveErr == nil {
				d.mu.Lock()
				if cur, ok := d.memoryKeyTaint[fullKey]; ok && cur.gen == writeGen {
					cur.persisted = true
					d.memoryKeyTaint[fullKey] = cur
				}
				d.mu.Unlock()
			}
		}
	}
	return nextState
}

func (d *DAG) getCoarseRAM(nsKey string, nowMs int64, readerTTL time.Duration) (memoryTaintEntry, bool) {
	d.mu.RLock()
	e, hasMeta := d.memoryEntries[nsKey]
	legacySt, hasLegacy := d.memoryTaint[nsKey]
	d.mu.RUnlock()
	if hasMeta {
		if e.needsColdMerge {
			return memoryTaintEntry{}, false // must merge cold durable coarse state before trusting RAM alone (F3)
		}
		if memEntryExpired(e, nowMs, readerTTL) {
			return memoryTaintEntry{}, true // known expired; never fall back to legacy shadow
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
	if memEntryExpired(e, nowMs, readerTTL) {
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
	var loaded memoryTaintEntry
	if mkp, ok := d.persister.(MemoryKeyPersister); ok {
		pRec, found, err := mkp.LoadMemoryTaintWithMeta(ctx, server, namespace)
		if err != nil {
			// Fail closed on DB read error so tainted memory is never treated as Clean.
			return StateTaintedSecret
		}
		if found {
			cand := fromPersistedMemEntry(pRec, true)
			if !memEntryExpired(cand, nowMs, 0) {
				loaded = cand
			}
		}
	} else {
		mask, found, err := d.persister.LoadMemoryTaint(ctx, server, namespace)
		if err != nil {
			return StateTaintedSecret
		}
		if found {
			loaded = makeMemEntry(State(mask)&StateMaskAll, 0, 0, true)
		}
	}

	d.mu.Lock()
	if d.memoryEntries == nil {
		d.memoryEntries = make(map[string]memoryTaintEntry)
	}
	cur, exists := d.memoryEntries[nsKey]
	if exists && memEntryExpired(cur, nowMs, 0) {
		cur = memoryTaintEntry{}
		exists = false
	}
	var finalEntry memoryTaintEntry
	switch {
	case exists && loaded.state != StateClean:
		merged := cur.state.Join(loaded.state)
		mUpd, mAbsExp, mNoWTTL, mNoWAnc := mergeMemEntryLifetimes(cur, loaded)
		finalEntry = memoryTaintEntry{
			state:            merged,
			updatedAtMs:      mUpd,
			expiresAtMs:      mAbsExp,
			noWriterTTL:      mNoWTTL,
			noWriterAnchorMs: mNoWAnc,
			gen:              cur.gen,
			persisted:        cur.persisted,
			needsColdMerge:   false,
		}
		d.memoryEntries[nsKey] = finalEntry
		d.memoryTaint[nsKey] = merged
	case exists:
		cur.needsColdMerge = false
		finalEntry = cur
		d.memoryEntries[nsKey] = cur
		d.memoryTaint[nsKey] = cur.state
	case loaded.state != StateClean:
		finalEntry = loaded
		d.memoryEntries[nsKey] = loaded
		d.memoryTaint[nsKey] = loaded.state
	}
	d.mu.Unlock()
	if memEntryExpired(finalEntry, nowMs, readerTTL) {
		return StateClean
	}
	return finalEntry.state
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
	pRec, found, err := mkp.LoadMemoryKeyTaint(ctx, server, namespace, recordKey)
	if err != nil {
		// Fail closed on DB read error.
		return StateTaintedSecret
	}
	if !found {
		return StateClean
	}
	loaded := fromPersistedMemEntry(pRec, true)
	if memEntryExpired(loaded, nowMs, 0) {
		return StateClean
	}
	d.mu.Lock()
	if d.memoryKeyTaint == nil {
		d.memoryKeyTaint = make(map[string]memoryTaintEntry)
	}
	var finalEntry memoryTaintEntry
	if cur, exists := d.memoryKeyTaint[fullKey]; exists && !memEntryExpired(cur, nowMs, 0) {
		merged := cur.state.Join(loaded.state)
		mUpd, mAbsExp, mNoWTTL, mNoWAnc := mergeMemEntryLifetimes(cur, loaded)
		finalEntry = memoryTaintEntry{
			state:            merged,
			updatedAtMs:      mUpd,
			expiresAtMs:      mAbsExp,
			noWriterTTL:      mNoWTTL,
			noWriterAnchorMs: mNoWAnc,
			gen:              cur.gen,
			persisted:        cur.persisted,
		}
		d.memoryKeyTaint[fullKey] = finalEntry
	} else {
		d.ensureMemoryKeyCapacityLocked(nowMs)
		finalEntry = loaded
		d.memoryKeyTaint[fullKey] = loaded
	}
	d.mu.Unlock()
	if memEntryExpired(finalEntry, nowMs, readerTTL) {
		return StateClean
	}
	return finalEntry.state
}

func (d *DAG) loadAnyKeyMemoryState(ctx context.Context, server, namespace string, nowMs int64, readerTTL time.Duration) State {
	prefix := server + ":" + namespace + "\x00"
	var acc State
	d.mu.RLock()
	for k, e := range d.memoryKeyTaint {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if memEntryExpired(e, nowMs, readerTTL) {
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

func appendBoundedUniqueChecked(list []string, item string, limit int) ([]string, bool) {
	item = strings.TrimSpace(item)
	if item == "" {
		return list, true
	}
	for _, existing := range list {
		if existing == item {
			return list, true
		}
	}
	if len(list) >= limit {
		return list, false
	}
	return append(list, item), true
}

func copyAncestorPtr(n *AncestorNode) *AncestorNode {
	if n == nil {
		return nil
	}
	cp := *n
	return &cp
}

func copyStateMap(src map[string]State) map[string]State {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]State, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func toUint8StateMap(src map[string]State) map[string]uint8 {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]uint8, len(src))
	for k, v := range src {
		out[k] = uint8(v & StateMaskAll)
	}
	return out
}

func fromUint8StateMap(src map[string]uint8) map[string]State {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]State, len(src))
	for k, v := range src {
		out[k] = State(v) & StateMaskAll
	}
	return out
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
				sessionStates:    copyStateMap(tr.sessionStates),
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
					sessionStates:    fromUint8StateMap(pst.SessionStates),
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
// Returns peerState strictly from OTHER sessions (sid != sessionID) so a session never imports its own state as __trace__.
func (d *DAG) publishTraceUpdate(
	ctx context.Context,
	traceID string,
	addState State,
	tier string,
	enforce bool,
	sessionID, agentID string,
	inj *AncestorNode,
	ttl time.Duration,
) (peerState State, peerInj *AncestorNode, priorAgents []string, err error) {
	if d == nil || traceID == "" {
		return StateClean, nil, nil, nil
	}
	nowMs := time.Now().UnixMilli()
	expMs := nowMs + d.effectiveTraceTTL(ttl).Milliseconds()

	// Pre-load cold fallback from SQLite outside lock if not in RAM.
	d.mu.RLock()
	_, inRAM := d.traceStates[traceID]
	d.mu.RUnlock()
	var coldRec *traceRecord
	if !inRAM {
		if rec, found, lErr := d.loadTraceRecord(ctx, traceID, nowMs); lErr != nil {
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

	// CR-8: Fail closed rather than silently dropping participants beyond kill-tracking bounds.
	nextSids, sidOK := appendBoundedUniqueChecked(tr.sessionIDs, sessionID, maxTraceSessions)
	if !sidOK {
		d.mu.Unlock()
		return StateClean, nil, nil, ErrTraceParticipantLimit
	}
	nextAids, aidOK := appendBoundedUniqueChecked(tr.agentIDs, agentID, maxTraceAgents)
	if !aidOK {
		d.mu.Unlock()
		return StateClean, nil, nil, ErrTraceParticipantLimit
	}

	// Capture prior agents & strictly peer-contributed taint BEFORE mutating this session's contribution.
	priorAgents = append([]string(nil), tr.agentIDs...)
	if len(tr.sessionStates) > 0 {
		var attributed State
		for sid, st := range tr.sessionStates {
			attributed |= st
			if sid != sessionID {
				peerState |= st
			}
		}
		// Bits in tr.state with no session owner (e.g. DB fail-closed synthetic state or legacy rows) still apply to peers.
		peerState |= tr.state &^ attributed
	} else if tr.state != StateClean {
		// Backward-compatible / DB fail-closed synthetic trace state with no per-session breakdown.
		// Only skip when this session is the sole known participant.
		soleSelf := len(tr.sessionIDs) == 1 && tr.sessionIDs[0] == sessionID
		if !soleSelf {
			peerState = tr.state
		}
	}
	if peerState != StateClean {
		peerInj = copyAncestorPtr(tr.injectionPoint)
	}

	tr.sessionIDs = nextSids
	tr.agentIDs = nextAids
	tr.state |= addState
	if sessionID != "" {
		if tr.sessionStates == nil {
			tr.sessionStates = make(map[string]State)
		}
		tr.sessionStates[sessionID] |= addState
	}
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
	if tr.injectionPoint == nil && inj != nil {
		tr.injectionPoint = copyAncestorPtr(inj)
	}
	tr.updatedAtMs = nowMs
	if expMs > tr.expiresAtMs {
		tr.expiresAtMs = expMs
	}

	persistSnap := PersistedTraceState{
		TraceID:          traceID,
		StateMask:        uint8(tr.state & StateMaskAll),
		MinPrincipalTier: tr.minPrincipalTier,
		AnyEnforce:       tr.anyEnforce,
		SessionIDs:       append([]string(nil), tr.sessionIDs...),
		AgentIDs:         append([]string(nil), tr.agentIDs...),
		SessionStates:    toUint8StateMap(tr.sessionStates),
		InjectionPoint:   copyAncestorPtr(tr.injectionPoint),
		UpdatedAtMs:      tr.updatedAtMs,
		ExpiresAtMs:      tr.expiresAtMs,
	}
	d.mu.Unlock()

	if d.persister != nil {
		if tp, ok := d.persister.(TracePersister); ok {
			wCtx, cancel := detachWriteCtx(ctx)
			_ = tp.SaveTraceState(wCtx, persistSnap)
			cancel()
		}
	}
	return peerState, peerInj, priorAgents, nil
}

// CorrelateSessionWithTrace durably binds sess to a verified W3C traceparent trace_id,
// monotonically imports strictly peer-contributed taint + causal injection_point into sess,
// applies optional strict scope intersection (even on clean traces), and exports sess's state.
func (d *DAG) CorrelateSessionWithTrace(ctx context.Context, sess *Session, traceID string, inheritScope bool, ttl time.Duration) error {
	if d == nil || sess == nil || traceID == "" {
		return nil
	}

	effTTL := d.effectiveTraceTTL(ttl)
	sess.mu.Lock()
	if sess.traceID != "" && sess.traceID != traceID {
		existing := sess.traceID
		sess.mu.Unlock()
		return ErrTraceIDMismatchWrap(sess.id, existing, traceID)
	}
	needsBindPersist := !sess.traceCorrelated || sess.traceID == ""
	prevStrictScope := sess.strictScopeAncestors
	declTier := sess.declaredPrincipalTier
	sessState := sess.state
	sessTier := ""
	if sess.principalLocked {
		sessTier = sess.principalTier
	}
	sessSID := sess.id
	sessAID := sess.agentID
	sessInj := copyAncestorPtr(sess.injectionPoint)
	sess.mu.Unlock()

	peerState, peerInj, priorAgents, pErr := d.publishTraceUpdate(ctx, traceID, sessState, sessTier, false, sessSID, sessAID, sessInj, effTTL)
	if pErr != nil {
		return pErr
	}

	hasDistinctPeer := false
	for _, pa := range priorAgents {
		if pa != "" && pa != sessAID {
			hasDistinctPeer = true
			break
		}
	}
	nextStrictScope := prevStrictScope || (inheritScope && hasDistinctPeer)

	// CR-9: Persist the session-to-trace binding BEFORE accepting it in RAM so restart/eviction cannot break binding.
	if (needsBindPersist || nextStrictScope != prevStrictScope) && d.persister != nil {
		if bp, ok := d.persister.(SessionBindingPersister); ok {
			wCtx, cancel := detachWriteCtx(ctx)
			bErr := bp.SaveSessionBinding(wCtx, sessSID, declTier, traceID, true, nextStrictScope)
			cancel()
			if bErr != nil {
				return bErr
			}
		}
	}

	sess.mu.Lock()
	if sess.traceID != "" && sess.traceID != traceID {
		existing := sess.traceID
		sess.mu.Unlock()
		return ErrTraceIDMismatchWrap(sess.id, existing, traceID)
	}
	sess.traceID = traceID
	sess.traceCorrelated = true
	sess.traceTTL = effTTL

	metaChanged := false
	// CR-10: Apply strict traceparent_inherit_scope even when the trace is Clean!
	if inheritScope && hasDistinctPeer {
		for _, pa := range priorAgents {
			if pa != "" && pa != sess.agentID {
				if sess.parentAgentID == "" {
					sess.parentAgentID = pa
				}
				sess.ancestorAgentIDs = mergeUniqueAgents(sess.ancestorAgentIDs, pa, nil)
				metaChanged = true
			}
		}
		if !sess.strictScopeAncestors {
			sess.strictScopeAncestors = true
			metaChanged = true
		}
		if peerState != StateClean && !sess.parentTainted {
			sess.parentTainted = true
			metaChanged = true
		}
	}

	var newBits bool
	if peerState != StateClean {
		if sess.injectionPoint == nil && peerInj != nil {
			sess.injectionPoint = copyAncestorPtr(peerInj)
		}
		newBits = (peerState&^sess.traceImportedState) != 0 || (sess.state|peerState) != sess.state
		if newBits {
			sess.traceImportedState |= peerState
		}
	}
	sess.mu.Unlock()

	if newBits {
		d.JoinState(ctx, sess, peerState, "trace_peer", "trace", traceID, "")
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
// Returns any storage lookup error so callers fail closed instead of skipping killed peers (CR-12).
func (d *DAG) LookupTraceParticipants(ctx context.Context, traceID string) (sessionIDs []string, agentIDs []string, err error) {
	if d == nil || traceID == "" {
		return nil, nil, nil
	}
	rec, found, err := d.loadTraceRecord(ctx, traceID, time.Now().UnixMilli())
	if err != nil {
		return nil, nil, err
	}
	if !found || rec == nil {
		return nil, nil, nil
	}
	return rec.sessionIDs, rec.agentIDs, nil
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
	_, _, _, _ = d.publishTraceUpdate(ctx, traceID, StateClean, "", true, sessionID, agentID, nil, ttl)
}
