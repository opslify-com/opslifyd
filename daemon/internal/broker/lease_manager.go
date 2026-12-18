package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
)

// DefaultLeaseRetry is how often failed revocations are retried.
const DefaultLeaseRetry = 30 * time.Second

// LeaseStore persists leases (ids and metadata only) so a daemon that dies
// mid-session can revoke them at its next start.
type LeaseStore interface {
	Load() ([]Lease, error)
	Save([]Lease) error
}

// fileLeaseStore keeps leases in one 0600 JSON file, written atomically.
type fileLeaseStore struct{ path string }

// NewFileLeaseStore returns a store at path (e.g. /var/lib/opslify/leases.json).
func NewFileLeaseStore(path string) LeaseStore { return fileLeaseStore{path: path} }

func (f fileLeaseStore) Load() ([]Lease, error) {
	raw, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Lease
	if len(raw) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("broker: %s: %w", f.path, err)
	}
	return out, nil
}

func (f fileLeaseStore) Save(ls []Lease) error {
	if ls == nil {
		ls = []Lease{}
	}
	raw, err := json.MarshalIndent(ls, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".leases-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.path)
}

// SessionTTLFunc reports a live session's remaining lifetime. ok=false means
// the session is not live (ended, unknown): nothing may be leased for it.
type SessionTTLFunc func(sessionID string) (remaining time.Duration, ok bool)

// LeaseManager binds every dynamic credential to its session.
//
//   - Acquire leases on demand (the first resolve in a session, never at
//     create), gated by the same policy `creds` grants and audit as Resolve,
//     requesting a TTL no longer than the session's remaining lifetime. The
//     lease is PERSISTED before the value is returned; if it cannot be
//     persisted it is revoked at once and the resolve fails closed.
//   - RevokeSession revokes a session's leases at teardown (end, TTL reap,
//     kill, shutdown). A failed revocation is kept as PENDING, persisted,
//     retried in the background, and visible — never silently dropped.
//   - RecoverOrphans, at startup, revokes everything a previous daemon life
//     left in the store, so no lease outlives the next start.
type LeaseManager struct {
	reg        *BackendRegistry
	brk        *Broker
	store      LeaseStore
	log        *slog.Logger
	now        func() time.Time
	retryEvery time.Duration

	mu         sync.Mutex
	sessionTTL SessionTTLFunc
	active     map[string][]Lease // sessionID -> live leases
	pending    []Lease            // revocation failed; retried
	persistMu  sync.Mutex         // orders Save calls

	startOnce sync.Once
	stopOnce  sync.Once
	started   bool
	stop      chan struct{}
	done      chan struct{}
}

// NewLeaseManager builds a manager over the registry, the broker (for the
// policy gate and audit) and a store.
func NewLeaseManager(reg *BackendRegistry, brk *Broker, store LeaseStore, log *slog.Logger) *LeaseManager {
	if log == nil {
		log = slog.Default()
	}
	return &LeaseManager{
		reg: reg, brk: brk, store: store, log: log, now: time.Now,
		retryEvery: DefaultLeaseRetry,
		active:     map[string][]Lease{},
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
}

// SetSessionTTL wires the session lifetime source (the session manager, which
// is built after the broker).
func (lm *LeaseManager) SetSessionTTL(f SessionTTLFunc) {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	lm.sessionTTL = f
}

func (lm *LeaseManager) sessionLive(id string) (time.Duration, bool) {
	lm.mu.Lock()
	f := lm.sessionTTL
	lm.mu.Unlock()
	if f == nil {
		return 0, false // unwired: fail closed, lease nothing
	}
	return f(id)
}

// IsDynamic reports whether ref is served by a leasing engine.
func (lm *LeaseManager) IsDynamic(ctx context.Context, ref string) (bool, error) {
	return lm.reg.IsDynamic(ctx, ref)
}

// Acquire leases a credential for ref on behalf of sessionID. The caller must
// Zeroize the value and should Release the lease when it replaces it.
func (lm *LeaseManager) Acquire(ctx context.Context, rec *trace.Recorder, sessionID string, grants []policy.Cred, ref string) ([]byte, Lease, error) {
	ctx = WithSessionID(ctx, sessionID) // F9.5: the lease request carries its session
	grant, granted := matchGrant(grants, ref)
	if !granted {
		lm.brk.audit(ctx, rec, SecretMeta{Ref: ref}, "deny-by-default", false, "")
		return nil, Lease{}, fmt.Errorf("%w: %s (not in policy creds grants)", ErrDenied, ref)
	}
	remaining, live := lm.sessionLive(sessionID)
	if !live {
		lm.brk.audit(ctx, rec, SecretMeta{Ref: ref, Provider: grant.Provider}, ruleFor(grant), false, "session_not_live")
		return nil, Lease{}, fmt.Errorf("%w: session %s is not live; nothing is leased for it", ErrDenied, sessionID)
	}
	value, l, meta, err := lm.reg.Lease(ctx, ref, remaining)
	if err != nil {
		lm.brk.audit(ctx, rec, SecretMeta{Ref: ref, Provider: grant.Provider}, ruleFor(grant), false, ReasonOf(err))
		return nil, Lease{}, err
	}
	l.SessionID = sessionID
	if l.IssuedAt.IsZero() {
		l.IssuedAt = lm.now().UTC()
	}

	lm.mu.Lock()
	lm.active[sessionID] = append(lm.active[sessionID], l)
	lm.mu.Unlock()
	if err := lm.persist(); err != nil {
		// A lease we cannot record is a lease a crash would orphan. Revoke it now.
		Zeroize(value)
		lm.drop(sessionID, l.ID)
		_ = lm.revokeOne(ctx, rec, l, "lease_persist_failed")
		lm.brk.audit(ctx, rec, meta, ruleFor(grant), false, "lease_persist_failed")
		return nil, Lease{}, fmt.Errorf("%w: cannot persist lease record: %v", ErrDenied, err)
	}
	// The session may have ended while Vault was minting: do not keep a lease
	// for a session whose teardown already ran.
	if _, still := lm.sessionLive(sessionID); !still {
		Zeroize(value)
		lm.drop(sessionID, l.ID)
		_ = lm.revokeOne(ctx, rec, l, "session_ended_during_lease")
		_ = lm.persist()
		return nil, Lease{}, fmt.Errorf("%w: session %s ended while the credential was being issued", ErrDenied, sessionID)
	}
	extra := map[string]any{
		"lease_id":        l.ID,
		"lease_ttl":       int64(l.TTL().Seconds()),
		"renewable":       l.Renewable,
		"lease_expires":   l.ExpiresAt.UTC().Format(time.RFC3339),
		"session_ttl_cap": int64(remaining.Seconds()),
	}
	lm.brk.auditWith(ctx, rec, meta, ruleFor(grant), true, "", extra)
	return value, l, nil
}

// Release revokes one lease early (a refresh replaced it).
func (lm *LeaseManager) Release(ctx context.Context, rec *trace.Recorder, l Lease) {
	if !lm.drop(l.SessionID, l.ID) {
		return
	}
	if err := lm.revokeOne(ctx, rec, l, ""); err != nil {
		lm.addPending(l)
	}
	_ = lm.persist()
}

// RevokeSession revokes every lease the session holds. Failures are kept as
// pending and retried; the returned error reports them.
func (lm *LeaseManager) RevokeSession(ctx context.Context, rec *trace.Recorder, sessionID string) error {
	lm.mu.Lock()
	ls := lm.active[sessionID]
	delete(lm.active, sessionID)
	lm.mu.Unlock()
	if len(ls) == 0 {
		return nil
	}
	var errs []error
	for _, l := range ls {
		if err := lm.revokeOne(ctx, rec, l, ""); err != nil {
			lm.addPending(l)
			errs = append(errs, fmt.Errorf("lease %s: %w", l.ID, err))
		}
	}
	if err := lm.persist(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// AdoptOrphans reads every lease a previous daemon life left in the store and
// marks it pending revocation. It MUST run before the daemon serves: once a
// session can lease, the store also holds live leases, and an orphan scan then
// would revoke them.
func (lm *LeaseManager) AdoptOrphans() (int, error) {
	ls, err := lm.store.Load()
	if err != nil {
		lm.log.Error("F9.3 cannot read the lease store; orphaned leases from a previous run may still be live", "err", err)
		return 0, err
	}
	if len(ls) == 0 {
		return 0, nil
	}
	lm.log.Warn("F9.3 revoking leases left by a previous daemon run", "audit", true, "leases", len(ls))
	for _, l := range ls {
		lm.addPending(l)
	}
	return len(ls), lm.persist()
}

// RevokePending attempts every pending revocation now (startup orphans and
// earlier failures). Failures stay pending for the background retry.
func (lm *LeaseManager) RevokePending(ctx context.Context) { lm.retryPending(ctx) }

// Pending returns leases whose revocation has not yet succeeded.
func (lm *LeaseManager) Pending() []Lease {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	return append([]Lease(nil), lm.pending...)
}

// PendingByBackend counts pending revocations per backend, for `backend ls`.
func (lm *LeaseManager) PendingByBackend() map[string]int {
	out := map[string]int{}
	for _, l := range lm.Pending() {
		out[l.Backend]++
	}
	return out
}

// Active returns the live leases of one session (for tests and inspection).
func (lm *LeaseManager) Active(sessionID string) []Lease {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	return append([]Lease(nil), lm.active[sessionID]...)
}

// Start runs the background retry of pending revocations until Close.
func (lm *LeaseManager) Start() {
	lm.startOnce.Do(func() {
		lm.mu.Lock()
		lm.started = true
		lm.mu.Unlock()
		go func() {
			defer close(lm.done)
			t := time.NewTicker(lm.retryEvery)
			defer t.Stop()
			for {
				select {
				case <-lm.stop:
					return
				case <-t.C:
					ctx, cancel := context.WithTimeout(context.Background(), lm.retryEvery)
					lm.retryPending(ctx)
					cancel()
				}
			}
		}()
	})
}

// Close stops the retry loop. Pending leases stay in the store for the next
// start to revoke.
func (lm *LeaseManager) Close() {
	lm.stopOnce.Do(func() {
		lm.startOnce.Do(func() {})
		close(lm.stop)
		lm.mu.Lock()
		started := lm.started
		lm.mu.Unlock()
		if started {
			<-lm.done
		}
	})
}

func (lm *LeaseManager) retryPending(ctx context.Context) {
	lm.mu.Lock()
	todo := lm.pending
	lm.pending = nil
	lm.mu.Unlock()
	if len(todo) == 0 {
		return
	}
	for _, l := range todo {
		if err := lm.revokeOne(ctx, nil, l, "retry"); err != nil {
			lm.addPending(l)
		}
	}
	if err := lm.persist(); err != nil {
		lm.log.Warn("F9.3 lease store write failed", "err", err)
	}
}

// revokeOne revokes and records the outcome: a cred.revoke event in the
// session's chain when there is one, and an audit log line always.
func (lm *LeaseManager) revokeOne(ctx context.Context, rec *trace.Recorder, l Lease, why string) error {
	err := lm.reg.Revoke(WithSessionID(ctx, l.SessionID), l.Backend, l.ID)
	payload := map[string]any{"backend": l.Backend, "lease_id": l.ID, "ref": l.Ref, "success": err == nil}
	if why != "" {
		payload["trigger"] = why
	}
	if err != nil {
		reason := ReasonOf(err)
		if reason == "" {
			reason = "revoke_failed"
		}
		payload["reason"] = reason
	}
	_ = rec.Emit(ctx, trace.TypeCredRevoke, payload)
	if err != nil {
		lm.log.Warn("F9.3 lease revoke failed; will retry", "audit", true, "session", l.SessionID, "backend", l.Backend, "lease_id", l.ID, "ref", l.Ref, "err", err)
	} else {
		lm.log.Info("F9.3 lease revoked", "audit", true, "session", l.SessionID, "backend", l.Backend, "lease_id", l.ID, "ref", l.Ref, "trigger", why)
	}
	return err
}

func (lm *LeaseManager) drop(sessionID, leaseID string) bool {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	ls := lm.active[sessionID]
	for i, l := range ls {
		if l.ID == leaseID {
			lm.active[sessionID] = append(ls[:i:i], ls[i+1:]...)
			if len(lm.active[sessionID]) == 0 {
				delete(lm.active, sessionID)
			}
			return true
		}
	}
	return false
}

func (lm *LeaseManager) addPending(l Lease) {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	for _, p := range lm.pending {
		if p.Backend == l.Backend && p.ID == l.ID {
			return
		}
	}
	lm.pending = append(lm.pending, l)
}

// persist writes every active and pending lease. Save calls are ordered so an
// older snapshot can never overwrite a newer one.
func (lm *LeaseManager) persist() error {
	lm.persistMu.Lock()
	defer lm.persistMu.Unlock()
	lm.mu.Lock()
	var all []Lease
	for _, ls := range lm.active {
		all = append(all, ls...)
	}
	all = append(all, lm.pending...)
	lm.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return lm.store.Save(all)
}
