package broker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/opslify-com/opslifyd/internal/secretref"
)

// F9.3 — dynamic secrets leased per session.
//
// A dynamic ref (Vault's aws/, database/ engines) does not name a stored value:
// reading it MINTS a credential and a lease. Every such lease is bound to the
// session that caused it and revoked when that session ends, so a credential
// that leaks from a session dies with the session.

// ErrNotLeasing is returned when a ref is dynamic but its backend cannot lease.
var ErrNotLeasing = errors.New("broker: backend cannot lease dynamic secrets")

// Lease is one dynamic credential's lease. It carries ids and metadata only —
// never the credential — so it is safe to persist (leases.json) and to trace.
type Lease struct {
	Backend   string    `json:"backend"`
	ID        string    `json:"lease_id"`
	Ref       string    `json:"ref"`
	SessionID string    `json:"session_id"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Renewable bool      `json:"renewable"`
}

// TTL is the lease's lifetime as issued.
func (l Lease) TTL() time.Duration { return l.ExpiresAt.Sub(l.IssuedAt) }

// LeasingBackend is the capability an external backend offers for dynamic
// secrets. Refs here are BACKEND refs (no prefix); the registry adds the
// backend name and the canonical ref to the returned Lease.
type LeasingBackend interface {
	// IsDynamic reports whether ref is served by a secrets engine that mints a
	// leased credential. It must not guess from the path: it asks the backend.
	IsDynamic(ctx context.Context, ref string) (bool, error)
	// Lease mints a credential for ref, requesting ttl where the engine allows
	// it (ttl <= 0: the role's default). The value is a JSON object of the
	// engine's response data, or one field of it when ref selects #field.
	Lease(ctx context.Context, ref string, ttl time.Duration) ([]byte, Lease, SecretMeta, error)
	// Revoke revokes a lease. A lease the backend no longer knows (expired,
	// already revoked) is NOT an error: it is gone, which is the goal.
	Revoke(ctx context.Context, leaseID string) error
}

// IsDynamic reports whether ref resolves through a leasing secrets engine.
// Local refs are never dynamic.
func (r *BackendRegistry) IsDynamic(ctx context.Context, ref string) (bool, error) {
	p, rb, err := r.route(ref)
	if err != nil {
		return false, err
	}
	if p.IsLocal() {
		return false, nil
	}
	lb, ok := rb.backend.(LeasingBackend)
	if !ok {
		return false, nil
	}
	return lb.IsDynamic(ctx, p.BackendRef())
}

// Lease mints a leased credential for ref on its backend.
func (r *BackendRegistry) Lease(ctx context.Context, ref string, ttl time.Duration) ([]byte, Lease, SecretMeta, error) {
	p, rb, err := r.route(ref)
	if err != nil {
		return nil, Lease{}, SecretMeta{}, err
	}
	lb, ok := rb.backend.(LeasingBackend)
	if !ok || p.IsLocal() {
		return nil, Lease{}, SecretMeta{}, fmt.Errorf("%w: %q", ErrNotLeasing, p.Backend)
	}
	v, l, meta, err := lb.Lease(ctx, p.BackendRef(), ttl)
	if err != nil {
		return nil, Lease{}, SecretMeta{}, err
	}
	l.Backend, l.Ref = p.Backend, p.String()
	meta.Ref, meta.Backend = p.String(), p.Backend
	return v, l, meta, nil
}

// Revoke revokes a lease on the named backend. A backend that has since been
// removed cannot be reached: that is reported, and the lease stays pending.
func (r *BackendRegistry) Revoke(ctx context.Context, backend, leaseID string) error {
	if backend == secretref.Local {
		return fmt.Errorf("%w: the local vault issues no leases", ErrNotLeasing)
	}
	r.mu.RLock()
	rb, ok := r.backends[backend]
	r.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %q (lease %s cannot be revoked until it is re-added)", ErrUnknownBackend, backend, leaseID)
	}
	lb, ok := rb.backend.(LeasingBackend)
	if !ok {
		return fmt.Errorf("%w: %q", ErrNotLeasing, backend)
	}
	return lb.Revoke(ctx, leaseID)
}
