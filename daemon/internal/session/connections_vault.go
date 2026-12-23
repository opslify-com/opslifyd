package session

import (
	"context"
	"fmt"
	"strings"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/egressproxy"
	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/secretref"
)

// F9.4 — a connection ref on a leasing engine (Vault kubernetes) is leased once
// per session, cached until near expiry, injected at the proxy, and revoked at
// session end by the lease manager. The sandbox still receives only the
// credential-free kubeconfig.

// connectionLeaseSource is the proxy's resolver for connection refs that are
// leased rather than read.
func (m *Manager) connectionLeaseSource(s *Session) egressproxy.DynamicSource {
	return func(ctx context.Context, ref string) ([]byte, bool, error) {
		params := s.connLeaseParams(ref)
		if params == nil {
			return nil, false, nil // not a leasable connection ref: the broker path
		}
		m.mu.Lock()
		lm := m.leases
		m.mu.Unlock()
		if lm == nil {
			return nil, false, nil
		}
		dyn, err := lm.IsDynamic(ctx, ref)
		if err != nil {
			return nil, true, err
		}
		if !dyn {
			return nil, false, nil
		}
		v, err := s.leasedValue(broker.WithLeaseParams(ctx, params), lm, ref)
		return v, true, err
	}
}

// connLeaseParams returns the lease parameters of a connection ref, or nil.
func (s *Session) connLeaseParams(ref string) map[string]string {
	if s == nil || s.conns == nil {
		return nil
	}
	return s.conns.leaseParams[secretref.CanonicalOrSelf(ref)]
}

// leasedValue returns the session's leased credential for ref as one value:
// the #field the ref selects (or the whole value when the backend already
// extracted it).
func (s *Session) leasedValue(ctx context.Context, lm *broker.LeaseManager, ref string) ([]byte, error) {
	fields, err := s.leased(ctx, lm, s.rec, s.policy.Creds, ref)
	if err != nil {
		return nil, err
	}
	if v, ok := fields[""]; ok {
		return []byte(v), nil
	}
	_, field, _ := strings.Cut(ref, "#")
	if v, ok := fields[field]; ok && field != "" {
		return []byte(v), nil
	}
	return nil, fmt.Errorf("%w: %s: the leased credential has no field %q", ErrCredUnavailable, ref, field)
}

// primeConnectionLeases leases every granted, leasable connection ref now, so
// a Vault that cannot issue the credential fails the session at create, naming
// the connection, instead of failing the agent's first request. The session
// must already be registered (a lease is issued only for a live session).
func (m *Manager) primeConnectionLeases(ctx context.Context, s *Session, conns []broker.Connection) error {
	m.mu.Lock()
	lm := m.leases
	m.mu.Unlock()
	if lm == nil {
		return nil
	}
	for _, c := range conns {
		if _, ok := c.(broker.LeaseParamser); !ok {
			continue
		}
		for _, ref := range c.SecretRefs() {
			params := s.connLeaseParams(ref)
			if params == nil || !granted(s.policy.Creds, ref) {
				continue // an ungranted ref's proxy rule is dropped anyway
			}
			dyn, err := lm.IsDynamic(ctx, ref)
			if err != nil {
				return fmt.Errorf("session: %s connection %q: %s: %w", c.Kind(), c.Name(), ref, err)
			}
			if !dyn {
				continue
			}
			if _, err := s.leasedValue(broker.WithLeaseParams(ctx, params), lm, ref); err != nil {
				return fmt.Errorf("session: %s connection %q: lease %s: %w", c.Kind(), c.Name(), ref, err)
			}
		}
	}
	return nil
}

func granted(creds []policy.Cred, ref string) bool {
	want := secretref.CanonicalOrSelf(ref)
	for _, c := range creds {
		if secretref.CanonicalOrSelf(c.Name) == want {
			return true
		}
	}
	return false
}

// withdraw unregisters a session that failed after registration and revokes
// whatever was leased for it. The sandbox itself is rolled back by the caller.
func (m *Manager) withdraw(s *Session) {
	m.mu.Lock()
	delete(m.sessions, s.ID)
	lm := m.leases
	m.mu.Unlock()
	s.dropDBCreds()
	if lm != nil {
		_ = lm.RevokeSession(context.Background(), s.rec, s.ID)
	}
}
