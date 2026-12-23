package session

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/policy"
)

// leaser is a minimal leasing backend: every path is dynamic.
type leaser struct {
	value   func(n int) string // the leased credential JSON; nil = an aws-shaped one
	static  bool               // report refs as NOT dynamic
	err     error              // Lease fails with this
	params  []map[string]string
	mu      sync.Mutex
	n       int
	ttls    []time.Duration
	revoked []string
}

func (l *leaser) Get(context.Context, string) ([]byte, broker.SecretMeta, error) {
	return nil, broker.SecretMeta{}, broker.ErrNotFound
}
func (l *leaser) Put(context.Context, string, []byte, broker.PutMeta, bool) error {
	return broker.ErrUnsupported
}
func (l *leaser) List(context.Context) ([]broker.SecretMeta, error) { return nil, nil }
func (l *leaser) Delete(context.Context, string) error              { return broker.ErrUnsupported }
func (l *leaser) IsDynamic(context.Context, string) (bool, error)   { return !l.static, nil }
func (l *leaser) Lease(ctx context.Context, ref string, ttl time.Duration) ([]byte, broker.Lease, broker.SecretMeta, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return nil, broker.Lease{}, broker.SecretMeta{}, l.err
	}
	l.n++
	l.ttls = append(l.ttls, ttl)
	l.params = append(l.params, broker.LeaseParamsFrom(ctx))
	now := time.Now()
	v := `{"access_key":"A","secret_key":"S"}`
	if l.value != nil {
		v = l.value(l.n)
	}
	return []byte(v),
		broker.Lease{ID: fmt.Sprintf("lease-%d", l.n), IssuedAt: now, ExpiresAt: now.Add(time.Hour)},
		broker.SecretMeta{Ref: ref}, nil
}
func (l *leaser) Revoke(_ context.Context, id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.revoked = append(l.revoked, id)
	return nil
}
func (l *leaser) revokedCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.revoked)
}

func leaseManagerFor(t *testing.T, m *Manager) (*broker.LeaseManager, *leaser) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	v, err := broker.OpenVault(filepath.Join(t.TempDir(), "vault.db"), broker.StaticKeySource(key))
	if err != nil {
		t.Fatal(err)
	}
	reg := broker.NewBackendRegistry(v)
	be := &leaser{}
	if err := reg.Register("vault", broker.KindVault, be); err != nil {
		t.Fatal(err)
	}
	lm := broker.NewLeaseManager(reg, broker.NewBroker(reg), broker.NewFileLeaseStore(filepath.Join(t.TempDir(), "leases.json")), nil)
	lm.SetSessionTTL(m.RemainingTTL)
	m.SetLeases(lm)
	t.Cleanup(lm.Close)
	return lm, be
}

var dynGrant = []policy.Cred{{Name: "vault:aws/creds/deploy", Provider: "aws"}}

func TestDestroyRevokesTheSessionsLeases(t *testing.T) {
	clk := newFakeClock(time.Unix(0, 0))
	m := newTestManager(t, newFakeRuntime(), clk, newMemStore())
	lm, be := leaseManagerFor(t, m)
	ctx := context.Background()
	a, _ := m.Create(ctx, CreateRequest{TTL: 10 * time.Minute})
	b, _ := m.Create(ctx, CreateRequest{TTL: 10 * time.Minute})
	if _, _, err := lm.Acquire(ctx, nil, a.ID, dynGrant, "vault:aws/creds/deploy"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := lm.Acquire(ctx, nil, b.ID, dynGrant, "vault:aws/creds/deploy"); err != nil {
		t.Fatal(err)
	}
	// Lease TTL never exceeds the session's remaining lifetime.
	if be.ttls[0] > 10*time.Minute || be.ttls[0] <= 0 {
		t.Fatalf("requested lease ttl %v for a session with 10m left", be.ttls[0])
	}
	if err := m.Destroy(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if be.revokedCount() != 1 || len(lm.Active(b.ID)) != 1 {
		t.Fatalf("revoked=%d, b active=%d; want a's lease revoked and b's kept", be.revokedCount(), len(lm.Active(b.ID)))
	}
	// An ended session can lease nothing.
	if _, _, err := lm.Acquire(ctx, nil, a.ID, dynGrant, "vault:aws/creds/deploy"); err == nil {
		t.Fatal("leased for an ended session")
	}
}

func TestTTLReapAndShutdownRevokeLeases(t *testing.T) {
	clk := newFakeClock(time.Unix(0, 0))
	m := newTestManager(t, newFakeRuntime(), clk, newMemStore())
	lm, be := leaseManagerFor(t, m)
	ctx := context.Background()
	reaped, _ := m.Create(ctx, CreateRequest{TTL: time.Minute})
	kept, _ := m.Create(ctx, CreateRequest{TTL: time.Hour})
	lm.Acquire(ctx, nil, reaped.ID, dynGrant, "vault:aws/creds/deploy")
	lm.Acquire(ctx, nil, kept.ID, dynGrant, "vault:aws/creds/deploy")
	clk.advance(2 * time.Minute)
	m.ReapExpired(ctx, clk.Now())
	if be.revokedCount() != 1 {
		t.Fatalf("TTL reap revoked %d leases, want 1", be.revokedCount())
	}
	m.Shutdown(ctx)
	if be.revokedCount() != 2 {
		t.Fatalf("shutdown left leases live: revoked %d, want 2", be.revokedCount())
	}
}
