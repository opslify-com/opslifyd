package session

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/session/runtime"
)

const k8sRef = "vault:kubernetes/creds/deployer#service_account_token"

// leasableConn is a kubernetes-like connection whose ref is leased per session.
type leasableConn struct {
	fakeConnection
	ns string
}

func (c *leasableConn) LeaseParams() map[string]string {
	return map[string]string{"kubernetes_namespace": c.ns}
}

func vaultConnManager(t *testing.T, rt runtime.Runtime, conn broker.Connection, be *leaser) (*Manager, *broker.LeaseManager) {
	t.Helper()
	m, err := NewManager(Options{
		Config: ManagerConfig{
			Image:         "base@sha256:deadbeef",
			WorkspaceRoot: t.TempDir(),
			DefaultTier:   runtime.TierLocalHardened,
			DefaultTTL:    30 * time.Minute,
			DefaultPolicy: policy.Policy{Creds: []policy.Cred{{Name: k8sRef}}},
		},
		Resolve:     func(runtime.Tier, runtime.Location) (runtime.Runtime, error) { return rt, nil },
		Clock:       newFakeClock(time.Unix(0, 0)),
		Store:       newMemStore(),
		Connections: func(string, string) ([]broker.Connection, error) { return []broker.Connection{conn}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := broker.OpenVault(filepath.Join(t.TempDir(), "vault.db"), broker.StaticKeySource(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	reg := broker.NewBackendRegistry(v)
	if err := reg.Register("vault", broker.KindVault, be); err != nil {
		t.Fatal(err)
	}
	lm := broker.NewLeaseManager(reg, broker.NewBroker(reg), broker.NewFileLeaseStore(filepath.Join(t.TempDir(), "leases.json")), nil)
	lm.SetSessionTTL(m.RemainingTTL)
	m.SetLeases(lm)
	t.Cleanup(lm.Close)
	return m, lm
}

func k8sConn() *leasableConn {
	return &leasableConn{fakeConnection: fakeConnection{kind: broker.KindKubernetes, name: "prod-cluster", refs: []string{k8sRef}}, ns: "apps"}
}

func TestKubernetesTokenIsLeasedAtCreateAndRevokedAtEnd(t *testing.T) {
	rt := newFakeRuntime()
	be := &leaser{value: func(int) string { return "SEEDED-SA-TOKEN" }}
	m, lm := vaultConnManager(t, rt, k8sConn(), be)
	ctx := context.Background()
	s, err := m.Create(ctx, CreateRequest{Mode: ModeScratch})
	if err != nil {
		t.Fatal(err)
	}
	if be.n != 1 || len(lm.Active(s.ID)) != 1 {
		t.Fatalf("leases at create: issued=%d active=%d, want 1/1", be.n, len(lm.Active(s.ID)))
	}
	if be.params[0]["kubernetes_namespace"] != "apps" {
		t.Fatalf("lease params = %v; the token must be minted in the connection's namespace", be.params[0])
	}
	if be.ttls[0] <= 0 || be.ttls[0] > 30*time.Minute {
		t.Fatalf("requested ttl %v for a 30m session", be.ttls[0])
	}
	// The proxy's resolver serves the cached token: no second lease per request.
	m.mu.Lock()
	live := m.sessions[s.ID]
	m.mu.Unlock()
	src := m.connectionLeaseSource(live)
	for range 3 {
		v, handled, err := src(ctx, k8sRef)
		if err != nil || !handled || string(v) != "SEEDED-SA-TOKEN" {
			t.Fatalf("proxy resolve: %q handled=%v err=%v", v, handled, err)
		}
	}
	if be.n != 1 {
		t.Fatalf("%d leases for one session; the token must be reused", be.n)
	}
	// A ref no connection leases goes down the ordinary broker path.
	if _, handled, _ := src(ctx, "gitlab-token"); handled {
		t.Fatal("a non-connection ref was handled by the lease source")
	}
	// The token never reaches the sandbox environment.
	for _, kv := range live.credEnv {
		if strings.Contains(kv, "SEEDED-SA-TOKEN") {
			t.Fatalf("token in sandbox env: %s", kv)
		}
	}
	if err := m.Destroy(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if be.revokedCount() != 1 {
		t.Fatalf("revoked %d at session end, want 1", be.revokedCount())
	}
}

func TestVaultUnavailableRefusesTheSessionNamingTheConnection(t *testing.T) {
	rt := newFakeRuntime()
	be := &leaser{err: &broker.ResolveError{Reason: broker.ReasonSealed, Err: errors.New("Vault is sealed")}}
	conn := k8sConn()
	m, lm := vaultConnManager(t, rt, conn, be)
	_, err := m.Create(context.Background(), CreateRequest{Mode: ModeScratch})
	if err == nil || !strings.Contains(err.Error(), "prod-cluster") || !strings.Contains(err.Error(), "sealed") {
		t.Fatalf("err = %v; want a refusal naming the connection and why", err)
	}
	if len(m.List()) != 0 {
		t.Fatal("a refused create left a session registered")
	}
	rt.mu.Lock()
	created, destroyed := rt.created, rt.destroyed
	rt.mu.Unlock()
	if created != destroyed {
		t.Fatalf("%d created, %d destroyed: the refused create leaked a sandbox", created, destroyed)
	}
	if len(lm.Pending()) != 0 {
		t.Fatalf("pending revocations after a refused create: %v", lm.Pending())
	}
	if !conn.wasClosed() {
		t.Fatal("the connection's resources were not torn down")
	}
}

// A stored (KV) token behind a kubernetes connection is not leased: the proxy
// reads it through the broker as before.
func TestStaticKubernetesTokenIsNotLeased(t *testing.T) {
	be := &leaser{static: true}
	m, _ := vaultConnManager(t, newFakeRuntime(), k8sConn(), be)
	if _, err := m.Create(context.Background(), CreateRequest{Mode: ModeScratch}); err != nil {
		t.Fatal(err)
	}
	if be.n != 0 {
		t.Fatalf("leased a static ref %d times", be.n)
	}
}
