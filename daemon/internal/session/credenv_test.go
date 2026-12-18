package session

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/session/runtime"
	"github.com/opslify-com/opslifyd/internal/trace"
)

const dbRef = "vault:database/creds/readonly"

func dbPassword(n int) string { return fmt.Sprintf("SEEDED-DB-PASSWORD-%d", n) }

// credEnvManager builds a manager whose daemon policy grants a dynamic DB ref
// and injects it into psql only.
func credEnvManager(t *testing.T, be *leaser) (*Manager, *fakeRuntime, *trace.MemSink) {
	t.Helper()
	rt := newFakeRuntime()
	sink := trace.NewMemSink(nil)
	m, err := NewManager(Options{
		Config: ManagerConfig{
			Image:         "base@sha256:deadbeef",
			WorkspaceRoot: t.TempDir(),
			DefaultTTL:    30 * time.Minute,
			Limits:        runtime.ResourceLimits{MemoryBytes: 2 << 30, CPUs: 2, PidsLimit: 256},
			DefaultPolicy: policy.Policy{
				Creds: []policy.Cred{{Name: dbRef, Provider: "postgres"}},
				CredEnv: []policy.CredEnvRule{{
					Ref: dbRef, Execs: []string{"^psql( |$)"},
					Env: map[string]string{"username": "PGUSER", "password": "PGPASSWORD"},
				}},
			},
		},
		Resolve: func(runtime.Tier, runtime.Location) (runtime.Runtime, error) { return rt, nil },
		Clock:   newFakeClock(time.Unix(0, 0)),
		Store:   newMemStore(),
		Trace:   sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 5)
	}
	v, err := broker.OpenVault(filepath.Join(t.TempDir(), "vault.db"), broker.StaticKeySource(key))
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
	return m, rt, sink
}

func dbLeaser() *leaser {
	return &leaser{value: func(n int) string {
		return fmt.Sprintf(`{"username":"v-opslify-%d","password":%q}`, n, dbPassword(n))
	}}
}

func envHas(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
}

func TestDBCredsReachOnlyTheNamedExec(t *testing.T) {
	be := dbLeaser()
	m, rt, _ := credEnvManager(t, be)
	ctx := context.Background()
	s, err := m.Create(ctx, CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// An exec the policy does not name: no credential, and nothing leased.
	if err := m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"env"}}, newCaptureSink()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(rt.lastExecEnv(), " "), "PGPASSWORD") || be.n != 0 {
		t.Fatalf("env exec got DB creds or leased: env=%v leases=%d", rt.lastExecEnv(), be.n)
	}
	// psql: leased on first use and injected.
	if err := m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"psql", "-c", "select 1"}}, newCaptureSink()); err != nil {
		t.Fatal(err)
	}
	env := rt.lastExecEnv()
	if !envHas(env, "PGUSER=v-opslify-1") || !envHas(env, "PGPASSWORD="+dbPassword(1)) {
		t.Fatalf("psql env = %v", env)
	}
	// Reused, not re-leased, for the next psql; still absent from other execs.
	m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"psql"}}, newCaptureSink())
	m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"bash", "-c", "psql"}}, newCaptureSink())
	if be.n != 1 || strings.Contains(strings.Join(rt.lastExecEnv(), " "), "PGPASSWORD") {
		t.Fatalf("leases=%d, bash env=%v", be.n, rt.lastExecEnv())
	}
	if err := m.Destroy(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if be.revokedCount() != 1 {
		t.Fatalf("DB lease not revoked at session end: %d", be.revokedCount())
	}
}

func TestLeasedDBPasswordIsScrubbedFromTheTrace(t *testing.T) {
	be := dbLeaser()
	m, rt, sink := credEnvManager(t, be)
	ctx := context.Background()
	s, _ := m.Create(ctx, CreateRequest{})
	if err := m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"psql"}}, newCaptureSink()); err != nil {
		t.Fatal(err)
	}
	// The agent echoes the password it can see in its own environment.
	rt.mu.Lock()
	rt.nextExec.Stdout = strings.NewReader("PGPASSWORD=" + dbPassword(1) + "\n")
	rt.mu.Unlock()
	if err := m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"echo", dbPassword(1)}}, newCaptureSink()); err != nil {
		t.Fatal(err)
	}
	events, _, _ := sink.Export(s.ID)
	var sawCredEnv bool
	for _, e := range events {
		blob := fmt.Sprint(e.Payload)
		if strings.Contains(blob, dbPassword(1)) {
			t.Fatalf("password in %s event: %s", e.Type, blob)
		}
		if e.Type == trace.TypeExecStart && strings.Contains(blob, dbRef) {
			sawCredEnv = true
		}
	}
	if !sawCredEnv {
		t.Fatal("exec.start does not record which ref was injected")
	}
}

func TestStaticRefIsNeverPutInAnExecEnv(t *testing.T) {
	be := dbLeaser()
	be.static = true
	m, rt, _ := credEnvManager(t, be)
	ctx := context.Background()
	s, _ := m.Create(ctx, CreateRequest{})
	err := m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"psql"}}, newCaptureSink())
	if !errors.Is(err, ErrCredUnavailable) || !strings.Contains(err.Error(), "stored secret") {
		t.Fatalf("err = %v", err)
	}
	if rt.execCalls() != 0 {
		t.Fatal("psql ran without its credential")
	}
}

func TestMissingFieldFailsTheExecClosed(t *testing.T) {
	be := &leaser{value: func(int) string { return `{"user":"x"}` }}
	m, rt, _ := credEnvManager(t, be)
	ctx := context.Background()
	s, _ := m.Create(ctx, CreateRequest{})
	err := m.Exec(ctx, s.ID, ExecOptions{Argv: []string{"psql"}}, newCaptureSink())
	if !errors.Is(err, ErrCredUnavailable) || !strings.Contains(err.Error(), `no field "password"`) {
		t.Fatalf("err = %v", err)
	}
	if rt.execCalls() != 0 {
		t.Fatal("psql ran without its credential")
	}
}
