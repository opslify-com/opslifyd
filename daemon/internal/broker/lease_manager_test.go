package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
)

// fakeLeaser is an external backend whose "aws/" paths are dynamic.
type fakeLeaser struct {
	fakeExternal
	mu       sync.Mutex
	next     int
	ttls     []time.Duration
	revoked  []string
	failRev  bool
	leaseFor time.Duration
	leaseErr error
	onLease  func()
}

func (f *fakeLeaser) IsDynamic(_ context.Context, ref string) (bool, error) {
	return strings.HasPrefix(ref, "aws/"), nil
}

func (f *fakeLeaser) Lease(_ context.Context, ref string, ttl time.Duration) ([]byte, Lease, SecretMeta, error) {
	if f.onLease != nil {
		f.onLease()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.leaseErr != nil {
		return nil, Lease{}, SecretMeta{}, f.leaseErr
	}
	f.next++
	f.ttls = append(f.ttls, ttl)
	d := f.leaseFor
	if d == 0 {
		d = time.Hour
	}
	now := time.Now().UTC()
	v := fmt.Sprintf(`{"access_key":"AKIA-SEEDED-%d","secret_key":"SEEDED-SECRET-%d","security_token":"SEEDED-TOK-%d"}`, f.next, f.next, f.next)
	return []byte(v), Lease{ID: fmt.Sprintf("aws/creds/deploy/lease-%d", f.next), IssuedAt: now, ExpiresAt: now.Add(d), Renewable: true},
		SecretMeta{Ref: ref, Provider: "aws"}, nil
}

func (f *fakeLeaser) Revoke(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRev {
		return &ResolveError{Reason: ReasonUnreachable, Err: errors.New("vault down")}
	}
	f.revoked = append(f.revoked, id)
	return nil
}

func (f *fakeLeaser) revokedIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.revoked...)
}

type leaseFixture struct {
	lm    *LeaseManager
	be    *fakeLeaser
	path  string
	live  map[string]time.Duration
	liveM sync.Mutex
}

func newLeaseFixture(t *testing.T) *leaseFixture {
	t.Helper()
	v, _ := newTestVault(t)
	reg := NewBackendRegistry(v)
	be := &fakeLeaser{}
	if err := reg.Register("vault", KindVault, be); err != nil {
		t.Fatal(err)
	}
	f := &leaseFixture{be: be, path: filepath.Join(t.TempDir(), "leases.json"), live: map[string]time.Duration{}}
	f.lm = NewLeaseManager(reg, NewBroker(reg), NewFileLeaseStore(f.path), nil)
	f.lm.SetSessionTTL(func(id string) (time.Duration, bool) {
		f.liveM.Lock()
		defer f.liveM.Unlock()
		d, ok := f.live[id]
		return d, ok
	})
	t.Cleanup(f.lm.Close)
	return f
}

func (f *leaseFixture) setLive(id string, d time.Duration) {
	f.liveM.Lock()
	defer f.liveM.Unlock()
	f.live[id] = d
}

func (f *leaseFixture) end(id string) {
	f.liveM.Lock()
	defer f.liveM.Unlock()
	delete(f.live, id)
}

func (f *leaseFixture) stored(t *testing.T) []Lease {
	t.Helper()
	ls, err := NewFileLeaseStore(f.path).Load()
	if err != nil {
		t.Fatal(err)
	}
	return ls
}

var awsGrant = []policy.Cred{{Name: "vault:aws/creds/deploy", Provider: "aws"}}

func TestAcquireBindsPersistsAndAudits(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", 20*time.Minute)
	rec, sink := recorderCapture(t)
	v, l, err := f.lm.Acquire(context.Background(), rec, "s1", awsGrant, "vault:aws/creds/deploy")
	if err != nil {
		t.Fatal(err)
	}
	Zeroize(v)
	if l.SessionID != "s1" || l.Backend != "vault" || l.Ref != "vault:aws/creds/deploy" {
		t.Fatalf("lease = %+v", l)
	}
	if got := f.be.ttls[0]; got != 20*time.Minute {
		t.Fatalf("requested TTL %v, want the session's remaining 20m", got)
	}
	if ls := f.stored(t); len(ls) != 1 || ls[0].ID != l.ID {
		t.Fatalf("lease not persisted: %+v", ls)
	}
	evs := credEvents(t, sink)
	if len(evs) != 1 || evs[0].Payload["lease_id"] != l.ID || evs[0].Payload["success"] != true {
		t.Fatalf("cred.resolve = %+v", evs)
	}
}

func TestLeaseStoreNeverHoldsACredential(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	for range 3 {
		if _, _, err := f.lm.Acquire(context.Background(), nil, "s1", awsGrant, "vault:aws/creds/deploy"); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(f.path)
	for _, m := range []string{"AKIA-SEEDED", "SEEDED-SECRET", "SEEDED-TOK"} {
		if strings.Contains(string(raw), m) {
			t.Fatalf("leases.json holds %s:\n%s", m, raw)
		}
	}
	if fi, _ := os.Stat(f.path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("leases.json mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestUngrantedOrDeadSessionLeasesNothing(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	if _, _, err := f.lm.Acquire(context.Background(), nil, "s1", nil, "vault:aws/creds/deploy"); !errors.Is(err, ErrDenied) {
		t.Fatalf("ungranted: %v", err)
	}
	if _, _, err := f.lm.Acquire(context.Background(), nil, "gone", awsGrant, "vault:aws/creds/deploy"); !errors.Is(err, ErrDenied) {
		t.Fatalf("dead session: %v", err)
	}
	if f.be.next != 0 {
		t.Fatalf("%d leases minted for refused requests", f.be.next)
	}
}

func TestSessionsAreRevokedIndependently(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("a", time.Hour)
	f.setLive("b", time.Hour)
	ctx := context.Background()
	_, la, _ := f.lm.Acquire(ctx, nil, "a", awsGrant, "vault:aws/creds/deploy")
	_, lb, _ := f.lm.Acquire(ctx, nil, "b", awsGrant, "vault:aws/creds/deploy")
	if la.ID == lb.ID {
		t.Fatal("two sessions share a lease")
	}
	rec, sink := recorderCapture(t)
	if err := f.lm.RevokeSession(ctx, rec, "a"); err != nil {
		t.Fatal(err)
	}
	if got := f.be.revokedIDs(); len(got) != 1 || got[0] != la.ID {
		t.Fatalf("revoked %v, want only %s", got, la.ID)
	}
	if len(f.lm.Active("b")) != 1 {
		t.Fatal("ending a revoked b's lease")
	}
	events, _, _ := sink.Export("sess-1")
	var revokes int
	for _, e := range events {
		if e.Type == trace.TypeCredRevoke && e.Payload["lease_id"] == la.ID && e.Payload["success"] == true {
			revokes++
		}
	}
	if revokes != 1 {
		t.Fatalf("want one cred.revoke for %s in the session chain, got %d", la.ID, revokes)
	}
	if ls := f.stored(t); len(ls) != 1 || ls[0].ID != lb.ID {
		t.Fatalf("store after revoke = %+v", ls)
	}
}

func TestFailedRevocationStaysPendingAndIsRetried(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	ctx := context.Background()
	_, l, _ := f.lm.Acquire(ctx, nil, "s1", awsGrant, "vault:aws/creds/deploy")
	f.be.mu.Lock()
	f.be.failRev = true
	f.be.mu.Unlock()
	if err := f.lm.RevokeSession(ctx, nil, "s1"); err == nil {
		t.Fatal("a failed revocation was reported as success")
	}
	if p := f.lm.PendingByBackend(); p["vault"] != 1 {
		t.Fatalf("pending = %v", p)
	}
	if ls := f.stored(t); len(ls) != 1 || ls[0].ID != l.ID {
		t.Fatalf("pending lease not persisted: %+v", ls)
	}
	f.be.mu.Lock()
	f.be.failRev = false
	f.be.mu.Unlock()
	f.lm.RevokePending(ctx)
	if len(f.lm.Pending()) != 0 || len(f.stored(t)) != 0 {
		t.Fatal("retry did not clear the pending revocation")
	}
}

func TestOrphansFromACrashAreRevokedAtStart(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	ctx := context.Background()
	_, l1, _ := f.lm.Acquire(ctx, nil, "s1", awsGrant, "vault:aws/creds/deploy")
	_, l2, _ := f.lm.Acquire(ctx, nil, "s1", awsGrant, "vault:aws/creds/deploy")
	// "kill -9": a new manager over the same store, as at the next start.
	v, _ := newTestVault(t)
	reg := NewBackendRegistry(v)
	be := &fakeLeaser{}
	reg.Register("vault", KindVault, be)
	next := NewLeaseManager(reg, NewBroker(reg), NewFileLeaseStore(f.path), nil)
	n, err := next.AdoptOrphans()
	if err != nil || n != 2 {
		t.Fatalf("adopted %d, %v", n, err)
	}
	next.RevokePending(ctx)
	got := be.revokedIDs()
	if len(got) != 2 || !(contains(got, l1.ID) && contains(got, l2.ID)) {
		t.Fatalf("revoked %v, want both orphans", got)
	}
	if len(f.stored(t)) != 0 {
		t.Fatal("store not cleared after orphan revocation")
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

type failingStore struct{}

func (failingStore) Load() ([]Lease, error) { return nil, nil }
func (failingStore) Save([]Lease) error     { return errors.New("disk full") }

func TestUnpersistableLeaseIsRevokedAtOnce(t *testing.T) {
	f := newLeaseFixture(t)
	f.lm.store = failingStore{}
	f.setLive("s1", time.Hour)
	_, _, err := f.lm.Acquire(context.Background(), nil, "s1", awsGrant, "vault:aws/creds/deploy")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if len(f.be.revokedIDs()) != 1 || len(f.lm.Active("s1")) != 0 {
		t.Fatal("a lease that could not be recorded was kept")
	}
}

func TestLeaseRacingTeardownIsRevoked(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	f.be.onLease = func() { f.end("s1") } // teardown runs while Vault mints
	if _, _, err := f.lm.Acquire(context.Background(), nil, "s1", awsGrant, "vault:aws/creds/deploy"); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if len(f.be.revokedIDs()) != 1 {
		t.Fatal("a lease minted during teardown survived")
	}
}

// --- lazy AWS path through the creds endpoint -------------------------------

func fetchCreds(t *testing.T, srv *CredServer, sessionID, token string) (int, map[string]string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, CredPath+sessionID, nil)
	req.Header.Set("Authorization", token)
	srv.ServeHTTP(rec, req)
	var doc map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	return rec.Code, doc
}

func TestDynamicAWSIsLeasedOnFirstFetchNotAtCreate(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	srv := NewCredServer(nil)
	reg := f.lm.reg
	in := NewInjector(NewBroker(reg), srv, "http://10.0.0.1:9000", 0, nil)
	in.SetLeases(f.lm)
	si, err := in.InjectSession(context.Background(), nil, "s1", awsGrant)
	if err != nil || len(si.Warnings) != 0 {
		t.Fatalf("%v %v", err, si.Warnings)
	}
	if f.be.next != 0 {
		t.Fatal("a lease was taken at session create")
	}
	for _, kv := range si.Env {
		if strings.Contains(kv, "SEEDED") {
			t.Fatalf("credential in the sandbox env: %s", kv)
		}
	}
	token := leaseEnv(si.Env, "AWS_CONTAINER_CREDENTIALS_TOKEN")
	code, doc := fetchCreds(t, srv, "s1", token)
	if code != 200 || doc["AccessKeyId"] != "AKIA-SEEDED-1" || doc["Token"] != "SEEDED-TOK-1" || doc["Expiration"] == "" {
		t.Fatalf("first fetch: %d %v", code, doc)
	}
	if code, doc := fetchCreds(t, srv, "s1", token); code != 200 || doc["AccessKeyId"] != "AKIA-SEEDED-1" || f.be.next != 1 {
		t.Fatalf("second fetch re-leased instead of serving the cached credential: %v (leases %d)", doc, f.be.next)
	}
	if code, _ := fetchCreds(t, srv, "s1", "wrong-token"); code != http.StatusForbidden {
		t.Fatalf("wrong token: %d", code)
	}
}

func TestNearExpiryFetchReleasesAndRevokesTheOldLease(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	f.be.leaseFor = 30 * time.Minute
	srv := NewCredServer(nil)
	clock := time.Now()
	in := NewInjector(NewBroker(f.lm.reg), srv, "http://10.0.0.1:9000", 0, func() time.Time { return clock })
	in.SetLeases(f.lm)
	si, _ := in.InjectSession(context.Background(), nil, "s1", awsGrant)
	token := leaseEnv(si.Env, "AWS_CONTAINER_CREDENTIALS_TOKEN")
	_, d1 := fetchCreds(t, srv, "s1", token)
	clock = clock.Add(26 * time.Minute) // inside the 5-minute refresh margin
	_, d2 := fetchCreds(t, srv, "s1", token)
	if d1["AccessKeyId"] == d2["AccessKeyId"] {
		t.Fatal("near-expiry credential was not refreshed")
	}
	if got := f.be.revokedIDs(); len(got) != 1 || got[0] != "aws/creds/deploy/lease-1" {
		t.Fatalf("replaced lease not revoked: %v", got)
	}
	if len(f.lm.Active("s1")) != 1 {
		t.Fatalf("active leases = %d, want 1", len(f.lm.Active("s1")))
	}
}

func TestDynamicNonAWSIsNotInjectedAtCreate(t *testing.T) {
	f := newLeaseFixture(t)
	f.setLive("s1", time.Hour)
	in := NewInjector(NewBroker(f.lm.reg), NewCredServer(nil), "http://10.0.0.1:9000", 0, nil)
	in.SetLeases(f.lm)
	si, _ := in.InjectSession(context.Background(), nil, "s1", []policy.Cred{{Name: "vault:aws/creds/db", Provider: "postgres"}})
	if len(si.Env) != 0 || len(si.Warnings) != 0 || f.be.next != 0 {
		t.Fatalf("env=%v warnings=%v leases=%d", si.Env, si.Warnings, f.be.next)
	}
}

func leaseEnv(env []string, key string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}
