package hcvault

// F9.6 — the live suite: the real client against a real Vault or OpenBao dev
// server, configured by scripts/vault-ci/setup.sh. Skipped unless
// OPSLIFY_VAULT_ADDR is set, so `go test ./...` on a laptop stays offline.
//
// The daemon under test logs in with AppRole only. The checks on Vault's side
// (lease lists, token revocation) use the setup's `observer` token, which is
// not root.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
	"github.com/opslify-com/opslifyd/internal/vaultaudit"
)

type liveEnv struct {
	addr, kind, roleID, secretID, observer, auditLog string
	aws                                              bool
}

func live(t *testing.T) liveEnv {
	t.Helper()
	e := liveEnv{
		addr:     os.Getenv("OPSLIFY_VAULT_ADDR"),
		kind:     os.Getenv("OPSLIFY_VAULT_KIND"),
		roleID:   os.Getenv("OPSLIFY_VAULT_ROLE_ID"),
		secretID: os.Getenv("OPSLIFY_VAULT_SECRET_ID"),
		observer: os.Getenv("OPSLIFY_VAULT_OBSERVER_TOKEN"),
		auditLog: os.Getenv("OPSLIFY_VAULT_AUDIT_LOG"),
		aws:      os.Getenv("OPSLIFY_VAULT_AWS") == "1",
	}
	if e.addr == "" {
		t.Skip("live Vault suite: set OPSLIFY_VAULT_ADDR (see scripts/vault-ci/setup.sh)")
	}
	if e.roleID == "" || e.secretID == "" || e.observer == "" {
		t.Fatal("OPSLIFY_VAULT_ADDR is set but the AppRole or observer variables are not; run scripts/vault-ci/setup.sh")
	}
	if e.kind == "" {
		e.kind = KindVault
	}
	return e
}

// backend logs in with AppRole and the given secret-id.
func (e liveEnv) backend(t *testing.T, secretID string) *Backend {
	t.Helper()
	b, _ := newBackend(t, Config{
		Name: "vault", Kind: e.kind, Address: e.addr, InsecureDev: true,
		Auth: AuthConfig{Method: AuthAppRole, RoleID: e.roleID, SecretIDRef: "vault/approle-secret-id"},
	}, localStore{"vault/approle-secret-id": secretID})
	return b
}

// obs calls Vault with the observer token. A non-2xx status is returned, not
// fatal, so callers can assert on it.
func (e liveEnv) obs(t *testing.T, method, path string, body any) (map[string]any, int) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequest(method, e.addr+"/v1/"+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", e.observer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("observer %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out, resp.StatusCode
}

// liveLeases lists the lease ids Vault holds under prefix (e.g.
// "database/creds/ci-ro/").
func (e liveEnv) liveLeases(t *testing.T, prefix string) []string {
	t.Helper()
	out, code := e.obs(t, "LIST", "sys/leases/lookup/"+prefix, nil)
	if code == http.StatusNotFound {
		return nil
	}
	if code != http.StatusOK {
		t.Fatalf("list leases under %s: HTTP %d %v", prefix, code, out)
	}
	data, _ := out["data"].(map[string]any)
	var ids []string
	for _, k := range stringList(data["keys"]) {
		if !strings.HasSuffix(k, "/") {
			ids = append(ids, prefix+k)
		}
	}
	return ids
}

func (e liveEnv) revokeAll(t *testing.T, prefix string) {
	t.Helper()
	for _, id := range e.liveLeases(t, prefix) {
		e.obs(t, http.MethodPut, "sys/leases/revoke", map[string]string{"lease_id": id})
	}
}

// liveSessionTTL is every live session's lifetime. 20 minutes because an STS
// federation token (the aws role) cannot be shorter than 15.
const liveSessionTTL = 20 * time.Minute

// stack is the registry, broker and lease manager a daemon builds.
type stack struct {
	reg *broker.BackendRegistry
	brk *broker.Broker
	lm  *broker.LeaseManager

	mu   sync.Mutex
	live map[string]bool
}

func newStack(t *testing.T, b *Backend, leaseStore string) *stack {
	t.Helper()
	v, err := broker.OpenVault(filepath.Join(t.TempDir(), "vault.db"), broker.StaticKeySource(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	reg := broker.NewBackendRegistry(v)
	if err := reg.Register("vault", broker.KindVault, b); err != nil {
		t.Fatal(err)
	}
	brk := broker.NewBroker(reg)
	brk.SetAccessorKey(broker.DeriveAccessorKey([]byte("live-suite-identity-seed")))
	s := &stack{reg: reg, brk: brk, live: map[string]bool{}}
	if leaseStore == "" {
		leaseStore = filepath.Join(t.TempDir(), "leases.json")
	}
	s.lm = broker.NewLeaseManager(reg, brk, broker.NewFileLeaseStore(leaseStore), nil)
	s.lm.SetSessionTTL(func(id string) (time.Duration, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return liveSessionTTL, s.live[id]
	})
	return s
}

func (s *stack) open(id string) {
	s.mu.Lock()
	s.live[id] = true
	s.mu.Unlock()
}

func (s *stack) end(id string) {
	s.mu.Lock()
	delete(s.live, id)
	s.mu.Unlock()
}

func grantsFor(refs ...string) []policy.Cred {
	var g []policy.Cred
	for _, r := range refs {
		g = append(g, policy.Cred{Name: r})
	}
	return g
}

// --- reads and errors ----------------------------------------------------------

func TestLiveKVReadWithAppRole(t *testing.T) {
	e := live(t)
	b := e.backend(t, e.secretID)
	v, meta, err := b.Get(context.Background(), "kv/data/ci/gitlab#token")
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Zeroize(v)
	if string(v) != "glpat-CI-FIXTURE-NOT-REAL" {
		t.Fatalf("value = %q", v)
	}
	if meta.BackendRequestID == "" || meta.Mount != "kv/" || meta.TokenAccessor == "" {
		t.Fatalf("correlation fields missing: %+v", meta)
	}
	if h := b.Health(context.Background()); h.Status != broker.HealthOK {
		t.Fatalf("health = %+v", h)
	}
}

// Each failure is distinct and fail-closed: a path outside the daemon's
// policy, a path that does not exist, and an address nothing listens on.
func TestLiveFailuresAreDistinct(t *testing.T) {
	e := live(t)
	b := e.backend(t, e.secretID)
	ctx := context.Background()
	cases := []struct{ ref, want string }{
		{"kv/data/other/forbidden#v", broker.ReasonPermissionDenied},
		{"kv/data/ci/does-not-exist#v", broker.ReasonNotFound},
		{"kv/data/ci/gitlab#no-such-field", broker.ReasonFieldMissing},
	}
	for _, c := range cases {
		v, _, err := b.Get(ctx, c.ref)
		if err == nil || v != nil {
			t.Fatalf("%s: read succeeded", c.ref)
		}
		if got := broker.ReasonOf(err); got != c.want {
			t.Errorf("%s: reason %q, want %q (%v)", c.ref, got, c.want, err)
		}
	}
	dead, _ := newBackend(t, Config{
		Name: "vault", Kind: e.kind, Address: "http://127.0.0.1:1", InsecureDev: true, Timeout: "2s",
		Auth: AuthConfig{Method: AuthAppRole, RoleID: e.roleID, SecretIDRef: "vault/approle-secret-id"},
	}, localStore{"vault/approle-secret-id": e.secretID})
	if _, _, err := dead.Get(ctx, "kv/data/ci/gitlab#token"); broker.ReasonOf(err) != broker.ReasonUnreachable {
		t.Errorf("unreachable: reason %q (%v)", broker.ReasonOf(err), err)
	}
}

// A revoked identity (token revoked AND secret-id destroyed) fails closed with
// auth_failed; with only the token revoked the backend logs in again.
func TestLiveRevokedIdentityFailsClosed(t *testing.T) {
	e := live(t)
	out, code := e.obs(t, http.MethodPut, "auth/approle/role/opslifyd/secret-id", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("mint secret-id: HTTP %d %v", code, out)
	}
	data := out["data"].(map[string]any)
	sid, sidAcc := data["secret_id"].(string), data["secret_id_accessor"].(string)

	b := e.backend(t, sid)
	ctx := context.Background()
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil {
		t.Fatal(err)
	}
	st, _ := b.tokenState(ctx)
	if _, code := e.obs(t, http.MethodPut, "auth/token/revoke-accessor", map[string]string{"accessor": st.accessor}); code/100 != 2 {
		t.Fatalf("revoke token: HTTP %d", code)
	}
	if v, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil {
		t.Fatalf("token revoked, secret-id still valid: the backend should log in again: %v", err)
	} else {
		broker.Zeroize(v)
	}

	st, _ = b.tokenState(ctx)
	e.obs(t, http.MethodPut, "auth/token/revoke-accessor", map[string]string{"accessor": st.accessor})
	if _, code := e.obs(t, http.MethodPut, "auth/approle/role/opslifyd/secret-id-accessor/destroy", map[string]string{"secret_id_accessor": sidAcc}); code/100 != 2 {
		t.Fatalf("destroy secret-id: HTTP %d", code)
	}
	v, _, err := b.Get(ctx, "kv/data/ci/gitlab#token")
	if err == nil || v != nil {
		t.Fatal("a revoked identity still read a secret")
	}
	if r := broker.ReasonOf(err); r != broker.ReasonAuthFailed {
		t.Fatalf("reason %q, want %q (%v)", r, broker.ReasonAuthFailed, err)
	}
}

// --- leases ---------------------------------------------------------------------

func leaseRoundTrip(t *testing.T, e liveEnv, ref, prefix string) {
	t.Helper()
	s := newStack(t, e.backend(t, e.secretID), "")
	sink := trace.NewMemSink(nil)
	sid := "live-" + strings.ReplaceAll(prefix, "/", "-") + fmt.Sprint(time.Now().UnixNano())
	rec := trace.NewRecorder(sink, sid, nil, nil)
	s.open(sid)
	ctx := context.Background()
	v, l, err := s.lm.Acquire(ctx, rec, sid, grantsFor(ref), ref)
	if err != nil {
		t.Fatal(err)
	}
	broker.Zeroize(v)
	if !contains(e.liveLeases(t, prefix), l.ID) {
		t.Fatalf("lease %s not live in Vault after Acquire", l.ID)
	}
	if l.TTL() <= 0 || l.TTL() > liveSessionTTL+time.Minute {
		t.Fatalf("lease ttl %s exceeds the session cap", l.TTL())
	}
	s.end(sid)
	if err := s.lm.RevokeSession(ctx, rec, sid); err != nil {
		t.Fatal(err)
	}
	if contains(e.liveLeases(t, prefix), l.ID) {
		t.Fatalf("lease %s still live after the session ended", l.ID)
	}
	events, _, _ := sink.Export(sid)
	var resolved, revoked bool
	for _, ev := range events {
		switch ev.Type {
		case trace.TypeCredResolve:
			resolved = ev.Payload["lease_id"] == l.ID && ev.Payload["backend_request_id"] != nil
		case trace.TypeCredRevoke:
			revoked = ev.Payload["lease_id"] == l.ID && ev.Payload["success"] == true
		}
	}
	if !resolved || !revoked {
		t.Fatalf("trace lacks the lease's resolve (%v) or revoke (%v): %v", resolved, revoked, events)
	}
}

func TestLiveDatabaseLeaseRevokedAtSessionEnd(t *testing.T) {
	e := live(t)
	leaseRoundTrip(t, e, "vault:database/creds/ci-ro", "database/creds/ci-ro/")
}

func TestLiveAWSLeaseRevokedAtSessionEnd(t *testing.T) {
	e := live(t)
	if !e.aws {
		t.Skip("aws engine not configured on this server (OPSLIFY_VAULT_AWS != 1)")
	}
	leaseRoundTrip(t, e, "vault:aws/creds/ci", "aws/creds/ci/")
}

// --- ssh CA -----------------------------------------------------------------------

func testAuthorizedKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for _, s := range [][]byte{[]byte("ssh-ed25519"), pub} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		b.Write(n[:])
		b.Write(s)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(b.Bytes()) + " live-test"
}

func TestLiveSSHCASignsSessionKey(t *testing.T) {
	e := live(t)
	b := e.backend(t, e.secretID)
	ctx := broker.WithSessionID(context.Background(), "live-ssh")
	cert, meta, err := b.SignSSHKey(ctx, "ssh/sign/ci", testAuthorizedKey(t), []string{"deploy"}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cert, "ssh-ed25519-cert-v01@openssh.com ") || !strings.HasPrefix(meta.Scope, "serial:") {
		t.Fatalf("cert %q meta %+v", cert, meta)
	}
	if _, err := exec.LookPath("ssh-keygen"); err == nil {
		f := filepath.Join(t.TempDir(), "id-cert.pub")
		if err := os.WriteFile(f, []byte(cert+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("ssh-keygen", "-L", "-f", f).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen -L: %v\n%s", err, out)
		}
		s := string(out)
		if !strings.Contains(s, "user certificate") || !strings.Contains(s, "deploy") || strings.Contains(s, "ops\n") {
			t.Fatalf("certificate does not name exactly the requested principal:\n%s", s)
		}
	}
	// A principal the role does not allow is refused by Vault.
	if _, _, err := b.SignSSHKey(ctx, "ssh/sign/ci", testAuthorizedKey(t), []string{"root"}, 5*time.Minute); err == nil {
		t.Fatal("Vault signed a certificate for a principal outside the role")
	}
}

// --- audit correlation (F9.5) ------------------------------------------------------

func TestLiveAuditCorrelation(t *testing.T) {
	e := live(t)
	if e.auditLog == "" {
		t.Skip("OPSLIFY_VAULT_AUDIT_LOG not set")
	}
	s := newStack(t, e.backend(t, e.secretID), "")
	sid := fmt.Sprintf("live-audit-%d", time.Now().UnixNano())
	sink := trace.NewMemSink(nil)
	rec := trace.NewRecorder(sink, sid, nil, nil)
	s.open(sid)
	ctx := context.Background()
	refs := []string{"vault:kv/data/ci/gitlab#token", "vault:kv/data/ci/api#key"}
	for _, r := range refs {
		v, _, err := s.brk.Resolve(ctx, rec, grantsFor(refs...), r)
		if err != nil {
			t.Fatal(err)
		}
		broker.Zeroize(v)
	}
	lref := "vault:database/creds/ci-ro"
	v, _, err := s.lm.Acquire(ctx, rec, sid, grantsFor(lref), lref)
	if err != nil {
		t.Fatal(err)
	}
	broker.Zeroize(v)
	s.end(sid)
	_ = s.lm.RevokeSession(ctx, rec, sid)

	events, _, _ := sink.Export(sid)
	reads := vaultaudit.Reads(events)
	if len(reads) != 3 {
		t.Fatalf("found %d vault reads in the trace, want 3", len(reads))
	}
	f, err := os.Open(e.auditLog)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer f.Close()
	log, err := vaultaudit.Parse(f, vaultaudit.Want(reads))
	if err != nil {
		t.Fatal(err)
	}
	rep := vaultaudit.Correlate(sid, reads, log)
	if !rep.OK() {
		for _, r := range rep.Results {
			if !r.OK {
				t.Errorf("seq %d %s: %s (%s)", r.Seq, r.Ref, r.Problem, r.Detail)
			}
		}
		t.Fatalf("matched %d/%d", rep.Matched(), len(reads))
	}
	raw, _ := os.ReadFile(e.auditLog)
	for _, secret := range []string{e.secretID, "glpat-CI-FIXTURE-NOT-REAL"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("Vault's audit log holds %q in clear; it should be HMAC'd", secret)
		}
	}
}

// --- lease leak: kill -9 and restart -----------------------------------------------

const leakPrefix = "database/creds/ci-leak/"

// TestLiveLeaseLeakChild is the "daemon" the leak test kills. It runs only when
// the parent sets OPSLIFY_LEASE_CHILD_STORE. Each life does what opslifyd does
// at start (adopt and revoke what the last life left), then leases and ends
// sessions until it is killed.
func TestLiveLeaseLeakChild(t *testing.T) {
	store := os.Getenv("OPSLIFY_LEASE_CHILD_STORE")
	if store == "" {
		t.Skip("helper for TestLiveLeaseLeakCrashRestart")
	}
	e := live(t)
	s := newStack(t, e.backend(t, e.secretID), store)
	ctx := context.Background()
	if _, err := s.lm.AdoptOrphans(); err != nil {
		t.Fatal(err)
	}
	s.lm.RevokePending(ctx)
	fmt.Println("READY")
	ref := "vault:" + strings.TrimSuffix(leakPrefix, "/")
	var open []string
	for i := 0; ; i++ {
		sid := fmt.Sprintf("leak-%d-%d", os.Getpid(), i)
		rec := trace.NewRecorder(trace.NewMemSink(nil), sid, nil, nil)
		s.open(sid)
		v, l, err := s.lm.Acquire(ctx, rec, sid, grantsFor(ref), ref)
		if err != nil {
			fmt.Println("ERR", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		broker.Zeroize(v)
		fmt.Println("LEASED", l.ID)
		open = append(open, sid)
		if len(open) > 3 || i%2 == 0 {
			end := open[0]
			open = open[1:]
			s.end(end)
			_ = s.lm.RevokeSession(ctx, rec, end)
		}
	}
}

func TestLiveLeaseLeakCrashRestart(t *testing.T) {
	e := live(t)
	cycles := 20
	if v := os.Getenv("OPSLIFY_VAULT_LEAK_CYCLES"); v != "" {
		fmt.Sscan(v, &cycles)
	}
	e.revokeAll(t, leakPrefix)
	store := filepath.Join(t.TempDir(), "leases.json")
	known := map[string]bool{} // every lease id the daemon persisted
	var killedAt []time.Duration

	for c := range cycles {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestLiveLeaseLeakChild$", "-test.count=1")
		cmd.Env = append(os.Environ(), "OPSLIFY_LEASE_CHILD_STORE="+store)
		stdout, _ := cmd.StdoutPipe()
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		lines := make(chan string, 1024)
		go func() {
			buf := make([]byte, 0, 4096)
			tmp := make([]byte, 4096)
			for {
				n, err := stdout.Read(tmp)
				buf = append(buf, tmp[:n]...)
				for {
					i := bytes.IndexByte(buf, '\n')
					if i < 0 {
						break
					}
					lines <- string(buf[:i])
					buf = buf[i+1:]
				}
				if err != nil {
					close(lines)
					return
				}
			}
		}()
		// Kill at a random point: sometimes during startup recovery, mostly
		// while leasing and revoking.
		delay := time.Duration(randInt(1500)) * time.Millisecond
		killedAt = append(killedAt, delay)
		timer := time.After(delay)
	wait:
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					break wait
				}
				if id, found := strings.CutPrefix(l, "LEASED "); found {
					known[id] = true
				}
			case <-timer:
				break wait
			}
		}
		_ = cmd.Process.Kill() // SIGKILL: no teardown runs
		_ = cmd.Wait()
		for l := range lines {
			if id, found := strings.CutPrefix(l, "LEASED "); found {
				known[id] = true
			}
		}
		// Whatever the dead daemon had persisted, it knew about.
		if raw, err := os.ReadFile(store); err == nil {
			var ls []broker.Lease
			if json.Unmarshal(raw, &ls) == nil {
				for _, l := range ls {
					known[l.ID] = true
				}
			} else if len(bytes.TrimSpace(raw)) > 0 {
				t.Fatalf("cycle %d: the lease store is not valid JSON after a kill: %q", c, raw)
			}
		}
		if testing.Verbose() && stderr.Len() > 0 && !strings.Contains(stderr.String(), "PASS") {
			t.Logf("cycle %d child stderr: %s", c, stderr.String())
		}
	}

	// The last restart: the same recovery opslifyd runs at start.
	s := newStack(t, e.backend(t, e.secretID), store)
	if _, err := s.lm.AdoptOrphans(); err != nil {
		t.Fatal(err)
	}
	s.lm.RevokePending(context.Background())
	if p := s.lm.Pending(); len(p) != 0 {
		t.Fatalf("%d revocations still pending after recovery: %+v", len(p), p)
	}

	var leaked, inFlight []string
	for _, id := range e.liveLeases(t, leakPrefix) {
		if known[id] {
			leaked = append(leaked, id)
		} else {
			inFlight = append(inFlight, id)
		}
	}
	t.Logf("%d cycles, kill points %v; %d leases issued and persisted, %d live after recovery, %d minted while the kill landed mid-request",
		cycles, killedAt, len(known), len(leaked), len(inFlight))
	if len(known) == 0 {
		t.Fatal("no lease was ever issued: the test did not exercise anything")
	}
	if len(leaked) > 0 {
		t.Errorf("LEASE LEAK: %d leases the daemon had recorded are still live after restart: %v", len(leaked), leaked)
	}
	// A lease Vault minted for a request whose response never reached the
	// daemon was never known to it. It cannot be revoked by id; it is bounded
	// by the role's TTL. Strict mode treats it as a failure too.
	for _, id := range inFlight {
		out, _ := e.obs(t, http.MethodPut, "sys/leases/lookup", map[string]string{"lease_id": id})
		data, _ := out["data"].(map[string]any)
		if ttl := intOf(data["ttl"]); ttl <= 0 || ttl > int64((10*time.Minute).Seconds()) {
			t.Errorf("in-flight lease %s has ttl %ds, beyond the role's max", id, ttl)
		}
		e.obs(t, http.MethodPut, "sys/leases/revoke", map[string]string{"lease_id": id})
	}
	if len(inFlight) > 0 && os.Getenv("OPSLIFY_VAULT_LEAK_STRICT") == "1" {
		t.Errorf("strict: %d leases minted during an in-flight request at kill time", len(inFlight))
	}
}

func randInt(n int) int {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
