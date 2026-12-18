package hcvault

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
)

// localStore stands in for the local vault that holds the backend's own
// credential.
type localStore map[string]string

func (l localStore) read(_ context.Context, ref string) ([]byte, error) {
	v, ok := l[ref]
	if !ok {
		return nil, broker.ErrNotFound
	}
	return []byte(v), nil
}

func appRoleConfig(addr string) Config {
	return Config{
		Name: "vault", Kind: KindVault, Address: addr, InsecureDev: true,
		Auth: AuthConfig{Method: AuthAppRole, RoleID: "role-1", SecretIDRef: "vault/approle-secret-id"},
	}
}

func newBackend(t *testing.T, cfg Config, local localStore) (*Backend, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	b, err := New(cfg, local.read, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b, &logs
}

func appRoleBackend(t *testing.T) (*Backend, *fakeVault, *bytes.Buffer) {
	fv, srv := newFakeVault(t)
	fv.kv2["ci/gitlab"] = map[string]any{"token": "glpat-SEEDED-VALUE", "user": "ci"}
	b, logs := newBackend(t, appRoleConfig(srv.URL), localStore{"vault/approle-secret-id": fv.secretID})
	return b, fv, logs
}

func TestAppRoleLoginAndKV2FieldRead(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	v, meta, err := b.Get(context.Background(), "kv/data/ci/gitlab#token")
	if err != nil {
		t.Fatal(err)
	}
	if string(v) != "glpat-SEEDED-VALUE" {
		t.Fatalf("value = %q", v)
	}
	if !strings.HasPrefix(meta.BackendRequestID, "req-") || meta.Path != "kv/data/ci/gitlab" || meta.Mount != "kv/" || meta.TokenAccessor == "" {
		t.Fatalf("request id not carried for audit correlation: %q", meta.BackendRequestID)
	}
}

func TestKV1AndSingleFieldSecrets(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	fv.kv1["secret/app"] = map[string]any{"password": "pw"}
	v, _, err := b.Get(context.Background(), "secret/app")
	if err != nil || string(v) != "pw" {
		t.Fatalf("single-field KV v1 read without #field: %q %v", v, err)
	}
}

func TestFieldSelectionFailuresAreTyped(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	ctx := context.Background()
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab"); broker.ReasonOf(err) != broker.ReasonFieldMissing || !strings.Contains(err.Error(), "#<field>") {
		t.Fatalf("multi-field secret without #field: %v", err)
	}
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#nope"); broker.ReasonOf(err) != broker.ReasonFieldMissing {
		t.Fatalf("missing field: %v", err)
	}
	_, _, err := b.Get(ctx, "kv/data/absent#x")
	if broker.ReasonOf(err) != broker.ReasonNotFound || !errors.Is(err, broker.ErrNotFound) {
		t.Fatalf("absent secret: %v", err)
	}
}

func TestRootTokenIsRefused(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	fv.rootLogin = true
	_, _, err := b.Get(context.Background(), "kv/data/ci/gitlab#token")
	if broker.ReasonOf(err) != broker.ReasonAuthFailed || !strings.Contains(err.Error(), "root token") {
		t.Fatalf("root token was accepted or not explained: %v", err)
	}
	steps := b.Test(context.Background())
	if last := steps[len(steps)-1]; last.OK || !strings.Contains(last.Detail, "root") {
		t.Fatalf("backend test did not refuse a root token: %+v", steps)
	}
}

func TestJWTAndKubernetesLogin(t *testing.T) {
	for _, method := range []string{AuthJWT, AuthKubernetes} {
		t.Run(method, func(t *testing.T) {
			fv, srv := newFakeVault(t)
			fv.kv2["x"] = map[string]any{"v": "ok"}
			tokenFile := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokenFile, []byte(fv.jwt+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Name: "vault", Kind: KindVault, Address: srv.URL, InsecureDev: true,
				Auth: AuthConfig{Method: method, Role: "opslify", TokenPath: tokenFile}}
			b, _ := newBackend(t, cfg, localStore{})
			if v, _, err := b.Get(context.Background(), "kv/data/x"); err != nil || string(v) != "ok" {
				t.Fatalf("%q %v", v, err)
			}
		})
	}
}

func TestStaticTokenNeedsExplicitOptIn(t *testing.T) {
	cfg := Config{Name: "vault", Kind: KindVault, Address: "https://vault.example:8200",
		Auth: AuthConfig{Method: AuthToken, TokenRef: "vault/token"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allow_static_token") {
		t.Fatalf("static token accepted without opt-in: %v", err)
	}
	cfg.AllowStaticToken = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokedTokenTriggersOneReloginAndRetry(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	ctx := context.Background()
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil {
		t.Fatal(err)
	}
	fv.revokeAll() // out-of-band revocation
	if v, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil || string(v) != "glpat-SEEDED-VALUE" {
		t.Fatalf("did not recover from a revoked token: %q %v", v, err)
	}
	if logins, _ := fv.count(); logins != 2 {
		t.Fatalf("logins = %d, want 2", logins)
	}
	// Revoked again, and now the credential is bad too: fail closed, auth_failed.
	fv.revokeAll()
	fv.mu.Lock()
	fv.secretID = "rotated-away"
	fv.mu.Unlock()
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); broker.ReasonOf(err) != broker.ReasonAuthFailed {
		t.Fatalf("err = %v, want auth_failed", err)
	}
}

func TestForbiddenPathDoesNotStormLogins(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	fv.forbidden["kv/data/other"] = true
	fv.kv2["other"] = map[string]any{"v": "x"}
	for range 5 {
		if _, _, err := b.Get(context.Background(), "kv/data/other"); broker.ReasonOf(err) != broker.ReasonPermissionDenied {
			t.Fatalf("err = %v, want permission_denied", err)
		}
	}
	if logins, _ := fv.count(); logins != 1 {
		t.Fatalf("a forbidden path caused %d logins, want 1", logins)
	}
}

func TestConcurrentResolvesLogInOnce(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := b.Get(context.Background(), "kv/data/ci/gitlab#token"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if logins, _ := fv.count(); logins != 1 {
		t.Fatalf("20 concurrent resolves produced %d logins, want 1 (single-flight)", logins)
	}
}

func TestSealedThenUnsealedWithoutRestart(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	ctx := context.Background()
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil {
		t.Fatal(err)
	}
	fv.mu.Lock()
	fv.sealed = true
	fv.mu.Unlock()
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); broker.ReasonOf(err) != broker.ReasonSealed {
		t.Fatalf("sealed: err = %v", err)
	}
	if h := b.Health(ctx); h.Status != broker.HealthSealed {
		t.Fatalf("health = %+v", h)
	}
	fv.mu.Lock()
	fv.sealed = false
	fv.mu.Unlock()
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil {
		t.Fatalf("after unseal: %v", err)
	}
}

func TestUnreachableIsTyped(t *testing.T) {
	cfg := appRoleConfig("http://127.0.0.1:1")
	b, _ := newBackend(t, cfg, localStore{"vault/approle-secret-id": "x"})
	if _, _, err := b.Get(context.Background(), "kv/data/x#y"); broker.ReasonOf(err) != broker.ReasonUnreachable {
		t.Fatalf("err = %v, want unreachable", err)
	}
	if h := b.Health(context.Background()); h.Status != broker.HealthUnreachable {
		t.Fatalf("health = %+v", h)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	fv.redirect = true
	if _, _, err := b.Get(context.Background(), "kv/data/ci/gitlab#token"); broker.ReasonOf(err) != broker.ReasonStandby {
		t.Fatalf("err = %v, want standby (redirect refused, token not re-sent)", err)
	}
}

func TestWrappedSecretIDIsUnwrappedOnceAndReusedForRelogin(t *testing.T) {
	fv, srv := newFakeVault(t)
	fv.kv2["x"] = map[string]any{"v": "ok"}
	fv.wrapped["hvs.WRAP-SEEDED"] = fv.secretID
	cfg := appRoleConfig(srv.URL)
	cfg.Auth.SecretIDWrapped = true
	b, _ := newBackend(t, cfg, localStore{"vault/approle-secret-id": "hvs.WRAP-SEEDED"})
	ctx := context.Background()
	if _, _, err := b.Get(ctx, "kv/data/x"); err != nil {
		t.Fatal(err)
	}
	fv.revokeAll()
	if _, _, err := b.Get(ctx, "kv/data/x"); err != nil {
		t.Fatalf("re-login after unwrap: %v", err)
	}
	fv.mu.Lock()
	unwraps := fv.unwraps
	fv.mu.Unlock()
	if unwraps != 1 {
		t.Fatalf("unwraps = %d, want 1", unwraps)
	}
}

func TestRenewalRenewsRenewableTokensAndReloginsOthers(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	ctx := context.Background()
	if _, err := b.token(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if logins, renewals := fv.count(); logins != 1 || renewals != 1 {
		t.Fatalf("renewable: logins=%d renewals=%d, want 1/1", logins, renewals)
	}
	fv.mu.Lock()
	fv.renewable = false
	fv.mu.Unlock()
	b.mu.Lock()
	b.tok = tokenState{}
	b.mu.Unlock()
	if _, err := b.token(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if logins, _ := fv.count(); logins != 3 {
		t.Fatalf("non-renewable token should be replaced by a fresh login: logins=%d", logins)
	}
}

func TestBackgroundLoopLogsInAndStops(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	b.Start()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if logins, _ := fv.count(); logins == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background loop never logged in")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h := b.Health(context.Background()); h.Status != broker.HealthOK || h.TokenExpiresAt.IsZero() {
		t.Fatalf("health = %+v", h)
	}
	b.Close()
	if h := b.Health(context.Background()); h.Status == broker.HealthOK {
		t.Fatalf("token survived Close: %+v", h)
	}
}

func TestNamespaceHeaderIsSent(t *testing.T) {
	fv, srv := newFakeVault(t)
	fv.kv2["x"] = map[string]any{"v": "ok"}
	cfg := appRoleConfig(srv.URL)
	cfg.Namespace = "team-a"
	b, _ := newBackend(t, cfg, localStore{"vault/approle-secret-id": fv.secretID})
	if _, _, err := b.Get(context.Background(), "kv/data/x"); err != nil {
		t.Fatal(err)
	}
	if len(fv.namespaces) == 0 || fv.namespaces[0] != "team-a" {
		t.Fatalf("namespace header not sent: %v", fv.namespaces)
	}
}

func TestBackendIsReadOnly(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	if err := b.Put(context.Background(), "kv/data/x", []byte("v"), broker.PutMeta{}, false); !errors.Is(err, broker.ErrUnsupported) {
		t.Fatalf("Put: %v", err)
	}
	if err := b.Delete(context.Background(), "kv/data/x"); !errors.Is(err, broker.ErrUnsupported) {
		t.Fatalf("Delete: %v", err)
	}
}

// No token, secret-id, JWT or value may appear in logs, errors, health, test
// output or the description — asserted by grepping for the seeded markers.
func TestNoCredentialMaterialLeaks(t *testing.T) {
	b, fv, logs := appRoleBackend(t)
	ctx := context.Background()
	var out strings.Builder
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil {
		t.Fatal(err)
	}
	fv.forbidden["kv/data/ci/gitlab"] = true
	_, _, err := b.Get(ctx, "kv/data/ci/gitlab#token")
	out.WriteString(err.Error())
	fv.revokeAll()
	fv.mu.Lock()
	fv.secretID = "changed"
	fv.mu.Unlock()
	_, _, err = b.Get(ctx, "kv/data/ci/gitlab#token")
	out.WriteString(err.Error())
	for _, s := range b.Test(ctx) {
		out.WriteString(s.Detail)
	}
	h := b.Health(ctx)
	out.WriteString(h.Detail)
	d := b.Describe()
	out.WriteString(d.Address + d.AuthMethod + d.Namespace)
	out.Write(logs.Bytes())
	for _, marker := range []string{"SEEDED-TOKEN", "SEEDED-SECRET-ID", "SEEDED-JWT", "SEEDED-VALUE"} {
		if strings.Contains(out.String(), marker) {
			t.Fatalf("%s leaked:\n%s", marker, out.String())
		}
	}
}
