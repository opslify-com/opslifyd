package backends

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/hcvault"
)

const seededSecretID = "SEEDED-APPROLE-SECRET-ID-c41d"

// miniVault answers health, AppRole login and lookup-self. root makes logins
// mint a root token.
func miniVault(t *testing.T, root bool) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/sys/health":
			w.Write([]byte(`{}`))
		case "/v1/auth/approle/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["secret_id"] != seededSecretID {
				w.WriteHeader(400)
				w.Write([]byte(`{"errors":["invalid secret id"]}`))
				return
			}
			w.Write([]byte(`{"auth":{"client_token":"hvs.SEEDED-TOKEN","lease_duration":3600,"renewable":true}}`))
		case "/v1/auth/token/lookup-self":
			pol := `["default"]`
			if root {
				pol = `["root"]`
			}
			w.Write([]byte(`{"data":{"policies":` + pol + `,"ttl":3600,"renewable":true}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func readLocal(_ context.Context, ref string) ([]byte, error) {
	if ref == "vault/approle-secret-id" {
		return []byte(seededSecretID), nil
	}
	return nil, broker.ErrNotFound
}

func cfgFor(addr string) hcvault.Config {
	return hcvault.Config{Name: "vault", Kind: hcvault.KindVault, Address: addr, InsecureDev: true,
		Auth: hcvault.AuthConfig{Method: hcvault.AuthAppRole, RoleID: "role-1", SecretIDRef: "vault/approle-secret-id"}}
}

func newService(t *testing.T) (*Service, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backends.yaml")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	v, err := broker.OpenVault(filepath.Join(t.TempDir(), "vault.db"), broker.StaticKeySource(key))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewService(path, broker.NewBackendRegistry(v), readLocal, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, path
}

func TestMissingAndEmptyFilesMeanNoBackends(t *testing.T) {
	dir := t.TempDir()
	if cfgs, err := Load(filepath.Join(dir, "absent.yaml")); err != nil || len(cfgs) != 0 {
		t.Fatalf("missing: %v %v", cfgs, err)
	}
	empty := filepath.Join(dir, "empty.yaml")
	os.WriteFile(empty, nil, 0o644)
	if cfgs, err := Load(empty); err != nil || len(cfgs) != 0 {
		t.Fatalf("empty: %v %v", cfgs, err)
	}
}

func TestLoadRefusesAGroupWritableFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "backends.yaml")
	os.WriteFile(p, []byte("backends: []\n"), 0o644)
	os.Chmod(p, 0o664)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "writable by group") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadRejectsUnknownKeysDuplicatesAndBadConfig(t *testing.T) {
	cases := map[string]string{
		"unknown key": "backends:\n  - name: vault\n    kind: vault\n    address: https://v:8200\n    token: hvs.x\n    auth: {method: kubernetes, role: r}\n",
		"duplicate":   "backends:\n  - {name: v, kind: vault, address: 'https://v:8200', auth: {method: kubernetes, role: r}}\n  - {name: v, kind: vault, address: 'https://v:8200', auth: {method: kubernetes, role: r}}\n",
		"plain http":  "backends:\n  - {name: v, kind: vault, address: 'http://vault.example:8200', auth: {method: kubernetes, role: r}}\n",
		"local name":  "backends:\n  - {name: local, kind: vault, address: 'https://v:8200', auth: {method: kubernetes, role: r}}\n",
		"remote ref":  "backends:\n  - {name: v, kind: vault, address: 'https://v:8200', auth: {method: approle, role_id: x, secret_id_ref: 'other:x'}}\n",
	}
	for name, body := range cases {
		p := filepath.Join(t.TempDir(), "backends.yaml")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSaveLoadRoundTripHoldsNoSecret(t *testing.T) {
	p := filepath.Join(t.TempDir(), "etc", "backends.yaml")
	c := cfgFor("https://vault.example:8200")
	c.InsecureDev = false
	if err := Save(p, []hcvault.Config{c}); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || len(got) != 1 || got[0].Auth.SecretIDRef != "vault/approle-secret-id" {
		t.Fatalf("%+v %v", got, err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), seededSecretID) {
		t.Fatal("backends.yaml contains the secret-id value")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
}

func TestAddTestsThenRegistersAndSaves(t *testing.T) {
	s, path := newService(t)
	srv := miniVault(t, false)
	v, steps, err := s.Add(context.Background(), cfgFor(srv.URL))
	if err != nil {
		t.Fatalf("%v %+v", err, steps)
	}
	if v.Name != "vault" || v.AuthMethod != hcvault.AuthAppRole {
		t.Fatalf("view = %+v", v)
	}
	if got, _ := Load(path); len(got) != 1 {
		t.Fatalf("not saved: %+v", got)
	}
	views, err := s.List(context.Background())
	if err != nil || len(views) != 2 || views[0].Name != "local" || views[1].Health == nil || views[1].Health.Status != broker.HealthOK {
		t.Fatalf("list = %+v %v", views, err)
	}
	// Nothing in the listing or the test output may carry the credential.
	blob, _ := json.Marshal(struct {
		V any
		S any
	}{views, steps})
	for _, m := range []string{seededSecretID, "SEEDED-TOKEN"} {
		if strings.Contains(string(blob), m) {
			t.Fatalf("%s leaked into backend ls/test output: %s", m, blob)
		}
	}
	if _, _, err := s.Add(context.Background(), cfgFor(srv.URL)); !errors.Is(err, broker.ErrExists) {
		t.Fatalf("duplicate add: %v", err)
	}
}

func TestAddRefusesARootTokenAndSavesNothing(t *testing.T) {
	s, path := newService(t)
	srv := miniVault(t, true)
	_, steps, err := s.Add(context.Background(), cfgFor(srv.URL))
	if !errors.Is(err, ErrTestFailed) || !strings.Contains(err.Error(), "root") {
		t.Fatalf("err = %v steps=%+v", err, steps)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("a backend that failed its test was saved")
	}
	if _, ok := s.reg.External("vault"); ok {
		t.Fatal("a backend that failed its test was registered")
	}
}

func TestRemoveRefusesWhileReferencedUnlessForced(t *testing.T) {
	s, path := newService(t)
	srv := miniVault(t, false)
	if _, _, err := s.Add(context.Background(), cfgFor(srv.URL)); err != nil {
		t.Fatal(err)
	}
	s.SetConsumers(broker.NewConsumerIndex(broker.ConsumerSourceFunc(func() (map[string][]broker.Consumer, error) {
		return map[string][]broker.Consumer{"vault:kv/data/ci#token": {{Kind: broker.ConsumerPolicyGrant, Name: "gitlab"}}}, nil
	})))
	if _, err := s.Remove(context.Background(), "vault", false); !errors.Is(err, broker.ErrInUse) || !strings.Contains(err.Error(), "vault:kv/data/ci#token") {
		t.Fatalf("err = %v", err)
	}
	if _, err := s.Remove(context.Background(), "local", true); err == nil {
		t.Fatal("removed the local vault")
	}
	refs, err := s.Remove(context.Background(), "vault", true)
	if err != nil || len(refs) != 1 {
		t.Fatalf("forced remove: %v %v", refs, err)
	}
	if got, _ := Load(path); len(got) != 0 {
		t.Fatalf("still saved: %+v", got)
	}
	if _, ok := s.reg.External("vault"); ok {
		t.Fatal("still registered")
	}
}
