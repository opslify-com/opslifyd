package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opslify-com/opslifyd/internal/backends"
	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/hcvault"
)

// fakeBackendAdmin records calls and returns canned results.
type fakeBackendAdmin struct {
	added   *hcvault.Config
	addErr  error
	removed string
	force   bool
	rmErr   error
}

func (f *fakeBackendAdmin) List(context.Context) ([]backends.View, error) {
	h := broker.BackendHealth{Status: broker.HealthOK}
	return []backends.View{
		{Name: "local", Kind: broker.KindLocal},
		{Name: "vault", Kind: broker.KindVault, BackendDescription: broker.BackendDescription{Address: "https://vault.example:8200", AuthMethod: "approle"}, Health: &h, References: 2},
	}, nil
}

func (f *fakeBackendAdmin) Test(_ context.Context, name string) ([]broker.TestStep, error) {
	if name != "vault" {
		return nil, fmt.Errorf("%w: %q", broker.ErrUnknownBackend, name)
	}
	return []broker.TestStep{{Name: "reach", OK: true}, {Name: "authenticate", OK: false, Detail: "invalid secret id"}}, nil
}

func (f *fakeBackendAdmin) Add(_ context.Context, c hcvault.Config) (backends.View, []broker.TestStep, error) {
	f.added = &c
	if f.addErr != nil {
		return backends.View{}, []broker.TestStep{{Name: "authenticate", Detail: "refusing a root token"}}, f.addErr
	}
	return backends.View{Name: c.Name, Kind: broker.KindVault}, []broker.TestStep{{Name: "reach", OK: true}}, nil
}

func (f *fakeBackendAdmin) Remove(_ context.Context, name string, force bool) (map[string][]broker.Consumer, error) {
	f.removed, f.force = name, force
	return nil, f.rmErr
}

func backendDaemon(t *testing.T, admin BackendAdmin) http.Handler {
	t.Helper()
	d, err := New(Options{Backends: admin, Verifier: okVerifier()})
	if err != nil {
		t.Fatal(err)
	}
	return d.Handler()
}

func serve(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

func TestBackendListRoute(t *testing.T) {
	rec := serve(backendDaemon(t, &fakeBackendAdmin{}), http.MethodGet, "/v1/backends", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out []backends.View
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out) != 2 || out[1].Health.Status != "ok" || out[1].References != 2 {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestBackendTestRouteReportsSteps(t *testing.T) {
	h := backendDaemon(t, &fakeBackendAdmin{})
	rec := serve(h, http.MethodPost, "/v1/backends/vault/test", "")
	var out backendTestResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.OK || len(out.Steps) != 2 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if rec := serve(h, http.MethodPost, "/v1/backends/nope/test", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown backend: %d", rec.Code)
	}
}

func TestBackendAddRoute(t *testing.T) {
	admin := &fakeBackendAdmin{}
	h := backendDaemon(t, admin)
	body := `{"name":"vault","kind":"vault","address":"https://vault.example:8200","auth":{"method":"approle","role_id":"r","secret_id_ref":"vault/sid"}}`
	if rec := serve(h, http.MethodPost, "/v1/backends", body); rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if admin.added == nil || admin.added.Auth.SecretIDRef != "vault/sid" {
		t.Fatalf("config not passed through: %+v", admin.added)
	}
	admin.addErr = fmt.Errorf("%w: root", backends.ErrTestFailed)
	rec := serve(h, http.MethodPost, "/v1/backends", body)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "refusing a root token") {
		t.Fatalf("failed test: %d %s", rec.Code, rec.Body)
	}
	if rec := serve(h, http.MethodPost, "/v1/backends", `{"name":`); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed body: %d", rec.Code)
	}
}

func TestBackendRemoveRoute(t *testing.T) {
	admin := &fakeBackendAdmin{rmErr: fmt.Errorf("%w: referenced", broker.ErrInUse)}
	h := backendDaemon(t, admin)
	if rec := serve(h, http.MethodDelete, "/v1/backends/vault", ""); rec.Code != http.StatusConflict {
		t.Fatalf("in use: %d", rec.Code)
	}
	admin.rmErr = nil
	if rec := serve(h, http.MethodDelete, "/v1/backends/vault?force=true", ""); rec.Code != http.StatusOK || !admin.force || admin.removed != "vault" {
		t.Fatalf("forced remove: %d force=%v", rec.Code, admin.force)
	}
}

func TestBackendRoutesAreOffWithoutAnAdmin(t *testing.T) {
	d, err := New(Options{Verifier: okVerifier()})
	if err != nil {
		t.Fatal(err)
	}
	if rec := serve(d.Handler(), http.MethodGet, "/v1/backends", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", rec.Code)
	}
}

// A ref on an external backend that a grant references is listed (with its
// backend) even though it is not in the local vault.
func TestReferencedExternalRefIsListed(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	v, err := broker.OpenVault(t.TempDir()+"/vault.db", broker.StaticKeySource(key))
	if err != nil {
		t.Fatal(err)
	}
	idx := broker.NewConsumerIndex(broker.ConsumerSourceFunc(func() (map[string][]broker.Consumer, error) {
		return map[string][]broker.Consumer{"vault:kv/data/ci#token": {{Kind: broker.ConsumerPolicyGrant, Name: "gitlab"}}}, nil
	}))
	d, err := New(Options{Secrets: v, SecretsSvc: broker.NewSecretsService(v, idx), Verifier: okVerifier()})
	if err != nil {
		t.Fatal(err)
	}
	rec := serve(d.Handler(), http.MethodGet, "/v1/secrets/consumers", "")
	var out []secretViewResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(out) != 1 || out[0].Ref != "vault:kv/data/ci#token" || out[0].Backend != "vault" || !out[0].InUse {
		t.Fatalf("listing = %+v", out)
	}
}
