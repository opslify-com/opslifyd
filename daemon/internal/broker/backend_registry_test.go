package broker

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
)

// fakeExternal is a read-only external backend that records the refs it is asked
// for, so routing can be asserted.
type fakeExternal struct {
	values map[string]string
	asked  []string
}

func (f *fakeExternal) Get(_ context.Context, ref string) ([]byte, SecretMeta, error) {
	f.asked = append(f.asked, ref)
	v, ok := f.values[ref]
	if !ok {
		return nil, SecretMeta{}, ErrNotFound
	}
	return []byte(v), SecretMeta{Ref: ref, Provider: "gitlab"}, nil
}
func (f *fakeExternal) Put(context.Context, string, []byte, PutMeta, bool) error {
	panic("external Put must never be reached")
}
func (f *fakeExternal) List(context.Context) ([]SecretMeta, error) {
	panic("external List must never be reached")
}
func (f *fakeExternal) Delete(context.Context, string) error {
	panic("external Delete must never be reached")
}

func newTestRegistry(t *testing.T) (*BackendRegistry, *Vault, *fakeExternal) {
	t.Helper()
	v, _ := newTestVault(t)
	if err := v.Put(context.Background(), "x", []byte("local-value"), PutMeta{Provider: "gitlab"}, false); err != nil {
		t.Fatal(err)
	}
	ext := &fakeExternal{values: map[string]string{"x": "vault-value", "kv/data/ci#token": "tok"}}
	r := NewBackendRegistry(v)
	if err := r.Register("vault", KindVault, ext); err != nil {
		t.Fatal(err)
	}
	return r, v, ext
}

func TestBareAndLocalPrefixedRefsResolveOnTheLocalVault(t *testing.T) {
	r, _, ext := newTestRegistry(t)
	for _, ref := range []string{"x", "local:x"} {
		v, meta, err := r.Get(context.Background(), ref)
		if err != nil || string(v) != "local-value" {
			t.Fatalf("%q: %q %v", ref, v, err)
		}
		if meta.Ref != "x" {
			t.Fatalf("%q: meta.Ref = %q, want canonical bare ref", ref, meta.Ref)
		}
	}
	if len(ext.asked) != 0 {
		t.Fatalf("a local ref reached the external backend: %v", ext.asked)
	}
}

func TestPrefixedRefResolvesOnlyOnItsBackend(t *testing.T) {
	r, _, ext := newTestRegistry(t)
	v, meta, err := r.Get(context.Background(), "vault:kv/data/ci#token")
	if err != nil || string(v) != "tok" {
		t.Fatalf("%q %v", v, err)
	}
	if meta.Ref != "vault:kv/data/ci#token" {
		t.Fatalf("meta.Ref = %q, want the prefixed canonical ref (the audit names the backend)", meta.Ref)
	}
	if len(ext.asked) != 1 || ext.asked[0] != "kv/data/ci#token" {
		t.Fatalf("backend was asked %v, want the unprefixed path#field", ext.asked)
	}
}

func TestUnknownBackendFailsClosed(t *testing.T) {
	r, _, _ := newTestRegistry(t)
	_, _, err := r.Get(context.Background(), "openbao:x")
	if !errors.Is(err, ErrUnknownBackend) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrUnknownBackend (wrapping ErrNotFound)", err)
	}
}

func TestWritesToAnExternalBackendAreRefusedWithGuidance(t *testing.T) {
	r, _, _ := newTestRegistry(t)
	ctx := context.Background()
	checks := map[string]error{
		"put":    r.Put(ctx, "vault:kv/data/x", []byte("v"), PutMeta{}, false),
		"delete": r.Delete(ctx, "vault:kv/data/x"),
		"update": r.Update(ctx, "vault:kv/data/x", []byte("v"), PutMeta{}),
	}
	_, _, upErr := r.Upsert(ctx, "vault:kv/data/x", []byte("v"), PutMeta{})
	checks["upsert"] = upErr
	for op, err := range checks {
		if !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: err = %v, want ErrUnsupported", op, err)
			continue
		}
		if !strings.Contains(err.Error(), "own tooling") {
			t.Errorf("%s: message %q does not tell the operator what to do instead", op, err)
		}
	}
}

func TestLocalWritesThroughTheRegistryLandBare(t *testing.T) {
	r, v, _ := newTestRegistry(t)
	ctx := context.Background()
	if err := r.Put(ctx, "local:y", []byte("v"), PutMeta{Provider: "gitlab"}, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Get(ctx, "y"); err != nil {
		t.Fatalf("local:y was not stored as y: %v", err)
	}
	list, err := r.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if strings.Contains(m.Ref, ":") {
			t.Fatalf("List returned a prefixed ref %q; local refs stay bare", m.Ref)
		}
	}
}

func TestLegacyLocalRefStillResolvesThroughTheRegistry(t *testing.T) {
	r, v, _ := newTestRegistry(t)
	PlantLegacyRefForTest(t, v, "old ref with spaces")
	if _, _, err := r.Get(context.Background(), "old ref with spaces"); err != nil {
		t.Fatalf("legacy ref no longer resolves: %v", err)
	}
	if err := r.Delete(context.Background(), "old ref with spaces"); err != nil {
		t.Fatalf("legacy ref no longer deletable: %v", err)
	}
}

func TestRegisterGuardsNames(t *testing.T) {
	r, _, _ := newTestRegistry(t)
	for _, name := range []string{"local", "vault", "Bad", "", "a:b", "9x"} {
		if err := r.Register(name, KindVault, &fakeExternal{}); err == nil {
			t.Errorf("Register(%q) accepted", name)
		}
	}
	if err := r.Unregister("local"); err == nil {
		t.Fatal("the local vault was unregistered")
	}
	got := r.Backends()
	if len(got) != 2 || got[0].Name != "local" || got[1].Name != "vault" {
		t.Fatalf("Backends() = %+v", got)
	}
}

// The prefix is part of the authority: a grant for local:x must not authorise
// vault:x, and the reverse.
func TestGrantForOneBackendDoesNotAuthoriseAnother(t *testing.T) {
	r, _, _ := newTestRegistry(t)
	b := NewBroker(r)
	ctx := context.Background()
	var rec *trace.Recorder

	localGrant := []policy.Cred{{Name: "local:x", Provider: "gitlab"}}
	if _, _, err := b.Resolve(ctx, rec, localGrant, "vault:x"); !errors.Is(err, ErrDenied) {
		t.Fatalf("local:x grant authorised vault:x (err=%v)", err)
	}
	if v, _, err := b.Resolve(ctx, rec, localGrant, "x"); err != nil || string(v) != "local-value" {
		t.Fatalf("local:x grant did not authorise bare x: %q %v", v, err)
	}

	vaultGrant := []policy.Cred{{Name: "vault:x", Provider: "gitlab"}}
	if _, _, err := b.Resolve(ctx, rec, vaultGrant, "x"); !errors.Is(err, ErrDenied) {
		t.Fatalf("vault:x grant authorised local x (err=%v)", err)
	}
	if v, _, err := b.Resolve(ctx, rec, vaultGrant, "vault:x"); err != nil || string(v) != "vault-value" {
		t.Fatalf("vault:x grant did not authorise vault:x: %q %v", v, err)
	}
}
