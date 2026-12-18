package broker

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
)

// corrBackend is an external backend that reports correlation metadata.
type corrBackend struct{ sessions []string }

func (c *corrBackend) Get(ctx context.Context, ref string) ([]byte, SecretMeta, error) {
	c.sessions = append(c.sessions, SessionIDFrom(ctx))
	return []byte("v"), SecretMeta{Ref: ref, Path: "kv/data/x", Mount: "kv/", BackendRequestID: "req-9", TokenAccessor: "RAW-ACCESSOR"}, nil
}
func (c *corrBackend) Put(context.Context, string, []byte, PutMeta, bool) error {
	return ErrUnsupported
}
func (c *corrBackend) List(context.Context) ([]SecretMeta, error) { return nil, nil }
func (c *corrBackend) Delete(context.Context, string) error       { return ErrUnsupported }

func corrSetup(t *testing.T) (*Broker, *corrBackend, *trace.MemSink) {
	t.Helper()
	v, err := OpenVault(filepath.Join(t.TempDir(), "vault.db"), StaticKeySource(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(context.Background(), "local-tok", []byte("L"), PutMeta{}, false); err != nil {
		t.Fatal(err)
	}
	reg := NewBackendRegistry(v)
	be := &corrBackend{}
	if err := reg.Register("vault", KindVault, be); err != nil {
		t.Fatal(err)
	}
	return NewBroker(reg), be, trace.NewMemSink(nil)
}

func TestResolveRecordsCorrelationForExternalReadsOnly(t *testing.T) {
	brk, be, sink := corrSetup(t)
	brk.SetAccessorKey(DeriveAccessorKey([]byte("seed")))
	rec := trace.NewRecorder(sink, "s-corr", nil, nil)
	grants := []policy.Cred{{Name: "vault:kv/data/x#k"}, {Name: "local-tok"}}
	ctx := context.Background()
	for _, ref := range []string{"vault:kv/data/x#k", "local-tok"} {
		if _, _, err := brk.Resolve(ctx, rec, grants, ref); err != nil {
			t.Fatal(err)
		}
	}
	if len(be.sessions) != 1 || be.sessions[0] != "s-corr" {
		t.Fatalf("backend request labelled %v, want [s-corr]", be.sessions)
	}
	evs, _, _ := sink.Export("s-corr")
	raw, _ := json.Marshal(evs)
	if strings.Contains(string(raw), "RAW-ACCESSOR") {
		t.Fatal("raw accessor in the trace")
	}
	ext, local := evs[0].Payload, evs[1].Payload
	if ext["backend"] != "vault" || ext["mount"] != "kv/" || ext["path"] != "kv/data/x" || ext["backend_request_id"] != "req-9" {
		t.Fatalf("external resolve: %v", ext)
	}
	if h, _ := ext["vault_accessor_hmac"].(string); h != brk.accessorHMAC("RAW-ACCESSOR") || !strings.HasPrefix(h, "hmac-sha256:") {
		t.Fatalf("accessor hmac %q", h)
	}
	for _, k := range []string{"backend", "mount", "path", "vault_accessor_hmac", "backend_request_id"} {
		if _, ok := local[k]; ok {
			t.Fatalf("local resolve gained %q: %v", k, local)
		}
	}
}

func TestNoAccessorFieldWithoutAKey(t *testing.T) {
	brk, _, sink := corrSetup(t)
	rec := trace.NewRecorder(sink, "s-nokey", nil, nil)
	if _, _, err := brk.Resolve(context.Background(), rec, []policy.Cred{{Name: "vault:kv/data/x#k"}}, "vault:kv/data/x#k"); err != nil {
		t.Fatal(err)
	}
	evs, _, _ := sink.Export("s-nokey")
	if _, ok := evs[0].Payload["vault_accessor_hmac"]; ok {
		t.Fatal("accessor recorded without a key")
	}
}

func TestAccessorKeysDifferPerIdentity(t *testing.T) {
	a, b := DeriveAccessorKey([]byte("one")), DeriveAccessorKey([]byte("two"))
	if string(a) == string(b) || string(a) != string(DeriveAccessorKey([]byte("one"))) {
		t.Fatal("accessor key derivation is not a stable per-identity function")
	}
}
