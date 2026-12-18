package hcvault

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
	"github.com/opslify-com/opslifyd/internal/vaultaudit"
)

// F9.5: the session header is set per request from the request's own context,
// so concurrent sessions never carry each other's label, and a login (which
// serves every session) carries none.
func TestSessionHeaderIsPerRequest(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	const n = 12
	for i := range n {
		fv.kv2[fmt.Sprintf("p%d", i)] = map[string]any{"v": "x"}
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := broker.WithSessionID(context.Background(), fmt.Sprintf("s-%d", i))
			for range 3 {
				if _, _, err := b.Get(ctx, fmt.Sprintf("kv/data/p%d", i)); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	fv.mu.Lock()
	defer fv.mu.Unlock()
	reads := 0
	for _, r := range fv.seen {
		switch {
		case strings.HasPrefix(r.path, "auth/"), r.path == "sys/wrapping/unwrap":
			if r.session != "" {
				t.Errorf("%s carried session %q; a login belongs to no session", r.path, r.session)
			}
		case strings.HasPrefix(r.path, "kv/data/p"):
			reads++
			if want := "s-" + strings.TrimPrefix(r.path, "kv/data/p"); r.session != want {
				t.Errorf("%s carried session %q, want %q", r.path, r.session, want)
			}
		}
	}
	if reads != 3*n {
		t.Fatalf("saw %d reads, want %d", reads, 3*n)
	}
}

// A malformed session id is never sent as a header.
func TestMalformedSessionIDIsNotSent(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	ctx := broker.WithSessionID(context.Background(), "s-1\r\nX-Evil: 1")
	if _, _, err := b.Get(ctx, "kv/data/ci/gitlab#token"); err != nil {
		t.Fatal(err)
	}
	fv.mu.Lock()
	defer fv.mu.Unlock()
	for _, r := range fv.seen {
		if r.session != "" {
			t.Fatalf("%s carried session %q", r.path, r.session)
		}
	}
}

// End to end: the real client, the broker and a trace, checked against the
// audit records the (fake) Vault wrote for the same requests.
func TestVaultAuditCorrelationEndToEnd(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	fv.kv2["app/db"] = map[string]any{"password": "SEEDED-DB-VALUE"}
	fv.kv2["app/api"] = map[string]any{"key": "SEEDED-API-VALUE"}

	key := make([]byte, 32)
	v, err := broker.OpenVault(filepath.Join(t.TempDir(), "vault.db"), broker.StaticKeySource(key))
	if err != nil {
		t.Fatal(err)
	}
	reg := broker.NewBackendRegistry(v)
	if err := reg.Register("vault", broker.KindVault, b); err != nil {
		t.Fatal(err)
	}
	brk := broker.NewBroker(reg)
	brk.SetAccessorKey(broker.DeriveAccessorKey([]byte("test-identity-seed")))
	sink := trace.NewMemSink(nil)
	rec := trace.NewRecorder(sink, "s-e2e", nil, nil)
	refs := []string{"vault:kv/data/ci/gitlab#token", "vault:kv/data/app/db#password", "vault:kv/data/app/api#key"}
	var grants []policy.Cred
	for _, r := range refs {
		grants = append(grants, policy.Cred{Name: r})
	}
	ctx := context.Background()
	for _, r := range refs {
		val, _, err := brk.Resolve(ctx, rec, grants, r)
		if err != nil {
			t.Fatal(err)
		}
		broker.Zeroize(val)
	}
	events, _, _ := sink.Export("s-e2e")

	// The trace carries the correlation fields, and nothing secret.
	raw, _ := json.Marshal(events)
	for _, secret := range []string{"hvs.", "SEEDED-ACCESSOR", fv.secretID, "glpat-SEEDED-VALUE", "SEEDED-DB-VALUE", "SEEDED-API-VALUE"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("trace contains %q", secret)
		}
	}
	hmacs := map[string]bool{}
	for _, ev := range events {
		if ev.Type != trace.TypeCredResolve {
			continue
		}
		p := ev.Payload
		if p["backend"] != "vault" || p["mount"] != "kv/" || !strings.HasPrefix(p["path"].(string), "kv/data/") || p["backend_request_id"] == nil {
			t.Fatalf("cred.resolve lacks correlation fields: %v", p)
		}
		h, _ := p["vault_accessor_hmac"].(string)
		if !strings.HasPrefix(h, "hmac-sha256:") {
			t.Fatalf("vault_accessor_hmac = %q", h)
		}
		hmacs[h] = true
	}
	if len(hmacs) != 1 {
		t.Fatalf("one daemon token should yield one accessor hmac, got %d", len(hmacs))
	}

	auditFile := func(skip int) *bytes.Buffer {
		var buf bytes.Buffer
		fv.mu.Lock()
		defer fv.mu.Unlock()
		for i, r := range fv.auditLog {
			if i == skip {
				continue
			}
			line, _ := json.Marshal(r)
			buf.Write(append(line, '\n'))
		}
		return &buf
	}
	reads := vaultaudit.Reads(events)
	if len(reads) != 3 {
		t.Fatalf("found %d vault reads in the trace, want 3", len(reads))
	}
	log, err := vaultaudit.Parse(auditFile(-1), vaultaudit.Want(reads))
	if err != nil {
		t.Fatal(err)
	}
	if rep := vaultaudit.Correlate("s-e2e", reads, log); rep.Matched() != 3 || !rep.OK() {
		t.Fatalf("matched %d/3: %+v", rep.Matched(), rep.Results)
	}

	// Drop the audit record of the second read: exactly that read is unmatched.
	log, _ = vaultaudit.Parse(auditFile(1), vaultaudit.Want(reads))
	rep := vaultaudit.Correlate("s-e2e", reads, log)
	if rep.Matched() != 2 {
		t.Fatalf("matched %d/3 after dropping one record, want 2", rep.Matched())
	}
	for _, r := range rep.Results {
		if !r.OK && (r.Ref != refs[1] || r.Problem != vaultaudit.Missing) {
			t.Fatalf("unexpected unmatched read: %+v", r)
		}
	}
}
