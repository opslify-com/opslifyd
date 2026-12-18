package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opslify-com/opslifyd/internal/trace"
)

func vaultTrace() []trace.Event {
	ev := func(seq uint64, rid, path string) trace.Event {
		return trace.Event{Seq: seq, Type: trace.TypeCredResolve, Payload: map[string]any{
			"ref": "vault:" + path + "#k", "backend": "vault", "path": path, "backend_request_id": rid, "success": true}}
	}
	return []trace.Event{{Seq: 0, Type: trace.TypeSessionStart}, ev(1, "r1", "kv/data/a"), ev(2, "r2", "kv/data/b"), ev(3, "r3", "kv/data/c")}
}

func writeAudit(t *testing.T, ids ...string) string {
	t.Helper()
	var b strings.Builder
	for _, id := range ids {
		b.WriteString(`{"type":"response","error":"","request":{"id":"` + id + `","path":"kv/data/` + map[string]string{"r1": "a", "r2": "b", "r3": "c"}[id] + `"}}` + "\n")
	}
	p := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyVaultAuditAllMatched(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := checkVaultAudit(&out, &errOut, "s-1", vaultTrace(), writeAudit(t, "r1", "r2", "r3")); err != nil {
		t.Fatalf("%v: %s", err, errOut.String())
	}
	if !strings.Contains(out.String(), "3/3 Vault reads matched") {
		t.Fatalf("output: %s", out.String())
	}
}

func TestVerifyVaultAuditMissingRecordFails(t *testing.T) {
	var out, errOut bytes.Buffer
	err := checkVaultAudit(&out, &errOut, "s-1", vaultTrace(), writeAudit(t, "r1", "r3"))
	var ec *exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("err = %v, want exit 1", err)
	}
	if !strings.Contains(errOut.String(), "2/3") || strings.Count(out.String(), "UNMATCHED") != 1 || !strings.Contains(out.String(), "kv/data/b") {
		t.Fatalf("out: %s\nerr: %s", out.String(), errOut.String())
	}
}

func TestVerifyVaultAuditNothingToCorrelate(t *testing.T) {
	var out, errOut bytes.Buffer
	old := []trace.Event{{Seq: 1, Type: trace.TypeCredResolve, Payload: map[string]any{"ref": "gh", "success": true}}}
	// The audit file is not even opened when there is nothing to check.
	if err := checkVaultAudit(&out, &errOut, "s-old", old, "/nonexistent"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "nothing to correlate") {
		t.Fatalf("output: %s", out.String())
	}
}
