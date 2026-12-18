package vaultaudit

import (
	"strings"
	"testing"

	"github.com/opslify-com/opslifyd/internal/trace"
)

func resolveEv(seq uint64, p map[string]any) trace.Event {
	return trace.Event{Seq: seq, Type: trace.TypeCredResolve, Payload: p}
}

const fixture = `{"type":"request","request":{"id":"r1","path":"kv/data/a","operation":"read"}}
{"type":"response","error":"","request":{"id":"r1","path":"kv/data/a","operation":"read","headers":{"x-opslify-session":["s-1"]}}}
{"type":"response","error":"permission denied","request":{"id":"r2","path":"kv/data/b","operation":"read"}}
{"type":"response","error":"","request":{"id":"r3","path":"kv/data/other","operation":"read"}}
{"type":"response","error":"","request":{"id":"r4","path":"kv/data/d","operation":"read","headers":{"x-opslify-session":["s-2"]}}}
{"type":"response","error":"","request":{"id":"r5","path":"team-a/aws/creds/deploy","operation":"update","namespace":{"id":"x","path":"team-a/"}}}
{"something":"not an audit record"}
`

func TestCorrelateReportsEachKindOfProblem(t *testing.T) {
	events := []trace.Event{
		{Seq: 0, Type: trace.TypeSessionStart},
		resolveEv(1, map[string]any{"ref": "vault:kv/data/a#k", "backend": "vault", "path": "kv/data/a", "backend_request_id": "r1", "success": true}),
		resolveEv(2, map[string]any{"ref": "vault:kv/data/b#k", "backend": "vault", "backend_request_id": "r2", "success": true}),
		resolveEv(3, map[string]any{"ref": "vault:kv/data/c#k", "backend": "vault", "path": "kv/data/c", "backend_request_id": "r3", "success": true}),
		resolveEv(4, map[string]any{"ref": "vault:kv/data/d#k", "backend": "vault", "path": "kv/data/d", "backend_request_id": "r4", "success": true}),
		resolveEv(5, map[string]any{"ref": "vault:aws/creds/deploy", "backend": "vault", "path": "aws/creds/deploy", "backend_request_id": "r5", "lease_id": "l5", "success": true}),
		resolveEv(6, map[string]any{"ref": "vault:kv/data/e#k", "backend": "vault", "backend_request_id": "r-gone", "success": true}),
		resolveEv(7, map[string]any{"ref": "vault:kv/data/f#k", "backend": "vault", "success": true}),
		// Not checked: a failed resolve, and local-vault reads (old or new).
		resolveEv(8, map[string]any{"ref": "vault:kv/data/g#k", "backend": "vault", "success": false}),
		resolveEv(9, map[string]any{"ref": "github-token", "success": true}),
	}
	reads := Reads(events)
	if len(reads) != 7 {
		t.Fatalf("Reads found %d, want 7", len(reads))
	}
	log, err := Parse(strings.NewReader(fixture), Want(reads))
	if err != nil {
		t.Fatal(err)
	}
	if log.Skipped != 1 {
		t.Fatalf("skipped %d non-records, want 1", log.Skipped)
	}
	rep := Correlate("s-1", reads, log)
	want := map[uint64]string{1: "", 2: Failed, 3: PathMismatch, 4: SessionMismatch, 5: "", 6: Missing, 7: NoRequestID}
	for _, r := range rep.Results {
		if r.Problem != want[r.Seq] || r.OK != (want[r.Seq] == "") {
			t.Errorf("seq %d: ok=%v problem=%q (%s), want %q", r.Seq, r.OK, r.Problem, r.Detail, want[r.Seq])
		}
	}
	if rep.Matched() != 2 || rep.OK() {
		t.Fatalf("matched %d, ok=%v", rep.Matched(), rep.OK())
	}
}

// A trace from before F9 (local-vault reads only) has nothing to correlate.
func TestPreF9TraceHasNoVaultReads(t *testing.T) {
	events := []trace.Event{
		resolveEv(1, map[string]any{"ref": "github-token", "provider": "github", "policy_rule": "creds:github-token", "success": true}),
	}
	if r := Reads(events); len(r) != 0 {
		t.Fatalf("reads = %v", r)
	}
}

func TestParseRejectsATruncatedLog(t *testing.T) {
	if _, err := Parse(strings.NewReader(`{"type":"response","request":{"id":"r1"`), nil); err == nil {
		t.Fatal("a truncated log parsed")
	}
}

// Without a filter every response record is indexed; request records are not.
func TestParseKeepsOnlyResponses(t *testing.T) {
	log, err := Parse(strings.NewReader(fixture), nil)
	if err != nil {
		t.Fatal(err)
	}
	if log.Records != 5 {
		t.Fatalf("records = %d, want 5", log.Records)
	}
	if e, ok := log.Lookup("r5"); !ok || e.Path != "aws/creds/deploy" {
		t.Fatalf("namespaced path not made relative: %+v", e)
	}
}
