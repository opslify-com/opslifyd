package secretref

import (
	"errors"
	"strings"
	"testing"
)

func TestParseSplitsBackendPathAndField(t *testing.T) {
	r, err := Parse("vault:kv/data/x#token")
	if err != nil {
		t.Fatal(err)
	}
	if r.Backend != "vault" || r.Path != "kv/data/x" || r.Field != "token" {
		t.Fatalf("got %+v", r)
	}
	if r.String() != "vault:kv/data/x#token" || r.BackendRef() != "kv/data/x#token" {
		t.Fatalf("round trip: %q / %q", r.String(), r.BackendRef())
	}
}

func TestBareRefIsLocalAndStaysBare(t *testing.T) {
	for _, in := range []string{"gitlab-token", "local:gitlab-token"} {
		r, err := Parse(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if !r.IsLocal() || r.Path != "gitlab-token" {
			t.Fatalf("%q: got %+v", in, r)
		}
		if got, _ := Canonical(in); got != "gitlab-token" {
			t.Fatalf("%q canonical = %q, want bare", in, got)
		}
	}
}

func TestPrefixIsPartOfTheIdentity(t *testing.T) {
	l, _ := Canonical("local:x")
	v, _ := Canonical("vault:x")
	if l == v {
		t.Fatalf("local:x and vault:x canonicalise to the same string %q", l)
	}
}

func TestMalformedRefsAreRejectedWithAReason(t *testing.T) {
	cases := map[string]string{
		"":                            "empty",
		"vault:":                      "empty path",
		":x":                          "empty backend",
		"vault:../x":                  "..",
		"vault:a/../x":                "..",
		"vault:x#a#b":                 "more than one '#'",
		"vault:x#":                    "invalid field",
		"vault:a:b":                   "more than one ':'",
		"Vault:x":                     "invalid backend",
		"9v:x":                        "invalid backend",
		"vault:/abs":                  "must not start with '/'",
		"vault:a//b":                  "empty segment",
		"vault:a/":                    "must not end with '/'",
		"vault:a b":                   "invalid character",
		"vault:./a":                   "path segment",
		"x#field":                     "single value",
		"local:x#f":                   "single value",
		"vault:x#f\n":                 "invalid field",
		strings.Repeat("a", MaxLen+1): "too long",
	}
	for in, want := range cases {
		_, err := Parse(in)
		if err == nil {
			t.Errorf("%q: accepted, want rejection (%s)", in, want)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: error %v does not wrap ErrInvalid", in, err)
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %q does not name the problem (%q)", in, err, want)
		}
	}
}

func TestAcceptsRealisticRefs(t *testing.T) {
	for _, in := range []string{
		"vault:aws/creds/deploy",
		"vault:kv/data/ci/gitlab#token",
		"openbao-prod:secret/data/app#db.password",
		"github@acme/deploy-key",
		"a.b_c-d",
	} {
		if _, err := Parse(in); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// FuzzParse: whatever the input, a ref that parses must (a) round-trip through
// its canonical form to the same Ref, (b) never carry a traversal, and (c) name
// exactly the backend its own prefix names — the property that keeps a grant
// for one backend from resolving on another.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"x", "local:x", "vault:kv/data/x#token", "vault:../x", ":x", "a:b:c", "a#b#c", "v:x/./y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Parse(s)
		if err != nil {
			return
		}
		if strings.Contains(r.Path, "..") || strings.HasPrefix(r.Path, "/") {
			t.Fatalf("%q parsed to traversal path %q", s, r.Path)
		}
		again, err := Parse(r.String())
		if err != nil || again != r {
			t.Fatalf("%q: canonical %q does not round-trip (%+v vs %+v, %v)", s, r.String(), again, r, err)
		}
		wantBackend := Local
		if i := strings.IndexByte(s, ':'); i >= 0 {
			wantBackend = s[:i]
		}
		if r.Backend != wantBackend {
			t.Fatalf("%q resolved on backend %q, prefix says %q", s, r.Backend, wantBackend)
		}
	})
}
