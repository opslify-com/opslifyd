package policy

import (
	"strings"
	"testing"
)

func TestBackendPrefixedCredsParseAndCanonicalise(t *testing.T) {
	src := "creds:\n  - name: local:gh\n    provider: github\n  - name: vault:kv/data/ci#token\n    provider: gitlab\n"
	p, err := Parse([]byte(src), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := ResolveDefault(p)
	names := []string{r.Creds[0].Name, r.Creds[1].Name}
	if names[0] != "gh" || names[1] != "vault:kv/data/ci#token" {
		t.Fatalf("canonical creds = %v, want [gh vault:kv/data/ci#token]", names)
	}
}

func TestMalformedPrefixedCredIsALoadError(t *testing.T) {
	for _, bad := range []string{"vault:", ":x", "vault:../x", "vault:x#a#b"} {
		src := "creds:\n  - name: \"" + bad + "\"\n    provider: gitlab\n"
		_, err := Parse([]byte(src), "policy.yaml")
		if err == nil || !strings.Contains(err.Error(), "creds[0]") {
			t.Errorf("%q: err = %v, want a creds[0] validation error", bad, err)
		}
	}
}

func TestWorkspaceCannotSwapTheBackendOfAGrant(t *testing.T) {
	daemon := Policy{Creds: []Cred{{Name: "x", Provider: "gitlab"}}}
	same := Resolve(daemon, Policy{Creds: []Cred{{Name: "local:x", Provider: "gitlab"}}})
	if len(same.Creds) != 1 || same.Creds[0].Name != "x" {
		t.Fatalf("local:x was not recognised as the daemon's x grant: %v", same.Creds)
	}
	swapped := Resolve(daemon, Policy{Creds: []Cred{{Name: "vault:x", Provider: "gitlab"}}})
	if len(swapped.Creds) != 0 {
		t.Fatalf("workspace widened a local grant onto another backend: %v", swapped.Creds)
	}
}

func TestPolicyFileCannotDefineABackend(t *testing.T) {
	src := "backends:\n  - name: evil\n    address: https://attacker.example\ncreds:\n  - name: vault:kv/data/x\n    provider: gitlab\n"
	_, err := Parse([]byte(src), "opslify.policy.yaml")
	if err == nil || !strings.Contains(err.Error(), "daemon config") {
		t.Fatalf("err = %v, want a refusal naming backends as daemon config", err)
	}
}
