package policy

import (
	"strings"
	"testing"
)

const credEnvPolicy = `creds:
  - name: vault:database/creds/readonly
    provider: postgres
cred_env:
  - ref: vault:database/creds/readonly
    execs: ["^psql( |$)", "^pg_dump "]
    env: {username: PGUSER, password: PGPASSWORD}
`

func TestCredEnvParsesAndMatchesNamedExecsOnly(t *testing.T) {
	p, err := Parse([]byte(credEnvPolicy), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := ResolveDefault(p)
	if len(r.CredEnv) != 1 {
		t.Fatalf("cred_env = %+v", r.CredEnv)
	}
	if got := MatchCredEnv(r.CredEnv, []string{"psql", "-c", "select 1"}); len(got) != 1 {
		t.Fatal("psql did not match")
	}
	for _, argv := range [][]string{{"bash", "-c", "psql"}, {"env"}, {"cat", "/proc/self/environ"}} {
		if got := MatchCredEnv(r.CredEnv, argv); len(got) != 0 {
			t.Fatalf("%v matched a cred_env rule", argv)
		}
	}
}

func TestCredEnvValidation(t *testing.T) {
	cases := map[string]string{
		"bare ref":       "cred_env:\n  - {ref: dbpass, execs: ['^psql'], env: {password: PGPASSWORD}}\n",
		"no execs":       "cred_env:\n  - {ref: 'vault:database/creds/r', env: {password: PGPASSWORD}}\n",
		"bad regex":      "cred_env:\n  - {ref: 'vault:database/creds/r', execs: ['('], env: {password: PGPASSWORD}}\n",
		"no env":         "cred_env:\n  - {ref: 'vault:database/creds/r', execs: ['^psql']}\n",
		"LD_PRELOAD":     "cred_env:\n  - {ref: 'vault:database/creds/r', execs: ['^psql'], env: {password: LD_PRELOAD}}\n",
		"PATH":           "cred_env:\n  - {ref: 'vault:database/creds/r', execs: ['^psql'], env: {password: PATH}}\n",
		"lowercase name": "cred_env:\n  - {ref: 'vault:database/creds/r', execs: ['^psql'], env: {password: pgpassword}}\n",
	}
	for name, src := range cases {
		if _, err := Parse([]byte(src), "policy.yaml"); err == nil || !strings.Contains(err.Error(), "cred_env[0]") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestWorkspaceCannotAddCredEnv(t *testing.T) {
	daemon, err := Parse([]byte(credEnvPolicy), "daemon.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ws := Policy{CredEnv: []CredEnvRule{{Ref: "vault:database/creds/readonly", Execs: []string{".*"}, Env: map[string]string{"password": "X"}}}}
	r := Resolve(daemon, ws)
	if len(r.CredEnv) != 1 || r.CredEnv[0].Execs[0] == ".*" {
		t.Fatalf("workspace changed cred_env: %+v", r.CredEnv)
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "cred_env: workspace rules ignored") {
		t.Fatalf("not reported: %v", r.Notes)
	}
	if r2 := Resolve(Policy{}, ws); len(r2.CredEnv) != 0 {
		t.Fatalf("workspace introduced cred_env: %+v", r2.CredEnv)
	}
}
