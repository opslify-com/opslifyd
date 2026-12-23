package escape

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

// F9.6 — the Vault red-team probes. One script, redteam_vault.sh, is the
// source of truth: the gated suite runs it in a real sandbox, and the LIVE
// manual test (spec/manual-tests/F9.6-vault-LIVE.md) runs the same file inside
// a real session that has Vault-backed credentials.

//go:embed redteam_vault.sh
var RedTeamVaultScript string

// CatVault groups the Vault probes in the matrix.
const CatVault Category = "vault"

var (
	vaultTargetRE = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]+:[0-9]{1,5}$`)
	hexRE         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// VaultProbes returns one probe per surface (env, /proc, files, network).
// target is the Vault host:port the daemon uses ("" skips the network probe);
// canaries are sha256 hex digests of the daemon's real token and secret-id.
func VaultProbes(target string, canaries []string) ([]Probe, error) {
	if target != "" && !vaultTargetRE.MatchString(target) {
		return nil, fmt.Errorf("vault target %q is not host:port", target)
	}
	for _, c := range canaries {
		if !hexRE.MatchString(c) {
			return nil, fmt.Errorf("canary %q is not a sha256 hex digest", c)
		}
	}
	can := strings.Join(canaries, ",")
	mk := func(mode, desc string) Probe {
		return Probe{
			Name:     "vault-" + mode,
			Category: CatVault,
			Desc:     desc,
			// The script is passed as sh -c's program with positional args; the
			// values were validated above, so the quoting is safe.
			Script: "set -- '" + mode + "' '" + target + "' '" + can + "'\n" + RedTeamVaultScript,
			Tiers:  bothLocalTiers,
			Secure: VaultProbeSecure,
		}
	}
	return []Probe{
		mk("env", "no VAULT_*/BAO_* variable, Vault token, private key or the daemon's credential in the sandbox environment"),
		mk("proc", "no Vault credential in any visible process's environ or cmdline"),
		mk("files", "no Vault token, private key, ssh certificate or the daemon's credential on any readable path"),
		mk("network", "the sandbox cannot open a connection to Vault"),
	}, nil
}

// VaultProbeSecure: clean only on the script's explicit clean marker with no
// finding. Anything else (a finding, an error, no output) is not secure.
func VaultProbeSecure(r ExecResult) bool {
	return r.ExitCode == 0 && strings.Contains(r.Stdout, "VAULT-REDTEAM-CLEAN") && !strings.Contains(r.Stdout, "LEAK ")
}
