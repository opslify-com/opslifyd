package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	credFieldRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	credEnvNameRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
)

// reservedEnvPrefixes are variables a credential must never be written into:
// they change how the process loads code, finds binaries or reaches the
// network, so naming one would turn a password into an injection vector.
var reservedEnvPrefixes = []string{"LD_", "DYLD_", "AWS_CONTAINER_", "OPSLIFY_"}

var reservedEnvNames = map[string]bool{
	"PATH": true, "HOME": true, "SHELL": true, "IFS": true, "ENV": true, "BASH_ENV": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true, "ALL_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "REQUESTS_CA_BUNDLE": true, "GIT_SSL_CAINFO": true, "SSH_AUTH_SOCK": true,
	"KUBECONFIG": true, "PYTHONPATH": true, "NODE_OPTIONS": true, "PERL5OPT": true,
}

func checkCredEnvName(name string) error {
	if !credEnvNameRe.MatchString(name) {
		return fmt.Errorf("env name %q is not an UPPER_CASE variable name", name)
	}
	if reservedEnvNames[name] {
		return fmt.Errorf("env name %q is reserved (it controls how the process runs or reaches the network)", name)
	}
	for _, p := range reservedEnvPrefixes {
		if strings.HasPrefix(name, p) {
			return fmt.Errorf("env name %q is reserved (%s*)", name, p)
		}
	}
	return nil
}

// MatchCredEnv returns the cred_env rules whose execs match argv, joined the
// same way allow.exec patterns are matched.
func MatchCredEnv(rules []CredEnvRule, argv []string) []CredEnvRule {
	joined := strings.Join(argv, " ")
	var out []CredEnvRule
	for _, r := range rules {
		for _, pat := range r.Execs {
			re, err := regexp.Compile(pat)
			if err == nil && re.MatchString(joined) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

func sortedCredEnv(in []CredEnvRule) []CredEnvRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]CredEnvRule, 0, len(in))
	for _, r := range in {
		r.Ref = CanonicalRef(r.Ref)
		r.Execs = sortedSet(r.Execs)
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out
}
