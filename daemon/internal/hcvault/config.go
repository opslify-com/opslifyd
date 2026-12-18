// Package hcvault is the F9.2 HashiCorp Vault / OpenBao SecretBackend.
//
// opslifyd authenticates to Vault with its OWN machine identity (AppRole, JWT,
// Kubernetes; a static token only when explicitly allowed, a root token never),
// reads KV secrets on demand, and hands values to the broker's existing
// injection paths. The sandbox never receives a Vault token, the Vault address,
// a secret-id or a wrapping token: this package is only reachable from the
// daemon process, and the raw HTTP client is unexported.
//
// Why not github.com/hashicorp/vault/api: the daemon needs eight endpoints
// (logins, unwrap, lookup-self, renew-self, a read, sys/health). A ~300-line
// client on net/http is auditable in one sitting, tests against httptest, and
// adds no transitive modules to a security daemon. The API surface it uses is
// stable and shared by OpenBao.
package hcvault

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/opslify-com/opslifyd/internal/secretref"
)

// Auth methods.
const (
	AuthAppRole    = "approle"
	AuthJWT        = "jwt"
	AuthKubernetes = "kubernetes"
	AuthToken      = "token"
)

// Kinds a backends.yaml entry may declare. OpenBao is API-compatible.
const (
	KindVault   = "vault"
	KindOpenBao = "openbao"
)

// DefaultKubernetesTokenPath is where a pod's service-account token is mounted.
const DefaultKubernetesTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

const (
	defaultTimeout = 10 * time.Second
	maxTimeout     = 60 * time.Second
)

// Config is one backends.yaml entry. It holds NO secret: an AppRole secret-id
// or a static token is referenced by a LOCAL vault ref, so this file is safe to
// show and to keep in config management.
type Config struct {
	Name          string     `yaml:"name" json:"name"`
	Kind          string     `yaml:"kind" json:"kind"`
	Address       string     `yaml:"address" json:"address"`
	Namespace     string     `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	CACert        string     `yaml:"ca_cert,omitempty" json:"ca_cert,omitempty"`
	TLSServerName string     `yaml:"tls_server_name,omitempty" json:"tls_server_name,omitempty"`
	Timeout       string     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Auth          AuthConfig `yaml:"auth" json:"auth"`
	// InsecureDev permits http:// to a LOOPBACK address, for a local dev server.
	InsecureDev bool `yaml:"insecure_dev,omitempty" json:"insecure_dev,omitempty"`
	// AllowStaticToken permits auth.method=token. A root token is refused anyway.
	AllowStaticToken bool `yaml:"allow_static_token,omitempty" json:"allow_static_token,omitempty"`
}

// AuthConfig selects and parameterises the machine login.
type AuthConfig struct {
	Method string `yaml:"method" json:"method"`
	// Mount is the auth mount path; defaults to the method name.
	Mount string `yaml:"mount,omitempty" json:"mount,omitempty"`
	// Role is the jwt / kubernetes role.
	Role string `yaml:"role,omitempty" json:"role,omitempty"`
	// RoleID is the AppRole role-id (an identifier, not a secret).
	RoleID string `yaml:"role_id,omitempty" json:"role_id,omitempty"`
	// SecretIDRef is a LOCAL vault ref holding the AppRole secret-id, or a
	// response-wrapping token for it when SecretIDWrapped is set.
	SecretIDRef     string `yaml:"secret_id_ref,omitempty" json:"secret_id_ref,omitempty"`
	SecretIDWrapped bool   `yaml:"secret_id_wrapped,omitempty" json:"secret_id_wrapped,omitempty"`
	// TokenPath is the JWT / service-account token file, re-read at every login
	// so a rotated workload token is picked up.
	TokenPath string `yaml:"token_path,omitempty" json:"token_path,omitempty"`
	// TokenRef is a LOCAL vault ref holding a static Vault token.
	TokenRef string `yaml:"token_ref,omitempty" json:"token_ref,omitempty"`
}

// Validate checks c and fills defaults. It never contacts Vault.
func (c *Config) Validate() error {
	if _, err := secretref.Parse(c.Name + ":x"); err != nil || c.Name == secretref.Local {
		return fmt.Errorf("backend name %q: want lowercase letters, digits and '-', starting with a letter; %q is reserved", c.Name, secretref.Local)
	}
	switch c.Kind {
	case KindVault, KindOpenBao:
	default:
		return fmt.Errorf("backend %q: kind %q is not supported (want %q or %q)", c.Name, c.Kind, KindVault, KindOpenBao)
	}
	if err := c.validateAddress(); err != nil {
		return fmt.Errorf("backend %q: %w", c.Name, err)
	}
	if c.Namespace != "" {
		if strings.ContainsAny(c.Namespace, " \t\r\n") || strings.Contains(c.Namespace, "..") {
			return fmt.Errorf("backend %q: namespace %q is not valid", c.Name, c.Namespace)
		}
	}
	if _, err := c.timeout(); err != nil {
		return fmt.Errorf("backend %q: %w", c.Name, err)
	}
	if err := c.Auth.validate(c.AllowStaticToken); err != nil {
		return fmt.Errorf("backend %q: auth: %w", c.Name, err)
	}
	return nil
}

func (c *Config) validateAddress() error {
	u, err := url.Parse(c.Address)
	if err != nil || u.Host == "" {
		return fmt.Errorf("address %q is not a URL", c.Address)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("address %q must be scheme://host[:port] only", c.Address)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if !c.InsecureDev {
			return fmt.Errorf("address %q uses http://; TLS is required (insecure_dev allows http:// to a loopback dev server only)", c.Address)
		}
		if !isLoopback(u.Hostname()) {
			return fmt.Errorf("address %q: insecure_dev allows http:// only to a loopback address", c.Address)
		}
		return nil
	default:
		return fmt.Errorf("address %q: scheme must be https", c.Address)
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Config) timeout() (time.Duration, error) {
	if c.Timeout == "" {
		return defaultTimeout, nil
	}
	d, err := time.ParseDuration(c.Timeout)
	if err != nil || d <= 0 || d > maxTimeout {
		return 0, fmt.Errorf("timeout %q: want a duration in (0, %s]", c.Timeout, maxTimeout)
	}
	return d, nil
}

func (a *AuthConfig) validate(allowStatic bool) error {
	localRef := func(field, ref string) error {
		if ref == "" {
			return fmt.Errorf("%s is required", field)
		}
		p, err := secretref.Parse(ref)
		if err != nil {
			return fmt.Errorf("%s: %v", field, err)
		}
		if !p.IsLocal() {
			// A backend's own credential must not depend on another external
			// backend: that is a bootstrap loop, and it hides where the root of
			// trust is.
			return fmt.Errorf("%s %q must be a local vault ref", field, ref)
		}
		return nil
	}
	if a.Mount != "" {
		if _, err := secretref.Parse("m:" + a.Mount); err != nil {
			return fmt.Errorf("mount %q is not a valid path", a.Mount)
		}
	}
	switch a.Method {
	case AuthAppRole:
		if a.RoleID == "" {
			return fmt.Errorf("approle needs role_id")
		}
		if err := localRef("secret_id_ref", a.SecretIDRef); err != nil {
			return err
		}
	case AuthJWT:
		if a.Role == "" || a.TokenPath == "" {
			return fmt.Errorf("jwt needs role and token_path")
		}
	case AuthKubernetes:
		if a.Role == "" {
			return fmt.Errorf("kubernetes needs role")
		}
		if a.TokenPath == "" {
			a.TokenPath = DefaultKubernetesTokenPath
		}
	case AuthToken:
		if !allowStatic {
			return fmt.Errorf("a static token needs allow_static_token: true; prefer approle, jwt or kubernetes")
		}
		if err := localRef("token_ref", a.TokenRef); err != nil {
			return err
		}
	default:
		return fmt.Errorf("method %q is not supported (want approle, jwt, kubernetes or token)", a.Method)
	}
	if a.Mount == "" && a.Method != AuthToken {
		a.Mount = a.Method
	}
	return nil
}
