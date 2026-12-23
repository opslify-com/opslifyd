package hcvault

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
)

// SignSSHKey has Vault's SSH secrets engine (CA mode) sign a public key the
// daemon generated for one session (F9.4). ref must be "<mount>/sign/<role>" on
// an ssh mount. The certificate is for users only, valid for principals, with a
// TTL no longer than ttl (Vault also caps it at the role's max_ttl). Extensions
// are left to the role's defaults, which the operator keeps minimal.
//
// A certificate is not a lease: Vault cannot revoke one, so its TTL is the only
// bound. It never leaves the daemon (it is loaded into the daemon's agent).
func (b *Backend) SignSSHKey(ctx context.Context, ref, publicKey string, principals []string, ttl time.Duration) (string, broker.SecretMeta, error) {
	path, field, _ := strings.Cut(ref, "#")
	if field != "" {
		return "", broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonUnsupported, Err: fmt.Errorf("an ssh signing ref takes no #field (%s)", ref)}
	}
	mount, typ, err := b.mountOf(ctx, path)
	if err != nil {
		return "", broker.SecretMeta{}, err
	}
	if err := CheckSSHSignPath(mount, typ, path); err != nil {
		return "", broker.SecretMeta{}, err
	}
	if len(principals) == 0 {
		return "", broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonUnsupported, Err: fmt.Errorf("refusing to sign %s with no principals", path)}
	}
	body := map[string]string{
		"public_key":       publicKey,
		"valid_principals": strings.Join(principals, ","),
		"cert_type":        "user",
	}
	if ttl > 0 {
		body["ttl"] = fmt.Sprintf("%ds", int64(ttl.Seconds()))
	}
	resp, err := b.authed(ctx, http.MethodPost, path, body)
	if err != nil {
		return "", broker.SecretMeta{}, err
	}
	cert, _ := resp.Data["signed_key"].(string)
	if cert == "" {
		return "", broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonBackendError, Err: fmt.Errorf("%s returned no signed_key", path)}
	}
	meta := b.correlation(ctx, broker.SecretMeta{Ref: ref, Provider: "ssh-ca"}, path, resp)
	if serial, _ := resp.Data["serial_number"].(string); serial != "" {
		meta.Scope = "serial:" + serial
	}
	return strings.TrimSpace(cert), meta, nil
}

// CheckSSHSignPath accepts only "<mount>sign/<role>" on an ssh mount. The ssh
// engine's other modes are refused: creds/<role> (OTP) hands the sandbox a
// password, and the rest are not signing endpoints.
func CheckSSHSignPath(mount, typ, path string) error {
	if typ != "ssh" {
		return &broker.ResolveError{Reason: broker.ReasonUnsupported, Err: fmt.Errorf("%s is on a %q mount, not ssh", path, typ)}
	}
	rest := strings.TrimPrefix(path, mount)
	role, ok := strings.CutPrefix(rest, "sign/")
	if !ok || role == "" || strings.Contains(role, "/") {
		return &broker.ResolveError{Reason: broker.ReasonUnsupported,
			Err: fmt.Errorf("%s is not an ssh signing path (<mount>/sign/<role>); OTP (creds/) and other ssh modes are refused", path)}
	}
	return nil
}
