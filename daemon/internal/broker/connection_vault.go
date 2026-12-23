package broker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/opslify-com/opslifyd/internal/secretref"
)

// F9.4 — connections backed by an external secret backend (Vault/OpenBao).
//
// A connection's secret_ref may be any F9.1 ref. A KV ref is read exactly as a
// local one. Two engines go further and issue a credential per session:
//
//	kubernetes  <mount>/creds/<role>#service_account_token — a service-account
//	            token leased per session (F9.3), injected at the proxy, revoked
//	            at session end;
//	ssh         <mount>/sign/<role> — Vault's SSH CA signs a key the daemon
//	            generated for the session; key and certificate live only in the
//	            daemon's agent.
//
// What the sandbox receives does not change for any kind.

// MountInspector reports which engine serves a ref. Implemented by the Vault
// backend and routed by the BackendRegistry.
type MountInspector interface {
	MountOf(ctx context.Context, ref string) (mount, typ string, err error)
}

// SSHCertSigner signs an SSH user public key (Vault SSH CA mode).
type SSHCertSigner interface {
	SignSSHKey(ctx context.Context, ref, publicKey string, principals []string, ttl time.Duration) (cert string, meta SecretMeta, err error)
}

// MountOf routes ref to its backend. A local ref is always static ("local").
func (r *BackendRegistry) MountOf(ctx context.Context, ref string) (string, string, error) {
	p, rb, err := r.route(ref)
	if err != nil {
		return "", "", err
	}
	if p.IsLocal() {
		return "", "local", nil
	}
	mi, ok := rb.backend.(MountInspector)
	if !ok {
		return "", "", fmt.Errorf("%w: backend %q cannot report engines", ErrUnsupported, p.Backend)
	}
	return mi.MountOf(ctx, p.BackendRef())
}

// SignSSHKey routes an ssh signing request to the ref's backend.
func (r *BackendRegistry) SignSSHKey(ctx context.Context, ref, publicKey string, principals []string, ttl time.Duration) (string, SecretMeta, error) {
	p, rb, err := r.route(ref)
	if err != nil {
		return "", SecretMeta{}, err
	}
	s, ok := rb.backend.(SSHCertSigner)
	if !ok || p.IsLocal() {
		return "", SecretMeta{}, fmt.Errorf("%w: backend %q does not sign ssh keys", ErrUnsupported, p.Backend)
	}
	cert, meta, err := s.SignSSHKey(ctx, p.BackendRef(), publicKey, principals, ttl)
	if err != nil {
		return "", SecretMeta{}, err
	}
	meta.Ref, meta.Backend = p.String(), p.Backend
	return cert, meta, nil
}

// --- lease parameters --------------------------------------------------------

type leaseParamsKey struct{}

// WithLeaseParams attaches engine parameters to a lease request (the kubernetes
// engine needs the namespace the token is minted in).
func WithLeaseParams(ctx context.Context, p map[string]string) context.Context {
	return context.WithValue(ctx, leaseParamsKey{}, p)
}

// LeaseParamsFrom returns the lease parameters of ctx (nil when none).
func LeaseParamsFrom(ctx context.Context) map[string]string {
	p, _ := ctx.Value(leaseParamsKey{}).(map[string]string)
	return p
}

// LeaseParamser is implemented by a connection kind whose ref may be a leased
// engine role that needs parameters to lease (kubernetes: the namespace).
type LeaseParamser interface {
	LeaseParams() map[string]string
}

// --- add-time check ------------------------------------------------------------

// backendCheckTimeout bounds the engine lookup a connection add makes.
const backendCheckTimeout = 10 * time.Second

// checkBackendRef checks a connection's external ref against the engine that
// serves it, so a ref that could never work (or would put a credential in the
// sandbox) is refused at add time rather than at session start:
//
//	http        static secrets only (a header value is read, not leased);
//	kubernetes  static, or a kubernetes engine creds/<role> with a #field;
//	ssh         static (a private key), or an ssh engine sign/<role>. OTP
//	            (creds/<role>) is refused: it hands the sandbox a password.
//
// A local ref, or a resolver that cannot report engines, is not checked here.
func checkBackendRef(spec ConnectionSpec, secrets SecretResolver) error {
	mi, ok := secrets.(MountInspector)
	if !ok {
		return nil
	}
	p, err := secretref.Parse(spec.SecretRef)
	if err != nil || p.IsLocal() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), backendCheckTimeout)
	defer cancel()
	mount, typ, err := mi.MountOf(ctx, spec.SecretRef)
	if err != nil {
		return fmt.Errorf("%w: connection %q: cannot check %s against its backend: %v", ErrInvalidInput, spec.Name, spec.SecretRef, err)
	}
	return checkEngineForKind(spec, p, mount, typ)
}

// staticEngines are the mount types read as stored values.
var staticEngines = map[string]bool{"kv": true, "generic": true, "cubbyhole": true}

func checkEngineForKind(spec ConnectionSpec, p secretref.Ref, mount, typ string) error {
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%w: connection %q: "+format, append([]any{ErrInvalidInput, spec.Name}, a...)...)
	}
	if staticEngines[typ] {
		return nil
	}
	rest := strings.TrimPrefix(p.Path, mount)
	switch {
	case spec.Kind == KindKubernetes && typ == "kubernetes":
		role, ok := strings.CutPrefix(rest, "creds/")
		if !ok || role == "" || strings.Contains(role, "/") {
			return refuse("%s is not a kubernetes engine creds/<role> path", spec.SecretRef)
		}
		if p.Field == "" {
			return refuse("%s needs #service_account_token (the field the proxy injects)", spec.SecretRef)
		}
		return nil
	case spec.Kind == KindSSH && typ == "ssh":
		if role, ok := strings.CutPrefix(rest, "sign/"); !ok || role == "" || strings.Contains(role, "/") || p.Field != "" {
			return refuse("%s is not an ssh signing path (<mount>/sign/<role>, no #field); ssh OTP (creds/) is refused because it puts a password in the sandbox", spec.SecretRef)
		}
		if len(sshPrincipals(spec)) == 0 {
			return refuse("an ssh connection signed by Vault needs config principals=<user>[,<user>...]")
		}
		return nil
	}
	return refuse("%s is served by a %q engine, which a %s connection cannot use", spec.SecretRef, typ, spec.Kind)
}

// sshPrincipals returns the principals an ssh connection's certificate names,
// separated by commas or spaces (the CLI's --config splits on commas, so
// `--config "principals=deploy ops"` is the documented form).
func sshPrincipals(spec ConnectionSpec) []string {
	return strings.FieldsFunc(spec.Config["principals"], func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
}
