package broker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/opslify-com/opslifyd/internal/secretref"
	"github.com/opslify-com/opslifyd/internal/trace"
)

// F9.4 — ssh connections signed by Vault's SSH CA.
//
// For each session the daemon generates an ed25519 key IN MEMORY, has Vault
// sign its public half (user certificate, the connection's principals, TTL no
// longer than the session), and loads key + certificate into the session's
// agent under the same destination constraints as a stored key. The sandbox
// still receives only the agent socket. When the session ends the agent stops
// and the key is gone; the certificate expires on its own.

// SSHCertRunner loads a private key together with its certificate. It is
// separate from SSHRunner so a runner that cannot load certificates is a
// detectable condition (the connection fails closed) rather than a silent
// fallback to an uncertified key.
type SSHCertRunner interface {
	AddKeyWithCert(ctx context.Context, sockPath string, key []byte, cert string, destinations []string, knownHostsPath string) error
}

// vaultSigned reports whether this connection's ref is a Vault SSH CA signing
// path. A local or KV ref is a stored private key (the F5.10 path).
func (c *sshConnection) vaultSigned(ctx context.Context) (bool, error) {
	p, err := secretref.Parse(c.spec.SecretRef)
	if err != nil || p.IsLocal() {
		return false, nil
	}
	mi, ok := c.secrets.(MountInspector)
	if !ok {
		return false, nil
	}
	_, typ, err := mi.MountOf(ctx, c.spec.SecretRef)
	if err != nil {
		return false, err
	}
	return typ == "ssh", nil
}

// signedKey generates a session key and has the backend sign it. It returns the
// OpenSSH-encoded private key (caller zeroes it) and the certificate.
func (c *sshConnection) signedKey(ctx context.Context, sc SessionContext) ([]byte, string, error) {
	signer, ok := c.secrets.(SSHCertSigner)
	if !ok {
		return nil, "", fmt.Errorf("%w: ssh connection %q: the secret backend cannot sign ssh keys", ErrDenied, c.spec.Name)
	}
	principals := sshPrincipals(c.spec)
	if len(principals) == 0 {
		return nil, "", fmt.Errorf("%w: ssh connection %q signed by Vault needs config principals", ErrDenied, c.spec.Name)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("broker: generate session ssh key: %w", err)
	}
	defer Zeroize(priv)
	comment := "opslify-session-" + sc.SessionID
	cert, meta, err := signer.SignSSHKey(WithSessionID(ctx, sc.SessionID), c.spec.SecretRef,
		authorizedKey(pub, comment), principals, sc.TTL)
	c.recordSign(ctx, sc, meta, principals, err)
	if err != nil {
		return nil, "", fmt.Errorf("%w: ssh connection %q: vault could not sign the session key (%s): %v",
			ErrDenied, c.spec.Name, reasonOr(err, "sign_failed"), err)
	}
	return openSSHPrivateKey(pub, priv, comment), cert, nil
}

// recordSign emits a cred.resolve for the signing, with the correlation fields
// F9.5 checks against Vault's audit log. Never the key or the certificate.
func (c *sshConnection) recordSign(ctx context.Context, sc SessionContext, meta SecretMeta, principals []string, err error) {
	payload := map[string]any{
		"ref":              c.spec.SecretRef,
		"provider":         "ssh-ca",
		"policy_rule":      "connection:" + c.spec.Name,
		"success":          err == nil,
		"valid_principals": principals,
	}
	if sc.TTL > 0 {
		payload["cert_ttl"] = int64(sc.TTL.Seconds())
	}
	if err != nil {
		payload["reason"] = reasonOr(err, "sign_failed")
	} else {
		payload["backend"] = meta.Backend
		payload["path"] = meta.Path
		if meta.Mount != "" {
			payload["mount"] = meta.Mount
		}
		if meta.BackendRequestID != "" {
			payload["backend_request_id"] = meta.BackendRequestID
		}
		if meta.Scope != "" {
			payload["cert_serial"] = meta.Scope
		}
	}
	_ = sc.Rec.Emit(ctx, trace.TypeCredResolve, payload)
}

func reasonOr(err error, def string) string {
	if r := ReasonOf(err); r != "" {
		return r
	}
	return def
}

// --- OpenSSH encodings -----------------------------------------------------------

func sshString(b *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	b.Write(n[:])
	b.Write(s)
}

func ed25519Wire(pub ed25519.PublicKey) []byte {
	var b bytes.Buffer
	sshString(&b, []byte("ssh-ed25519"))
	sshString(&b, pub)
	return b.Bytes()
}

// authorizedKey renders "ssh-ed25519 <base64> <comment>".
func authorizedKey(pub ed25519.PublicKey, comment string) string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(ed25519Wire(pub)) + " " + comment
}

// openSSHPrivateKey encodes an unencrypted openssh-key-v1 private key, the
// format ssh-add reads. It lives only in daemon memory and in the moment it
// takes ssh-add to load it.
func openSSHPrivateKey(pub ed25519.PublicKey, priv ed25519.PrivateKey, comment string) []byte {
	var check [4]byte
	_, _ = rand.Read(check[:])
	var sec bytes.Buffer
	sec.Write(check[:])
	sec.Write(check[:])
	sshString(&sec, []byte("ssh-ed25519"))
	sshString(&sec, pub)
	sshString(&sec, priv) // seed || public, 64 bytes
	sshString(&sec, []byte(comment))
	for i := byte(1); sec.Len()%8 != 0; i++ {
		sec.WriteByte(i)
	}
	var b bytes.Buffer
	b.WriteString("openssh-key-v1\x00")
	sshString(&b, []byte("none"))
	sshString(&b, []byte("none"))
	sshString(&b, nil)
	b.Write([]byte{0, 0, 0, 1})
	sshString(&b, ed25519Wire(pub))
	sshString(&b, sec.Bytes())
	Zeroize(sec.Bytes())
	out := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b.Bytes()})
	Zeroize(b.Bytes())
	return out
}

// --- real runner -------------------------------------------------------------------

// AddKeyWithCert loads key + certificate with destination constraints.
//
// ssh-add reads a certificate only from "<keyfile>-cert.pub", so this is the
// one place a key touches disk: a fresh 0700 directory the daemon owns, outside
// the workspace and outside the socket directory the sandbox can reach. The key
// file is overwritten and both files removed as soon as ssh-add returns. The
// key is per-session and its certificate expires with the session, which is
// what makes that window acceptable where it is not for a stored key.
func (realSSHRunner) AddKeyWithCert(ctx context.Context, sockPath string, key []byte, cert string, destinations []string, knownHostsPath string) error {
	if len(destinations) == 0 {
		return fmt.Errorf("refusing to add a key with no destination constraint")
	}
	dir, err := os.MkdirTemp("", "opslify-sshkey-")
	if err != nil {
		return fmt.Errorf("create key dir: %w", err)
	}
	keyPath := filepath.Join(dir, "id")
	defer func() {
		if f, err := os.OpenFile(keyPath, os.O_WRONLY, 0); err == nil {
			_, _ = f.Write(make([]byte, len(key)))
			_ = f.Sync()
			_ = f.Close()
		}
		_ = os.RemoveAll(dir)
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		return fmt.Errorf("write session key: %w", err)
	}
	if err := os.WriteFile(keyPath+"-cert.pub", []byte(cert+"\n"), 0o600); err != nil {
		return fmt.Errorf("write session certificate: %w", err)
	}
	args := []string{"-H", knownHostsPath}
	for _, d := range destinations {
		args = append(args, "-h", d)
	}
	args = append(args, keyPath)
	cmd := exec.CommandContext(ctx, "ssh-add", args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sockPath)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh-add failed: %w (stderr suppressed)", err)
	}
	return nil
}
