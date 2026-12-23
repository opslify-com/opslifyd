package hcvault

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
)

// F9.3 — dynamic secrets. A path is dynamic when its MOUNT is a secrets engine
// that mints leased credentials. The mount type is asked of Vault through
// sys/internal/ui/mounts/<path> — the endpoint the vault CLI itself uses, which
// any token with a capability on the path may call — never guessed from the
// path's spelling.

// dynamicEngines are the mount types whose reads mint a lease. F9.3 injects aws
// and database; kubernetes and ssh are leased here too, and injected by F9.4.
var dynamicEngines = map[string]bool{
	"aws": true, "database": true, "kubernetes": true, "ssh": true,
	"gcp": true, "azure": true, "consul": true, "nomad": true, "rabbitmq": true,
}

type mountCache struct {
	mu     sync.Mutex
	byPath map[string]string // mount path ("aws/") -> type ("aws")
}

func (c *mountCache) lookup(path string) (mount, typ string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for mp, t := range c.byPath {
		if strings.HasPrefix(path, mp) && len(mp) > len(mount) {
			mount, typ = mp, t
		}
	}
	return mount, typ, mount != ""
}

func (c *mountCache) store(mountPath, typ string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byPath == nil {
		c.byPath = map[string]string{}
	}
	c.byPath[mountPath] = typ
}

// mountType returns the secrets-engine type serving path.
func (b *Backend) mountType(ctx context.Context, path string) (string, error) {
	_, typ, err := b.mountOf(ctx, path)
	return typ, err
}

// mountOf returns the mount path ("aws/") and engine type serving path.
func (b *Backend) mountOf(ctx context.Context, path string) (string, string, error) {
	if mp, t, ok := b.mounts.lookup(path); ok {
		return mp, t, nil
	}
	resp, err := b.authed(ctx, http.MethodGet, "sys/internal/ui/mounts/"+path, nil)
	if err != nil {
		return "", "", fmt.Errorf("cannot determine the secrets engine for %s: %w", path, err)
	}
	typ, _ := resp.Data["type"].(string)
	mp, _ := resp.Data["path"].(string)
	if typ == "" || mp == "" {
		return "", "", &broker.ResolveError{Reason: broker.ReasonBackendError, Err: fmt.Errorf("vault did not report a mount for %s", path)}
	}
	b.mounts.store(mp, typ)
	return mp, typ, nil
}

// IsDynamic reports whether ref is served by a leasing secrets engine.
func (b *Backend) IsDynamic(ctx context.Context, ref string) (bool, error) {
	path, _, _ := strings.Cut(ref, "#")
	typ, err := b.mountType(ctx, path)
	if err != nil {
		return false, err
	}
	return dynamicEngines[typ], nil
}

// Lease mints a credential. For the aws engine a TTL is requested (STS-backed
// roles honour it; IAM-user roles use the role's TTL, and the lease is revoked
// at session end either way). Other engines issue the role's TTL.
func (b *Backend) Lease(ctx context.Context, ref string, ttl time.Duration) ([]byte, broker.Lease, broker.SecretMeta, error) {
	path, field, _ := strings.Cut(ref, "#")
	typ, err := b.mountType(ctx, path)
	if err != nil {
		return nil, broker.Lease{}, broker.SecretMeta{}, err
	}
	if !dynamicEngines[typ] {
		return nil, broker.Lease{}, broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonUnsupported,
			Err: fmt.Errorf("%s is on a %q mount, which issues no leases", path, typ)}
	}
	var resp *vaultResponse
	switch {
	case typ == "kubernetes":
		// F9.4: the kubernetes engine mints a service-account token with a write
		// naming the namespace (from the connection) and a TTL (≤ the session).
		body := map[string]string{}
		if ns := broker.LeaseParamsFrom(ctx)["kubernetes_namespace"]; ns != "" {
			body["kubernetes_namespace"] = ns
		} else {
			return nil, broker.Lease{}, broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonUnsupported,
				Err: fmt.Errorf("%s is a kubernetes engine role; it is leased only through a kubernetes connection, which names the namespace", path)}
		}
		if ttl > 0 {
			body["ttl"] = fmt.Sprintf("%ds", int64(ttl.Seconds()))
		}
		resp, err = b.authed(ctx, http.MethodPost, path, body)
	case typ == "ssh":
		// SSH certificates are signed, not leased (F9.4 SignSSHKey); ssh/creds is
		// OTP, which would put a credential in the sandbox.
		return nil, broker.Lease{}, broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonUnsupported,
			Err: fmt.Errorf("%s is on an ssh mount: use it as an ssh connection with a <mount>/sign/<role> ref", path)}
	case typ == "aws" && ttl > 0:
		resp, err = b.authed(ctx, http.MethodPost, path, map[string]string{"ttl": fmt.Sprintf("%ds", int64(ttl.Seconds()))})
	default:
		resp, err = b.authed(ctx, http.MethodGet, path, nil)
	}
	if err != nil {
		return nil, broker.Lease{}, broker.SecretMeta{}, err
	}
	if resp.LeaseID == "" {
		return nil, broker.Lease{}, broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonBackendError,
			Err: fmt.Errorf("%s returned no lease; refusing an untracked dynamic credential", path)}
	}
	now := b.now().UTC()
	l := broker.Lease{ID: resp.LeaseID, IssuedAt: now, Renewable: resp.Renewable,
		ExpiresAt: now.Add(time.Duration(resp.LeaseDuration) * time.Second)}
	var value []byte
	if field != "" {
		value, err = extract(resp.Data, field)
	} else {
		value, err = json.Marshal(resp.Data)
	}
	if err != nil {
		// The credential exists in Vault but cannot be used: revoke it now.
		_ = b.Revoke(ctx, resp.LeaseID)
		return nil, broker.Lease{}, broker.SecretMeta{}, err
	}
	return value, l, b.correlation(ctx, broker.SecretMeta{Ref: ref, Provider: typ}, path, resp), nil
}

// Revoke revokes one lease. A lease Vault no longer knows is already gone.
func (b *Backend) Revoke(ctx context.Context, leaseID string) error {
	if leaseID == "" {
		return nil
	}
	_, err := b.authed(ctx, http.MethodPut, "sys/leases/revoke", map[string]string{"lease_id": leaseID})
	if err == nil {
		return nil
	}
	if broker.ReasonOf(err) == broker.ReasonNotFound || strings.Contains(err.Error(), "invalid lease") {
		return nil
	}
	return err
}

// MountOf reports the mount path and engine type serving ref (F9.4: used to
// check a connection's ref at add time).
func (b *Backend) MountOf(ctx context.Context, ref string) (string, string, error) {
	path, _, _ := strings.Cut(ref, "#")
	return b.mountOf(ctx, path)
}

var (
	_ broker.LeasingBackend = (*Backend)(nil)
	_ broker.MountInspector = (*Backend)(nil)
	_ broker.SSHCertSigner  = (*Backend)(nil)
)
