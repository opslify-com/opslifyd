package broker

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/opslify-com/opslifyd/internal/secretref"
)

// F9.1 — backend registry + ref addressing.
//
// The daemon can hold more than one SecretBackend. A ref names its backend with
// a prefix ("vault:kv/data/ci#token"); a bare ref means the local vault, so
// everything configured before F9.1 resolves exactly as before. The grammar is
// internal/secretref.
//
// BackendRegistry is itself a SecretBackend (and SecretManager, SecretUpdater,
// SecretUpserter), so the broker, injection, connections and the consumer index
// keep their signatures: they are handed the registry where they were handed
// the vault.

var (
	// ErrUnsupported is returned for an operation a backend refuses — in v1, any
	// write or delete on an external backend. opslifyd reads from the operator's
	// secret manager; it does not manage it.
	ErrUnsupported = errors.New("broker: operation not supported by this backend")
	// ErrUnknownBackend is returned for a ref whose prefix names no registered
	// backend. It wraps ErrNotFound so existing callers fail closed the same way.
	ErrUnknownBackend = fmt.Errorf("%w: unknown secret backend", ErrNotFound)
)

// BackendKind identifies the implementation behind a registered name.
type BackendKind string

const (
	// KindLocal is the built-in local encrypted vault (F5.6).
	KindLocal BackendKind = "local"
	// KindVault is HashiCorp Vault / OpenBao (F9.2).
	KindVault BackendKind = "vault"
)

// BackendInfo is the metadata face of a registered backend. It carries no
// credential material.
type BackendInfo struct {
	Name string      `json:"name"`
	Kind BackendKind `json:"kind"`
}

type registeredBackend struct {
	kind    BackendKind
	backend SecretBackend
}

// BackendRegistry routes ref operations to named backends.
type BackendRegistry struct {
	mu       sync.RWMutex
	backends map[string]registeredBackend
}

// NewBackendRegistry returns a registry with local registered under the name "local".
// local must be non-nil: the local vault is the default battery and backend
// credentials (AppRole secret-ids, JWTs) are stored in it.
func NewBackendRegistry(local SecretBackend) *BackendRegistry {
	if local == nil {
		panic("broker: NewBackendRegistry requires the local backend")
	}
	return &BackendRegistry{backends: map[string]registeredBackend{
		secretref.Local: {kind: KindLocal, backend: local},
	}}
}

// Register adds an external backend under name. The name "local" is reserved,
// and a name may be registered once.
func (r *BackendRegistry) Register(name string, kind BackendKind, b SecretBackend) error {
	if b == nil {
		return fmt.Errorf("%w: backend %q is nil", ErrInvalidInput, name)
	}
	if _, err := secretref.Parse(name + ":x"); err != nil {
		return fmt.Errorf("%w: backend name %q: %v", ErrInvalidInput, name, err)
	}
	if name == secretref.Local {
		return fmt.Errorf("%w: backend name %q is reserved for the local vault", ErrInvalidInput, name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.backends[name]; ok {
		return fmt.Errorf("%w: backend %q", ErrExists, name)
	}
	r.backends[name] = registeredBackend{kind: kind, backend: b}
	return nil
}

// Unregister removes an external backend. The local vault cannot be removed.
// Callers must first check the consumer index (a referenced backend is removed
// only when forced, like an F5.11 secret).
func (r *BackendRegistry) Unregister(name string) error {
	if name == secretref.Local {
		return fmt.Errorf("%w: the local vault cannot be removed", ErrInvalidInput)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rb, ok := r.backends[name]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownBackend, name)
	}
	delete(r.backends, name)
	// Stop renewal and drop the backend's token: a removed backend must not keep
	// a live credential in memory.
	if ext, ok := rb.backend.(ExternalBackend); ok {
		ext.Close()
	}
	return nil
}

// External returns the named external backend, for health, test and describe.
func (r *BackendRegistry) External(name string) (ExternalBackend, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rb, ok := r.backends[name]
	if !ok {
		return nil, false
	}
	ext, ok := rb.backend.(ExternalBackend)
	return ext, ok
}

// Backends lists registered backends, sorted by name, local first.
func (r *BackendRegistry) Backends() []BackendInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]BackendInfo, 0, len(r.backends))
	for name, rb := range r.backends {
		out = append(out, BackendInfo{Name: name, Kind: rb.kind})
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Name == secretref.Local) != (out[j].Name == secretref.Local) {
			return out[i].Name == secretref.Local
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// route parses ref and returns the backend it names.
func (r *BackendRegistry) route(ref string) (secretref.Ref, registeredBackend, error) {
	p, err := secretref.Parse(ref)
	if err != nil {
		if strings.ContainsRune(ref, ':') || ref == "" {
			return secretref.Ref{}, registeredBackend{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		// A bare ref the current naming rule refuses is a LEGACY local ref (F5.6
		// keeps those resolvable and deletable on purpose). Hand it to the local
		// vault untouched; the vault decides, exactly as before F9.1.
		p = secretref.Ref{Backend: secretref.Local, Path: ref}
	}
	r.mu.RLock()
	rb, ok := r.backends[p.Backend]
	r.mu.RUnlock()
	if !ok {
		return secretref.Ref{}, registeredBackend{}, fmt.Errorf("%w: %q (ref %q)", ErrUnknownBackend, p.Backend, ref)
	}
	return p, rb, nil
}

// writable routes ref and refuses unless it addresses the local vault.
func (r *BackendRegistry) writable(ref, op string) (secretref.Ref, SecretBackend, error) {
	p, rb, err := r.route(ref)
	if err != nil {
		return secretref.Ref{}, nil, err
	}
	if !p.IsLocal() {
		return secretref.Ref{}, nil, fmt.Errorf("%w: cannot %s %q — opslifyd only reads from backend %q; %s it with that backend's own tooling (for Vault: `vault kv put`)",
			ErrUnsupported, op, ref, p.Backend, op)
	}
	return p, rb.backend, nil
}

// Get resolves ref on its backend. DAEMON-INTERNAL, like every Get. The
// returned meta.Ref is the canonical ref, so the audit trail names the backend.
func (r *BackendRegistry) Get(ctx context.Context, ref string) ([]byte, SecretMeta, error) {
	p, rb, err := r.route(ref)
	if err != nil {
		return nil, SecretMeta{}, err
	}
	v, meta, err := rb.backend.Get(ctx, p.BackendRef())
	if err != nil {
		return nil, SecretMeta{}, err
	}
	meta.Ref = p.String()
	if !p.IsLocal() {
		meta.Backend = p.Backend
	}
	return v, meta, nil
}

// Put writes to the local vault only.
func (r *BackendRegistry) Put(ctx context.Context, ref string, value []byte, meta PutMeta, overwrite bool) error {
	p, b, err := r.writable(ref, "write")
	if err != nil {
		return err
	}
	return b.Put(ctx, p.Path, value, meta, overwrite)
}

// Delete deletes from the local vault only.
func (r *BackendRegistry) Delete(ctx context.Context, ref string) error {
	p, b, err := r.writable(ref, "delete")
	if err != nil {
		return err
	}
	return b.Delete(ctx, p.Path)
}

// List lists the local vault. External backends are deliberately not
// enumerated: opslifyd cannot and should not list an operator's Vault. Refs on
// external backends appear in `secrets ls` through the consumer index, when a
// grant or connection references them.
func (r *BackendRegistry) List(ctx context.Context) ([]SecretMeta, error) {
	r.mu.RLock()
	local := r.backends[secretref.Local].backend
	r.mu.RUnlock()
	return local.List(ctx)
}

// Update rotates a local secret atomically (SecretUpdater).
func (r *BackendRegistry) Update(ctx context.Context, ref string, value []byte, meta PutMeta) error {
	p, b, err := r.writable(ref, "rotate")
	if err != nil {
		return err
	}
	u, ok := b.(SecretUpdater)
	if !ok {
		return fmt.Errorf("%w: this secret backend does not support atomic rotation", ErrDenied)
	}
	return u.Update(ctx, p.Path, value, meta)
}

// Upsert creates or replaces a local secret atomically (SecretUpserter).
func (r *BackendRegistry) Upsert(ctx context.Context, ref string, value []byte, meta PutMeta) (SecretMeta, bool, error) {
	p, b, err := r.writable(ref, "write")
	if err != nil {
		return SecretMeta{}, false, err
	}
	u, ok := b.(SecretUpserter)
	if !ok {
		return SecretMeta{}, false, fmt.Errorf("%w: this secret backend does not support atomic upsert", ErrDenied)
	}
	return u.Upsert(ctx, p.Path, value, meta)
}

var (
	_ SecretBackend  = (*BackendRegistry)(nil)
	_ SecretManager  = (*BackendRegistry)(nil)
	_ SecretUpdater  = (*BackendRegistry)(nil)
	_ SecretUpserter = (*BackendRegistry)(nil)
)
