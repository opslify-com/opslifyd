// Package backends is the F9.1 operator surface over external secret backends:
// it loads backends.yaml at startup, registers each backend with the broker's
// BackendRegistry, and adds, tests and removes backends at runtime.
//
// Backends are DAEMON configuration only. They live in /etc/opslify/backends.yaml,
// never in a workspace or policy file, because a backend decides where the
// daemon sends its own machine credential: an agent-writable file that could
// add one could point the daemon's Vault login at an attacker.
package backends

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/hcvault"
	"github.com/opslify-com/opslifyd/internal/secretref"
)

// DefaultPath is the production backends file.
const DefaultPath = "/etc/opslify/backends.yaml"

// healthTimeout bounds one backend's health probe in a listing.
const healthTimeout = 3 * time.Second

var (
	// ErrTestFailed is returned by Add when the new backend does not pass its
	// connectivity test; nothing is saved or registered.
	ErrTestFailed = errors.New("backends: backend failed its test")
)

type file struct {
	Backends []hcvault.Config `yaml:"backends"`
}

// Load reads and validates path. A missing file means no external backends. The
// file must be a regular file that only its owner can write: it names where the
// daemon sends its machine credential.
func Load(path string) ([]hcvault.Config, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("backends: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("backends: %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("backends: %s is writable by group or others (mode %s); it decides where the daemon sends its Vault credential — chmod 644", path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("backends: %w", err)
	}
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("backends: %s: %w", path, err)
	}
	seen := map[string]bool{}
	for i := range f.Backends {
		c := &f.Backends[i]
		if err := c.Validate(); err != nil {
			return nil, fmt.Errorf("backends: %s: %w", path, err)
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("backends: %s: backend %q is defined twice", path, c.Name)
		}
		seen[c.Name] = true
	}
	return f.Backends, nil
}

// Save writes cfgs atomically (temp file + rename), mode 0644.
func Save(path string, cfgs []hcvault.Config) error {
	sorted := append([]hcvault.Config(nil), cfgs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var buf bytes.Buffer
	buf.WriteString("# opslifyd external secret backends (F9.1). Daemon config only; holds no secrets.\n")
	buf.WriteString("# Managed by `opslify backend add|rm`; hand edits take effect on daemon restart.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(file{Backends: sorted}); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".backends-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// View is a backend as `opslify backend ls` shows it. It carries no credential.
type View struct {
	Name string             `json:"name"`
	Kind broker.BackendKind `json:"kind"`
	broker.BackendDescription
	Health     *broker.BackendHealth `json:"health,omitempty"`
	References int                   `json:"references"`
	// PendingRevocations counts F9.3 leases on this backend whose revocation has
	// not yet succeeded (retried in the background). Non-zero needs attention.
	PendingRevocations int `json:"pending_revocations,omitempty"`
}

// Service manages external backends.
type Service struct {
	path      string
	reg       *broker.BackendRegistry
	readLocal hcvault.ReadLocal
	log       *slog.Logger

	mu        sync.Mutex // serialises Add/Remove (file + registry together)
	cfgs      map[string]hcvault.Config
	consumers *broker.ConsumerIndex
	pending   func() map[string]int
}

// SetPendingRevocations wires the F9.3 lease manager's pending count.
func (s *Service) SetPendingRevocations(f func() map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = f
}

// NewService loads path and registers and starts every backend in it. A
// backend that cannot be constructed (bad CA bundle, invalid config) aborts
// startup: a configured backend that silently is not there would turn into
// confusing resolve failures later.
func NewService(path string, reg *broker.BackendRegistry, readLocal hcvault.ReadLocal, log *slog.Logger) (*Service, error) {
	if log == nil {
		log = slog.Default()
	}
	cfgs, err := Load(path)
	if err != nil {
		return nil, err
	}
	s := &Service{path: path, reg: reg, readLocal: readLocal, log: log, cfgs: map[string]hcvault.Config{}}
	for _, c := range cfgs {
		if err := s.register(c); err != nil {
			return nil, err
		}
		s.cfgs[c.Name] = c
	}
	return s, nil
}

// SetConsumers wires the consumer index (it is built after the service, because
// connections and policy layers are).
func (s *Service) SetConsumers(ci *broker.ConsumerIndex) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consumers = ci
}

func (s *Service) register(c hcvault.Config) error {
	b, err := hcvault.New(c, s.readLocal, s.log)
	if err != nil {
		return err
	}
	if err := s.reg.Register(c.Name, broker.BackendKind(c.Kind), b); err != nil {
		b.Close()
		return err
	}
	b.Start()
	s.log.Info("F9.2 secret backend registered", "backend", c.Name, "kind", c.Kind, "address", c.Address, "auth", c.Auth.Method)
	return nil
}

// Close stops every external backend.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.cfgs {
		_ = s.reg.Unregister(name)
	}
}

// List returns every backend (local first) with health and reference counts.
// External health probes run concurrently, each bounded.
func (s *Service) List(ctx context.Context) ([]View, error) {
	s.mu.Lock()
	ci, pendingFn := s.consumers, s.pending
	s.mu.Unlock()
	pending := map[string]int{}
	if pendingFn != nil {
		pending = pendingFn()
	}
	var refs map[string][]broker.Consumer
	if ci != nil {
		all, err := ci.All()
		if err != nil {
			return nil, err
		}
		refs = all
	}
	counts := map[string]int{}
	for ref := range refs {
		p, err := secretref.Parse(ref)
		if err != nil {
			continue
		}
		counts[p.Backend]++
	}
	infos := s.reg.Backends()
	out := make([]View, len(infos))
	var wg sync.WaitGroup
	for i, info := range infos {
		out[i] = View{Name: info.Name, Kind: info.Kind, References: counts[info.Name], PendingRevocations: pending[info.Name]}
		ext, ok := s.reg.External(info.Name)
		if !ok {
			out[i].BackendDescription = broker.BackendDescription{AuthMethod: "local master key"}
			continue
		}
		out[i].BackendDescription = ext.Describe()
		wg.Add(1)
		go func() {
			defer wg.Done()
			hctx, cancel := context.WithTimeout(ctx, healthTimeout)
			defer cancel()
			h := ext.Health(hctx)
			out[i].Health = &h
		}()
	}
	wg.Wait()
	return out, nil
}

// Test runs the named backend's connectivity steps.
func (s *Service) Test(ctx context.Context, name string) ([]broker.TestStep, error) {
	ext, ok := s.reg.External(name)
	if !ok {
		if name == secretref.Local {
			return []broker.TestStep{{Name: "local", OK: true, Detail: "the local vault is opened at startup; it is healthy if the daemon is running"}}, nil
		}
		return nil, fmt.Errorf("%w: %q", broker.ErrUnknownBackend, name)
	}
	return ext.Test(ctx), nil
}

// Add validates c, builds the backend, TESTS it (reach, authenticate, refuse a
// root token), and only then registers it and saves the file. A backend that
// fails its test is not saved, so a typo cannot leave a broken entry behind.
func (s *Service) Add(ctx context.Context, c hcvault.Config) (View, []broker.TestStep, error) {
	if err := c.Validate(); err != nil {
		return View{}, nil, fmt.Errorf("%w: %v", broker.ErrInvalidInput, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.cfgs[c.Name]; ok {
		return View{}, nil, fmt.Errorf("%w: backend %q", broker.ErrExists, c.Name)
	}
	b, err := hcvault.New(c, s.readLocal, s.log)
	if err != nil {
		return View{}, nil, fmt.Errorf("%w: %v", broker.ErrInvalidInput, err)
	}
	steps := b.Test(ctx)
	for _, st := range steps {
		if !st.OK {
			b.Close()
			return View{}, steps, fmt.Errorf("%w: step %q: %s", ErrTestFailed, st.Name, st.Detail)
		}
	}
	if err := s.reg.Register(c.Name, broker.BackendKind(c.Kind), b); err != nil {
		b.Close()
		return View{}, steps, err
	}
	next := s.snapshotLocked()
	next = append(next, c)
	if err := Save(s.path, next); err != nil {
		_ = s.reg.Unregister(c.Name)
		return View{}, steps, fmt.Errorf("backends: save %s: %w", s.path, err)
	}
	s.cfgs[c.Name] = c
	b.Start()
	s.log.Info("F9.1 backend added", "audit", true, "backend", c.Name, "kind", c.Kind, "address", c.Address, "auth", c.Auth.Method)
	return View{Name: c.Name, Kind: broker.BackendKind(c.Kind), BackendDescription: b.Describe()}, steps, nil
}

// Remove unregisters and forgets a backend. It REFUSES while a grant or
// connection still references a ref on it, unless force is set — the same rule
// as deleting a local secret (F5.11), and for the same reason.
func (s *Service) Remove(ctx context.Context, name string, force bool) (map[string][]broker.Consumer, error) {
	if name == secretref.Local {
		return nil, fmt.Errorf("%w: the local vault cannot be removed", broker.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.cfgs[name]; !ok {
		return nil, fmt.Errorf("%w: %q", broker.ErrUnknownBackend, name)
	}
	var refs map[string][]broker.Consumer
	if s.consumers != nil {
		var err error
		refs, err = s.consumers.OfBackend(name)
		if err != nil && !force {
			// Fail closed: an index we cannot read might be hiding a consumer.
			return nil, fmt.Errorf("%w: cannot determine what references backend %q: %v", broker.ErrInUse, name, err)
		}
	}
	if len(refs) > 0 && !force {
		names := make([]string, 0, len(refs))
		for r := range refs {
			names = append(names, r)
		}
		sort.Strings(names)
		return refs, fmt.Errorf("%w: backend %q is referenced by %d ref(s): %v; remove those grants/connections or pass --force", broker.ErrInUse, name, len(names), names)
	}
	next := make([]hcvault.Config, 0, len(s.cfgs))
	for n, c := range s.cfgs {
		if n != name {
			next = append(next, c)
		}
	}
	if err := Save(s.path, next); err != nil {
		return nil, fmt.Errorf("backends: save %s: %w", s.path, err)
	}
	delete(s.cfgs, name)
	_ = s.reg.Unregister(name)
	s.log.Info("F9.1 backend removed", "audit", true, "backend", name, "forced", force, "references", len(refs))
	return refs, nil
}

func (s *Service) snapshotLocked() []hcvault.Config {
	out := make([]hcvault.Config, 0, len(s.cfgs))
	for _, c := range s.cfgs {
		out = append(out, c)
	}
	return out
}
