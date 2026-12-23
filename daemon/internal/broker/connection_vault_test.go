package broker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/trace"
)

// certRunner is a fake runner that can also load key + certificate.
type certRunner struct {
	*fakeSSHRunner
	cmu       sync.Mutex
	certKey   []byte
	cert      string
	certDests []string
}

func (r *certRunner) AddKeyWithCert(_ context.Context, _ string, key []byte, cert string, dests []string, _ string) error {
	r.cmu.Lock()
	defer r.cmu.Unlock()
	r.certKey = append([]byte(nil), key...)
	r.cert = cert
	r.certDests = append([]string(nil), dests...)
	return nil
}

const seededCert = "ssh-ed25519-cert-v01@openssh.com AAAASEEDED-CERT-BODY"

// vaultSSH stands in for the backend registry with a Vault SSH CA behind it.
type vaultSSH struct {
	mu         sync.Mutex
	signErr    error
	mountErr   error
	pub        string
	principals []string
	ttl        time.Duration
	session    string
	mounts     map[string][2]string // ref -> mount, type
}

func (v *vaultSSH) Get(context.Context, string) ([]byte, SecretMeta, error) {
	return nil, SecretMeta{}, ErrNotFound
}

func (v *vaultSSH) MountOf(_ context.Context, ref string) (string, string, error) {
	if v.mountErr != nil {
		return "", "", v.mountErr
	}
	if m, ok := v.mounts[ref]; ok {
		return m[0], m[1], nil
	}
	if strings.HasPrefix(ref, "vault:ssh/") {
		return "ssh/", "ssh", nil
	}
	return "kv/", "kv", nil
}

func (v *vaultSSH) SignSSHKey(ctx context.Context, ref, pub string, principals []string, ttl time.Duration) (string, SecretMeta, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pub, v.principals, v.ttl, v.session = pub, principals, ttl, SessionIDFrom(ctx)
	if v.signErr != nil {
		return "", SecretMeta{}, v.signErr
	}
	return seededCert, SecretMeta{Ref: ref, Backend: "vault", Mount: "ssh/", Path: "ssh/sign/deploy", BackendRequestID: "req-sign", Scope: "serial:9"}, nil
}

func vaultSSHFixture(t *testing.T) (ConnectionSpec, SessionContext, *trace.MemSink) {
	spec, sc, _ := sshFixture(t)
	spec.SecretRef = "vault:ssh/sign/deploy"
	spec.Config["principals"] = "deploy ops"
	sink := trace.NewMemSink(nil)
	sc.TTL = 30 * time.Minute
	sc.Rec = trace.NewRecorder(sink, sc.SessionID, nil, nil)
	return spec, sc, sink
}

func TestVaultSignedSSHKeyStaysInTheAgent(t *testing.T) {
	spec, sc, sink := vaultSSHFixture(t)
	runner := &certRunner{fakeSSHRunner: okRunner()}
	be := &vaultSSH{}
	c, err := sshRegistry(runner).Build(spec, be)
	if err != nil {
		t.Fatal(err)
	}
	inj, closer, err := c.BuildForSession(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	// The sandbox gets the socket and nothing else.
	if len(inj.Env) != 1 || inj.Env["SSH_AUTH_SOCK"] == "" || len(inj.Files) != 0 {
		t.Fatalf("injection = %+v", inj)
	}
	// Vault was asked for a user cert for the connection's principals, bounded by
	// the session, labelled with the session.
	if strings.Join(be.principals, ",") != "deploy,ops" || be.ttl != 30*time.Minute || be.session != "s1" {
		t.Fatalf("sign request: principals=%v ttl=%v session=%q", be.principals, be.ttl, be.session)
	}
	// Key + cert went to the agent, under the same destination constraints.
	if runner.cert != seededCert || strings.Join(runner.certDests, ",") != "prod-web-01,prod-web-02" {
		t.Fatalf("agent got cert=%q dests=%v", runner.cert, runner.certDests)
	}
	if runner.addedKey != nil {
		t.Fatal("the uncertified AddKey path was used")
	}
	// The generated key is a real OpenSSH ed25519 key whose public half is the
	// one Vault signed.
	if kg, err := exec.LookPath("ssh-keygen"); err == nil {
		kf := filepath.Join(t.TempDir(), "k")
		if err := os.WriteFile(kf, runner.certKey, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(kg, "-y", "-f", kf).Output()
		if err != nil {
			t.Fatalf("ssh-keygen cannot read the generated key: %v", err)
		}
		gotPub := strings.Join(strings.Fields(string(out))[:2], " ")
		signedPub := strings.Join(strings.Fields(be.pub)[:2], " ")
		if gotPub != signedPub {
			t.Fatalf("agent key %q is not the key Vault signed %q", gotPub, signedPub)
		}
	}
	// The trace records the signing for audit correlation, never key or cert.
	evs, _, _ := sink.Export("s1")
	raw, _ := json.Marshal(evs)
	for _, secret := range []string{"OPENSSH PRIVATE KEY", "SEEDED-CERT", string(runner.certKey)} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("trace contains %q", secret)
		}
	}
	if len(evs) != 1 || evs[0].Type != trace.TypeCredResolve || evs[0].Payload["backend_request_id"] != "req-sign" ||
		evs[0].Payload["success"] != true || evs[0].Payload["cert_serial"] != "serial:9" {
		t.Fatalf("events = %+v", evs)
	}
	if err := closer.Close(); err != nil || !runner.stopped() {
		t.Fatalf("teardown: err=%v stopped=%v", err, runner.stopped())
	}
}

func TestVaultSignFailureFailsClosed(t *testing.T) {
	spec, sc, sink := vaultSSHFixture(t)
	runner := &certRunner{fakeSSHRunner: okRunner()}
	be := &vaultSSH{signErr: &ResolveError{Reason: ReasonSealed, Err: errors.New("Vault is sealed")}}
	c, _ := sshRegistry(runner).Build(spec, be)
	if _, _, err := c.BuildForSession(context.Background(), sc); err == nil || !strings.Contains(err.Error(), "ops-fleet") || !strings.Contains(err.Error(), "sealed") {
		t.Fatalf("err = %v; want a refusal naming the connection and the reason", err)
	}
	if runner.agentStarts != 0 {
		t.Fatal("an agent was started for a connection that could not be signed")
	}
	evs, _, _ := sink.Export("s1")
	if len(evs) != 1 || evs[0].Payload["success"] != false || evs[0].Payload["reason"] != ReasonSealed {
		t.Fatalf("events = %+v", evs)
	}
}

func TestVaultUnreachableDuringEngineCheckFailsClosed(t *testing.T) {
	spec, sc, _ := vaultSSHFixture(t)
	runner := &certRunner{fakeSSHRunner: okRunner()}
	c, _ := sshRegistry(runner).Build(spec, &vaultSSH{mountErr: errors.New("connection refused")})
	if _, _, err := c.BuildForSession(context.Background(), sc); err == nil {
		t.Fatal("built with Vault unreachable")
	}
	if runner.agentStarts != 0 {
		t.Fatal("agent started")
	}
}

func TestRunnerWithoutCertSupportIsRefused(t *testing.T) {
	spec, sc, _ := vaultSSHFixture(t)
	runner := okRunner()
	c, _ := sshRegistry(runner).Build(spec, &vaultSSH{})
	if _, _, err := c.BuildForSession(context.Background(), sc); err == nil {
		t.Fatal("loaded a Vault-signed key through a runner that cannot load its certificate")
	}
}

// A KV ref behind Vault is a stored private key: the F5.10 path, unchanged.
func TestVaultKVSSHKeyUsesTheStoredKeyPath(t *testing.T) {
	spec, sc, _ := sshFixture(t)
	spec.SecretRef = "vault:kv/data/ssh#private_key"
	runner := okRunner()
	be := &kvAndMounts{vaultSSH: &vaultSSH{}, value: sshPrivateKey}
	c, _ := sshRegistry(runner).Build(spec, be)
	_, closer, err := c.BuildForSession(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	if string(runner.addedKey) != sshPrivateKey {
		t.Fatal("stored key not loaded")
	}
}

type kvAndMounts struct {
	*vaultSSH
	value string
}

func (k *kvAndMounts) Get(context.Context, string) ([]byte, SecretMeta, error) {
	return []byte(k.value), SecretMeta{}, nil
}

func TestConnectionAddChecksTheEngine(t *testing.T) {
	store, err := NewConnectionStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	be := &vaultSSH{mounts: map[string][2]string{
		"vault:kubernetes/creds/deployer#service_account_token": {"kubernetes/", "kubernetes"},
		"vault:kubernetes/creds/deployer":                       {"kubernetes/", "kubernetes"},
		"vault:database/creds/ro":                               {"database/", "database"},
	}}
	svc, err := NewConnectionService(store, DefaultRegistry(okRunner()), be)
	if err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(kh, []byte("h ssh-ed25519 AAAA\n"), 0o644)
	ssh := func(ref, principals string) ConnectionSpec {
		cfg := map[string]string{"known_hosts_path": kh}
		if principals != "" {
			cfg["principals"] = principals
		}
		return ConnectionSpec{Name: "s", Kind: KindSSH, SecretRef: ref, Hosts: []string{"h"}, Config: cfg}
	}
	k8s := func(ref string) ConnectionSpec {
		return ConnectionSpec{Name: "k", Kind: KindKubernetes, SecretRef: ref, Hosts: []string{"api.example:6443"}}
	}
	http := func(ref string) ConnectionSpec {
		return ConnectionSpec{Name: "h", Kind: KindHTTP, SecretRef: ref, Hosts: []string{"api.example"}}
	}
	for name, tc := range map[string]struct {
		spec ConnectionSpec
		ok   bool
	}{
		"ssh sign":               {ssh("vault:ssh/sign/deploy", "deploy"), true},
		"ssh sign no principals": {ssh("vault:ssh/sign/deploy", ""), false},
		"ssh otp":                {ssh("vault:ssh/creds/otp", "deploy"), false},
		"ssh kv key":             {ssh("vault:kv/data/ssh#key", ""), true},
		"k8s engine":             {k8s("vault:kubernetes/creds/deployer#service_account_token"), true},
		"k8s engine no field":    {k8s("vault:kubernetes/creds/deployer"), false},
		"k8s kv token":           {k8s("vault:kv/data/k8s#token"), true},
		"http kv":                {http("vault:kv/data/gl#token"), true},
		"http dynamic":           {http("vault:database/creds/ro"), false},
		"http local":             {http("gitlab-token"), true},
	} {
		err := svc.Validate(tc.spec)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
	}
}
