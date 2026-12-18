# Opslifyd — Architecture & Diagrams

All diagrams are Mermaid so agents can parse them. This is the shared mental model every agent must hold for the **secure execution sandbox + credential broker** product.

---

## 0. Repo layout (locked)

All Go code lives under **`daemon/`** so the repo root stays docs-first. Module path is `github.com/opslify-com/opslifyd`; the module root is `daemon/` (that's where `go.mod`/`go.sum` live). Run all `go` commands from `daemon/`; CI uses `working-directory: daemon`.

```
opslifyd/
├── spec/                # product + agent specs (goal/mission/architecture/roadmap/phases/best-practices/tools)
├── docs/                # user documentation (MkDocs)
├── .github/workflows/   # CI (validate + integration + docs + release)
└── daemon/              # the Go module
    ├── go.mod  go.sum
    ├── cmd/{opslifyd,opslify}/   # daemon + CLI entrypoints
    └── internal/
        ├── session/ env/ install/ escape/      # sandbox lifecycle + toolchain
        ├── broker/                             # SecretBackend, vault, adapters, connections
        ├── egressproxy/ regproxy/ sshagent/    # credential-blind boundaries
        ├── policy/ trace/ mcp/ uiguard/ wssync/
        └── ...
```

## 1. Stack (locked)

| Concern | Choice | Why |
|---|---|---|
| Language | **Go** | gVisor, Podman bindings, cosign/sigstore, MCP SDK, Vault API client (`github.com/hashicorp/vault/api`) are all Go |
| Secret-critical paths | **Go**, with `Zeroize` + narrow interfaces (Rust remains an option for the proxy core) | Broker and proxy shipped in Go; the weaker GC guarantee is documented in `broker.Zeroize` |
| Container engine | **Podman** (rootless) | Daemonless, rootless-by-default; no root Docker daemon |
| OCI runtime (default) | **gVisor / `runsc`** | Independent user-space kernel, no KVM needed |
| OCI runtime (compat) | **runc** | Fallback for tools gVisor breaks |
| OCI runtime (high, later) | **Kata**, then **Firecracker** | microVM boundary |
| Env composer | **Nix + devbox** | Reproducible; `flake.lock` = SBOM/attestation |
| Image signing / SBOM | **cosign / sigstore**, **syft** | Signed, digest-pinned toolchains |
| Secret backends | **Local encrypted vault** (default) · **HashiCorp Vault / OpenBao** (P9, first external) | Zero-dependency default; Vault-first for teams that already run it |
| Egress | **nftables default-deny + DNS pinning** + **L7 proxy** (TLS-terminate for inject targets, SNI pass-through elsewhere) | Credentials are added after traffic leaves the sandbox |
| Trace hashing / signing | **SHA-256 hash chain**, **Ed25519** | Tamper-evident, offline-verifiable |
| Local UI | **Go `embed.FS` SPA + xterm.js**; TUI via **Bubble Tea** | Zero-install, localhost-only, token-authenticated (F7.1) |
| Policy | **YAML + JSON-schema validation** | Line-level errors |
| Transport (daemon API) | **REST over Unix socket** `/run/opslify/opslifyd.sock` | Local, permissioned (0660, group `opslify`) |
| MCP | **official Go SDK** | Thin layer over the daemon API |

---

## 2. System overview

```mermaid
flowchart TB
    subgraph host["Developer machine / self-hosted node"]
        cli["opslify CLI"]
        mcp["opslifyd mcp (stdio)"]
        agent["AI agent (Claude Code, any MCP client)"]

        subgraph daemon["opslifyd daemon — the ONLY executor"]
            api["REST API (Unix socket)"]
            sm["Session Manager + TTL reaper + warm pool"]
            env["EnvBuilder (Nix/devbox)"]
            policy["Policy engine + approval gates"]
            trace["TraceSink (hash chain + Ed25519)"]
            subgraph broker["Credential broker"]
                resolve["Resolver (policy-gated)"]
                adapters["Adapters: AWS/GCP/Azure, OAuth2"]
                conns["Connections: http · kubernetes · ssh"]
                backends["SecretBackend registry"]
            end
            proxy["L7 egress proxy (per session)"]
            regproxy["Registry proxy (pip/npm/go)"]
            sshag["ssh-agent proxy (sign only)"]
            ui["Local UI (embed.FS)"]
        end

        subgraph sess["Per-session sandbox (gVisor default)"]
            tool["signed read-only toolchain"]
            ws["writable /workspace"]
        end

        localvault["local vault.db (encrypted)"]
        keyring["OS keyring"]
    end

    vault[("HashiCorp Vault / OpenBao<br/>KV v2 · AWS · database · SSH engines")]
    upstream["allowlisted upstreams<br/>(cloud APIs, git, k8s API, ssh hosts)"]

    agent --> mcp --> api
    cli --> api
    api --> sm --> sess
    sm --> env --> tool
    sm --> policy
    sm --> trace
    ui --> api
    resolve --> policy
    resolve --> backends
    backends --> localvault
    localvault --> keyring
    backends -->|"P9: AppRole / JWT / k8s auth,<br/>leases"| vault
    resolve --> adapters
    resolve --> conns
    sess -->|"HTTPS_PROXY"| proxy -->|"header injected here"| upstream
    sess --> regproxy --> upstream
    sess -->|"SSH_AUTH_SOCK"| sshag --> upstream
    resolve --> trace
```

**The one rule:** credentials flow from a backend into the daemon, and from the daemon to an upstream. They never flow into the sandbox. What the sandbox gets is listed per mechanism in [§5](#5-what-the-sandbox-receives).

---

## 3. Session lifecycle

```mermaid
sequenceDiagram
    participant A as Agent (MCP)
    participant D as Daemon (executor)
    participant P as Policy
    participant B as Broker
    participant V as Backend (local vault / HashiCorp Vault)
    participant S as Sandbox
    participant T as TraceSink

    A->>D: session_create {mode, tier}
    D->>P: resolve policy (creds grants, egress, gates)
    D->>B: build per-session proxy, connections, creds endpoint
    B->>V: (dynamic) lease credentials for this session
    D->>S: create sandbox: RO toolchain, RW /workspace, proxy env, CA, KUBECONFIG, SSH_AUTH_SOCK
    D->>T: session.start (image_digest + toolchain_lock + policy_hash)
    A->>D: exec {argv}
    D->>P: check argv (allow / approval_required / deny)
    D->>B: resolve granted refs needed at spawn (env-injected adapters only)
    B->>V: read / lease
    B-->>D: scoped short-lived credential (zeroed after inject)
    D->>T: cred.resolve {ref, backend, scope, ttl, lease_id?}
    D->>S: spawn process
    S->>B: HTTPS via proxy → header injected upstream
    S-->>D: stdout/stderr + exit code
    D->>T: exec.output (redacted) + exec.end
    A->>D: session_end
    D->>B: close proxy / agents / listeners
    B->>V: revoke session leases
    D->>T: cred.revoke + session.end + seal chain (Ed25519)
```

---

## 4. Credential resolution (Vault-first, P9)

```mermaid
flowchart LR
    ref["secret ref<br/>e.g. vault:aws/creds/deploy"] --> grant{"policy creds grant<br/>for this session?"}
    grant -- no --> deny["deny + cred.resolve{success:false}"]
    grant -- yes --> backend{"backend kind"}
    backend -- local --> lv["local vault: decrypt in-daemon"]
    backend -- vault KV v2 --> kv["read secret version<br/>(cached token, no value cache)"]
    backend -- vault dynamic --> dyn["lease per session<br/>(AWS / database / SSH engine)"]
    lv --> use
    kv --> use
    dyn --> lease["lease registry<br/>revoke at session end"] --> use
    use["inject at boundary:<br/>proxy header · creds endpoint ·<br/>kubeconfig proxy · ssh-agent"] --> audit["cred.resolve<br/>{ref, backend, lease_id, vault request_id}"]
```

The daemon authenticates to Vault with its **own** machine identity (AppRole, JWT/OIDC, or Kubernetes auth). A session never gets a Vault token, and the agent never learns the Vault address. See [phases/p9-vault-first/](phases/p9-vault-first/README.md).

---

## 5. What the sandbox receives

Every credential mechanism must answer this in one line, and the answer must be useless off this host.

| Mechanism | Feature | Sandbox receives | Audit event |
|---|---|---|---|
| HTTP header injection | F5.2 / F5.7 / F5.10 `http` | nothing (header added at the proxy) | `cred.resolve` |
| AWS container creds endpoint | F5.1 / F5.3 | a 15-min scoped STS credential, fetched on demand | `cred.resolve` |
| GCP / Azure | F5.3 | short-lived scoped token in env at spawn | `cred.resolve` |
| Private registries | F5.5 | an index URL pointing at the daemon proxy | `pkg.install` |
| Kubernetes | F5.10 `kubernetes` | a kubeconfig with **no credential**, pointing at the session proxy | `k8s.request` |
| SSH | F5.10 `ssh` | an agent socket — **signatures only**, destination-constrained | `ssh.sign` |
| Vault dynamic secrets | F9.3 | whatever the mechanism above receives; the lease never enters the sandbox | `cred.resolve` + `cred.revoke` |

**Honest limit:** transport blindness does not stop exfiltration by *authorised read* (`vault kv get` run by the agent if it were given Vault access, `kubectl get secret`, terraform state). That is why sessions get no Vault token and why policy scopes what each connection may reach.

---

## 6. Tamper-evident trace chain

```mermaid
flowchart LR
    e0["session.start<br/>hash0 = H(payload0)"] --> e1["exec.start<br/>hash1 = H(prev=hash0 + payload1)"]
    e1 --> e2["cred.resolve<br/>hash2 = H(prev=hash1 + payload2)"]
    e2 --> e3["exec.end<br/>hash3 = H(prev=hash2 + payload3)"]
    e3 --> e4["session.end<br/>hash4 = H(prev=hash3 + payload4)"]
    e4 --> sig["Ed25519 signature over hash4<br/>(daemon identity key)"]
    sig --> verify["opslify verify &lt;session&gt;<br/>recompute chain + check sig"]
```

Any edit to any event breaks every downstream hash → `opslify verify` fails. Credential events carry refs, backends, scopes, TTLs and lease/request ids — **never a value**.

---

## 7. Agent build workflow

```mermaid
flowchart LR
    orch["Orchestrator<br/>reads global.md + graph.json<br/>picks ready feature"] -->|assign| build["Builder (senior, Go)<br/>implement + test + self-review"]
    build -->|diff + evidence| qa["QA (senior)<br/>acceptance + QA checklist<br/>escape/red-team suite"]
    qa -->|pass| human["Manual approval (you)"]
    qa -.->|fail: reasons| build
    human -.->|reject: reasons| build
    human -->|approve| done["Status: approved<br/>unblocks dependents"]
```

---

## 8. Shared interfaces

```go
// Runtime — isolation ladder. Impls: runc, gVisor (Kata, remote Firecracker later).
type Runtime interface {
    Create(ctx, SessionSpec) (ContainerHandle, error)
    Exec(ctx, ContainerHandle, ExecRequest) (ExecStream, error)
    Destroy(ctx, ContainerHandle) error
    Snapshot(ctx, ContainerHandle, name string) (ImageRef, error)
    Available() error
}

// EnvBuilder — Nix/devbox build-time composer. Produces a signed read-only toolchain.
type EnvBuilder interface {
    Compose(ctx, ToolSelection) (LockedEnv, error)
    Bake(ctx, LockedEnv) (SignedLayer, error)
    Verify(ctx, SignedLayer) error
}

// TraceSink — hash-chained, signed events.
type TraceSink interface {
    Emit(ctx, Event) error
    Sign(ctx, sessionID) (Signature, error)
    Verify(ctx, sessionID) error
}

// SecretBackend — daemon/internal/broker/backend.go. Get is DAEMON-INTERNAL; the
// management surface holds SecretManager (no Get). Impls: local vault (default),
// HashiCorp Vault / OpenBao (P9).
type SecretBackend interface {
    Put(ctx, ref string, value []byte, meta PutMeta, overwrite bool) error
    Get(ctx, ref string) (value []byte, meta SecretMeta, err error)
    List(ctx) ([]SecretMeta, error)
    Delete(ctx, ref string) error
}

// LeasingBackend — P9 (F9.3). Optional capability for backends that issue
// per-session dynamic credentials and must revoke them.
type LeasingBackend interface {
    Lease(ctx, ref string, sessionID string) (value []byte, lease Lease, err error)
    Revoke(ctx, lease Lease) error
}

// Connection — daemon/internal/broker/connection.go (F5.10). One impl per kind.
type Connection interface {
    Kind() Kind
    Name() string
    SecretRefs() []string
    Validate() error
    EgressRules() []HeaderInjectRule
    BuildForSession(ctx, SessionContext) (ConnectionInjection, io.Closer, error)
}
```
