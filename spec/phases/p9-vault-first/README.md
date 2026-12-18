# Phase 9 — Vault-first credential broker

**Depends on:** P5 (broker), P4 (policy), P3 (audit). **Builder:** Go.

> The broker stops asking operators to copy secrets into opslifyd and starts sitting **in front of the HashiCorp Vault they already run**. Vault stays the source of truth and keeps its own audit; opslifyd authenticates to it as a machine, leases what a session needs, injects it at the boundary, and revokes it when the session ends. The sandbox boundary does not move: the agent still never receives a durable secret, a Vault token, or the Vault address.

*(P8, the Control Tower, was removed from scope. The number is not reused so commit history tagged `F8.x` stays unambiguous.)*

## Goal
An operator configures one Vault backend, references Vault paths as secret refs, and every existing broker mechanism — L7 header injection, the AWS credentials endpoint, GCP/Azure env injection, `http` / `kubernetes` / `ssh` connections — resolves from Vault. Where Vault can mint credentials (AWS, database, SSH, Kubernetes secrets engines), they are **leased per session and revoked at session end**, so a leaked credential is dead within minutes even if exfiltrated.

## Why Vault first
- It is the secret manager our buyers most often already run, self-hosted, which matches our self-hosted story.
- Its **dynamic secrets** are the strongest form of credential absence: there is no durable secret to steal, only a lease that ends with the session.
- Its **audit device** gives a second, independent record that operators already trust; correlating ours with theirs (F9.5) is a stronger compliance story than either alone.
- **OpenBao** is API-compatible, so the same backend serves teams that moved off Vault's licence.

## Features (dependency order)

| ID | Feature | Depends on |
|---|---|---|
| [F9.1](features/F9.1-backend-registry.md) | Backend registry + ref addressing (`<backend>:<path>`), `opslify backend` CLI | F5.6, F5.11 |
| [F9.2](features/F9.2-vault-backend.md) | HashiCorp Vault / OpenBao `SecretBackend`: machine auth, KV v2, TLS, renewal | F9.1 |
| [F9.3](features/F9.3-dynamic-secrets-leases.md) | Dynamic secrets + per-session leases (AWS, database), revoke on end | F9.2, F5.1, F5.3 |
| [F9.4](features/F9.4-vault-backed-connections.md) | Vault-backed connections: `http`, `kubernetes` (k8s engine), `ssh` (SSH CA) | F9.3, F5.10 |
| [F9.5](features/F9.5-audit-correlation.md) | Audit correlation with Vault's audit device | F9.2, F3.1 |
| [F9.6](features/F9.6-vault-integration-suite.md) | Vault integration + red-team suite (CI dev server + LIVE manual test) | F9.3, F9.4, F9.5 |

## Cross-cutting guardrails (every feature)

- **The sandbox never gets Vault access.** No Vault token, address, AppRole secret-id or wrapping token is ever injected, written to `/workspace`, or reachable from the sandbox network. Vault's address is not on the session egress allowlist.
- **The daemon's Vault identity is a machine identity.** AppRole, JWT/OIDC or Kubernetes auth. A static root token is refused at config time; a static token of any kind is allowed only with an explicit `--allow-static-token` flag and a warning in `opslify backend ls`.
- **Read-only by default.** opslifyd reads and leases from Vault; it does not write, rotate or delete Vault secrets in v1. `opslify secrets add` against a Vault ref is refused with a message pointing to `vault kv put`.
- **No plaintext cache.** Tokens are cached (in memory, renewed); secret values are not. Every resolve is a fresh read or lease, zeroed after injection.
- **Policy still gates.** A Vault ref resolves only if the session's policy `creds` grants that ref. Vault's own policy is a second gate, not a replacement — opslifyd's grant must be narrower than or equal to what the daemon's Vault role can read.
- **Fail closed.** Vault unreachable, sealed, token expired, lease denied → no injection, a `cred.resolve{success:false, reason}` event, and an exec error that says which. Never fall back to the local vault silently.
- **Leases end with the session.** Every lease is recorded against its session; end, TTL reap, kill and daemon restart all revoke. An orphan lease is a bug.
- **Values never in the trace.** Events carry refs, backend name, mount/path, lease id, Vault `request_id`, TTL. Never the value, never a token, never a secret-id.

## Deliberately NOT in this phase
- Writing to Vault (`kv put`, rotation, root credential rotation). Vault's own tooling does that.
- Vault Agent / Vault Proxy as a sidecar inside the sandbox — it would put a Vault token in the sandbox, which is exactly what this design avoids.
- Cloud secret managers (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault) — the same `SecretBackend` seam, later.
- `database` and `network` connection kinds as listeners — the database engine is used to mint credentials for the existing injection paths only; a terminating database proxy is later.
- Vault Enterprise-only features beyond namespaces (performance replication awareness, control groups, Sentinel). Namespaces are supported as a path prefix.

## Phase acceptance
- [ ] With only a Vault backend configured (no local vault secrets), `aws s3 ls`, a private `git clone` over HTTPS, `kubectl get pods`, and `ssh <allowed-host> true` all succeed from a sandbox, and the F1.5/F5 red-team scripts find no durable secret in the sandbox.
- [ ] Every dynamic credential used in a session is revoked by session end (asserted via `vault list sys/leases/lookup/...`), including after `kill -9` of the daemon and restart.
- [ ] Every `cred.resolve` in the opslify trace has a matching Vault audit entry, found by `request_id`.
- [ ] Vault sealed / unreachable / token revoked each produce a distinct, legible fail-closed error.
