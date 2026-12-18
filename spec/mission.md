# Opslifyd — Mission & Positioning

## Positioning sentence

> **Opslifyd is the open-source, self-hosted secure execution sandbox for AI agents, with a credential broker in front of it: agents run real infrastructure commands inside a hardened sandbox and authenticate through the broker, so they never hold a secret.**

The product is two things that only make sense together:

1. **Secure execution sandbox** — a per-session, rootless, kernel-isolated sandbox (gVisor by default) with default-deny egress, where the daemon is the only executor.
2. **Credential broker + egress proxy** — the daemon keeps the credentials (in its own vault or, next, in **HashiCorp Vault**) and hands the sandbox the smallest thing that still works: an injected header at the proxy, a 15-minute scoped token, a kubeconfig with no credential in it, an ssh-agent socket that only signs.

Policy, approval gates and the tamper-evident audit trace are how that pair is governed. They stay in the product because a broker you cannot audit is not trustworthy.

## The square we occupy

| Category | Players | What they do | The gap |
|---|---|---|---|
| Cloud agent sandboxes | E2B, Modal, Cloudflare, Fly, Vercel, Northflank | Generic code execution, hosted | Not self-hosted; agent still holds the credentials it uses |
| Secretless / workload identity | Aembit, HashiCorp Vault, SPIFFE/SPIRE, Teleport, Boundary | Credential brokering / identity | No execution sandbox around the client; they assume the client is trusted |
| Coding-agent sandboxes | nono, container-use, Docker Sandboxes, Claude/Codex sandboxes | Dev-tool isolation | No credential broker; secrets are passed in as env or files |

**Our square:** a sandbox whose *client is the threat* + a broker that never gives that client a durable secret + self-hosted + audit. Vault-first integration means we sit **in front of** the secret manager a team already runs instead of asking them to move secrets into ours.

## Why now

- **Incidents:** Replit agent deleted a production DB during a code freeze (2025); Amazon Q extension prompt-injected to run destructive AWS CLI; s1ngularity/Nx weaponized AI CLIs' `--yolo` flags to exfiltrate 2,349 credentials. Every one of these is "the agent had the credential".
- **Teams already run Vault.** Asking them to copy secrets into a new store is the main adoption blocker for any broker. Reading from the Vault they already operate, with Vault's own short-lived dynamic secrets and audit, removes it.

## Product pillars

1. **Containment in depth** — per-session sandbox behind an independent kernel boundary (gVisor default, runc compat, Kata/Firecracker later), rootless, user-ns remapped, read-only toolchain, default-deny egress with DNS pinning.
2. **Credential absence** — executor-side injection, L7 header injection, scoped short-lived cloud tokens, credential-free kubeconfigs, signing-only ssh-agent. The sandbox never receives a durable secret.
3. **Vault-first secret backends** — HashiCorp Vault (and OpenBao, API-compatible) as the first external `SecretBackend`, including dynamic secrets leased per session and revoked at session end. The local encrypted vault remains the zero-dependency default.
4. **Governed and auditable** — declarative policy decides which session may resolve which credential; destructive commands can be gated for approval; every exec and every credential resolution lands in a hash-chained, Ed25519-sealed trace that verifies offline.
5. **Reproducible environments** — Nix/devbox build-time composer; signed, content-addressed, read-only toolchains.

## Non-goals (do NOT build these)

- ❌ **An operator cockpit / project management console** (the former "Control Tower": projects-as-workspaces, agent registry, instruction/skill layering, Change objects, reviewer agents, project memory). Removed from scope; see [roadmap.md](roadmap.md#removed-from-scope).
- ❌ A standalone secret manager. We broker from Vault; we do not compete with it.
- ❌ A hosted-first / cloud-only product. A managed tier, if ever, is late and additive.
- ❌ A general-purpose code-execution sandbox competing with E2B/Modal on generic workloads.
- ❌ A model runtime or agent framework. opslifyd speaks MCP to whatever agent the operator runs.
- ❌ Multi-user auth / RBAC / remote access in the local UI.

## Vision

- **Now:** the sandbox + broker a developer or platform team puts between an agent and their infrastructure, reading credentials from the Vault they already run.
- **Next:** more connection kinds (database, network), more backends (cloud secret managers), more isolation tiers (Kata, Firecracker), and signed distribution.
