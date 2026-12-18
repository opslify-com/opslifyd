# Opslifyd — Roadmap B (Sandbox + Credential Broker, Vault-first)

**Version:** 2.0
**Date:** December 2026
**Owner:** Qasim Aziz
**Supersedes:** Roadmap A (Aug 2026), which sequenced governance before the broker and added the Control Tower (P8). Both goals are met or dropped; see [§4](#4-removed-from-scope).
**Status:** Active · detailed specs in [phases/](phases/) · deterministic graph in [graph.json](graph.json) · product decision in [decisions/D4](decisions/D4-vault-first-backend.md)

---

## 0. What the product is

> **Opslifyd is the open-source, self-hosted secure execution sandbox for AI agents, with a credential broker in front of it.**

Two halves, one boundary: the sandbox contains what the agent runs; the broker makes sure that what it runs can authenticate without the agent ever holding a durable secret. Policy, approvals and the audit trace govern both. See [mission.md](mission.md).

### Locked architecture decisions (unchanged)

- **Nix/devbox is a build-time composer.** Tools are resolved, locked, signed into a read-only layer. No installs inside a live sandbox.
- **Isolation ladder** behind one `Runtime` interface: `local-docker` (runc, compat) / `local-hardened` (gVisor + rootless Podman, default) / `cloud-microvm` (Firecracker, later).

---

## 1. Where we are

| Phase | Theme | Status |
|---|---|---|
| **P0** | Scaffold, Nix env composer, install UX | ✅ approved |
| **P1** | Hardened sandbox lifecycle (gVisor + Podman), warm pool, default-deny egress + DNS pinning, CLI + escape suite | ✅ approved |
| **P2** | MCP integration, session modes | ✅ approved |
| **P3** | Tamper-evident audit trace, redaction, transport, local UI (cloud dashboard deferred) | ✅ approved |
| **P4** | Policy file, enforcement, approval gates, dry-run, project/environment scopes (F4.5) | ✅ approved |
| **P5** | Credential broker: local vault, executor injection, L7 egress proxy, cloud adapters, OAuth2, registry proxy, live reachability | ✅ approved (F5.1–F5.9) |
| **P5** | Connection broker `http`/`kubernetes`/`ssh` (F5.10), secret references (F5.11) | 🟡 built, in QA (moved from P8) |
| **P7** | DX: UI token auth, key UX, host-linked workspaces, UI parity, gated package install | ✅ approved |
| **P9** | **Vault-first credential broker** | ⏭ **next** |
| **P6** | Isolation tiers, distribution, docs/threat model, beta (compliance packs + cloud tier later) | later |

---

## 2. Next: P9 — Vault-first credential broker

**Objective:** every broker mechanism resolves from the operator's own HashiCorp Vault (or OpenBao), with per-session dynamic credentials that are revoked when the session ends. Full spec: [phases/p9-vault-first/](phases/p9-vault-first/README.md).

| ID | Feature |
|---|---|
| F9.1 | Backend registry + `<backend>:<path>` refs, `opslify backend` CLI |
| F9.2 | Vault / OpenBao `SecretBackend`: AppRole / JWT / Kubernetes auth, KV v2, TLS, renewal, read-only |
| F9.3 | Dynamic secrets + per-session leases (AWS, database); revoke on end, reap and restart |
| F9.4 | Vault-backed connections: `http` (KV), `kubernetes` (k8s engine), `ssh` (SSH CA) |
| F9.5 | Audit correlation: `cred.resolve` ↔ Vault audit device by `request_id`; `opslify verify --vault-audit` |
| F9.6 | Vault integration + red-team suite (CI dev servers + LIVE manual test), `docs/guides/vault.md` |

**Before starting P9:** close QA on F5.10 and F5.11 (F9.1 and F9.4 depend on them).

**Sellable milestone:** *"Point opslifyd at the Vault you already run. Your agent gets work done on AWS, Kubernetes, git and SSH, never sees a secret, and every credential it used was minted for that session and revoked after — with two audit logs that agree."*

---

## 3. Later: P6 — Hardening, distribution, beta

Kept from Roadmap A, re-ordered for this product:

1. **F6.3 Isolation tiers formalized** — gVisor / runc-compat / Kata, in-guest seccomp + Landlock/AppArmor, CI matrix running acceptance + escape suite on every tier.
2. **F6.4 Distribution** — goreleaser static binaries, .deb/.rpm/AUR, signed installer, signed toolchain by default.
3. **F6.5 Docs & threat model** — threat model vs E2B / Aembit / Teleport / Boundary / nono, public escape/exfil matrix.
4. **F6.6 Beta** — 3–5 external users who already run Vault.
5. **F6.1 Compliance evidence packs** and **F6.2 cloud-microvm tier** — only after beta signal.

Further broker work after P9: cloud secret-manager backends (AWS SM, GCP SM, Azure KV) on the same seam; terminating `database` and `network` connection kinds; per-command SSH certificates.

---

## 4. Removed from scope

**P8 — Control Tower** (decided in [D4](decisions/D4-vault-first-backend.md)). Removed, not deferred:

| Former feature | Disposition |
|---|---|
| F8.1 Project & environment model | **Kept → F4.5** (sessions, policy layers and connections are scoped by it). |
| F8.2 Connection broker | **Kept → F5.10** (broker scope). |
| F8.3 Secrets surface | **Kept → F5.11** (broker scope). |
| F8.4 Instructions & skills, F8.5 Agent registry, F8.6 Change object, F8.7 Policy-as-Change, F8.8 Cockpit UI, F8.9 Reviewer agent, F8.10 Project memory | Removed — specs **and code** (`opslify-tower` binary, `internal/{agentcontext,agents,change,policyedit,memory,projectdoc,entitle}`, their routes, CLI verbs and the `opslify_memory_search` MCP tool). |
| D1 Agent topology, D2 UI delivery, D3 Tower binary split | Removed (Tower-only decisions). |

The local UI (F3.5 / F7.x) stays: it is a viewer and control surface over the daemon API, not a cockpit.

---

## 5. Sequencing discipline

- One phase active at a time; P9 starts when F5.10/F5.11 are approved.
- Every security acceptance criterion is an automated test; red-team scripts run in CI on every PR that touches `internal/broker`, `internal/egressproxy`, `internal/sshagent`, `internal/session`.
- The sandbox never gains a side door: new backends and connection kinds all reach infrastructure through the daemon's guarded paths.
- Trace schema carries `schema_version`; old traces always verify.
