# D4 — Product focus: secure execution sandbox + credential broker, HashiCorp Vault first

**Status:** decided (2026-12-18) · **Phase:** P9 · **Supersedes:** D1 (agent topology), D2 (UI delivery), D3 (Tower binary split) — all removed with the Control Tower

*(D1–D3 were Control Tower decisions and were deleted with it. Their numbers are not reused. The two "locked architecture decisions" in [global.md §7](../global.md#7-two-locked-architecture-decisions-never-re-litigate-without-human-sign-off) — Nix build-time composer and the isolation ladder — are separate and unchanged.)*

## The question
After P0–P5 and P7, opslifyd had two candidate directions: the **Control Tower** (an operator cockpit with projects, agent registry, instruction layering, Change objects, reviewer agents, project memory; P8) or deepening the **sandbox + credential broker** that already works end to end. And, within the broker, which external secret backend comes first.

## Decision
1. **The product is the secure execution sandbox plus the credential broker / egress proxy.** Policy, approvals and the audit trace stay because they govern the broker. The Control Tower is removed from scope, not deferred.
2. **HashiCorp Vault (with OpenBao compatibility) is the first external `SecretBackend`**, delivered as P9, including dynamic secrets leased per session.
3. **The local encrypted vault stays the default**, so a single-developer install still needs nothing else.

## Why
- **The sandbox + broker is the defensible part.** Nobody else combines "the client is the threat" isolation with a broker that never hands the client a durable secret. The cockpit was a large UI surface competing with general agent tooling and diluted that.
- **Moving secrets is the adoption blocker.** Teams that would buy a broker already run Vault; asking them to copy secrets into a new store is the first objection. Reading from Vault removes it.
- **Dynamic secrets are the strongest version of our claim.** With Vault leasing per session and opslifyd revoking at session end, there is no durable secret to exfiltrate at all.
- **Two audit records beat one.** Correlating our trace with Vault's audit device gives auditors an independent check they already trust.

## Consequences
- `spec/phases/p8-control-tower/`, D1–D3, and the `design/` cockpit mockups are removed from the spec tree (recoverable from git history before this change).
- Three P8 features are kept because the sandbox and broker depend on them: **F8.1 → F4.5** (project/environment scopes), **F8.2 → F5.10** (connection broker), **F8.3 → F5.11** (secret references). Their code is unchanged.
- Tower-only code is removed: the `opslify-tower` binary, `internal/{agentcontext,agents,change,policyedit,memory,projectdoc,entitle}`, their daemon routes, the `opslify agent|change|context|skill|memory|doc` and `policy show|diff|allow-egress|deny-egress|gate` verbs, the `opslify_memory_search` MCP tool, and the `try-opslify.sh` demo. Sessions no longer record an agent identity or emit `context.assemble` (the event type stays known so old traces verify).
- The daemon HTTP API no longer needs to be versioned for a separately released Tower binary; it stays the contract for the CLI, MCP and the local UI.

## Revisit if
- Buyers consistently ask for a different first backend (e.g. AWS Secrets Manager) over Vault — the `SecretBackend` seam makes that a backend swap, not a redesign.
- Operators need a multi-host view; that is a fleet/cloud-plane question, not a reason to revive the cockpit.
