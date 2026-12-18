# Opslifyd — Goal

## North star (one sentence)

Ship a self-hosted daemon that lets any AI agent execute real DevOps work inside a hardened, per-session sandbox **and authenticate to real infrastructure without ever holding a secret** — with credentials brokered from the operator's own HashiCorp Vault — installable in one command.

## North star metric

An operator who already runs HashiCorp Vault installs opslifyd, points it at Vault, connects Claude Code, and the agent completes an authenticated task (for example `aws s3 ls`, a private `git clone`, `kubectl get pods`) **within 15 minutes of install**, where:

- no durable secret exists anywhere in the sandbox (filesystem, env, `/proc`), proven by the red-team script;
- every credential the agent used was leased from Vault for that session and revoked when it ended;
- every command and every credential resolution is in a trace that `opslify verify` accepts offline.

## What "done" looks like for the Vault-first release (end of P9)

A self-hosted operator can:

1. `opslify init` → pick their tools → get a signed, reproducible sandbox environment.
2. Configure a Vault backend (`opslify backend add vault ...`) authenticated by AppRole, JWT/OIDC or Kubernetes auth — no static root token.
3. Reference Vault paths as secret refs; policy grants decide which session may resolve which ref.
4. Have AWS / database credentials issued **dynamically per session** by Vault's secrets engines and revoked at session end.
5. Use HTTP, Kubernetes and SSH connections that resolve from Vault, while the sandbox receives only a header injected at the proxy, a credential-free kubeconfig, or a signing-only agent socket.
6. Correlate every `cred.resolve` in the opslify trace with the matching entry in Vault's own audit device.

## What is already true (P0–P5, P7 approved)

Sandbox lifecycle, MCP, tamper-evident audit, policy + approval gates + dry-run, the credential broker with the local encrypted vault, L7 egress injection, AWS/GCP/Azure adapters, OAuth2 device flow, registry proxy, and connection kinds `http` / `kubernetes` / `ssh`. See [roadmap.md](roadmap.md).

## What success is NOT (see [mission.md](mission.md) for non-goals)

- Not an operator cockpit or project console. That was the Control Tower and it is out of scope.
- Not a secret manager. Vault stays the source of truth; we never write values back into it in v1.
- Not "yet another cloud sandbox." The win is self-hosted + credential-blind + DevOps-native.
