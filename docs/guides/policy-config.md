# Configure policy

Policy decides what a session may do and what needs a human. See
[Policy & approvals](../concepts/policy.md) for the concepts; this is the how-to.

## Where policy lives

- **Daemon default** — referenced by `policy_file:` in `/etc/opslify/config.yaml`. This is
  authoritative.
- **Workspace policy** — an optional `opslify.policy.yaml` in a workspace. It can only
  **narrow** the daemon default (intersect allowed sets, add approvals, shorten TTL) — never
  widen it.

## A minimal policy

```yaml
# opslify.policy.yaml
session:
  ttl: 30m
egress:
  domains: [gitlab.com, api.github.com]
creds:
  - name: gitlab-token
    provider: gitlab
approval_required:
  - "terraform apply"
  - "kubectl delete"
```

## Fields

| Field | Meaning |
|---|---|
| `session.ttl` / `session.tier` / `session.image` | Per-session limits (workspace may only make these stricter). |
| `egress.domains` | Destinations the sandbox may reach (reconciled with default-deny). |
| `creds` | Credentials the session may use (deny-by-default; only ones the daemon allows). |
| `approval_required` | Command patterns that pause for human approval. |
| `strict_exec` | `true` = allowlist-only exec; `false` (default) = allow-with-approval. |
| `allow.exec` / `allow.kubectl` / `allow.terraform` | Positive allow sets (narrowing shrinks them). |
| `dry_run` | Preview-rewrite rules for destructive commands (daemon-authoritative). |
| `cred_env` | Which commands receive a per-session **dynamic** database credential as env, and under which names (daemon-authoritative). |

## Credential refs on external backends

A `creds` name can point at an external backend with a prefix: `vault:kv/data/ci/gitlab#token`. A bare name (`gitlab-token`) means the local vault, as before. The prefix is part of the grant: `local:x` never authorises `vault:x`. Add backends with `opslify backend add`; a policy file cannot define one.

## Database credentials for named commands (`cred_env`)

Vault's database engine mints a username and password per lease. opslifyd leases one the first time a command named here runs in a session, injects it into **that command only**, and revokes the lease when the session ends:

```yaml
creds:
  - name: vault:database/creds/readonly
    provider: postgres
cred_env:
  - ref: vault:database/creds/readonly
    execs: ["^psql( |$)", "^pg_dump "]       # matched against the joined argv, like allow.exec
    env: {username: PGUSER, password: PGPASSWORD}
```

- Only the daemon policy can set `cred_env`; a workspace or project layer's copy is ignored and reported.
- Only **dynamic** refs are injected. A stored secret named here is refused: a durable secret does not belong in a process environment.
- Variables that change how a process runs or connects (`PATH`, `LD_*`, proxy and CA variables, …) cannot be used as names.
- If the credential cannot be leased (Vault sealed, denied, missing field) the command does not run.

!!! warning "Weaker than header injection"
    The credential is visible to the process it is injected into, so an agent that can read that process's environment can read it. It is per-session, limited by the Vault role, scrubbed from the trace, and revoked at session end. A database proxy that keeps the password out of the sandbox entirely is planned as a later connection kind.

## Validate before applying

```bash
opslify policy --help      # author + validate opslify.policy.yaml
```

Apply a daemon default by pointing `policy_file:` at it and restarting:

```bash
sudo systemctl restart opslifyd
```

## Approvals in practice

```bash
opslify approvals                 # list pending gates
opslify approve <id> <exec-id>    # run the paused command
opslify deny <id> <exec-id>       # refuse it
```

Un-approved gates are auto-denied after the approval TTL (fail-closed).

## The policy_hash

The resolved policy is hashed and bound into the audit trail, so every action is provably
tied to the exact policy that was in force. Changing policy changes the hash — visible in
`opslify verify` output and the trace.
