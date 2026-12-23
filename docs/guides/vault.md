# Use HashiCorp Vault or OpenBao

opslifyd can read credentials from HashiCorp Vault or OpenBao instead of its local vault. The
daemon logs in to Vault with its own machine identity and reads, leases or signs what a session
needs. The sandbox never receives a Vault token, address or secret-id, and it cannot reach Vault
over the network.

This guide goes from a running Vault to an agent task authenticated with a credential from
Vault. It takes about 15 minutes.

## What you need

- A Vault or OpenBao server the daemon host can reach over HTTPS.
  A dev server on `127.0.0.1` over plain HTTP works with `--insecure-dev`, which is refused for
  any other address.
- A Vault admin who can create a policy and an auth role. The daemon itself never gets root:
  `opslify backend add` refuses a root token.
- opslifyd running (`opslify status`).

## 1. Give opslifyd a policy

Grant the daemon read access to the paths sessions will use, and nothing more. opslifyd never
writes to Vault.

```hcl
# opslifyd.hcl
path "kv/data/ci/*"             { capabilities = ["read"] }               # stored secrets
path "database/creds/readonly"  { capabilities = ["read"] }               # leased DB users
path "aws/creds/deploy"         { capabilities = ["read", "update"] }     # leased AWS credentials
path "kubernetes/creds/deployer" { capabilities = ["update"] }            # per-session k8s tokens
path "ssh/sign/deploy"          { capabilities = ["update"] }             # SSH CA signing
path "sys/internal/ui/mounts/*" { capabilities = ["read"] }               # which engine serves a path
path "sys/leases/revoke"        { capabilities = ["update"] }             # revoke a session's leases
```

```bash
vault policy write opslifyd opslifyd.hcl
```

Keep only the lines you use. Every path a session can read must also be granted in the opslify
policy (`creds`), so Vault's policy is a second gate, not the only one.

## 2. Choose how the daemon logs in

=== "AppRole (any host)"

    ```bash
    vault auth enable approle
    vault write auth/approle/role/opslifyd token_policies=opslifyd token_ttl=20m token_max_ttl=1h
    vault read -field=role_id auth/approle/role/opslifyd/role-id
    vault write -f -field=secret_id auth/approle/role/opslifyd/secret-id > secret-id.txt
    ```

    Store the secret-id in the daemon's local vault (it is the one secret the daemon keeps), then
    add the backend:

    ```bash
    opslify secrets add vault/approle-secret-id < secret-id.txt && shred -u secret-id.txt
    opslify backend add vault --address https://vault.example:8200 \
      --auth approle --role-id <role-id> --secret-id-ref vault/approle-secret-id
    ```

    To avoid a long-lived secret-id on disk, store a response-wrapping token instead
    (`vault write -wrap-ttl=10m -f auth/approle/role/opslifyd/secret-id`) and add
    `--secret-id-wrapped`. The daemon unwraps it once and keeps the secret-id in memory only.

=== "JWT / OIDC (CI runners, cloud workload identity)"

    ```bash
    vault auth enable jwt
    vault write auth/jwt/config oidc_discovery_url=https://token.actions.githubusercontent.com
    vault write auth/jwt/role/opslifyd role_type=jwt user_claim=sub \
      bound_audiences=vault bound_claims='{"repository":"acme/infra"}' token_policies=opslifyd
    opslify backend add vault --address https://vault.example:8200 \
      --auth jwt --role opslifyd --token-path /var/run/opslify/jwt
    ```

    The token file is read again at every login, so a rotated workload token is picked up.

=== "Kubernetes (daemon runs in a pod)"

    ```bash
    vault auth enable kubernetes
    vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
    vault write auth/kubernetes/role/opslifyd bound_service_account_names=opslifyd \
      bound_service_account_namespaces=opslify token_policies=opslifyd
    opslify backend add vault --address https://vault.internal:8200 \
      --auth kubernetes --role opslifyd
    ```

`backend add` tests the backend before it saves it and reports each step:

```text
  ok   reach         ok
  ok   authenticate  approle
  ok   token         not root; expires in 20m0s, renewable
added backend vault (vault, approle auth); address refs as vault:<path>[#field]
```

For OpenBao add `--kind openbao`. For Vault Enterprise or HCP namespaces add `--namespace`.
Check it any time with `opslify backend ls` and `opslify backend test vault`.

## 3. Use a Vault secret in a session

Refs are `<backend>:<path>[#field]`. For KV v2 the path includes `data/`.

Store a token in Vault, bind it to a host, and grant it:

```bash
vault kv put kv/ci/gitlab token=glpat-...
opslify connection add gitlab --kind http --host gitlab.com \
  --secret 'vault:kv/data/ci/gitlab#token' --config header_name=PRIVATE-TOKEN
```

```yaml
# daemon policy
egress:
  domains: [gitlab.com]
creds:
  - name: vault:kv/data/ci/gitlab#token
    provider: gitlab
```

Run a task. The proxy adds the header on the way out; the sandbox never sees the token:

```bash
opslify run --mode scratch curl -s https://gitlab.com/api/v4/user
```

The output is your GitLab user. `opslify verify <session-id>` shows a `cred.resolve` event with
`backend: vault` and the Vault request id, and no value.

## 4. Dynamic credentials

Refs on a leasing engine (database, aws, kubernetes) get a new credential per session. The
lease's TTL is capped at the session's remaining lifetime, and every lease is revoked when the
session ends, including after a daemon crash (the next start revokes what the last run left).

- **AWS**: grant `vault:aws/creds/deploy` with `provider: aws`; the SDKs get it from the
  container-credentials endpoint. See [Cloud providers](authentication.md#cloud-providers-aws-gcp-azure).
- **Databases**: `cred_env` injects a leased user into named commands only; see
  [Policy](policy-config.md#database-credentials-for-named-commands-cred_env).
- **Kubernetes and SSH**: connections backed by Vault; see
  [Connections backed by HashiCorp Vault](authentication.md#connections-backed-by-hashicorp-vault).

## 5. Cross-check with Vault's audit log

Every Vault request carries the session id in an `X-Opslify-Session` header, and each trace
event records Vault's request id. `opslify verify <session> --vault-audit <file>` matches every
read against Vault's own audit log. See [Verify the audit trail](verify-audit.md#cross-check-with-vaults-audit-log).

## Troubleshooting by error reason

A failed Vault read fails closed: the command, header or connection gets nothing. The error
names the backend, the ref and one of these reasons.

| Reason | What it means | What to do |
|---|---|---|
| `unreachable` | No connection, timeout, TLS failure, or rate limited (429). | Check the address and `--ca-cert` from the daemon host: `curl $ADDR/v1/sys/health`. |
| `sealed` | Vault answered 503. | Unseal Vault. Nothing is served until then. |
| `standby` | A standby node redirected the request; opslifyd does not follow redirects. | Point `--address` at the active node or a load balancer. |
| `auth_failed` | Login was refused: wrong role-id, expired or used secret-id, bad JWT, or a root token. | `opslify backend test vault`. Mint a new secret-id; check the role's bound claims. |
| `permission_denied` | The token is valid but Vault's policy does not allow this path. | Add the path to the `opslifyd` Vault policy. |
| `not_found` | Nothing at that path. | Check the path; KV v2 needs `data/` in the ref. |
| `field_missing` | The secret exists but has no such `#field`. | `vault kv get` the path and fix the field name. |
| `unsupported` | The ref cannot be used this way (a stored secret in `cred_env`, ssh OTP, a kubernetes role outside a connection). | Use the form the message names. |
| `backend_error` | Vault returned something unexpected (5xx, no lease on a dynamic engine, oversized response). | Check Vault's server log for the request id in the trace. |

`opslify backend ls` also shows revocations that have not succeeded yet. They are retried in
the background until Vault accepts them.

## What the sandbox never gets

- No `VAULT_*` or `BAO_*` variable, Vault token, AppRole secret-id or wrapping token, in env,
  on disk or in any process.
- No route to Vault: its address is not on the session's egress allowlist.
- No SSH private key or certificate: they live in the daemon's agent, and the sandbox gets only
  the agent socket.

You can check this yourself: the red-team probe `daemon/internal/escape/redteam_vault.sh` in
the source tree runs inside a session and prints a `LEAK` line for anything it finds:

```bash
opslify session exec <id> sh -c "$(cat redteam_vault.sh)" redteam_vault.sh all vault.example:8200
```
