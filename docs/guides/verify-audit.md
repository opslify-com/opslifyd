# Verify the audit trail

Every session produces a tamper-evident, signed trail. Verifying it proves it wasn't edited
and is attributable to your daemon's identity. See [Audit trail](../concepts/audit.md) for
the concepts.

## Verify a session

```bash
opslify verify <session-id>
```

- **Pass** — the hash chain recomputes correctly and the seal matches the trusted daemon
  identity (`/etc/opslify/identity.key.pub`). The trail is intact and attributable.
- **Fail** — the chain was altered, an event was inserted/removed, or the seal doesn't match
  the trusted key.

Verification pins to the *trusted* public key, not a key embedded in the seal — so a forged
seal cannot validate itself.

## Cross-check with Vault's audit log

When a session reads credentials from HashiCorp Vault or OpenBao, each use is recorded twice,
independently. The opslify trail says which session and which policy rule read it. Vault's
audit device says which identity read which path. `--vault-audit` checks that the two records
agree:

```bash
opslify verify <session-id> --vault-audit /var/log/vault/audit.log
```

For every successful Vault read in the session (`cred.resolve` with a `backend_request_id`),
verify looks for a Vault **response** record with the same request id, the same path, and no
error. It reports each read as matched or unmatched:

| Problem | Meaning |
|---|---|
| `missing` | Vault's log has no response record with that request id. |
| `failed` | Vault recorded an error for that request. |
| `path_mismatch` | The record is for a different path than the trail says. |
| `session_mismatch` | The record carries another session's `X-Opslify-Session` header. |
| `no_request_id` | The trail recorded no request id for the read. |

Any unmatched read makes the command exit non-zero. The check runs only after the chain has
verified, and it is offline: it reads the exported file and never contacts Vault. A session with
no Vault reads (including every trail written before Vault support) reports *nothing to
correlate* and passes.

The log must come from a Vault **file** audit device (JSON lines). For syslog or socket devices,
export the records to a file first.

### Filter Vault's log by session

opslifyd sends the session id on every Vault request it makes for a session, as the
`X-Opslify-Session` header. Logins and token renewals serve all sessions and carry no header.
Vault records the header only once you tell it to:

```bash
vault write sys/config/auditing/request-headers/x-opslify-session hmac=false
```

After that, each record carries `request.headers["x-opslify-session"]`. You can search Vault's
log by session, and `--vault-audit` also checks that each record carries this session's id.

### What the trail records for a Vault read

A Vault `cred.resolve` event carries `backend`, `mount`, `path`, `backend_request_id`,
`lease_id` (for issued credentials) and `vault_accessor_hmac`. The last is an HMAC of the daemon
token's accessor, keyed from the daemon identity. Events made with the same token share it,
but it cannot be used to look up or revoke the token. The trail never contains a Vault token,
an unhashed accessor, an AppRole secret-id, or a secret value.

## Watch a session live

```bash
opslify top          # live session table + selected-session stream in the terminal
```

Or use the [dashboard](dashboard.md) to stream a live session's trace and replay past ones.

## Where trails are stored

Append-only logs live under `/var/lib/opslify/trace/` (one per session). They survive daemon
restarts; a corrupted middle line is detected as tampering.

## What's in the trail

Session start (with the resolved `policy_hash`), each command (`exec.start`/`exec.end` and
redacted output), policy decisions, approvals, credential *resolutions* (metadata only,
never the secret), package installs, and session end — each hash-chained to the previous.

## Redaction

Output is redacted before storage (pattern + entropy detection, path-aware), so high-entropy
secrets that appear in command output don't end up in the trail.

## Optional: ship trails to a team plane

Set `trace.cloud_url` in the config to enable the resumable uploader (opt-in). By default
everything stays local. See the [roadmap](../about/roadmap.md).
