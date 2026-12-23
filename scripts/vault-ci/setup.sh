#!/usr/bin/env bash
# F9.6 — bootstrap a Vault or OpenBao DEV server for the live integration suite.
#
# Uses the dev server's root token ONCE, here, to configure:
#   - AppRole `opslifyd` (the daemon under test logs in with this, never root)
#   - KV v2 at kv/ with seeded fixtures (fake values, see below)
#   - database engine at database/ against Postgres, roles ci-ro and ci-leak
#   - aws engine at aws/ against LocalStack, role ci (optional: AWS_ENDPOINT)
#   - ssh engine at ssh/ as a CA, role ci
#   - a file audit device, with the X-Opslify-Session header recorded
#   - an `observer` token the tests use to check Vault's side (list/lookup
#     leases, revoke a token by accessor). It is not root.
#
# Writes KEY=VALUE lines for the tests to $OUT (default: stdout). The root
# token is never written there.
#
# Env:
#   VAULT_ADDR        http://127.0.0.1:8200
#   ROOT_TOKEN        the dev server's root token
#   KIND              vault | openbao
#   AUDIT_PATH        audit log path AS THE SERVER SEES IT
#   AUDIT_HOST_PATH   the same file as the test runner sees it
#   PG_URL            host:port of Postgres as the server sees it (127.0.0.1:5432)
#   PG_USER, PG_PASSWORD
#   AWS_ENDPOINT      LocalStack URL as the server sees it (empty: skip aws)
#   OUT               file to append the test environment to
set -euo pipefail

: "${VAULT_ADDR:?}" "${ROOT_TOKEN:?}" "${KIND:?}" "${AUDIT_PATH:?}" "${AUDIT_HOST_PATH:?}"
: "${PG_URL:=127.0.0.1:5432}" "${PG_USER:=postgres}" "${PG_PASSWORD:?}"
: "${AWS_ENDPOINT:=}" "${OUT:=/dev/stdout}"

api() { # api METHOD PATH [JSON]
  local m=$1 p=$2 body=${3:-}
  local args=(-sS --fail-with-body -X "$m" -H "X-Vault-Token: $ROOT_TOKEN" "$VAULT_ADDR/v1/$p")
  [ -n "$body" ] && args+=(-H 'Content-Type: application/json' -d "$body")
  curl "${args[@]}"
}

echo "waiting for $KIND at $VAULT_ADDR" >&2
for _ in $(seq 1 60); do
  curl -sf "$VAULT_ADDR/v1/sys/health" >/dev/null && break
  sleep 1
done
curl -sf "$VAULT_ADDR/v1/sys/health" >/dev/null || { echo "$KIND did not come up" >&2; exit 1; }

# --- audit -------------------------------------------------------------------
api PUT "sys/audit/file" "$(jq -nc --arg p "$AUDIT_PATH" '{type:"file",options:{file_path:$p,mode:"0644"}}')" >/dev/null
api PUT "sys/config/auditing/request-headers/x-opslify-session" '{"hmac":false}' >/dev/null

# --- KV v2 fixtures (fake values) ---------------------------------------------
api PUT "sys/mounts/kv" '{"type":"kv","options":{"version":"2"}}' >/dev/null
sleep 1 # kv v2 upgrades its storage asynchronously after mount
for _ in $(seq 1 10); do
  api PUT "kv/data/ci/gitlab" '{"data":{"token":"glpat-CI-FIXTURE-NOT-REAL","user":"ci"}}' >/dev/null 2>&1 && break
  sleep 1
done
api PUT "kv/data/ci/api" '{"data":{"key":"api-CI-FIXTURE-NOT-REAL"}}' >/dev/null
api PUT "kv/data/other/forbidden" '{"data":{"v":"outside-the-daemon-policy"}}' >/dev/null

# --- database ------------------------------------------------------------------
api PUT "sys/mounts/database" '{"type":"database"}' >/dev/null
api PUT "database/config/pg" "$(jq -nc --arg u "$PG_USER" --arg pw "$PG_PASSWORD" --arg h "$PG_URL" '{
  plugin_name:"postgresql-database-plugin",
  connection_url:("postgresql://{{username}}:{{password}}@" + $h + "/postgres?sslmode=disable"),
  username:$u, password:$pw, allowed_roles:["ci-ro","ci-leak"], verify_connection:true}')" >/dev/null
for role in ci-ro ci-leak; do
  api PUT "database/roles/$role" '{
    "db_name":"pg",
    "creation_statements":["CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '"'"'{{password}}'"'"' VALID UNTIL '"'"'{{expiration}}'"'"';"],
    "default_ttl":"5m","max_ttl":"10m"}' >/dev/null
done

# --- aws (LocalStack) -------------------------------------------------------------
aws_ok=0
if [ -n "$AWS_ENDPOINT" ]; then
  if api PUT "sys/mounts/aws" '{"type":"aws"}' >/dev/null 2>&1; then
    api PUT "aws/config/root" "$(jq -nc --arg e "$AWS_ENDPOINT" '{
      access_key:"test", secret_key:"test", region:"us-east-1",
      iam_endpoint:$e, sts_endpoint:$e}')" >/dev/null
    api PUT "aws/roles/ci" '{"credential_type":"federation_token","default_sts_ttl":"15m","max_sts_ttl":"30m","policy_document":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:ListAllMyBuckets\",\"Resource\":\"*\"}]}"}' >/dev/null
    aws_ok=1
  else
    echo "note: $KIND has no aws secrets engine; the aws tests will skip" >&2
  fi
fi

# --- ssh CA ---------------------------------------------------------------------
api PUT "sys/mounts/ssh" '{"type":"ssh"}' >/dev/null
api PUT "ssh/config/ca" '{"generate_signing_key":true}' >/dev/null
api PUT "ssh/roles/ci" '{
  "key_type":"ca","allow_user_certificates":true,
  "allowed_users":"deploy,ops","default_user":"deploy",
  "default_extensions":{},"ttl":"5m","max_ttl":"30m"}' >/dev/null
ca_pub=$(curl -sS "$VAULT_ADDR/v1/ssh/public_key")

# --- policies ---------------------------------------------------------------------
policy() { api PUT "sys/policies/acl/$1" "$(jq -nc --arg p "$2" '{policy:$p}')" >/dev/null; }

policy opslifyd '
path "kv/data/ci/*"              { capabilities = ["read"] }
path "database/creds/ci-ro"      { capabilities = ["read"] }
path "database/creds/ci-leak"    { capabilities = ["read"] }
path "aws/creds/ci"              { capabilities = ["read", "update"] }
path "ssh/sign/ci"               { capabilities = ["update"] }
path "sys/internal/ui/mounts/*"  { capabilities = ["read"] }
path "sys/leases/revoke"         { capabilities = ["update"] }
'

policy observer '
path "sys/leases/lookup/*"                                   { capabilities = ["list", "sudo"] }
path "sys/leases/lookup"                                     { capabilities = ["update"] }
path "sys/leases/revoke"                                     { capabilities = ["update"] }
path "auth/token/revoke-accessor"                            { capabilities = ["update"] }
path "auth/approle/role/opslifyd/secret-id"                  { capabilities = ["update"] }
path "auth/approle/role/opslifyd/secret-id-accessor/destroy" { capabilities = ["update"] }
'

# --- AppRole ------------------------------------------------------------------------
api PUT "sys/auth/approle" '{"type":"approle"}' >/dev/null
api PUT "auth/approle/role/opslifyd" '{"token_policies":["opslifyd"],"token_ttl":"20m","token_max_ttl":"1h"}' >/dev/null
role_id=$(api GET "auth/approle/role/opslifyd/role-id" | jq -r .data.role_id)
secret_id=$(api PUT "auth/approle/role/opslifyd/secret-id" '{}' | jq -r .data.secret_id)

observer=$(api PUT "auth/token/create" '{"policies":["observer"],"no_default_policy":true,"ttl":"2h"}' | jq -r .auth.client_token)

if [ -n "${GITHUB_ACTIONS:-}" ]; then
  echo "::add-mask::$secret_id"
  echo "::add-mask::$observer"
fi

{
  echo "OPSLIFY_VAULT_ADDR=$VAULT_ADDR"
  echo "OPSLIFY_VAULT_KIND=$KIND"
  echo "OPSLIFY_VAULT_ROLE_ID=$role_id"
  echo "OPSLIFY_VAULT_SECRET_ID=$secret_id"
  echo "OPSLIFY_VAULT_OBSERVER_TOKEN=$observer"
  echo "OPSLIFY_VAULT_AUDIT_LOG=$AUDIT_HOST_PATH"
  echo "OPSLIFY_VAULT_AWS=$aws_ok"
  echo "OPSLIFY_VAULT_SSH_CA=$ca_pub"
} >>"$OUT"
echo "$KIND configured for the live suite" >&2
