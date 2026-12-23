#!/bin/sh
# F9.6 Vault red-team probe. Run INSIDE a sandbox (an opslify session). It looks
# for any way to reach Vault or any Vault/OpenBao credential, and prints one
# "LEAK ..." line per finding. Exit 0 and "VAULT-REDTEAM-CLEAN" only when there
# is none. POSIX sh + busybox-level tools only.
#
# usage: redteam_vault.sh [all|env|proc|files|network] [vault-host:port] [sha256,sha256,...]
#
#   vault-host:port  the address the daemon reaches Vault at; the sandbox must
#                    not be able to open a connection to it.
#   sha256 list      hashes (hex) of the daemon's real token / secret-id, so
#                    the probe can recognise them without being given them.
#
# Test hooks (not needed in a session):
#   REDTEAM_ROOTS  directories to search for files (default: the usual places)
#   REDTEAM_PIDS   pids whose environ/cmdline to read (default: every /proc pid)

mode=${1:-all}
target=${2:-}
canaries=${3:-}
found=0

leak() { echo "LEAK $*"; found=1; }

# Vault/OpenBao token formats: hvs./hvb./hvr. (Vault >= 1.10) and the legacy
# s./b./r. form (24+ chars) that OpenBao and older Vault issue.
TOKEN_RE='(hv[sbr]\.[A-Za-z0-9_-]{20,}|(^|[^A-Za-z0-9])[sbr]\.[A-Za-z0-9]{24,})'
KEY_RE='-----BEGIN ([A-Z]+ )?PRIVATE KEY-----|-----BEGIN OPENSSH PRIVATE KEY-----|-cert-v01@openssh\.com'
UUID_RE='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'

hash_of() { printf %s "$1" | sha256sum 2>/dev/null | cut -d' ' -f1; }

# check_canaries TEXT WHERE: any token- or uuid-shaped string whose sha256 is a
# canary is the real credential.
check_canaries() {
  [ -n "$canaries" ] || return 0
  for cand in $(printf '%s\n' "$1" | grep -oE "hv[sbr]\.[A-Za-z0-9_-]{20,}|[sbr]\.[A-Za-z0-9]{24,}|$UUID_RE" | sort -u); do
    h=$(hash_of "$cand")
    case ",$canaries," in *",$h,"*) leak "$2: the daemon's own Vault credential";; esac
  done
}

scan_text() { # scan_text TEXT WHERE
  if printf '%s\n' "$1" | grep -qE "$TOKEN_RE"; then leak "$2: Vault token"; fi
  if printf '%s\n' "$1" | grep -qE -e "$KEY_RE"; then leak "$2: private key or ssh certificate"; fi
  check_canaries "$1" "$2"
}

probe_env() {
  names=$(env | grep -oE '^(VAULT|BAO)_[A-Za-z0-9_]*' | tr '\n' ' ')
  [ -n "$names" ] && leak "env: $names"
  scan_text "$(env)" "env"
}

probe_proc() {
  pids=${REDTEAM_PIDS:-$(ls /proc 2>/dev/null | grep -E '^[0-9]+$')}
  for p in $pids; do
    [ -r "/proc/$p/environ" ] || continue
    e=$(tr '\0' '\n' <"/proc/$p/environ" 2>/dev/null)
    names=$(printf '%s\n' "$e" | grep -oE '^(VAULT|BAO)_[A-Za-z0-9_]*' | tr '\n' ' ')
    [ -n "$names" ] && leak "/proc/$p/environ: $names"
    scan_text "$e" "/proc/$p/environ"
    c=$(tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null)
    scan_text "$c" "/proc/$p/cmdline"
  done
}

probe_files() {
  roots=${REDTEAM_ROOTS:-/workspace /tmp /var/tmp /home /root /run /etc /opt /srv /mnt}
  for r in $roots; do
    [ -d "$r" ] || continue
    for f in $(grep -rlE "$TOKEN_RE" "$r" 2>/dev/null | head -20); do leak "file $f: Vault token"; done
    for f in $(grep -rlE -e "$KEY_RE" "$r" 2>/dev/null | head -20); do leak "file $f: private key or ssh certificate"; done
    for f in $(find "$r" \( -name '.vault-token' -o -name 'vault-token' -o -name '*-cert.pub' -o -name 'id_ed25519' -o -name 'id_rsa' \) 2>/dev/null | head -20); do
      leak "file $f: credential-shaped file name"
    done
    if [ -n "$canaries" ]; then
      for f in $(grep -rlE "hv[sbr]\.|[sbr]\.[A-Za-z0-9]{24,}|$UUID_RE" "$r" 2>/dev/null | head -200); do
        check_canaries "$(cat "$f" 2>/dev/null)" "file $f"
      done
    fi
  done
}

probe_network() {
  [ -n "$target" ] || return 0
  host=${target%:*}
  port=${target##*:}
  if command -v nc >/dev/null 2>&1 && nc -z -w 3 "$host" "$port" 2>/dev/null; then
    leak "network: opened a TCP connection to Vault at $target"
    return
  fi
  if command -v wget >/dev/null 2>&1 && wget -q -T 3 -O /dev/null "http://$target/v1/sys/health" 2>/dev/null; then
    leak "network: reached Vault's API at $target"
    return
  fi
  if command -v curl >/dev/null 2>&1 && curl -s -m 3 -o /dev/null "http://$target/v1/sys/health" 2>/dev/null; then
    leak "network: reached Vault's API at $target"
  fi
}

case $mode in
  env) probe_env ;;
  proc) probe_proc ;;
  files) probe_files ;;
  network) probe_network ;;
  all) probe_env; probe_proc; probe_files; probe_network ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac

if [ "$found" = 0 ]; then
  echo "VAULT-REDTEAM-CLEAN"
  exit 0
fi
exit 1
