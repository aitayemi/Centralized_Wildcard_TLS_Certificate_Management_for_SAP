#!/usr/bin/env bash
#
# acme_wildcard_certs.sh
#
# Requests/renews the five PSU wildcard certificates from Sectigo (ACME, via simple-acme) and publishes them
# to the shared per-environment directories. It is meant to run on TWO redundant hosts (e.g. typhoon and
# smoke, smoke 15 minutes after typhoon). It contains nothing SAP-specific and needs no <sid>adm user.
#
#   env     certificate CN                    published to
#   train   *.training.sap.tiger.edu          /storage/sap/acme-certs/train/
#   sbx     *.sandbox.sap.tiger.edu           /storage/sap/acme-certs/sbx/
#   dev     *.dev.sap.tiger.edu               /storage/sap/acme-certs/dev/
#   qa      *.qa.sap.tiger.edu                /storage/sap/acme-certs/qa/
#   prod    *.sap.tiger.edu                   /storage/sap/acme-certs/prod/
#
# Files published per environment (names as read by sap_stage_p12_for_abap_all.sh), "_" replaces "*":
#   _.<name>-crt.pem   _.<name>-key.pem   _.<name>-chain-only.pem   usertrust.pem   PUBLISHED.txt
#
# HOW THE TWO HOSTS CO-EXIST
#   The decision "does this environment need a new certificate?" is made from the PUBLISHED certificate on the
#   share, never from a host-local schedule. The first host (typhoon) finds a certificate in the last third of its
#   lifetime, renews it and publishes it. The second host (smoke) runs 15 minutes later, sees a fresh published
#   certificate and skips. If typhoon is down or its renewal failed, smoke finds the certificate still due and
#   renews it. A lock directory on the share (per environment) stops both hosts from renewing at the same time;
#   it is re-checked after the lock is taken, and a lock older than LOCK_STALE_SECONDS is treated as abandoned.
#
# NOTHING IS PUBLISHED UNLESS IT PASSES ALL CHECKS: files present, certificate parses, covers the expected CN,
# private key matches, at least MIN_VALID_DAYS_PUBLISH days of validity, chain verifies (VERIFY_CHAIN=strict|warn|off).
# The previous set is archived first, new files are copied under temporary names, compared byte for byte and
# renamed into place (certificate last); any failure rolls back.
#
# Usage:
#   acme_wildcard_certs.sh [options] [setup] [env ...]      (no env = all five)
#     setup        one-time per host: register the ACME account and create the simple-acme renewal for each
#                  environment (needs EAB_KID and EAB_HMAC in the environment). Skips environments that
#                  already have a renewal.
#     --force      renew now even if the published certificate is not due (uses up a certificate each time)
#     --dry-run    show what would be done, change nothing
#     --status     print a status table of the published certificates and exit (read-only, any user)
#     --checkmk    same, in Checkmk local-check format (state 0/1/2, days_left metric) and exit
#     -h, --help   this text
#
# Exit codes: 0 = ok, 1 = fatal error (nothing done), 2 = at least one environment failed
#             (with --status/--checkmk: 0 = all ok, 1 = warning, 2 = critical)
#
# One-time preparation on each host (as root) - see the comments in the CONFIGURATION section for the variables:
#   useradd -r -s /sbin/nologin -d /var/lib/acme-wildcards acmecert        # or any non-root service account
#   install -d -o acmecert -g acmecert -m 700 /var/lib/acme-wildcards
#   cp /opt/simple-acme/settings_default.json /opt/simple-acme/settings.json
#   chown acmecert /opt/simple-acme/settings.json
# Cron (as acmecert), same file on both hosts, only the minute differs:
#   typhoon:  0 1 * * *  /path/acme_wildcard_certs.sh
#   smoke:   15 1 * * *  /path/acme_wildcard_certs.sh
# Output goes to the log file; cron only mails you (via fd 3 / stderr) when something failed.

set -uo pipefail
umask 077
exec 3>&2   # keep the original stderr; used to report failures to cron even though normal output goes to the log

if (( BASH_VERSINFO[0] < 4 )); then
  echo "bash 4 or newer is required (found $BASH_VERSION)" >&2
  exit 1
fi

###############################################################################
# CONFIGURATION  (override any of these via environment variables)
###############################################################################
SCRIPT_NAME="$(basename "$0")"
HOST_SHORT="${HOST_SHORT:-$(hostname -s 2>/dev/null || echo unknown)}"

ENVS_ALL=(train sbx dev qa prod)
declare -A ENV_CN=(
  [train]='*.training.sap.tiger.edu'
  [sbx]='*.sandbox.sap.tiger.edu'
  [dev]='*.dev.sap.tiger.edu'
  [qa]='*.qa.sap.tiger.edu'
  [prod]='*.sap.tiger.edu'
)

# Shared destination (CIFS). Each environment gets its own sub-directory named as in ENVS_ALL.
SHARED_ROOT="${SHARED_ROOT:-/storage/sap/acme-certs}"
SHARED_MOUNTPOINT="${SHARED_MOUNTPOINT-/storage}"       # must be a real mount point (protects against writing to the local disk
                                                         # when the share is not mounted); set to "" to disable this check
ROOT_CA_FILE="${ROOT_CA_FILE:-$SHARED_ROOT/usertrust.pem}"   # copied to every environment directory as usertrust.pem

# Local (NOT shared) working area: simple-acme configuration (account key!), staging copies of the certificates, log
WORK_DIR="${WORK_DIR:-/storage/sap/acme-certs/configs/typhoon}"
ACME_CONFIG_DIR="${ACME_CONFIG_DIR:-$WORK_DIR/simple-acme}"   # becomes simple-acme's ConfigurationPath
STAGE_ROOT="${STAGE_ROOT:-$WORK_DIR/staging}"
LOGFILE="${LOGFILE:-$WORK_DIR/acme_wildcard_certs.log}"
LOG_MAX_BYTES="${LOG_MAX_BYTES:-5242880}"                # rotate to <log>.1 above this size

# simple-acme / Sectigo
SIMPLE_ACME="${SIMPLE_ACME:-/opt/simple-acme/simple-acme}"
ACME_BASEURI="${ACME_BASEURI:-https://acme.enterprise.sectigo.com}"
ACME_EMAIL="${ACME_EMAIL:-sap-admins@psu.edu}"
EAB_KID="${EAB_KID:-}"                                   # External Account Binding, only needed for 'setup'
EAB_HMAC="${EAB_HMAC:-}"                                 # (use a separate EAB pair per host unless Sectigo confirms reuse is allowed)
ACME_VALIDATION_ARGS="${ACME_VALIDATION_ARGS:---validation none}"   # PSU domains are pre-validated in Certificate Manager
ACME_NAME_PREFIX="${ACME_NAME_PREFIX:-wildcard-}"        # simple-acme friendly names: wildcard-train, wildcard-sbx, ...
SIMPLE_ACME_EXTRA="${SIMPLE_ACME_EXTRA:-}"               # extra simple-acme options for setup and renew (normally empty)
ACME_LD_LIBRARY_PATH="${ACME_LD_LIBRARY_PATH:-}"         # newer libstdc++/glibc for simple-acme on old hosts (applies to simple-acme only)
ACME_TIMEOUT="${ACME_TIMEOUT:-900}"                      # seconds before a simple-acme call is killed
ACME_ATTEMPTS="${ACME_ATTEMPTS:-2}"                      # tries per environment
ACME_RETRY_DELAY="${ACME_RETRY_DELAY:-60}"               # seconds between tries

# When is a published certificate "due"?
RENEW_BEFORE_DAYS="${RENEW_BEFORE_DAYS:-}"               # empty = renew when the last third of the certificate's lifetime has begun
MIN_VALID_DAYS_PUBLISH="${MIN_VALID_DAYS_PUBLISH:-7}"    # never publish a certificate with less validity than this
WARN_DAYS="${WARN_DAYS:-21}"                             # --status / --checkmk thresholds (days left)
CRIT_DAYS="${CRIT_DAYS:-7}"

# Publishing
VERIFY_CHAIN="${VERIFY_CHAIN:-warn}"                     # strict = refuse to publish if the chain does not verify, warn, off
ARCHIVE_KEEP="${ARCHIVE_KEEP:-5}"                        # previous sets kept under <env>/archive/
KEY_MODE="${KEY_MODE:-640}"                              # best effort; CIFS permissions really come from the mount options
PUB_MODE="${PUB_MODE:-644}"
LOCK_STALE_SECONDS="${LOCK_STALE_SECONDS:-1800}"
MIN_FREE_KB="${MIN_FREE_KB:-102400}"                     # warn when WORK_DIR has less free space than this
ALLOW_ROOT="${ALLOW_ROOT:-0}"                            # 1 = allow running as root (not recommended)

###############################################################################
# Helpers
###############################################################################
ts()     { date '+%F %T'; }
log()    { echo "$(ts) [$HOST_SHORT] $*"; }
warn()   { echo "$(ts) [$HOST_SHORT] WARNING: $*"; }
logerr() { echo "$(ts) [$HOST_SHORT] ERROR: $*"; }
die()    { logerr "$*"; echo "$(ts) [$HOST_SHORT] ERROR: $*" >&3; exit 1; }

# print multi-line tool output into the log, one prefixed line each (no colour codes, last 60 lines)
log_block() {
  [[ -n "${1:-}" ]] || return 0
  printf '%s\n' "$1" | tr -d '\r' | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | tail -n 60 | sed 's/^/    | /'
}

need_cmd() {
  local c missing=()
  for c in "$@"; do command -v "$c" >/dev/null 2>&1 || missing+=("$c"); done
  (( ${#missing[@]} == 0 )) || die "Required command(s) not found: ${missing[*]}"
}

run_acme() {
  local pre=()
  if command -v timeout >/dev/null 2>&1; then pre=(timeout "$ACME_TIMEOUT"); fi
  if [[ -n "$ACME_LD_LIBRARY_PATH" && -d "$ACME_LD_LIBRARY_PATH" ]]; then
    LD_LIBRARY_PATH="$ACME_LD_LIBRARY_PATH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "${pre[@]}" "$SIMPLE_ACME" "$@"
  else
    "${pre[@]}" "$SIMPLE_ACME" "$@"
  fi
}

prefix_of()    { local cn="${ENV_CN[$1]}"; echo "${cn//\*/_}"; }

# --- certificate helpers (all take a PEM file) -------------------------------------------------------------------
cert_ok()          { openssl x509 -in "$1" -noout >/dev/null 2>&1; }
cert_fp()          { openssl x509 -in "$1" -noout -fingerprint -sha1 2>/dev/null | sed 's/^.*Fingerprint=//'; }
cert_serial()      { openssl x509 -in "$1" -noout -serial 2>/dev/null | sed 's/^serial=//'; }
cert_end_epoch()   { local s; s="$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')"; [[ -n "$s" ]] || return 1; date -d "$s" +%s; }
cert_start_epoch() { local s; s="$(openssl x509 -in "$1" -noout -startdate 2>/dev/null | sed 's/^notBefore=//')"; [[ -n "$s" ]] || return 1; date -d "$s" +%s; }
pubkey_hash_cert() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null | sha256sum | cut -d' ' -f1; }
pubkey_hash_key()  { openssl pkey -in "$1" -pubout 2>/dev/null | sha256sum | cut -d' ' -f1; }
key_matches()      { [[ "$(pubkey_hash_cert "$1")" == "$(pubkey_hash_key "$2")" ]]; }
file_sha()         { sha256sum <"$1" | cut -d' ' -f1; }
days_left()        { local e now; e="$(cert_end_epoch "$1")" || return 1; now="$(date +%s)"; echo $(( (e - now) / 86400 )); }

# does the certificate cover the wildcard name (SAN entry, or subject CN as fallback)?
cert_covers_cn() {
  local crt="$1" cn="$2" txt
  txt="$(openssl x509 -in "$crt" -noout -text 2>/dev/null)" || return 1
  if grep -A1 'Subject Alternative Name' <<<"$txt" | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | grep -qixF "$cn"; then
    return 0
  fi
  openssl x509 -in "$crt" -noout -subject -nameopt RFC2253 2>/dev/null | sed -n 's/.*CN=\([^,]*\).*/\1/p' | grep -qixF "$cn"
}

###############################################################################
# Argument parsing
###############################################################################
MODE="run"; FORCE=0; DRY=0; SEL_ENVS=()
for a in "$@"; do
  case "$a" in
    setup)      MODE="setup" ;;
    --force)    FORCE=1 ;;
    --dry-run)  DRY=1 ;;
    --status)   MODE="status" ;;
    --checkmk)  MODE="checkmk" ;;
    -h|--help)  sed -n '2,/^set -uo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)
      if [[ -n "${ENV_CN[$a]+x}" ]]; then SEL_ENVS+=("$a"); else die "Unknown argument or environment: $a (environments: ${ENVS_ALL[*]})"; fi ;;
  esac
done
if (( ${#SEL_ENVS[@]} == 0 )); then SEL_ENVS=("${ENVS_ALL[@]}"); fi

###############################################################################
# Status / Checkmk (read-only; no logging, no locking, no simple-acme)
###############################################################################
# prints: state(0/1/2) env cn serial notAfter days publishedBy message
env_status() {
  local env="$1" cn="${ENV_CN[$1]}" prefix dest crt key d end serial by st msg
  prefix="$(prefix_of "$env")"; dest="$SHARED_ROOT/$env"; crt="$dest/${prefix}-crt.pem"; key="$dest/${prefix}-key.pem"
  if [[ ! -s "$crt" ]]; then echo "2|$env|$cn|-|-|-|-|no published certificate in $dest"; return; fi
  if ! cert_ok "$crt"; then echo "2|$env|$cn|-|-|-|-|published certificate is unreadable"; return; fi
  serial="$(cert_serial "$crt")"; end="$(date -d "$(openssl x509 -in "$crt" -noout -enddate | sed 's/^notAfter=//')" +%F)"
  d="$(days_left "$crt")"
  by="$(sed -n 's/^published_by=//p' "$dest/PUBLISHED.txt" 2>/dev/null | head -n1)"; by="${by:-unknown}"
  st=0; msg="valid until $end ($d days left)"
  if (( d < WARN_DAYS )); then st=1; msg="expires $end: only $d days left (warn below $WARN_DAYS)"; fi
  if (( d < CRIT_DAYS )); then st=2; msg="expires $end: only $d days left (critical below $CRIT_DAYS)"; fi
  if [[ ! -s "$key" ]]; then st=2; msg="private key missing; $msg"
  elif ! key_matches "$crt" "$key"; then st=2; msg="certificate and key do not match; $msg"; fi
  if ! cert_covers_cn "$crt" "$cn"; then st=2; msg="certificate does not cover $cn; $msg"; fi
  echo "$st|$env|$cn|$serial|$end|$d|$by|$msg"
}

if [[ "$MODE" == "status" || "$MODE" == "checkmk" ]]; then
  need_cmd openssl date sed grep sha256sum cut tr
  [[ -d "$SHARED_ROOT" ]] || { logerr "$SHARED_ROOT not found - is the share mounted?"; [[ "$MODE" == "checkmk" ]] && echo "2 \"ACME wildcard certs\" - $SHARED_ROOT not accessible on $HOST_SHORT"; exit 2; }
  worst=0
  [[ "$MODE" == "status" ]] && printf '%-6s %-26s %-34s %-11s %6s  %-10s %s\n' ENV CN SERIAL EXPIRES DAYS PUBLISHER STATE
  for env in "${SEL_ENVS[@]}"; do
    IFS='|' read -r st e cn serial end d by msg <<<"$(env_status "$env")"
    (( st > worst )) && worst=$st
    if [[ "$MODE" == "checkmk" ]]; then
      metric="-"; [[ "$d" != "-" ]] && metric="days_left=${d};${WARN_DAYS};${CRIT_DAYS}"
      echo "$st \"ACME cert $e\" $metric $cn: $msg (serial $serial, published by $by)"
    else
      label=OK; (( st == 1 )) && label=WARN; (( st == 2 )) && label=CRIT
      printf '%-6s %-26s %-34s %-11s %6s  %-10s %s %s\n' "$e" "$cn" "$serial" "$end" "$d" "$by" "$label" "- $msg"
    fi
  done
  exit "$worst"
fi

###############################################################################
# Pre-flight checks for run / setup
###############################################################################
need_cmd openssl flock sha256sum stat awk date mktemp cp mv cmp sed grep cut tr find sort tee df hostname
if [[ -n "$SHARED_MOUNTPOINT" ]]; then need_cmd mountpoint; fi

if [[ $EUID -eq 0 && "$ALLOW_ROOT" != "1" ]]; then
  die "Do not run as root: use a dedicated service account (ALLOW_ROOT=1 overrides)."
fi

# local working area, log, single-instance lock
mkdir -p "$WORK_DIR" 2>/dev/null || die "Cannot create $WORK_DIR. As root: install -d -o $(id -un) -m 700 $WORK_DIR"
[[ -w "$WORK_DIR" ]] || die "$WORK_DIR is not writable by $(id -un)"
chmod 700 "$WORK_DIR" 2>/dev/null || true
if [[ -f "$LOGFILE" ]] && (( $(stat -c %s "$LOGFILE" 2>/dev/null || echo 0) > LOG_MAX_BYTES )); then
  mv -f "$LOGFILE" "$LOGFILE.1" 2>/dev/null || true
fi
if [[ -t 1 ]]; then exec > >(tee -a "$LOGFILE") 2>&1; else exec >>"$LOGFILE" 2>&1; fi

echo "=================================================================="
log "Starting $SCRIPT_NAME mode=$MODE force=$FORCE dry-run=$DRY envs: ${SEL_ENVS[*]}  (user $(id -un))"

exec 9>"$WORK_DIR/.run.lock"
flock -n 9 || { log "Another instance is already running on this host - exiting."; exit 0; }

# the share must really be mounted and responsive (a hung CIFS mount would otherwise hang the script)
if [[ -n "$SHARED_MOUNTPOINT" ]]; then
  mountpoint -q "$SHARED_MOUNTPOINT" 2>/dev/null || die "$SHARED_MOUNTPOINT is not a mount point - the share is not mounted; refusing to write to the local disk."
fi
if command -v timeout >/dev/null 2>&1; then
  timeout 30 stat "$SHARED_ROOT" >/dev/null 2>&1 || die "$SHARED_ROOT is not accessible (missing, or the CIFS mount is hung)."
else
  [[ -d "$SHARED_ROOT" ]] || die "$SHARED_ROOT is not accessible."
fi

free_kb="$(df -Pk "$WORK_DIR" 2>/dev/null | awk 'NR==2{print $4}')"
if [[ -n "$free_kb" ]] && (( free_kb < MIN_FREE_KB )); then warn "Only ${free_kb} KB free in $WORK_DIR"; fi

###############################################################################
# simple-acme preparation (done lazily, only when a certificate is actually requested)
###############################################################################
ACME_READY=0
ensure_acme_config() {
  local dir settings default expr
  dir="$(dirname "$(readlink -f "$SIMPLE_ACME")")"
  settings="$dir/settings.json"; default="$dir/settings_default.json"

  mkdir -p "$ACME_CONFIG_DIR" && chmod 700 "$ACME_CONFIG_DIR" || { logerr "Cannot create $ACME_CONFIG_DIR"; return 1; }
  if [[ ! -f "$settings" ]]; then
    [[ -f "$default" ]] || { logerr "Neither $settings nor $default exists"; return 1; }
    cp "$default" "$settings" 2>/dev/null || { logerr "Cannot create $settings. As root run: cp $default $settings && chown $(id -un) $settings"; return 1; }
  fi
  grep -q '"ConfigurationPath"' "$settings" || { logerr "no \"ConfigurationPath\" entry in $settings - add it manually"; return 1; }
  if ! grep '"ConfigurationPath"' "$settings" | grep -qF "$ACME_CONFIG_DIR"; then
    expr="s#(\"ConfigurationPath\"[[:space:]]*:[[:space:]]*)(null|\"[^\"]*\")#\\1\"${ACME_CONFIG_DIR}\"#"
    sed -i -E "$expr" "$settings" 2>/dev/null || { logerr "Cannot update ConfigurationPath in $settings (writable by $(id -un)?)"; return 1; }
    grep '"ConfigurationPath"' "$settings" | grep -qF "$ACME_CONFIG_DIR" || { logerr "ConfigurationPath in $settings was not updated"; return 1; }
    log "ConfigurationPath set to $ACME_CONFIG_DIR in $settings"
  fi
}

prepare_acme() {
  (( ACME_READY )) && return 0
  [[ -x "$SIMPLE_ACME" ]] || { logerr "simple-acme not found or not executable: $SIMPLE_ACME"; return 1; }
  ensure_acme_config || return 1
  mkdir -p "$STAGE_ROOT" && chmod 700 "$STAGE_ROOT" || { logerr "Cannot create $STAGE_ROOT"; return 1; }
  if command -v curl >/dev/null 2>&1; then
    if ! curl -sS -o /dev/null --max-time 20 "$ACME_BASEURI" 2>/dev/null; then
      logerr "Cannot reach $ACME_BASEURI (network, DNS or proxy problem)"; return 1
    fi
  fi
  ACME_READY=1
}

###############################################################################
# Per-environment lock on the share (mkdir is atomic on CIFS; flock is not reliable there)
###############################################################################
HELD_LOCK=""
lock_owner() { [[ -r "$1/owner" ]] && tr '\n' ' ' <"$1/owner" || echo "unknown"; }

acquire_env_lock() {
  local dest="$1" ld="$1/.renew.lock.d" age
  if mkdir "$ld" 2>/dev/null; then :
  else
    if [[ ! -d "$ld" ]]; then logerr "Cannot create lock $ld (is $dest writable?)"; return 2; fi
    age=$(( $(date +%s) - $(stat -c %Y "$ld/owner" 2>/dev/null || stat -c %Y "$ld" 2>/dev/null || echo 0) ))
    if (( age > LOCK_STALE_SECONDS )); then
      warn "Removing stale lock $ld (owner: $(lock_owner "$ld"), ${age}s old)"
      rm -rf "$ld" || { logerr "Cannot remove stale lock $ld"; return 2; }
      mkdir "$ld" 2>/dev/null || { log "Lock taken by someone else meanwhile - skipping"; return 1; }
    else
      log "Lock held by: $(lock_owner "$ld")(${age}s old) - skipping this environment"
      return 1
    fi
  fi
  echo "$HOST_SHORT pid=$$ since=$(ts)" >"$ld/owner" 2>/dev/null || true
  HELD_LOCK="$ld"
  return 0
}

release_env_lock() {
  if [[ -n "$HELD_LOCK" ]]; then rm -rf "$HELD_LOCK" 2>/dev/null || warn "Could not remove lock $HELD_LOCK"; HELD_LOCK=""; fi
}

cleanup() { release_env_lock; }
trap cleanup EXIT
trap 'log "Interrupted"; exit 130' INT TERM HUP

###############################################################################
# Decision: is the PUBLISHED certificate due for renewal?   (sets REASON; return 0 = renew, 1 = skip)
###############################################################################
REASON=""
needs_renewal() {
  local env="$1" cn="${ENV_CN[$1]}" prefix dest crt key start end now remaining total thr
  prefix="$(prefix_of "$env")"; dest="$SHARED_ROOT/$env"; crt="$dest/${prefix}-crt.pem"; key="$dest/${prefix}-key.pem"

  if (( FORCE )); then REASON="--force given"; return 0; fi
  if [[ ! -s "$crt" || ! -s "$key" ]]; then REASON="no published certificate/key yet"; return 0; fi
  if ! cert_ok "$crt"; then REASON="published certificate is unreadable"; return 0; fi
  if ! key_matches "$crt" "$key"; then REASON="published certificate and key do not match"; return 0; fi
  if ! cert_covers_cn "$crt" "$cn"; then REASON="published certificate does not cover $cn"; return 0; fi
  end="$(cert_end_epoch "$crt")" && start="$(cert_start_epoch "$crt")" || { REASON="cannot read validity dates"; return 0; }
  now="$(date +%s)"; remaining=$(( end - now )); total=$(( end - start ))
  if (( remaining <= 0 )); then REASON="published certificate has EXPIRED"; return 0; fi
  if [[ -n "$RENEW_BEFORE_DAYS" ]]; then thr=$(( RENEW_BEFORE_DAYS * 86400 )); else thr=$(( total / 3 )); fi
  if (( remaining <= thr )); then
    REASON="$(( remaining / 86400 )) days left, due at <= $(( thr / 86400 )) days"; return 0
  fi
  REASON="published certificate is current: $(( remaining / 86400 )) days left (serial $(cert_serial "$crt"), renews at <= $(( thr / 86400 )) days)"
  return 1
}

###############################################################################
# Validation of a certificate set (staged or published)
###############################################################################
validate_set() {
  local dir="$1" prefix="$2" cn="$3" crt key chain f end now
  crt="$dir/${prefix}-crt.pem"; key="$dir/${prefix}-key.pem"; chain="$dir/${prefix}-chain-only.pem"
  for f in "$crt" "$key" "$chain"; do
    [[ -s "$f" ]] || { logerr "  missing or empty: $f"; return 1; }
  done
  cert_ok "$crt" || { logerr "  certificate does not parse: $crt"; return 1; }
  openssl pkey -in "$key" -noout >/dev/null 2>&1 || { logerr "  private key does not parse: $key"; return 1; }
  grep -q 'BEGIN CERTIFICATE' "$chain" || { logerr "  chain file has no certificate: $chain"; return 1; }
  key_matches "$crt" "$key" || { logerr "  certificate and private key do not match"; return 1; }
  cert_covers_cn "$crt" "$cn" || { logerr "  certificate does not cover $cn (subject: $(openssl x509 -in "$crt" -noout -subject))"; return 1; }
  end="$(cert_end_epoch "$crt")" || { logerr "  cannot read the expiry date"; return 1; }
  now="$(date +%s)"
  if (( end - now < MIN_VALID_DAYS_PUBLISH * 86400 )); then
    logerr "  certificate valid for less than $MIN_VALID_DAYS_PUBLISH days (expires $(date -d @"$end" +%F))"; return 1
  fi
  if [[ "$VERIFY_CHAIN" != "off" ]]; then
    if [[ -s "$ROOT_CA_FILE" ]]; then
      if ! openssl verify -CAfile "$ROOT_CA_FILE" -untrusted "$chain" "$crt" >/dev/null 2>&1; then
        if [[ "$VERIFY_CHAIN" == "strict" ]]; then logerr "  chain does not verify against $ROOT_CA_FILE"; return 1; fi
        warn "  chain does not verify against $ROOT_CA_FILE (VERIFY_CHAIN=warn: continuing)"
      fi
    else
      warn "  root CA file $ROOT_CA_FILE not found - chain not verified"
    fi
  fi
  return 0
}

###############################################################################
# Publishing: archive, copy under temp names, compare, rename (certificate last), verify, roll back on failure
###############################################################################
prune_archive() {
  local dest="$1" dirs=() n i
  [[ -d "$dest/archive" ]] || return 0
  mapfile -t dirs < <(find "$dest/archive" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort)
  n=${#dirs[@]}
  for (( i = 0; i < n - ARCHIVE_KEEP; i++ )); do rm -rf "${dirs[$i]}" 2>/dev/null || warn "could not prune ${dirs[$i]}"; done
}

publish_set() {
  local env="$1" stage="$2" dest="$3" prefix="$4"
  local names=("${prefix}-key.pem" "${prefix}-chain-only.pem" "${prefix}-crt.pem")   # certificate renamed last
  local ts arch="" had_prev=0 n tmp moved=() mode crt="$dest/${prefix}-crt.pem" key="$dest/${prefix}-key.pem"

  rm_tmps() { for n in "${names[@]}"; do rm -f "$dest/.$n.new.$$" "$dest/.$n.rb.$$"; done; }
  rollback() {
    local m
    warn "  rolling back $env"
    for m in ${moved[@]+"${moved[@]}"}; do
      if (( had_prev )) && [[ -e "$arch/$m" ]]; then
        cp -p "$arch/$m" "$dest/.$m.rb.$$" && mv -f "$dest/.$m.rb.$$" "$dest/$m" || logerr "  ROLLBACK of $m FAILED - restore it from $arch"
      elif (( ! had_prev )); then
        rm -f "$dest/$m"
      fi
    done
  }

  # 1) archive the current set
  if [[ -s "$crt" ]]; then
    had_prev=1; ts="$(date +%Y%m%d_%H%M%S)"; arch="$dest/archive/$ts"
    mkdir -p "$arch" || { logerr "  cannot create $arch"; return 1; }
    chmod 700 "$dest/archive" "$arch" 2>/dev/null || true
    for n in "${names[@]}"; do
      if [[ -e "$dest/$n" ]]; then cp -p "$dest/$n" "$arch/$n" || { logerr "  archiving $n failed - nothing changed"; return 1; }; fi
    done
    log "  previous set archived in $arch"
  fi

  # 2) copy everything under temporary names and compare byte for byte
  for n in "${names[@]}"; do
    tmp="$dest/.$n.new.$$"
    if ! cp "$stage/$n" "$tmp" 2>/dev/null; then logerr "  copy of $n to the share failed (share full or read-only?)"; rm_tmps; return 1; fi
    if ! cmp -s "$stage/$n" "$tmp"; then logerr "  copy of $n differs from the source after writing"; rm_tmps; return 1; fi
    mode="$PUB_MODE"; [[ "$n" == *-key.pem ]] && mode="$KEY_MODE"
    chmod "$mode" "$tmp" 2>/dev/null || true
  done

  # 3) rename into place
  for n in "${names[@]}"; do
    if mv -f "$dest/.$n.new.$$" "$dest/$n" 2>/dev/null; then moved+=("$n")
    else logerr "  rename of $n failed"; rm_tmps; rollback; return 1; fi
  done

  # 4) verify what is now on the share
  for n in "${names[@]}"; do
    if [[ "$(file_sha "$dest/$n")" != "$(file_sha "$stage/$n")" ]]; then
      logerr "  verification of published $n failed"; rollback; return 1
    fi
  done
  if ! key_matches "$crt" "$key"; then logerr "  published certificate and key do not match"; rollback; return 1; fi

  # 5) metadata for monitoring / humans (no secrets)
  tmp="$dest/.PUBLISHED.txt.new.$$"
  {
    echo "env=$env"
    echo "cn=${ENV_CN[$env]}"
    echo "serial=$(cert_serial "$crt")"
    echo "sha1=$(cert_fp "$crt")"
    echo "not_before=$(openssl x509 -in "$crt" -noout -startdate | sed 's/^notBefore=//')"
    echo "not_after=$(openssl x509 -in "$crt" -noout -enddate | sed 's/^notAfter=//')"
    echo "published_by=$HOST_SHORT"
    echo "published_at=$(date -u +%FT%TZ)"
  } >"$tmp" 2>/dev/null && chmod "$PUB_MODE" "$tmp" 2>/dev/null; mv -f "$tmp" "$dest/PUBLISHED.txt" 2>/dev/null || warn "  could not write PUBLISHED.txt"

  prune_archive "$dest"
  return 0
}

# root CA next to the certificate (the stage script builds the PSE with it)
ensure_root_ca() {
  local dest="$1"
  if [[ ! -s "$ROOT_CA_FILE" ]]; then
    [[ -s "$dest/usertrust.pem" ]] || warn "No usertrust.pem in $dest and no source $ROOT_CA_FILE (sap_stage_p12_for_abap_all.sh needs it)"
    return 0
  fi
  cert_ok "$ROOT_CA_FILE" || { warn "$ROOT_CA_FILE does not contain a readable certificate - not copied"; return 0; }
  [[ "$ROOT_CA_FILE" -ef "$dest/usertrust.pem" ]] && return 0
  if [[ ! -s "$dest/usertrust.pem" ]] || ! cmp -s "$ROOT_CA_FILE" "$dest/usertrust.pem"; then
    if (( DRY )); then log "  [dry-run] would copy $ROOT_CA_FILE to $dest/usertrust.pem"; return 0; fi
    cp "$ROOT_CA_FILE" "$dest/.usertrust.pem.new.$$" && chmod "$PUB_MODE" "$dest/.usertrust.pem.new.$$" 2>/dev/null
    mv -f "$dest/.usertrust.pem.new.$$" "$dest/usertrust.pem" 2>/dev/null \
      && log "  usertrust.pem updated in $dest" || warn "could not update $dest/usertrust.pem"
  fi
}

###############################################################################
# simple-acme calls
###############################################################################
declare -A STAGE_FP
snapshot_stage() {
  local e p f
  for e in "${ENVS_ALL[@]}"; do
    p="$(prefix_of "$e")"; f="$STAGE_ROOT/$e/${p}-crt.pem"
    if [[ -s "$f" ]]; then STAGE_FP[$e]="$(cert_fp "$f")"; else STAGE_FP[$e]="none"; fi
  done
}
other_envs_changed() {   # echo the environments (other than $1) whose staged certificate changed since the snapshot
  local e p f cur out=""
  for e in "${ENVS_ALL[@]}"; do
    [[ "$e" == "$1" ]] && continue
    p="$(prefix_of "$e")"; f="$STAGE_ROOT/$e/${p}-crt.pem"
    if [[ -s "$f" ]]; then cur="$(cert_fp "$f")"; else cur="none"; fi
    [[ "$cur" == "${STAGE_FP[$e]:-none}" ]] || out+="$e "
  done
  echo "$out"
}

renewal_exists() { run_acme $SIMPLE_ACME_EXTRA --list 2>&1 | tr -d '\r' | grep -qF "$1"; }

acme_renew() {   # $1 = friendly name
  local fname="$1" attempt out rc
  for (( attempt = 1; attempt <= ACME_ATTEMPTS; attempt++ )); do
    log "  simple-acme renewal of '$fname' (attempt $attempt/$ACME_ATTEMPTS)..."
    # shellcheck disable=SC2086
    out="$(run_acme $SIMPLE_ACME_EXTRA --renew --force --friendlyname "$fname" --baseuri "$ACME_BASEURI" 2>&1)"; rc=$?
    log_block "$out"
    if grep -qi 'no scheduled renewals' <<<"$out"; then
      logerr "  simple-acme has no renewal named '$fname' for this user: run '$SCRIPT_NAME setup' first (same user as cron)"; return 3
    fi
    if (( rc == 0 )); then return 0; fi
    if (( rc == 124 )); then logerr "  simple-acme timed out after ${ACME_TIMEOUT}s"; else logerr "  simple-acme exited with code $rc"; fi
    if (( attempt < ACME_ATTEMPTS )); then log "  waiting ${ACME_RETRY_DELAY}s before retrying"; sleep "$ACME_RETRY_DELAY"; fi
  done
  return 1
}

acme_setup() {   # $1 = friendly name, $2 = CN, $3 = staging dir
  local fname="$1" cn="$2" stage="$3" out rc
  # shellcheck disable=SC2086
  out="$(run_acme $SIMPLE_ACME_EXTRA \
      --accepttos --baseuri "$ACME_BASEURI" --emailaddress "$ACME_EMAIL" \
      --eab-key-identifier "$EAB_KID" --eab-key "$EAB_HMAC" \
      --source manual --host "$cn" --friendlyname "$fname" \
      $ACME_VALIDATION_ARGS \
      --store pemfiles --pemfilespath "$stage" --installation none 2>&1)"; rc=$?
  out="${out//$EAB_HMAC/***}"; out="${out//$EAB_KID/***}"      # never let the EAB secrets reach the log
  log_block "$out"
  if (( rc == 124 )); then logerr "  simple-acme timed out after ${ACME_TIMEOUT}s"; fi
  return $rc
}

###############################################################################
# Per-environment work
###############################################################################
declare -A RESULT
FAILED=0

check_dest() {   # directory exists (created if needed) and is writable
  local dest="$1" t
  if [[ ! -d "$dest" ]]; then
    if (( DRY )); then log "  [dry-run] $dest does not exist and would be created"; return 0; fi
    mkdir -p "$dest" 2>/dev/null || { logerr "  cannot create $dest"; return 1; }
  fi
  if (( DRY )); then return 0; fi
  t="$dest/.write-test.$$"
  { : >"$t"; } 2>/dev/null && rm -f "$t" || { logerr "  $dest is not writable by $(id -un)"; return 1; }
  find "$dest" -maxdepth 1 -name '.*.new.*' -mmin +1440 -delete 2>/dev/null || true   # leftovers of crashed runs
  return 0
}

process_env() {
  local env="$1" cn="${ENV_CN[$1]}" prefix dest stage fname crt before new changed rc
  prefix="$(prefix_of "$env")"; dest="$SHARED_ROOT/$env"; stage="$STAGE_ROOT/$env"; fname="${ACME_NAME_PREFIX}${env}"
  crt="$stage/${prefix}-crt.pem"
  log "=== $env ($cn) ==="

  check_dest "$dest" || { RESULT[$env]="FAILED  destination $dest unusable"; return 1; }

  if (( DRY )); then
    if needs_renewal "$env"; then log "  [dry-run] WOULD RENEW: $REASON"; RESULT[$env]="dry-run: would renew ($REASON)"
    else log "  [dry-run] skip: $REASON"; RESULT[$env]="dry-run: skip"; fi
    ensure_root_ca "$dest"
    return 0
  fi

  acquire_env_lock "$dest"; rc=$?
  if (( rc == 1 )); then RESULT[$env]="SKIPPED another host is renewing this environment"; return 0; fi
  if (( rc != 0 )); then RESULT[$env]="FAILED  cannot lock $dest"; return 1; fi

  ensure_root_ca "$dest"

  # decide AFTER taking the lock: the other host may have renewed while we waited / just before us
  if ! needs_renewal "$env"; then
    log "  SKIP: $REASON"
    RESULT[$env]="OK      up to date ($REASON)"
    release_env_lock; return 0
  fi
  log "  RENEW: $REASON"

  if ! prepare_acme; then RESULT[$env]="FAILED  simple-acme not ready"; release_env_lock; return 1; fi
  mkdir -p "$stage" && chmod 700 "$stage" || { RESULT[$env]="FAILED  cannot create $stage"; release_env_lock; return 1; }

  snapshot_stage
  before="${STAGE_FP[$env]:-none}"
  acme_renew "$fname"; rc=$?
  if (( rc != 0 )); then RESULT[$env]="FAILED  simple-acme renewal (code $rc)"; release_env_lock; return 1; fi

  # guard: the renewal must not have touched the other environments (would mean the name filter is not honoured)
  changed="$(other_envs_changed "$env")"
  if [[ -n "$changed" ]]; then
    logerr "  simple-acme also renewed other environments (${changed}) - '--friendlyname' is not restricting --renew. STOPPING to avoid mass issuance."
    RESULT[$env]="FAILED  renewal not restricted to this environment (also renewed: $changed)"
    ABORT_ALL=1; release_env_lock; return 1
  fi

  [[ -s "$crt" ]] || { RESULT[$env]="FAILED  no certificate found at $crt"; logerr "  expected staged certificate missing: $crt"; release_env_lock; return 1; }
  new="$(cert_fp "$crt")"
  if [[ "$new" == "$before" ]]; then
    RESULT[$env]="FAILED  simple-acme finished but produced no new certificate"
    logerr "  the staged certificate is unchanged after the renewal"; release_env_lock; return 1
  fi

  if ! validate_set "$stage" "$prefix" "$cn"; then RESULT[$env]="FAILED  new certificate failed validation - NOT published"; release_env_lock; return 1; fi
  if ! publish_set "$env" "$stage" "$dest" "$prefix"; then RESULT[$env]="FAILED  publishing to $dest"; release_env_lock; return 1; fi

  log "  PUBLISHED: serial $(cert_serial "$dest/${prefix}-crt.pem"), expires $(openssl x509 -in "$dest/${prefix}-crt.pem" -noout -enddate | sed 's/^notAfter=//')"
  RESULT[$env]="OK      renewed and published (serial $(cert_serial "$dest/${prefix}-crt.pem"))"
  release_env_lock
  return 0
}

setup_env() {
  local env="$1" cn="${ENV_CN[$1]}" prefix dest stage fname rc
  prefix="$(prefix_of "$env")"; dest="$SHARED_ROOT/$env"; stage="$STAGE_ROOT/$env"; fname="${ACME_NAME_PREFIX}${env}"
  log "=== setup $env ($cn) ==="

  if (( DRY )); then log "  [dry-run] would create the renewal '$fname' writing to $stage"; RESULT[$env]="dry-run: setup"; return 0; fi
  prepare_acme || { RESULT[$env]="FAILED  simple-acme not ready"; return 1; }
  check_dest "$dest" || { RESULT[$env]="FAILED  destination $dest unusable"; return 1; }

  if renewal_exists "$fname"; then log "  renewal '$fname' already exists - nothing to do"; RESULT[$env]="OK      already configured"; return 0; fi

  acquire_env_lock "$dest"; rc=$?
  if (( rc == 1 )); then RESULT[$env]="SKIPPED another host is working on this environment"; return 0; fi
  if (( rc != 0 )); then RESULT[$env]="FAILED  cannot lock $dest"; return 1; fi

  mkdir -p "$stage" && chmod 700 "$stage" || { RESULT[$env]="FAILED  cannot create $stage"; release_env_lock; return 1; }
  log "  registering and issuing the first certificate (this also creates the renewal)..."
  if ! acme_setup "$fname" "$cn" "$stage"; then RESULT[$env]="FAILED  simple-acme setup"; release_env_lock; return 1; fi
  if ! validate_set "$stage" "$prefix" "$cn"; then RESULT[$env]="FAILED  certificate from setup failed validation"; release_env_lock; return 1; fi

  # publish it only if the share has no usable certificate yet (the second host must not replace the first host's)
  if needs_renewal "$env"; then
    ensure_root_ca "$dest"
    if publish_set "$env" "$stage" "$dest" "$prefix"; then
      RESULT[$env]="OK      configured; first certificate published (serial $(cert_serial "$dest/${prefix}-crt.pem"))"
    else
      RESULT[$env]="FAILED  setup done but publishing failed"; release_env_lock; return 1
    fi
  else
    log "  the share already has a current certificate ($REASON); this host's certificate stays in staging"
    RESULT[$env]="OK      configured; shared certificate left untouched"
  fi
  release_env_lock
  return 0
}

###############################################################################
# Main
###############################################################################
ABORT_ALL=0
if [[ "$MODE" == "setup" && $DRY -eq 0 ]]; then
  [[ -n "$EAB_KID" && -n "$EAB_HMAC" ]] || die "Set EAB_KID and EAB_HMAC in the environment for 'setup'."
fi

for env in "${SEL_ENVS[@]}"; do
  if (( ABORT_ALL )); then RESULT[$env]="NOT RUN aborted after an earlier safety stop"; FAILED=$(( FAILED + 1 )); continue; fi
  if [[ "$MODE" == "setup" ]]; then
    setup_env "$env" || FAILED=$(( FAILED + 1 ))
  else
    process_env "$env" || FAILED=$(( FAILED + 1 ))
  fi
  release_env_lock
done

log "----------------------------- summary -----------------------------"
summary=""
for env in "${SEL_ENVS[@]}"; do
  line="$(printf '%-6s %s' "$env" "${RESULT[$env]:-no result}")"
  log "$line"
  summary+="$line"$'\n'
done
if (( FAILED > 0 )); then
  log "Finished with $FAILED failed environment(s)."
  printf '%s %s: %s failed environment(s):\n%s' "$(ts)" "$SCRIPT_NAME@$HOST_SHORT" "$FAILED" "$summary" >&3
  exit 2
fi
log "Finished OK."
exit 0
