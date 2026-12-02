#!/usr/bin/env bash
#
# install_simple_acme_on_typhoon.sh
#
# 1. Installs simple-acme (Linux build) in /opt/simple-acme on the typhoon server and prepares the directories
#    and settings.json that acme_wildcard_certs.sh needs, owned by the ACME user.
# 2. OPTIONALLY (RUN_SETUP=1) does the one-time simple-acme setup: registers the ACME account at Sectigo
#    (External Account Binding) and creates one renewal per environment, each wildcard certificate being
#    issued once into a local staging directory and then published to /storage/sap/acme-certs/<env>/ if the
#    share does not have a certificate for that environment yet.
#
# The live simple-acme configuration (ACME account key + renewal definitions) is kept on LOCAL disk, because
# simple-acme insists on being able to restrict access to its configuration directory, which is impossible on
# CIFS ("All users currently have access ... Error initializing program"). A compressed backup of it is written
# to the share after every setup (and with BACKUP_ONLY=1), so it can be restored on another server such as smoke:
#   sudo ACME_USER=smoke RESTORE_FROM=/storage/sap/acme-certs/configs/typhoon/simple-acme-config_<date>.tgz \
#        ./install_simple_acme_on_typhoon.sh
# The backup contains the ACME account key: keep it where only the people/hosts that run this are allowed to read.
#
# Typical use on typhoon (interactive, as root; the EAB credentials are asked for and never written to disk):
#   sudo RUN_SETUP=1 ./install_simple_acme_on_typhoon.sh
# Install only (e.g. with ansible, no credentials involved):
#   ansible HOST -m copy  -a 'src=./simple-acme.2402350.linux.zip dest=/tmp/simple-acme.2402350.linux.zip mode=0644'
#   ansible HOST -m copy  -a 'src=./install_simple_acme_on_typhoon.sh dest=/tmp/install_simple_acme_on_typhoon.sh mode=0700' -b
#   ansible HOST -m shell -a '/tmp/install_simple_acme_on_typhoon.sh' -b
#
# NOTE: no ACME credentials (EAB key id / HMAC key) belong in this script or in a file copied to other hosts.
#       For RUN_SETUP=1 either type them when prompted, or export EAB_KID / EAB_HMAC in the shell for that one run.
#       simple-acme only accepts them as command-line options, so they are visible in 'ps' for a few seconds.
#
# The script is safe to re-run: existing renewals are detected and skipped, and an existing shared certificate
# is never overwritten.

set -euo pipefail
trap 'rc=$?; echo "ERROR: $(hostname -s): $0 failed at line $LINENO (exit $rc)" >&2' ERR

die() { echo "ERROR: $(hostname -s): $*" >&2; exit 1; }

###############################################################################
# Configuration (override via environment)
###############################################################################
ZIP_FILE="${ZIP_FILE:-/tmp/simple-acme.2402350.linux.zip}"
INSTALL_DIR="${INSTALL_DIR:-/opt/simple-acme}"

ACME_USER="${ACME_USER:-typhoon}"

# Local working area used by acme_wildcard_certs.sh (staging copies of the certificates, log). Must match its WORK_DIR.
WORK_DIR="${WORK_DIR:-/var/lib/acme-wildcards}"
STAGE_ROOT="${STAGE_ROOT:-$WORK_DIR/staging}"
# simple-acme configuration: MUST be on a local filesystem (see the note at the top). acme_wildcard_certs.sh uses the
# same default ($WORK_DIR/simple-acme), so no ACME_CONFIG_DIR is needed in cron.
ACME_CONFIG_DIR="${ACME_CONFIG_DIR:-$WORK_DIR/simple-acme}"
ALLOW_REMOTE_CONFIG="${ALLOW_REMOTE_CONFIG:-0}"   # 1 = skip the "config must not be on CIFS/NFS" check

# Backup / restore of the simple-acme configuration
CONFIG_BACKUP_DIR="${CONFIG_BACKUP_DIR-/storage/sap/acme-certs/configs/typhoon}"   # "" = no backup
BACKUP_KEEP="${BACKUP_KEEP:-5}"
BACKUP_ONLY="${BACKUP_ONLY:-0}"                 # 1 = only (re)create the backup, nothing else
RESTORE_FROM="${RESTORE_FROM:-}"                # path of a backup .tgz to restore into ACME_CONFIG_DIR
FORCE_RESTORE="${FORCE_RESTORE:-0}"             # 1 = restore even if ACME_CONFIG_DIR is not empty

# --- setup stage (only used when RUN_SETUP=1) ---
RUN_SETUP="${RUN_SETUP:-0}"                     # 1 = register with Sectigo and create the five renewals
SHARED_ROOT="${SHARED_ROOT:-/storage/sap/acme-certs}"
SHARED_MOUNTPOINT="${SHARED_MOUNTPOINT-/storage}"   # must be a real mount point; set to "" to disable this check
ACME_BASEURI="${ACME_BASEURI:-https://acme.enterprise.sectigo.com}"
ACME_EMAIL="${ACME_EMAIL:-sap-admins@psu.edu}"
ACME_VALIDATION_ARGS="${ACME_VALIDATION_ARGS:---validation none}"   # PSU domains are pre-validated in Certificate Manager
ACME_NAME_PREFIX="${ACME_NAME_PREFIX:-wildcard-}"   # must match acme_wildcard_certs.sh: wildcard-train, wildcard-sbx, ...
ACME_TIMEOUT="${ACME_TIMEOUT:-900}"             # seconds before a simple-acme call is killed
MIN_VALID_DAYS="${MIN_VALID_DAYS:-7}"           # refuse to publish a certificate with less validity than this
EAB_KID="${EAB_KID:-}"
EAB_HMAC="${EAB_HMAC:-}"

ENVS=(train sbx dev qa prod)
declare -A ENV_CN=(
  [train]='*.training.sap.tiger.edu'
  [sbx]='*.sandbox.sap.tiger.edu'
  [dev]='*.dev.sap.tiger.edu'
  [qa]='*.qa.sap.tiger.edu'
  [prod]='*.sap.tiger.edu'
)

###############################################################################
# Pre-flight checks (fail early, with a clear message)
###############################################################################
[[ $EUID -eq 0 ]] || die "must run as root (use ansible -b, or: sudo $0)"
id "$ACME_USER" >/dev/null 2>&1 || die "user $ACME_USER does not exist"
[[ -s "$ZIP_FILE" ]] || die "zip file not found or empty: $ZIP_FILE"
[[ -x /usr/bin/unzip ]] || die "/usr/bin/unzip not found"
[[ -x /usr/bin/sed ]]   || die "/usr/bin/sed not found"
if [[ "$RUN_SETUP" == "1" || -n "$RESTORE_FROM" || "$BACKUP_ONLY" == "1" ]]; then
  for c in openssl timeout sha256sum tar; do command -v "$c" >/dev/null 2>&1 || die "this mode needs '$c'"; done
fi

ACME_GROUP="${ACME_GROUP:-$(id -gn "$ACME_USER")}"

###############################################################################
# Unpack
###############################################################################
mkdir -p "$INSTALL_DIR"
/usr/bin/unzip -o -q "$ZIP_FILE" -d "$INSTALL_DIR"

# Some zip tools drop the executable bit; make sure the binary is runnable
[[ -f "$INSTALL_DIR/wacs" ]] || die "'wacs' not found in $INSTALL_DIR after unzip. Contents: $(ls "$INSTALL_DIR" | tr '\n' ' ')"
chmod 755 "$INSTALL_DIR/wacs"
ln -sfn wacs "$INSTALL_DIR/simple-acme"

###############################################################################
# settings.json with ConfigurationPath
###############################################################################
[[ -f "$INSTALL_DIR/settings_default.json" ]] || die "settings_default.json missing in $INSTALL_DIR"
[[ -f "$INSTALL_DIR/settings.json" ]] || cp "$INSTALL_DIR/settings_default.json" "$INSTALL_DIR/settings.json"

# Set ConfigurationPath (works whether the current value is null or a string, any spacing)
SETTINGS="$INSTALL_DIR/settings.json"
grep -q '"ConfigurationPath"' "$SETTINGS" || die "no \"ConfigurationPath\" entry in $SETTINGS - add it manually"
SED_EXPR="s#(\"ConfigurationPath\"[[:space:]]*:[[:space:]]*)(null|\"[^\"]*\")#\\1\"${ACME_CONFIG_DIR}\"#"
/usr/bin/sed -i -E "$SED_EXPR" "$SETTINGS"
grep '"ConfigurationPath"' "$SETTINGS" | grep -qF "$ACME_CONFIG_DIR" \
  || die "could not set ConfigurationPath in $SETTINGS"
echo "ConfigurationPath set to $ACME_CONFIG_DIR"

chmod 600 "$INSTALL_DIR/settings.json"
#chown "${ACME_USER}:${ACME_GROUP}" "$INSTALL_DIR/settings.json"
chown -R "${ACME_USER}:${ACME_GROUP}" "$INSTALL_DIR"

###############################################################################
# Directories (staging holds private keys, so keep it private)
###############################################################################
mkdir -p "$WORK_DIR" "$STAGE_ROOT" "$ACME_CONFIG_DIR"
chown "${ACME_USER}:${ACME_GROUP}" "$WORK_DIR" "$STAGE_ROOT" "$ACME_CONFIG_DIR"
chmod 700 "$WORK_DIR" "$STAGE_ROOT" "$ACME_CONFIG_DIR"

cfg_fs="$(stat -f -c %T "$ACME_CONFIG_DIR" 2>/dev/null || echo unknown)"
case "$cfg_fs" in
  cifs|smb*|nfs*|fuse*)
    if [[ "$ALLOW_REMOTE_CONFIG" != "1" ]]; then
      die "ACME_CONFIG_DIR ($ACME_CONFIG_DIR) is on a network filesystem ($cfg_fs). simple-acme must be able to restrict access to its configuration directory, which fails there ('Error initializing program'). Use a local path (default: $WORK_DIR/simple-acme); the share only gets a backup copy."
    fi
    echo "WARNING: ACME_CONFIG_DIR is on $cfg_fs; simple-acme will probably refuse to start" >&2 ;;
esac

###############################################################################
# Verify that the ACME user can actually use the installation
###############################################################################
runuser -u "$ACME_USER" -- test -x "$INSTALL_DIR/simple-acme"    || die "$ACME_USER cannot execute $INSTALL_DIR/simple-acme"
runuser -u "$ACME_USER" -- test -w "$INSTALL_DIR/settings.json"  || die "$ACME_USER cannot write $INSTALL_DIR/settings.json"
runuser -u "$ACME_USER" -- test -w "$WORK_DIR"                   || die "$ACME_USER cannot write $WORK_DIR"
runuser -u "$ACME_USER" -- test -w "$STAGE_ROOT"                 || die "$ACME_USER cannot write $STAGE_ROOT"
runuser -u "$ACME_USER" -- test -w "$ACME_CONFIG_DIR"            || die "$ACME_USER cannot write $ACME_CONFIG_DIR"

echo "OK: $(hostname -s): simple-acme installed. user=${ACME_USER} ConfigurationPath=${ACME_CONFIG_DIR}"

ACME_HOME="$(getent passwd "$ACME_USER" | cut -d: -f6)"
# simple-acme runs as the ACME user, with that user's HOME (runuser alone would keep root's HOME)
run_as() { runuser -u "$ACME_USER" -- env HOME="$ACME_HOME" "$@"; }
acme()   { run_as timeout "$ACME_TIMEOUT" "$INSTALL_DIR/simple-acme" "$@"; }

backup_config() {
  local ts file old=() i
  if [[ -z "$CONFIG_BACKUP_DIR" ]]; then echo "CONFIG_BACKUP_DIR is empty - no backup of the simple-acme configuration made"; return 0; fi
  ts="$(date +%Y%m%d_%H%M%S)"; file="$CONFIG_BACKUP_DIR/simple-acme-config_${ts}.tgz"
  if ! run_as mkdir -p "$CONFIG_BACKUP_DIR"; then
    echo "WARNING: cannot create $CONFIG_BACKUP_DIR - NO BACKUP of the simple-acme configuration was made" >&2; return 1
  fi
  if ! run_as bash -c 'umask 077; tar -C "$1" -czf "$2" .' _ "$ACME_CONFIG_DIR" "$file.tmp" \
     || ! run_as tar -tzf "$file.tmp" >/dev/null 2>&1 \
     || ! run_as mv -f "$file.tmp" "$file"; then
    run_as rm -f "$file.tmp"
    echo "WARNING: backup of $ACME_CONFIG_DIR to $file failed" >&2; return 1
  fi
  echo "Backup of the simple-acme configuration: $file"
  mapfile -t old < <(ls -1 "$CONFIG_BACKUP_DIR"/simple-acme-config_*.tgz 2>/dev/null | sort)
  for (( i = 0; i < ${#old[@]} - BACKUP_KEEP; i++ )); do run_as rm -f "${old[$i]}"; done
  return 0
}

if [[ -n "$RESTORE_FROM" ]]; then
  echo "=== restoring the simple-acme configuration from $RESTORE_FROM ==="
  [[ -s "$RESTORE_FROM" ]] || die "backup file not found or empty: $RESTORE_FROM"
  tar -tzf "$RESTORE_FROM" >/dev/null 2>&1 || die "$RESTORE_FROM is not a valid .tgz archive"
  if [[ -n "$(ls -A "$ACME_CONFIG_DIR" 2>/dev/null)" && "$FORCE_RESTORE" != "1" ]]; then
    die "$ACME_CONFIG_DIR is not empty - set FORCE_RESTORE=1 to overwrite it"
  fi
  # extract as root (the backup is owned by the user of the original host), then hand everything to the ACME user
  ( umask 077; tar -xzf "$RESTORE_FROM" -C "$ACME_CONFIG_DIR" --no-same-owner ) || die "restore failed"
  chown -R "${ACME_USER}:${ACME_GROUP}" "$ACME_CONFIG_DIR"
  chmod 700 "$ACME_CONFIG_DIR"
  echo "Restored. Renewals now known to simple-acme:"
  acme --list 2>&1 | tr -d '\r' | sed 's/^/    | /' || true
  exit 0
fi

if [[ "$BACKUP_ONLY" == "1" ]]; then backup_config || exit 1; exit 0; fi

if [[ "$RUN_SETUP" != "1" ]]; then
  echo "Installation done. To register with Sectigo and create the renewals, re-run with RUN_SETUP=1."
  exit 0
fi

###############################################################################
# SETUP: register the ACME account and create one renewal per environment
###############################################################################
echo
echo "=== simple-acme setup ==="

# --- the share must be the real mounted share, writable by the ACME user ---
if [[ -n "$SHARED_MOUNTPOINT" ]]; then
  mountpoint -q "$SHARED_MOUNTPOINT" || die "$SHARED_MOUNTPOINT is not a mount point - the share is not mounted; refusing to write to the local disk"
fi
timeout 30 stat "$SHARED_ROOT" >/dev/null 2>&1 || die "$SHARED_ROOT is not accessible (missing, or the CIFS mount is hung)"

# --- credentials: from the environment, or typed in (never stored) ---
if [[ -z "$EAB_KID" || -z "$EAB_HMAC" ]]; then
  [[ -t 0 ]] || die "RUN_SETUP=1 needs EAB_KID and EAB_HMAC in the environment, or run it from an interactive terminal to be prompted"
  read -r  -p "Sectigo EAB key identifier: " EAB_KID
  read -rs -p "Sectigo EAB HMAC key (not echoed): " EAB_HMAC; echo
fi
[[ -n "$EAB_KID" && -n "$EAB_HMAC" ]] || die "EAB key identifier and HMAC key must both be given"

# --- can we reach the ACME server? ---
if command -v curl >/dev/null 2>&1; then
  curl -sS -o /dev/null --max-time 20 "$ACME_BASEURI" 2>/dev/null || die "cannot reach $ACME_BASEURI (network, DNS or proxy problem)"
fi

mask()   { local s="$1"; s="${s//$EAB_HMAC/***}"; s="${s//$EAB_KID/***}"; printf '%s\n' "$s" | tr -d '\r' | sed 's/\x1b\[[0-9;]*[A-Za-z]//g'; }
pubhash_cert() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null | sha256sum | cut -d' ' -f1; }
pubhash_key()  { openssl pkey -in "$1" -pubout 2>/dev/null | sha256sum | cut -d' ' -f1; }

# existing renewals (so a re-run does not create duplicates)
LIST_OUT="$(acme --list 2>&1 || true)"

failed=0
declare -A SUMMARY
for env in "${ENVS[@]}"; do
  cn="${ENV_CN[$env]}"; prefix="${cn//\*/_}"; fname="${ACME_NAME_PREFIX}${env}"
  stage="$STAGE_ROOT/$env"; dest="$SHARED_ROOT/$env"
  crt="$stage/${prefix}-crt.pem"; key="$stage/${prefix}-key.pem"; chain="$stage/${prefix}-chain-only.pem"
  echo "--- $env ($cn) ---"

  run_as mkdir -p "$stage" "$dest" || { echo "ERROR: cannot create $stage / $dest as $ACME_USER" >&2; SUMMARY[$env]="FAILED  directories"; failed=$((failed+1)); continue; }
  chmod 700 "$stage"

  if grep -qF "$fname" <<<"$LIST_OUT"; then
    echo "  renewal '$fname' already exists - skipping"; SUMMARY[$env]="OK      renewal already existed"; continue
  fi

  echo "  registering and issuing the first certificate..."
  if ! out="$(acme --accepttos --baseuri "$ACME_BASEURI" --emailaddress "$ACME_EMAIL" \
        --eab-key-identifier "$EAB_KID" --eab-key "$EAB_HMAC" \
        --source manual --host "$cn" --friendlyname "$fname" \
        $ACME_VALIDATION_ARGS \
        --store pemfiles --pemfilespath "$stage" --installation none 2>&1)"; then
    echo "ERROR: simple-acme failed for $env:" >&2; mask "$out" | tail -n 40 | sed 's/^/    | /' >&2
    SUMMARY[$env]="FAILED  simple-acme"; failed=$((failed+1)); continue
  fi
  mask "$out" | tail -n 15 | sed 's/^/    | /'

  # --- validate what simple-acme produced ---
  err=""
  for f in "$crt" "$key" "$chain"; do [[ -s "$f" ]] || err="missing or empty: $f"; done
  if [[ -z "$err" ]]; then
    openssl x509 -in "$crt" -noout >/dev/null 2>&1                    || err="certificate does not parse"
  fi
  if [[ -z "$err" ]]; then
    [[ "$(pubhash_cert "$crt")" == "$(pubhash_key "$key")" ]]         || err="certificate and private key do not match"
  fi
  if [[ -z "$err" ]]; then
    openssl x509 -in "$crt" -noout -text | grep -A1 'Subject Alternative Name' | tr ',' '\n' \
      | sed -n 's/^[[:space:]]*DNS://p' | grep -qixF "$cn"            || err="certificate does not cover $cn"
  fi
  if [[ -z "$err" ]]; then
    openssl x509 -in "$crt" -noout -checkend $((MIN_VALID_DAYS * 86400)) >/dev/null || err="certificate valid for less than $MIN_VALID_DAYS days"
  fi
  if [[ -n "$err" ]]; then
    echo "ERROR: $env: $err - NOT published" >&2; SUMMARY[$env]="FAILED  $err"; failed=$((failed+1)); continue
  fi
  serial="$(openssl x509 -in "$crt" -noout -serial | sed 's/^serial=//')"
  echo "  certificate OK: serial $serial, $(openssl x509 -in "$crt" -noout -enddate)"

  # --- first publication to the share (never overwrite an existing shared certificate) ---
  if [[ -s "$dest/${prefix}-crt.pem" ]]; then
    echo "  the share already has a certificate for $env - leaving it untouched (this one stays in staging)"
    SUMMARY[$env]="OK      renewal created; shared certificate left untouched"; continue
  fi
  ok=1
  for n in "${prefix}-key.pem" "${prefix}-chain-only.pem" "${prefix}-crt.pem"; do      # certificate last
    mode=644; [[ "$n" == *-key.pem ]] && mode=640
    if run_as cp "$stage/$n" "$dest/.$n.new"; then
      run_as chmod "$mode" "$dest/.$n.new" 2>/dev/null || true          # best effort: CIFS permissions come from the mount options
      run_as cmp -s "$stage/$n" "$dest/.$n.new" && run_as mv -f "$dest/.$n.new" "$dest/$n" || ok=0
    else
      ok=0
    fi
    (( ok )) || break
  done
  if (( ok )) && [[ -s "$SHARED_ROOT/usertrust.pem" && ! -s "$dest/usertrust.pem" ]]; then
    run_as cp "$SHARED_ROOT/usertrust.pem" "$dest/usertrust.pem" || echo "  WARNING: could not copy usertrust.pem to $dest" >&2
  fi
  if (( ok )) && [[ "$(pubhash_cert "$dest/${prefix}-crt.pem")" == "$(pubhash_key "$dest/${prefix}-key.pem")" ]]; then
    echo "  published to $dest"
    SUMMARY[$env]="OK      renewal created; certificate published (serial $serial)"
  else
    for n in "${prefix}-key.pem" "${prefix}-chain-only.pem" "${prefix}-crt.pem"; do run_as rm -f "$dest/.$n.new" "$dest/$n"; done
    echo "ERROR: $env: publishing to $dest failed - partial files removed" >&2
    SUMMARY[$env]="FAILED  publishing to $dest"; failed=$((failed+1))
  fi
done

echo
echo "=== setup summary ==="
for env in "${ENVS[@]}"; do printf '%-6s %s\n' "$env" "${SUMMARY[$env]:-no result}"; done
(( failed < ${#ENVS[@]} )) && backup_config || true     # at least one renewal exists: save the configuration
(( failed == 0 )) || die "$failed environment(s) failed - see the messages above (re-running is safe)"

cat <<EOF

Done. Next steps:
  * crontab for ${ACME_USER} (daily; acme_wildcard_certs.sh uses the same local defaults, nothing to export):
      0 2 * * *  /path/acme_wildcard_certs.sh
  * check:  sudo -u ${ACME_USER} /path/acme_wildcard_certs.sh --status
EOF
