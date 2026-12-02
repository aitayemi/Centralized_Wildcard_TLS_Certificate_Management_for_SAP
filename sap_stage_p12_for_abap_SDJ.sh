#!/bin/bash
#
# sap_stage_p12_for_abap_SDJ.sh
#
# NOTE: this script overwrites the original PSEs with the updated staged PSEs that contain the updated wildcard
# certificates. This is done in the last section of this script.
# This works for PSE files in  /usr/sap/SDJ/J02/sec/  AND  /usr/sap/SDJ/SCS03/sec/  (see INSTANCES below).
# Each instance gets its own staging directory (<STAGE_ROOT>/SDJ_J02, <STAGE_ROOT>/SDJ_SCS03), so PSEs with the same
# name in both SECUDIRs (e.g. SAPSSLS.pse) can never be mixed up.
#
# Stages one new PSE per local PSE in STAGE_DIR (<STAGE_ROOT>/<SID>_<instance>), ready to be loaded into the
# ABAP STRUST database:
#
#   1. packages the wildcard certificate PEM files of the NFS share into a temporary PKCS#12 (once),
#   2. converts it into a base PSE (sapgenpse import_p12) (once),
#   3. for every instance in INSTANCES, for every PSE in SECUDIR whose own certificate is the wildcard (see STAGE_ALL):
#        - exports the complete PK list of the ORIGINAL PSE as PEM   (maintain_pk -l PEMlist)
#        - copies the base PSE to <STAGE_DIR>/.new-<name>
#        - adds, one certificate at a time (maintain_pk -a):
#            the new wildcard, its chain and the root CA, then every certificate of the original PK list
#        - verifies the result by SHA1 fingerprint and only then moves it to <STAGE_DIR>/<name>
#
# Why the PK list is copied this way: "maintain_pk -a" takes a CERTIFICATE file. Handing it a PSE file does not
# work, and the old script hid that error. A PSE can not be copied into another PSE; its certificates have to be
# exported as PEM and added one by one.
#
# Expired entries of the original PK list are not carried over: sapgenpse accepts them without keeping them.
#
# Environment overrides: CERT_CN CERTS_DIR CRT KEY CHAIN ROOT_CA STAGE_ROOT INSTANCES PSE_PIN MIN_AGE_SECONDS
#   INSTANCES="J02 SCS03"   instance directories below /usr/sap/SDJ to process (default "J02 SCS03"; one that does
#                           not exist on this host is skipped with a warning)
#   INSTANCE_DIR=/path      process only this one instance directory (STAGE_DIR may then be set explicitly)
#   STAGE_ALL=1             stage every PSE of SECUDIR, not only those whose own certificate is the wildcard
#   KEEP_P12=1              keep the temporary PKCS#12 in STAGE_DIR (default: deleted at the end)
#   PK_PRESERVE_STRICT=0    stage a PSE even if an unexpired entry of its old PK list could not be carried over
#
# Exit codes: 0 = ok, 1 = fatal error, 2 = at least one PSE could not be staged

set -euo pipefail

###############################################################################
# LOGGING (terminal and file when run by hand, file only from cron)
###############################################################################

LOGFILE="${LOGFILE:-/tmp/sap_stage_p12_for_abap_SDJ.log}"

if [[ -t 1 ]]; then
    exec > >(tee -a "$LOGFILE") 2>&1
else
    exec >>"$LOGFILE" 2>&1
fi

echo "=================================================================="
echo "$(date '+%F %T') Starting $0"
echo "Host: $(hostname -f)"
echo "User: $(id -un)"
echo "=================================================================="

###############################################################################
# LOCKING
###############################################################################

LOCKFILE="/tmp/sap_stage_p12_for_abap_SDJ.$(id -un).lock"

exec 200>"$LOCKFILE"

flock -n 200 || {
    echo "$(date '+%F %T') Another instance is already running."
    exit 0
}

###############################################################################
# HOST / SID DETECTION
###############################################################################

HOST_SHORT="${HOST_SHORT:-$(hostname -s)}"
#####SID="$(echo "${HOST_SHORT:0:3}" | tr '[:lower:]' '[:upper:]')"
SID="SDJ"
LANDSCAPE="$(echo "${HOST_SHORT:1:1}" | tr '[:lower:]' '[:upper:]')"
SAP_BASE="${SAP_BASE:-/usr/sap}"

###############################################################################
# PATH SETUP
###############################################################################

export PATH="/usr/local/bin:/usr/bin:/bin:${SAP_BASE}/${SID}/SYS/exe/run:${SAP_BASE}/${SID}/SYS/exe/uc/linuxx86_64:$PATH"

###############################################################################
# FUNCTIONS
###############################################################################

log() {
    echo "$(date '+%F %T') [$HOST_SHORT] [$SID] $*"
}

die() {
    log "ERROR: $*"
    exit 1
}

# normalise a serial number: no colons, upper case, no leading zeros
norm_serial() { local s="${1//:/}"; s="${s^^}"; s="${s#"${s%%[!0]*}"}"; echo "${s:-0}"; }

# SHA1 fingerprint (AA:BB:..., upper case, the notation sapgenpse prints) and subject of a PEM certificate
fp_of()      { openssl x509 -in "$1" -noout -fingerprint -sha1 | sed 's/^.*Fingerprint=//' | tr '[:lower:]' '[:upper:]'; }
subject_of() { openssl x509 -in "$1" -noout -subject -nameopt RFC2253 | sed 's/^subject=//'; }

###############################################################################
# VALIDATE USER
###############################################################################

[[ $(id -u) -ne 0 ]] || die "Do not run as root. Run as ${SID,,}adm."

###############################################################################
# ENVIRONMENT MAPPING
###############################################################################

case "$LANDSCAPE" in
    S)
        CERT_CN="${CERT_CN:-*.sandbox.sap.tiger.edu}"
        CERTS_DIR="${CERTS_DIR:-/storage/sap/acme-certs/sbx}"
        ;;
    D)
        CERT_CN="${CERT_CN:-*.dev.sap.tiger.edu}"
        CERTS_DIR="${CERTS_DIR:-/storage/sap/acme-certs/dev}"
        ;;
    Q)
        CERT_CN="${CERT_CN:-*.qa.sap.tiger.edu}"
        CERTS_DIR="${CERTS_DIR:-/storage/sap/acme-certs/qa}"
        ;;
    P)
        CERT_CN="${CERT_CN:-*.sap.tiger.edu}"
        CERTS_DIR="${CERTS_DIR:-/storage/sap/acme-certs/prod}"
        ;;
    T)
        CERT_CN="${CERT_CN:-*.training.sap.tiger.edu}"
        CERTS_DIR="${CERTS_DIR:-/storage/sap/acme-certs/train}"
        ;;
    *)
        CERT_CN="${CERT_CN:-*.${SID,,}.sap.tiger.edu}"
        CERTS_DIR="${CERTS_DIR:-/storage/sap/acme-certs/${SID,,}}"
        ;;
esac

###############################################################################
# FILES AND SETTINGS
###############################################################################

PEM_PREFIX="${CERT_CN//\*/_}"

CRT="${CRT:-$CERTS_DIR/${PEM_PREFIX}-crt.pem}"
KEY="${KEY:-$CERTS_DIR/${PEM_PREFIX}-key.pem}"
CHAIN="${CHAIN:-$CERTS_DIR/${PEM_PREFIX}-chain-only.pem}"
ROOT_CA="${ROOT_CA:-$CERTS_DIR/usertrust.pem}"

STAGE_ROOT="${STAGE_ROOT:-/home/sdjadm/usr/sap/trans/certs}"
INSTANCES="${INSTANCES:-J02 SCS03}"

# shared by all instances: temporary PKCS#12 and base PSE (never deployed anywhere)
WORK_DIR="${WORK_DIR:-$STAGE_ROOT/${SID}_common}"
P12_OUT="$WORK_DIR/SSL_RENEW_${SID}.p12"
BASE_PSE_MASTER="$WORK_DIR/SSL_RENEW_${SID}.pse"

# the PKCS#12 only lives for the duration of this run, protected by a random password
P12_PASSWORD="$(openssl rand -hex 16)"
export P12_PASSWORD
PSE_PIN="${PSE_PIN:-}"

MIN_AGE_SECONDS="${MIN_AGE_SECONDS:-120}"
STAGE_ALL="${STAGE_ALL:-0}"
KEEP_P12="${KEEP_P12:-0}"
PK_PRESERVE_STRICT="${PK_PRESERVE_STRICT:-1}"

###############################################################################
# VERIFY COMMANDS
###############################################################################

command -v openssl >/dev/null || die "openssl not found"

SAPGENPSE="${SAPGENPSE:-$(command -v sapgenpse || true)}"

[[ -n "$SAPGENPSE" && -x "$SAPGENPSE" ]] || die "sapgenpse not found"

log "Using sapgenpse: $SAPGENPSE"

###############################################################################
# VERIFY CERTIFICATE FILES
###############################################################################

for f in "$CRT" "$KEY" "$CHAIN" "$ROOT_CA"
do
    [[ -s "$f" ]] || die "Missing or empty file: $f"
done

###############################################################################
# FILE AGE PROTECTION
###############################################################################

now=$(date +%s)

for f in "$CRT" "$KEY" "$CHAIN" "$ROOT_CA"
do
    age=$(( now - $(stat -c %Y "$f") ))

    if (( age < MIN_AGE_SECONDS ))
    then
        log "$(basename "$f") changed ${age}s ago. Exiting."
        exit 0
    fi
done

###############################################################################
# VALIDATE CERTIFICATE / KEY MATCH
###############################################################################

CERT_HASH=$(openssl x509 -in "$CRT" -noout -pubkey | sha256sum)
KEY_HASH=$(openssl pkey -in "$KEY" -pubout | sha256sum)

[[ "$CERT_HASH" == "$KEY_HASH" ]] \
    || die "Certificate and private key do not match"

openssl x509 -in "$CRT" -noout -checkend 86400 >/dev/null \
    || die "Certificate is expired or expires within a day"

NEW_SERIAL="$(norm_serial "$(openssl x509 -in "$CRT" -noout -serial | sed 's/^serial=//')")"
log "Certificate: serial $NEW_SERIAL, $(subject_of "$CRT")"

###############################################################################
# TEMPORARY FILES
###############################################################################

umask 077
mkdir -p "$WORK_DIR"

FULL_CHAIN_TMP=$(mktemp)
TMP_EXPORT_DIR=$(mktemp -d)
CERT_DIR_TMP=$(mktemp -d)
CUR_NEW=""

cleanup() {
    rm -f "$FULL_CHAIN_TMP"
    rm -rf "$TMP_EXPORT_DIR" "$CERT_DIR_TMP"
    if [[ -n "$CUR_NEW" ]]; then rm -f "$CUR_NEW"; fi
    if [[ "$KEEP_P12" != "1" ]]; then rm -f "$P12_OUT"; fi
}
trap cleanup EXIT

###############################################################################
# CERTIFICATES THAT GO INTO EVERY PK LIST: wildcard, its chain, root CA (one file each)
###############################################################################

cp "$CRT" "$CERT_DIR_TMP/c-0.pem"
PK_FILES=("$CERT_DIR_TMP/c-0.pem")

ALL_CAS="$CERT_DIR_TMP/cas.pem"
cat "$CHAIN" > "$ALL_CAS"
printf '\n' >> "$ALL_CAS"
cat "$ROOT_CA" >> "$ALL_CAS"
awk -v d="$CERT_DIR_TMP" '/BEGIN CERTIFICATE/{n++} n{print > (d "/ca-" n ".pem")}' "$ALL_CAS"
for (( i = 1; i <= $(grep -c 'BEGIN CERTIFICATE' "$ALL_CAS"); i++ )); do
    if [[ -f "$CERT_DIR_TMP/ca-$i.pem" ]]; then PK_FILES+=("$CERT_DIR_TMP/ca-$i.pem"); fi
done
log "Certificates added to every new PK list: ${#PK_FILES[@]} (wildcard + chain + root)"

###############################################################################
# BUILD PKCS12
###############################################################################

log "Building PKCS12 container..."

cat "$CRT" "$CHAIN" "$ROOT_CA" > "$FULL_CHAIN_TMP"

rm -f "$P12_OUT"
openssl pkcs12 -export \
    -in "$FULL_CHAIN_TMP" \
    -inkey "$KEY" \
    -out "$P12_OUT" \
    -passout env:P12_PASSWORD \
    -name "$CERT_CN"

chmod 600 "$P12_OUT"

log "PKCS12 created: $P12_OUT"

###############################################################################
# PK LIST HELPERS
###############################################################################

PIN_ARGS=()
if [[ -n "$PSE_PIN" ]]; then PIN_ARGS=(-x "$PSE_PIN"); fi

# PK list of a PSE as lines "SHA1<TAB>NOTAFTER(YYMMDDhhmmss)<TAB>subject", parsed from "maintain_pk -l"
pk_entries() {
    "$SAPGENPSE" maintain_pk -l -p "$1" ${PIN_ARGS[@]+"${PIN_ARGS[@]}"} </dev/null 2>&1 | awk '
        /^[[:space:]]*Subject:/ { s=$0; sub(/^[[:space:]]*Subject:[[:space:]]*/,"",s); subj=s }
        /Validity not after:/   { if (match($0,/\([0-9]+Z\)/)) na=substr($0,RSTART+1,RLENGTH-3) }
        /Certificate fingerprint \(SHA1\):/ { f=$0; sub(/.*SHA1\):[[:space:]]*/,"",f); print f "\t" na "\t" subj }' || true
}

# Export every certificate of a PSE's PK list as PEM into directory $2 (pk-1.pem, pk-2.pem, ...).
# "maintain_pk -l PEMlist" prints the certificates (stderr on the sapgenpse versions seen so far, so both streams).
export_pklist_certs() {
    local pse="$1" outdir="$2" out
    rm -rf "$outdir"; mkdir -p "$outdir"
    out="$("$SAPGENPSE" maintain_pk -p "$pse" ${PIN_ARGS[@]+"${PIN_ARGS[@]}"} -l PEMlist </dev/null 2>&1 || true)"
    printf '%s\n' "$out" | awk -v d="$outdir" '/-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/pk-" n ".pem")}'
    return 0
}

# Add one certificate to the PK list of PSE $1. The same certificate (SHA1) already there: nothing to do. A different
# certificate with the same subject is still added. The result is checked, because sapgenpse can report success
# without keeping a certificate (an expired one, for instance). Never fails.
add_pem_to_pklist() {
    local pse="$1" f="$2" subj fp out out2 state=""
    subj="$(subject_of "$f" 2>/dev/null)" || subj="(unreadable certificate)"
    fp="$(fp_of "$f" 2>/dev/null || echo none)"
    if pk_entries "$pse" | cut -f1 | grep -qxF "$fp"; then
        log "  already present: $subj"
        return 0
    fi
    if out="$("$SAPGENPSE" maintain_pk -a "$f" -p "$pse" -x "$PSE_PIN" </dev/null 2>&1)"; then
        state="added"
    elif out2="$("$SAPGENPSE" maintain_pk -m "$f" -y -p "$pse" -x "$PSE_PIN" </dev/null 2>&1)"; then
        state="added (maintain_pk -m -y)"
    else
        log "  NOT added: $subj -> $(echo "$out" | tr '\n' ' ' | cut -c1-160)"
        return 0
    fi
    if pk_entries "$pse" | cut -f1 | grep -qxF "$fp"; then
        log "  $state: $subj"
    else
        if openssl x509 -in "$f" -noout -checkend 0 >/dev/null 2>&1; then state="unexpired"; else state="EXPIRED"; fi
        log "  sapgenpse accepted but did not keep ($state, notAfter $(openssl x509 -in "$f" -noout -enddate | sed 's/^notAfter=//')): $subj"
    fi
}

###############################################################################
# CREATE MASTER BASELINE PSE
###############################################################################

log "Generating Master Baseline SAP PSE..."

rm -f "$BASE_PSE_MASTER"

"$SAPGENPSE" import_p12 \
    -p "$BASE_PSE_MASTER" \
    -z "$P12_PASSWORD" \
    -x "$PSE_PIN" \
    "$P12_OUT"

chmod 600 "$BASE_PSE_MASTER"

log "Master Baseline PSE created: $BASE_PSE_MASTER (PK list entries: $(pk_entries "$BASE_PSE_MASTER" | grep -c . || true))"

###############################################################################
# PROCESS ONE INSTANCE: stage, then back up and deploy, for the PSEs of one SECUDIR
###############################################################################

process_instance() {
    local INSTANCE_DIR="$1" STAGE_DIR="$2"
    local SECUDIR="${INSTANCE_DIR}/sec"
    local old_pse filename info NEW_TARGET_PSE OLD_PK exported_fps n f fp na subj export_ok
    local ok now_fps now_code lost ser staged_here=0 BACKUP_ROOT BACKUP_DIR staged_pse original_pse

    [[ -d "$SECUDIR" ]] || { log "WARNING: SECUDIR not found: $SECUDIR - instance skipped"; return 0; }
    export SECUDIR
    mkdir -p "$STAGE_DIR"

    log "------------------------------------------------------------------"
    log "Instance: $INSTANCE_DIR  SECUDIR=$SECUDIR  STAGE_DIR=$STAGE_DIR"
    log "------------------------------------------------------------------"

    shopt -s nullglob
    for old_pse in "${SECUDIR}"/*.pse; do

        filename=$(basename "$old_pse")

        if [[ "$filename" == *"sap_system_pki_instance"* ]]; then
            log "Skipping internal PKI instance file: $filename"
            skipped=$((skipped+1)); continue
        fi

        # only PSEs that hold the wildcard certificate are replaced (STAGE_ALL=1 stages every PSE)
        if [[ "$STAGE_ALL" != "1" ]]; then
            info="$("$SAPGENPSE" get_my_name -p "$old_pse" ${PIN_ARGS[@]+"${PIN_ARGS[@]}"} </dev/null 2>&1 || true)"
            if ! grep -qiF "CN=$CERT_CN" <<<"$info"; then
                log "SKIP $filename (own certificate is not CN=$CERT_CN)"
                skipped=$((skipped+1)); continue
            fi
        fi

        NEW_TARGET_PSE="${STAGE_DIR}/${filename}"
        CUR_NEW="${STAGE_DIR}/.new-${filename}"
        log "Staging: $filename -> $NEW_TARGET_PSE"

        # 1. the PK list of the original PSE: fingerprints (for the checks) and the certificates as PEM
        OLD_PK="$(pk_entries "$old_pse")"
        export_pklist_certs "$old_pse" "$TMP_EXPORT_DIR"
        exported_fps=""; n=0
        for f in "$TMP_EXPORT_DIR"/pk-*.pem; do
            if fp="$(fp_of "$f" 2>/dev/null)"; then exported_fps+="$fp"$'\n'; n=$((n+1)); fi
        done
        log "  original PK list: $(grep -c . <<<"$OLD_PK" || true) entr(y/ies), $n certificate(s) exported (PEMlist)"

        export_ok=1
        while IFS=$'\t' read -r fp na subj; do
            [[ -n "$fp" ]] || continue
            if ! grep -qxF "$fp" <<<"$exported_fps"; then
                log "  missing in the PEMlist export: SHA1 $fp, $subj"
                export_ok=0
            fi
        done <<<"$OLD_PK"
        if (( ! export_ok )) && [[ "$PK_PRESERVE_STRICT" == "1" ]]; then
            log "FAILED $filename: the original PK list can not be exported completely (PK_PRESERVE_STRICT=0 would continue)"
            failed=$((failed+1)); CUR_NEW=""; continue
        fi

        # 2. new PSE from the base PSE, then its PK list: wildcard + chain + root, then everything from the original
        rm -f "$CUR_NEW"
        cp "$BASE_PSE_MASTER" "$CUR_NEW"
        for f in "${PK_FILES[@]}"; do add_pem_to_pklist "$CUR_NEW" "$f"; done
        for f in "$TMP_EXPORT_DIR"/pk-*.pem; do add_pem_to_pklist "$CUR_NEW" "$f"; done

        # 3. verify the new PSE by SHA1 fingerprint
        ok=1
        now_fps="$(pk_entries "$CUR_NEW" | cut -f1)"
        for f in "${PK_FILES[@]}"; do
            if ! grep -qxF "$(fp_of "$f")" <<<"$now_fps"; then
                log "  CHECK FAILED: new PK list lacks $(subject_of "$f")"; ok=0
            fi
        done
        now_code="$(date -u +%y%m%d%H%M%S)"
        lost=0
        while IFS=$'\t' read -r fp na subj; do
            [[ -n "$fp" ]] || continue
            if grep -qxF "$fp" <<<"$now_fps"; then continue; fi
            if [[ -n "$na" && "$na" < "$now_code" ]]; then
                log "  expired entry not carried over: SHA1 $fp, expired $na, $subj"; continue
            fi
            log "  CHECK FAILED: lost a pre-existing entry: SHA1 $fp, expires ${na:-?}, $subj"; lost=1
        done <<<"$OLD_PK"
        if (( lost )) && [[ "$PK_PRESERVE_STRICT" == "1" ]]; then ok=0; fi
        ser="$("$SAPGENPSE" get_my_name -p "$CUR_NEW" ${PIN_ARGS[@]+"${PIN_ARGS[@]}"} </dev/null 2>&1 \
               | sed -n 's/^Serialno[[:space:]]*:[[:space:]]*//p' | head -n1)"
        if [[ "$(norm_serial "$ser")" != "$NEW_SERIAL" ]]; then
            log "  CHECK FAILED: own certificate serial is '$ser', expected $NEW_SERIAL"; ok=0
        fi

        if (( ok )); then
            chmod 600 "$CUR_NEW"
            mv -f "$CUR_NEW" "$NEW_TARGET_PSE"
            CUR_NEW=""
            log "STAGED $filename: own certificate $NEW_SERIAL, PK list $(pk_entries "$NEW_TARGET_PSE" | grep -c . || true) entr(y/ies)"
            staged=$((staged+1)); staged_here=$((staged_here+1))
        else
            rm -f "$CUR_NEW"; CUR_NEW=""
            log "FAILED $filename: not staged (the previous staged file, if any, is untouched)"
            failed=$((failed+1))
        fi
    done

    # clean up stray leftovers of earlier runs
    rm -f "$STAGE_DIR"/SSL_RENEW_"${SID}"_*.pse "$STAGE_DIR"/.new-*.pse

    ###############################################################################
    # BACKUP CURRENT PSE FILES AND DEPLOY NEWLY STAGED PSES
    ###############################################################################
    if (( staged_here > 0 )); then

        BACKUP_ROOT="${SECUDIR}/backup"
        BACKUP_DIR="${BACKUP_ROOT}/$(date +%Y%m%d_%H%M%S)"

        log "Creating backup directory: ${BACKUP_DIR}"
        mkdir -p "${BACKUP_DIR}"

        #
        # Backup ONLY the PSE files that are about to be replaced
        #
        for staged_pse in "${STAGE_DIR}"/*.pse; do

            [[ -f "$staged_pse" ]] || continue

            filename=$(basename "$staged_pse")

            #
            # Ignore the baseline master PSE
            #
            if [[ "$filename" == "SSL_RENEW_${SID}.pse" ]]; then
                continue
            fi

            original_pse="${SECUDIR}/${filename}"

            if [[ -f "$original_pse" ]]; then

                log "Backing up ${filename} -> ${BACKUP_DIR}"
                cp -p "$original_pse" "${BACKUP_DIR}/"

                log "Deploying new ${filename}"
                cp -f "$staged_pse" "$original_pse"

                chmod 600 "$original_pse" 2>/dev/null || true

            else
                log "WARNING: Original PSE not found: ${original_pse}"
            fi

        done

        log "Backup completed: ${BACKUP_DIR}"
        log "Deployment completed."

    fi
    shopt -u nullglob
}

###############################################################################
# RUN ALL INSTANCES
###############################################################################

staged=0; failed=0; skipped=0
ran=0

if [[ -n "${INSTANCE_DIR:-}" ]]; then
    # explicit single instance directory
    instance_list=("$INSTANCE_DIR")
else
    instance_list=()
    for inst in $INSTANCES; do instance_list+=("${SAP_BASE}/${SID}/${inst}"); done
fi

for idir in "${instance_list[@]}"; do
    if [[ ! -d "${idir}/sec" ]]; then
        log "WARNING: ${idir}/sec does not exist on this host - skipped"
        continue
    fi
    if [[ -n "${INSTANCE_DIR:-}" && -n "${STAGE_DIR:-}" ]]; then
        sdir="$STAGE_DIR"
    else
        sdir="${STAGE_ROOT}/${SID}_$(basename "$idir")"
    fi
    process_instance "$idir" "$sdir"
    ran=$((ran+1))
done

(( ran > 0 )) || die "None of the instances (${INSTANCES}) has a SECUDIR under ${SAP_BASE}/${SID}"

###############################################################################
# COMPLETE
###############################################################################

log "Done: $staged staged, $skipped skipped, $failed failed."

if (( failed > 0 )); then exit 2; fi

exit 0
