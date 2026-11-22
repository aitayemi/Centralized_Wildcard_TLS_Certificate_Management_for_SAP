# Centralized_Wildcard_TLS_Certificate_Management_for_SAP
Centralised wildcard TLS certificate management for SAP landscapes: one ACME/Sectigo certificate per environment, issued once by a single host and distributed to ABAP, Java and BOBJ systems.

**ACME + Sectigo + simple-acme: one certificate per environment, issued once, shared by every host**

*Last updated: 2026-11-19 · Scripts: `install_simple_acme_on_typhoon.sh` and `acme_wildcard_certs.sh` (run on typhoon only), `sap_stage_p12_for_abap_all.sh` (runs on every other system)*

---

## Contents

1. [Quick reference (cheat sheet)](#1-quick-reference-cheat-sheet)
2. [Overview and background](#2-overview-and-background)
3. [Architecture](#3-architecture)
4. [Environments and certificates](#4-environments-and-certificates)
5. [The scripts](#5-the-scripts)
6. [How a renewal works](#6-how-a-renewal-works)
7. [Files and directories](#7-files-and-directories)
8. [Prerequisites](#8-prerequisites)
9. [Initial installation on the renewer host](#9-initial-installation-on-the-renewer-host)
10. [Scheduling](#10-scheduling)
11. [Day-to-day operations](#11-day-to-day-operations)
12. [Monitoring](#12-monitoring)
13. [Disaster recovery](#13-disaster-recovery)
14. [The consumer side: staging on the SAP hosts](#14-the-consumer-side-staging-on-the-sap-hosts)
15. [ABAP systems: loading the staged PSEs into STRUST](#15-abap-systems-loading-the-staged-pses-into-strust)
16. [Java systems (example: SDJ)](#16-java-systems-example-sdj)
17. [BusinessObjects (BOBJ)](#17-businessobjects-bobj)
18. [Other system types and exceptions](#18-other-system-types-and-exceptions)
19. [Security considerations](#19-security-considerations)
20. [Troubleshooting](#20-troubleshooting)
21. [Configuration reference](#21-configuration-reference)
22. [Design decisions and rationale](#22-design-decisions-and-rationale)
23. [Known limitations](#23-known-limitations)
24. [Ownership, contacts and change log](#24-ownership-contacts-and-change-log)

---

## 1. Quick reference (cheat sheet)

All commands run on the renewer host (`typhoon`) as the service account (`typhoon`), unless stated otherwise.

| I want to... | Command |
|---|---|
| See the state of all five certificates | `/storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --status` |
| See what the next run would do, change nothing | `.../acme_wildcard_certs.sh --dry-run` |
| Read the log | `tail -n 100 /var/lib/acme-wildcards/acme_wildcard_certs.log` |
| Renew one environment now (uses up one certificate) | `.../acme_wildcard_certs.sh --force sbx` |
| List the renewals simple-acme knows | `/opt/simple-acme/simple-acme --list` |
| Refresh the configuration backup | `sudo BACKUP_ONLY=1 .../install_simple_acme_on_typhoon.sh` |
| Restore on another server (disaster recovery) | see [section 13](#13-disaster-recovery) |
| Emit Checkmk local-check lines | `.../acme_wildcard_certs.sh --checkmk` |

On an SAP host (as `<sid>adm`):

| I want to... | Command |
|---|---|
| Stage the new PSEs now, leave SAP untouched | `/storage/sap/acme-certs/certscripts/sap_stage_p12_for_abap_all.sh` |
| Stage and also replace the live PSEs (backup is taken first) | `.../sap_stage_p12_for_abap_all.sh 1` |
| Read the staging log | `tail -n 100 /tmp/sap_stage_p12_for_abap_all.log` |

**Golden rules**

- Never run `simple-acme` by hand to renew. Always use `acme_wildcard_certs.sh`; it decides when a renewal is due and publishes the result safely.
- Never put the simple-acme configuration directory on the network share (see [section 22](#22-design-decisions-and-rationale)).
- Never paste the EAB HMAC key into a file, ticket or chat. It is only typed once at setup.
- Exit code `2` from the script means at least one environment failed. Read the log before doing anything else.

---

## 2. Overview and background

### The problem

SAP systems need a TLS server certificate for the ICM/web dispatcher. Originally **every SAP host ran its own renewal job**. Each job registered its own ACME client state and requested its own certificate from Sectigo. Consequently the Sectigo Certificate Manager showed many certificates with identical common names (for example seven `*.training...` certificates) and every host renewed independently.

### The solution

Our organisation permits **sharing one wildcard certificate between systems of the same environment**. So:

- **One host** (`typhoon`, a stable monitoring server) is the only host that talks to Sectigo.
- It obtains **five wildcard certificates**, one per environment, and publishes each to a **shared directory per environment** on the CIFS share.
- **All other systems only read** from that share (using the staging script `sap_stage_p12_for_abap_all.sh`, daily at 01:30) and never contact the CA.

Result: exactly **one certificate per environment per renewal cycle**.

### Goals and non-goals

| Goals | Non-goals |
|---|---|
| One certificate per environment per cycle | Per-host certificates |
| Fully automatic renewal, no manual steps | Interactive certificate requests |
| Safe: a bad certificate never reaches the share | Installing the certificate into SAP automatically (the SAP side stages first, then an operator decides) |
| Recoverable if the renewer host is lost | High availability with two simultaneous renewers (see [section 23](#23-known-limitations)) |
| Understandable by someone who did not build it | |

---

## 3. Architecture

```
                         +---------------------------+
                         |  Sectigo Certificate      |
                         |  Manager (ACME endpoint)  |
                         +-------------+-------------+
                                       ^
                                       | HTTPS (ACME, External Account Binding)
                                       |
   +-----------------------------------+-----------------------------------+
   |  typhoon  (renewer, always on, runs Checkmk)                          |
   |                                                                       |
   |   cron (daily) --> acme_wildcard_certs.sh                             |
   |                      |  1. decide: is the PUBLISHED cert due?         |
   |                      |  2. simple-acme --renew --force (only if due)  |
   |                      |  3. validate staged files                      |
   |                      |  4. publish to the share (archive, atomic)     |
   |                                                                       |
   |   local disk (NOT shared):                                            |
   |     /opt/simple-acme                    program + settings.json       |
   |     /var/lib/acme-wildcards/simple-acme account key + renewals        |
   |     /var/lib/acme-wildcards/staging/<env>  fresh PEMs (private keys)  |
   |     /var/lib/acme-wildcards/*.log                                     |
   +-----------------------------------+-----------------------------------+
                                       |
                                       v   write
        +------------------------------+-------------------------------+
        |  CIFS share  /storage/sap/acme-certs/                      |
        |     train/  sbx/  dev/  qa/  prod/     published certificates|
        |     certscripts/                       the scripts           |
        |     configs/typhoon/                   config backups (.tgz) |
        |     usertrust.pem                      root CA               |
        +------------------------------+-------------------------------+
                                       ^   read only
                                       |
   +-----------------------------------+-----------------------------------+
   |  Every other system: SAP hosts (many, every environment)              |
   |   cron 01:30 daily --> sap_stage_p12_for_abap_all.sh                  |
   |   reads <share>/<env>/ and stages new PSE files for the SAP system    |
   +-----------------------------------------------------------------------+

   smoke  (cold standby): has the scripts, no cron. Takes over by restoring
   the configuration backup (see section 13).
```

### Roles

| Host / component | Role |
|---|---|
| **typhoon** | The **renewer**. The only host with simple-acme and the only host that contacts Sectigo. Runs the daily cron job. |
| **smoke** | **Cold standby**. Identical scripts available; no cron and no simple-acme renewals until a failover. |
| **CIFS share** `/storage` | Distribution point for the published certificates, the scripts, and the configuration backups. |
| **SAP hosts (all other systems)** | Consumers. Run `sap_stage_p12_for_abap_all.sh` daily at 01:30 as `<sid>adm`; it reads the certificate for their environment from the share and stages new PSEs. They do not run simple-acme. |
| **Checkmk** (on typhoon and smoke) | Monitors certificate expiry through `--checkmk`. |
| **Sectigo Certificate Manager** | The CA. Domains are pre-validated there, so no challenge is needed at issuance (`--validation none`). |

---

## 4. Environments and certificates

| Environment | Short name | Certificate CN | Share directory | File prefix | simple-acme name |
|---|---|---|---|---|---|
| Training | `train` | `*.training.sap.tiger.edu` | `/storage/sap/acme-certs/train/` | `_.training.sap.tiger.edu` | `wildcard-train` |
| Sandbox | `sbx` | `*.sandbox.sap.tiger.edu` | `/storage/sap/acme-certs/sbx/` | `_.sandbox.sap.tiger.edu` | `wildcard-sbx` |
| Development | `dev` | `*.dev.sap.tiger.edu` | `/storage/sap/acme-certs/dev/` | `_.dev.sap.tiger.edu` | `wildcard-dev` |
| QA | `qa` | `*.qa.sap.tiger.edu` | `/storage/sap/acme-certs/qa/` | `_.qa.sap.tiger.edu` | `wildcard-qa` |
| Production | `prod` | `*.sap.tiger.edu` | `/storage/sap/acme-certs/prod/` | `_.sap.tiger.edu` | `wildcard-prod` |

The file prefix is the CN with `*` replaced by `_` (a filename-safe form that simple-acme also uses).

---

## 5. The scripts

| Script | Runs on | Run by | When | Purpose |
|---|---|---|---|---|
| `install_simple_acme_on_typhoon.sh` | **typhoon only** (and a standby during DR) | an administrator, as root | once; again for DR, upgrades, new environments | Install simple-acme, register the ACME account, create the five renewals, back up the configuration |
| `acme_wildcard_certs.sh` | **typhoon only** | cron, as the service account | daily at 01:00 | Renew when due and publish to the share |
| `sap_stage_p12_for_abap_all.sh` | **every other system** (the SAP hosts) | cron, as `<sid>adm` | daily at 01:30 | Read the published certificate and stage new PSEs |

All three live in `/storage/sap/acme-certs/certscripts/`.

### 5.1 `install_simple_acme_on_typhoon.sh`: runs **only on typhoon** (and on a standby during DR)

Run by an administrator, as root. Purpose:

1. **Install** simple-acme from the zip into `/opt/simple-acme`, set the configuration path in `settings.json` and create the working directories.
2. **Set up** (`RUN_SETUP=1`): register the ACME account at Sectigo using External Account Binding and create one renewal per environment. Each certificate is issued once into the staging directory and published to the share **if the share has no certificate yet** for that environment.
3. **Back up** the simple-acme configuration to the share.
4. **Restore** a configuration backup on another server (`RESTORE_FROM=...`).

It is **safe to re-run**: existing renewals are skipped and an existing shared certificate is never overwritten.

| Mode | How |
|---|---|
| Install only | `sudo ./install_simple_acme_on_typhoon.sh` |
| Install and set up | `sudo RUN_SETUP=1 ./install_simple_acme_on_typhoon.sh` |
| Back up the configuration | `sudo BACKUP_ONLY=1 ./install_simple_acme_on_typhoon.sh` |
| Restore a backup | `sudo ACME_USER=<user> RESTORE_FROM=<file.tgz> ./install_simple_acme_on_typhoon.sh` |

### 5.2 `acme_wildcard_certs.sh`: the daily renewal and publishing job

Run by cron as the **non-root service account**. For each environment it decides whether the published certificate is due, renews it with simple-acme when needed, validates the result and publishes it to the share. It also provides read-only reporting modes.

| Option | Meaning |
|---|---|
| *(no arguments)* | Process all five environments |
| `<env> [<env> ...]` | Process only the named environments (`train sbx dev qa prod`) |
| `--dry-run` | Show what would happen; change nothing |
| `--force` | Renew now even if not due (consumes one certificate per environment) |
| `--status` | Read-only table of the published certificates (works as any user, no simple-acme needed) |
| `--checkmk` | Read-only output in Checkmk local-check format |
| `setup` | Alternative way to create the renewals. **Not used in our process**; the install script does this. Harmless if run (existing renewals are skipped). |
| `-h`, `--help` | Show the built-in help |

Exit codes: `0` success, `1` fatal error (nothing done), `2` at least one environment failed. For `--status`/`--checkmk`: `0` all OK, `1` warning, `2` critical.

### 5.3 `sap_stage_p12_for_abap_all.sh`: runs on every other system

Run by cron as `<sid>adm` on each SAP host, daily at 01:30, thirty minutes after the renewal job on typhoon. It reads the published certificate for the host's environment and stages one new PSE per affected PSE. It never contacts Sectigo and needs no simple-acme. Full description in [section 14](#14-the-consumer-side-staging-on-the-sap-hosts).

---

## 6. How a renewal works

### 6.1 The decision: driven by the published certificate

The script does **not** rely on simple-acme's own schedule. For each environment it looks at the certificate **currently on the share** and renews when *any* of these is true:

- no certificate or key is published yet;
- the published certificate cannot be read, or the key does not match it;
- the certificate does not cover the expected wildcard name;
- the certificate has expired;
- **the remaining validity has fallen into the last third of the certificate's lifetime** (default rule), or fewer than `RENEW_BEFORE_DAYS` days remain if that variable is set;
- `--force` was given.

*Worked example:* a certificate issued on 2026-11-19 and expiring on 2027-06-06 has a lifetime of about 199 days. The last third begins at about 66 days before expiry, so renewal starts around **1 April 2027**. Because the job runs daily, it is picked up within a day.

Why this rule? It adapts automatically when public certificate lifetimes shrink (a 100-day certificate renews at about 33 days left, a 47-day certificate at about 16).

> **About simple-acme's message "Next renewal due after ..."** (seen during setup): this is simple-acme's own internal schedule. We ignore it. After our script has decided that a renewal is due, it runs simple-acme with `--force`, so the date simple-acme prints is irrelevant. This is also why running `simple-acme --renew` by hand will *not* renew anything until that date.

### 6.2 The run, step by step

```
start
 |- pre-flight: not root, share mounted + responsive, tools present, disk space, single-instance lock
 |
 `- for each environment (one failing does not stop the others):
      |- destination directory exists and is writable
      |- take the environment lock on the share (mkdir lock, stale after 30 minutes)
      |    held by someone else?  -> SKIP this environment (not an error)
      |- make sure usertrust.pem sits next to the certificate
      |- is the published certificate due?  (re-checked after the lock)
      |    no  -> log "SKIP: ... N days left" and finish this environment
      |- check the ACME server is reachable
      |- simple-acme --renew --force --friendlyname wildcard-<env>   (timeout, 2 attempts)
      |- safety: did simple-acme touch any OTHER environment? yes -> STOP everything
      |- did a NEW certificate appear in staging?  no -> FAILED
      |- validate the staged set (see 6.3)       failed -> FAILED, nothing published
      |- publish (see 6.4)                        failed -> rolled back, FAILED
      `- release the lock
summary table, exit code 0 or 2 (failures also go to stderr so cron e-mails them)
```

### 6.3 Validation: nothing is published unless all of this passes

1. Certificate, private key and `chain-only` files exist and are non-empty.
2. The certificate and key parse, and the key **matches** the certificate.
3. The certificate **covers the expected wildcard CN** (Subject Alternative Name, with the subject CN as fallback).
4. At least `MIN_VALID_DAYS_PUBLISH` (default 7) days of validity remain.
5. The chain verifies against `usertrust.pem` (`VERIFY_CHAIN=warn` by default: a failure is logged as a warning, `strict` refuses to publish, `off` skips the check).

### 6.4 Publishing: safe and reversible

1. The **current set is archived** to `<env>/archive/<timestamp>/` (the 5 most recent are kept).
2. The new files are copied to the share under **temporary names** and compared byte for byte with the staged originals.
3. They are **renamed into place** (key, chain, then the certificate last), because a rename is atomic on the same directory.
4. The published files are re-read and verified (checksums and key/certificate match).
5. `PUBLISHED.txt` is written with the serial, validity dates, SHA-1 fingerprint and the publishing host.
6. If anything fails after the first rename, the previous files are **restored from the archive** automatically.

### 6.5 Concurrency

- A **per-host lock** (`.run.lock`, `flock`) prevents two runs on the same host.
- A **per-environment lock on the share** (`<env>/.renew.lock.d`, created with `mkdir`, which is atomic on CIFS; `flock` is not reliable there) prevents two hosts from renewing the same environment. A lock older than 30 minutes is treated as abandoned and removed.

---

## 7. Files and directories

### 7.1 On the share (`/storage/sap/acme-certs/`)

| Path | Contents |
|---|---|
| `<env>/_.<name>-crt.pem` | The wildcard certificate |
| `<env>/_.<name>-key.pem` | The private key. **Sensitive** |
| `<env>/_.<name>-chain-only.pem` | Intermediate certificate(s) |
| `<env>/usertrust.pem` | Root CA, copied from `usertrust.pem` at the top of the share |
| `<env>/PUBLISHED.txt` | Metadata: env, CN, serial, SHA-1, validity dates, publishing host and time |
| `<env>/archive/<timestamp>/` | Previous sets (last 5). Contains old private keys |
| `<env>/.renew.lock.d/` | Present only while a renewal runs |
| `usertrust.pem` | Root CA source file |
| `certscripts/` | The scripts |
| `configs/typhoon/simple-acme-config_<timestamp>.tgz` | Backups of the simple-acme configuration (last 5). Contains the **ACME account key** |

### 7.2 On typhoon (local disk)

| Path | Contents |
|---|---|
| `/opt/simple-acme/` | simple-acme program (`wacs`, symlink `simple-acme`) and `settings.json` (mode 600) |
| `/var/lib/acme-wildcards/` | Working area (mode 700, owned by the service account) |
| `/var/lib/acme-wildcards/simple-acme/` | **Live configuration**: ACME account key, renewal definitions (`ConfigurationPath` in `settings.json`) |
| `/var/lib/acme-wildcards/staging/<env>/` | Freshly issued PEM files before validation and publishing (private keys) |
| `/var/lib/acme-wildcards/acme_wildcard_certs.log` | Log; rotated to `.log.1` above 5 MB |
| `/var/lib/acme-wildcards/.run.lock` | Per-host single-instance lock |

> **The staging path is recorded inside each simple-acme renewal** when setup runs. The install script and `acme_wildcard_certs.sh` must therefore use the same `WORK_DIR`/`STAGE_ROOT`. Do not change the default of one without the other.

---

## 8. Prerequisites

**Host (renewer)**

- Linux with cron. Commands in this document use RHEL-family tooling; adapt package names for other distributions.
- `bash` 4 or newer, `openssl`, `curl`, `unzip`, `tar`, `flock` and `runuser` (util-linux), `timeout`, `mountpoint`, `sha256sum`, and the usual GNU coreutils.
- A **dedicated non-root service account** (here: `typhoon`). The renewal script refuses to run as root. The account's primary group is used for file ownership.
- Outbound HTTPS to `https://acme.enterprise.sectigo.com`.
- The CIFS share mounted at `/storage` and writable by the service account.
- The simple-acme **Linux zip** (the install script expects `/tmp/simple-acme.2402350.linux.zip`; override with `ZIP_FILE`).

**SAP hosts (every other system)**

- The CIFS share mounted at `/storage` (read access to the host's own environment directory).
- `openssl` and `sapgenpse` available to `<sid>adm` (the script adds `/usr/sap/<SID>/SYS/exe/run` and `.../exe/uc/linuxx86_64` to its `PATH`).
- Write access for `<sid>adm` to the stage directory (`/usr/sap/trans/certs` by default) and to the instance's `sec` directory when parameter `1` is used.
- Hostnames following the convention in [section 14.2](#142-how-the-environment-is-derived): SID in characters 1-3, environment letter in character 2.
- No simple-acme, no service account and no Sectigo access.

**Sectigo**

- Domains `sap.tiger.edu` (and the sub-domains used) **validated for the organisation/department** in Certificate Manager, because we use `--validation none`.
- An **ACME account/endpoint with External Account Binding (EAB)** and the **EAB Key Identifier and HMAC key** (see [section 9](#9-initial-installation-on-the-renewer-host)).
- The account's certificate profile must allow wildcard certificates for all five names. The profile also fixes the certificate lifetime (the rollout notes mention 99-day and 199-day profiles; the current certificates are 199-day).

**Share layout**

- `/storage/sap/acme-certs/` must be accessible to the service account (read/write on typhoon) and to the SAP hosts (read, ideally only their own environment directory; see [section 19](#19-security-considerations)).
- `/storage/sap/acme-certs/usertrust.pem` should exist (the Sectigo/USERTrust root CA).

---

## 9. Initial installation on the renewer host

> Do this once, on `typhoon`. Estimated time: 15 minutes.

### Step 1. Obtain the EAB credentials

In Sectigo Certificate Manager, open the **Enrollment → ACME** area and create (or open) the ACME account for the organisation. Note the **Key ID** and the **HMAC key**. Treat the HMAC like a password. It is shown once and is entered only at the prompt in step 5.

> Use one EAB pair per host that will ever register an account. If Sectigo does not allow an EAB pair to be reused, a standby host needs its own.

### Step 2. Prepare the host

```bash
# service account (skip if it already exists)
sudo useradd -m typhoon            # or your standard process for service accounts

# the share must be mounted and writable by that account
mountpoint /storage
sudo -u typhoon touch /storage/sap/acme-certs/.write-test && sudo -u typhoon rm /storage/sap/acme-certs/.write-test

# tools
sudo dnf install -y unzip curl openssl
```

### Step 3. Place the files

```bash
# the simple-acme zip (download the Linux build from https://simple-acme.com)
cp simple-acme.2402350.linux.zip /tmp/

# the scripts are kept on the share
ls -l /storage/sap/acme-certs/certscripts/
chmod 755 /storage/sap/acme-certs/certscripts/*.sh
```

### Step 4. Check the defaults you rely on

The scripts ship with these defaults, which match this document. Do not change them unless you change both scripts and this document:

| Setting | Default |
|---|---|
| simple-acme location | `/opt/simple-acme/simple-acme` |
| Local working area `WORK_DIR` | `/var/lib/acme-wildcards` (**must be local**) |
| Live config `ACME_CONFIG_DIR` | `$WORK_DIR/simple-acme` |
| Staging `STAGE_ROOT` | `$WORK_DIR/staging` |
| Share `SHARED_ROOT` | `/storage/sap/acme-certs` |

### Step 5. Run the install and setup

```bash
cd /storage/sap/acme-certs/certscripts
sudo RUN_SETUP=1 ./install_simple_acme_on_typhoon.sh
```

The script installs simple-acme and then asks for the credentials:

```
Sectigo EAB key identifier: <type the Key ID>
Sectigo EAB HMAC key (not echoed): <type or paste the HMAC; nothing is shown>
```

(Non-interactively you can instead export `EAB_KID` and `EAB_HMAC` for that one command. Do not do this in a shared shell history.)

### Step 6. Understand the output

A successful run looks like this (abridged from a real run):

```
ConfigurationPath set to /var/lib/acme-wildcards/simple-acme
OK: typhoon: simple-acme installed. user=typhoon ConfigurationPath=/var/lib/acme-wildcards/simple-acme

=== simple-acme setup ===
--- train (*.training.sap.tiger.edu) ---
  registering and issuing the first certificate...
    |  Created new default ACME account: https://acme.enterprise.sectigo.com/account/...
    |  Plugin Single created 1 order
    |  Downloading certificate wildcard-train
    |  Exporting .pem files to /var/lib/acme-wildcards/staging/train
    |  Unable to configure cronjob, not running a superuser.
    |  Adding renewal for wildcard-train
    |  Next renewal due after 2027/1/14
  certificate OK: serial AB0A8239..., notAfter=Jun  6 23:59:59 2027 GMT
  published to /storage/sap/acme-certs/train
--- sbx (*.sandbox.sap.tiger.edu) ---
    |  Using existing default ACME account: https://acme.enterprise.sectigo.com/account/...
  certificate OK: serial F5EA6D64..., notAfter=Jun  6 23:59:59 2027 GMT
  the share already has a certificate for sbx - leaving it untouched (this one stays in staging)
 ...
=== setup summary ===
train  OK      renewal created; certificate published (serial AB0A8239...)
sbx    OK      renewal created; shared certificate left untouched
...
Backup of the simple-acme configuration: /storage/sap/acme-certs/configs/typhoon/simple-acme-config_20261119_231344.tgz
```

How to read it:

| What you see | Meaning |
|---|---|
| `Created new default ACME account` (first environment) then `Using existing default ACME account` | One ACME account is registered once and reused by all five renewals. |
| `Unable to configure cronjob, not running a superuser` | **Harmless.** simple-acme tries to install its own scheduler; we use our own cron job instead. |
| `Next renewal due after ...` | simple-acme's internal schedule. **Ignored** (see [6.1](#61-the-decision-driven-by-the-published-certificate)). |
| `published to <share>/<env>` | There was no certificate on the share for that environment, so this first certificate was published. |
| `the share already has a certificate ... leaving it untouched` | The share already held a valid certificate (for example from the earlier per-host process). The newly issued certificate stays unused in staging. It can be revoked in Certificate Manager. The existing one will be replaced automatically when it falls due. |
| `Backup of the simple-acme configuration: ...` | The configuration, including the account key, was saved to the share for disaster recovery. |

The setup issues **five certificates** (one per environment) even if some are not published.

### Step 7. Verify

```bash
sudo -u typhoon /storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --status
sudo -u typhoon /opt/simple-acme/simple-acme --list           # five wildcard-<env> renewals
ls -l /storage/sap/acme-certs/prod/                          # crt, key, chain-only, usertrust.pem
sudo -u typhoon /storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --dry-run
```

Expected `--status` output: five rows, each `OK`, with the serial, expiry date and days left. The `--dry-run` should log `skip` for every environment.

### Step 8. Install the cron job

See [section 10](#10-scheduling).

### Step 9. Wire up monitoring and test the recovery procedure

See [section 12](#12-monitoring) and [section 13](#13-disaster-recovery). Test the restore on `smoke` at least once, before you need it.

---

## 10. Scheduling

Install the job for the **service account** (not root):

```bash
sudo -u typhoon crontab -e
```

```cron
MAILTO=sap-admins@psu.edu
# Daily at 01:00: renew (only if due) and publish the wildcard certificates
0 1 * * *  /storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh
```

- **Daily** (not weekly) is deliberate: the job does nothing unless a certificate is due, and a missed day then costs nothing.
- Normal output goes to the log file. **Cron only sends mail when something failed**, because failures are also written to stderr.
- No environment variables need to be set in cron; the defaults are correct.
- The SAP-side staging job runs **after** this one (01:30, see below) so it sees fresh certificates. Keep a gap of at least ten minutes: a renewal with retries can take several minutes per environment.
- `smoke` has **no** cron entry while it is a cold standby. A second cron entry on `smoke` would not corrupt anything (the lock and the "is it due?" check prevent duplicates), but it would require a second `setup` and issue additional certificates.

### SAP hosts (every other system)

On each SAP host, as `<sid>adm` (`crontab -e`):

```cron
# Daily at 01:30: stage the current wildcard certificate (parameter omitted = stage only, SAP untouched)
30 1 * * *  /storage/sap/acme-certs/certscripts/sap_stage_p12_for_abap_all.sh
```

With no parameter the job only prepares files in the stage directory. Do not add the parameter `1` to an unattended daily job unless you want the live PSEs replaced every day (see [section 14.3](#143-parameter-0-or-1)).

Daily timeline:

| Time | Where | What |
|---|---|---|
| 01:00 | typhoon | `acme_wildcard_certs.sh`: renew if due, publish |
| 01:30 | every SAP host | `sap_stage_p12_for_abap_all.sh` (or the Java/BOBJ copy): stage new PSEs |
| 01:45 | each ABAP system | Background job `ZAUTOMATE_STRUST_RENEWAL`: store the staged PSEs in STRUST (section 15) |

---

## 11. Day-to-day operations

### 11.1 Check the state

```bash
/storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --status
```

```
ENV    CN                         SERIAL                    EXPIRES     DAYS  PUBLISHER  STATE
prod   *.sap.tiger.edu            555D76DE...               2027-04-28   160  unknown    OK - valid until 2027-04-28 (160 days left)
```

`PUBLISHER` shows `unknown` for certificates that were not published by this script (for example the ones that were on the share before). It shows the hostname once the script has published a certificate.

### 11.2 Read the log

```bash
tail -n 100 /var/lib/acme-wildcards/acme_wildcard_certs.log
grep -E "RENEW|PUBLISHED|FAILED|WARNING|ERROR" /var/lib/acme-wildcards/acme_wildcard_certs.log | tail -n 40
```

Typical lines:

```
2026-11-19 01:00:02 [typhoon] === prod (*.sap.tiger.edu) ===
2026-11-19 01:00:02 [typhoon]   SKIP: published certificate is current: 160 days left (serial 555D..., renews at <= 66 days)
...
2026-04-01 01:00:03 [typhoon]   RENEW: 66 days left, due at <= 66 days
2026-04-01 01:01:10 [typhoon]   previous set archived in /storage/sap/acme-certs/prod/archive/20260401_010110
2026-04-01 01:01:12 [typhoon]   PUBLISHED: serial ..., expires ...
2026-04-01 01:01:12 [typhoon] prod   OK      renewed and published (serial ...)
```

### 11.3 Force a renewal of one environment

Use sparingly: every forced renewal issues a new certificate at Sectigo (check your quota).

```bash
/storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --force sbx
```

A good first test of a change is the **sandbox** environment.

### 11.4 Roll back to the previous certificate

Use if a freshly published certificate turns out to be wrong. Run as the service account:

```bash
cd /storage/sap/acme-certs/prod
ls archive/                              # choose a timestamp
A=archive/20260401_010110
P=_.sap.tiger.edu
cp -p $A/$P-key.pem        .$P-key.pem.new   && mv -f .$P-key.pem.new   $P-key.pem
cp -p $A/$P-chain-only.pem .$P-chain.new     && mv -f .$P-chain.new     $P-chain-only.pem
cp -p $A/$P-crt.pem        .$P-crt.pem.new   && mv -f .$P-crt.pem.new   $P-crt.pem     # certificate last
openssl x509 -in $P-crt.pem -noout -serial -enddate
```

Then re-run the SAP staging job (`sap_stage_p12_for_abap_all.sh`) on the hosts that already picked up the bad certificate, and, if you used parameter `1` there, restore the PSEs from `<SECUDIR>/backup/<timestamp>/`. The next daily run of `acme_wildcard_certs.sh` will treat the restored certificate as current if it is not yet due.

### 11.5 Add a new environment

1. Add the environment to **both** scripts: `ENVS` and `ENV_CN` in the install script, `ENVS_ALL` and `ENV_CN` in `acme_wildcard_certs.sh`.
2. Create `/storage/sap/acme-certs/<env>/` (the install script creates it).
3. Run `sudo RUN_SETUP=1 ./install_simple_acme_on_typhoon.sh`. Existing renewals are skipped; only the new one is created and published, and the configuration backup is refreshed.
4. Update the table in [section 4](#4-environments-and-certificates) and the stage script's environment mapping.

### 11.6 Upgrade simple-acme

1. Put the new Linux zip on the host and note its path.
2. `sudo ZIP_FILE=/tmp/<new-zip> ./install_simple_acme_on_typhoon.sh` (no `RUN_SETUP`). `settings.json` is preserved and `ConfigurationPath` is re-applied.
3. Check `simple-acme --list` shows the five renewals and run `acme_wildcard_certs.sh --dry-run`.
4. Refresh the configuration backup (`BACKUP_ONLY=1`).
5. Read the release notes first. A major version can change configuration formats.

### 11.7 Rotate the ACME account / EAB credentials

If the HMAC key was exposed, revoke the EAB credentials in Certificate Manager, create new ones, and register a fresh account: stop the cron job, move `/var/lib/acme-wildcards/simple-acme` aside, then run `sudo RUN_SETUP=1 ./install_simple_acme_on_typhoon.sh` with the new credentials. The share keeps its published certificates (the script does not overwrite a certificate that exists), so SAP hosts are unaffected. Refresh the backup afterwards and delete the old ones.

### 11.8 Revoke or clean up certificates in Sectigo

Certificates stay "Issued" until they expire. Superseded certificates (and any issued at setup but never published) can optionally be revoked in Certificate Manager. This is housekeeping, not a requirement. The **Renewal State** column in Certificate Manager reads "Not scheduled" for ACME certificates. That is normal because renewal is driven by the client.

---

## 12. Monitoring

### 12.1 Certificate expiry in Checkmk

`--checkmk` reads the **published** certificates (so it also detects a silently broken renewal job) and prints one service per environment:

```
0 "ACME cert prod" days_left=160;21;7 *.sap.tiger.edu: valid until 2027-04-28 (160 days left) (serial 555D..., published by unknown)
```

State is `OK` above 21 days, `WARN` below 21 and `CRIT` below 7 (`WARN_DAYS`/`CRIT_DAYS`). It also goes `CRIT` if the key is missing, the key does not match, or the certificate does not cover its CN.

Install on each Checkmk host as an agent *local check*, with a one-hour cache:

```bash
sudo mkdir -p /usr/lib/check_mk_agent/local/3600
sudo tee /usr/lib/check_mk_agent/local/3600/acme_wildcard_certs >/dev/null <<'EOF'
#!/bin/bash
exec /storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --checkmk
EOF
sudo chmod 755 /usr/lib/check_mk_agent/local/3600/acme_wildcard_certs
```

Then run service discovery in Checkmk. The reporting modes are read-only and work as root or any user.

### 12.2 Is the renewal job itself running?

Expiry monitoring only catches trouble at 21 days. Add a **file age** check in Checkmk on `/var/lib/acme-wildcards/acme_wildcard_certs.log` (alert if not modified for more than 36 hours) to detect a dead cron job or a hung share much earlier.

### 12.3 What to do with an alert

| Alert | First action |
|---|---|
| WARN/CRIT: days left | Read the log (section 11.2); run `--dry-run`; see [section 20](#20-troubleshooting) |
| Log not updated | Is typhoon up? Is cron running for the service account? Is `/storage` mounted? |
| Cron e-mail with exit code 2 | The e-mail contains the failing environments; read the log for details |

### 12.4 The staging side

The staging job on each SAP host logs to a file and sends no e-mail, so failures are silent. Recommended Checkmk checks on each SAP host:

- **Log pattern** (logwatch) on `/tmp/sap_stage_p12_for_abap_all.log` for `ERROR`, `FAILED` and `CHECK FAILED`.
- **File age** on `/tmp/sap_stage_p12_for_abap_all.log` (alert if older than 36 hours: the job did not run).
- Optionally compare the serial in the staged PSE with the published serial:
  `sapgenpse get_my_name -p /usr/sap/trans/certs/<PSE>` against `acme_wildcard_certs.sh --status`.

The Java and BOBJ copies log to `/tmp/sap_stage_p12_for_abap_SDJ.log` and `/tmp/sap_stage_p12_for_abap_bodpas.log`; apply the same checks to them. For ABAP systems, review the job log/spool of `ZAUTOMATE_STRUST_RENEWAL` (`Stored: n Failed: n Skipped: n`).

Note that `/tmp` may be cleaned at boot or by a tmp cleaner. Setting `LOGFILE` to a persistent path avoids losing the history.

---

## 13. Disaster recovery

### 13.1 What is lost and what is not

| If this is lost... | Effect | Recovery |
|---|---|---|
| **typhoon for hours or days** | Nothing, unless a certificate falls due meanwhile. Certificates are valid for months and the SAP hosts keep working. Checkmk warns at 21 days left. | Bring typhoon back. |
| **typhoon permanently** | No renewals. Published certificates keep working until they expire. | Restore on `smoke` (below). |
| **The share** | Published certificates and backups disappear; SAP hosts cannot stage. | Restore the share from its own backups. typhoon's local configuration is intact; `acme_wildcard_certs.sh` re-creates and publishes any missing certificate on its next run because it treats "no published certificate" as due. |

### 13.2 Fail over to the standby (`smoke`)

Prerequisites on `smoke` (prepare these in advance): a non-root service account (here assumed `smoke`), the share mounted, the tools from [section 8](#8-prerequisites), and the simple-acme zip.

```bash
# 1. find the newest configuration backup
ls -1 /storage/sap/acme-certs/configs/typhoon/*.tgz | tail -n 1

# 2. restore (also installs simple-acme and sets ConfigurationPath)
cd /storage/sap/acme-certs/certscripts
sudo ACME_USER=smoke RESTORE_FROM=/storage/sap/acme-certs/configs/typhoon/simple-acme-config_<timestamp>.tgz \
     ./install_simple_acme_on_typhoon.sh
```

The script lists the renewals it restored. You should see five `wildcard-<env>` entries.

```bash
# 3. verify as the service account
sudo -u smoke /opt/simple-acme/simple-acme --list
sudo -u smoke /storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --status
sudo -u smoke /storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --dry-run

# 4. optional end-to-end test in the least critical environment (issues one certificate)
sudo -u smoke /storage/sap/acme-certs/certscripts/acme_wildcard_certs.sh --force sbx

# 5. enable the cron job for smoke (section 10) and make sure it is disabled on typhoon
```

Notes:

- The restore **refuses to overwrite** a non-empty configuration directory unless `FORCE_RESTORE=1`.
- The restored renewals remember the staging path `/var/lib/acme-wildcards/staging/<env>`, so keep the default `WORK_DIR` on `smoke`.
- Only **one host at a time** should run the cron job.
- If the restored ACME account is rejected (for example it was deactivated in Certificate Manager), register fresh: `sudo ACME_USER=smoke RUN_SETUP=1 ./install_simple_acme_on_typhoon.sh` with new EAB credentials. Existing published certificates are not overwritten.

### 13.3 Backups

- Written automatically after every setup, and on demand with `sudo BACKUP_ONLY=1 ./install_simple_acme_on_typhoon.sh`.
- The five newest are kept (`BACKUP_KEEP`).
- The configuration changes rarely (account key and renewal definitions), so a backup after setup, after adding an environment, and after a simple-acme upgrade is sufficient.
- The backup contains the **ACME account key**: protect the `configs/` folder (see [section 19](#19-security-considerations)).

### 13.4 Test it

Perform the `smoke` restore as a drill once after installation and then at least once a year. A recovery procedure that has never been run is a hope, not a procedure.

---

## 14. The consumer side: staging on the SAP hosts

`sap_stage_p12_for_abap_all.sh` is the third script. It runs on **every system other than typhoon**, as `<sid>adm`, from cron at 01:30 each day.

This section describes the **standard** script, used for ABAP systems, Content Servers and Web Dispatchers. Three cases need more:

- ABAP systems also need a report that stores the staged PSEs in the database: [section 15](#15-abap-systems-loading-the-staged-pses-into-strust).
- Java systems use a customised copy: [section 16](#16-java-systems-example-sdj).
- BusinessObjects uses another customised copy (and works differently): [section 17](#17-businessobjects-bobj).
- A summary per system type is in [section 18](#18-other-system-types-and-exceptions).

### 14.1 What it does

1. **Finds its environment from the hostname.** The first three characters of the short hostname are the SID and the second character selects the environment (see 14.2). It then reads from `/storage/sap/acme-certs/<env>/`: the certificate, key, `chain-only` file and `usertrust.pem`.
2. **Guards.** It exits quietly (code 0) if any of those files changed less than 120 seconds ago (a publication may be in progress). It fails if the certificate and key do not match, or the certificate expires within a day.
3. **Packages** the certificate, chain and root CA into a temporary PKCS#12 (random password for this run only, file deleted at the end) and converts it into a **base PSE** with `sapgenpse import_p12`.
4. **Finds SECUDIR:** the `sec` directory of the first `D0*` instance under `/usr/sap/<SID>` (falling back to `DVEBMGS00`).
5. **For every PSE in SECUDIR** whose own certificate is the environment's wildcard (other PSEs are skipped; `STAGE_ALL=1` includes all except the internal `sap_system_pki_instance` files):
   - exports the **complete PK (trust) list** of the original PSE;
   - copies the base PSE and adds the new wildcard, its chain and the root CA, then **every unexpired entry of the original PK list**, one certificate at a time;
   - **verifies** the result by SHA-1 fingerprint (all expected entries present, nothing pre-existing lost, own-certificate serial equals the new serial);
   - only then moves it into the stage directory under the original file name. A failed PSE is not staged and any earlier staged file is left untouched.
6. **Optionally** (parameter `1`) backs up and overwrites the originals (14.3).

The staged PSEs are placed in **`/usr/sap/trans/certs`** (override with `STAGE_DIR`), ready to be loaded into the ABAP STRUST database according to your Basis procedure.

### 14.2 How the environment is derived

| 2nd character of the hostname | Environment | Certificate CN read | Share directory |
|---|---|---|---|
| `S` | sandbox | `*.sandbox.sap.tiger.edu` | `sbx` |
| `D` | development | `*.dev.sap.tiger.edu` | `dev` |
| `Q` | QA | `*.qa.sap.tiger.edu` | `qa` |
| `P` | production | `*.sap.tiger.edu` | `prod` |
| `T` | training | `*.training.sap.tiger.edu` | `train` |
| other | (fallback) | `*.<sid>.sap.tiger.edu` | `<sid>` |

Example: host `ep1-d02` has SID `EP1` and environment character `P` (production).

> This mapping duplicates the environment table in [section 4](#4-environments-and-certificates). If an environment is added or renamed, update the stage script as well as the two scripts on typhoon.

### 14.3 Parameter 0 or 1

| Invocation | Effect |
|---|---|
| `sap_stage_p12_for_abap_all.sh` or `... 0` | **Stage only.** New PSEs are created in the stage directory; the live PSEs in SECUDIR are not touched. This is what cron runs. |
| `sap_stage_p12_for_abap_all.sh 1` | Stage, then for every PSE staged in this run: copy the original to `<SECUDIR>/backup/<YYYYmmdd_HHMMSS>/` and **overwrite it** with the staged PSE. If the backup of a file fails, that file is not overwritten. |

After the PSEs in SECUDIR have been replaced, the ICM must be restarted (or soft-exited from SMICM) for the new certificate to be served.

### 14.4 What it does *not* do

- **It does not check whether the certificate is new.** Each run rebuilds the staged PSEs from whatever is on the share, whether or not anything changed. With parameter 0 this is harmless (the output is the same). With parameter 1 every run would replace the live PSEs and create another backup directory, so use `1` only deliberately, after a renewal.
- It does not restart the ICM and does not load anything into STRUST.
- It does not contact Sectigo and does not renew anything.

### 14.5 Files, logs and exit codes

| Item | Location |
|---|---|
| Log | `/tmp/sap_stage_p12_for_abap_all.log` (override with `LOGFILE`; terminal and file when run by hand, **file only from cron**) |
| Single-instance lock | `/tmp/sap_stage_p12_for_abap_all.<user>.lock` |
| Staged PSEs | `/usr/sap/trans/certs/<PSE file name>` |
| Temporary base PSE / PKCS#12 | `/usr/sap/trans/certs/SSL_RENEW_<SID>.pse` / `.p12` (the PKCS#12 is deleted at the end unless `KEEP_P12=1`) |
| Backups (parameter 1 only) | `<SECUDIR>/backup/<timestamp>/` |

Exit codes: `0` success (or nothing to do), `1` fatal error, `2` at least one PSE could not be staged. The summary line looks like `Done: 2 staged, 3 skipped, 0 failed.`

Because cron runs the script without a terminal, its output goes only to the log file and **cron will not e-mail you when it fails**. See [section 12.4](#124-the-staging-side).

### 14.6 Settings you may override (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `CERTS_DIR`, `CRT`, `KEY`, `CHAIN`, `ROOT_CA` | derived from the environment | Where to read the PEM files |
| `CERT_CN` | derived from the environment | Wildcard name that identifies the PSEs to replace |
| `STAGE_DIR` | `/usr/sap/trans/certs` | Where staged PSEs are written |
| `INSTANCE_DIR` | first `D0*` (else `DVEBMGS00`) under `/usr/sap/<SID>` | Instance whose `sec` directory is used |
| `PSE_PIN` | *(empty)* | PIN of the PSEs, if they have one |
| `MIN_AGE_SECONDS` | 120 | Do not read files changed more recently than this |
| `STAGE_ALL` | 0 | `1` = stage every PSE, not only those holding the wildcard |
| `KEEP_P12` | 0 | `1` = keep the temporary PKCS#12 |
| `PK_PRESERVE_STRICT` | 1 | `0` = stage a PSE even if an unexpired trust entry could not be carried over |
| `LOGFILE`, `SAP_BASE`, `SAPGENPSE` | `/tmp/...log`, `/usr/sap`, from `PATH` | Log path, SAP base directory, `sapgenpse` binary |

Requirements: `openssl` and `sapgenpse` available to `<sid>adm`, read access to the environment's directory on the share, and write access to the stage directory.

### 14.7 Concurrency warning (read this before enabling on all hosts)

Every host of the same SID runs the job at the same time (01:30) and writes to the **same file names** in the stage directory (`SSL_RENEW_<SID>.pse`, `SSL_RENEW_<SID>.p12`, `.new-*.pse` and the staged PSEs). If `/usr/sap/trans` is shared between those hosts, as is typical, simultaneous runs can overwrite each other's temporary files, and the cleanup at the end of a run (`rm -f ...SSL_RENEW_<SID>_*.pse .new-*.pse`) can delete another host's in-progress file. The per-host lock in `/tmp` does not help across hosts. This matters most for ABAP systems, because the report in [section 15](#15-abap-systems-loading-the-staged-pses-into-strust) reads that same directory.

Mitigations, from simplest to most robust:

1. Stagger the cron time per host (for example 01:30, 01:40, 01:50).
2. Run the job on **one host per SID** only (all hosts of an SID get the same wildcard anyway).
3. Give each host its own stage directory: `STAGE_DIR=/usr/sap/trans/certs/<hostname>`.

## 15. ABAP systems: loading the staged PSEs into STRUST

The staging script (section 14) only produces PSE **files**. An ABAP system keeps its PSEs in the **database** (transaction STRUST), so the staged files still have to be stored there. That is the job of the executable report **`ZAUTOMATE_STRUST_RENEWAL`**, run as a background job.

> The source file is named `zautomate_strust_renewal_v2.abap` (the `_v2` is a file version). The program inside is declared as `REPORT zautomate_strust_renewal`, so that is the program name in the system.

### 15.1 Where it fits

| Time | Where | What |
|---|---|---|
| 01:00 | typhoon | `acme_wildcard_certs.sh`: renew if due, publish to the share |
| 01:30 | each SAP host | `sap_stage_p12_for_abap_all.sh` (parameter 0): stage new PSEs in `/usr/sap/trans/certs` |
| 01:45 | the ABAP system | Background job running `ZAUTOMATE_STRUST_RENEWAL`: store the staged PSEs in the STRUST database and distribute them |

01:45 was the time used in the original rollout; any time after the staging job works. Keep the frequency in step with the staging job.

### 15.2 One-time setup (per ABAP system)

1. **Create the report.** In the ABAP Editor create the executable program `ZAUTOMATE_STRUST_RENEWAL` and paste the source. (The rollout notes call this step "SE36". The ABAP Editor is normally SE38, so confirm the transaction code.)
2. **Create a variant.** Use a variant with `P_TEST` set while testing (15.4).
3. **Create the background job** in SM36: one step running the program with the variant, scheduled after the staging job. The job user needs the authorisations required to maintain PSEs in STRUST (`SSFPSE_STORE` raises `AUTHORITY_MISSING` otherwise).
4. **Make sure the staging directory is visible** to the application server that runs the job. The report reads the operating-system directory `/usr/sap/trans/certs` with `OPEN DATASET`. This path is hard-coded in the report and must equal the staging script's `STAGE_DIR`.

### 15.3 What the report does

1. Lists the files in `/usr/sap/trans/certs` (`EPS_GET_DIRECTORY_LISTING`). It stops with an error if the directory cannot be read or is empty.
2. Considers every file matching `*.pse`, and **skips** `SSL_RENEW*` (the temporary baseline PSE).
3. **Case-twin protection:** if both `SAPSSLS.PSE` and `SAPSSLS.pse` exist, the all-upper-case one is skipped.
4. Opens the file in binary mode and refuses empty or unreadable files.
5. Unless in dry-run mode, calls **`SSFPSE_STORE`** with the file path, the **PSE name equal to the file name**, `b_cleanup = 'X'` and `b_distribute = 'X'`: the staged PSE replaces the database record of the same name and is distributed to the application servers.
6. Prints a summary: `Stored: n  Failed: n  Skipped: n`.

Because the PSE name is taken from the file name, the staged file names must match the PSE names in STRUST. The staging script keeps the original file names, so they do.

### 15.4 Parameter

| Parameter | Meaning |
|---|---|
| `P_TEST` | Checkbox. When set, the report lists and checks the files but changes nothing (dry run). |

> **Dry run is OFF by default in the version supplied.** The default-on line is commented out in the source. A job scheduled without a variant that sets `P_TEST` will **store** the PSEs. Use a variant with `P_TEST` set for the first tests.

### 15.5 Points to be aware of

- **No content verification.** The report logs `SSFPSE_STORE returned 0 (content not verified)`. After a run, confirm in STRUST that the PSE now shows the new certificate's serial number and validity.
- **No change detection.** Every run stores every staged PSE again, even if the certificate did not change. This is harmless but causes a database write and a distribution each time. Run it only as often as the staging job.
- **No backup of the database record.** The report overwrites the STRUST record. Rely on your normal Basis procedures or export the PSE first when testing.
- **`b_cleanup = 'X'`:** check the function module documentation for the exact effect on the staged file, because a daily job depends on the file still being there (or being recreated by the 01:30 staging run).
- **Several hosts staging into one shared directory.** The report reads whatever is in `/usr/sap/trans/certs`. See the concurrency warning in [section 14.7](#147-concurrency-warning-read-this-before-enabling-on-all-hosts): ideally one host per SID stages the files.

### 15.6 Follow-up steps after a new certificate (from the rollout notes)

| Condition | Action |
|---|---|
| The certificate issuer changed | Update the ACLs in **STRUSTSSO2** |
| It is a new certificate (not just a re-run) | In **OAC0**, use **Send Certificate** for the content repositories |
| The new server certificate is not being served | Soft-exit or restart the ICM (SMICM), see section 14.3 |

---

## 16. Java systems (example: SDJ)

Java systems use a **customised copy** of the staging script, `sap_stage_p12_for_abap_SDJ.sh`, because the `<sid>adm` user (`sdjadm`) and the PSE paths differ from an ABAP system. It runs on the SDJ host as `sdjadm`.

### 16.1 Differences from the standard script

| Aspect | Standard script | SDJ script |
|---|---|---|
| SID | First three characters of the hostname | **Hard-coded `SDJ`** |
| Environment (certificate to use) | Second character of the hostname | Same: **still taken from the hostname**. Set `CERT_CN` and `CERTS_DIR` explicitly if the hostname does not follow the convention. |
| Instances | One: first `D0*` (else `DVEBMGS00`) | Several: `INSTANCES="J02 SCS03"` gives `/usr/sap/SDJ/J02/sec` and `/usr/sap/SDJ/SCS03/sec`. An instance that does not exist on the host is skipped with a warning; if none exists the script stops with an error. |
| Stage directory | `/usr/sap/trans/certs` (shared) | `STAGE_ROOT=/home/sdjadm/usr/sap/trans/certs` (the user's home): one sub-directory per instance (`SDJ_J02`, `SDJ_SCS03`) so equally named PSEs such as `SAPSSLS.pse` can never be mixed up, plus `SDJ_common` for the temporary PKCS#12 and base PSE |
| Overwrite switch | Parameter `0` (default, stage only) or `1` | **None.** Every run stages, then backs up and **overwrites** the live PSEs. Any argument is ignored. |
| Backup of originals | `<SECUDIR>/backup/<timestamp>/` (parameter 1) | Same, per instance, made only when something was staged for that instance |
| Log | `/tmp/sap_stage_p12_for_abap_all.log` | `/tmp/sap_stage_p12_for_abap_SDJ.log` |
| Lock | `/tmp/sap_stage_p12_for_abap_all.<user>.lock` | `/tmp/sap_stage_p12_for_abap_SDJ.<user>.lock` |

The PSE staging itself (reading the share, building the base PSE, carrying over the trust list, verifying by fingerprint and serial number) is identical to section 14.1. Overrides: `INSTANCES`, `INSTANCE_DIR` (process only that directory), `STAGE_ROOT`, plus those in 14.6.

### 16.2 Schedule

As `sdjadm`, daily after the renewal job on typhoon (adjust the path to wherever the script is kept):

```cron
30 1 * * *  /storage/sap/acme-certs/certscripts/sap_stage_p12_for_abap_SDJ.sh
```

### 16.3 Restart

The script does **not** restart anything. The Java instance(s) must be restarted for a new certificate to be served, following the internal Java restart procedure (`<link to the restart document>`). Restart only after a new certificate has actually been deployed (see 16.5 for how to tell).

### 16.4 Verify

```bash
export SECUDIR=/usr/sap/SDJ/J02/sec
sapgenpse get_my_name -p $SECUDIR/SAPSSLS.pse      # compare "Serialno" with acme_wildcard_certs.sh --status
ls -l /usr/sap/SDJ/J02/sec/backup/ /usr/sap/SDJ/SCS03/sec/backup/
tail -n 100 /tmp/sap_stage_p12_for_abap_SDJ.log
```

The PSE file name `SAPSSLS.pse` is an example; use the PSE names present in the instance.

### 16.5 Points to be aware of (observations on the script as supplied)

1. **It deploys every `*.pse` found in the instance's stage directory**, not only those staged in the current run (the standard script with parameter 1 deploys only files staged in the current run). If a PSE fails to stage today but a staged copy from an earlier run is still in the directory, that older copy is deployed again over the live PSE.
2. **No change detection, no retention.** Because it overwrites every run, a new backup directory per instance is created **every day** under `<SECUDIR>/backup/` and the live PSE files are rewritten daily. Prune old backups, or add a check that skips the run when the certificate serial has not changed.
3. **A failed backup stops the whole script** (`set -e`): the PSE concerned is not overwritten (safe), but the remaining PSEs and instances are not processed.
4. **No stage-only mode.** There is no way to test the script without it deploying; testing needs a modified copy. Adding the `0|1` switch from the standard script would fix this.
5. Whether to restart daily is not a script decision: restart only when the serial number of the live PSE has changed (16.4).

---

## 17. BusinessObjects (BOBJ)

> **Read this first.** The rollout notes say BOBJ needs a different script "since this is Tomcat/KeyStore, not PSE". The script supplied for BOBJ, `sap_stage_p12_for_abap_bodpas.sh`, is the **standard PSE staging script pointed at the Tomcat `SSL` directory**. It contains no keystore logic: it does not call `keytool`, does not create or update a JKS/PKCS#12 keystore, does not change the Tomcat connector configuration and does not restart anything. Whether it does anything useful depends on what is in that directory (17.2). Confirm this before relying on it for BOBJ.

### 17.1 What the script is

| Aspect | Standard script | BOBJ script (`..._bodpas.sh`) |
|---|---|---|
| SID | First three characters of the hostname | **Hard-coded `BOD`** |
| Environment | Second character of the hostname | **Hard-coded `D`**: always `*.dev.sap.tiger.edu` and the share directory `dev`. It works only for the development BOBJ system. For another environment copy the script and change `LANDSCAPE`. |
| Base directory | `/usr/sap` | `SAP_BASE=/usr/sap/BOD/sap_bobj/tomcat` |
| "SECUDIR" | `<instance>/sec` of the first `D0*` instance | The **Tomcat `SSL` directory** itself: the first directory named `SSL` directly below `SAP_BASE` (`/usr/sap/BOD/sap_bobj/tomcat/SSL`) |
| Stage directory | `/usr/sap/trans/certs` | Same default |
| Parameter | `0` (stage only) or `1` (back up and overwrite) | Same |
| Log | `/tmp/sap_stage_p12_for_abap_all.log` | `/tmp/sap_stage_p12_for_abap_bodpas.log` |
| Lock | `/tmp/sap_stage_p12_for_abap_all.<user>.lock` | **Same lock file name as the standard script** (not renamed) |

Everything else (building the PKCS#12, the base PSE, the trust-list carry-over, verification) is unchanged and operates on `*.pse` files with `sapgenpse`.

### 17.2 What that means in practice

- If the `SSL` directory contains **PSE files** whose own certificate is `*.dev.sap.tiger.edu`, the script stages them (and with parameter 1 backs up and replaces them).
- If BOBJ's Tomcat serves HTTPS from a **keystore** (JKS or PKCS#12 referenced in the Tomcat connector configuration), **nothing in the script updates it**. With no PSE files present the run ends with `Done: 0 staged, 0 skipped, 0 failed`.

Find out which applies:

```bash
ls -l /usr/sap/BOD/sap_bobj/tomcat/SSL/
grep -i -E 'keystore|certificateFile|SSLCertificate' /usr/sap/BOD/sap_bobj/tomcat/conf/server.xml
tail -n 50 /tmp/sap_stage_p12_for_abap_bodpas.log
```

(`conf/server.xml` is where a standard Tomcat defines its HTTPS connector; confirm the location for your BOBJ release.)

### 17.3 Manual procedure for a keystore-based Tomcat (until it is scripted)

Generic outline only. The keystore type, alias, password handling and connector settings depend on your BOBJ release and current configuration, so verify against the product documentation.

1. Take a **backup** of the current keystore and of `server.xml`.
2. Build a PKCS#12 keystore from the published files for the environment (`dev` for this system), taking the password from the environment rather than the command line:

```bash
cd /storage/sap/acme-certs/dev
export KS_PASS='<keystore password>'
cat _.dev.sap.tiger.edu-crt.pem _.dev.sap.tiger.edu-chain-only.pem > /tmp/bobj_chain.pem
openssl pkcs12 -export -in /tmp/bobj_chain.pem -inkey _.dev.sap.tiger.edu-key.pem \
    -name <alias> -out /usr/sap/BOD/sap_bobj/tomcat/SSL/<keystore>.p12 -passout env:KS_PASS
rm -f /tmp/bobj_chain.pem; unset KS_PASS
```

3. Make sure the Tomcat HTTPS connector points to that file and alias with the matching password.
4. **Restart BOBJ** (Tomcat) following the internal BOBJ restart procedure (`<link to the restart document>`).
5. Verify in a browser or with `openssl s_client -connect <host>:<port> -showcerts` that the new serial number is served.

### 17.4 Schedule

If the `SSL` directory does hold PSE files, schedule it like the standard script, as the BOBJ OS user (shown as `<sid>adm`) after the renewal job. With no parameter it only stages:

```cron
30 1 * * *  /storage/sap/acme-certs/certscripts/sap_stage_p12_for_abap_bodpas.sh
```

### 17.5 Observations on the script as supplied

- Header comments and one error message still refer to the ABAP/STRUST process and to `DVEBMGS00` (copied from the standard script).
- The `PATH` addition points to `${SAP_BASE}/${SID}/SYS/exe/run`, which does not exist under the Tomcat directory. `sapgenpse` must therefore be found on the normal `PATH`, or set `SAPGENPSE=/path/to/sapgenpse`.
- The shared lock file name means the standard script and this one would block each other if run by the same OS user (the second exits quietly with "Another instance is already running").
- The hard-coded `LANDSCAPE=D` means this copy must never be reused for QA or production unchanged.

---

## 18. Other system types and exceptions

| System type | How the certificate is applied | Script | Parameter | Follow-up |
|---|---|---|---|---|
| **S/4HANA and other ABAP systems** | PSE files staged, then stored in the STRUST database | `sap_stage_p12_for_abap_all.sh` + report `ZAUTOMATE_STRUST_RENEWAL` (section 15) | `0` (stage only) | STRUSTSSO2 ACLs if the issuer changed; OAC0 "Send Certificate" if it is a new certificate |
| **Content Server** | PSE files in SECUDIR replaced directly | `sap_stage_p12_for_abap_all.sh` | **`1`** (back up and overwrite) | **Restart the Content Server service** to use the new certificate |
| **Web Dispatcher** | PSE files in SECUDIR replaced directly | `sap_stage_p12_for_abap_all.sh` | **`1`** | Not stated in the rollout notes; reload or restart as per your standard |
| **Java systems** (example SDJ) | PSE files of each Java instance replaced directly | custom `sap_stage_p12_for_abap_SDJ.sh` (section 16) | none (always overwrites) | Restart the Java instances |
| **BusinessObjects** | Tomcat HTTPS (keystore or PSE, see section 17) | custom `sap_stage_p12_for_abap_bodpas.sh` (section 17) | `0` / `1` | Restart BOBJ |
| **Portal** | Not scripted: build a PKCS#12 from certificate + chain with OpenSSL, then update the SSL certificate through the **NWA web interface** | none | n/a | As prompted by NWA |

**Why a central renewer.** simple-acme does not run on RHEL 7 (its glibc is too old). In the first version of this process, the RHEL 8/9 hosts therefore had to renew the certificates and copy them to the share so that hosts on RHEL 7 could pick them up. With a single renewer on a current RHEL host, **every** consumer, including RHEL 7 hosts, simply reads from the share and needs no simple-acme.

**Which profile.** Certificates are issued from a Sectigo profile with a fixed lifetime (the rollout notes mention 99-day and 199-day profiles; current certificates are 199-day).

---

## 19. Security considerations

| Topic | Practice |
|---|---|
| **Private keys** | Exist in four places: `staging/` (local, mode 700), `<env>/` on the share, `<env>/archive/` on the share, and indirectly nowhere else. Protect the share accordingly. |
| **Environment separation** | All five environments' keys sit on one share. Ensure hosts of one environment cannot read another's directory, in particular **non-production hosts must not read `prod/`** (per-environment shares/credentials or ACLs). This is the most important hardening item. |
| **File modes** | The script sets `640` on keys and `644` on certificates on a best-effort basis. On CIFS the effective permissions come from the **mount options** (`uid`, `gid`, `file_mode`, `dir_mode`), not from `chmod`. |
| **EAB credentials** | Entered once at the prompt, never stored by the scripts and masked in all output. simple-acme only accepts them as command-line options, so they are visible in the process list for a few seconds during setup. If you suspect exposure, revoke and regenerate them in Certificate Manager. |
| **ACME account key** | Lives in `/var/lib/acme-wildcards/simple-acme` (mode 700, local) and in the backups on the share. Restrict the `configs/` folder to the administrators who may operate the renewer. |
| **Least privilege** | The renewal job runs as a dedicated non-root account and **refuses to run as root** (`ALLOW_ROOT=1` overrides; do not). Only the install script needs root. |
| **Log content** | Logs contain hostnames, serial numbers and paths. They contain no key material and no EAB secrets. |
| **Share not mounted** | The script refuses to run if `/storage` is not a real mount point, so a missing mount can never cause certificates to be written to the local disk. |
| **Staging side** | `<sid>adm` on every SAP host needs **read access to the key** of its own environment. The script uses a random one-time password for the temporary PKCS#12, deletes it at the end, creates staged PSEs with mode 600 and, with parameter `1`, backs up the original PSEs under `<SECUDIR>/backup/` before overwriting. Grant each host access to its own environment directory only. |
| **Auditability** | `PUBLISHED.txt` records who published what and when; `archive/` keeps the previous five sets; Certificate Manager records every issuance. |

---

## 20. Troubleshooting

Always start with `tail -n 100 /var/lib/acme-wildcards/acme_wildcard_certs.log`.

| Symptom / message | Cause | Fix |
|---|---|---|
| `All users currently have access to ... Error initializing program` (simple-acme) | The simple-acme configuration directory is on CIFS (or another network filesystem) where it cannot restrict permissions. | Keep `ACME_CONFIG_DIR` on local disk (default `/var/lib/acme-wildcards/simple-acme`). The install script refuses a network path unless `ALLOW_REMOTE_CONFIG=1`. If `settings.json` was changed, re-run the install script to reset `ConfigurationPath`. |
| `simple-acme has no renewal named 'wildcard-<env>' for this user` / `No scheduled renewals found` | The service account has no renewals: setup was never run for it, the wrong user runs cron, or `ConfigurationPath` points somewhere else. | Run as the account that did the setup; check `grep ConfigurationPath /opt/simple-acme/settings.json`; if the configuration is lost, restore a backup (section 13) or run setup again. |
| `Do not run as root: use a dedicated service account` | Cron entry is in root's crontab. | Move it to the service account's crontab. |
| `/storage is not a mount point - the share is not mounted; refusing to write to the local disk` | The share is not mounted. | Mount it, check the mount unit/fstab and credentials, then re-run. |
| `/storage/sap/acme-certs is not accessible (missing, or the CIFS mount is hung)` | Stale or hung CIFS mount, or share unavailable. | Check the file server and the mount; `umount -l /storage && mount /storage` if hung. |
| `Another instance is already running on this host - exiting` | A previous run is still active (normal during a long renewal). | Wait; if it persists, check for a hung `simple-acme` process. |
| `Lock held by: <host> pid=... - skipping this environment` | Another host is renewing, or a stale lock. | Normal and automatic: locks older than 30 minutes are removed. To remove one manually: `rm -rf /storage/sap/acme-certs/<env>/.renew.lock.d` (only if no run is active). |
| `Cannot reach https://acme.enterprise.sectigo.com` | Network, DNS, firewall or proxy problem. | Test with `curl -sSI https://acme.enterprise.sectigo.com`; fix connectivity. |
| `simple-acme timed out after 900s` | ACME server slow or unreachable. | Retry; raise `ACME_TIMEOUT` if needed. The script retries once automatically. |
| `simple-acme finished but produced no new certificate` | simple-acme returned success but the staged certificate did not change. | Run manually to see the output (as the service account): `simple-acme --renew --force --friendlyname wildcard-<env>`; check the renewal's staging path. |
| `simple-acme also renewed other environments ... STOPPING` | The `--friendlyname` filter did not limit the renewal, so several certificates were issued. The script stops to avoid mass issuance. | Investigate `simple-acme --list`; check the simple-acme version and options; the extra certificates sit in staging and are not published. |
| `new certificate failed validation - NOT published` | The staged set failed one of the checks in 6.3 (the specific reason is logged above this line). | Fix the cause (for example the certificate profile does not cover the wildcard). The share is untouched. |
| `chain does not verify against usertrust.pem` (warning) | The root CA file does not match the chain Sectigo currently uses. | Update `usertrust.pem`, or set `VERIFY_CHAIN=off` if the file is intentionally different. Use `strict` only when sure. |
| `publishing to ... failed` / `rolling back` | Share full, read-only or interrupted while writing. | Check free space and permissions on the share. The previous files were restored automatically; verify with `--status`. |
| `--status` shows `no published certificate` | The environment directory is empty or the file names are not as expected. | Run `acme_wildcard_certs.sh --dry-run <env>`, then a real run. |
| `Unable to configure cronjob, not running a superuser` (during setup) | simple-acme informational message. | Ignore. |
| Sectigo says the EAB credentials were already used | An EAB pair can be consumed by an account registration. | Generate a new pair in Certificate Manager and run setup again. |
| Everything is `SKIP` but I need a new certificate | Nothing is due. | Use `--force <env>`, or lower `RENEW_BEFORE_DAYS`. |

### Staging side (`sap_stage_p12_for_abap_all.sh`)

Always start with `tail -n 100 /tmp/sap_stage_p12_for_abap_all.log` on the SAP host.

| Symptom / message | Cause | Fix |
|---|---|---|
| `Do not run as root. Run as <sid>adm.` | Run as root. | Run as `<sid>adm`. |
| `Invalid parameter '...'` | Argument other than `0` or `1`. | Use no parameter, `0` or `1`. |
| `sapgenpse not found` / `openssl not found` | Not in the cron `PATH`. | Set `SAPGENPSE=...`, or check the SID's `exe/run` directory exists. |
| `Missing or empty file: .../_.<name>-crt.pem` (or key, chain, `usertrust.pem`) | The share is not mounted, the environment directory is empty, or the host maps to the wrong environment. | Check the mount and `ls /storage/sap/acme-certs/<env>/`; check the hostname convention (14.2). |
| `<file> changed Ns ago. Exiting.` | A publication happened less than two minutes ago. | Normal. The next run proceeds. |
| `Certificate and private key do not match` | Mixed or half-written files on the share. | Check `acme_wildcard_certs.sh --status`; wait for the next publication or roll back (11.4). |
| `Certificate is expired or expires within a day` | The renewal job has been failing. | Check typhoon (section 20, first table). |
| `No D0x or DVEBMGS00 instance found under /usr/sap/<SID>` / `SECUDIR not found` | Unusual instance names. | Set `INSTANCE_DIR=/usr/sap/<SID>/<instance>`. |
| `SKIP <pse> (own certificate is not CN=...)` | That PSE does not hold the wildcard. | Normal for other PSEs. Use `STAGE_ALL=1` only if you really want them. |
| `FAILED <pse>: the original PK list can not be exported completely` | The trust list could not be read (wrong PIN, `sapgenpse` output changed). | Set `PSE_PIN`; test `sapgenpse maintain_pk -l -p <pse>`. `PK_PRESERVE_STRICT=0` overrides at the risk of dropping trust entries. |
| `CHECK FAILED: ...` / `FAILED <pse>: not staged` | The verification of the new PSE found a missing entry or a wrong serial. | Read the lines above it. The previously staged file is untouched. |
| `Another instance is already running.` | Previous run still active on this host. | Wait. |
| Exit code 2 | At least one PSE not staged. | See the `FAILED` lines. |
| Two hosts of one SID fail or produce odd files at 01:30 | Shared stage directory collisions (14.7). | Stagger the hosts or use a per-host `STAGE_DIR`. |

### ABAP report, Java and BOBJ variants

| Symptom / message | Cause | Fix |
|---|---|---|
| Report output `ERROR: cannot read directory or it is empty. SUBRC = ...` | The staging directory is empty, or the application server running the job cannot see `/usr/sap/trans/certs`. | Check that the 01:30 staging job ran and that the directory is visible from the job's application server. |
| `ERROR: file not accessible at OS level.` | Permission or path problem on the application server. | Check the file owner and mode; the SAP service user must be able to read the staged PSE. |
| `ERROR: SSFPSE_STORE failed. SUBRC = 3` | `AUTHORITY_MISSING`: the job user lacks PSE maintenance authorisations. | Give the job user the required authorisations. |
| `SSFPSE_STORE returned 0 (content not verified)` | Normal; the report cannot verify content. | Confirm in STRUST that the PSE shows the new serial number. |
| A job scheduled for testing changed the database | `P_TEST` is off by default in the supplied version. | Use a variant with `P_TEST` set (15.4). |
| Java: `WARNING: /usr/sap/SDJ/<inst>/sec does not exist on this host - skipped` | That instance does not run on this host. | Normal; adjust `INSTANCES` if wrong. |
| Java: `None of the instances (...) has a SECUDIR under /usr/sap/SDJ` | Wrong `INSTANCES` or SAP base. | Set `INSTANCES` or `INSTANCE_DIR`. |
| Java: live PSE went back to an older certificate | A stale staged file was deployed (16.5, point 1). | Clear the instance's stage directory and re-run; consider fixing the deploy loop. |
| Java: `<SECUDIR>/backup/` keeps growing | Daily overwrite creates a backup each run (16.5, point 2). | Prune old backups, or add change detection. |
| BOBJ: `Done: 0 staged, 0 skipped, 0 failed` | No `*.pse` files in the Tomcat `SSL` directory, so nothing was processed. | See section 17.2; the keystore is not handled by the script. |
| BOBJ: `sapgenpse not found` | The script's `PATH` addition points to a non-existent directory. | Set `SAPGENPSE=/path/to/sapgenpse`. |
| BOBJ or standard script exits with "Another instance is already running." | Shared lock file name (17.5). | Run only one of the two per OS user, or rename the lock in the copy. |

---

## 21. Configuration reference

All settings are environment variables with defaults inside the scripts. Override them in the environment of a single command (for example `WORK_DIR=... ./acme_wildcard_certs.sh`), not by editing the scripts, unless a permanent change is intended.

### 21.1 `acme_wildcard_certs.sh`

| Variable | Default | Purpose |
|---|---|---|
| `SHARED_ROOT` | `/storage/sap/acme-certs` | Root of the published per-environment directories |
| `SHARED_MOUNTPOINT` | `/storage` | Must be a real mount point; `""` disables the check |
| `ROOT_CA_FILE` | `$SHARED_ROOT/usertrust.pem` | Root CA; copied into each environment directory and used for chain verification |
| `WORK_DIR` | `/var/lib/acme-wildcards` | **Local** working area (log, staging, config, lock). Must match the install script |
| `ACME_CONFIG_DIR` | `$WORK_DIR/simple-acme` | simple-acme `ConfigurationPath` (**must be local**) |
| `STAGE_ROOT` | `$WORK_DIR/staging` | Staging copies of the certificates |
| `LOGFILE` / `LOG_MAX_BYTES` | `$WORK_DIR/acme_wildcard_certs.log` / 5 MB | Log file and rotation size |
| `SIMPLE_ACME` | `/opt/simple-acme/simple-acme` | Program path |
| `ACME_BASEURI` | `https://acme.enterprise.sectigo.com` | ACME endpoint |
| `ACME_NAME_PREFIX` | `wildcard-` | simple-acme friendly name prefix |
| `ACME_TIMEOUT` / `ACME_ATTEMPTS` / `ACME_RETRY_DELAY` | 900 s / 2 / 60 s | simple-acme call limits |
| `RENEW_BEFORE_DAYS` | *(empty)* | Empty = renew in the last third of the lifetime; a number = renew when fewer days remain |
| `MIN_VALID_DAYS_PUBLISH` | 7 | Never publish a certificate with less validity |
| `WARN_DAYS` / `CRIT_DAYS` | 21 / 7 | Thresholds for `--status` and `--checkmk` |
| `VERIFY_CHAIN` | `warn` | `strict`, `warn` or `off` |
| `ARCHIVE_KEEP` | 5 | Archived sets kept per environment |
| `KEY_MODE` / `PUB_MODE` | 640 / 644 | Best-effort file modes on the share |
| `LOCK_STALE_SECONDS` | 1800 | Age after which a share lock is considered abandoned |
| `MIN_FREE_KB` | 102400 | Warn if `WORK_DIR` has less free space |
| `ALLOW_ROOT` | 0 | Do not use |

### 21.2 `install_simple_acme_on_typhoon.sh`

| Variable | Default | Purpose |
|---|---|---|
| `ZIP_FILE` | `/tmp/simple-acme.2402350.linux.zip` | simple-acme Linux zip |
| `INSTALL_DIR` | `/opt/simple-acme` | Installation directory |
| `ACME_USER` / `ACME_GROUP` | `typhoon` / the user's primary group | Service account |
| `WORK_DIR`, `STAGE_ROOT`, `ACME_CONFIG_DIR` | as above | Must match `acme_wildcard_certs.sh` |
| `ALLOW_REMOTE_CONFIG` | 0 | Allow the config directory on a network filesystem (will fail in practice) |
| `RUN_SETUP` | 0 | `1` = register the account and create the renewals |
| `EAB_KID`, `EAB_HMAC` | *(prompted)* | Sectigo EAB credentials |
| `ACME_EMAIL` | `sap-admins@psu.edu` | Account contact address at registration |
| `ACME_VALIDATION_ARGS` | `--validation none` | Domains are pre-validated at Sectigo |
| `SHARED_ROOT`, `SHARED_MOUNTPOINT`, `ACME_BASEURI`, `ACME_NAME_PREFIX`, `ACME_TIMEOUT` | as above | |
| `MIN_VALID_DAYS` | 7 | Validity required before the first publish |
| `CONFIG_BACKUP_DIR` | `/storage/sap/acme-certs/configs/typhoon` | Where backups are written (`""` = none) |
| `BACKUP_KEEP` | 5 | Backups kept |
| `BACKUP_ONLY` | 0 | `1` = only create a backup |
| `RESTORE_FROM`, `FORCE_RESTORE` | *(empty)*, 0 | Restore a backup (and allow overwriting) |

### 21.3 `sap_stage_p12_for_abap_all.sh`

See the table in [section 14.6](#146-settings-you-may-override-environment-variables).

---

## 22. Design decisions and rationale

Understanding *why* things are the way they are prevents well-meant "improvements" that break them.

**One renewer, many consumers.** The organisation allows sharing one wildcard per environment, so only one component needs a CA relationship. This removes N-fold duplication of certificates, accounts and renewal jobs.

**The published certificate drives the decision, not a per-host schedule.** An earlier idea was two renewer hosts, the second running 15 minutes after the first and "skipping if the first already downloaded". Using each host's own simple-acme schedule for that would not work: each host's schedule depends on its own history. Basing the decision on the certificate **on the share** makes it correct regardless of which host last renewed, and makes the second-host-skips behaviour fall out naturally. We later chose a *cold* standby for simplicity (a second live renewer would issue extra certificates at setup), but the design still supports a warm standby.

**`--force` after our own decision.** simple-acme has its own idea of when a renewal is due. Once our logic has decided, we force the renewal so the two schedules can never disagree.

**Staging, validation and a safe publish.** simple-acme writes to a local staging directory, never directly to the share. Consumers on other hosts may read the share at any moment, so a half-written certificate/key pair would be harmful. Validated files are copied under temporary names and renamed into place, certificate last.

**Local configuration plus backup, not configuration on the share.** simple-acme refuses to start unless it can restrict access to its configuration directory. That is impossible on CIFS, where permissions come from the mount options. The first installation attempt failed exactly this way (`All users currently have access ... Error initializing program`). The configuration therefore lives on local disk and a compressed backup goes to the share for disaster recovery. The renewals record the staging path, which is why both scripts must share the same `WORK_DIR`.

**`mkdir` as the shared lock.** `flock` over CIFS is unreliable; `mkdir` is atomic. A time-out on the lock prevents a crashed run from blocking an environment for ever.

**Safety stop on multi-environment renewals.** Our reliance on `--friendlyname` to restrict `--renew` is a deliberate assumption. If a simple-acme version ever ignores it, the script notices that other environments' staged certificates changed and stops after one environment instead of issuing five certificates on every run.

**Daily cron, expiry-based decisions.** Cheap, resilient to missed runs, and independent of the certificate lifetime, which public CAs are shortening.

**Non-root service account, root only for installation.** Limits the blast radius of the renewal job.

---

## 23. Known limitations

- **Single renewer.** Only one host is active at a time. Failover is manual (section 13). A warm standby is possible but issues extra certificates at setup.
- **All keys on one share.** Unless the share enforces per-environment access, a host with access to the share can read every environment's key.
- **Setup issues surplus certificates.** Setup always requests five certificates. If certificates already exist on the share, the new ones are not published. They are harmless but can be revoked.
- **`--friendlyname` behaviour** with `--renew` is an assumption verified by the safety stop; test after every simple-acme upgrade (section 11.6).
- **No automatic installation into SAP.** Staging is automatic; replacing PSEs and restarting the ICM is an operator or separately automated step (section 14).
- **The ACME account key is in the backup.** Treat the backup location as secret.
- **Staging has no change detection.** `sap_stage_p12_for_abap_all.sh` re-stages on every run, even when the certificate is unchanged (section 14.4).
- **Shared stage directory.** Hosts of the same SID that run the job at the same time can collide in a shared `/usr/sap/trans/certs` (section 14.7).
- **Only one SECUDIR per host** is processed: the first `D0*` (or `DVEBMGS00`) instance.
- **Staging failures are silent** (log file only, no cron mail); add monitoring (section 12.4).
- **The environment mapping exists in several scripts.** Adding an environment means editing the two scripts on typhoon, the standard stage script and its Java and BOBJ copies (the BOBJ copy has the landscape hard-coded to `D`).
- **BOBJ has no keystore automation.** The supplied BOBJ script processes PSE files only; a Tomcat keystore is updated manually (section 17).
- **The Java copy has no stage-only mode and can redeploy stale staged files** (section 16.5).
- **The STRUST report is not change-aware, has dry-run off by default and takes no backup** (section 15.5).
- **Several customised copies of the staging script** (Java, BOBJ) must be kept in step with the standard one by hand.

---

## 24. Ownership, contacts and change log

### Ownership (fill in)

| Role | Name / team | Contact |
|---|---|---|
| Primary owner | | |
| Secondary / backup owner | | |
| Sectigo Certificate Manager administrators | | |
| Share (CIFS) administrators | | |
| Checkmk administrators | | |
| SAP Basis (ABAP systems, STRUST report and job) | | |
| Java system administrators | | |
| BOBJ administrators | | |

### Change log

| Date | Change |
|---|---|
| 2026-11-19 | Initial production setup on `typhoon`: five wildcard renewals created, configuration backup written, documentation created. |
| 2026-11-20 | Added sections for the STRUST report (15), Java systems (16), BusinessObjects (17) and other system types (18). |

### Glossary

| Term | Meaning |
|---|---|
| **ACME** | Automated Certificate Management Environment, the protocol used to request certificates. |
| **EAB** | External Account Binding: credentials (Key ID + HMAC) that tie an ACME account to an account at the CA. |
| **simple-acme** | The ACME client used here (successor of win-acme, with a Linux build). |
| **Wildcard certificate** | A certificate valid for `*.domain`, covering all hosts directly below it. |
| **PEM** | Text format for certificates and keys. |
| **PSE** | Personal Security Environment: SAP's container for keys and certificates. |
| **STRUST** | SAP transaction for managing trusted certificates and PSEs. |
| **ICM** | SAP Internet Communication Manager, the component that serves HTTPS. |
| **Staging** | The local directory where a new certificate lands before it is validated and published (on typhoon), or where new PSEs are prepared before being deployed (on the SAP hosts). |
| **SCS** | SAP Central Services instance (for example `SCS03`). |
| **NWA** | SAP NetWeaver Administrator, the web interface used to update the Portal's SSL certificate. |
| **BOBJ** | SAP BusinessObjects, served by Tomcat. |
| **SSFPSE_STORE** | ABAP function module that stores a PSE file in the STRUST database. |
