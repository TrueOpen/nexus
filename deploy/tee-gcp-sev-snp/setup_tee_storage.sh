#!/usr/bin/env bash
# Initializes zero-data-retention (ZDR) protected storage inside an AMD SEV-SNP Confidential VM:
#   1. Disables swap and process core dumps so encrypted guest RAM never spills to host block storage;
#   2. Verifies /dev/sev-guest (or /sys/kernel/config/tsm/report) hardware interface exists;
#   3. Mounts non-swappable `ramfs` at /mnt/trueopen-ramfs (for keys, audit keystore, KDS cache);
#   4. Mounts `tmpfs` (default, 6 GiB in encrypted DRAM) or an ephemeral random-key `dm-crypt`
#      (CRYPT-PLAIN-*) volume at /mnt/trueopen-tee-data for Pebble KV and task-data blobs.
set -euo pipefail

RAMFS_ROOT="${RAMFS_ROOT:-/mnt/trueopen-ramfs}"
DATA_MOUNT="${DATA_MOUNT:-/mnt/trueopen-tee-data}"
DATA_MODE="${DATA_MODE:-tmpfs}"          # tmpfs | dmcrypt-loop
TMPFS_SIZE="${TMPFS_SIZE:-6G}"
LOOP_BACKING="${LOOP_BACKING:-/var/lib/trueopen-tee/ephemeral.img}"
LOOP_SIZE_GB="${LOOP_SIZE_GB:-20}"
MAPPER_NAME="trueopen_tee_ephemeral"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: setup_tee_storage.sh must run as root" >&2
  exit 1
fi

echo "[1/4] Disabling swap and core dumps inside SEV-SNP CVM..."
swapoff -a || true
sysctl -w fs.suid_dumpable=0 >/dev/null || true
sysctl -w kernel.core_pattern='|/bin/false' >/dev/null || true

echo "[2/4] Checking AMD SEV-SNP kernel attestation device..."
if [[ ! -c /dev/sev-guest && ! -d /sys/kernel/config/tsm/report ]]; then
  echo "ERROR: neither /dev/sev-guest nor /sys/kernel/config/tsm/report exists; is SEV-SNP enabled?" >&2
  exit 1
fi
[[ -c /dev/sev-guest ]] && chmod 0600 /dev/sev-guest

echo "[3/4] Mounting non-swappable ramfs at ${RAMFS_ROOT}..."
mkdir -p -m 0700 "${RAMFS_ROOT}" /var/lib/trueopen-tee
if ! awk -v mp="${RAMFS_ROOT}" '$2 == mp && $3 == "ramfs" {found=1} END {exit !found}' /proc/mounts; then
  mount -t ramfs -o mode=0700,nosuid,nodev ramfs "${RAMFS_ROOT}"
fi
chmod 0700 "${RAMFS_ROOT}"
mkdir -p -m 0700 \
  "${RAMFS_ROOT}/nexus-tee-keys" \
  "${RAMFS_ROOT}/nexus-tee-cache" \
  "${RAMFS_ROOT}/nexus-keystore"

echo "[4/4] Mounting protected ZDR data volume (${DATA_MODE}) at ${DATA_MOUNT}..."
mkdir -p -m 0700 "${DATA_MOUNT}"
EXISTING_ENTRY="$(awk -v mp="${DATA_MOUNT}" '$2 == mp {last=$1 "\t" $3} END {print last}' /proc/mounts)"
ALREADY_PROTECTED=0
if [[ -n "${EXISTING_ENTRY}" ]]; then
  EXISTING_DEV="${EXISTING_ENTRY%%$'\t'*}"
  EXISTING_FS="${EXISTING_ENTRY##*$'\t'}"
  if [[ "${EXISTING_FS}" == "tmpfs" || "${EXISTING_FS}" == "ramfs" ]]; then
    ALREADY_PROTECTED=1
  elif [[ "${EXISTING_DEV}" == /dev/mapper/* || "${EXISTING_DEV}" == /dev/dm-* ]]; then
    REAL_DM_DEV="$(readlink -f "${EXISTING_DEV}" 2>/dev/null || true)"
    DM_BASENAME="$(basename "${REAL_DM_DEV}")"
    DM_UUID_FILE="/sys/class/block/${DM_BASENAME}/dm/uuid"
    if [[ ! -r "${DM_UUID_FILE}" ]]; then
      echo "ERROR: ${DATA_MOUNT} is mounted on ${EXISTING_DEV} (${REAL_DM_DEV}), but ${DM_UUID_FILE} is unreadable" >&2
      exit 1
    fi
    DM_UUID="$(tr -d '\r\n' < "${DM_UUID_FILE}")"
    if [[ "${DM_UUID}" == CRYPT-PLAIN-* || "${DM_UUID}" == CRYPT-TRUEOPEN-TEE-* ]]; then
      ALREADY_PROTECTED=1
    else
      echo "ERROR: ${DATA_MOUNT} is mounted on non-transient device-mapper volume ${EXISTING_DEV} (dm/uuid=${DM_UUID}); expected CRYPT-PLAIN-*" >&2
      exit 1
    fi
  else
    echo "ERROR: ${DATA_MOUNT} is already mounted on unprotected filesystem (${EXISTING_DEV}, fstype=${EXISTING_FS})" >&2
    exit 1
  fi
fi

if [[ "${ALREADY_PROTECTED}" -eq 1 ]]; then
  echo "  ${DATA_MOUNT} is already mounted on a verified protected volume."
else
  case "${DATA_MODE}" in
    tmpfs)
      mount -t tmpfs -o "size=${TMPFS_SIZE},mode=0700,nosuid,nodev" tmpfs "${DATA_MOUNT}"
      ;;
    dmcrypt-loop)
      command -v cryptsetup >/dev/null 2>&1 || {
        echo "ERROR: cryptsetup is required for DATA_MODE=dmcrypt-loop" >&2
        exit 1
      }
      mkdir -p -m 0700 "$(dirname "${LOOP_BACKING}")"
      if [[ -e "/dev/mapper/${MAPPER_NAME}" ]]; then
        cryptsetup close "${MAPPER_NAME}" || true
      fi
      for existing_loop in $(losetup -j "${LOOP_BACKING}" 2>/dev/null | cut -d: -f1); do
        losetup -d "${existing_loop}" || true
      done
      rm -f "${LOOP_BACKING}"
      truncate -s "${LOOP_SIZE_GB}G" "${LOOP_BACKING}"
      chmod 0600 "${LOOP_BACKING}"
      LOOP_DEV="$(losetup --find --show "${LOOP_BACKING}")"
      # Derive a one-time 512-bit XTS key straight from CSPRNG inside SEV-SNP encrypted RAM; never stored!
      head -c 64 /dev/urandom | cryptsetup open --type plain \
        --cipher aes-xts-plain64 --key-size 512 --key-file - \
        "${LOOP_DEV}" "${MAPPER_NAME}"
      command -v udevadm >/dev/null 2>&1 && udevadm settle || true
      mkfs.ext4 -q -m 0 "/dev/mapper/${MAPPER_NAME}"
      mount -o noatime,nosuid,nodev "/dev/mapper/${MAPPER_NAME}" "${DATA_MOUNT}"
      chmod 0700 "${DATA_MOUNT}"
      ;;
    *)
      echo "ERROR: unsupported DATA_MODE=${DATA_MODE} (use tmpfs or dmcrypt-loop)" >&2
      exit 1
      ;;
  esac
fi
mkdir -p -m 0700 "${DATA_MOUNT}/nexus"

echo "TEE ZDR storage ready:"
grep -E "trueopen-(ramfs|tee-data)" /proc/mounts
