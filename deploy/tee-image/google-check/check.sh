#!/usr/bin/env bash
# check.sh <project> <zone> <bios-only-image> <network-args...>
#
# The TEE gateway's proof that the quoted vTPM belongs to a confidential VM rests on two facts about
# Google Cloud that Google does not promise in writing:
#   1. Google issues no vTPM attestation-key certificate to an ordinary VM.
#   2. A SEV-SNP, SEV or TDX VM does not boot a disk without UEFI boot files.
# This script tests both on real VMs. Run it before launch and before every image release.
#
# <bios-only-image> is a Compute Engine image made from the disk of make-bios-disk.sh. <network-args>
# are the arguments of "gcloud compute instances create" that choose the network, for example
# --subnet=NAME. The zone must offer n2d and c3 machines. The script creates nine small VMs without
# external address, about five minutes each, labelled trueopen-google-check, and deletes them on exit.
#
# Exit 0: both facts hold on all three confidential VM types. Exit 1: one does not hold; do not rely
# on the image proof. Exit 2: something could not be decided, or a VM of
# this run may be left over. That is not a pass.
set -uo pipefail
[ $# -ge 3 ] || { sed -n 2,19p "$0"; exit 2; }
P=$1 Z=$2 BIOS=$3; shift 3
NET=("$@")
LABEL=trueopen-google-check
R=google-check-$RANDOM
TMP=$(mktemp -d)
bad=0 unknown=0
ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; bad=1; }
undecided() { echo "????  $*"; unknown=1; }

# g repeats a call that fails for a reason of its own network, such as a broken connection.
g() {
  local i
  for i in 1 2 3 4 5; do
    gcloud compute "$@" --project="$P" --zone="$Z" --quiet 2>"$TMP/err" && return 0
    grep -qE "SSL|onnection|imed out|EOF|unreachable" "$TMP/err" || return 1
    sleep 5
  done
  return 1
}
cleanup() {
  local rc=$? left i
  trap - EXIT
  for i in 1 2 3; do
    left=$(gcloud compute instances list --project="$P" --filter="labels.purpose=$LABEL AND name~^$R-" --format='value(name)' 2>/dev/null) || { sleep 5; continue; }
    if [ -z "$left" ]; then echo "all VMs of this run are deleted"; rm -rf "$TMP"; exit $rc; fi
    # shellcheck disable=SC2086
    g instances delete $left >/dev/null
  done
  echo "CHECK BY HAND: VMs named $R-* may be left over in project $P"
  [ $rc != 0 ] || rc=2
  exit $rc
}
trap cleanup EXIT
trap 'exit 2' INT TERM

vm() { # <suffix> <create-args...>
  local suffix=$1 name=$R-$1; shift
  g instances create "$name" --labels=purpose=$LABEL --shielded-vtpm --no-service-account --no-scopes --no-address \
    --boot-disk-size=10GB "$@" ${NET[@]+"${NET[@]}"} >/dev/null || { cat "$TMP/err" >&2; return 1; }
  : > "$TMP/created-$suffix"
}
N2D=(--machine-type=n2d-standard-2 --maintenance-policy=TERMINATE)
SNP=("${N2D[@]}" --min-cpu-platform="AMD Milan" --confidential-compute-type=SEV_SNP)
SEV=("${N2D[@]}" --confidential-compute-type=SEV)
TDX=(--machine-type=c3-standard-4 --maintenance-policy=TERMINATE --confidential-compute-type=TDX)
UBUNTU=(--image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud)

certificate() { g instances get-shielded-identity "$R-$1" --format='value(signingKey.ekCert)'; }
console() { g instances get-serial-port-output "$R-$1" 2>/dev/null; }
# booted waits for Linux to start and prints yes, no, or unknown when there is no console text.
booted() {
  local i text=""
  for i in $(seq 12); do
    text=$(console "$1")
    grep -q "Linux version" <<<"$text" && { echo yes; return; }
    sleep 10
  done
  # The firmware must say that it found nothing to start. An empty console proves nothing.
  if grep -qE "failed to load Boot|No bootable|Failed to load image" <<<"$text"; then echo no; else echo unknown; fi
}

date -u
echo "--- 1. certificates"
# Google might decide by machine type, so the types of the confidential VMs are tried as ordinary VMs too.
vm plain --machine-type=e2-small "${UBUNTU[@]}"
vm plain-n2d --machine-type=n2d-standard-2 "${UBUNTU[@]}"
vm plain-c3 --machine-type=c3-standard-4 "${UBUNTU[@]}"
if vm snp "${SNP[@]}" "${UBUNTU[@]}"; then snp=1; else snp=0; fi
sleep 45
# The control shows that a missing certificate means something: otherwise an API that returned no
# certificates at all would look like a pass.
if [ $snp = 1 ] && c=$(certificate snp) && [ -n "$c" ]; then ok "control: a SEV-SNP VM has a certificate"
else undecided "control: no certificate from the SEV-SNP VM"; fi
no_certificate() { # <suffix> <description>
  local c
  if ! [ -e "$TMP/created-$1" ] || ! c=$(certificate "$1"); then undecided "1: could not ask for the certificate of $2"
  elif [ -n "$c" ]; then fail "1: $2 has a vTPM attestation certificate"
  else ok "1: $2 has no vTPM attestation certificate"; fi
}
no_certificate plain "an ordinary e2 VM"
no_certificate plain-n2d "an ordinary n2d VM"
no_certificate plain-c3 "an ordinary c3 VM"

echo "--- 2. a disk that only a BIOS can start"
vm bios-plain --machine-type=e2-small --image="$BIOS" || undecided "2: control VM not created"
case $(booted bios-plain) in
  yes) ok "control: the disk starts on an ordinary VM" ;;
  *) undecided "control: the disk does not start on an ordinary VM, so the rest proves nothing" ;;
esac
# This is the machine an attacker would use: root on it can write any PCR value.
no_certificate bios-plain "an ordinary VM started by BIOS"
for type in snp sev tdx; do
  name=$(tr a-z A-Z <<<$type)
  case $type in snp) args=("${SNP[@]}") ;; sev) args=("${SEV[@]}") ;; tdx) args=("${TDX[@]}") ;; esac
  if ! vm "bios-$type" "${args[@]}" --image="$BIOS"; then undecided "2: the $name VM was not created"; continue; fi
  got=$(g instances describe "$R-bios-$type" --format='value(confidentialInstanceConfig.confidentialInstanceType)')
  case $type/$got in snp/SEV_SNP | sev/SEV | tdx/TDX) ;; *) undecided "2: the $name VM reports type '$got'"; continue ;; esac
  case $(booted "bios-$type") in
    no) ok "2: a $name VM does not start it" ;;
    yes) fail "2: a $name VM started it" ;;
    *) undecided "2: the console of the $name VM does not show what happened" ;;
  esac
done
date -u
[ $bad = 1 ] && exit 1
[ $unknown = 1 ] && exit 2
exit 0
