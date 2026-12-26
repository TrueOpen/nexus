#!/usr/bin/env bash
# make-bios-disk.sh <out-dir>
# Makes the disk that check.sh boots: the Ubuntu 24.04 cloud image with an empty EFI system
# partition, so that only a BIOS can start it. Needs root, curl, qemu-img, sgdisk and mkfs.vfat.
# Import <out-dir>/disk.tar.gz with all the features Google offers for confidential VMs:
#   gcloud compute images create <name> --source-uri=gs://<bucket>/disk.tar.gz --guest-os-features=\
#     UEFI_COMPATIBLE,SEV_CAPABLE,SEV_SNP_CAPABLE,TDX_CAPABLE,VIRTIO_SCSI_MULTIQUEUE,GVNIC,IDPF
set -euo pipefail
[ $# -eq 1 ] || { sed -n 2,7p "$0"; exit 2; }
mkdir -p "$1"; cd "$1"
[ -f cloud.img ] || { curl -fsSL --retry 5 -o cloud.img.tmp https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img; mv cloud.img.tmp cloud.img; }
qemu-img convert -O raw cloud.img disk.raw
qemu-img resize -f raw disk.raw 10G
sgdisk -e disk.raw >/dev/null
read -r first last < <(sgdisk -i 15 disk.raw | awk '/First sector/{a=$3} /Last sector/{b=$3} END{print a, b}')
[ $((last - first)) -gt 2048 ] || { echo "partition 15 is not the EFI system partition any more" >&2; exit 1; }
truncate -s $(((last - first + 1) * 512)) esp.img
mkfs.vfat -n UEFI esp.img >/dev/null
dd if=esp.img of=disk.raw bs=512 seek="$first" conv=notrunc status=none
tar --format=oldgnu -Sczf disk.tar.gz disk.raw
rm disk.raw esp.img
ls -l "$PWD/disk.tar.gz"
