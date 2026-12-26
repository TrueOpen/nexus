#!/usr/bin/env bash
# Builds the TEE Builder image for one network and prints the manifest a verifier needs.
# usage: build.sh <network-dir> <out-dir>
# Everything that ends up in the image is either built here from this commit or downloaded from
# SOURCES.lock by hash. Needs Linux x86_64, Go 1.26.0, curl and dpkg-deb.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
NETWORK="$(cd "$1" && pwd)"
mkdir -p "$2"; OUT="$(cd "$2" && pwd)"
CACHE="${CACHE:-$HERE/.cache}"
export SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C GOMODCACHE=/tmp/trueopen-gomodcache
export GOENV=off GOEXPERIMENT= GODEBUG= GOFIPS140=off GOTOOLCHAIN=local
umask 022

"$REPO_ROOT/deploy/tee-gcp-sev-snp/build_reproducible.sh"
NEXUS="$REPO_ROOT/dist/tee-linux-amd64/nexus"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$CACHE" "$WORK/root"
while read -r sum url; do
  [[ -z "$sum" || "$sum" == \#* ]] && continue
  f="$CACHE/$sum.deb"
  if ! echo "$sum  $f" | sha256sum -c --status 2>/dev/null; then
    curl -fsSL --retry 5 -o "$f.tmp" "$url"
    echo "$sum  $f.tmp" | sha256sum -c --status || { echo "ERROR: $url does not have sha256 $sum" >&2; exit 1; }
    mv "$f.tmp" "$f"
  fi
  if [[ "$url" == */linux-modules-* ]]; then
    dpkg-deb --fsys-tarfile "$f" | tar x -C "$WORK/root" --wildcards '*/gve.ko.zst'
  else
    dpkg-deb -x "$f" "$WORK/root"
  fi
done < "$HERE/SOURCES.lock"

# Debian builds the CA bundle at install time; here it is every shipped certificate in name order.
find "$WORK/root/usr/share/ca-certificates/mozilla" -name '*.crt' | sort | while read -r c; do cat "$c"; echo; done > "$WORK/ca.crt"

(
  cd "$HERE"
  export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOWORK=off GOFLAGS= GOCACHE="$WORK/gocache"
  go mod download && go mod verify
  go build -trimpath -buildvcs=false -mod=readonly -ldflags "-s -w -buildid=" -o "$WORK/teeinit" ./teeinit
  go build -trimpath -buildvcs=false -mod=readonly -o "$WORK/mkimage" ./mkimage
)

NAME="${NAME:-$(basename "$NETWORK")-$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD)}"
echo "Image name (part of the image): $NAME"
"$WORK/mkimage" -name "$NAME" -kernel "$WORK/root/boot/"vmlinuz-* \
  -nic "$(find "$WORK/root/lib/modules" -name gve.ko.zst)" \
  -stub "$WORK/root/usr/lib/systemd/boot/efi/linuxx64.efi.stub" \
  -init "$WORK/teeinit" -nexus "$NEXUS" -ca "$WORK/ca.crt" -network "$NETWORK" -cmdline "$HERE/cmdline" -out "$OUT"
(cd "$OUT" && sha256sum BOOTX64.EFI disk.raw image.json > SHA256SUMS)
cat "$OUT/image.json" "$OUT/SHA256SUMS"
