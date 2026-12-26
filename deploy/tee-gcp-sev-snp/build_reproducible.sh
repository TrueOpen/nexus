#!/usr/bin/env bash
# Deterministically builds `nexus` and `nexus-tee-verify` from source and verifies byte-for-byte
# reproducibility across two independent output paths. Anyone running the locked Go toolchain version
# on a clean checkout of the same git commit obtains the exact `binary_sha256_hex` attested in
# SEV-SNP REPORT_DATA[32:64].
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist/tee-linux-amd64}"
VERSION="${VERSION:-v0.1.0-tee}"
EXPECTED_GOVERSION="${EXPECTED_GOVERSION:-go1.26.0}"
FIXED_BUILD_TIME="1970-01-01T00:00:00Z"

export SOURCE_DATE_EPOCH=0
export TZ=UTC
export LC_ALL=C
export CGO_ENABLED=0
export GOOS=linux
export GOARCH=amd64
export GOAMD64=v1
export GOWORK=off
export GOFLAGS=""
# Settings of the caller, or of `go env -w`, that would change the compiler's output.
export GOENV=off GOEXPERIMENT= GODEBUG= GOFIPS140=off GOTOOLCHAIN=local
# -trimpath misses assembly that one package includes from another (gnark-crypto), so the module
# directory ends up in the binary. It must be the same path for everyone. The build cache would bring
# back objects compiled with another path, so each pass below starts with an empty one.
export GOMODCACHE=/tmp/trueopen-gomodcache

ACTUAL_GOVERSION="$(go env GOVERSION)"
if [[ "${ACTUAL_GOVERSION}" != "${EXPECTED_GOVERSION}" ]]; then
  echo "ERROR: Go toolchain version mismatch: got ${ACTUAL_GOVERSION}, require ${EXPECTED_GOVERSION} for reproducible binary hash" >&2
  exit 1
fi

if [[ "${ALLOW_DIRTY:-0}" != "1" ]]; then
  DIRTY_STATUS="$(git -C "${REPO_ROOT}" status --porcelain)"
  if [[ -n "${DIRTY_STATUS}" ]]; then
    echo "ERROR: git working tree at ${REPO_ROOT} has uncommitted changes; commit or clean before building (or set ALLOW_DIRTY=1 for local dev)" >&2
    exit 1
  fi
fi

# The path is shared and predictable: check the unpacked modules against go.sum before using them.
(cd "${REPO_ROOT}" && go mod download && go mod verify)

COMMIT_ID="${COMMIT_ID:-$(git -C "${REPO_ROOT}" rev-parse HEAD)}"
LDFLAGS="-s -w -buildid= -X main.version=${VERSION} -X main.commitID=${COMMIT_ID} -X main.buildTime=${FIXED_BUILD_TIME}"
GOFLAGS_ARR=(-trimpath -buildvcs=false -mod=readonly)

mkdir -p "${OUT_DIR}"
VERIFY_TMP="$(mktemp -d)"
trap 'rm -rf "${VERIFY_TMP}"' EXIT

echo "Inputs of the build besides the source: VERSION=${VERSION} COMMIT_ID=${COMMIT_ID} go=${ACTUAL_GOVERSION}"
echo "[1/3] Building deterministic binaries (pass 1) -> ${OUT_DIR}"
(
  cd "${REPO_ROOT}"
  export GOCACHE="${VERIFY_TMP}/gocache1"
  go build "${GOFLAGS_ARR[@]}" -ldflags "${LDFLAGS}" -o "${OUT_DIR}/nexus" ./cmd/nexus
  go build "${GOFLAGS_ARR[@]}" -ldflags "${LDFLAGS}" -o "${OUT_DIR}/nexus-tee-verify" ./cmd/nexus-tee-verify
)

echo "[2/3] Re-building in isolated temp path (pass 2) to verify byte-for-byte reproducibility"
(
  cd "${REPO_ROOT}"
  export GOCACHE="${VERIFY_TMP}/gocache2"
  go build "${GOFLAGS_ARR[@]}" -ldflags "${LDFLAGS}" -o "${VERIFY_TMP}/nexus" ./cmd/nexus
  go build "${GOFLAGS_ARR[@]}" -ldflags "${LDFLAGS}" -o "${VERIFY_TMP}/nexus-tee-verify" ./cmd/nexus-tee-verify
)

cmp -s "${OUT_DIR}/nexus" "${VERIFY_TMP}/nexus" || {
  echo "ERROR: nexus binary is NOT byte-for-byte reproducible across builds!" >&2
  exit 1
}
cmp -s "${OUT_DIR}/nexus-tee-verify" "${VERIFY_TMP}/nexus-tee-verify" || {
  echo "ERROR: nexus-tee-verify binary is NOT byte-for-byte reproducible across builds!" >&2
  exit 1
}

(
  cd "${OUT_DIR}"
  sha256sum nexus nexus-tee-verify > SHA256SUMS
)

echo "[3/3] Reproducible build verified (commit=${COMMIT_ID}, go=${ACTUAL_GOVERSION}, GOAMD64=${GOAMD64}):"
cat "${OUT_DIR}/SHA256SUMS"

# Optional: compute expected SEV-SNP launch MEASUREMENT if sev-snp-measure and OVMF.fd are provided.
if [[ -n "${OVMF_FD:-}" ]] && command -v sev-snp-measure >/dev/null 2>&1; then
  VCPUS="${SNP_VCPUS:-4}"
  VCPU_TYPE="${SNP_VCPU_TYPE:-EPYC-v4}"
  echo "[optional] Computing expected AMD SEV-SNP LAUNCH_DIGEST (vcpus=${VCPUS}, type=${VCPU_TYPE}):"
  EXTRA_ARGS=()
  [[ -n "${KERNEL_IMG:-}" ]] && EXTRA_ARGS+=(--kernel "${KERNEL_IMG}")
  [[ -n "${INITRD_IMG:-}" ]] && EXTRA_ARGS+=(--initrd "${INITRD_IMG}")
  [[ -n "${KERNEL_CMDLINE:-}" ]] && EXTRA_ARGS+=(--append "${KERNEL_CMDLINE}")
  sev-snp-measure --mode snp --vcpus "${VCPUS}" --vcpu-type "${VCPU_TYPE}" --ovmf "${OVMF_FD}" "${EXTRA_ARGS[@]}" \
    | tee "${OUT_DIR}/EXPECTED_MEASUREMENT.txt"
fi
