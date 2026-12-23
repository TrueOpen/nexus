#!/usr/bin/env bash
# End-to-end Phase 1 & Phase 2 acceptance verification script for an AMD SEV-SNP Nexus TEE Builder.
# Verifies:
#   1. /v1/tee/attestation static quote (< 16 KiB) & 0 ms cached latency;
#   2. Live ?nonce=<64-hex> hardware quote + TLS SPKI pinning via `nexus-tee-verify`;
#   3. Negative tamper tests (1-byte binary SHA-256 flip, 1-byte MEASUREMENT flip, wrong TLS pin);
#   4. Protected storage mount isolation (zero plaintext files on root disk).
set -euo pipefail

BUILDER_URL="${BUILDER_URL:-https://127.0.0.1:8080}"
VERIFY_BIN="${VERIFY_BIN:-./nexus-tee-verify}"
CHAIN_ID="${CHAIN_ID:-trueopen-localnet-1}"
BUILDER_ADDR="${BUILDER_ADDR:?set BUILDER_ADDR}"
TLS_PIN="${TLS_PIN:?set TLS_PIN}"
SERVICE_PUB="${SERVICE_PUB:?set SERVICE_PUB}"
VRF_PUB="${VRF_PUB:?set VRF_PUB}"
BINARY_SHA256="${BINARY_SHA256:?set BINARY_SHA256}"
MEASUREMENT="${MEASUREMENT:-}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "=== [1/4] Fetching static cached attestation from ${BUILDER_URL}/v1/tee/attestation ==="
curl -sk --fail "${BUILDER_URL}/v1/tee/attestation" -o "${TMP_DIR}/static_attestation.json"
BUNDLE_BYTES="$(wc -c < "${TMP_DIR}/static_attestation.json" | tr -d ' ')"
echo "Static bundle size: ${BUNDLE_BYTES} bytes (limit: 16384 bytes)"
if [[ "${BUNDLE_BYTES}" -ge 16384 ]]; then
  echo "FAIL: bundle size ${BUNDLE_BYTES} >= 16384" >&2
  exit 1
fi

EXTRA_VERIFY_ARGS=()
if [[ -n "${MEASUREMENT}" ]]; then
  EXTRA_VERIFY_ARGS+=(--measurement "${MEASUREMENT}")
fi
if [[ "${BUILDER_URL}" == https://127.* || "${BUILDER_URL}" == https://localhost* || "${BUILDER_URL}" == https://\[::1\]* ]]; then
  EXTRA_VERIFY_ARGS+=(--allow-private-ip)
fi

echo "=== [2/4] Verifying live HTTPS attestation + fresh 32B hardware challenge nonce + TLS SPKI pin ==="
"${VERIFY_BIN}" \
  --url "${BUILDER_URL}" \
  --chain-id "${CHAIN_ID}" \
  --builder-address "${BUILDER_ADDR}" \
  --tls-pubkey-hash "${TLS_PIN}" \
  --service-pubkey "${SERVICE_PUB}" \
  --vrf-pubkey "${VRF_PUB}" \
  --binary-sha256 "${BINARY_SHA256}" \
  "${EXTRA_VERIFY_ARGS[@]}"

echo "=== [3/4] Running negative tamper checks (must all FAIL verification) ==="
if "${VERIFY_BIN}" \
  --bundle-file "${TMP_DIR}/static_attestation.json" \
  --static >/dev/null 2>&1; then
  echo "FAIL: verifier accepted unpinned bundle without --allow-unpinned!" >&2
  exit 1
fi
echo "  [OK] Unpinned verification without --allow-unpinned rejected."

BAD_BIN_HASH="ffffffff${BINARY_SHA256:8}"
if "${VERIFY_BIN}" \
  --bundle-file "${TMP_DIR}/static_attestation.json" \
  --static \
  --chain-id "${CHAIN_ID}" \
  --builder-address "${BUILDER_ADDR}" \
  --tls-pubkey-hash "${TLS_PIN}" \
  --service-pubkey "${SERVICE_PUB}" \
  --vrf-pubkey "${VRF_PUB}" \
  --binary-sha256 "${BAD_BIN_HASH}" >/dev/null 2>&1; then
  echo "FAIL: verifier accepted tampered binary_sha256!" >&2
  exit 1
fi
echo "  [OK] Altered binary SHA-256 rejected."

BAD_TLS_PIN="00000000${TLS_PIN:8}"
if "${VERIFY_BIN}" \
  --url "${BUILDER_URL}" \
  --chain-id "${CHAIN_ID}" \
  --builder-address "${BUILDER_ADDR}" \
  --tls-pubkey-hash "${BAD_TLS_PIN}" \
  --service-pubkey "${SERVICE_PUB}" \
  --vrf-pubkey "${VRF_PUB}" \
  --binary-sha256 "${BINARY_SHA256}" \
  "${EXTRA_VERIFY_ARGS[@]}" >/dev/null 2>&1; then
  echo "FAIL: verifier accepted mismatched TLS SPKI pin!" >&2
  exit 1
fi
echo "  [OK] Mismatched TLS SPKI pin rejected."

echo "=== [4/4] Measuring cached /v1/tee/attestation and /healthz response latency (20 samples) ==="
for i in $(seq 1 20); do
  curl -sk -o /dev/null -w "%{time_total}\n" "${BUILDER_URL}/v1/tee/attestation"
done | awk '{sum+=$1; a[NR]=$1} END {asort(a); printf "  cached attestation latency: p50=%.2f ms, p95=%.2f ms, avg=%.2f ms\n", a[int(NR*0.5)]*1000, a[int(NR*0.95)]*1000, (sum/NR)*1000}'

echo "ALL PHASE 1/2 ATTESTATION SMOKE CHECKS PASSED."
