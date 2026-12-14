#!/usr/bin/env bash
# Cross-repo D5 billing check: Cortex's real Worker metadata path and client against Nexus's real
# WorkerMetaHandler. Starts nexus TestCrossRepoHarnessServe, runs cortex
# TestD5CrossRepoWorkerMetaAgainstRealNexus against it, and fails unless both pass.
#
# usage: scripts/d5_xrepo_billing_check.sh <path-to-cortex-checkout>
set -euo pipefail
NEXUS_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORTEX_DIR="$(cd "${1:?usage: $0 <cortex-dir>}" && pwd)"
WORK="$(mktemp -d)"
ADDR="$WORK/addr"
trap 'touch "$ADDR.done"; rm -rf "$WORK"' EXIT

( cd "$NEXUS_DIR" && NEXUS_D5_XREPO_ADDR_FILE="$ADDR" NEXUS_D5_XREPO_CHAIN_ID="${XREPO_CHAIN_ID:-chain-A}" \
    go test -count=1 -race -run '^TestCrossRepoHarnessServe$' -v ./internal/billingcheck/ >"$WORK/nexus.log" 2>&1 ) &
NEXUS_PID=$!

for _ in $(seq 1 1200); do
  [ -s "$ADDR" ] && break
  if ! kill -0 "$NEXUS_PID" 2>/dev/null; then cat "$WORK/nexus.log"; echo "nexus harness exited early"; exit 1; fi
  sleep 0.5
done
[ -s "$ADDR" ] || { cat "$WORK/nexus.log"; echo "nexus harness did not start"; exit 1; }
URL="$(cat "$ADDR")"
echo "nexus harness at $URL"

set +e
( cd "$CORTEX_DIR" && CORTEX_D5_XREPO_NEXUS_URL="$URL" \
    go test -count=1 -race -run '^TestD5CrossRepoWorkerMetaAgainstRealNexus$' -v ./internal/worker/ )
CORTEX_RC=$?
touch "$ADDR.done"
wait "$NEXUS_PID"
NEXUS_RC=$?
set -e
echo "----- nexus harness log -----"
cat "$WORK/nexus.log"
echo "cortex rc=$CORTEX_RC nexus rc=$NEXUS_RC"
[ "$CORTEX_RC" -eq 0 ] && [ "$NEXUS_RC" -eq 0 ]
