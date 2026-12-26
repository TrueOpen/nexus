#!/usr/bin/env bash
# Runs the audit storage tests against a real S3 service: SeaweedFS 4.57 on this machine (linux/amd64).
# Without it these tests are skipped. Usage: scripts/test-audit-storage.sh
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$work"; }
trap cleanup EXIT

curl -fsSL --retry 5 -o "$work/weed.tgz" https://github.com/seaweedfs/seaweedfs/releases/download/4.57/linux_amd64.tar.gz
echo "e20d33496bb982551add00186127794731c61933f49d50e3c37ffbc80853cee9  $work/weed.tgz" | sha256sum -c -
tar xzf "$work/weed.tgz" -C "$work" weed

# The identities the tests use. They exist only in this temporary service.
cat > "$work/s3.json" <<'J'
{"identities":[
 {"name":"storage-admin","credentials":[{"accessKey":"AKIA_TRUEOPEN_ADMIN","secretKey":"SECRET_TRUEOPEN_ADMIN_KEY_0123456789"}],"actions":["Admin","Read","Write","List","Tagging","BypassGovernanceRetention"]},
 {"name":"writer","credentials":[{"accessKey":"AKIA_WRITER_NOBYPASS","secretKey":"SECRET_WRITER_NOBYPASS_0123456789"}],"actions":["Read","Write","List"]},
 {"name":"worker","credentials":[{"accessKey":"AKIA_MINER_STAGING","secretKey":"SECRET_MINER_STAGING_KEY_0123456789"}],"actions":["Write:audit-bucket/staging/*"]},
 {"name":"verifier","credentials":[{"accessKey":"AKIA_VERIFIER_READ","secretKey":"SECRET_VERIFIER_READ_KEY_0123456789"}],"actions":["Read:audit-bucket/locked/*"]}]}
J
mkdir "$work/data"
"$work/weed" server -ip=127.0.0.1 -dir="$work/data" -master.volumeSizeLimitMB=64 -volume.max=64 \
  -filer=true -filer.saveToFilerLimit=0 -s3=true -s3.port=8333 -s3.config="$work/s3.json" > "$work/weed.log" 2>&1 &
pid=$!
export C4_SEAWEED_ENDPOINT=http://127.0.0.1:8333
up=
for _ in $(seq 60); do
  kill -0 "$pid" 2>/dev/null || break
  # The first test creates the bucket; it needs the volume server registered as well.
  if grep -q "Start Seaweed S3 API Server" "$work/weed.log" && curl -s -o /dev/null "$C4_SEAWEED_ENDPOINT/"; then up=1; break; fi
  sleep 1
done
[ -n "$up" ] || { tail -20 "$work/weed.log" >&2; echo "SeaweedFS did not start" >&2; exit 1; }
sleep 5
go test -race -count=1 ./internal/s3lock/... ./internal/auditmat/...
