#!/bin/sh
# Upgrade from a published release, with Protect on, to the current tree, then uninstall.
# Throw-away NET_ADMIN container (never touches the host network). Needs internet.
#   sh scripts/protect-upgrade-docker-test.sh [old-tag]        (default v0.4.19)
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
OLD="${1:-v0.4.19}"
BIN="${DENYOUT_BIN:-/tmp/denyout-cli-upgrade}"
IMAGE="${IMAGE:-ubuntu:24.04}"
if [ -z "${DENYOUT_BIN:-}" ]; then
  (cd "$ROOT" && CGO_ENABLED=0 go build -buildvcs=false -o "$BIN" ./cmd/denyout-cli)
fi
for path in server desktop; do
  echo "######## upgrade $OLD -> current tree ($path path)"
  docker run --rm --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    -e OLD_TAG="$OLD" -e UPGRADE_PATH="$path" \
    -v "$ROOT/install.sh:/install.sh:ro" \
    -v "$BIN:/new/denyout-cli:ro" \
    -v "$ROOT/scripts/docker/protect-upgrade.sh:/test.sh:ro" \
    "$IMAGE" bash /test.sh
done
