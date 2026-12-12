#!/bin/sh
# Update an outdated Linux protection service (helper revision 0, as left by an upgrade
# from v0.4.21) to the current tree, through the app's Update action and through the
# command `hostctl caps` prints. Throw-away NET_ADMIN container; needs internet.
#   sh scripts/protect-helper-update-docker-test.sh [old-tag]        (default v0.4.21)
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
OLD="${1:-v0.4.21}"
NEW_TAG="${NEW_TAG:-v0.5.1}"
BIN="${DENYOUT_BIN:-/tmp/denyout-cli-helper-update}"
UPD="${DENYOUT_UPDATE_TEST:-/tmp/denyout-helper-update.test}"
IMAGE="${IMAGE:-ubuntu:24.04}"
case "$OLD" in v[0-9]*) ;; *) echo "old tag must look like vX.Y.Z: $OLD" >&2; exit 2 ;; esac
if [ -z "${DENYOUT_BIN:-}" ]; then
  (cd "$ROOT" && CGO_ENABLED=0 go build -buildvcs=false -o "$BIN" ./cmd/denyout-cli)
fi
if [ -z "${DENYOUT_UPDATE_TEST:-}" ]; then
  # The desktop's Update action (hostguard.UpdateHelper) without the window.
  (cd "$ROOT" && CGO_ENABLED=0 go test -c -tags e2e -o "$UPD" ./internal/hostguard)
fi
for path in ${PATHS:-desktop server}; do
  echo "######## helper update after $OLD -> current tree ($path)"
  docker run --rm --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    -e OLD_TAG="$OLD" -e NEW_TAG="$NEW_TAG" -e UPGRADE_PATH="$path" \
    -v "$ROOT/install.sh:/install.sh:ro" \
    -v "$BIN:/new/denyout-cli:ro" \
    -v "$UPD:/work/update.test:ro" \
    -v "$ROOT/scripts/docker/protect-helper-update.sh:/test.sh:ro" \
    "$IMAGE" bash /test.sh
done
