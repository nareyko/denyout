#!/bin/sh
# Upgrade from a published release, with Protect on, to the current tree, then uninstall.
# Throw-away NET_ADMIN container (never touches the host network). Needs internet.
#   sh scripts/protect-upgrade-docker-test.sh [old-tag]        (default v0.4.21)
# The test depends on where the upgrade starts:
#   before v0.4.21  scripts/docker/protect-upgrade.sh         migration to the root helper
#                   (old helper reports degraded, file capability removed, new CA)
#   v0.4.21 and on  scripts/docker/protect-upgrade-helper.sh  helper, policy, CA and allow
#                   list carry over; install.sh installs the current tree as NEW_TAG
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
OLD="${1:-v0.4.21}"
NEW_TAG="${NEW_TAG:-v0.5.0}"
BIN="${DENYOUT_BIN:-/tmp/denyout-cli-upgrade}"
IMAGE="${IMAGE:-ubuntu:24.04}"
case "$OLD" in v[0-9]*) ;; *) echo "old tag must look like vX.Y.Z: $OLD" >&2; exit 2 ;; esac
# Release candidates count as their release (v0.4.21-rc1 has the helper too).
base=${OLD%%-*}
if [ "$(printf '%s\n%s\n' "$base" v0.4.21 | sort -V | head -n1)" = v0.4.21 ]; then
  TEST=protect-upgrade-helper.sh
else
  TEST=protect-upgrade.sh
fi
if [ -z "${DENYOUT_BIN:-}" ]; then
  (cd "$ROOT" && CGO_ENABLED=0 go build -buildvcs=false -o "$BIN" ./cmd/denyout-cli)
fi
for path in server desktop; do
  echo "######## upgrade $OLD -> current tree ($path path, $TEST)"
  docker run --rm --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    -e OLD_TAG="$OLD" -e NEW_TAG="$NEW_TAG" -e UPGRADE_PATH="$path" \
    -v "$ROOT/install.sh:/install.sh:ro" \
    -v "$BIN:/new/denyout-cli:ro" \
    -v "$ROOT/scripts/docker/$TEST:/test.sh:ro" \
    "$IMAGE" bash /test.sh
done
