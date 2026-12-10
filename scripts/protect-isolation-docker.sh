#!/bin/sh
# Docker-only end-to-end test of Linux protection (never touches the host network):
# install, the proxy running as its own user, real redirected traffic, what the
# protected user can and cannot change, restart, uninstall. Needs internet.
#   ./scripts/protect-isolation-docker.sh            # test the current tree
#   DENYOUT_BIN=/path/to/denyout-cli ./scripts/...   # test a given static binary
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
BIN="${DENYOUT_BIN:-/tmp/denyout-cli-isolation}"
IMAGE="${IMAGE:-debian:bookworm-slim}"
command -v docker >/dev/null 2>&1 || { echo "docker required" >&2; exit 2; }
if [ -z "${DENYOUT_BIN:-}" ]; then
  (cd "$ROOT" && CGO_ENABLED=0 go build -buildvcs=false -o "$BIN" ./cmd/denyout-cli)
fi
docker run --rm --cap-add NET_ADMIN --cap-add SYS_PTRACE \
  -v "$BIN:/opt/denyout-cli:ro" \
  -v "$ROOT/scripts/docker/protect-isolation.sh:/test.sh:ro" \
  "$IMAGE" bash /test.sh /opt/denyout-cli
