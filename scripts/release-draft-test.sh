#!/bin/sh
# Test a release before it is published: the container tests that desktop-docker.yml runs
# on a published one, on archives in a local directory. Every test runs even if an earlier
# one failed. Needs Docker and internet (the upgrades start from published releases).
#   RELEASE_DIR=/path/to/assets sh scripts/release-draft-test.sh vX.Y.Z [test...]
# Tests (default: all): desktop-install protect helper-exploits upgrade-from-v0.4.19 upgrade-from-v0.4.21
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
TAG="${1:?usage: RELEASE_DIR=<dir> $0 <tag> [test...]}"
shift
ONLY="$*"
: "${RELEASE_DIR:?set RELEASE_DIR to the directory with the release archives}"
RELEASE_DIR=$(CDPATH= cd -- "$RELEASE_DIR" && pwd)
export RELEASE_DIR
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
tar -xzf "$RELEASE_DIR/denyout-cli_${TAG#v}_linux_amd64.tar.gz" -C "$W" denyout-cli
chmod 755 "$W" "$W/denyout-cli"

failed=""
ran=""
run() { # name command...
  name=$1; shift
  case " ${ONLY:-$name} " in *" $name "*) ;; *) return 0 ;; esac
  ran=1
  echo "######## $name"
  if "$@"; then echo "OK   $name"; else echo "FAIL $name"; failed="$failed $name"; fi
}
run desktop-install sh "$ROOT/scripts/desktop-docker-test.sh" "$TAG"
run protect sh "$ROOT/scripts/desktop-protect-docker-test.sh" "$TAG"
run helper-exploits sh "$ROOT/scripts/release-security-docker-test.sh" "$TAG"
for old in v0.4.19 v0.4.21; do
  run "upgrade-from-$old" env DENYOUT_BIN="$W/denyout-cli" NEW_TAG="$TAG" \
    sh "$ROOT/scripts/protect-upgrade-docker-test.sh" "$old"
done
[ -n "$ran" ] || { echo "no such test: $ONLY" >&2; exit 2; }
[ -z "$failed" ] || { echo "release-draft-test: $TAG FAILED:$failed" >&2; exit 1; }
echo "release-draft-test: $TAG OK"
