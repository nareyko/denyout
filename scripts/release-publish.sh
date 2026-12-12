#!/bin/sh
# Publish the draft release of a tag, only when it is complete: every archive is
# there, checksums match and the signatures pass the checks install.sh makes. Until
# then "latest" stays on the previous release.
#   sh scripts/release-publish.sh vX.Y.Z             verify, then publish (release.yml)
#   sh scripts/release-publish.sh vX.Y.Z --verify    verify only
# Needs gh (GH_TOKEN with contents: write to see a draft), cosign and sha256sum.
set -eu
TAG="${1:?usage: $0 <tag> [--verify]}"
MODE="${2:-}"
REPO="${GITHUB_REPOSITORY:-nareyko/denyout}"
case "$TAG" in v[0-9]*) ;; *) echo "tag must look like vX.Y.Z: $TAG" >&2; exit 2 ;; esac
case "$TAG" in *[!A-Za-z0-9.-]*) echo "invalid tag: $TAG" >&2; exit 2 ;; esac
VER=${TAG#v}
TAG_RE=$(printf '%s' "$TAG" | sed 's/[.]/\\./g')
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT

gh release download "$TAG" --repo "$REPO" --dir "$DIR"

CLI="denyout-cli_${VER}_linux_amd64.tar.gz denyout-cli_${VER}_linux_arm64.tar.gz
denyout-cli_${VER}_darwin_amd64.tar.gz denyout-cli_${VER}_darwin_arm64.tar.gz
denyout-cli_${VER}_windows_amd64.zip"
GUI="denyout_${TAG}_linux_amd64.tar.gz denyout_${TAG}_darwin_arm64.tar.gz
denyout_${TAG}_windows_amd64.tar.gz"

missing=0
need() { [ -s "$DIR/$1" ] || { echo "missing: $1" >&2; missing=1; }; }
for f in SHA256SUMS SHA256SUMS.sig SHA256SUMS.pem $CLI; do need "$f"; done
for f in $GUI; do
  need "$f"; need "$f.sha256"; need "$f.sig"; need "$f.pem"
done
[ "$missing" = 0 ] || { echo "release $TAG is incomplete; left as it is" >&2; exit 1; }

# signed_by <workflow file> <artifact>: the identity install.sh pins.
signed_by() {
  cosign verify-blob \
    --certificate "$DIR/$2.pem" --signature "$DIR/$2.sig" \
    --certificate-identity-regexp "^https://github.com/${REPO}/\.github/workflows/$1\.yml@refs/tags/${TAG_RE}\$" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "$DIR/$2"
}
signed_by release SHA256SUMS
for f in $CLI; do
  (cd "$DIR" && grep -F "  $f" SHA256SUMS | sha256sum -c -)
done
for f in $GUI; do
  (cd "$DIR" && sha256sum -c "$f.sha256")
  signed_by release-desktop "$f"
done
echo "release $TAG is complete"
[ "$MODE" = --verify ] && exit 0

if [ "$(gh release view "$TAG" --repo "$REPO" --json isPrerelease --jq .isPrerelease)" = true ]; then
  gh release edit "$TAG" --repo "$REPO" --draft=false
else
  gh release edit "$TAG" --repo "$REPO" --draft=false --latest
fi
echo "published $TAG"
