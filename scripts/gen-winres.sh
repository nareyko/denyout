#!/usr/bin/env bash
# Regenerates the Windows icon resources (rsrc_windows_amd64.syso) for the
# desktop GUI and the CLI from assets/brand/denyout.ico. Icon only: no
# manifest (DPI/elevation unchanged) and no version info. Go links a
# *_windows_amd64.syso only into windows/amd64 builds.
set -euo pipefail
cd "$(dirname "$0")/.."
for dir in cmd/denyout cmd/denyout-cli; do
	go run github.com/tc-hib/go-winres@v0.3.3 make \
		--in assets/brand/winres.json --arch amd64 --out "$dir/rsrc"
done
