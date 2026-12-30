#!/usr/bin/env bash
# Product copy gates: docs, desktop UI and notify strings.
# 1. Typography (vendored script, no outside tools). Counts may not go up (scripts/typography-baseline.json).
# 2. lexaudit from PyPI, pinned (pip install lexaudit==0.4.4, or uvx). Fails on unknown words not in scripts/lexaudit-allowlist.yaml.
# 3. prose-hygiene pattern check, only when the private toolkit is present (local runs).
# Refresh the baseline after cleaning text: node scripts/check-typography.mjs --ascii --baseline=scripts/typography-baseline.json --update-baseline <same paths>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

LEXAUDIT_VERSION="${LEXAUDIT_VERSION:-0.4.4}"
PATHS=(docs README.md SECURITY.md CHANGELOG.md internal/desktop internal/notify cmd/denyout/frontend/src cmd/denyout/frontend/index.html)

echo "== typography (vendored, baseline ratchet) =="
node scripts/check-typography.mjs --ascii --baseline=scripts/typography-baseline.json "${PATHS[@]}"

echo "== lexaudit ${LEXAUDIT_VERSION} (docs) =="
if command -v lexaudit >/dev/null 2>&1; then
  LEX=(lexaudit)
elif command -v uvx >/dev/null 2>&1; then
  LEX=(uvx --from "lexaudit==${LEXAUDIT_VERSION}" lexaudit)
else
  echo "Neither lexaudit nor uvx found. Run: pip install lexaudit==${LEXAUDIT_VERSION}" >&2
  exit 1
fi
"${LEX[@]}" audit --path docs --locale en --check --no-html \
  --glossary scripts/lexaudit-allowlist.yaml --no-fetch-dicts

PH="${PROSE_HYGIENE:-$HOME/projects/prose-hygiene/bin/prose-hygiene.mjs}"
if [[ -f "$PH" ]]; then
  echo "== prose-hygiene patterns (docs blockers, local only) =="
  node "$PH" check --fail-on=blocker --ext=.md docs README.md SECURITY.md
else
  echo "prose-hygiene not present, skipping pattern check (typography and lexaudit still ran)."
fi

echo "OK: product copy gates passed"
