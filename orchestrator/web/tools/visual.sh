#!/usr/bin/env bash
# G1e visual equivalence: builds the baseline commit and the working tree, then
# compares them in the pinned Playwright image.
# Baseline: the newest main commit this branch already contains (the merge base),
# so the comparison shows only what this branch changes, and commits other people
# push to main afterwards do not enter it. Set BASELINE_REF to compare against
# another commit. On main itself the baseline is HEAD, so the run only proves
# that two builds of it render the same.
# Exit 0 = identical. .visual/ is removed on success, kept on failure.
set -euo pipefail
WEB="$(cd "$(dirname "$0")/.." && pwd)"
ORCH="$(cd "$WEB/.." && pwd)"
REPO="$(git -C "$WEB" rev-parse --show-toplevel)"
REF="${BASELINE_REF:-$(git -C "$REPO" merge-base HEAD origin/main)}"
echo "visual baseline: $REF"
rm -rf "$WEB/.visual"
mkdir -p "$WEB/.visual/base"
git -C "$REPO" archive "$REF" orchestrator/web | tar -x -C "$WEB/.visual/base" --strip-components=2
IMAGE="mcr.microsoft.com/playwright:v1.63.0-noble@sha256:eff16c30e6f3f4af0a03fa4b706120d5e9b0891c344a27d64559aff5900a4a27"
HOST="$ORCH"
if command -v cygpath >/dev/null 2>&1; then HOST="$(cygpath -m "$ORCH")"; fi
MSYS_NO_PATHCONV=1 docker run --rm --ipc=host -v "$HOST:/o" -w /o/web -e PLAYWRIGHT_IMAGE_VERSION=1.63.0 "$IMAGE" \
  sh -c 'npm ci --ignore-scripts --no-audit --no-fund >/dev/null \
    && ln -sfn /o/web/node_modules .visual/base/node_modules \
    && (cd .visual/base && node tools/build.mjs) \
    && node tools/build.mjs \
    && npx playwright test -c tests/visual/playwright.config.mjs \
    && rm -rf .visual'
# .visual/ is removed inside the container: on a Linux host its files are
# owned by the container's root user, which a host-side rm cannot delete.
