#!/usr/bin/env bash
# Print the git commit a waiver file can be traced to, for
# "drawbridge waivers-load --commit": HEAD, if the file is tracked and
# identical to its copy in HEAD. Otherwise print nothing, and say why on
# stderr, so that a load from an edited or untracked file is not credited
# to a commit it is not in.
#
#   drawbridge waivers-load --commit "$(scripts/waiver-commit.sh policy/waivers.json)" policy/waivers.json
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 FILE" >&2
  exit 2
fi
dir=$(dirname "$1") base=$(basename "$1")
if ! git -C "$dir" ls-files --error-unmatch -- "$base" >/dev/null 2>&1; then
  echo "waiver-commit: $1 is not tracked by git; no commit recorded" >&2
  exit 0
fi
if ! git -C "$dir" diff --quiet HEAD -- "$base"; then
  echo "waiver-commit: $1 differs from HEAD; no commit recorded" >&2
  exit 0
fi
git -C "$dir" rev-parse HEAD
