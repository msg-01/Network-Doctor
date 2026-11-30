#!/usr/bin/env bash
# Prints the CHANGELOG.md text of one version.   Usage: scripts/release-notes.sh 3.0.2
set -euo pipefail
cd "$(dirname "$0")/.."
v="${1:?usage: release-notes.sh <version>}"
notes="$(awk -v v="$v" '{ sub(/\r$/, "") } $0 == "## " v { found = 1; next } /^## / && found { exit } found { print }' CHANGELOG.md)"
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
  echo "CHANGELOG.md has no text under \"## $v\"" >&2
  exit 1
fi
printf '%s\n' "$notes"
