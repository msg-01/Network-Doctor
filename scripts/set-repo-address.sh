#!/usr/bin/env bash
# Puts your GitHub name and repository name into the README and the issue-form link, once, after you create the repository.
# Usage: bash scripts/set-repo-address.sh your-github-name your-repository-name
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: bash scripts/set-repo-address.sh <github-name> <repository-name>"; exit 1; }
user="$1"; repo="$2"
cd "$(dirname "$0")/.."
for f in README.md .github/ISSUE_TEMPLATE/config.yml; do
  sed -i.bak -e "s#YOUR-USER#${user}#g" -e "s#YOUR-REPO#${repo}#g" "$f" && rm -f "$f.bak"
done
echo "Done. Check with: git diff   Then: git commit -am 'Set the repository address' && git push"
