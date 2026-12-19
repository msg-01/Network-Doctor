#!/usr/bin/env bash
# Copies the program's two PowerShell scripts into the PC test kit (the kit must test the same scripts the program runs).
set -euo pipefail
cd "$(dirname "$0")/.."
cp internal/platform/winlib.ps1 internal/platform/windriver.ps1 tools/pc-test-kit/driver/
echo "tools/pc-test-kit/driver is up to date."
