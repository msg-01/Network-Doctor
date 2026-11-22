#!/bin/bash
# Double-click to start SMB Doctor on macOS (it asks for your password: needed for connections and logs).
cd "$(dirname "$0")" || exit 1
if [ "$(uname -m)" = "arm64" ]; then B=bin/smbdoctor-macos-arm64; else B=bin/smbdoctor-macos-amd64; fi
xattr -d com.apple.quarantine "$B" 2>/dev/null   # the program is not signed by Apple
chmod +x "$B"
sudo "$B"
