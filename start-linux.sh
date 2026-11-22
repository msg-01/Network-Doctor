#!/bin/bash
# Starts SMB Doctor on Linux (needs root for connections, logs and the firewall).
cd "$(dirname "$0")" || exit 1
case "$(uname -m)" in aarch64|arm64) B=bin/smbdoctor-linux-arm64;; *) B=bin/smbdoctor-linux-amd64;; esac
chmod +x "$B"
exec sudo "$B" "$@"
