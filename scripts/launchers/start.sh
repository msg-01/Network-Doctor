#!/bin/bash
# Starts SMB Doctor (needs root for connections, logs and the firewall).
cd "$(dirname "$0")" || exit 1
chmod +x ./smbdoctor
exec sudo ./smbdoctor "$@"
