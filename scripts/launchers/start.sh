#!/bin/bash
# Starts Network Doctor (needs root for connections, logs and the firewall).
cd "$(dirname "$0")" || exit 1
chmod +x ./networkdoctor
exec sudo ./networkdoctor "$@"
