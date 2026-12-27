#!/bin/bash
# Double-click to start Network Doctor. It asks for your Mac password (needed for connections and logs).
cd "$(dirname "$0")" || exit 1
xattr -d com.apple.quarantine ./networkdoctor 2>/dev/null   # the program is not signed by Apple
chmod +x ./networkdoctor
echo "Network Doctor is starting. Enter your Mac password if asked. Leave this window open."
sudo ./networkdoctor
