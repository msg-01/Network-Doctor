#!/bin/bash
# Double-click to start SMB Doctor. It asks for your Mac password (needed for connections and logs).
cd "$(dirname "$0")" || exit 1
xattr -d com.apple.quarantine ./smbdoctor 2>/dev/null   # the program is not signed by Apple
chmod +x ./smbdoctor
echo "SMB Doctor is starting. Enter your Mac password if asked. Leave this window open."
sudo ./smbdoctor
