#!/usr/bin/env bash
# Builds every download into dist/.   Usage: scripts/build.sh [version]     (needs Go 1.22+ and zip)
set -euo pipefail
VERSION="${1:-dev}"
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist/tmp
L=scripts/launchers
build() { CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -trimpath -ldflags "-s -w $4" -o "$3" ./cmd/smbdoctor; }

for arch in amd64 arm64; do                                   # Windows: no console window, asks for admin itself
  d=dist/tmp/windows-$arch; mkdir -p "$d"
  build windows "$arch" "$d/SMB-Doctor.exe" "-H=windowsgui"; cp $L/README-windows.txt "$d/README.txt"
  (cd "$d" && zip -qr "../../SMB-Doctor-$VERSION-windows-$arch.zip" .)
done
for pair in arm64:apple-silicon amd64:intel; do               # macOS
  arch=${pair%%:*}; name=${pair##*:}; d=dist/tmp/macos-$name; mkdir -p "$d"
  build darwin "$arch" "$d/smbdoctor" ""; cp "$L/Start SMB Doctor.command" "$d/"; cp $L/README-macos.txt "$d/README.txt"
  chmod +x "$d/smbdoctor" "$d/Start SMB Doctor.command"
  (cd "$d" && zip -qr "../../SMB-Doctor-$VERSION-macos-$name.zip" .)
done
for arch in amd64 arm64; do                                   # Linux / Raspberry Pi
  d=dist/tmp/linux-$arch; mkdir -p "$d"
  build linux "$arch" "$d/smbdoctor" ""; cp $L/start.sh "$d/"; cp $L/README-linux.txt "$d/README.txt"
  chmod +x "$d/smbdoctor" "$d/start.sh"
  tar -C "$d" -czf "dist/SMB-Doctor-$VERSION-linux-$arch.tar.gz" .
done
rm -rf dist/tmp
(cd dist && sha256sum * > SHA256SUMS.txt)
ls -lh dist
