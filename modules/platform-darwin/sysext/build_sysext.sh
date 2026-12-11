#!/usr/bin/env bash
set -euo pipefail
# Must be executed on macOS with Xcode Command Line Tools + Apple Developer ID + ES provisioning profile.
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: macOS System Extension must be compiled on Darwin with Xcode SDK." >&2
  exit 1
fi

OUT_DIR="${1:-./build/FSWatchExtension.systemextension}"
mkdir -p "$OUT_DIR/Contents/MacOS"
cp "$(dirname "$0")/Info.plist" "$OUT_DIR/Contents/Info.plist"

clang -Wall -Wextra -O2 -mmacosx-version-min=12.0 -c "$(dirname "$0")/ESBridge.c" -o /tmp/ESBridge.o
swiftc -O -target x86_64-apple-macosx12.0 \
  -import-objc-header "$(dirname "$0")/ESBridge.h" \
  /tmp/ESBridge.o "$(dirname "$0")/FSWatchExtension.swift" \
  -lEndpointSecurity -lbsm -framework Foundation \
  -o "$OUT_DIR/Contents/MacOS/com.fswatchagent.es-extension"

echo "Built $OUT_DIR. Sign with Developer ID + ES provisioning profile and notarize via xcrun notarytool."
