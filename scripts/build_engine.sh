#!/bin/bash
# Build the UnfairPlay-based recovery engine as a static c-archive for Swift.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO_BIN="${GO_BIN:-go}"
DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

if [ "$(uname -m)" != "arm64" ]; then
  echo "error: FairPlay c-archive is currently built for Apple silicon (arm64) only." >&2
  exit 1
fi

if ! command -v "$GO_BIN" >/dev/null 2>&1; then
  echo "error: Go 1.25+ is required to rebuild the FairPlay engine." >&2
  echo "       You can keep using the prebuilt Vendor/libunfairplay.a without rebuilding." >&2
  exit 1
fi

cd "$ROOT/engine"
export CGO_ENABLED=1
export GOTOOLCHAIN=local
export MACOSX_DEPLOYMENT_TARGET="$DEPLOYMENT_TARGET"
export CGO_CFLAGS="-mmacosx-version-min=${DEPLOYMENT_TARGET} ${CGO_CFLAGS:-}"
export CGO_LDFLAGS="-mmacosx-version-min=${DEPLOYMENT_TARGET} ${CGO_LDFLAGS:-}"

mkdir -p "$ROOT/Vendor" "$ROOT/Sources/CUnfairPlay/include"
"$GO_BIN" build -mod=vendor -buildmode=c-archive -trimpath -o "$ROOT/Vendor/libunfairplay.a" .
cp "$ROOT/Vendor/libunfairplay.h" "$ROOT/Sources/CUnfairPlay/include/unfairplay_bridge.h"
rm -f "$ROOT/Vendor/libunfairplay.h"

echo "Built $ROOT/Vendor/libunfairplay.a ($(du -h "$ROOT/Vendor/libunfairplay.a" | cut -f1))"
