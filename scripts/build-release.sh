#!/usr/bin/env bash
set -euo pipefail

# Build and package ZephyrVox CommunityServer release binaries for Linux and
# Windows on amd64 and arm64, writing archives and SHA256SUMS.txt to OUT_DIR.
#
# Usage:
#   ./scripts/build-release.sh <tag> [out_dir]
# Example:
#   ./scripts/build-release.sh v0.1.0 dist

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 <tag> [out_dir]" >&2
  exit 1
fi

TAG="$1"
OUT_DIR="${2:-dist}"
VERSION="${TAG#v}"

if [[ -z "$VERSION" ]]; then
  echo "Error: invalid release tag '$TAG'" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Embed the exact release version via //go:embed VERSION without leaving the
# working tree dirty after local runs.
TMP_STAGE="$(mktemp -d)"
cp "$ROOT_DIR/VERSION" "${TMP_STAGE}/VERSION.orig"
cleanup() {
  cp "${TMP_STAGE}/VERSION.orig" "$ROOT_DIR/VERSION"
  rm -rf "$TMP_STAGE"
}
trap cleanup EXIT

printf '%s\n' "$VERSION" > "$ROOT_DIR/VERSION"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "windows/amd64"
  "windows/arm64"
)

for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  ARCHIVE_BASE="zephyrd-${TAG}-${GOOS}-${GOARCH}"
  STAGE_DIR="${TMP_STAGE}/${ARCHIVE_BASE}"
  mkdir -p "$STAGE_DIR"

  BIN_NAME="zephyrd"
  if [[ "$GOOS" == "windows" ]]; then
    BIN_NAME="zephyrd.exe"
  fi

  echo "Building ${GOOS}/${GOARCH} (${VERSION})..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
    go build -trimpath -ldflags="-s -w" -o "${STAGE_DIR}/${BIN_NAME}" ./cmd/zephyrd

  for doc in README.md README.zh-CN.md LICENSE; do
    if [[ -f "$doc" ]]; then
      cp "$doc" "$STAGE_DIR/"
    fi
  done

  if [[ "$GOOS" == "windows" ]]; then
    ARCHIVE_PATH="${ROOT_DIR}/${OUT_DIR}/${ARCHIVE_BASE}.zip"
    if command -v zip >/dev/null 2>&1; then
      (cd "$TMP_STAGE" && zip -q -r "$ARCHIVE_PATH" "$ARCHIVE_BASE")
    else
      python3 - "$TMP_STAGE" "$ARCHIVE_BASE" "$ARCHIVE_PATH" <<'PY'
import os, sys, zipfile
root, base, dst = sys.argv[1], sys.argv[2], sys.argv[3]
src = os.path.join(root, base)
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for dirpath, _, filenames in os.walk(src):
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            zf.write(full, os.path.relpath(full, root))
PY
    fi
  else
    ARCHIVE_PATH="${ROOT_DIR}/${OUT_DIR}/${ARCHIVE_BASE}.tar.gz"
    tar -C "$TMP_STAGE" -czf "$ARCHIVE_PATH" "$ARCHIVE_BASE"
  fi
done

echo "Generating SHA256SUMS.txt..."
(
  cd "$OUT_DIR"
  LC_ALL=C sha256sum zephyrd-* > SHA256SUMS.txt
)

echo "Release artifacts written to ${OUT_DIR}:"
ls -lh "$OUT_DIR"
