#!/usr/bin/env bash
set -euo pipefail

# Build the downloadable release assets into dist/release/.
#
#   ./scripts/package-release.sh [version]
#
# The version defaults to pkgver in packaging/arch/PKGBUILD. Run this from a
# clean, committed tree: the source archive is produced with `git archive`, so
# it contains exactly the files users get from the repository.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-$(sed -n 's/^pkgver=//p' "$ROOT_DIR/packaging/arch/PKGBUILD" | head -n1)}"
[ -n "$VERSION" ] || { echo "error: could not determine version" >&2; exit 1; }

OUT_DIR="$ROOT_DIR/dist/release"
BUILD_DIR="$ROOT_DIR/build"
PKG_NAME="linux-passkey-omarchy-$VERSION"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v cmake >/dev/null 2>&1 || die "cmake is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

echo "Building the Passkeys desktop app..."
"$ROOT_DIR/bin/build"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

echo "Creating the source archive..."
if git -C "$ROOT_DIR" rev-parse --git-dir >/dev/null 2>&1 \
   && git -C "$ROOT_DIR" rev-parse HEAD >/dev/null 2>&1; then
  git -C "$ROOT_DIR" archive \
    --format=tar.gz \
    --prefix="$PKG_NAME/" \
    --output="$OUT_DIR/$PKG_NAME.tar.gz" \
    HEAD
else
  tar -czf "$OUT_DIR/$PKG_NAME.tar.gz" \
    --transform "s,^\.,$PKG_NAME," \
    --exclude='./build' --exclude='./dist' --exclude='./.git' \
    -C "$ROOT_DIR" .
fi

echo "Creating the browser extension packages..."
EXT_SRC="$ROOT_DIR/packages/browser-extension"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

for browser in chrome firefox; do
  mkdir -p "$STAGE/$browser"
  for file in background.js content.js injected.js; do
    cp "$EXT_SRC/$file" "$STAGE/$browser/$file"
  done
done

cp "$EXT_SRC/manifest.firefox.json" "$STAGE/firefox/manifest.json"
python3 - "$EXT_SRC/manifest.json" "$STAGE/chrome/manifest.json" <<'PY'
import json
import sys

source, destination = sys.argv[1], sys.argv[2]
with open(source, encoding="utf-8") as handle:
    manifest = json.load(handle)
# The `key` is only needed to keep a stable ID for an unpacked extension. The
# store assigns its own ID, so the upload package must not carry it.
manifest.pop("key", None)
with open(destination, "w", encoding="utf-8") as handle:
    json.dump(manifest, handle, indent=2)
    handle.write("\n")
PY

(cd "$STAGE/chrome" && python3 -m zipfile -c "$OUT_DIR/linux-passkey-chrome-$VERSION.zip" \
  manifest.json background.js content.js injected.js)
(cd "$STAGE/firefox" && python3 -m zipfile -c "$OUT_DIR/linux-passkey-firefox-$VERSION.zip" \
  manifest.json background.js content.js injected.js)

echo "Copying the native app binary..."
cp "$BUILD_DIR/passkeys" "$OUT_DIR/passkeys-$VERSION-x86_64"
strip --strip-unneeded "$OUT_DIR/passkeys-$VERSION-x86_64" 2>/dev/null || true

echo "Writing checksums..."
(cd "$OUT_DIR" && sha256sum ./* > SHA256SUMS)

echo
echo "Release assets in $OUT_DIR:"
(cd "$OUT_DIR" && ls -lh)
