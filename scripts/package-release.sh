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

echo "Copying the native app binary..."
cp "$BUILD_DIR/passkeys" "$OUT_DIR/passkeys-$VERSION-x86_64"
strip --strip-unneeded "$OUT_DIR/passkeys-$VERSION-x86_64" 2>/dev/null || true

echo "Writing checksums..."
(cd "$OUT_DIR" && sha256sum ./* > SHA256SUMS)

echo
echo "Release assets in $OUT_DIR:"
(cd "$OUT_DIR" && ls -lh)
