#!/usr/bin/env bash
set -euo pipefail

# Linux Passkey — build and install a per-user copy for Arch Linux / Omarchy.
#
# The default prefix is ~/.local, so no root password is needed. Pass
# --prefix /usr to install system-wide (run with sudo).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
BUILD_DIR="${BUILD_DIR:-$ROOT_DIR/build}"
SKIP_BUILD=0

usage() {
  cat <<'EOF'
Usage: bash packages/install-omarchy.sh [options]

Options:
  --prefix DIR    Install prefix (default: ~/.local)
  --skip-build    Use the existing build/ directory
  -h, --help      Show this help

Run without sudo. The installer puts the app, daemon, CLI, native messaging
host, browser extension, and Omarchy widget in your home directory, then
enables the passkeyd user service.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="${2:?--prefix needs a directory}"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '  %s\n' "$*"; }

[ -f "$ROOT_DIR/CMakeLists.txt" ] || die "run this from a Linux Passkey source tree"
command -v python3 >/dev/null 2>&1 || die "python3 is required (sudo pacman -S python)"

if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "Building the Passkeys desktop app..."
  command -v cmake >/dev/null 2>&1 || die "cmake is required (sudo pacman -S base-devel cmake qt6-base qt6-declarative qt6-svg)"
  "$ROOT_DIR/bin/build"
else
  [ -x "$BUILD_DIR/passkeys" ] || die "no build found in $BUILD_DIR; run ./bin/build first"
fi

echo "Installing the desktop app to $PREFIX..."
cmake --install "$BUILD_DIR" --prefix "$PREFIX"

echo "Installing the daemon and CLI..."
install -d -m 0755 "$PREFIX/bin" "$PREFIX/share/linux-passkey" "$PREFIX/lib/linux-passkey"
install -m 0755 "$ROOT_DIR/packages/linux-passkey/passkeyd.py" "$PREFIX/bin/passkeyd"
# Virtual FIDO2 HID authenticator module (loaded by passkeyd at startup).
install -m 0755 "$ROOT_DIR/packages/linux-passkey/uhid_authenticator.py" "$PREFIX/bin/uhid_authenticator.py"
install -m 0644 "$ROOT_DIR/packages/linux-passkey/uhid_authenticator.py" "$PREFIX/lib/linux-passkey/uhid_authenticator.py"
install -d -m 0755 "$PREFIX/share/linux-passkey/udev"
install -m 0644 "$ROOT_DIR/packaging/udev/99-linux-passkey-uhid.rules" \
  "$PREFIX/share/linux-passkey/udev/99-linux-passkey-uhid.rules"
install -d -m 0755 "$PREFIX/share/linux-passkey/modules-load.d"
install -m 0644 "$ROOT_DIR/packaging/modules-load.d/linux-passkey.conf" \
  "$PREFIX/share/linux-passkey/modules-load.d/linux-passkey.conf"
install -m 0755 "$ROOT_DIR/packages/linux-passkey/linux-passkey-ctl" "$PREFIX/bin/linux-passkey-ctl"
install -m 0755 "$ROOT_DIR/packages/linux-passkey/native_host.py" "$PREFIX/bin/linux-passkey-native-host"
install -m 0755 "$ROOT_DIR/packages/linux-passkey-setup" "$PREFIX/bin/linux-passkey-setup"
install -m 0755 "$ROOT_DIR/packages/uninstall-omarchy.sh" "$PREFIX/bin/linux-passkey-uninstall"

echo "Installing support files..."
install -d -m 0755 "$PREFIX/share/linux-passkey/browser-extension"
install -m 0644 "$ROOT_DIR/packages/browser-extension/manifest.json" \
  "$PREFIX/share/linux-passkey/browser-extension/manifest.json"
install -m 0644 "$ROOT_DIR/packages/browser-extension/manifest.firefox.json" \
  "$PREFIX/share/linux-passkey/browser-extension/manifest.firefox.json"
install -m 0644 "$ROOT_DIR/packages/browser-extension/background.js" \
  "$PREFIX/share/linux-passkey/browser-extension/background.js"
install -m 0644 "$ROOT_DIR/packages/browser-extension/content.js" \
  "$PREFIX/share/linux-passkey/browser-extension/content.js"
install -m 0644 "$ROOT_DIR/packages/browser-extension/injected.js" \
  "$PREFIX/share/linux-passkey/browser-extension/injected.js"
install -d -m 0755 "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/i18n"
install -m 0644 "$ROOT_DIR/packages/omarchy-shell-plugin/local.passkey/manifest.json" \
  "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/manifest.json"
install -m 0644 "$ROOT_DIR/packages/omarchy-shell-plugin/local.passkey/BarWidget.qml" \
  "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/BarWidget.qml"
install -m 0644 "$ROOT_DIR/packages/omarchy-shell-plugin/local.passkey/i18n/en.json" \
  "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/i18n/en.json"

echo "Registering per-user integration..."
LINUX_PASSKEY_BINDIR="$PREFIX/bin" LINUX_PASSKEY_SHARE_DIR="$PREFIX/share/linux-passkey" \
  "$PREFIX/bin/linux-passkey-setup"

cat <<EOF

Done. The Passkeys app is in $PREFIX/bin/passkeys.
Native HID: browsers discover Linux Passkey as a virtual security key (log
out and back in once if you were just added to the input group).
Touch ID-style platform passkeys: load the browser extension once in Chrome
or Firefox from ~/.local/share/linux-passkey/extensions/.

Check the service with:
  linux-passkey-ctl status
EOF
