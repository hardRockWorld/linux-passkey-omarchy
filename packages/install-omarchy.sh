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

Run without sudo. The installer puts the app, daemon, CLI and Omarchy widget
in your home directory, then enables the passkeyd user service. Browsers
discover Linux Passkey natively through its virtual HID device; no browser
extension is needed.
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
install -m 0755 "$ROOT_DIR/packages/linux-passkey-setup" "$PREFIX/bin/linux-passkey-setup"
install -m 0755 "$ROOT_DIR/packages/uninstall-omarchy.sh" "$PREFIX/bin/linux-passkey-uninstall"

echo "Installing support files..."
install -d -m 0755 "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/i18n"
install -m 0644 "$ROOT_DIR/packages/omarchy-shell-plugin/local.passkey/manifest.json" \
  "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/manifest.json"
install -m 0644 "$ROOT_DIR/packages/omarchy-shell-plugin/local.passkey/BarWidget.qml" \
  "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/BarWidget.qml"
install -m 0644 "$ROOT_DIR/packages/omarchy-shell-plugin/local.passkey/i18n/en.json" \
  "$PREFIX/share/linux-passkey/omarchy-shell-plugin/local.passkey/i18n/en.json"

# Clean up leftovers from the 0.2.x browser extension (removed in 0.3.0).
if [ -e "$PREFIX/share/linux-passkey/browser-extension" ] \
  || [ -e "$HOME/.local/share/linux-passkey/extensions" ] \
  || [ -e "$PREFIX/bin/linux-passkey-native-host" ]; then
  echo "Removing legacy browser extension files from 0.2.x..."
  rm -rf "$PREFIX/share/linux-passkey/browser-extension" \
    "$HOME/.local/share/linux-passkey/extensions"
  rm -f "$PREFIX/bin/linux-passkey-native-host" \
    "$PREFIX/share/linux-passkey/native_host.py"
fi

echo "Registering per-user integration..."
LINUX_PASSKEY_BINDIR="$PREFIX/bin" LINUX_PASSKEY_SHARE_DIR="$PREFIX/share/linux-passkey" \
  "$PREFIX/bin/linux-passkey-setup"

cat <<EOF

Done. The Passkeys app is in $PREFIX/bin/passkeys.
No browser extension is needed: browsers discover Linux Passkey natively as
a virtual security key (virtual FIDO2 HID device). Setup installs a udev
rule and adds your user to the input group for that; log out and back in (or
reboot) once so the group membership applies to your desktop session and
browsers. If you installed Linux Passkey 0.2.x, remove the old browser
extension from Chrome/Firefox — it is no longer used.

Check the service with:
  linux-passkey-ctl status
EOF
