#!/usr/bin/env bash
set -euo pipefail

# Linux Passkey — remove the per-user install.
#
# By default this keeps your encrypted passkey vault in
# ~/.local/share/linux-passkey so a reinstall finds it again. Pass --purge to
# delete the vault and the master key as well.

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINDIR="${LINUX_PASSKEY_BINDIR:-$SELF_DIR}"
PREFIX="$(cd "$BINDIR/.." && pwd)"
PURGE=0

usage() {
  cat <<'EOF'
Usage: linux-passkey-uninstall [--purge]

  --purge   Also delete stored passkeys and the local encryption key.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

note() { printf '  %s\n' "$*"; }

echo "Stopping the passkeyd user service..."
systemctl --user disable --now passkeyd.service 2>/dev/null || true
rm -f "$HOME/.config/systemd/user/passkeyd.service"
systemctl --user daemon-reload 2>/dev/null || true

echo "Removing the Omarchy bar widget..."
rm -rf "$HOME/.config/omarchy/plugins/local.passkey"

echo "Removing installed program files..."
rm -f \
  "$BINDIR/passkeys" \
  "$BINDIR/passkeyd" \
  "$BINDIR/uhid_authenticator.py" \
  "$BINDIR/linux-passkey-ctl" \
  "$BINDIR/linux-passkey-setup" \
  "$BINDIR/linux-passkey-uninstall"
rm -f "$PREFIX/lib/linux-passkey/uhid_authenticator.py"
rmdir "$PREFIX/lib/linux-passkey" "$PREFIX/lib" 2>/dev/null || true
rm -rf "$PREFIX/share/linux-passkey/udev"
note "The udev rule in /etc/udev/rules.d/99-linux-passkey-uhid.rules and your input-group membership were left in place; remove them manually if you want (sudo rm /etc/udev/rules.d/99-linux-passkey-uhid.rules && sudo gpasswd -d \$USER input)."
rm -f "$PREFIX/share/applications/passkeys.desktop"
rm -f "$PREFIX/share/icons/hicolor/scalable/apps/passkeys.svg"
rm -rf "$PREFIX/share/licenses/passkeys"
rm -rf "$PREFIX/share/linux-passkey/omarchy-shell-plugin"

echo "Removing leftovers from older browser extension installs..."
rm -rf "$HOME/.local/share/linux-passkey/extensions" \
  "$PREFIX/share/linux-passkey/browser-extension"
rm -f "$BINDIR/linux-passkey-native-host" "$PREFIX/share/linux-passkey/native_host.py"
for dir in \
  "$HOME/.config/google-chrome/NativeMessagingHosts" \
  "$HOME/.config/google-chrome-beta/NativeMessagingHosts" \
  "$HOME/.config/google-chrome-unstable/NativeMessagingHosts" \
  "$HOME/.config/chromium/NativeMessagingHosts" \
  "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts" \
  "$HOME/.config/microsoft-edge/NativeMessagingHosts" \
  "$HOME/.config/microsoft-edge-dev/NativeMessagingHosts" \
  "$HOME/.config/vivaldi/NativeMessagingHosts" \
  "$HOME/.mozilla/native-messaging-hosts" \
  "$HOME/.librewolf/native-messaging-hosts"
do
  rm -f "$dir/org.linuxpasskey.host.json"
done
note "Also remove the old Linux Passkey extension from Chrome/Firefox if it is still listed."
rmdir "$PREFIX/share/linux-passkey" 2>/dev/null || true

if [ "$PURGE" -eq 1 ]; then
  echo "Purging the encrypted vault and key..."
  rm -f "$HOME/.local/share/linux-passkey/vault.enc" \
        "$HOME/.local/share/linux-passkey/master.key" \
        "$HOME/.local/share/linux-passkey/credentials.json"
  rm -rf "$HOME/.local/share/linux-passkey"
  if command -v secret-tool >/dev/null 2>&1; then
    secret-tool clear service linux-passkey key master 2>/dev/null || true
  fi
else
  note "Kept $HOME/.local/share/linux-passkey"
  note "Run with --purge to delete stored passkeys and the master key."
fi

echo "Linux Passkey removed."
