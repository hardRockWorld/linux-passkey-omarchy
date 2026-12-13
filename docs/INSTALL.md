# Installation Guide

This guide covers Arch Linux and Omarchy 4.6+. Linux Passkey installs per-user
by default. Nothing needs root except installing build/runtime packages.

## 1. Install dependencies

Runtime:

```bash
sudo pacman -S --needed \
  qt6-base qt6-declarative qt6-svg \
  python python-cryptography polkit libsecret
```

Build tools (source install only):

```bash
sudo pacman -S --needed base-devel cmake
```

A polkit authentication agent is required for approval prompts:

- **Omarchy** ships `omarchy.polkit`; nothing extra is needed.
- **Plain Arch with GNOME**: `polkit-gnome`
- **Plain Arch with KDE**: `polkit-kde-agent`
- **Plain Arch with a standalone compositor**: `lxpolkit`, `polkit-gnome`, or
  your desktop's agent. The agent must be running in the graphical session.

## 2. Choose an install method

### A. Release bundle

Download `linux-passkey-omarchy-<version>.tar.gz` from
[Releases](https://github.com/hardRockWorld/linux-passkey-omarchy/releases).

```bash
tar -xzf linux-passkey-omarchy-0.3.0.tar.gz
cd linux-passkey-omarchy-0.3.0
bash packages/install-omarchy.sh
```

The installer:

1. Builds the Qt app with CMake.
2. Installs the app, `.desktop` entry, and icon under `~/.local`.
3. Installs `passkeyd`, `linux-passkey-ctl`, and the virtual HID
   authenticator module.
4. Installs the `uhid` udev rule and adds your user to the `input` group
   (one admin prompt; log out/in once afterwards).
5. Installs the `local.passkey` Omarchy bar widget when `omarchy` is available.
6. Enables the `passkeyd` systemd user service.

Useful options:

```bash
bash packages/install-omarchy.sh --help
bash packages/install-omarchy.sh --prefix /usr          # system-wide, use sudo
bash packages/install-omarchy.sh --skip-build           # reuse build/
```

`--prefix /usr` requires root and bypasses the per-user defaults. Most users
should keep the default `~/.local`.

### B. Arch package

The repository ships a `PKGBUILD`. It builds from the release tag on GitHub.

```bash
git clone https://github.com/hardRockWorld/linux-passkey-omarchy.git
cd linux-passkey-omarchy/packaging/arch
makepkg -si
```

After the package is installed, run the per-user setup:

```bash
linux-passkey-setup
```

The package installs under `/usr`. `linux-passkey-setup` writes the browser
manifests and Omarchy widget into your home, enables the user service, and
(one admin prompt) installs the `uhid` udev rule plus `input` group
membership for the virtual HID authenticator. Log out and back in (or reboot)
once afterwards so your session and browsers pick up the group.

### C. Manual source install

```bash
git clone https://github.com/hardRockWorld/linux-passkey-omarchy.git
cd linux-passkey-omarchy

./bin/build
./bin/test
cmake --install build --prefix ~/.local
```

Then install the service, CLI, and widget with:

```bash
bash packages/install-omarchy.sh --skip-build
```

## 3. Verify the install

```bash
command -v passkeys
command -v passkeyd
command -v linux-passkey-ctl
linux-passkey-ctl status
linux-passkey-ctl ping   # uhidAvailable/hidActive report the virtual HID device
systemctl --user status passkeyd.service
```

Expected status:

```json
{
  "ok": true,
  "serviceRunning": true,
  "passkeyCount": 0,
  "requireVerificationAlways": true,
  "recent": []
}
```

If the service is not running:

```bash
systemctl --user daemon-reload
systemctl --user enable --now passkeyd.service
journalctl --user -u passkeyd.service -n 50 --no-pager
```

## 4. Browser passkey prompts (no extension needed)

Browsers discover Linux Passkey natively through the virtual HID device —
there is nothing to load in Chrome or Firefox. Just make sure the device is
active (`linux-passkey-ctl ping` should show `hidActive: true`). If you
upgraded from 0.2.x, remove the old Linux Passkey extension from your
browser; it is no longer used. See [BROWSER-EXTENSION.md](BROWSER-EXTENSION.md).

## 5. Omarchy bar widget

When `omarchy` is on `PATH`, the setup script installs the widget and adds it to
the right side of the bar. To check or add it manually:

```bash
omarchy plugin list
omarchy plugin validate ~/.config/omarchy/plugins/local.passkey
omarchy bar put local.passkey --section right
```

If you are not on Omarchy, the widget is skipped; the app and service still
work.

## 6. First run

```bash
passkeys
```

- The status pill shows whether `passkeyd` is running.
- `V` toggles the “require verification every time” policy.
- The New Passkey form creates a local inspection entry. It is not a
  browser-usable credential in this preview.
- Browser credential creation and sign-in go through the virtual HID
  device in the browser's native prompts. Setup installs a udev rule and
  adds you to the `input` group for it — log out and back in (or reboot)
  once so browsers pick up the group.

## Updating

### Release bundle / source

```bash
git pull
bash packages/install-omarchy.sh
```

The installer rebuilds and replaces the installed files. Your encrypted vault in
`~/.local/share/linux-passkey` is left alone.

### Arch package

```bash
cd packaging/arch
makepkg -si
linux-passkey-setup
```

## Uninstalling

### Source install

```bash
linux-passkey-uninstall           # keeps the encrypted vault
linux-passkey-uninstall --purge   # deletes stored passkeys and the key
```

### Arch package

```bash
sudo pacman -Rns linux-passkey-omarchy
rm -rf ~/.local/share/linux-passkey   # optional
```

You may also remove the Omarchy widget manually:

```bash
rm -rf ~/.config/omarchy/plugins/local.passkey
```

## Troubleshooting

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md). The most common issues are a
missing polkit agent and the virtual HID device not being active yet (udev
rule / `input` group / a login session started after joining the group).
