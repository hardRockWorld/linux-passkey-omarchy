# Linux Passkey

**A Windows Hello-style passkey manager and approval service for Arch Linux and Omarchy.**

Linux Passkey is a native Qt 6 / Qt Quick desktop application, a small per-user
daemon, and an Omarchy Shell bar widget that together give
Arch Linux a passkey workflow with system-password or fingerprint approval. No
phone, no hardware key, and no cloud account.

[![Build & Test](https://github.com/hardRockWorld/linux-passkey-omarchy/actions/workflows/build-test.yml/badge.svg)](https://github.com/hardRockWorld/linux-passkey-omarchy/actions/workflows/build-test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Website](https://img.shields.io/badge/Website-passkey--omarchy.netlify.app-9ECE6A?logo=netlify&logoColor=white)](https://passkey-omarchy.netlify.app/)
[![Arch Linux](https://img.shields.io/badge/Arch_Linux-1793D1?logo=arch-linux&logoColor=white)](https://archlinux.org)
[![Omarchy](https://img.shields.io/badge/Omarchy-4.6%2B-9ECE6A)](https://omarchy.org)

<p align="center">
  <img src="docs/screenshots/app.png" alt="The Passkeys manager on Omarchy" width="900">
</p>

Visit the **[project website](https://passkey-omarchy.netlify.app/)** for the
download page, screenshots, install steps, and the current status.

> [!WARNING]
> **Developer preview — not a production authenticator.**
> As of 0.3.1 the daemon produces real ES256/EdDSA WebAuthn attestations and
> assertion signatures over both a virtual FIDO2 HID device (`uhid`) and an
> upgraded Touch ID-style browser extension bridge.
> The approvals, encrypted vault, and Omarchy bar widget are implemented and
> covered by tests.
>
> **Two complementary browser paths:**
> - **Virtual FIDO2 HID device (`uhid`):** Chrome and Firefox discover
>   `passkeyd` natively like a hardware security key (`CTAP_SELECTION` `0x0B`
>   fixed in 0.3.1 for Firefox) and prompt for your fingerprint via polkit.
> - **Browser extension bridge:** Restored and upgraded in 0.3.1 so
>   `isUserVerifyingPlatformAuthenticatorAvailable()` returns `true` and
>   `authenticatorAttachment: "platform"` / default passkey prompts trigger
>   your ThinkPad fingerprint reader directly like macOS Touch ID.
>
> See [docs/BROWSER-EXTENSION.md](docs/BROWSER-EXTENSION.md).
>
> **Do not use Linux Passkey for accounts you depend on.** For production
> passkeys today, use a hardware security key or your phone. Contributions
> toward a virtual CTAP2 authenticator are welcome — see
> [docs/BROWSER-EXTENSION.md](docs/BROWSER-EXTENSION.md) and
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Why this exists

Windows Hello and Touch ID make the computer itself a passkey authenticator.
Linux browsers do not have an equivalent built in. Linux Passkey fills that gap
with small, auditable pieces: a native manager, a local service, a desktop
approval prompt, and a virtual HID device that browsers discover natively.

Everything runs locally. There is no account, no telemetry, and no network
traffic from the service.

## Components

| Component | What it does |
|---|---|
| `passkeys` | Native Qt 6 / Qt Quick manager: search, inspect, filter, delete, and configure stored passkeys. Follows the live Omarchy theme and language. |
| `passkeyd` | Per-user Python service. Stores credentials in an AES-256-GCM encrypted vault and asks for approval through polkit. |
| `linux-passkey-ctl` | CLI for status, listing, approving, denying, deleting, and resetting. Used by the bar widget and useful for scripting. |
| `local.passkey` | Omarchy Shell bar widget: service status, quick controls, recent activity, and approval prompts with an account chooser. |
| Virtual HID authenticator | `uhid`-based FIDO2/U2F device browsers find in their native passkey prompts. No browser extension needed. |

## Project status

| Area | Status |
|---|---|
| Manager app, theming, i18n | Working and tested |
| `passkeyd` service, encrypted vault, polkit approval | Working and tested |
| Omarchy bar widget | Working; installed automatically when Omarchy is detected |
| Installer, uninstaller, release packaging | Working |
| Virtual HID authenticator (CTAP2 + U2F) | Native Chrome/Firefox security-key prompts via `uhid` (incl. `CTAP_SELECTION` `0x0B`); no CTAP2 PIN or credential management |
| Platform-authenticator extension bridge | Restored in 0.3.1 for `isUserVerifyingPlatformAuthenticatorAvailable()` and `authenticatorAttachment: "platform"` Touch ID-style prompts |
| CTAP 2.1 / WebAuthn attestation and assertion | WebAuthn create/get implemented over both transports |
| TPM / hardware-backed keys | Not implemented; keys are software-protected |

## Requirements

**Arch Linux or Omarchy 4.6+** (x86_64).

Runtime packages:

```bash
sudo pacman -S --needed \
  qt6-base qt6-declarative qt6-svg \
  python python-cryptography polkit libsecret
```

Build packages:

```bash
sudo pacman -S --needed base-devel cmake
```

Additional notes:

- A **polkit authentication agent** is required for approval prompts. Omarchy
  ships one (`omarchy.polkit`). On plain Arch, install one for your desktop
  (`polkit-gnome`, `lxpolkit`, `polkit-kde-agent`, etc.).
- The Omarchy bar widget requires Omarchy with Quickshell. On plain Arch the
  manager and service still work; skip the widget.
- Fingerprint approval works when your polkit agent supports the fingerprint
  reader (Omarchy does).

## Installation

### Option A — release bundle (recommended)

Download the latest source bundle from
[Releases](https://github.com/hardRockWorld/linux-passkey-omarchy/releases),
then:

```bash
tar -xzf linux-passkey-omarchy-0.3.1.tar.gz
cd linux-passkey-omarchy-0.3.1

sudo pacman -S --needed \
  base-devel cmake qt6-base qt6-declarative qt6-svg \
  python python-cryptography polkit libsecret

bash packages/install-omarchy.sh
```

The installer builds the app, installs everything under `~/.local`, installs
the Omarchy widget when Omarchy is present, and enables the `passkeyd` user
service. It does not need root (one admin prompt for the HID device
permissions; log out/in once afterwards).

Check that the service is running:

```bash
linux-passkey-ctl status
systemctl --user status passkeyd.service
```

### Option B — Arch package

The repository includes a `PKGBUILD`:

```bash
git clone https://github.com/hardRockWorld/linux-passkey-omarchy.git
cd linux-passkey-omarchy/packaging/arch
makepkg -si

linux-passkey-setup
```

`linux-passkey-setup` performs the per-user parts that a package cannot do:
the Omarchy widget, the `passkeyd` user service, and the one-time admin
prompt that installs the
`uhid` udev rule and adds your user to the `input` group for the virtual HID
authenticator (log out/in once afterwards so browsers pick up the group).

### Option C — build from source

```bash
git clone https://github.com/hardRockWorld/linux-passkey-omarchy.git
cd linux-passkey-omarchy

./bin/build
./bin/test
bash packages/install-omarchy.sh --skip-build
```

`./bin/build` configures CMake in `build/` and compiles the app. `./bin/test`
runs the Qt test suite offscreen.

### Install locations

| Path | Contents |
|---|---|
| `~/.local/bin/passkeys` | Desktop app |
| `~/.local/bin/passkeyd` | Authenticator service |
| `~/.local/bin/linux-passkey-ctl` | CLI |
| `~/.local/share/linux-passkey/` | Vault and master key |
| `~/.local/share/applications/passkeys.desktop` | Launcher entry |
| `~/.config/systemd/user/passkeyd.service` | User service (source install) |
| `~/.config/omarchy/plugins/local.passkey/` | Omarchy bar widget |

## Browser passkey prompts

Browsers reach Linux Passkey through two complementary paths:

- **Native virtual HID device (no extension):** Chrome, Chromium, Brave, Edge,
  Vivaldi, Firefox, and LibreWolf discover the virtual security key over
  `/dev/uhid` (`linux-passkey-setup` adds the udev rule and `input` group; log
  out and back in once).
- **Touch ID-style platform extension (recommended):** For websites that check
  `isUserVerifyingPlatformAuthenticatorAvailable()`, require
  `authenticatorAttachment: "platform"`, or trigger Chrome's Google Password
  Manager / QR chooser, load the extension once from
  `~/.local/share/linux-passkey/extensions/`.

See [docs/BROWSER-EXTENSION.md](docs/BROWSER-EXTENSION.md).

## Using the app

Launch **Passkeys** from the app launcher or run:

```bash
passkeys
```

| Key | Action |
|---|---|
| `N` / `Ctrl+N` | Open the new-passkey form |
| `Up` / `Down` | Select a passkey |
| `Delete` | Delete the selected passkey |
| `Ctrl+F` | Search |
| `V` | Toggle “require verification every time” |
| `R` | Reset all stored data |
| `?` / `F1` | Show or hide shortcuts |
| `Q` / `Ctrl+Q` | Quit |

The **New Passkey** form creates a local inspection entry for the manager. It is
useful for exploring the UI, but it is not a browser-usable credential. Real
credential creation happens through the browser's native passkey prompt,
which reaches `passkeyd` via the virtual HID device.

### CLI

```bash
linux-passkey-ctl status
linux-passkey-ctl list
linux-passkey-ctl approve
linux-passkey-ctl deny
linux-passkey-ctl set-require-uv 1
linux-passkey-ctl delete <credential-id>
linux-passkey-ctl reset
```

## Data and security

| Item | Location |
|---|---|
| Encrypted vault | `~/.local/share/linux-passkey/vault.enc` |
| Master key | Login keyring via `secret-tool`, or `~/.local/share/linux-passkey/master.key` (mode `0600`) |
| Runtime state | `$XDG_RUNTIME_DIR/linux-passkey/state.json` |
| Unix socket | `$XDG_RUNTIME_DIR/linux-passkey/passkeyd.sock` (mode `0600`, directory `0700`) |

- Credentials are encrypted with **AES-256-GCM** using `python-cryptography`.
- The master key is stored in the login keyring when `secret-tool` is available;
  otherwise it is written to a `0600` file in the data directory.
- Approval uses **polkit**, so the prompt accepts your desktop password or an
  enrolled fingerprint, depending on your polkit agent.
- The service makes no network connections.

This is a software authenticator. Keys are not stored in a TPM or secure
enclave. Browsers reach it through a virtual HID device in their native
passkey prompts. See
[docs/SECURITY.md](docs/SECURITY.md) for the full threat model and limitations.

## Uninstall

Source install:

```bash
linux-passkey-uninstall           # keeps the encrypted vault
linux-passkey-uninstall --purge   # also deletes stored passkeys and the key
```

Arch package:

```bash
sudo pacman -Rns linux-passkey-omarchy
rm -rf ~/.local/share/linux-passkey   # optional: delete the vault
```

## Development

```bash
make build      # same as ./bin/build
make test       # same as ./bin/test
make dist       # build release assets in dist/release
make install    # install to ~/.local
```

The CI workflow builds and tests on `archlinux:latest` for every push and pull
request. Release assets are built from a tag by
[`.github/workflows/release.yml`](.github/workflows/release.yml).

The static landing page in `site/` needs no build step. Preview it locally:

```bash
python3 -m http.server -d site 8000
```

Netlify publishes `site/` using [`netlify.toml`](netlify.toml).

Repository layout:

```text
src/                  C++ backend, Qt Quick UI, theme, translations
tests/                Qt Test suite
packages/
  linux-passkey/      passkeyd, virtual HID authenticator, CLI
  omarchy-shell-plugin/local.passkey/
  install-omarchy.sh  Per-user source installer
  linux-passkey-setup Per-user integration (also used by the package)
  uninstall-omarchy.sh
packaging/
  arch/PKGBUILD       Arch package recipe
  passkeyd.service    System-wide user unit for the package
scripts/
  package-release.sh  Source tarball, binary, checksums
site/                 Static landing page (Netlify, no build step)
netlify.toml          Publish and security-header configuration
docs/                 Install, architecture, security, browser, troubleshooting
```

More documentation:

- [Project website](https://passkey-omarchy.netlify.app/) — landing page, downloads, and status
- [docs/INSTALL.md](docs/INSTALL.md) — detailed install and uninstall guide
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, IPC, data flow
- [docs/SECURITY.md](docs/SECURITY.md) — threat model and limitations
- [docs/BROWSER-EXTENSION.md](docs/BROWSER-EXTENSION.md) — browser integration (virtual HID device)
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — common failures
- [CONTRIBUTING.md](CONTRIBUTING.md) — development workflow

## Contributing

Issues and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) first.
The most valuable contribution right now is a correct WebAuthn/CTAP 2.1
implementation for the browser bridge.

## License

MIT. See [LICENSE](LICENSE).

The Qt Quick application follows the structure of the Omarchy app templates
(Omacut, Monologue, and friends) by David Heinemeier Hansson, also MIT licensed.
See [NOTICE](NOTICE).
Omarchy, Qt, Quickshell, and the browser vendors are independent projects and
are not affiliated with this repository.

## Disclaimer

Linux Passkey is an independent community project, not an official Arch Linux,
Omarchy, Google, Mozilla, or Microsoft product. It is a developer preview and
comes with no warranty. Use it at your own risk, and do not rely on it for
high-value accounts until the WebAuthn implementation is complete and audited.
