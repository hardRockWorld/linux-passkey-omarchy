# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Static landing page under `site/`, deployed at
  <https://passkey-omarchy.netlify.app/>, with a Netlify configuration that
  adds security headers and needs no build step.

## [0.1.0] — 2026-12-13

First public developer preview.

### Added

- Native Qt 6 / Qt Quick **Passkeys** manager with Omarchy theme and language
  following.
- `passkeyd` per-user authenticator service with an AES-256-GCM encrypted vault.
- polkit approval flow with password or fingerprint through the desktop agent.
- `linux-passkey-ctl` CLI for status, listing, approval, deletion, policy, and
  reset.
- Omarchy Shell `local.passkey` bar widget with status, approval, account
  chooser, recent activity, and quick settings.
- Chromium-family and Firefox browser extension bridge.
- Native messaging host registration for Chrome, Chromium, Brave, Edge,
  Vivaldi, Firefox, and LibreWolf.
- One-command per-user installer, uninstaller, and Arch `PKGBUILD`.
- CMake build, Qt test suite, GitHub Actions build/test and release workflows.
- Release packaging: source tarball, native binary, extension zips, SHA-256
  checksums.
- Documentation for installation, architecture, security, browser extension,
  and troubleshooting.

### Known limitations

- Browser bridge is a prototype and does not produce standards-compliant
  WebAuthn attestation/assertion signatures.
- No TPM or hardware-backed key storage.
- Firefox requires a temporary add-on or Mozilla signing.
- `credProtect`, `hmac-secret`/PRF, and CTAP credential management are not fully
  implemented.

[0.1.0]: https://github.com/hardRockWorld/linux-passkey-omarchy/releases/tag/v0.1.0
