# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.4.1] — 2026-12-14

Fingerprint-lock the management surfaces and document the real per-site
passkey flow.

### Security

- `passkeyd`: management operations (`list`, `delete`, `reset`,
  `create_local_record`, settings changes) now require a fingerprint/polkit
  unlock token (`linux-passkey-ctl unlock`), valid for two minutes by default
  (vault setting `unlockTimeoutSeconds`, 15–900 s) and revoked by `lock`.
  Five failed unlocks pause further attempts for 30 seconds. Browser
  WebAuthn/CTAP approvals are unchanged — each still runs its own prompt.
- While locked, `status`/`state.json` hide the passkey count, recent
  activity, and the pending site/account, reporting only that a request is
  waiting.
- The Passkeys app opens on a lock screen (re-locks on timeout or `Ctrl+L`);
  the Omarchy bar widget details likewise require a fingerprint unlock and
  lock again when the popup closes. Each surface holds its own token in
  memory only.
- `passkeyd` now runs non-dumpable (`PR_SET_DUMPABLE=0`), with core dumps
  disabled and `umask 0077`, so same-user processes cannot read the decrypted
  vault from its memory. The systemd unit is deliberately *not* given the
  usual sandbox menu (`ProtectSystem`, `PrivateTmp`, seccomp, …): those
  options imply `NoNewPrivileges=true`, which makes `pkexec` fail instantly
  with "pkexec must be setuid root" and breaks every fingerprint approval
  (verified live). Only `UMask=0077` is set, and `pkexec`'s stderr is now
  logged to the journal on failure instead of being discarded.

### Documentation

- Documented the required first step — register a *new* passkey from each
  site's security settings (passkeys are bound to the authenticator that
  created them) — plus a verified-sites table (GitHub, Amazon: register and
  usernameless sign-in both verified, 2026-12-14) and the "partial passkey
  support" explanation.

### Verified

- Python suite (59 tests, incl. new unlock/token/back-off tests), Qt suite
  (17 tests, incl. locked-UI regression tests), CI green, and a live daemon
  check of the locked/token flow including a real fingerprint unlock.

### Upgrading from 0.4.0

Re-run the installer (`bash packages/install-omarchy.sh`) or
`linux-passkey-setup` once so the regenerated systemd unit picks up the
minimal sandbox, then `systemctl --user restart passkeyd.service`. Your
vault and passkeys are untouched. The app and bar widget will open locked
from now on — unlock with your fingerprint as prompted.

## [0.4.0] — 2026-12-14

Remove the browser extension permanently and make the native virtual HID path
the only browser integration.

### Why

The 0.2.x/0.3.1 extension overrode `navigator.credentials` on every https page
with a content script. When its native messaging host was missing or out of
sync (the normal state after upgrading), the browser never reached its own
passkey dialog: sites showed "no device available" or hung, the extension
showed its own errors, and neither browser fell back to the — working —
virtual HID device. A stale unpacked copy in Chrome (`chrome://extensions`)
kept doing this even after the files were deleted from disk. Native HID alone
handles what browsers need, including resident keys and usernameless login
(GitHub's "Continue with passkey"), so the shim is gone for good.

### Removed

- `packages/browser-extension/` and the `native_host.py` native messaging
  host, plus all installer/setup/PKGBUILD/release-packaging support and the
  Chrome/Firefox extension zips in release assets.

### Fixed

- `passkeyd`: a new approval request now supersedes a stale pending one
  instead of waiting behind it for the full timeout. A browser that closed
  its dialog without sending `CTAPHID_CANCEL` (or a second browser) no longer
  causes a hang or "device busy".
- `uhid_authenticator.py`: `authenticatorGetInfo` and
  `authenticatorSelection` are answered synchronously even while another
  operation is waiting for the user, so a second browser can still discover
  the device instead of getting `CTAPHID_ERR_CHANNEL_BUSY`.
- Installer/setup/uninstaller now delete extension files, the native host,
  and native-messaging manifests from older releases (including 0.3.1), and
  print how to remove the dead extension entry from
  `chrome://extensions` / `about:addons`.

### Verified

- Chrome 159 and Firefox 162 (clean profiles, no extension) complete
  resident-key passkey creation and usernameless `navigator.credentials.get()`
  against the virtual HID device, and GitHub's "Continue with passkey" button
  reaches the device (`GetAssertion` for `github.com`).
- 53 unit tests, `bin/test`, and the Qt test suite pass.

### Known limitations

- Requests pinned to `authenticatorAttachment: "platform"` are not served
  (the device is roaming-style); there is no extension shim any more.
- `isUserVerifyingPlatformAuthenticatorAvailable()` returns `false`, as on
  any Linux setup without a platform authenticator.

### Upgrading from 0.2.x/0.3.1

Install 0.4.0, run `linux-passkey-setup` once, log out/in, and remove the
old Linux Passkey extension entry if Chrome/Firefox still lists it.

## [0.3.1] — 2026-12-14

Fix Firefox virtual HID discovery and restore the Touch ID-style platform
passkey browser extension alongside the virtual HID authenticator.

### Fixed

- Virtual HID authenticator (`uhid_authenticator.py`): implement CTAP 2.1
  `authenticatorSelection` (`0x0B`), which Firefox (`authenticator-rs`)
  requires before `MakeCredential` / `GetAssertion`; clean up
  `CTAPHID_INIT` capability flags (`CAP_CBOR = 0x04`); speed up
  `CTAPHID_KEEPALIVE` to `0.15s`; and include `name` / `displayName` in
  `GetAssertion` `user` entities.
- `passkeyd`: encode `publicKeySpki` (DER `SubjectPublicKeyInfo`) for
  `AuthenticatorAttestationResponse.getPublicKey()`, include `hmac-secret`
  extension bytes (`FLAG_ED`) in CTAP2 `authenticatorData`, return `username` /
  `displayName` on assertions, and enforce `requireVerificationAlways` during
  sign-in.

### Added

- Restored and upgraded `packages/browser-extension/` and `native_host.py`
  so Chrome and Firefox report `isUserVerifyingPlatformAuthenticatorAvailable()`
  as `true`, update `PublicKeyCredential.getClientCapabilities()`, and handle
  `authenticatorAttachment: "platform"` and default passkey prompts directly
  with your fingerprint reader — falling back to native WebAuthn / virtual
  HID for `cross-platform` requests, conditional mediation, and unknown
  credentials.
- Release packaging (`scripts/package-release.sh`) again builds
  `linux-passkey-chrome-0.3.1.zip` and `linux-passkey-firefox-0.3.1.zip`.

## [0.3.0] — 2026-12-14

The browser extension is gone; the virtual HID authenticator is the only
browser path.

### Removed

- Chromium/Firefox browser extension (`packages/browser-extension/`) and
  the native messaging host. Browsers discover Linux Passkey natively
  through the virtual HID device (CTAP2 + U2F), so the extension's
  page-level shim, unpacked-load steps, and Firefox temporary add-on were
  only adding maintenance and confusion. Release assets no longer ship
  extension zips; the installer and setup no longer register native
  messaging manifests.

### Changed

- Docs, website, installer, setup, PKGBUILD, and release packaging now
  describe only the HID path, including its prerequisites (udev rule +
  `input` group + one logout/login).
- `linux-passkey-setup` no longer copies extension files or writes native
  messaging manifests; the installer cleans up 0.2.x extension leftovers.

### Known limitations

- Requests pinned to `authenticatorAttachment: "platform"` are not served
  (the device is roaming-style); there is no extension shim any more.
- `isUserVerifyingPlatformAuthenticatorAvailable()` returns `false`, as on
  any Linux setup without a platform authenticator.

### Upgrading from 0.2.x

Install 0.3.0, run `linux-passkey-setup` once, log out/in, and remove the
old Linux Passkey extension from Chrome/Firefox.

## [0.2.1] — 2026-12-14

Browsers now discover Linux Passkey in their native passkey prompts.

### Added

- Virtual FIDO2 HID authenticator over Linux `uhid`
  (`uhid_authenticator.py`, started by `passkeyd`): CTAPHID framing with
  CTAP2/CBOR (`MakeCredential`, `GetAssertion`, `GetInfo`,
  `GetNextAssertion`) and CTAP1/U2F over `CTAPHID_MSG`, including
  keepalive and cancellation. Chrome and Firefox native “login with
  passkey” flows now route to `passkeyd` and its fingerprint/polkit
  approval, with no extension required.
- `ctap_make_credential`, `ctap_get_assertion`, `ctap_u2f_register`, and
  `ctap_u2f_authenticate` daemon operations (clientDataHash based,
  packed self-attestation for CTAP2, per-credential self-signed
  certificates for U2F, `hmac-secret` outputs in authenticator data).
- udev rule (`packaging/udev/99-linux-passkey-uhid.rules`) and setup flow:
  `linux-passkey-setup` installs the rule and adds the user to the `input`
  group (one admin prompt; log out/in once afterwards).
- `uhidAvailable` and `hidActive` fields in `linux-passkey-ctl ping` output,
  `LINUX_PASSKEY_DISABLE_HID` and `LINUX_PASSKEY_HID_DEBUG` switches.
- Tests for the CTAP/U2F daemon operations and the HID transport
  (framing, reassembly, GetInfo shape, U2F register/authenticate).

### Fixed

- Chrome classifying the device as U2F-only: two GetInfo details — a
  present-but-false `clientPin` option (Chrome then requires
  `pinUvAuthProtocols`) and the key `0x0a` algorithms array — plus the
  FIDO usage page (`0xF1D0`) in the report descriptor.

### Known limitations

- The virtual device is a roaming (security-key style) authenticator;
  platform-only WebAuthn requests still use the extension shim.
- No CTAP2 PIN protocols or credential management; `authenticatorReset`
  is refused.
- Firefox still needs a temporary add-on for page-level flows (native
  login works without it via HID).

## [0.2.0] — 2026-12-14

Real WebAuthn in the browser bridge, plus vault and protocol hardening.

### Added

- Static landing page under `site/`, deployed at
  <https://passkey-omarchy.netlify.app/>, with a Netlify configuration that
  adds security headers and needs no build step.
- `passkeyd` now generates ES256 (ECDSA P-256) and EdDSA (Ed25519) credential
  key pairs and stores them encrypted in the vault.
- Standards-shaped WebAuthn create/get responses: CBOR attestation objects,
  COSE public keys, `clientDataJSON`, authenticator data, AAGUID, signature
  counters, and assertion signatures over
  `authenticatorData || SHA256(clientDataJSON)`.
- `none` and `packed` self-attestation.
- Discoverable credentials, `excludeCredentials`, `allowCredentials`,
  `userVerification`, `residentKey`, `attestation`, `timeout`, and
  `userHandle` handling.
- PRF / `hmac-secret` output and `credProtect` extension reporting.
- Newline-delimited socket protocol with partial-read handling and a `ping`
  operation.
- Python test suite for CBOR, ES256/EdDSA signatures, authenticator data,
  vault recovery, and socket framing.
- `LINUX_PASSKEY_DISABLE_KEYRING` and `LINUX_PASSKEY_DISABLE_FINGERPRINT`
  environment switches for headless and test environments.

### Changed

- The extension injects `injected.js` into the page’s MAIN world at
  `document_start`, in all frames, and returns real `PublicKeyCredential` /
  `AuthenticatorAttestationResponse` / `AuthenticatorAssertionResponse` objects
  with ArrayBuffers, prototypes, `getClientExtensionResults()`, and `toJSON()`.
- The shim forwards full WebAuthn options, honours `AbortSignal`, supports
  request cancellation, and times out instead of hanging.
- Conditional-mediation and cross-platform requests are passed through to the
  browser so native conditional UI keeps working.
- App-created records now go through the daemon and are stored in the encrypted
  vault; offline records are marked inspection-only (`browserUsable: false`).
- Unreadable vaults are quarantined as `vault.enc.unreadable-<timestamp>` with a
  fresh vault instead of crash-looping the service.
- `master.key` is always written as a fallback, and every available key is tried
  before a vault is declared unreadable.
- The Qt backend and CLI now use the newline-delimited socket protocol and wait
  for complete responses.

### Known limitations

- The extension only intercepts page-level `navigator.credentials` calls. The
  browser’s native passkey chooser, autofill, and conditional UI cannot be
  provided by an extension; that needs a virtual CTAP2 HID authenticator or
  browser integration.
- No TPM or hardware-backed key storage.
- Firefox requires a temporary add-on or Mozilla signing.
- WebAuthn CTAP credential management, PIN protocols, and a full CTAP2 HID
  transport are not implemented.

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
[0.2.0]: https://github.com/hardRockWorld/linux-passkey-omarchy/releases/tag/v0.2.0
