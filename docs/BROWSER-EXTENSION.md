# Browser Integration

Browsers reach Linux Passkey through **two complementary paths**:

1. **Virtual FIDO2 HID authenticator** (`packages/linux-passkey/uhid_authenticator.py` over `/dev/uhid`):
   Chrome and Firefox discover it natively as a roaming USB security key (`1209:6c70`) without any extension.
2. **Touch ID / Platform-authenticator browser extension** (`packages/browser-extension/` + `native_host.py`):
   Routes `navigator.credentials.create/get`, `isUserVerifyingPlatformAuthenticatorAvailable()`, and `getClientCapabilities()` directly to `passkeyd`, so websites treat Linux Passkey like macOS Touch ID / Windows Hello — including `authenticatorAttachment: "platform"` requests and direct fingerprint prompts without Chrome's Google Password Manager / QR-code detour. Cross-platform requests, conditional mediation, and unknown-credential lookups fall back to the browser's native WebAuthn (and thus to the virtual HID device).

## How it works

```text
Chrome / Firefox native WebAuthn
        │_CTAPHID over /dev/hidrawN (virtual USB HID device)
        ▼
uhid_authenticator.py (inside passkeyd)
  CTAP2/CBOR + CTAP1/U2F transport, keepalive, cancellation
        │  ctap_* operations over the passkeyd Unix socket
        ▼
passkeyd
  WebAuthn/CTAP crypto + encrypted vault + polkit approval (fingerprint)
```

The device presents as vendor `1209`, product `6c70`, FIDO usage page
`0xF1D0`, unnumbered 64-byte HID reports. It implements
`authenticatorMakeCredential`, `authenticatorGetAssertion`,
`authenticatorGetInfo` (including the algorithms list Chrome requires),
`authenticatorGetNextAssertion`, and U2F `REGISTER`/`AUTHENTICATE` over
`CTAPHID_MSG` (Chrome registers some credentials that way). Packed
self-attestation is used for CTAP2; U2F registrations carry a per-credential
self-signed attestation certificate. `authenticatorReset` is deliberately
refused, so credentials cannot be wiped over HID. Long operations send
CTAPHID keepalive packets while `passkeyd` waits at the approval prompt, and
`CTAPHID_CANCEL` is forwarded to the daemon.

## Setup requirements

The installer/`linux-passkey-setup` handles both, with one admin prompt:

1. The udev rule in `packaging/udev/99-linux-passkey-uhid.rules`, granting
   your session access to `/dev/uhid` and the virtual `hidraw` device.
2. Membership in the `input` group — effective only from your **next login
   session**. Until then the device stays disabled; log out and back in (or
   reboot) once after setup.

Verify with:

```bash
linux-passkey-ctl ping   # uhidAvailable + hidActive should be true
ls /dev/hidraw*          # a 1209:6c70 device appears while passkeyd runs
```

Set `LINUX_PASSKEY_DISABLE_HID=1` on the service to turn the virtual device
off, and `LINUX_PASSKEY_HID_DEBUG=1` for per-packet debug logs in
`journalctl --user -u passkeyd.service`.

## What to expect in each browser

- **Browser extension (recommended for Touch ID-style platform passkeys)**:
  - **Chrome / Chromium / Brave / Edge / Vivaldi**: open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `~/.local/share/linux-passkey/extensions/chromium`.
  - **Firefox / LibreWolf**: open `about:debugging` → **This Firefox** → **Load Temporary Add-on**, and select `~/.local/share/linux-passkey/extensions/firefox/manifest.json` (or sign the packaged `.xpi` via AMO for permanent install in standard Firefox).
- **Virtual HID only (no extension)**:
  - **Chrome**: for passkey creation/sign-in Chrome may show its authenticator-selection dialog — pick the security-key option there, then complete the fingerprint prompt.
  - **Firefox**: native roaming/security-key flows go straight to the virtual device (`CTAP_SELECTION` `0x0B` is supported).

## Limitations

- Without the browser extension, `isUserVerifyingPlatformAuthenticatorAvailable()` returns `false` and requests pinned to `authenticatorAttachment: "platform"` do not reach the virtual HID device (both Linux Chrome and Firefox treat USB HID as roaming-only). Load the browser extension for full Touch ID-style platform passkey support.
- No CTAP2 PIN protocols or credential management.

## Upgrading from 0.2.x

0.2.x shipped a Chrome/Firefox extension plus a native messaging host. Both
were removed in 0.3.0 because the HID authenticator covers the same flows
without fragile per-browser loading (unpacked extensions, Firefox temporary
add-ons that vanish on restart). To upgrade: install 0.3.0, run
`linux-passkey-setup` once, log out/in, and **remove the old Linux Passkey
extension from Chrome/Firefox** — it is inert without the native host, but
leaving it only causes confusion.

## Debugging

- **Device missing**: `linux-passkey-ctl ping` (`uhidAvailable`,
  `hidActive`), `ls -l /dev/hidraw*`, `id -Gn` (should list `input` in the
  session that launched the browser).
- **Daemon**: `journalctl --user -u passkeyd.service` (add
  `LINUX_PASSKEY_HID_DEBUG=1` to the unit environment for packet traces).
- **State**: `cat "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/state.json"`.
- **Direct probe**: `fido2-cred -M -q -i <input> /dev/hidrawN es256` against
  the virtual device exercises the full CTAP2 path with libfido2.
