# Browser Integration

Browsers reach Linux Passkey through a **virtual FIDO2 HID authenticator**:
`passkeyd` creates a virtual USB HID device through Linux `uhid`
(`packages/linux-passkey/uhid_authenticator.py`), and Chrome/Firefox discover
it exactly like a hardware security key. Their native passkey prompts —
passkey setup, “login with passkey”, authenticator selection — therefore call
`passkeyd`, which asks for your fingerprint (or password) through the desktop
polkit prompt. **No browser extension is needed**, and there is none in 0.3.0+
(the 0.2.x extension was removed; see the upgrade note below).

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

- **Chrome**: for passkey creation/sign-in Chrome may first show its
  authenticator-selection dialog — pick the security-key option there, then
  complete the fingerprint prompt. (Chrome treats the device as *roaming*,
  i.e. security-key style.)
- **Firefox**: native flows go straight to the device; no add-on is needed
  for login or setup.
- **Conditional mediation (autofill passkey suggestions)**: the browser
  queries the device silently (`up=false`) to list accounts; picking the
  account in the browser UI is the presence gesture that then triggers the
  fingerprint prompt.

## Limitations

- Requests pinned to `authenticatorAttachment: "platform"` will not use this
  device (it is roaming, like a USB key). There is no extension shim any
  more, so such requests fail in the browser. Most sites do not pin the
  attachment.
- `isUserVerifyingPlatformAuthenticatorAvailable()` returns `false` (no
  platform authenticator). Sites that hide their passkey button based on
  that check may not offer one on Linux — this affects every Linux setup
  without a platform authenticator, not just Linux Passkey.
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
