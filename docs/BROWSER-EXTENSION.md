# Browser Integration

Browsers reach Linux Passkey through a **virtual FIDO2 HID authenticator**:
`passkeyd` creates a virtual USB HID device through Linux `uhid`
(`packages/linux-passkey/uhid_authenticator.py`), and Chrome/Firefox discover
it exactly like a hardware security key. Their native passkey prompts —
passkey setup, “login with passkey”, authenticator selection — therefore call
`passkeyd`, which asks for your fingerprint (or password) through the desktop
polkit prompt. **No browser extension is needed**, and there is none in 0.4.0+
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
`authenticatorGetNextAssertion`, `authenticatorSelection` (CTAP 2.1, required
by Firefox before each operation), and U2F `REGISTER`/`AUTHENTICATE` over
`CTAPHID_MSG` (Chrome registers some credentials that way). Credentials are
stored as **resident keys**, so usernameless "login with passkey" works — that
is what GitHub's passkey button uses. Packed self-attestation is used for
CTAP2; U2F registrations carry a per-credential self-signed attestation
certificate. `authenticatorReset` is deliberately refused, so credentials
cannot be wiped over HID. Long operations send CTAPHID keepalive packets while
`passkeyd` waits at the approval prompt, and `CTAPHID_CANCEL` is forwarded to
the daemon.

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
  for login or setup. Firefox may show its own “USB security key” confirmation
  the first time; accept it.
- **Conditional mediation (autofill passkey suggestions)**: the browser
  queries the device silently (`up=false`) to list accounts; picking the
  account in the browser UI is the presence gesture that then triggers the
  fingerprint prompt.

## Adding a passkey to a site (do this first)

Passkeys are bound to the authenticator that created them. A passkey you made
with Touch ID, Windows Hello or a phone lives on that device and **cannot** be
used by Linux Passkey — and vice versa. So for every site:

1. Sign in to the site normally (password / existing passkey).
2. Open the site's **security settings** and choose *add a passkey* (often
   under "Passkeys", "Security keys", or "Two-factor authentication").
3. In the browser's prompt pick the **security key** option, then approve with
   your fingerprint. The credential is now stored in the Linux Passkey vault
   for that site.
4. From now on, "Continue with passkey" / usernameless sign-in on that site
   works: the browser asks the device, you approve with your fingerprint.

If you click "sign in with passkey" *before* adding one, the device correctly
answers "no credentials" (`0x2E`) — that is expected, not a failure. Add the
passkey from settings first, then login works.

### Verified sites

Tested end-to-end on a clean install (register a new passkey, then sign in
with it), 2026-12-14:

| Site | Register new passkey | Sign in with passkey |
|---|---|---|
| GitHub | ✔ | ✔ (usernameless) |
| Amazon | ✔ | ✔ |

Other sites that allow roaming/security-key authenticators should work the
same way; sites that pin `authenticatorAttachment: "platform"` will not (see
Limitations). If a site rejects this device, please note it in an issue with
the site name and step — that is the only reason to revisit a platform bridge.

## Locked management surfaces

Browsers never see the vault contents: `passkeyd` answers WebAuthn requests
only behind its own fingerprint/polkit approval. The *management* surfaces
(the Passkeys app, the Omarchy bar widget details, and
`linux-passkey-ctl list/delete/reset/...`) additionally require an unlock: a
fingerprint-checked session token, valid for two minutes by default
(`unlockTimeoutSeconds` in the vault, 15–900 s). While locked, `status` /
`state.json` report `locked: true`, hide the passkey count and recent
activity, and redact the pending site/account. From the CLI:

```bash
linux-passkey-ctl unlock            # fingerprint prompt, prints a token
linux-passkey-ctl list              # still Locked until you pass the token:
linux-passkey-ctl --token <token> list
LINUX_PASSKEY_TOKEN=<token> linux-passkey-ctl delete <credential-id>
linux-passkey-ctl --token <token> lock
```

Browser sign-in approvals are deliberately *not* gated by this lock: pressing
Approve in the bar (or in the browser flow) always triggers its own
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

## Upgrading from 0.2.x or 0.3.1

0.2.x and 0.3.1 shipped a Chrome/Firefox extension plus a native messaging
host. Both are removed for good in 0.4.0: the extension intercepted
`navigator.credentials` on every https page, so when its host was missing or
out of sync the browser never showed its native passkey dialog at all (the
usual symptom is “no device available”, a hang, or a dead prompt while the
virtual HID device is working fine).

To upgrade: install 0.4.0 and run `linux-passkey-setup` once. Setup deletes
the extension files and the native-messaging manifests, then log out/in. Your
browser may still list the now-dead extension; open `chrome://extensions` /
`about:addons` and click **Remove** so nothing shadows the native prompt.

## Debugging

- **Device missing**: `linux-passkey-ctl ping` (`uhidAvailable`,
  `hidActive`), `ls -l /dev/hidraw*`, `id -Gn` (should list `input` in the
  session that launched the browser).
- **Daemon**: `journalctl --user -u passkeyd.service` (add
  `LINUX_PASSKEY_HID_DEBUG=1` to the unit environment for packet traces).
- **A stale extension**: if the browser’s passkey dialog never appears but
  `journalctl` shows no `report cid=` lines while you click the site’s passkey
  button, a leftover extension is intercepting the call. Check
  `chrome://extensions` / `about:addons` and remove it.
- **Two browsers at once**: Linux delivers each `hidraw` report to one reader,
  so keep only one browser’s passkey dialog open at a time.
- **State**: `cat "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/state.json"`.
- **Direct probe**: `fido2-cred -M -q -i <input> /dev/hidrawN es256` against
  the virtual device exercises the full CTAP2 path with libfido2.
