# Browser Integration

Browsers reach Linux Passkey through two independent paths:

1. **Virtual HID authenticator (native browser flows).** `passkeyd` creates a
   virtual FIDO2 HID device through Linux `uhid`
   (`packages/linux-passkey/uhid_authenticator.py`). Chrome and Firefox
   discover it like a USB security key, so their *own* passkey prompts —
   setup, “login with passkey”, and authenticator selection — call `passkeyd`,
   which then asks for your fingerprint through the desktop polkit prompt.
   This path needs no extension. See
   [Virtual HID authenticator](#virtual-hid-authenticator).
2. **WebExtension bridge (page JavaScript flows).** The extension patches the
   page’s `navigator.credentials` calls and returns real, standards-shaped
   WebAuthn objects (ES256/EdDSA attestations, assertion signatures,
   discoverable credentials, user handles, PRF output). This covers sites
   that specifically request a *platform* authenticator and the
   `isUserVerifyingPlatformAuthenticatorAvailable()` check.

Both paths share the same vault and approval flow in `passkeyd`.

## Files

```text
packages/browser-extension/
├── background.js          # native messaging call
├── content.js             # page <-> extension relay, MAIN-world fallback injection
├── injected.js            # navigator.credentials patch + PublicKeyCredential builders
├── manifest.json          # Chromium MV3 manifest (pinned key)
└── manifest.firefox.json  # Firefox MV3 manifest (fixed add-on ID)
```

The installer copies a Chromium and a Firefox bundle to:

```text
~/.local/share/linux-passkey/extensions/chromium/
~/.local/share/linux-passkey/extensions/firefox/
```

## Native messaging host

The browser starts `~/.local/bin/linux-passkey-native-host`, which execs
`~/.local/share/linux-passkey/native_host.py`. The host:

- Reads a 4-byte little-endian length and a UTF-8 JSON body from stdin.
- Sends the JSON, newline-terminated, to `passkeyd` over the Unix socket.
- Reads one newline-terminated JSON reply and writes it back with native
  messaging framing.
- Handles partial reads, large replies (up to 4 MiB), and connection failures.

The manifests restrict access:

- Chromium: `chrome-extension://jdfojcmjpjgijldjgejfdjopdlmodcod/`
- Firefox: `passkey@linuxpasskey.local`

## Why the Chromium ID is fixed

Chromium derives an unpacked extension’s ID from the public `key` in
`manifest.json`. Keeping a fixed key means the ID in the native host manifest is
stable even when the extension is loaded from a different directory. The
release packaging script removes the key before creating the Chrome Web Store
zip, because the store assigns its own ID.

For local unpacked use, load the directory the installer wrote
(`~/.local/share/linux-passkey/extensions/chromium`), not a Chrome zip from the
release page. The installed directory keeps the pinned key, so its ID matches
the native messaging host manifest. A zip with the key removed gets a different
ID and cannot reach the native host.

## Why Firefox needs signing

Firefox release builds only install signed add-ons. For development:

1. Open `about:debugging#/runtime/this-firefox`.
2. Choose **Load Temporary Add-on**.
3. Select the installed `manifest.json`.

The add-on disappears when Firefox exits. For a permanent install, upload the
release zip to [Mozilla Add-ons](https://addons.mozilla.org/developers/) and
choose self-distribution or public listing. The manifest declares:

```json
"browser_specific_settings": {
  "gecko": {
    "id": "passkey@linuxpasskey.local",
    "strict_min_version": "140.0",
    "data_collection_permissions": {
      "required": ["none"]
    }
  }
}
```

## Loading in Chromium-based browsers

1. Open `chrome://extensions` (or the equivalent page).
2. Enable **Developer mode**.
3. Choose **Load unpacked**.
4. Select `~/.local/share/linux-passkey/extensions/chromium`.

After changing extension files, click **Reload** on the extension card, then
reload the site.

## How the bridge works

```text
page JS
  navigator.credentials.create/get
        │
        ▼
injected.js  (MAIN world, document_start)
  window.postMessage  +  PublicKeyCredential construction
        │
        ▼
content.js   (isolated world)
  runtime.sendMessage
        │
        ▼
background.js
  runtime.sendNativeMessage("org.linuxpasskey.host", payload)
        │
        ▼
linux-passkey-native-host
  stdio <-> Unix socket (newline-delimited JSON)
        │
        ▼
passkeyd
  WebAuthn crypto + encrypted vault + polkit approval
```

Both scripts are declared in the manifest at `document_start` for all frames.
`content.js` still injects `injected.js` dynamically when a browser ignores the
`world: "MAIN"` content-script key. A shared DOM attribute prevents double
injection across worlds.

## What the shim sends and returns

For `navigator.credentials.create`, the shim sends:

- `origin`, `rpId`, `rpName`, `challenge`
- `userId`, `username`, `displayName`
- accepted COSE algorithms (`-7` ES256, `-8` EdDSA)
- `discoverable`, `residentKey`, `userVerification`, `attestation`, `timeout`
- `excludeCredentialIds`
- extension inputs (including PRF / `hmacCreateSecret`, `credProtect`)

`passkeyd` returns a base64url `credentialId`, `clientDataJSON`,
`attestationObject`, `authenticatorData`, COSE `publicKey`, and extension
results. The shim rebuilds:

- `PublicKeyCredential` with `id`, `rawId`, `type`, `response`, and
  `authenticatorAttachment: "platform"`
- `AuthenticatorAttestationResponse` with `clientDataJSON`,
  `attestationObject`, `getTransports()`, `getPublicKey()`,
  `getPublicKeyAlgorithm()`, and `getAuthenticatorData()`
- `getClientExtensionResults()` and `toJSON()`

For `navigator.credentials.get`, the shim sends the challenge, `rpId`,
`allowCredentialIds`, `userVerification`, `timeout`, and extensions. It rebuilds
an `AuthenticatorAssertionResponse` with `clientDataJSON`, `authenticatorData`,
`signature`, and `userHandle`.

## Fallback behaviour

The shim deliberately calls the original browser API when:

- the request has no `publicKey` options;
- `authenticatorAttachment` is `"cross-platform"`;
- `mediation` is `"conditional"` (so native conditional UI can still handle it);
- the daemon is unreachable or reports `fallback: true`;
- the page aborts the request with an `AbortSignal`.

If the daemon responds with `ok: false` and no fallback, the shim throws a
`DOMException` with the daemon’s error name (`NotAllowedError`,
`InvalidStateError`, `SecurityError`, and so on).

## Virtual HID authenticator

`uhid_authenticator.py` runs inside `passkeyd` (same process, own threads) and
presents a CTAP2 HID device (vendor `1209`, product `6c70`, FIDO usage page
`0xF1D0`) over `/dev/uhid`. It speaks CTAPHID framing and CTAP2/CBOR
(`authenticatorMakeCredential`, `authenticatorGetAssertion`,
`authenticatorGetInfo`, `authenticatorGetNextAssertion`), plus CTAP1/U2F over
`CTAPHID_MSG` for hosts that register that way (observed in Chrome). Requests
are forwarded to `passkeyd` over its Unix socket (`ctap_*` operations), so the
vault, keys, and fingerprint approval are shared with the extension path.
`authenticatorReset` is deliberately refused — credentials are never wiped over
HID.

Setup requirements (the installer handles both, with one admin prompt):

- the udev rule in `packaging/udev/99-linux-passkey-uhid.rules`, granting your
  session access to `/dev/uhid` and the virtual `hidraw` device;
- membership in the `input` group, then **one logout/login (or reboot)** so
  your desktop session and browsers pick up the group — until then the device
  stays disabled and only the extension path works.

Check with `linux-passkey-ctl ping`: `uhidAvailable` (device node accessible)
and `hidActive` (virtual device created) tell you which side is missing. Set
`LINUX_PASSKEY_DISABLE_HID=1` to turn the virtual device off, and
`LINUX_PASSKEY_HID_DEBUG=1` for per-packet debug logs in the service journal.

Behaviour notes:

- The device appears to browsers as a *roaming* (security-key style)
  authenticator, not a platform one. Chrome’s own dialog may ask you to pick
  “security key” before touching it; after that, `passkeyd` prompts for your
  fingerprint. Requests that insist on `authenticatorAttachment: "platform"`
  still need the extension shim.
- Conditional-mediation (autofill) logins pass through to the browser in the
  shim; the browser’s conditional UI can then use this HID device once you
  pick the account. Nothing happens automatically — picking the account is
  the user-presence gesture.
- Firefox is served entirely by this path for native logins, which matters
  because the Firefox add-on is temporary (see above) and disappears on
  restart.

## What the extension still cannot do

A browser does not expose an extension API that replaces its platform
authenticator. The shim therefore still cannot satisfy
`authenticatorAttachment: "platform"` requests *in the browser’s native UI* —
but it intercepts the page-level call itself, so sites calling
`navigator.credentials` from their own JavaScript still work (that includes
most WebAuthn implementations). For browser-managed flows that never touch
page JavaScript, use the virtual HID authenticator above. Neither path makes
Linux Passkey appear to non-browser applications.

## Permissions and privacy

- `nativeMessaging` is the only extension permission.
- Content scripts match `https://*/*`, `http://localhost/*`,
  `http://127.0.0.1/*`, and `https://localhost/*`, in all frames.
- The extension sends only WebAuthn request fields to the local native host.
- It does not send browsing history, page content, or analytics anywhere.
- The service itself makes no network connections.

## Debugging

- **Chromium**: `chrome://extensions` → extension card → **service worker** →
  Console. Check the page console for bridge errors.
- **Firefox**: `about:debugging#/runtime/this-firefox` → **Inspect**.
- **Daemon reachability**: `linux-passkey-ctl ping` and
  `linux-passkey-ctl status`.
- **Virtual HID device**: `linux-passkey-ctl ping` shows `uhidAvailable` and
  `hidActive`; `ls /dev/hidraw*` should show the `1209:6c70` device while the
  service runs; `journalctl --user -u passkeyd.service` logs HID errors (and
  per-packet traffic with `LINUX_PASSKEY_HID_DEBUG=1`).
- **Native host**: exercise it directly with a length-prefixed JSON message, or
  check `journalctl --user -u passkeyd.service`.
- **State**: `cat "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/state.json"`.

If a site still shows its own passkey dialog, the site is using a
browser-managed flow: the shim cannot intercept it, so check the virtual HID
path (`hidActive` in `linux-passkey-ctl ping`, input-group membership, and a
session started after joining the group). Conditional/cross-platform
page-level requests intentionally pass through to the browser, which can then
use the HID device.

## Uninstalling

Remove the extension from the browser, then:

```bash
rm -rf ~/.local/share/linux-passkey/extensions
rm -f ~/.mozilla/native-messaging-hosts/org.linuxpasskey.host.json
rm -f ~/.config/google-chrome/NativeMessagingHosts/org.linuxpasskey.host.json
# ...and the manifest for each browser you use
```
