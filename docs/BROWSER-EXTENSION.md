# Browser Extension

The extension is the bridge between a web page’s WebAuthn calls and the local
`passkeyd` service. As of 0.2.0 it returns real, standards-shaped WebAuthn
objects: ES256/EdDSA attestations, assertion signatures, discoverable
credentials, user handles, and PRF output.

It is still a page-level shim. It does not become the browser’s native platform
authenticator; see [What the extension cannot do](#what-the-extension-cannot-do).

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

## What the extension cannot do

A browser does not expose an extension API that replaces its platform
authenticator. That means this extension **cannot**:

- add Linux Passkey to Chrome’s or Firefox’s own passkey chooser;
- satisfy the browser’s native conditional-UI / autofill passkey flow;
- make the browser’s “use a passkey” button call `passkeyd`;
- appear as a system-level authenticator to non-browser apps.

Those flows need a virtual CTAP2 HID authenticator (Linux `uhid`) or browser
integration. The page-level shim covers sites that call
`navigator.credentials` in their own JavaScript, which includes most WebAuthn
implementations. Sites that only expose a browser-managed passkey button and
never call `navigator.credentials` from page code will keep using the browser’s
native prompt.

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
- **Native host**: exercise it directly with a length-prefixed JSON message, or
  check `journalctl --user -u passkeyd.service`.
- **State**: `cat "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/state.json"`.

If a site still shows its own passkey dialog, the site is using a
browser-managed flow that the shim cannot intercept, or the request was
conditional/cross-platform and intentionally passed through.

## Uninstalling

Remove the extension from the browser, then:

```bash
rm -rf ~/.local/share/linux-passkey/extensions
rm -f ~/.mozilla/native-messaging-hosts/org.linuxpasskey.host.json
rm -f ~/.config/google-chrome/NativeMessagingHosts/org.linuxpasskey.host.json
# ...and the manifest for each browser you use
```
