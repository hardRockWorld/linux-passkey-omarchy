# Browser Extension

The extension is the bridge between a web page’s WebAuthn calls and the local
`passkeyd` service. It is a **developer preview**: the round-trip and approval
UI work, but the WebAuthn response is not yet standards-compliant.

## Files

```text
packages/browser-extension/
├── background.js          # native messaging call
├── content.js             # page <-> extension relay
├── injected.js            # navigator.credentials patch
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
- Sends the JSON to `passkeyd` over the Unix socket.
- Writes the JSON response back with the same framing.

The manifests restrict access:

- Chromium: `chrome-extension://jdfojcmjpjgijldjgejfdjopdlmodcod/`
- Firefox: `passkey@linuxpasskey.local`

## Why the Chromium ID is fixed

Chromium derives an unpacked extension’s ID from the public `key` in
`manifest.json`. Keeping a fixed key means the ID in the native host manifest is
stable even when the extension is loaded from a different directory. The
release packaging script removes the key before creating the Chrome Web Store
zip, because the store assigns its own ID.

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

After changing extension files, click **Reload** on the extension card.

## Packaging for stores

The release script creates:

```text
dist/release/linux-passkey-chrome-<version>.zip
dist/release/linux-passkey-firefox-<version>.zip
```

Both zips contain `manifest.json`, `background.js`, `content.js`, and
`injected.js` at the root. The Chrome zip has the `key` field removed.

Build them with:

```bash
./scripts/package-release.sh
```

or:

```bash
make dist
```

## How the bridge works

```text
page JS
  navigator.credentials.create/get
        │
        ▼
injected.js  (page context)
  window.postMessage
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
  stdio <-> Unix socket
        │
        ▼
passkeyd
  vault + polkit approval
```

If the service is unavailable, the injection returns a `fallback` response and
the page calls the original browser API, so the normal browser dialog can still
appear.

## Current WebAuthn gap

For a real authenticator, the extension must return a `PublicKeyCredential`
with:

- `rawId` and `id`
- `response.clientDataJSON`
- `response.attestationObject` (create)
- `response.authenticatorData` and `response.signature` (get)
- `response.userHandle`
- `getClientExtensionResults()`
- `authenticatorAttachment: "platform"`

The current `injected.js` returns a simplified object and `passkeyd` does not
produce attestation or assertion signatures. This is the main open work item.
See [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md).

## Permissions and privacy

- `nativeMessaging` is the only extension permission.
- The content script matches `https://*/*` and `http://localhost/*` so it can
  intercept passkey calls on real sites.
- The extension sends only the WebAuthn request fields to the local native host.
- It does not send browsing history, page content, or analytics anywhere.
- The service itself makes no network connections.

## Debugging

- **Chromium**: `chrome://extensions` → extension card → **service worker** →
  Console. Also check the page console for `linux-passkey` messages.
- **Firefox**: `about:debugging#/runtime/this-firefox` → **Inspect**.
- **Native host**: run it manually and feed it a length-prefixed JSON message,
  or check `journalctl --user -u passkeyd.service`.
- **Service**: `linux-passkey-ctl status` and
  `cat "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/state.json"`.

## Uninstalling

Remove the extension from the browser, then:

```bash
rm -rf ~/.local/share/linux-passkey/extensions
rm -f ~/.mozilla/native-messaging-hosts/org.linuxpasskey.host.json
rm -f ~/.config/google-chrome/NativeMessagingHosts/org.linuxpasskey.host.json
# ...and the manifest for each browser you use
```
