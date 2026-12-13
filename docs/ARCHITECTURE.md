# Architecture

Linux Passkey is four cooperating pieces. Browsers talk to `passkeyd`
through a virtual HID authenticator — no browser extension is involved:

```text
┌──────────────────────────────┐
│ Browser (native WebAuthn)    │
│  passkey prompts / chooser   │
└──────────────┬───────────────┘
               │ CTAPHID over /dev/hidrawN (virtual USB HID device)
               ▼
┌──────────────────────────────┐
│ uhid_authenticator.py        │  CTAP2/CBOR + CTAP1/U2F transport
│  (runs inside passkeyd)      │
└──────────────┬───────────────┘
               │ ctap_* over Unix socket
               ▼
┌──────────────────────────────┐
│ passkeyd                      │
│  - vault                      │
│  - approval state             │
│  - encrypted credentials      │
└──────────────┬───────────────┘
               │ polkit
               ▼
┌──────────────────────────────┐
│ Desktop authentication       │
│  password / fingerprint      │
└──────────────────────────────┘

┌──────────────────────────────┐
│ passkeys (Qt 6 / QML)        │──── Unix socket / state.json ────┐
│  manager + approval UI       │                                  │
└──────────────────────────────┘                                  ▼
┌──────────────────────────────┐                          ┌───────────────┐
│ local.passkey (Omarchy bar)  │──── linux-passkey-ctl ──▶│    passkeyd   │
└──────────────────────────────┘                          └───────────────┘
```

## Components

### `passkeys` — desktop manager

A C++17 / Qt 6 application using Qt Quick Controls. The C++ `Backend` class:

- Reads the daemon’s state file and talks to its Unix socket.
- Loads a local `credentials.json` fallback when the daemon is not running.
- Exposes passkeys, filters, search, selection, pending requests, and settings
  to QML.
- Starts and stops `passkeyd.service` through `systemctl --user`.

`Theme` follows the current Omarchy theme in
`~/.local/state/omarchy/current/theme/colors.toml` and re-reads it when it
changes. It also asks Hyprland for the live corner radius. `Translator` follows
`~/.config/omarchy/language` and reloads the compiled-in catalogs.

The UI has two modes: the normal inspector and a pending-approval mode that
appears when `passkeyd` publishes a browser request.

### `passkeyd` — per-user service

A Python daemon listening on an `AF_UNIX` socket. It:

- Stores credentials in an encrypted vault.
- Publishes `state.json` for the app and bar widget.
- Handles `status`, `list`, `delete`, `reset`, `set_require_uv`,
  `approve_pending`, `deny_pending`, the WebAuthn `webauthn_create` /
  `webauthn_get` operations, and the CTAP operations below.
- Asks for approval with `pkexec` and, on Omarchy, the `omarchy.polkit` helper.
- Holds the pending request until the user approves or denies it, or the
  timeout expires.

### `uhid_authenticator.py` — virtual HID authenticator

Runs inside `passkeyd` (started from `serve()` when `/dev/uhid` is
accessible) and creates a virtual USB HID device via `/dev/uhid` (FIDO usage
page `0xF1D0`, unnumbered 64-byte reports, vendor `1209`, product `6c70`). It
terminates CTAPHID framing and CTAP2/CBOR (`MakeCredential`, `GetAssertion`,
`GetInfo`, `GetNextAssertion`) plus CTAP1/U2F over `CTAPHID_MSG`, and forwards
each operation to the daemon as a `ctap_*` socket request — the same crypto,
vault, and approval flow as every other operation. Long operations run on a
worker thread with CTAPHID keepalive packets; `CTAPHID_CANCEL` is forwarded as
`webauthn_cancel`. `authenticatorReset` is refused outright. Access is gated
by the udev rule in `packaging/udev/99-linux-passkey-uhid.rules` plus `input`
group membership (effective from the next login session). Disable with
`LINUX_PASSKEY_DISABLE_HID=1`; per-packet traces with
`LINUX_PASSKEY_HID_DEBUG=1`.

Two host quirks worth knowing if you touch this code:

- Chrome’s GetInfo parser treats a present-but-false `clientPin` option as
  “PIN supported, not set” and then requires `pinUvAuthProtocols`; omitting
  `clientPin` entirely keeps Chrome on the CTAP2 path.
- GetInfo key `0x0a` is the algorithms array in the current mapping
  (`[{alg, type}, …]`), not `defaultCredProtect`.

### `linux-passkey-ctl`

A small CLI that sends one JSON command to the socket and prints the JSON
response. The Omarchy widget uses it for approve, deny, and policy changes.

## Data flow: browser sign-in

1. The browser discovers the virtual HID device and sends CTAPHID/CTAP2 (or
   CTAP1/U2F) to `uhid_authenticator.py`.
2. The HID layer decodes CBOR/APDU and forwards a `ctap_*` /
   `ctap_u2f_*` request over the Unix socket to `passkeyd`.
3. `passkeyd` looks up matching credentials, publishes a pending request in
   `state.json`, sends keepalive packets while it waits, and runs polkit
   approval (password/fingerprint).
4. The Omarchy widget or the Passkeys app shows the request. Approval calls
   `linux-passkey-ctl approve` / `approve_pending`.
5. On success `passkeyd` signs the assertion (or builds the attestation),
   updates `lastUsedAt` and the recent-activity list, and republishes state;
   the HID layer returns the CTAP response to the browser.

## Data flow: desktop app

The app uses two channels:

- **Socket**: `list`, `delete`, `reset`, `set_require_uv`, `approve_pending`,
  `deny_pending`.
- **File watch**: `$XDG_RUNTIME_DIR/linux-passkey/state.json`, watched with
  `QFileSystemWatcher`, for service status, pending requests, and recent
  activity.

When the service is stopped, the app can still browse `credentials.json` and
manage its settings; it shows “passkeyd stopped”.

## Files

| Path | Purpose |
|---|---|
| `$XDG_DATA_HOME/linux-passkey/vault.enc` | Encrypted credential vault |
| `$XDG_DATA_HOME/linux-passkey/master.key` | Fallback 32-byte master key, mode `0600` |
| `$XDG_DATA_HOME/linux-passkey/credentials.json` | Local fallback store used when the service is down |
| `$XDG_RUNTIME_DIR/linux-passkey/passkeyd.sock` | Unix socket, mode `0600` |
| `$XDG_RUNTIME_DIR/linux-passkey/state.json` | UI-facing state, mode `0600` |
| `/dev/uhid`, `/dev/hidraw*` | Virtual HID authenticator device nodes (udev rule + `input` group) |
| `/etc/udev/rules.d/99-linux-passkey-uhid.rules` | Device access rules (installed by setup or the Arch package) |
| `~/.config/systemd/user/passkeyd.service` | Source-install user unit |
| `~/.config/omarchy/plugins/local.passkey/` | Omarchy widget |

## Vault format

`vault.enc` is a JSON envelope:

```json
{
  "v": 2,
  "alg": "AES-256-GCM",
  "nonce": "<base64url>",
  "ct": "<base64url>"
}
```

The plaintext is a JSON object with `requireVerificationAlways`, `autoPrompt`,
`credentials`, and `recent`. `credentials` entries contain the credential ID,
RP ID, RP name, username, display name, algorithm, discoverability,
`credProtect` level, `hmacSecret`, timestamps, user handle, signature counter,
COSE public key, and the encrypted-at-rest PEM private key (`privateKeyPem`).
Records created in the manager while the service is stopped are marked
`source: "app"` and `browserUsable: false`. Credentials created over U2F store
the RP only as `rpIdHash` (the U2F appParam); CTAP2 matching finds them by
hashing the requested RP ID.

On startup `passkeyd` tries every available key: the environment override, the
keyring entry, and `master.key`. If none decrypts an existing vault, the file is
renamed to `vault.enc.unreadable-<timestamp>` and a fresh vault is created, so a
lost key does not crash-loop the service.

## WebAuthn implementation

`passkeyd` implements the authenticator side of WebAuthn create/get:

1. ES256 (ECDSA P-256) and EdDSA (Ed25519) key generation and PEM storage.
2. CBOR encoding for COSE public keys, attestation objects, and extension
   outputs.
3. `clientDataJSON` construction with type, challenge, origin, and
   `crossOrigin` (page-level operations), or direct `clientDataHash` use
   (CTAP operations, where the browser builds `clientDataJSON`).
4. Authenticator data with RP ID hash, flags, sign counter, AAGUID, credential
   ID, and credential public key.
5. `none` and `packed` self-attestation (CTAP2 uses packed).
6. Assertion signatures over
   `authenticatorData || SHA-256(clientDataJSON)` (or the clientData hash).
7. Signature counters, discoverable credentials, user handles, `excludeCredentials`,
   `allowCredentials`, `userVerification`, `residentKey`, and `timeout`.
8. `credProtect` reporting and `hmac-secret`/PRF output.
9. CTAP1/U2F register/authenticate with per-credential self-signed
   attestation certificates.

## What is still missing

- CTAP2 PIN protocols and credential management.
- Hardware-backed key storage (TPM, secure element).
- Attestation chains beyond self-attestation.

The current code is structured so these pieces can be added without changing
the manager, widget, or installer.
