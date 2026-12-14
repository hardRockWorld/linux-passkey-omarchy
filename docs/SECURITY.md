# Security

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub’s
private vulnerability reporting:

1. Open the repository’s **Security** tab.
2. Choose **Advisories** → **Report a vulnerability**.

Include affected version, reproduction steps, and impact. You will get an
acknowledgement as soon as possible. This is a volunteer project, so please
allow reasonable time before public disclosure.

## Design goals

- Keep all credential material local.
- Encrypt credentials at rest.
- Require explicit user presence and verification for approval.
- Keep the trusted computing base small and readable.
- Avoid network access in the service.

## What is protected

| Protection | Implementation |
|---|---|
| Credentials at rest | AES-256-GCM via `python-cryptography` |
| Master key | Login keyring via `secret-tool` when available; otherwise a `0600` file |
| IPC | Unix socket in a `0700` runtime directory, socket mode `0600` |
| UI state | `state.json` mode `0600` in the same private directory |
| Approval | `pkexec` plus the desktop polkit agent; Omarchy routes it through `omarchy.polkit` |
| Browser access | Virtual HID device gated by udev rule + `input` group; socket mode `0600` in a `0700` directory |
| Management lock | Fingerprint/polkit unlock tokens (2 min default, 15–900 s), one per surface; `list/delete/reset/create/settings` refuse with `Locked` without one |
| Shared state | While locked, `state.json`/`status` hide passkey count, recent activity, and the pending site/account |
| Daemon process | `PR_SET_DUMPABLE=0` (no same-UID `/proc/<pid>/mem` or ptrace reads), core dumps off (`RLIMIT_CORE=0`), `umask 0077` |
| Service sandbox | systemd `UMask=0077` only — most sandbox options imply `NoNewPrivileges`, which breaks the `pkexec` every approval spawns (see below) |

## Management unlock

Anyone who can open the Passkeys app or click the bar widget previously saw
every stored passkey (site, username, dates, algorithms) with no further
check, and `linux-passkey-ctl list` needed only socket access. That is closed
now:

- `passkeyd` issues a random unlock token only after a successful
  fingerprint/polkit verification (`op: unlock`). Verification prompts are
  serialised (one at a time), and five failures pause unlocks for 30 s.
- Tokens live only in daemon memory and in the unlocking surface's process
  memory (never on disk), expire after the vault's `unlockTimeoutSeconds`
  (default 120 s), and are revoked by `lock` or by that surface closing.
- Management operations (`list`, `delete`, `reset`, `create_local_record`,
  `set_require_uv`, `set_auto_prompt`, `set_unlock_timeout`, `verify_user`)
  require a valid token and otherwise return `Locked`.
- Browser WebAuthn/CTAP operations are *not* token-gated — browsers cannot
  hold a token — but each one still runs its own polkit approval prompt.
  Approving from the bar widget while locked therefore works and is itself
  the fingerprint check.

## Threat model

### In scope

- Another local user trying to read the vault or connect to the socket.
- Someone with brief physical access to your unlocked desktop opening the
  manager app, the bar widget, or `linux-passkey-ctl list` and reading or
  deleting your passkeys.
- Accidental plaintext leakage of stored credentials.
- A website silently creating or using a passkey without a visible prompt.
- A malicious website trying to create or use a passkey without a browser prompt.
- Loss of the vault file without the keyring key.

### Out of scope

- An attacker with your user account, root, or the ability to ptrace your
  processes. They can read the keyring, the unlocked vault, and the socket.
  (`PR_SET_DUMPABLE=0` raises the bar for opportunistic same-UID memory reads
  of `passkeyd`, but a determined same-UID attacker who can ptrace can still
  wait for an unlock or call the socket themselves.)
- A same-UID process calling `unlock` itself: it will get its own polkit
  prompt, so it still needs your fingerprint/password — but malware already
  running as you can simply ask and rely on you approving absent-mindedly.
- Malicious browser extensions with page-injection rights.
- Compromise of the polkit agent or the desktop session.
- Physical attacks, cold-boot attacks, or memory scraping.
- Malware running as your user while `passkeyd` is unlocked.
- TPM-backed isolation. There is no hardware root of trust.

## Known limitations

**This is a developer preview.** Browsers reach the daemon through a virtual
FIDO2 HID device (`uhid`), which produces real WebAuthn/CTAP2 create and get
responses in the browsers’ native prompts:

- The HID device is a *roaming* (security-key style) authenticator: requests
  that insist on a platform authenticator will not use it, and native
  conditional UI only proceeds after you pick the account (that pick is the
  presence gesture).
- The virtual HID device is only as trustworthy as your session: any local
  process that can open the device (same `input`-group ACLs) can ask the
  daemon to create/sign credentials, but every operation still requires the
  polkit approval prompt (password or fingerprint) unless you disabled it.
- WebAuthn responses are ES256/EdDSA with `none` or `packed` self-attestation
  (U2F registrations use a per-credential self-signed attestation certificate).
  A relying party that requires a hardware-backed attestation chain may still
  reject them.
- CTAP2 PIN protocols and credential management are not implemented;
  `authenticatorReset` is refused so credentials cannot be wiped over HID.

Additional caveats:

- Keys are software-protected. There is no TPM, Secure Enclave, or hardware
  token.
- The vault is encrypted with a key that is available to your user session.
  Encryption protects data at rest, not a compromised session.
- The fallback master key file is only as safe as your home directory
  permissions.
- A record created in the manager while the service is stopped is an
  inspection-only placeholder (`browserUsable: false`). With the service
  running, the manager writes a real encrypted record through `passkeyd`.
- If you upgraded from an older release, remove the old Linux Passkey browser extension;
  it is no longer used or shipped.

## Recommendations

- Do not use this preview for email, banking, cloud, or identity-provider
  accounts.
- Use a hardware security key or a phone passkey for accounts you rely on.
- Keep `~/.local/share/linux-passkey` and your home directory private.
- Use full-disk encryption.
- Review the source before installing. The service is a small set of readable
  Python files.
- Run `linux-passkey-uninstall --purge` if you stop using the project (and
  remove the old browser extension if an older release installed it).

## Cryptography details

- Vault encryption: AES-256-GCM with a random 96-bit nonce and the associated
  data `linux-passkey-v1`.
- Master key: 32 random bytes from `secrets.token_bytes(32)`, base64url-encoded.
- Keyring lookup/store: `secret-tool lookup/store service linux-passkey key
  master`.
- Fallback vault format without `python-cryptography`: PBKDF2-HMAC-SHA256 stream
  with an HMAC-SHA256 tag. This path exists only for minimal environments; the
  Arch package depends on `python-cryptography` so the AES-GCM path is used.
- No custom cryptographic primitives are used for the intended AES-GCM path.

## Future work

A production-quality version needs:

1. Real ES256/EdDSA key pairs and public-key storage.
2. CBOR attestation objects and authenticator data.
3. Correct WebAuthn client data and assertion signatures.
4. Signature counters and clone detection.
5. CTAP 2.1 `credProtect`, `hmac-secret`/PRF, and credential management.
6. Optional TPM sealing of the master key.
7. Independent security review and test vectors.
