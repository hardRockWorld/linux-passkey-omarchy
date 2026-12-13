# Security Policy

**Do not open a public issue for a security problem.** Use GitHub’s private
vulnerability reporting:

1. Open the repository’s **Security** tab.
2. Choose **Advisories** → **Report a vulnerability**.

Please include the affected version, reproduction steps, and impact. This is a
volunteer project, so allow reasonable time before disclosure.

## Scope and status

Linux Passkey is a **developer preview** and is not a production authenticator.
The browser bridge now produces real ES256/EdDSA WebAuthn create/get responses
for page-level `navigator.credentials` calls, but browser extensions cannot
replace the browser’s native platform authenticator, so native passkey UI,
autofill, and conditional UI are not covered. Read
[docs/SECURITY.md](docs/SECURITY.md) for the threat model, protections, and
known limitations before relying on it.

For production passkeys today, use a hardware security key or a phone passkey.
