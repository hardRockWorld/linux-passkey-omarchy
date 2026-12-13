# Contributing

Thanks for helping. This is an early-stage project; small, focused changes are
easier to review than large rewrites.

## Development setup

Arch Linux or Omarchy:

```bash
sudo pacman -S --needed \
  base-devel cmake git \
  qt6-base qt6-declarative qt6-svg \
  python python-cryptography polkit libsecret

git clone https://github.com/hardRockWorld/linux-passkey-omarchy.git
cd linux-passkey-omarchy

./bin/build
./bin/test -V
```

`./bin/build` configures CMake into `build/` and compiles. `./bin/test` builds
and runs the Qt test suite offscreen.

## Before opening a pull request

- `./bin/test` passes.
- The app launches: `./build/passkeys`.
- Shell scripts pass `bash -n`:

  ```bash
  for script in bin/build bin/test packages/*.sh packages/linux-passkey-setup scripts/*.sh; do
    bash -n "$script"
  done
  ```

- Python files parse:

  ```bash
  python3 -m py_compile packages/linux-passkey/*.py packages/linux-passkey/linux-passkey-ctl
  ```

- Extension JavaScript parses:

  ```bash
  for file in packages/browser-extension/*.js; do
    node --check "$file"
  done
  ```

- New user-facing strings are added to `src/i18n/en.json` and `src/i18n/da.json`.
  The test suite checks that the English catalog matches the sources.
- New files under `src/` are picked up automatically by the CMake glob; no build
  file edit is needed.
- Update `README.md` or `docs/` when behavior or installation changes.

## Code style

- **C++**: C++17, Qt conventions, 4-space indentation, `-Wall -Wextra` clean.
- **QML**: two-space indentation, `qsTr()` for user-facing strings.
- **Python**: standard library style, `from __future__ import annotations`,
  type hints where they clarify.
- **Bash**: `#!/usr/bin/env bash`, `set -euo pipefail`, quote expansions.
- **JSON**: two-space indentation.

Keep comments about *why*, not *what*. Prefer a small helper to a long block of
repeated code.

## What to work on

The core WebAuthn create/get path now exists (ES256/EdDSA keys, CBOR
attestation, assertion signatures). The highest-value contribution is a CTAP2
HID transport so browsers can use Linux Passkey as a native platform
authenticator:

1. Implement a virtual CTAP2 HID device over Linux `uhid`.
2. Handle `authenticatorMakeCredential` and `authenticatorGetAssertion` over
   CTAP2, including PIN protocols and credential management.
3. Add browser-based tests for the native chooser and conditional UI.
4. Add test vectors for the existing WebAuthn create/get path.

Other useful work:

- Hardware-backed key storage (TPM or secure element).
- Better polkit integration and fingerprint fallbacks.
- Packaging for other distributions.
- Translations.
- Accessibility improvements in the Qt UI.
- Documentation and screenshots.

Please open an issue before starting a large change so we can agree on the
approach.

## Commits and pull requests

- Keep commits focused and use imperative subjects, e.g. `Add ES256 key pair
  generation to passkeyd`.
- Explain the motivation and user-visible effect in the PR description.
- Link related issues.
- Include test evidence (`./bin/test -V` output) when relevant.
- Do not commit `build/`, `dist/`, `__pycache__/`, package output, or secrets.

## Security

Do not report security problems in public issues. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contribution is licensed under the MIT
License in [LICENSE](LICENSE).
