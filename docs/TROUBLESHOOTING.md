# Troubleshooting

## The app opens but says “passkeyd stopped”

Check the user service:

```bash
systemctl --user status passkeyd.service
journalctl --user -u passkeyd.service -n 100 --no-pager
```

Start it:

```bash
systemctl --user daemon-reload
systemctl --user enable --now passkeyd.service
```

Run the daemon in the foreground to see Python errors:

```bash
systemctl --user stop passkeyd.service
passkeyd
```

Common causes:

- `python-cryptography` or `libsecret` is missing. Install the runtime packages
  from [INSTALL.md](INSTALL.md).
- The unit points at a path that no longer exists. Re-run
  `bash packages/install-omarchy.sh` or `linux-passkey-setup`.
- `XDG_RUNTIME_DIR` is not set. Log in through a graphical session rather than
  a bare `su` shell.

## `linux-passkey-ctl: command not found`

The CLI is installed to `~/.local/bin`, which may not be on `PATH` for your
shell. Either add it:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

or use the full path:

```bash
~/.local/bin/linux-passkey-ctl status
```

## Approval never appears

- Confirm a polkit agent is running. Omarchy ships one. On plain Arch install
  `polkit-gnome`, `lxpolkit`, or `polkit-kde-agent` for your desktop and make
  sure it starts with the session.
- Run `pkexec /usr/bin/true` from a terminal. If that does not show a prompt,
  the problem is the polkit agent, not Linux Passkey.
- Check the daemon log:

  ```bash
  journalctl --user -u passkeyd.service -f
  ```

- The request times out after 45 seconds. Retry from the browser.

## Fingerprint does not work

Fingerprint approval depends on the polkit agent and the fingerprint stack, not
on Linux Passkey itself. On Omarchy, `omarchy.polkit` uses the enrolled
fingerprint when available. Verify with:

```bash
fprintd-list "$USER"
pkexec /usr/bin/true
```

If the polkit dialog only offers a password, the desktop agent does not support
fingerprint for that action.

## Browser says “partial passkey support” / no passkey option

That banner is about **platform-authenticator detection** on Linux
(`isUserVerifyingPlatformAuthenticatorAvailable()` is `false` without a
platform authenticator such as Windows Hello), not about whether sign-in
works. Linux Passkey is a roaming (security-key style) device, so sites that
only *offer* a passkey button when a platform authenticator exists may hide
it — that affects every Linux setup, not just this one.

What to do:

1. Sign in to the site with your password (or your existing passkey on
   another device).
2. Open the site's security settings → *add a passkey*. Passkeys are bound to
   the authenticator that created them; your Touch ID/Hello/phone passkey
   cannot be used here, so register a **new** one for this device.
3. Pick the security-key option in the browser prompt and approve with your
   fingerprint.
4. After that, "Continue with passkey" on that site works. GitHub and Amazon
   are verified end-to-end (2026-12-14).

If you click "sign in with passkey" before step 2, the device answers
`0x2E NO_CREDENTIALS` — expected, because no passkey for that site exists in
this vault yet. Sites pinned to `authenticatorAttachment: "platform"` will
not use this device at all.

## The app / bar widget shows locked, or `list` says `Locked`

Management access is fingerprint-gated:

- **Passkeys app**: opens on a lock screen. Click *Unlock with fingerprint*
  (or press the button) and complete the polkit/fingerprint prompt. It
  re-locks after two minutes by default, or immediately with `Ctrl+L` / the
  Lock button.
- **Omarchy bar widget**: clicking the key icon shows the locked card; unlock
  with your fingerprint to see counts, recent activity and settings. Closing
  the popup locks it again. Approving a browser request is still possible
  while locked — Approve triggers its own fingerprint prompt.
- **CLI**:
  ```bash
  linux-passkey-ctl unlock                    # fingerprint; prints {"token": ...}
  linux-passkey-ctl --token <token> list
  LINUX_PASSKEY_TOKEN=<token> linux-passkey-ctl delete <credential-id>
  linux-passkey-ctl --token <token> lock
  linux-passkey-ctl --token <token> set-unlock-timeout 300   # 15–900 seconds
  ```
  Five failed unlocks pause further attempts for 30 seconds
  (`TooManyAttempts`). `status`/`ping` never need a token, but while locked
  they hide the passkey count, recent activity, and the pending site/account.

## The Omarchy bar widget is missing

```bash
command -v omarchy
omarchy plugin list
omarchy plugin validate ~/.config/omarchy/plugins/local.passkey
omarchy bar put local.passkey --section right
```

If `omarchy` is not on `PATH`, you are probably not on Omarchy. The app and
service still work; the widget is optional.

Check the widget state file:

```bash
cat "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/state.json"
```

## Browser does not detect the fingerprint reader / passkey login fails

Browsers find Linux Passkey natively through the virtual HID device. If the
browser’s own passkey prompt says no authenticator was found (or never offers
Linux Passkey), check in order:

1. **Is the virtual device active?**
   ```bash
   linux-passkey-ctl ping        # uhidAvailable + hidActive should be true
   ls -l /dev/hidraw*            # expect a 1209:6c70 device while passkeyd runs
   journalctl --user -u passkeyd.service | tail
   ```
2. **Permissions.** `/dev/uhid` and the virtual `hidraw` node need the udev
   rule (`packaging/udev/99-linux-passkey-uhid.rules`, installed by setup) and
   your user in the `input` group — effective only from your *next* login
   session. If you added the group recently, log out and back in (or reboot)
   and restart the browsers. `id -Gn` in the browser’s session should list
   `input`.
3. **Chrome asks you to pick a “security key”.** The virtual device is a
   roaming authenticator; Chrome may show its selection dialog first. Choose
   the security-key option, then complete the fingerprint prompt. Requests
   pinned to `authenticatorAttachment: "platform"` will not use this
   (roaming) device.
4. **Is the service running and reachable?**
   ```bash
   linux-passkey-ctl ping
   ```
5. **Did the daemon return `NotAllowedError`?** The approval was denied,
   cancelled, or timed out. Try again and complete the polkit prompt.
6. **Did the site require hardware attestation?** Linux Passkey uses `none` or
   `packed` self-attestation, which some relying parties reject for
   high-assurance accounts.

Conditional-mediation logins wait for you to pick the account in the
browser’s UI; picking it triggers the fingerprint prompt.

Check the browser console and `journalctl --user -u passkeyd.service` for
`linux-passkey` errors. Contributions to CTAP2/WebAuthn conformance are
welcome.

## The app does not start

Run it from a terminal to see the error:

```bash
passkeys
```

Check the Qt runtime:

```bash
ldd ~/.local/bin/passkeys | grep 'not found'
```

If libraries are missing, install the runtime packages from
[INSTALL.md](INSTALL.md).

For a clean rebuild:

```bash
rm -rf build
./bin/build
./bin/test
```

## Reset everything

From the app press `R` (unlock first), or:

```bash
token=$(linux-passkey-ctl unlock | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
linux-passkey-ctl --token "$token" reset
```

The reset asks for polkit approval. To remove the vault and key without the
service:

```bash
linux-passkey-uninstall --purge
```

## Collecting diagnostics

```bash
{
  echo "== os =="; cat /etc/os-release
  echo "== versions =="; passkeys --version 2>/dev/null || true
  echo "== status =="; linux-passkey-ctl status 2>&1 || true
  echo "== service =="; systemctl --user status passkeyd.service 2>&1 || true
  echo "== logs =="; journalctl --user -u passkeyd.service -n 50 --no-pager 2>&1 || true
  echo "== unit =="; systemctl --user cat passkeyd.service 2>&1 || true
  echo "== state =="; cat "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/state.json" 2>&1 || true
} > linux-passkey-diagnostics.txt
```

Remove private data before attaching the file to an issue.
