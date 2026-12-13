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

## Browser extension does not connect

1. Confirm the native messaging manifest exists:

   ```bash
   cat ~/.config/google-chrome/NativeMessagingHosts/org.linuxpasskey.host.json
   cat ~/.mozilla/native-messaging-hosts/org.linuxpasskey.host.json
   ```

2. Confirm the path in the manifest exists and is executable:

   ```bash
   ls -l ~/.local/bin/linux-passkey-native-host
   ```

3. Confirm the Chromium extension ID is
   `jdfojcmjpjgijldjgejfdjopdlmodcod`. Loading the extension from a different
   directory does not change the ID because the manifest pins a key, but
   editing the manifest can.

4. Restart the browser after writing the manifests. Chromium reads native
   messaging manifests at startup.

5. Check the extension’s service worker console for errors:
   `chrome://extensions` → your extension → **service worker**.

6. Confirm `passkeyd` is running and the socket exists:

   ```bash
   linux-passkey-ctl status
   ls -l "${XDG_RUNTIME_DIR:-/tmp}/linux-passkey/passkeyd.sock"
   ```

## Firefox says the add-on is not verified

Release Firefox will not install an unsigned `.xpi`. Use
`about:debugging#/runtime/this-firefox` → **Load Temporary Add-on**, or sign the
package through [Mozilla Add-ons](https://addons.mozilla.org/developers/). See
[BROWSER-EXTENSION.md](BROWSER-EXTENSION.md).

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
   pinned to `authenticatorAttachment: "platform"` need the extension loaded.
4. **Is the service running and reachable?**
   ```bash
   linux-passkey-ctl ping
   ```
5. **Did the daemon return `NotAllowedError`?** The approval was denied,
   cancelled, or timed out. Try again and complete the polkit prompt.
6. **Did the site require hardware attestation?** Linux Passkey uses `none` or
   `packed` self-attestation, which some relying parties reject for
   high-assurance accounts.

For page-level flows the extension shim only sees `navigator.credentials`
calls made from page JavaScript; conditional-mediation requests pass through
to the browser (whose conditional UI can then use the HID device).

Open the browser console and the extension’s service-worker console for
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

From the app press `R`, or:

```bash
linux-passkey-ctl reset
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
