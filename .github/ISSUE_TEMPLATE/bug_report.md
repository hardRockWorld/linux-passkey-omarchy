---
name: Bug report
about: Report something that does not work
title: ""
labels: bug
assignees: ""
---

### What happened?

A clear description of the problem.

### What did you expect?

A clear description of what you expected instead.

### Steps to reproduce

1.
2.
3.

### Environment

- Distribution and version:
- Desktop / compositor:
- Browser and version:
- Linux Passkey version (`passkeys` window or release tag):
- Install method (release tarball / Arch package / source):

### Diagnostics

```text
$ linux-passkey-ctl status
$ systemctl --user status passkeyd.service
$ journalctl --user -u passkeyd.service -n 50 --no-pager
```

Paste the output, but remove anything private first.
