#!/usr/bin/env python3
"""WebExtension Native Messaging host forwarding browser WebAuthn calls to passkeyd."""

import json
import os
import socket
import struct
import sys
from pathlib import Path

SOCKET_PATH = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / "linux-passkey" / "passkeyd.sock"


def read_message() -> dict | None:
    raw_len = sys.stdin.buffer.read(4)
    if len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    body = sys.stdin.buffer.read(msg_len)
    return json.loads(body.decode("utf-8"))


def write_message(msg: dict) -> None:
    encoded = json.dumps(msg).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(encoded)) + encoded)
    sys.stdout.buffer.flush()


def main() -> None:
    while True:
        req = read_message()
        if req is None:
            break
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.connect(str(SOCKET_PATH))
                sock.sendall(json.dumps(req).encode("utf-8"))
                resp = json.loads(sock.recv(65536).decode("utf-8"))
        except Exception as exc:
            resp = {"ok": False, "fallback": True, "error": str(exc)}
        write_message(resp)


if __name__ == "__main__":
    main()
