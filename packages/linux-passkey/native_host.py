#!/usr/bin/env python3
"""
WebExtension native messaging host for Linux Passkey.

The browser starts this process and speaks the native-messaging framing
(a 4-byte little-endian length followed by UTF-8 JSON). Each request is
forwarded to the user's passkeyd over a Unix socket using newline-delimited
JSON, and the reply is written back in native-messaging framing.

Kept dependency-free so it works with the system Python.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
from pathlib import Path
from typing import Any

SOCKET_PATH = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / "linux-passkey" / "passkeyd.sock"

MAX_NATIVE_MESSAGE = 1024 * 1024
MAX_SOCKET_MESSAGE = 4 * 1024 * 1024
SOCKET_TIMEOUT = 120.0


def read_exact(stream: Any, size: int) -> bytes | None:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(size - len(chunks))
        if not chunk:
            return None
        chunks.extend(chunk)
    return bytes(chunks)


def read_message() -> dict[str, Any] | None:
    raw_len = read_exact(sys.stdin.buffer, 4)
    if raw_len is None:
        return None
    (msg_len,) = struct.unpack("<I", raw_len)
    if msg_len == 0 or msg_len > MAX_NATIVE_MESSAGE:
        raise ValueError(f"Invalid native message length: {msg_len}")
    body = read_exact(sys.stdin.buffer, msg_len)
    if body is None:
        return None
    value = json.loads(body.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Native message must be a JSON object")
    return value


def write_message(message: dict[str, Any]) -> None:
    encoded = json.dumps(message, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(encoded)) + encoded)
    sys.stdout.buffer.flush()


def query_daemon(request: dict[str, Any]) -> dict[str, Any]:
    payload = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(SOCKET_TIMEOUT)
        sock.connect(str(SOCKET_PATH))
        sock.sendall(payload)

        buffer = bytearray()
        while b"\n" not in buffer and len(buffer) < MAX_SOCKET_MESSAGE:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buffer.extend(chunk)

    raw = bytes(buffer).split(b"\n", 1)[0].strip()
    if not raw:
        raise ValueError("Empty response from passkeyd")
    response = json.loads(raw.decode("utf-8"))
    if not isinstance(response, dict):
        raise ValueError("passkeyd response must be a JSON object")
    return response


def main() -> int:
    while True:
        try:
            request = read_message()
        except Exception as exc:
            write_message({"ok": False, "fallback": True, "error": f"invalid_request: {exc}"})
            return 1

        if request is None:
            break

        try:
            response = query_daemon(request)
        except FileNotFoundError:
            response = {
                "ok": False,
                "fallback": True,
                "error": "passkeyd_unavailable",
                "message": "passkeyd.sock not found",
            }
        except ConnectionRefusedError:
            response = {
                "ok": False,
                "fallback": True,
                "error": "passkeyd_unavailable",
                "message": "passkeyd is not running",
            }
        except Exception as exc:
            response = {
                "ok": False,
                "fallback": True,
                "error": "passkeyd_unavailable",
                "message": str(exc),
            }

        write_message(response)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
