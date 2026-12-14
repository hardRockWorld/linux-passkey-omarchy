#!/usr/bin/env python3
"""
uhid_authenticator — virtual FIDO2/CTAP2 HID authenticator for Linux Passkey.

passkeyd creates a virtual USB HID device through /dev/uhid that speaks the
FIDO HID transport (CTAPHID) and CTAP2/CBOR. Chrome and Firefox enumerate it
exactly like a hardware security key, so their *native* passkey prompts —
including login flows that never touch page JavaScript — route to Linux
Passkey. The actual credential work happens in passkeyd over its Unix socket;
this module is only the HID/CTAP transport and CBOR translation layer.

Requires access to /dev/uhid (see packaging/udev/99-linux-passkey-uhid.rules:
your user needs the `input` group). Standard library only.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import select
import socket
import struct
import sys
import threading
import time
from typing import Any, Callable

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

VENDOR_ID = 0x1209
PRODUCT_ID = 0x6C70
BUS_USB = 0x03
DEVICE_NAME = b"Linux Passkey Authenticator"
DEVICE_PHYS = b"usb-linuxpasskey-1/input0"
DEVICE_VERSION = 0x0001

REPORT_SIZE = 64

# FIDO HID report descriptor: usage page 0xF1D0, one 64-byte input report and
# one 64-byte output report, unnumbered (like real FIDO devices). Linux hidraw
# readers (libfido2, Chrome) expect the 64-byte CTAPHID packet at offset 0 of
# each report. Writers may prefix a report-ID byte on the hidraw side, which
# the kernel can pass through to uhid; UhidAuthenticator strips it when
# present. The CTAP core only ever sees 64-byte packets.
REPORT_DESCRIPTOR = bytes(
    [
        0x06, 0xD0, 0xF1,  # Usage Page (FIDO, 0xF1D0)
        0x09, 0x01,        # Usage (FIDO HID)
        0xA1, 0x01,        # Collection (Application)
        0x19, 0x01,        #   Usage Minimum (1)
        0x29, 0x40,        #   Usage Maximum (64)
        0x15, 0x00,        #   Logical Minimum (0)
        0x26, 0xFF, 0x00,  #   Logical Maximum (255)
        0x75, 0x08,        #   Report Size (8)
        0x95, 0x40,        #   Report Count (64)
        0x81, 0x02,        #   Input (Data,Var,Abs)
        0x75, 0x08,        #   Report Size (8)
        0x95, 0x40,        #   Report Count (64)
        0x91, 0x02,        #   Output (Data,Var,Abs)
        0xC0,              # End Collection
    ]
)

# Must match passkeyd's AAGUID so credentials look like one authenticator.
AAGUID = b"linux-passkey-v1"

BROADCAST_CID = 0xFFFFFFFF
MAX_MESSAGE = 2048  # advertised in GetInfo; matches libfido2's FIDO_MAXMSG

# CTAPHID opcodes (wire byte is opcode | 0x80 on the first packet).
CTAPHID_PING = 0x01
CTAPHID_MSG = 0x03
CTAPHID_LOCK = 0x04
CTAPHID_INIT = 0x06
CTAPHID_WINK = 0x08
CTAPHID_CBOR = 0x10
CTAPHID_CANCEL = 0x11
CTAPHID_KEEPALIVE = 0x3B
CTAPHID_ERROR = 0x3F

# CTAPHID_ERROR payload codes.
HID_ERR_INVALID_CMD = 0x01
HID_ERR_INVALID_PAR = 0x02
HID_ERR_INVALID_LEN = 0x03
HID_ERR_INVALID_SEQ = 0x04
HID_ERR_TIMEOUT = 0x05
HID_ERR_CHANNEL_BUSY = 0x06
HID_ERR_LOCK_REQUIRED = 0x0A
HID_ERR_INVALID_CHANNEL = 0x0B
HID_ERR_OTHER = 0x7F

# INIT response capability bits.
# 0x01 = WINK, 0x04 = CBOR; NMSG (0x08) is left off so hosts that probe
# with CTAP1/U2F messages still get a clean response instead of silence.
CAP_WINK = 0x01
CAP_CBOR = 0x04
CAP_NMSG = 0x00

# CTAP2 CBOR opcodes.
CTAP_MAKE_CREDENTIAL = 0x01
CTAP_GET_ASSERTION = 0x02
CTAP_GET_INFO = 0x04
CTAP_CLIENT_PIN = 0x06
CTAP_RESET = 0x07
CTAP_GET_NEXT_ASSERTION = 0x08
CTAP_BIO_ENROLLMENT = 0x09
CTAP_CREDENTIAL_MANAGEMENT = 0x0A
CTAP_SELECTION = 0x0B
CTAP_LARGE_BLOBS = 0x0C
CTAP_CONFIG = 0x0D

# CTAP2 status codes (see libfido2 <fido/err.h>).
CTAP_OK = 0x00
CTAP_INVALID_COMMAND = 0x01
CTAP_INVALID_PARAMETER = 0x02
CTAP_INVALID_CBOR = 0x12
CTAP_MISSING_PARAMETER = 0x14
CTAP_CREDENTIAL_EXCLUDED = 0x19
CTAP_NO_OPERATIONS = 0x25
CTAP_OPERATION_DENIED = 0x27
CTAP_NO_CREDENTIALS = 0x2E
CTAP_USER_ACTION_TIMEOUT = 0x2F
CTAP_PIN_REQUIRED = 0x36
CTAP_OTHER = 0x7F

KEEPALIVE_PROCESSING = 0x01
KEEPALIVE_UP_NEEDED = 0x02

DAEMON_TIMEOUT = 125.0

# uhid event types (linux/uhid.h, enum uhid_event_type).
UHID_DESTROY = 1
UHID_START = 2
UHID_STOP = 3
UHID_OPEN = 4
UHID_CLOSE = 5
UHID_OUTPUT = 6
UHID_GET_REPORT = 9
UHID_GET_REPORT_REPLY = 10
UHID_CREATE2 = 11
UHID_INPUT2 = 12
UHID_SET_REPORT = 13
UHID_SET_REPORT_REPLY = 14

def log(message: str) -> None:
    print(f"linux-passkey-hid: {message}", file=sys.stderr, flush=True)


DEBUG = os.environ.get("LINUX_PASSKEY_HID_DEBUG") == "1"


def debug(message: str) -> None:
    if DEBUG:
        log(f"debug: {time.strftime('%H:%M:%S')} {message}")


# --------------------------------------------------------------------------
# base64url helpers
# --------------------------------------------------------------------------


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(data: str | bytes) -> bytes:
    if isinstance(data, bytes):
        data = data.decode("ascii")
    text = str(data).strip()
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


# --------------------------------------------------------------------------
# Minimal CBOR codec (definite-length; enough for CTAP2)
# --------------------------------------------------------------------------


def _cbor_head(major: int, length: int, out: bytearray) -> None:
    if length < 24:
        out.append((major << 5) | length)
    elif length < 256:
        out.append((major << 5) | 24)
        out.append(length)
    elif length < 65536:
        out.append((major << 5) | 25)
        out.extend(length.to_bytes(2, "big"))
    elif length < 2**32:
        out.append((major << 5) | 26)
        out.extend(length.to_bytes(4, "big"))
    else:
        out.append((major << 5) | 27)
        out.extend(length.to_bytes(8, "big"))


def _cbor_write(value: Any, out: bytearray) -> None:
    if value is False:
        out.append(0xF4)
    elif value is True:
        out.append(0xF5)
    elif value is None:
        out.append(0xF6)
    elif isinstance(value, int):
        if value >= 0:
            _cbor_head(0, value, out)
        else:
            _cbor_head(1, -1 - value, out)
    elif isinstance(value, (bytes, bytearray)):
        _cbor_head(2, len(value), out)
        out.extend(bytes(value))
    elif isinstance(value, str):
        raw = value.encode("utf-8")
        _cbor_head(3, len(raw), out)
        out.extend(raw)
    elif isinstance(value, (list, tuple)):
        _cbor_head(4, len(value), out)
        for item in value:
            _cbor_write(item, out)
    elif isinstance(value, dict):
        _cbor_head(5, len(value), out)
        for key, item in value.items():
            _cbor_write(key, out)
            _cbor_write(item, out)
    else:
        raise TypeError(f"Unsupported CBOR value: {type(value)!r}")


def cbor_encode(value: Any) -> bytes:
    out = bytearray()
    _cbor_write(value, out)
    return bytes(out)


def _cbor_read(data: bytes, offset: int) -> tuple[Any, int]:
    if offset >= len(data):
        raise ValueError("Truncated CBOR value")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    info = initial & 0x1F

    if info < 24:
        length = info
    elif info == 24:
        if offset + 1 > len(data):
            raise ValueError("Truncated CBOR length")
        length = data[offset]
        offset += 1
    elif info == 25:
        if offset + 2 > len(data):
            raise ValueError("Truncated CBOR length")
        length = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
    elif info == 26:
        if offset + 4 > len(data):
            raise ValueError("Truncated CBOR length")
        length = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
    elif info == 27:
        if offset + 8 > len(data):
            raise ValueError("Truncated CBOR length")
        length = int.from_bytes(data[offset : offset + 8], "big")
        offset += 8
    else:
        raise ValueError("Unsupported CBOR additional information")

    if major == 0:
        return length, offset
    if major == 1:
        return -1 - length, offset
    if major == 2:
        if offset + length > len(data):
            raise ValueError("Truncated CBOR byte string")
        return data[offset : offset + length], offset + length
    if major == 3:
        if offset + length > len(data):
            raise ValueError("Truncated CBOR text string")
        return data[offset : offset + length].decode("utf-8"), offset + length
    if major == 4:
        items = []
        for _ in range(length):
            item, offset = _cbor_read(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        mapping: dict[Any, Any] = {}
        for _ in range(length):
            key, offset = _cbor_read(data, offset)
            item, offset = _cbor_read(data, offset)
            mapping[key] = item
        return mapping, offset
    if major == 7:
        if info == 20:
            return False, offset
        if info == 21:
            return True, offset
        if info == 22:
            return None, offset
        if info == 25:  # float16: not needed for CTAP, treat as unsupported
            raise ValueError("Unsupported CBOR float")
        raise ValueError("Unsupported CBOR simple value")
    raise ValueError(f"Unsupported CBOR major type: {major}")


def cbor_decode(data: bytes) -> Any:
    value, offset = _cbor_read(data, 0)
    if offset != len(data):
        raise ValueError("Trailing data after CBOR value")
    return value


# --------------------------------------------------------------------------
# Daemon client
# --------------------------------------------------------------------------


def default_socket_path(socket_path: str | None = None) -> str:
    if socket_path:
        return socket_path
    runtime = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
    return os.path.join(runtime, "linux-passkey", "passkeyd.sock")


def query_daemon(socket_path: str, request: dict[str, Any], timeout: float = DAEMON_TIMEOUT) -> dict[str, Any]:
    payload = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        sock.sendall(payload)
        buffer = bytearray()
        while b"\n" not in buffer and len(buffer) < 4 * 1024 * 1024:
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
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("passkeyd response must be a JSON object")
    return value


# --------------------------------------------------------------------------
# CTAPHID framing
# --------------------------------------------------------------------------


def fragment(cid: int, command: int, payload: bytes) -> list[bytes]:
    """Split a CTAPHID message into 64-byte HID reports."""
    packets: list[bytes] = []
    first_capacity = REPORT_SIZE - 7  # CID(4) + cmd(1) + length(2)
    if len(payload) <= first_capacity:
        packet = struct.pack(">I", cid) + bytes([0x80 | command]) + struct.pack(">H", len(payload))
        packet += payload
        packets.append(packet.ljust(REPORT_SIZE, b"\x00"))
        return packets

    offset = 0
    packet = struct.pack(">I", cid) + bytes([0x80 | command]) + struct.pack(">H", len(payload))
    packet += payload[:first_capacity]
    packets.append(packet)
    offset += first_capacity
    sequence = 0
    while offset < len(payload):
        chunk = payload[offset : offset + (REPORT_SIZE - 5)]
        packet = struct.pack(">I", cid) + bytes([sequence]) + chunk
        packets.append(packet.ljust(REPORT_SIZE, b"\x00"))
        offset += len(chunk)
        sequence += 1
        if sequence > 0x7F:
            raise ValueError("CTAPHID message too large")
    return packets


class _Reassembly:
    __slots__ = ("command", "length", "buffer", "next_seq")

    def __init__(self, command: int, length: int) -> None:
        self.command = command
        self.length = length
        self.buffer = bytearray()
        self.next_seq = 0


# --------------------------------------------------------------------------
# CTAP2 core
# --------------------------------------------------------------------------

DaemonQuery = Callable[[dict[str, Any]], dict[str, Any]]


class AuthenticatorCore:
    """CTAPHID/CTAP2 logic independent of the actual uhid device.

    `send_packet` receives one 64-byte HID report at a time. In production it
    writes UHID_INPUT2 events; in tests it collects packets.
    """

    def __init__(
        self,
        daemon_query: DaemonQuery,
        send_packet: Callable[[bytes], None],
    ) -> None:
        self._query = daemon_query
        self._send = send_packet
        self._channels: set[int] = set()
        self._reassemblies: dict[int, _Reassembly] = {}
        self._lock_owner: int | None = None
        self._lock_until = 0.0
        self._op_lock = threading.Lock()
        self._op_lock_owner: int | None = None
        self._current: dict[str, Any] | None = None
        self._op_counter = 0
        self._last_assertion: dict[str, Any] | None = None

    # -- low-level sending -------------------------------------------------

    def _send_message(self, cid: int, command: int, payload: bytes) -> None:
        debug(f"send cid=0x{cid:08x} cmd=0x{command:02x} len={len(payload)} head={payload[:16].hex()}")
        for packet in fragment(cid, command, payload):
            self._send(packet)

    def _send_error(self, cid: int, code: int) -> None:
        self._send_message(cid, CTAPHID_ERROR, bytes([code]))

    def _send_keepalive(self, cid: int) -> None:
        self._send_message(cid, CTAPHID_KEEPALIVE, bytes([KEEPALIVE_UP_NEEDED]))

    # -- entry point --------------------------------------------------------

    def handle_report(self, data: bytes) -> None:
        if len(data) < 5:
            return
        (cid,) = struct.unpack(">I", data[:4])
        debug(f"report cid=0x{cid:08x} byte4=0x{data[4]:02x} len={len(data)} head={data[:16].hex()}")

        state = self._reassemblies.get(cid)
        if state is not None:
            sequence = data[4]
            if sequence != state.next_seq or sequence > 0x7F:
                del self._reassemblies[cid]
                self._send_error(cid, HID_ERR_INVALID_SEQ)
                return
            state.buffer.extend(data[5:])
            state.next_seq += 1
            if len(state.buffer) >= state.length:
                payload = bytes(state.buffer[: state.length])
                command = state.command
                del self._reassemblies[cid]
                self._dispatch(cid, command, payload)
            return

        command_byte = data[4]
        if not (command_byte & 0x80):
            # Continuation without a first packet.
            self._send_error(cid, HID_ERR_INVALID_SEQ)
            return
        command = command_byte & 0x7F
        if len(data) < 7:
            self._send_error(cid, HID_ERR_INVALID_LEN)
            return
        (length,) = struct.unpack(">H", data[5:7])
        if length > MAX_MESSAGE:
            self._send_error(cid, HID_ERR_INVALID_LEN)
            return
        first = data[7:]
        if length <= len(first):
            self._dispatch(cid, command, bytes(first[:length]))
            return
        state = _Reassembly(command, length)
        state.buffer.extend(first)
        self._reassemblies[cid] = state

    # -- channel commands ----------------------------------------------------

    def _dispatch(self, cid: int, command: int, payload: bytes) -> None:
        if command == CTAPHID_INIT:
            self._handle_init(cid, payload)
            return
        if command == CTAPHID_CANCEL:
            self._handle_cancel(cid)
            return

        if cid == BROADCAST_CID or cid not in self._channels:
            self._send_error(cid if cid != BROADCAST_CID else BROADCAST_CID, HID_ERR_INVALID_CHANNEL)
            return

        if self._locked_by_other(cid) and command not in (CTAPHID_PING,):
            self._send_error(cid, HID_ERR_LOCK_REQUIRED)
            return

        if command == CTAPHID_PING:
            self._send_message(cid, CTAPHID_PING, payload)
            return
        if command == CTAPHID_WINK:
            self._send_message(cid, CTAPHID_WINK, b"")
            return
        if command == CTAPHID_LOCK:
            self._handle_lock(cid, payload)
            return
        if command == CTAPHID_MSG:
            # CTAP1/U2F: some hosts (Chrome) register over MSG even for
            # WebAuthn-originated requests. Supported via the daemon's
            # ctap_u2f_* operations.
            self._start_operation(cid, payload, kind="u2f")
            return
        if command == CTAPHID_CBOR:
            # GetInfo/Selection are fast and side-effect free. Answer them
            # synchronously even while another operation is waiting for the
            # user, so a second browser (or a re-probe) still recognises the
            # device instead of getting CTAPHID_ERR_CHANNEL_BUSY.
            if payload and payload[0] in (CTAP_GET_INFO, CTAP_SELECTION):
                op_id = f"hid-sync-{self._op_counter}-{secrets.token_hex(4)}"
                self._send_message(
                    cid, CTAPHID_CBOR, self._handle_cbor(cid, payload, op_id)
                )
                return
            self._start_operation(cid, payload)
            return
        self._send_error(cid, HID_ERR_INVALID_CMD)

    def _locked_by_other(self, cid: int) -> bool:
        if self._lock_owner is None or cid == self._lock_owner:
            return False
        if time.monotonic() >= self._lock_until:
            self._lock_owner = None
            return False
        return True

    def _handle_init(self, cid: int, payload: bytes) -> None:
        if len(payload) < 8:
            self._send_error(cid, HID_ERR_INVALID_LEN)
            return
        nonce = payload[:8]
        if cid == BROADCAST_CID:
            new_cid = secrets.randbits(32)
            while new_cid == 0 or new_cid == BROADCAST_CID or new_cid in self._channels:
                new_cid = secrets.randbits(32)
        elif cid in self._channels:
            new_cid = cid
        else:
            self._send_error(cid, HID_ERR_INVALID_CHANNEL)
            return
        self._channels.add(new_cid)
        # CTAPHID_INIT response: nonce(8) | assigned CID(4, BE) | protocol(1) |
        # major(1) | minor(1) | build(1) | capabilities(1) — 17 bytes total.
        # Answer on the channel INIT arrived on: hosts match INIT responses by
        # the broadcast CID (or the assigned CID for re-init) and read the
        # assigned CID from the payload.
        response = (
            nonce
            + struct.pack(">I", new_cid)
            + bytes([2, 2, 0, 0, CAP_WINK | CAP_CBOR])
        )
        self._send_message(cid, CTAPHID_INIT, response)

    def _handle_lock(self, cid: int, payload: bytes) -> None:
        timeout = payload[0] if payload else 0
        if timeout == 0:
            if self._lock_owner in (None, cid):
                self._lock_owner = None
                self._lock_until = 0.0
            self._send_message(cid, CTAPHID_LOCK, b"")
            return
        if self._lock_owner is None or self._lock_owner == cid:
            self._lock_owner = cid
            self._lock_until = time.monotonic() + timeout
            self._send_message(cid, CTAPHID_LOCK, b"")
            return
        if time.monotonic() >= self._lock_until:
            self._lock_owner = cid
            self._lock_until = time.monotonic() + timeout
            self._send_message(cid, CTAPHID_LOCK, b"")
            return
        self._send_error(cid, HID_ERR_LOCK_REQUIRED)

    def _handle_cancel(self, cid: int) -> None:
        current = self._current
        if current is None or current.get("cid") != cid:
            return
        current["cancelled"] = True
        request_id = current.get("requestId")
        if request_id:
            try:
                self._query({"op": "webauthn_cancel", "requestId": request_id})
            except Exception:
                pass

    # -- CBOR operations -----------------------------------------------------

    def _start_operation(self, cid: int, payload: bytes, kind: str = "cbor") -> None:
        if not self._op_lock.acquire(blocking=False):
            self._send_error(cid, HID_ERR_CHANNEL_BUSY)
            return
        self._op_counter += 1
        op_id = f"hid-{self._op_counter}-{secrets.token_hex(6)}"
        self._current = {"cid": cid, "requestId": op_id, "cancelled": False}
        self._op_lock_owner = cid
        worker = threading.Thread(
            target=self._run_operation,
            args=(cid, payload, op_id, kind),
            name="linux-passkey-ctap",
            daemon=True,
        )
        worker.start()

    def _run_operation(self, cid: int, payload: bytes, op_id: str, kind: str = "cbor") -> None:
        stop_keepalive = threading.Event()

        def keepalive_loop() -> None:
            while not stop_keepalive.wait(0.15):
                try:
                    self._send_keepalive(cid)
                except Exception:
                    return

        keepalive_thread = threading.Thread(target=keepalive_loop, daemon=True)
        keepalive_thread.start()
        try:
            if kind == "u2f":
                response = self._handle_u2f(payload, op_id)
            else:
                response = self._handle_cbor(cid, payload, op_id)
        except Exception as exc:  # never wedge the reader thread
            log(f"CTAP operation failed unexpectedly: {exc}")
            response = b"\x7f\x00" if kind == "u2f" else bytes([CTAP_OTHER])
        finally:
            stop_keepalive.set()
            keepalive_thread.join(timeout=1.0)
            # The operation lock was acquired by _start_operation; release it
            # directly (a `with` block would try to acquire it again and wedge).
            self._op_lock_owner = None
            if self._current and self._current.get("cid") == cid:
                self._current = None
            try:
                self._op_lock.release()
            except RuntimeError:
                pass
        try:
            self._send_message(cid, CTAPHID_MSG if kind == "u2f" else CTAPHID_CBOR, response)
        except Exception:
            pass

    # -- CTAP1/U2F over CTAPHID_MSG ------------------------------------------

    def _handle_u2f(self, apdu: bytes, op_id: str) -> bytes:
        # APDU: CLA INS P1 P2 Lc data[64+] (Le omitted by CTAPHID hosts)
        if len(apdu) < 5:
            return b"\x67\x00"  # wrong length
        ins = apdu[1]
        p1 = apdu[2]
        data = apdu[5:]
        if ins == 0x01:  # U2F_REGISTER, P1=0x03 (test of user presence)
            if len(data) < 64:
                return b"\x67\x00"
            app_param, challenge = data[:32], data[32:64]
            try:
                result = self._query(
                    {
                        "op": "ctap_u2f_register",
                        "requestId": op_id,
                        "appParam": b64u_encode(app_param),
                        "challengeParam": b64u_encode(challenge),
                        "timeout": 60,
                    }
                )
            except Exception as exc:
                log(f"U2F register daemon call failed: {exc}")
                return b"\x7f\x00"
            if not result.get("ok"):
                return self._u2f_error(result)
            try:
                key_handle = b64u_decode(str(result["keyHandle"]))
                public_key = b64u_decode(str(result["publicKey"]))
                certificate = b64u_decode(str(result["certificate"]))
                signature = b64u_decode(str(result["signature"]))
            except Exception:
                return b"\x7f\x00"
            body = b"\x05" + public_key + bytes([len(key_handle)]) + key_handle + certificate + signature
            return body + b"\x90\x00"

        if ins == 0x02:  # U2F_AUTHENTICATE
            if len(data) < 65:
                return b"\x67\x00"
            app_param, challenge = data[:32], data[32:64]
            key_handle = data[64:]
            mode = "check" if p1 == 0x07 else "sign"
            try:
                result = self._query(
                    {
                        "op": "ctap_u2f_authenticate",
                        "requestId": op_id,
                        "appParam": b64u_encode(app_param),
                        "challengeParam": b64u_encode(challenge),
                        "keyHandle": b64u_encode(key_handle),
                        "mode": mode,
                        "timeout": 60,
                    }
                )
            except Exception as exc:
                log(f"U2F authenticate daemon call failed: {exc}")
                return b"\x7f\x00"
            if mode == "check":
                if result.get("recognized") and result.get("rpMatch"):
                    return b"\x69\x85"  # recognized: needs user presence to sign
                return b"\x6a\x80"  # wrong data: unknown credential for this app
            if not result.get("ok"):
                return self._u2f_error(result)
            try:
                signature = b64u_decode(str(result["signature"]))
                counter = int(result.get("counter") or 0)
                presence = int(result.get("presence") or 1)
            except Exception:
                return b"\x7f\x00"
            return bytes([presence]) + counter.to_bytes(4, "big") + signature + b"\x90\x00"

        return b"\x6d\x00"  # INS not supported

    @staticmethod
    def _u2f_error(result: dict[str, Any]) -> bytes:
        if str(result.get("error") or "") == "NotAllowedError":
            return b"\x69\x85"  # conditions not satisfied (denied / no presence)
        if result.get("recognized") is False:
            return b"\x6a\x80"
        return b"\x7f\x00"

    def _handle_cbor(self, cid: int, payload: bytes, op_id: str) -> bytes:
        if not payload:
            return bytes([CTAP_INVALID_COMMAND])
        opcode = payload[0]
        params: Any = None
        if opcode in (CTAP_MAKE_CREDENTIAL, CTAP_GET_ASSERTION, CTAP_CLIENT_PIN, CTAP_CREDENTIAL_MANAGEMENT, CTAP_BIO_ENROLLMENT, CTAP_CONFIG, CTAP_LARGE_BLOBS):
            try:
                params = cbor_decode(payload[1:]) if len(payload) > 1 else {}
            except Exception:
                return bytes([CTAP_INVALID_CBOR])
            if not isinstance(params, dict):
                return bytes([CTAP_INVALID_PARAMETER])

        if opcode == CTAP_GET_INFO:
            return bytes([CTAP_OK]) + cbor_encode(self._get_info())
        if opcode == CTAP_SELECTION:
            # Firefox (authenticator-rs) sends CTAP 2.1 authenticatorSelection
            # right after GetInfo before MakeCredential/GetAssertion. Returning
            # CTAP_OK selects this virtual device so the actual WebAuthn call
            # proceeds immediately to the fingerprint/polkit prompt.
            return bytes([CTAP_OK])
        if opcode == CTAP_MAKE_CREDENTIAL:
            return self._make_credential(params, op_id)
        if opcode == CTAP_GET_ASSERTION:
            return self._get_assertion(cid, params, op_id, first=True)
        if opcode == CTAP_GET_NEXT_ASSERTION:
            return self._get_next_assertion(cid)
        if opcode == CTAP_CLIENT_PIN:
            return bytes([CTAP_INVALID_COMMAND])
        if opcode == CTAP_RESET:
            # Deliberately unsupported: never wipe the vault over HID.
            return bytes([CTAP_INVALID_COMMAND])
        return bytes([CTAP_INVALID_COMMAND])

    def _get_info(self) -> dict[Any, Any]:
        return {
            1: ["U2F_V2", "FIDO_2_0", "FIDO_2_1"],
            2: ["hmac-secret"],
            3: AAGUID,
            4: {
                "rk": True,
                "up": True,
                "uv": True,
                "plat": False,
                "credMgmt": False,
                # NOTE: do not add "clientPin": False here. Chrome's GetInfo
                # parser treats a present-but-false clientPin as "supported,
                # PIN not set" and then *requires* pinUvAuthProtocols (key
                # 0x06); without it the whole response is rejected and the
                # device falls back to U2F. Absent means "not supported".
            },
            5: MAX_MESSAGE,
            9: ["usb"],
            # Key 10 is the supported-algorithms list in the current GetInfo
            # mapping (older drafts used it for defaultCredProtect). Hosts
            # that require this key to recognise the device as FIDO2 (Chrome)
            # parse it as [{alg, type}, ...], matching libfido2.
            10: [
                {"alg": -7, "type": "public-key"},
                {"alg": -8, "type": "public-key"},
            ],
        }

    @staticmethod
    def _descriptor_list(value: Any) -> list[dict[str, Any]]:
        items = []
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    credential_id = item.get("id")
                    if isinstance(credential_id, (bytes, bytearray)):
                        items.append(
                            {
                                "id": b64u_encode(bytes(credential_id)),
                                "type": str(item.get("type") or "public-key"),
                            }
                        )
        return items

    @staticmethod
    def _extensions(value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            return {}
        result: dict[str, Any] = {}
        cred_protect = value.get("credProtect")
        if isinstance(cred_protect, int):
            result["credProtect"] = cred_protect
        hmac_secret = value.get("hmac-secret")
        if hmac_secret is True:
            result["hmac-secret"] = {}
        elif isinstance(hmac_secret, dict):
            converted: dict[str, Any] = {}
            for key in (1, 2):
                salt = hmac_secret.get(key)
                if isinstance(salt, (bytes, bytearray)):
                    converted[str(key)] = b64u_encode(bytes(salt))
            result["hmac-secret"] = converted
        return result

    def _make_credential(self, params: dict[Any, Any], op_id: str) -> bytes:
        if 8 in params:  # pinUvAuthParam: we have no PIN layer
            return bytes([CTAP_PIN_REQUIRED])
        client_data_hash = params.get(1)
        rp = params.get(2)
        user = params.get(3)
        pub_key_params = params.get(4)
        if not isinstance(client_data_hash, (bytes, bytearray)) or not isinstance(rp, dict) or not isinstance(user, dict):
            return bytes([CTAP_MISSING_PARAMETER])

        algs: list[int] = []
        if isinstance(pub_key_params, list):
            for item in pub_key_params:
                if isinstance(item, dict) and item.get("alg") in (-7, -8):
                    algs.append(int(item["alg"]))
        if not algs:
            return bytes([CTAP_INVALID_PARAMETER])

        user_id = user.get("id")
        if not isinstance(user_id, (bytes, bytearray)):
            return bytes([CTAP_MISSING_PARAMETER])

        options = params.get(7) if isinstance(params.get(7), dict) else {}
        request: dict[str, Any] = {
            "op": "ctap_make_credential",
            "requestId": op_id,
            "clientDataHash": b64u_encode(bytes(client_data_hash)),
            "rpId": str(rp.get("id") or ""),
            "rpName": str(rp.get("name") or rp.get("id") or ""),
            "userId": b64u_encode(bytes(user_id)),
            "userName": str(user.get("name") or ""),
            "displayName": str(user.get("displayName") or user.get("name") or ""),
            "algs": algs,
            "excludeCredentialIds": [item["id"] for item in self._descriptor_list(params.get(5))],
            "extensions": self._extensions(params.get(6)),
            "options": {
                "rk": bool(options.get("rk", True)),
                "up": bool(options.get("up", True)),
                "uv": bool(options.get("uv", False)),
            },
            "timeout": 60,
        }
        try:
            result = self._query(request)
        except Exception as exc:
            log(f"makeCredential daemon call failed: {exc}")
            return bytes([CTAP_OTHER])
        status = self._status_for(result)
        if status != CTAP_OK:
            return bytes([status])
        try:
            # CTAP2 MakeCredential response: {1: fmt, 2: authData, 3: attStmt}
            # (not the attestation-object key order).
            response = {
                1: str(result.get("attestationFormat") or "none"),
                2: b64u_decode(str(result.get("authenticatorData") or "")),
                3: cbor_decode(b64u_decode(str(result.get("attestationStatement") or ""))),
            }
        except Exception:
            return bytes([CTAP_OTHER])
        return bytes([CTAP_OK]) + cbor_encode(response)

    def _get_assertion(self, cid: int, params: dict[Any, Any], op_id: str, first: bool = True) -> bytes:
        if 6 in params:  # pinUvAuthParam
            return bytes([CTAP_PIN_REQUIRED])
        rp_id = params.get(1)
        client_data_hash = params.get(2)
        if not isinstance(rp_id, str) or not isinstance(client_data_hash, (bytes, bytearray)):
            return bytes([CTAP_MISSING_PARAMETER])

        options = params.get(5) if isinstance(params.get(5), dict) else {}
        request: dict[str, Any] = {
            "op": "ctap_get_assertion",
            "requestId": op_id,
            "rpId": rp_id,
            "clientDataHash": b64u_encode(bytes(client_data_hash)),
            "allowCredentialIds": [item["id"] for item in self._descriptor_list(params.get(3))],
            "extensions": self._extensions(params.get(4)),
            "options": {
                "up": bool(options.get("up", True)),
                "uv": bool(options.get("uv", False)),
            },
            "timeout": 60,
        }
        try:
            result = self._query(request)
        except Exception as exc:
            log(f"getAssertion daemon call failed: {exc}")
            return bytes([CTAP_OTHER])
        status = self._status_for(result)
        if status != CTAP_OK:
            return bytes([status])

        credential_ids = result.get("credentialIds") or []
        if first:
            self._last_assertion = {
                "cid": cid,
                "params": params,
                "credentialIds": [str(item) for item in credential_ids],
                "index": 0,
            }

        response: dict[Any, Any] = {
            1: {
                "id": b64u_decode(str(result.get("credentialId") or "")),
                "type": "public-key",
            },
            2: b64u_decode(str(result.get("authenticatorData") or "")),
            3: b64u_decode(str(result.get("signature") or "")),
        }
        user_handle = result.get("userHandle")
        if user_handle:
            try:
                user_entity: dict[str, Any] = {"id": b64u_decode(str(user_handle))}
                username = str(result.get("username") or "").strip()
                display_name = str(result.get("displayName") or "").strip()
                if username:
                    user_entity["name"] = username
                if display_name:
                    user_entity["displayName"] = display_name
                response[4] = user_entity
            except Exception:
                pass
        match_count = result.get("matchCount")
        if isinstance(match_count, int) and match_count > 1 and not options.get("up", True):
            response[5] = match_count
        return bytes([CTAP_OK]) + cbor_encode(response)

    def _get_next_assertion(self, cid: int) -> bytes:
        context = self._last_assertion
        if not context or context.get("cid") != cid:
            return bytes([CTAP_NO_OPERATIONS])
        credential_ids = context.get("credentialIds") or []
        index = int(context.get("index", 0)) + 1
        if index >= len(credential_ids):
            return bytes([CTAP_NO_OPERATIONS])
        context["index"] = index

        params = dict(context.get("params") or {})
        params[3] = [{"id": b64u_decode(credential_ids[index]), "type": "public-key"}]
        op_id = f"hid-next-{self._op_counter}-{secrets.token_hex(4)}"
        return self._get_assertion(cid, params, op_id, first=False)

    @staticmethod
    def _status_for(result: dict[str, Any]) -> int:
        if result.get("ok"):
            return CTAP_OK
        status = result.get("ctapStatus")
        if isinstance(status, int) and 0 < status <= 0xDF:
            return status
        error_names = {
            "CredentialExcluded": CTAP_CREDENTIAL_EXCLUDED,
            "NoCredentials": CTAP_NO_CREDENTIALS,
            "OperationDenied": CTAP_OPERATION_DENIED,
            "InvalidStateError": CTAP_CREDENTIAL_EXCLUDED,
            "NotAllowedError": CTAP_OPERATION_DENIED,
            "NotSupportedError": 0x26,
        }
        return error_names.get(str(result.get("error") or ""), CTAP_OTHER)


# --------------------------------------------------------------------------
# uhid device
# --------------------------------------------------------------------------


def _pad(value: bytes, size: int) -> bytes:
    return value[:size].ljust(size, b"\x00")


def pack_create2(
    name: bytes,
    phys: bytes,
    uniq: bytes,
    descriptor: bytes,
    bus: int = BUS_USB,
    vendor: int = VENDOR_ID,
    product: int = PRODUCT_ID,
    version: int = DEVICE_VERSION,
    country: int = 0,
) -> bytes:
    # struct uhid_event { __u32 type; union { struct uhid_create2_req } }
    # packed layout: name[128], phys[64], uniq[64], rd_size u16, bus u16,
    # vendor/product/version/country u32 each, rd_data[].
    return (
        struct.pack("<I", UHID_CREATE2)
        + _pad(name, 128)
        + _pad(phys, 64)
        + _pad(uniq, 64)
        + struct.pack("<HHIII", len(descriptor), bus, vendor, product, version)
        + struct.pack("<I", country)
        + descriptor
    )


def pack_input2(data: bytes) -> bytes:
    return struct.pack("<IH", UHID_INPUT2, len(data)) + data


def pack_get_report_reply(report_id: int, error: int, data: bytes) -> bytes:
    # uhid_get_report_reply_req { __u32 id; __u16 err; __u16 size; __u8 data[] }
    return struct.pack("<IIHH", UHID_GET_REPORT_REPLY, report_id, error, len(data)) + data


def pack_set_report_reply(report_id: int, error: int) -> bytes:
    # uhid_set_report_reply_req { __u32 id; __u16 err }
    return struct.pack("<IIH", UHID_SET_REPORT_REPLY, report_id, error)


def parse_event(buffer: bytes) -> tuple[int, dict[str, Any]]:
    if len(buffer) < 4:
        return -1, {}
    (event_type,) = struct.unpack("<I", buffer[:4])
    payload = buffer[4:]
    if event_type == UHID_OUTPUT:
        # uhid_output_req { __u8 data[4096]; __u16 size; __u8 rtype }
        size = struct.unpack("<H", payload[4096:4098])[0] if len(payload) >= 4098 else 0
        rtype = payload[4098] if len(payload) > 4098 else 0
        return event_type, {"data": payload[:size], "size": size, "rtype": rtype}
    if event_type == UHID_GET_REPORT:
        # uhid_get_report_req { __u32 id; __u8 rnum; __u8 rtype }
        report_id = struct.unpack("<I", payload[:4])[0] if len(payload) >= 4 else 0
        return event_type, {
            "id": report_id,
            "rnum": payload[4] if len(payload) > 4 else 0,
            "rtype": payload[5] if len(payload) > 5 else 0,
        }
    if event_type == UHID_SET_REPORT:
        # uhid_set_report_req { __u32 id; __u8 rnum; __u8 rtype; __u16 size; data }
        report_id = struct.unpack("<I", payload[:4])[0] if len(payload) >= 4 else 0
        size = struct.unpack("<H", payload[6:8])[0] if len(payload) >= 8 else 0
        return event_type, {
            "id": report_id,
            "rnum": payload[4] if len(payload) > 4 else 0,
            "rtype": payload[5] if len(payload) > 5 else 0,
            "size": size,
            "data": payload[8 : 8 + size],
        }
    return event_type, {}


class UhidAuthenticator:
    """Owns the /dev/uhid fd, device creation, and the kernel event loop."""

    def __init__(
        self,
        socket_path: str | None = None,
        device_path: str = "/dev/uhid",
        daemon_query: DaemonQuery | None = None,
    ) -> None:
        self.socket_path = default_socket_path(socket_path)
        self.device_path = device_path
        self._fd: int | None = None
        self._write_lock = threading.Lock()
        self._stop = threading.Event()
        self._reader_thread: threading.Thread | None = None
        query = daemon_query or (lambda req: query_daemon(self.socket_path, req))
        self.core = AuthenticatorCore(query, self._write_report)

    @property
    def active(self) -> bool:
        return self._fd is not None

    def start(self) -> None:
        fd = os.open(self.device_path, os.O_RDWR | os.O_NONBLOCK)
        self._fd = fd
        self._write(pack_create2(DEVICE_NAME, DEVICE_PHYS, b"", REPORT_DESCRIPTOR))
        self._reader_thread = threading.Thread(target=self._event_loop, name="linux-passkey-uhid", daemon=True)
        self._reader_thread.start()
        log(f"virtual FIDO2 HID device created ({DEVICE_NAME.decode()} {VENDOR_ID:04x}:{PRODUCT_ID:04x})")

    def stop(self) -> None:
        self._stop.set()
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=2)
        if self._fd is not None:
            try:
                self._write(struct.pack("<I", UHID_DESTROY))
            except Exception:
                pass
            try:
                os.close(self._fd)
            except Exception:
                pass
            self._fd = None

    def _write(self, data: bytes) -> None:
        if self._fd is None:
            raise RuntimeError("uhid device is not open")
        view = memoryview(data)
        while view:
            written = os.write(self._fd, view)
            view = view[written:]

    def _write_report(self, packet: bytes) -> None:
        with self._write_lock:
            self._write(pack_input2(packet))

    def _event_loop(self) -> None:
        fd = self._fd
        assert fd is not None
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([fd], [], [], 0.5)
            except (OSError, ValueError):
                break
            if not ready:
                continue
            try:
                buffer = os.read(fd, 8192)
            except BlockingIOError:
                continue
            except OSError as exc:
                log(f"uhid read failed: {exc}")
                break
            if not buffer:
                continue
            event_type, payload = parse_event(buffer)
            debug(f"uhid event type={event_type} bytes={len(buffer)} payload_keys={list(payload)}")
            try:
                if event_type == UHID_OUTPUT:
                    data = payload.get("data") or b""
                    if len(data) > REPORT_SIZE:
                        data = data[1:]  # strip the report-ID byte
                    if data:
                        self.core.handle_report(bytes(data[:REPORT_SIZE]))
                elif event_type == UHID_GET_REPORT:
                    with self._write_lock:
                        self._write(pack_get_report_reply(int(payload.get("id", 0)), 0, b""))
                elif event_type == UHID_SET_REPORT:
                    with self._write_lock:
                        self._write(pack_set_report_reply(int(payload.get("id", 0)), 0))
            except Exception as exc:
                log(f"uhid event handling failed (type={event_type}): {exc}")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    socket_path: str | None = None
    device_path = "/dev/uhid"
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--socket" and index + 1 < len(args):
            socket_path = args[index + 1]
            index += 2
        elif arg == "--device" and index + 1 < len(args):
            device_path = args[index + 1]
            index += 2
        elif arg in ("-h", "--help"):
            print("Usage: uhid_authenticator.py [--socket PATH] [--device /dev/uhid]")
            return 0
        else:
            print(f"Unknown argument: {arg}", file=sys.stderr)
            return 2

    authenticator = UhidAuthenticator(socket_path, device_path)
    try:
        authenticator.start()
    except Exception as exc:
        log(f"could not create virtual HID device: {exc}")
        return 1
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        authenticator.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
