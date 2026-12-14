#!/usr/bin/env python3
"""Tests for the virtual FIDO2 HID authenticator transport (uhid_authenticator)."""

from __future__ import annotations

import importlib.util
import struct
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "packages" / "linux-passkey" / "uhid_authenticator.py"

spec = importlib.util.spec_from_file_location("uhid_authenticator", MODULE_PATH)
uhid = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules["uhid_authenticator"] = uhid
spec.loader.exec_module(uhid)


def collect_payload(packets: list[bytes]) -> tuple[int, int, bytes]:
    """Reassemble one CTAPHID message from captured 64-byte reports."""
    data_packets = [p for p in packets if p[4] != (0x80 | uhid.CTAPHID_KEEPALIVE)]
    assert data_packets, "no response packets captured"
    first = data_packets[0]
    (cid,) = struct.unpack(">I", first[:4])
    command = first[4] & 0x7F
    (length,) = struct.unpack(">H", first[5:7])
    body = bytearray(first[7:64])
    index = 1
    while len(body) < length:
        body.extend(data_packets[index][5:64])
        index += 1
    return cid, command, bytes(body[:length])


def collect_messages(packets: list[bytes]) -> list[tuple[int, int, bytes]]:
    """Reassemble every CTAPHID message in `packets`, grouped by channel."""
    messages: list[tuple[int, int, bytes]] = []
    index = 0
    while index < len(packets):
        first = packets[index]
        if first[4] == (0x80 | uhid.CTAPHID_KEEPALIVE):
            index += 1
            continue
        (cid,) = struct.unpack(">I", first[:4])
        command = first[4] & 0x7F
        (length,) = struct.unpack(">H", first[5:7])
        body = bytearray(first[7:64])
        index += 1
        while len(body) < length and index < len(packets):
            body.extend(packets[index][5:64])
            index += 1
        messages.append((cid, command, bytes(body[:length])))
    return messages


def open_channel(core, sent: list[bytes]) -> int:
    sent.clear()
    for packet in uhid.fragment(
        uhid.BROADCAST_CID, uhid.CTAPHID_INIT, b"\x01\x02\x03\x04\x05\x06\x07\x08"
    ):
        core.handle_report(packet)
    _, _, payload = collect_payload(sent)
    return struct.unpack(">I", payload[8:12])[0]


class FakeDaemon:
    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.lock = threading.Lock()

    def __call__(self, request: dict) -> dict:
        with self.lock:
            self.requests.append(request)
        op = request.get("op")
        if op == "ctap_make_credential":
            return {
                "ok": True,
                "credentialId": uhid.b64u_encode(b"C" * 32),
                "attestationFormat": "packed",
                "attestationStatement": uhid.b64u_encode(
                    uhid.cbor_encode({"alg": -7, "sig": b"S" * 71})
                ),
                "authenticatorData": uhid.b64u_encode(b"A" * 37),
                "transports": ["usb"],
            }
        if op == "ctap_get_assertion":
            return {
                "ok": True,
                "credentialId": uhid.b64u_encode(b"C" * 32),
                "authenticatorData": uhid.b64u_encode(b"A" * 37),
                "signature": uhid.b64u_encode(b"S" * 71),
                "userHandle": uhid.b64u_encode(b"user-handle"),
                "username": "alice",
                "displayName": "Alice",
                "matchCount": 1,
                "credentialIds": [uhid.b64u_encode(b"C" * 32)],
            }
        if op == "ctap_u2f_register":
            return {
                "ok": True,
                "keyHandle": uhid.b64u_encode(b"K" * 32),
                "publicKey": uhid.b64u_encode(b"\x04" + b"P" * 64),
                "certificate": uhid.b64u_encode(b"cert-der-bytes"),
                "signature": uhid.b64u_encode(b"S" * 71),
            }
        if op == "ctap_u2f_authenticate":
            if request.get("keyHandle") == uhid.b64u_encode(b"K" * 32):
                return {
                    "ok": True,
                    "recognized": True,
                    "rpMatch": True,
                    "presence": 1,
                    "counter": 3,
                    "signature": uhid.b64u_encode(b"S" * 71),
                }
            return {"ok": False, "recognized": False, "error": "WrongData"}
        if op == "webauthn_cancel":
            return {"ok": True}
        return {"ok": False, "error": "UnknownOp"}


class CoreHarness:
    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.daemon = FakeDaemon()
        self.core = uhid.AuthenticatorCore(self.daemon, self.sent.append)
        self.cid = self.init_channel()

    def init_channel(self) -> int:
        for packet in uhid.fragment(
            uhid.BROADCAST_CID, uhid.CTAPHID_INIT, b"\x01\x02\x03\x04\x05\x06\x07\x08"
        ):
            self.core.handle_report(packet)
        cid, command, payload = collect_payload(self.sent)
        assert command == uhid.CTAPHID_INIT
        assert payload[:8] == b"\x01\x02\x03\x04\x05\x06\x07\x08"
        self.sent.clear()
        return struct.unpack(">I", payload[8:12])[0]

    def transact_cbor(self, payload: bytes, timeout: float = 5.0) -> bytes:
        self.sent.clear()
        for packet in uhid.fragment(self.cid, uhid.CTAPHID_CBOR, payload):
            self.core.handle_report(packet)
        deadline = time.time() + timeout
        while time.time() < deadline:
            data_packets = [p for p in self.sent if p[4] != (0x80 | uhid.CTAPHID_KEEPALIVE)]
            if data_packets:
                _, _, body = collect_payload(self.sent)
                return body
            time.sleep(0.02)
        raise AssertionError("no CBOR response within timeout")

    def transact_u2f(self, apdu: bytes, timeout: float = 5.0) -> bytes:
        self.sent.clear()
        for packet in uhid.fragment(self.cid, uhid.CTAPHID_MSG, apdu):
            self.core.handle_report(packet)
        deadline = time.time() + timeout
        while time.time() < deadline:
            data_packets = [p for p in self.sent if p[4] != (0x80 | uhid.CTAPHID_KEEPALIVE)]
            if data_packets:
                _, _, body = collect_payload(self.sent)
                return body
            time.sleep(0.02)
        raise AssertionError("no U2F response within timeout")


class UhidPackingTests(unittest.TestCase):
    def test_create2_layout(self) -> None:
        event = uhid.pack_create2(b"Name", b"phys", b"", uhid.REPORT_DESCRIPTOR)
        self.assertEqual(struct.unpack("<I", event[:4])[0], uhid.UHID_CREATE2)
        self.assertEqual(event[4:8], b"Name")
        self.assertEqual(event[132:136], b"phys")
        rd_size, bus, vendor, product = struct.unpack("<HHII", event[260:272])
        self.assertEqual(rd_size, len(uhid.REPORT_DESCRIPTOR))
        self.assertEqual(bus, uhid.BUS_USB)
        self.assertEqual(vendor, uhid.VENDOR_ID)
        self.assertEqual(product, uhid.PRODUCT_ID)
        self.assertEqual(event[280 : 280 + rd_size], uhid.REPORT_DESCRIPTOR)

    def test_descriptor_uses_fido_usage_page(self) -> None:
        # libfido2/Firefox discovery requires the FIDO usage page 0xF1D0.
        self.assertEqual(uhid.REPORT_DESCRIPTOR[:3], bytes([0x06, 0xD0, 0xF1]))

    def test_input2_layout(self) -> None:
        packed = uhid.pack_input2(b"\x01\x02\x03")
        self.assertEqual(struct.unpack("<IH", packed[:6]), (uhid.UHID_INPUT2, 3))
        self.assertEqual(packed[6:], b"\x01\x02\x03")

    def test_parse_output_event(self) -> None:
        payload = bytearray(4100)
        payload[:4] = b"PKT!"
        struct.pack_into("<H", payload, 4096, 4)
        payload[4098] = 1
        event = struct.pack("<I", uhid.UHID_OUTPUT) + bytes(payload)
        event_type, parsed = uhid.parse_event(event)
        self.assertEqual(event_type, uhid.UHID_OUTPUT)
        self.assertEqual(parsed["data"], b"PKT!")
        self.assertEqual(parsed["rtype"], 1)


class FragmentationTests(unittest.TestCase):
    def test_small_payload_single_packet(self) -> None:
        packets = uhid.fragment(0x11223344, uhid.CTAPHID_PING, b"hello")
        self.assertEqual(len(packets), 1)
        self.assertEqual(len(packets[0]), 64)
        self.assertEqual(packets[0][4], 0x80 | uhid.CTAPHID_PING)
        self.assertEqual(struct.unpack(">H", packets[0][5:7])[0], 5)

    def test_large_payload_continuation_sequences(self) -> None:
        payload = bytes(range(256)) * 2
        packets = uhid.fragment(0x11223344, uhid.CTAPHID_CBOR, payload)
        self.assertTrue(all(len(p) == 64 for p in packets))
        self.assertEqual(packets[1][4], 0)
        self.assertEqual(packets[2][4], 1)


class CoreProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = CoreHarness()

    def test_ping_echoes_payload(self) -> None:
        self.harness.sent.clear()
        for packet in uhid.fragment(self.harness.cid, uhid.CTAPHID_PING, b"ping-data"):
            self.harness.core.handle_report(packet)
        self.assertEqual(self.harness.sent[0][7:16], b"ping-data")

    def test_get_info_shape(self) -> None:
        body = self.harness.transact_cbor(bytes([uhid.CTAP_GET_INFO]))
        self.assertEqual(body[0], 0)
        info = uhid.cbor_decode(body[1:])
        self.assertIn("FIDO_2_0", info[1])
        self.assertEqual(info[3], b"linux-passkey-v1")
        options = info[4]
        self.assertTrue(options["rk"])
        self.assertTrue(options["up"])
        self.assertTrue(options["uv"])
        # Regression: Chrome rejects GetInfo when clientPin is present but
        # pinUvAuthProtocols (key 6) is absent, falling back to U2F.
        self.assertNotIn("clientPin", options)
        self.assertNotIn(6, info)
        # Key 10 must be the algorithms array in the current mapping.
        self.assertEqual(
            info[10],
            [
                {"alg": -7, "type": "public-key"},
                {"alg": -8, "type": "public-key"},
            ],
        )

    def test_make_credential_key_order(self) -> None:
        request = bytes([uhid.CTAP_MAKE_CREDENTIAL]) + uhid.cbor_encode(
            {
                1: b"H" * 32,
                2: {"id": "example.com", "name": "Example"},
                3: {"id": b"user-handle", "name": "alice", "displayName": "Alice"},
                4: [{"type": "public-key", "alg": -7}],
                7: {"rk": True, "up": True, "uv": True},
            }
        )
        body = self.harness.transact_cbor(request)
        self.assertEqual(body[0], 0)
        response = uhid.cbor_decode(body[1:])
        # CTAP2 response order: 1=fmt, 2=authData, 3=attStmt.
        self.assertEqual(response[1], "packed")
        self.assertEqual(response[2], b"A" * 37)
        self.assertEqual(response[3], {"alg": -7, "sig": b"S" * 71})
        daemon_request = self.harness.daemon.requests[-1]
        self.assertEqual(daemon_request["op"], "ctap_make_credential")
        self.assertEqual(uhid.b64u_decode(daemon_request["clientDataHash"]), b"H" * 32)

    def test_get_assertion(self) -> None:
        request = bytes([uhid.CTAP_GET_ASSERTION]) + uhid.cbor_encode(
            {
                1: "example.com",
                2: b"H" * 32,
                3: [{"id": b"C" * 32, "type": "public-key"}],
                5: {"up": True, "uv": True},
            }
        )
        body = self.harness.transact_cbor(request)
        self.assertEqual(body[0], 0)
        response = uhid.cbor_decode(body[1:])
        self.assertEqual(response[1], {"id": b"C" * 32, "type": "public-key"})
        self.assertEqual(response[2], b"A" * 37)
        self.assertEqual(response[3], b"S" * 71)
        self.assertEqual(response[4], {"id": b"user-handle", "name": "alice", "displayName": "Alice"})

    def test_selection_command_returns_ok(self) -> None:
        body = self.harness.transact_cbor(bytes([uhid.CTAP_SELECTION]))
        self.assertEqual(body, bytes([uhid.CTAP_OK]))

    def test_init_capabilities_advertise_cbor_without_lock(self) -> None:
        self.harness.sent.clear()
        for packet in uhid.fragment(
            uhid.BROADCAST_CID, uhid.CTAPHID_INIT, b"\x01\x02\x03\x04\x05\x06\x07\x08"
        ):
            self.harness.core.handle_report(packet)
        _, _, payload = collect_payload(self.harness.sent)
        self.assertEqual(payload[16], uhid.CAP_WINK | uhid.CAP_CBOR)
        self.assertEqual(uhid.CAP_CBOR, 0x04)

    def test_get_info_answers_while_another_operation_waits(self) -> None:
        # A browser whose dialog is closed without a CANCEL can leave an
        # operation pending for its full timeout. A second browser must still
        # be able to discover the device (GetInfo) instead of seeing BUSY.
        sent: list[bytes] = []
        gate = threading.Event()

        def daemon(request: dict) -> dict:
            if request.get("op") == "ctap_get_assertion":
                gate.wait(5)
                return {"ok": False, "ctapStatus": 0x2E, "error": "NoCredentials"}
            return {"ok": True}

        core = uhid.AuthenticatorCore(daemon, sent.append)
        first_cid = open_channel(core, sent)
        second_cid = open_channel(core, sent)

        params = uhid.cbor_encode({1: "example.com", 2: b"h" * 32})
        for packet in uhid.fragment(
            first_cid, uhid.CTAPHID_CBOR, bytes([uhid.CTAP_GET_ASSERTION]) + params
        ):
            core.handle_report(packet)
        time.sleep(0.1)

        sent.clear()
        for packet in uhid.fragment(second_cid, uhid.CTAPHID_CBOR, bytes([uhid.CTAP_GET_INFO])):
            core.handle_report(packet)

        deadline = time.time() + 3
        body = b""
        while time.time() < deadline and not body:
            for cid, command, payload in collect_messages(sent):
                if cid == second_cid and command == uhid.CTAPHID_CBOR:
                    body = payload
            time.sleep(0.02)
        gate.set()
        self.assertTrue(body, "GetInfo was not answered while another operation waited")
        self.assertEqual(body[0], uhid.CTAP_OK)
        self.assertIn("FIDO_2_0", uhid.cbor_decode(body[1:])[1])

    def test_reset_is_refused(self) -> None:
        body = self.harness.transact_cbor(bytes([uhid.CTAP_RESET]))
        self.assertEqual(body[0], uhid.CTAP_INVALID_COMMAND)

    def test_u2f_register(self) -> None:
        apdu = b"\x00\x01\x03\x00\x40" + b"P" * 32 + b"C" * 32
        body = self.harness.transact_u2f(apdu)
        self.assertTrue(body.startswith(b"\x05\x04"))
        self.assertTrue(body.endswith(b"\x90\x00"))
        daemon_request = self.harness.daemon.requests[-1]
        self.assertEqual(daemon_request["op"], "ctap_u2f_register")
        self.assertEqual(uhid.b64u_decode(daemon_request["appParam"]), b"P" * 32)

    def test_u2f_authenticate_check_and_sign(self) -> None:
        key_handle = b"K" * 32
        check_apdu = b"\x00\x02\x07\x00\x40" + b"P" * 32 + b"C" * 32 + key_handle
        self.assertEqual(self.harness.transact_u2f(check_apdu), b"\x69\x85")

        unknown_apdu = b"\x00\x02\x07\x00\x40" + b"P" * 32 + b"C" * 32 + b"X" * 32
        self.assertEqual(self.harness.transact_u2f(unknown_apdu), b"\x6a\x80")

        sign_apdu = b"\x00\x02\x03\x00\x40" + b"P" * 32 + b"C" * 32 + key_handle
        body = self.harness.transact_u2f(sign_apdu)
        self.assertEqual(body[0], 1)
        self.assertEqual(int.from_bytes(body[1:5], "big"), 3)
        self.assertTrue(body.endswith(b"\x90\x00"))


if __name__ == "__main__":
    unittest.main()
