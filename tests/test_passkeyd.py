#!/usr/bin/env python3
"""Unit and protocol tests for passkeyd's WebAuthn implementation.

Run directly with `python3 -m unittest discover -s tests` or through `bin/test`,
which also builds and runs the Qt test suite.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "packages" / "linux-passkey" / "passkeyd.py"

spec = importlib.util.spec_from_file_location("passkeyd", MODULE_PATH)
passkeyd = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules["passkeyd"] = passkeyd
spec.loader.exec_module(passkeyd)

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
except ImportError:  # pragma: no cover - CI installs python-cryptography
    hashes = None  # type: ignore[assignment]
    ec = None  # type: ignore[assignment]
    ed25519 = None  # type: ignore[assignment]


def cose_public_key(cose: bytes):
    data = passkeyd.cbor_decode(cose)
    alg = data[3]
    if alg == -7:
        x = int.from_bytes(data[-2], "big")
        y = int.from_bytes(data[-3], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    if alg == -8:
        return ed25519.Ed25519PublicKey.from_public_bytes(data[-2])
    raise AssertionError(f"unexpected COSE alg {alg}")


def verify_signature(cose: bytes, signature: bytes, message: bytes) -> None:
    key = cose_public_key(cose)
    if isinstance(key, ed25519.Ed25519PublicKey):
        key.verify(signature, message)
    else:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))


def b64u(value: bytes) -> str:
    return passkeyd.b64u_encode(value)


class PasskeydTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.key = bytes(range(32))
        self.daemon = self.make_daemon("data1", "run1")

    def make_daemon(self, data_name: str, run_name: str, key: bytes | None = None):
        return passkeyd.PasskeyDaemon(
            data_dir=self.base / data_name,
            runtime_dir=self.base / run_name,
            key=self.key if key is None else key,
            verify_user=lambda reason: True,
        )

    def create_request(self, alg: int = -7, rp_id: str = "example.com"):
        return {
            "op": "webauthn_create",
            "origin": f"https://{rp_id}",
            "rpId": rp_id,
            "rpName": "Example",
            "challenge": b64u(b"challenge-for-create"),
            "userId": b64u(b"user-alice"),
            "username": "alice",
            "displayName": "Alice Example",
            "algs": [alg],
            "discoverable": True,
            "residentKey": "required",
            "userVerification": "required",
            "attestation": "direct",
            "timeout": 5000,
            "extensions": {"credProtect": 2, "hmacCreateSecret": True},
            "excludeCredentialIds": [],
            "requestId": "create-1",
        }

    def get_request(self, credential_id: str, rp_id: str = "example.com"):
        return {
            "op": "webauthn_get",
            "origin": f"https://{rp_id}",
            "rpId": rp_id,
            "challenge": b64u(b"challenge-for-get"),
            "allowCredentialIds": [credential_id],
            "userVerification": "required",
            "timeout": 5000,
            "extensions": {"prf": {"eval": {"first": b64u(b"prf-salt")}}},
            "requestId": "get-1",
        }


@unittest.skipIf(hashes is None, "python-cryptography is required")
class CborTests(unittest.TestCase):
    def test_round_trip_structures(self) -> None:
        samples = [
            {"fmt": "none", "attStmt": {}, "authData": b"\x00\x01\x02"},
            {1: 2, 3: -7, -1: 1, -2: b"x" * 32, -3: b"y" * 32},
            ["a", 1, True, False, None, b"bytes"],
            {"prf": {"results": {"first": b"secret"}}},
        ]
        for sample in samples:
            self.assertEqual(passkeyd.cbor_decode(passkeyd.cbor_encode(sample)), sample)

    def test_rejects_truncated_data(self) -> None:
        with self.assertRaises(ValueError):
            passkeyd.cbor_decode(b"\x82\x01")


class EncodingTests(unittest.TestCase):
    def test_base64url_no_padding(self) -> None:
        encoded = passkeyd.b64u_encode(b"\xfb\xff\x00")
        self.assertNotIn("=", encoded)
        self.assertNotIn("+", encoded)
        self.assertNotIn("/", encoded)
        self.assertEqual(passkeyd.b64u_decode(encoded), b"\xfb\xff\x00")

    def test_empty_rejected(self) -> None:
        with self.assertRaises(ValueError):
            passkeyd.b64u_decode("")


@unittest.skipIf(hashes is None, "python-cryptography is required")
class CreateTests(PasskeydTestBase):
    def test_es256_attestation(self) -> None:
        response = self.daemon.handle_command(self.create_request(alg=-7))
        self.assertTrue(response["ok"], response)

        client_data = passkeyd.b64u_decode(response["clientDataJSON"])
        document = json.loads(client_data)
        self.assertEqual(document["type"], "webauthn.create")
        self.assertEqual(document["challenge"], b64u(b"challenge-for-create"))
        self.assertEqual(document["origin"], "https://example.com")

        attestation = passkeyd.cbor_decode(passkeyd.b64u_decode(response["attestationObject"]))
        self.assertEqual(attestation["fmt"], "packed")
        auth_data = attestation["authData"]
        self.assertEqual(auth_data[:32], hashlib.sha256(b"example.com").digest())
        self.assertTrue(auth_data[32] & passkeyd.FLAG_AT)
        self.assertTrue(auth_data[32] & passkeyd.FLAG_UV)
        self.assertEqual(auth_data[37:53], passkeyd.AAGUID)
        self.assertEqual(len(passkeyd.AAGUID), 16)

        cose = passkeyd.b64u_decode(response["publicKey"])
        verify_signature(
            cose,
            attestation["attStmt"]["sig"],
            auth_data + hashlib.sha256(client_data).digest(),
        )
        self.assertEqual(attestation["attStmt"]["alg"], -7)

    def test_eddsa_attestation(self) -> None:
        response = self.daemon.handle_command(self.create_request(alg=-8))
        self.assertTrue(response["ok"], response)
        attestation = passkeyd.cbor_decode(passkeyd.b64u_decode(response["attestationObject"]))
        self.assertEqual(attestation["attStmt"]["alg"], -8)
        client_data = passkeyd.b64u_decode(response["clientDataJSON"])
        verify_signature(
            passkeyd.b64u_decode(response["publicKey"]),
            attestation["attStmt"]["sig"],
            attestation["authData"] + hashlib.sha256(client_data).digest(),
        )

    def test_none_attestation_has_empty_statement(self) -> None:
        request = self.create_request()
        request["attestation"] = "none"
        response = self.daemon.handle_command(request)
        self.assertTrue(response["ok"], response)
        attestation = passkeyd.cbor_decode(passkeyd.b64u_decode(response["attestationObject"]))
        self.assertEqual(attestation["fmt"], "none")
        self.assertEqual(attestation["attStmt"], {})

    def test_exclude_credentials_rejected(self) -> None:
        first = self.daemon.handle_command(self.create_request())
        self.assertTrue(first["ok"], first)
        second_request = self.create_request()
        second_request["excludeCredentialIds"] = [first["credentialId"]]
        second = self.daemon.handle_command(second_request)
        self.assertFalse(second["ok"])
        self.assertEqual(second["error"], "InvalidStateError")

    def test_rejects_mismatched_rp_origin(self) -> None:
        request = self.create_request()
        request["origin"] = "https://evil.example"
        response = self.daemon.handle_command(request)
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "SecurityError")

    def test_rejects_http_non_localhost(self) -> None:
        request = self.create_request()
        request["origin"] = "http://example.com"
        response = self.daemon.handle_command(request)
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "SecurityError")

    def test_accepts_localhost_http(self) -> None:
        request = self.create_request(rp_id="localhost")
        request["origin"] = "http://localhost:3000"
        response = self.daemon.handle_command(request)
        self.assertTrue(response["ok"], response)

    def test_reports_prf_enabled(self) -> None:
        response = self.daemon.handle_command(self.create_request())
        self.assertEqual(response["clientExtensionResults"].get("prf"), {"enabled": True})


@unittest.skipIf(hashes is None, "python-cryptography is required")
class AssertionTests(PasskeydTestBase):
    def create_credential(self, alg: int = -7):
        response = self.daemon.handle_command(self.create_request(alg=alg))
        self.assertTrue(response["ok"], response)
        return response

    def test_es256_assertion_signature_and_counter(self) -> None:
        created = self.create_credential(-7)
        first = self.daemon.handle_command(self.get_request(created["credentialId"]))
        self.assertTrue(first["ok"], first)

        client_data = passkeyd.b64u_decode(first["clientDataJSON"])
        self.assertEqual(json.loads(client_data)["type"], "webauthn.get")
        auth_data = passkeyd.b64u_decode(first["authenticatorData"])
        self.assertTrue(auth_data[32] & passkeyd.FLAG_UP)
        self.assertTrue(auth_data[32] & passkeyd.FLAG_UV)
        self.assertEqual(int.from_bytes(auth_data[33:37], "big"), 1)
        verify_signature(
            passkeyd.b64u_decode(created["publicKey"]),
            passkeyd.b64u_decode(first["signature"]),
            auth_data + hashlib.sha256(client_data).digest(),
        )

        second = self.daemon.handle_command(self.get_request(created["credentialId"]))
        self.assertEqual(second["signCount"], 2)

    def test_eddsa_assertion_signature(self) -> None:
        created = self.create_credential(-8)
        response = self.daemon.handle_command(self.get_request(created["credentialId"]))
        self.assertTrue(response["ok"], response)
        client_data = passkeyd.b64u_decode(response["clientDataJSON"])
        verify_signature(
            passkeyd.b64u_decode(created["publicKey"]),
            passkeyd.b64u_decode(response["signature"]),
            passkeyd.b64u_decode(response["authenticatorData"]) + hashlib.sha256(client_data).digest(),
        )

    def test_prf_output_is_deterministic(self) -> None:
        created = self.create_credential()
        first = self.daemon.handle_command(self.get_request(created["credentialId"]))
        second = self.daemon.handle_command(self.get_request(created["credentialId"]))
        self.assertEqual(
            first["clientExtensionResults"]["prf"]["results"]["first"],
            second["clientExtensionResults"]["prf"]["results"]["first"],
        )
        self.assertTrue(first["authenticatorData"])

    def test_unknown_credential_falls_back(self) -> None:
        response = self.daemon.handle_command(self.get_request(b64u(b"unknown")))
        self.assertFalse(response["ok"])
        self.assertTrue(response["fallback"])

    def test_user_handle_returned(self) -> None:
        created = self.create_credential()
        response = self.daemon.handle_command(self.get_request(created["credentialId"]))
        self.assertEqual(response["userHandle"], b64u(b"user-alice"))

    def test_discoverable_lookup_without_allow_list(self) -> None:
        created = self.create_credential()
        request = self.get_request(created["credentialId"])
        request["allowCredentialIds"] = []
        response = self.daemon.handle_command(request)
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["credentialId"], created["credentialId"])


@unittest.skipIf(hashes is None, "python-cryptography is required")
class VaultTests(PasskeydTestBase):
    def test_master_key_file_recovers_vault(self) -> None:
        created = self.daemon.handle_command(self.create_request())
        self.assertTrue(created["ok"], created)
        self.assertTrue((self.base / "data1" / "master.key").exists())

        reopened = passkeyd.PasskeyDaemon(
            data_dir=self.base / "data1",
            runtime_dir=self.base / "run2",
            verify_user=lambda reason: True,
        )
        listing = reopened.handle_command({"op": "list"})
        self.assertTrue(listing["ok"], listing)
        self.assertEqual(len(listing["credentials"]), 1)
        self.assertEqual(listing["credentials"][0]["id"], created["credentialId"])

    def test_unreadable_vault_is_quarantined(self) -> None:
        created = self.daemon.handle_command(self.create_request())
        self.assertTrue(created["ok"], created)
        (self.base / "data1" / "master.key").unlink()

        recovered = passkeyd.PasskeyDaemon(
            data_dir=self.base / "data1",
            runtime_dir=self.base / "run3",
            key=b"\xAA" * 32,
            verify_user=lambda reason: True,
        )
        quarantined = list((self.base / "data1").glob("vault.enc.unreadable-*"))
        self.assertEqual(len(quarantined), 1)
        self.assertIsNotNone(recovered._recovered_from)
        self.assertEqual(recovered.handle_command({"op": "list"})["credentials"], [])

    def test_local_record_is_not_browser_usable(self) -> None:
        response = self.daemon.handle_command(
            {
                "op": "create_local_record",
                "rpId": "github.com",
                "username": "alice",
                "alg": "ES256",
                "discoverable": True,
            }
        )
        self.assertTrue(response["ok"], response)
        listing = self.daemon.handle_command({"op": "list"})
        record = listing["credentials"][0]
        self.assertEqual(record["source"], "app")
        self.assertFalse(record["browserUsable"])

    def test_settings_round_trip(self) -> None:
        self.assertTrue(self.daemon.handle_command({"op": "set_require_uv", "value": False})["ok"])
        self.assertTrue(self.daemon.handle_command({"op": "set_auto_prompt", "value": False})["ok"])
        status = self.daemon.handle_command({"op": "status"})
        self.assertFalse(status["requireVerificationAlways"])
        self.assertFalse(status["autoPrompt"])


class CommandTests(PasskeydTestBase):
    def test_ping_reports_state(self) -> None:
        response = self.daemon.handle_command({"op": "ping"})
        self.assertTrue(response["ok"])
        self.assertTrue(response["serviceRunning"])
        self.assertEqual(response["version"], passkeyd.VERSION)
        self.assertTrue(self.daemon.handle_command({"op": "webauthn_ping"})["ok"])

    def test_unknown_command(self) -> None:
        response = self.daemon.handle_command({"op": "nope"})
        self.assertFalse(response["ok"])

    def test_delete_missing_is_false(self) -> None:
        response = self.daemon.handle_command({"op": "delete", "id": "missing"})
        self.assertEqual(response, {"ok": False})


class ApprovalCancellationTests(PasskeydTestBase):
    def test_cancel_pending_request_by_id(self) -> None:
        daemon = passkeyd.PasskeyDaemon(
            data_dir=self.base / "data-cancel",
            runtime_dir=self.base / "run-cancel",
            key=self.key,
            verify_user=lambda reason: True,
            auto_prompt=False,
        )
        request = self.create_request()
        request["requestId"] = "cancel-me"
        request["timeout"] = 5000

        result: dict[str, object] = {}
        worker = threading.Thread(
            target=lambda: result.update(daemon.handle_command(request)),
            daemon=True,
        )
        worker.start()

        deadline = time.time() + 5
        while time.time() < deadline and daemon._pending is None:
            time.sleep(0.01)
        self.assertIsNotNone(daemon._pending)
        self.assertEqual(daemon._pending["requestId"], "cancel-me")

        daemon.handle_command({"op": "webauthn_cancel", "requestId": "other"})
        self.assertTrue(worker.is_alive())

        daemon.handle_command({"op": "webauthn_cancel", "requestId": "cancel-me"})
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result.get("error"), "NotAllowedError")


class SocketProtocolTests(PasskeydTestBase):
    def test_newline_delimited_round_trip_with_partial_reads(self) -> None:
        server, client = socket.socketpair()
        self.addCleanup(server.close)
        self.addCleanup(client.close)

        worker = threading.Thread(target=self.daemon._handle_conn, args=(server,), daemon=True)
        worker.start()

        payload = json.dumps({"op": "ping"}).encode("utf-8")
        client.sendall(payload[:4])
        client.sendall(payload[4:] + b"\n")

        client.settimeout(5)
        received = client.recv(65536)
        worker.join(timeout=5)

        self.assertTrue(received.endswith(b"\n"))
        response = json.loads(received.decode("utf-8"))
        self.assertTrue(response["ok"])
        self.assertEqual(response["version"], passkeyd.VERSION)


if __name__ == "__main__":
    unittest.main()
