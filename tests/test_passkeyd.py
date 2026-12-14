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
        daemon = passkeyd.PasskeyDaemon(
            data_dir=self.base / data_name,
            runtime_dir=self.base / run_name,
            key=self.key if key is None else key,
            verify_user=lambda reason: True,
        )
        self.token = self.mint_token(daemon)
        return daemon

    @staticmethod
    def mint_token(daemon, ttl: float = 3600.0) -> str:
        """Give a test daemon an already-unlocked management session."""
        token = "test-" + os.urandom(8).hex()
        with daemon._lock:
            daemon._sessions[token] = time.monotonic() + ttl
        return token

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
        from cryptography.hazmat.primitives import serialization

        spki = passkeyd.b64u_decode(response["publicKeySpki"])
        loaded = serialization.load_der_public_key(spki)
        self.assertIsNotNone(loaded)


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
        listing = reopened.handle_command(
            {"op": "list", "token": self.mint_token(reopened)}
        )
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
        self.assertEqual(
            recovered.handle_command(
                {"op": "list", "token": self.mint_token(recovered)}
            )["credentials"],
            [],
        )

    def test_local_record_is_not_browser_usable(self) -> None:
        response = self.daemon.handle_command(
            {
                "op": "create_local_record",
                "rpId": "github.com",
                "username": "alice",
                "alg": "ES256",
                "discoverable": True,
                "token": self.token,
            }
        )
        self.assertTrue(response["ok"], response)
        listing = self.daemon.handle_command({"op": "list", "token": self.token})
        record = listing["credentials"][0]
        self.assertEqual(record["source"], "app")
        self.assertFalse(record["browserUsable"])

    def test_settings_round_trip(self) -> None:
        self.assertTrue(
            self.daemon.handle_command(
                {"op": "set_require_uv", "value": False, "token": self.token}
            )["ok"]
        )
        self.assertTrue(
            self.daemon.handle_command(
                {"op": "set_auto_prompt", "value": False, "token": self.token}
            )["ok"]
        )
        status = self.daemon.handle_command({"op": "status", "token": self.token})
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
        response = self.daemon.handle_command(
            {"op": "delete", "id": "missing", "token": self.token}
        )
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

class ApprovalSupersedeTests(PasskeydTestBase):
    def test_new_request_supersedes_stale_pending(self) -> None:
        # A browser that gave up (closed its dialog, crashed, or was killed)
        # can leave a request waiting. A later request must not queue behind
        # it for the full timeout; it takes over immediately.
        daemon = passkeyd.PasskeyDaemon(
            data_dir=self.base / "data-supersede",
            runtime_dir=self.base / "run-supersede",
            key=self.key,
            verify_user=lambda reason: True,
            auto_prompt=False,
        )
        first = self.create_request()
        first["requestId"] = "first"
        first["timeout"] = 30000
        second = self.create_request(rp_id="other.example")
        second["requestId"] = "second"
        second["timeout"] = 30000

        first_result: dict[str, object] = {}
        second_result: dict[str, object] = {}
        first_worker = threading.Thread(
            target=lambda: first_result.update(daemon.handle_command(first)), daemon=True
        )
        first_worker.start()
        deadline = time.time() + 5
        while time.time() < deadline and (daemon._pending or {}).get("requestId") != "first":
            time.sleep(0.01)

        second_worker = threading.Thread(
            target=lambda: second_result.update(daemon.handle_command(second)), daemon=True
        )
        second_worker.start()

        first_worker.join(3)
        self.assertFalse(first_worker.is_alive(), "stale request was not superseded")
        self.assertEqual(first_result.get("error"), "NotAllowedError")

        deadline = time.time() + 5
        while time.time() < deadline and (daemon._pending or {}).get("requestId") != "second":
            time.sleep(0.01)
        self.assertEqual((daemon._pending or {}).get("requestId"), "second")

        daemon.approve_pending()
        second_worker.join(5)
        self.assertFalse(second_worker.is_alive())
        self.assertTrue(second_result.get("ok"), second_result)


class UnlockTests(PasskeydTestBase):
    def locked_daemon(self, verified: bool = True, run_name: str = "run-lock"):
        return passkeyd.PasskeyDaemon(
            data_dir=self.base / "data-lock",
            runtime_dir=self.base / run_name,
            key=self.key,
            verify_user=lambda reason: verified,
            auto_prompt=False,
        )

    def test_management_operations_need_an_unlock(self) -> None:
        daemon = self.locked_daemon()
        ping = daemon.handle_command({"op": "ping"})
        self.assertTrue(ping["ok"])
        self.assertTrue(ping["locked"])
        self.assertIsNone(ping["passkeyCount"])
        self.assertEqual(ping["recent"], [])

        state = json.loads((self.base / "run-lock" / "state.json").read_text())
        self.assertTrue(state["locked"])
        self.assertIsNone(state["passkeyCount"])
        self.assertEqual(state["recent"], [])
        self.assertFalse(state["hasPendingRequest"])

        for request in (
            {"op": "list"},
            {"op": "delete", "id": "x"},
            {"op": "reset"},
            {"op": "set_require_uv", "value": False},
            {"op": "set_auto_prompt", "value": False},
            {"op": "set_unlock_timeout", "value": 300},
            {"op": "create_local_record", "rpId": "example.com", "username": "alice"},
            {"op": "verify_user"},
        ):
            response = daemon.handle_command(request)
            self.assertFalse(response["ok"], request)
            self.assertEqual(response["error"], "Locked", request)

        self.assertTrue(daemon.handle_command({"op": "unlock"})["ok"])

    def test_unlock_mints_a_scoped_token_and_lock_revokes_it(self) -> None:
        daemon = self.locked_daemon()
        unlocked = daemon.handle_command({"op": "unlock"})
        self.assertTrue(unlocked["ok"], unlocked)
        token = unlocked["token"]
        self.assertGreaterEqual(unlocked["expiresIn"], 15)

        status = daemon.handle_command({"op": "status", "token": token})
        self.assertFalse(status["locked"])
        self.assertEqual(status["passkeyCount"], 0)
        self.assertTrue(daemon.handle_command({"op": "list", "token": token})["ok"])

        self.assertTrue(daemon.handle_command({"op": "lock", "token": token})["ok"])
        locked = daemon.handle_command({"op": "list", "token": token})
        self.assertFalse(locked["ok"])
        self.assertEqual(locked["error"], "Locked")

    def test_lock_only_revokes_the_given_token(self) -> None:
        daemon = self.locked_daemon()
        first = daemon.handle_command({"op": "unlock"})["token"]
        second = daemon.handle_command({"op": "unlock"})["token"]
        daemon.handle_command({"op": "lock", "token": first})
        self.assertFalse(daemon.handle_command({"op": "list", "token": first})["ok"])
        self.assertTrue(daemon.handle_command({"op": "list", "token": second})["ok"])

    def test_expired_token_is_locked(self) -> None:
        daemon = self.locked_daemon()
        token = daemon.handle_command({"op": "unlock"})["token"]
        with daemon._lock:
            daemon._sessions[token] = time.monotonic() - 1
        response = daemon.handle_command({"op": "list", "token": token})
        self.assertEqual(response["error"], "Locked")
        self.assertTrue(daemon.handle_command({"op": "ping", "token": token})["locked"])

    def test_failed_unlocks_back_off(self) -> None:
        daemon = self.locked_daemon(verified=False)
        for _ in range(passkeyd.MAX_UNLOCK_FAILURES):
            response = daemon.handle_command({"op": "unlock"})
            self.assertEqual(response["error"], "UserVerificationFailed")
        blocked = daemon.handle_command({"op": "unlock"})
        self.assertEqual(blocked["error"], "TooManyAttempts")
        self.assertGreater(blocked["retryAfter"], 0)

    def test_unlock_timeout_is_clamped_and_saved(self) -> None:
        daemon = self.locked_daemon()
        token = daemon.handle_command({"op": "unlock"})["token"]

        short = daemon.handle_command(
            {"op": "set_unlock_timeout", "value": 5, "token": token}
        )
        self.assertEqual(short["unlockTimeoutSeconds"], int(passkeyd.MIN_UNLOCK_TTL))

        long = daemon.handle_command(
            {"op": "set_unlock_timeout", "value": 100000, "token": token}
        )
        self.assertEqual(long["unlockTimeoutSeconds"], int(passkeyd.MAX_UNLOCK_TTL))

        reopened = passkeyd.PasskeyDaemon(
            data_dir=self.base / "data-lock",
            runtime_dir=self.base / "run-lock-2",
            verify_user=lambda reason: True,
        )
        status = reopened.handle_command({"op": "status"})
        self.assertEqual(
            status["unlockTimeoutSeconds"], int(passkeyd.MAX_UNLOCK_TTL)
        )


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


@unittest.skipIf(hashes is None, "python-cryptography is required")
class CtapTests(PasskeydTestBase):
    def ctap_create_request(self, exclude_ids=None, rp_id: str = "example.com"):
        return {
            "op": "ctap_make_credential",
            "clientDataHash": b64u(hashlib.sha256(b"ctap-client-data").digest()),
            "rpId": rp_id,
            "rpName": "Example",
            "userId": b64u(b"user-alice"),
            "userName": "alice",
            "displayName": "Alice Example",
            "algs": [-7],
            "excludeCredentialIds": exclude_ids or [],
            "extensions": {"credProtect": 2},
            "options": {"rk": True, "up": True, "uv": True},
            "timeout": 10,
            "requestId": "ctap-create-1",
        }

    def ctap_get_request(self, allow_ids, up: bool = True, rp_id: str = "example.com"):
        return {
            "op": "ctap_get_assertion",
            "clientDataHash": b64u(hashlib.sha256(b"ctap-login-data").digest()),
            "rpId": rp_id,
            "allowCredentialIds": allow_ids,
            "extensions": {},
            "options": {"up": up, "uv": True},
            "timeout": 10,
            "requestId": "ctap-get-1",
        }

    def test_ctap_create_and_get_signed_with_packed_attestation(self) -> None:
        created = self.daemon.handle_command(self.ctap_create_request())
        self.assertTrue(created["ok"], created)
        self.assertEqual(created["attestationFormat"], "packed")
        self.assertEqual(created["transports"], ["usb"])

        auth_data = passkeyd.b64u_decode(created["authenticatorData"])
        att_stmt = passkeyd.cbor_decode(passkeyd.b64u_decode(created["attestationStatement"]))
        self.assertEqual(att_stmt["alg"], -7)
        cred_len = int.from_bytes(auth_data[53:55], "big")
        cose = auth_data[55 + cred_len :]
        client_hash = hashlib.sha256(b"ctap-client-data").digest()
        verify_signature(cose, att_stmt["sig"], auth_data + client_hash)

        assertion = self.daemon.handle_command(
            self.ctap_get_request([created["credentialId"]])
        )
        self.assertTrue(assertion["ok"], assertion)
        self.assertEqual(assertion["signCount"], 1)
        self.assertEqual(assertion["matchCount"], 1)
        login_hash = hashlib.sha256(b"ctap-login-data").digest()
        signed_auth = passkeyd.b64u_decode(assertion["authenticatorData"])
        self.assertTrue(signed_auth[32] & passkeyd.FLAG_UP)
        self.assertTrue(signed_auth[32] & passkeyd.FLAG_UV)
        verify_signature(
            cose,
            passkeyd.b64u_decode(assertion["signature"]),
            signed_auth + login_hash,
        )

    def test_ctap_exclude_list_returns_excluded_status(self) -> None:
        created = self.daemon.handle_command(self.ctap_create_request())
        self.assertTrue(created["ok"], created)
        again = self.daemon.handle_command(
            self.ctap_create_request(exclude_ids=[created["credentialId"]])
        )
        self.assertFalse(again["ok"])
        self.assertEqual(again["ctapStatus"], 0x19)

    def test_ctap_get_without_credentials_returns_no_credentials_status(self) -> None:
        response = self.daemon.handle_command(self.ctap_get_request([]))
        self.assertFalse(response["ok"])
        self.assertEqual(response["ctapStatus"], 0x2E)

    def test_ctap_silent_get_needs_no_approval_but_presence_get_does(self) -> None:
        created = self.daemon.handle_command(self.ctap_create_request())
        self.assertTrue(created["ok"], created)

        refusing = passkeyd.PasskeyDaemon(
            data_dir=self.base / "data1",
            runtime_dir=self.base / "run-refusing",
            key=self.key,
            verify_user=lambda reason: False,
        )
        silent = refusing.handle_command(
            self.ctap_get_request([created["credentialId"]], up=False)
        )
        self.assertTrue(silent["ok"], silent)
        self.assertFalse(
            passkeyd.b64u_decode(silent["authenticatorData"])[32] & passkeyd.FLAG_UP
        )

        presence = refusing.handle_command(
            self.ctap_get_request([created["credentialId"]], up=True)
        )
        self.assertFalse(presence["ok"])
        self.assertEqual(presence["ctapStatus"], 0x27)

    def test_require_uv_false_allows_discouraged_single_match_without_prompt(self) -> None:
        created = self.daemon.handle_command(self.ctap_create_request())
        self.assertTrue(created["ok"], created)

        no_uv_daemon = passkeyd.PasskeyDaemon(
            data_dir=self.base / "data1",
            runtime_dir=self.base / "run-no-uv",
            key=self.key,
            verify_user=lambda reason: False,
        )
        self.assertTrue(
            no_uv_daemon.handle_command(
                {
                    "op": "set_require_uv",
                    "value": False,
                    "token": self.mint_token(no_uv_daemon),
                }
            )["ok"]
        )
        req = self.ctap_get_request([created["credentialId"]], up=True)
        req["options"]["uv"] = False
        # prepare_ctap_get sets userVerification from options.uv, so pass discouraged
        res = no_uv_daemon.handle_command(
            {
                "op": "webauthn_get",
                "origin": "https://example.com",
                "rpId": "example.com",
                "challenge": b64u(b"challenge-for-get"),
                "allowCredentialIds": [created["credentialId"]],
                "userVerification": "discouraged",
                "timeout": 5000,
            }
        )
        self.assertTrue(res["ok"], res)
        self.assertFalse(
            passkeyd.b64u_decode(res["authenticatorData"])[32] & passkeyd.FLAG_UV
        )

    def test_ctap_hmac_secret_sets_extension_flag_in_auth_data(self) -> None:
        req = self.ctap_create_request()
        req["extensions"] = {"hmac-secret": {}}
        created = self.daemon.handle_command(req)
        self.assertTrue(created["ok"], created)
        auth_data = passkeyd.b64u_decode(created["authenticatorData"])
        self.assertTrue(auth_data[32] & passkeyd.FLAG_ED)


@unittest.skipIf(hashes is None, "python-cryptography is required")
class U2fTests(PasskeydTestBase):
    def register(self, app_param: bytes, challenge: bytes):
        return self.daemon.handle_command(
            {
                "op": "ctap_u2f_register",
                "requestId": "u2f-reg-1",
                "appParam": b64u(app_param),
                "challengeParam": b64u(challenge),
                "timeout": 10,
            }
        )

    def test_u2f_register_signature_and_authenticate(self) -> None:
        from cryptography import x509

        app_param = hashlib.sha256(b"example.com").digest()
        challenge = bytes(range(32))
        registered = self.register(app_param, challenge)
        self.assertTrue(registered["ok"], registered)

        key_handle = passkeyd.b64u_decode(registered["keyHandle"])
        public_key = passkeyd.b64u_decode(registered["publicKey"])
        certificate = x509.load_der_x509_certificate(
            passkeyd.b64u_decode(registered["certificate"])
        )
        certificate.public_key().verify(
            passkeyd.b64u_decode(registered["signature"]),
            app_param + challenge + key_handle + public_key,
            ec.ECDSA(hashes.SHA256()),
        )

        checked = self.daemon.handle_command(
            {
                "op": "ctap_u2f_authenticate",
                "appParam": b64u(app_param),
                "challengeParam": b64u(challenge),
                "keyHandle": registered["keyHandle"],
                "mode": "check",
            }
        )
        self.assertTrue(checked["recognized"])
        self.assertTrue(checked["rpMatch"])

        signed = self.daemon.handle_command(
            {
                "op": "ctap_u2f_authenticate",
                "requestId": "u2f-auth-1",
                "appParam": b64u(app_param),
                "challengeParam": b64u(challenge),
                "keyHandle": registered["keyHandle"],
                "mode": "sign",
                "timeout": 10,
            }
        )
        self.assertTrue(signed["ok"], signed)
        self.assertEqual(signed["counter"], 1)
        certificate.public_key().verify(
            passkeyd.b64u_decode(signed["signature"]),
            app_param + b"\x01" + (1).to_bytes(4, "big") + challenge,
            ec.ECDSA(hashes.SHA256()),
        )

    def test_u2f_unknown_handle_and_wrong_app(self) -> None:
        app_param = hashlib.sha256(b"example.com").digest()
        registered = self.register(app_param, bytes(range(32)))
        self.assertTrue(registered["ok"], registered)

        unknown = self.daemon.handle_command(
            {
                "op": "ctap_u2f_authenticate",
                "appParam": b64u(app_param),
                "challengeParam": b64u(bytes(range(32))),
                "keyHandle": b64u(bytes([9] * 32)),
                "mode": "check",
            }
        )
        self.assertFalse(unknown["recognized"])

        wrong_app = self.daemon.handle_command(
            {
                "op": "ctap_u2f_authenticate",
                "appParam": b64u(hashlib.sha256(b"other.example").digest()),
                "challengeParam": b64u(bytes(range(32))),
                "keyHandle": registered["keyHandle"],
                "mode": "check",
            }
        )
        self.assertTrue(wrong_app["recognized"])
        self.assertFalse(wrong_app["rpMatch"])

    def test_ctap2_credential_found_by_u2f_app_hash(self) -> None:
        created = self.daemon.handle_command(
            {
                "op": "ctap_make_credential",
                "clientDataHash": b64u(hashlib.sha256(b"ctap").digest()),
                "rpId": "example.com",
                "rpName": "Example",
                "userId": b64u(b"user-alice"),
                "userName": "alice",
                "displayName": "Alice",
                "algs": [-7],
                "excludeCredentialIds": [],
                "extensions": {},
                "options": {"rk": True, "up": True, "uv": True},
                "timeout": 10,
                "requestId": "ctap-first",
            }
        )
        self.assertTrue(created["ok"], created)
        signed = self.daemon.handle_command(
            {
                "op": "ctap_u2f_authenticate",
                "requestId": "u2f-after-ctap",
                "appParam": b64u(hashlib.sha256(b"example.com").digest()),
                "challengeParam": b64u(bytes(range(32))),
                "keyHandle": created["credentialId"],
                "mode": "sign",
                "timeout": 10,
            }
        )
        self.assertTrue(signed["ok"], signed)
        self.assertTrue(signed["rpMatch"])


if __name__ == "__main__":
    unittest.main()
