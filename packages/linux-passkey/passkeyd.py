#!/usr/bin/env python3
"""
passkeyd — per-user WebAuthn authenticator service for Linux and Omarchy.

This daemon implements the server side of the browser bridge:

- ES256 (ECDSA P-256) and EdDSA (Ed25519) credential key pairs
- Standards-shaped WebAuthn attestation objects and assertion signatures
- Discoverable (passkey) and non-discoverable credentials
- AES-256-GCM encrypted vault with a keyring-backed or file-backed master key
- Omarchy Shell / desktop approval through pkexec + omarchy.polkit
- hmac-secret / PRF support for relying parties that use it

Browser integration
-------------------
Two paths reach this daemon:

- A virtual FIDO2 HID authenticator (``uhid_authenticator.py``) that the
  browser discovers like a USB security key. This is what makes Chrome's and
  Firefox's own passkey prompts work, including their native login flows.
- The WebExtension bridge, which patches the page's ``navigator.credentials``
  calls and returns a PublicKeyCredential-shaped object. This covers sites
  that perform WebAuthn in page JavaScript and flows that specifically ask
  for a *platform* authenticator.

See docs/BROWSER-EXTENSION.md.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import pwd
except ImportError:  # pragma: no cover - non-Unix fallback
    pwd = None  # type: ignore[assignment]

VERSION = "0.4.0"

RUNTIME_DIR = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / "linux-passkey"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "linux-passkey"

# WebAuthn authenticator data flags.
FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40
FLAG_ED = 0x80

# 16-byte AAGUID for this software authenticator.
AAGUID = b"linux-passkey-v1"

MAX_MESSAGE = 256 * 1024
DEFAULT_TIMEOUT = 60.0
MAX_TIMEOUT = 120.0

BROWSER_OPS = {
    "ping",
    "status",
    "webauthn_create",
    "webauthn_get",
    "webauthn_cancel",
}

# Management operations that expose or change stored credentials. An unlock
# token from a fingerprint/polkit check is required for these. Browser
# operations are deliberately not listed: browsers cannot hold a token, and
# each of them already runs its own approval prompt.
UNLOCK_REQUIRED_OPS = {
    "list",
    "delete",
    "reset",
    "set_require_uv",
    "set_auto_prompt",
    "create_local_record",
    "verify_user",
    "set_unlock_timeout",
}

# How long an unlock lasts after the last use. Short enough that walking away
# from an unlocked manager does not leave the vault readable for long.
DEFAULT_UNLOCK_TTL = 120.0
MIN_UNLOCK_TTL = 15.0
MAX_UNLOCK_TTL = 900.0
MAX_UNLOCK_FAILURES = 5
UNLOCK_BLOCK_SECONDS = 30.0


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(data: str | bytes) -> bytes:
    if isinstance(data, bytes):
        data = data.decode("ascii")
    text = str(data).strip()
    if not text:
        raise ValueError("Empty base64url value")
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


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
        out.extend(value)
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
        raise ValueError("Unsupported CBOR simple value")
    raise ValueError(f"Unsupported CBOR major type: {major}")


def cbor_decode(data: bytes) -> Any:
    value, offset = _cbor_read(data, 0)
    if offset != len(data):
        raise ValueError("Trailing data after CBOR value")
    return value


# ---------------------------------------------------------------------------
# Vault encryption
# ---------------------------------------------------------------------------


def _seal_vault(payload: dict[str, Any], key: bytes) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, raw, b"linux-passkey-v1")
        return json.dumps(
            {"v": 2, "alg": "AES-256-GCM", "nonce": b64u_encode(nonce), "ct": b64u_encode(ct)}
        ).encode("utf-8")
    except ImportError:
        # Authenticated fallback when python-cryptography is not installed.
        nonce = os.urandom(16)
        stream = hashlib.pbkdf2_hmac("sha256", key, nonce, 1000, dklen=len(raw))
        ct = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
        return json.dumps(
            {
                "v": 2,
                "alg": "HMAC-CTR",
                "nonce": b64u_encode(nonce),
                "ct": b64u_encode(ct),
                "tag": b64u_encode(tag),
            }
        ).encode("utf-8")


def _open_vault(blob: bytes, key: bytes) -> dict[str, Any]:
    env = json.loads(blob.decode("utf-8"))
    alg = env.get("alg")
    nonce = b64u_decode(env["nonce"])
    ct = b64u_decode(env["ct"])
    if alg == "AES-256-GCM":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = AESGCM(key).decrypt(nonce, ct, b"linux-passkey-v1")
        return json.loads(raw.decode("utf-8"))
    if alg == "HMAC-CTR":
        tag = b64u_decode(env["tag"])
        expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Vault integrity check failed")
        stream = hashlib.pbkdf2_hmac("sha256", key, nonce, 1000, dklen=len(ct))
        raw = bytes(a ^ b for a, b in zip(ct, stream))
        return json.loads(raw.decode("utf-8"))
    raise ValueError(f"Unsupported vault algorithm: {alg}")


# ---------------------------------------------------------------------------
# WebAuthn crypto helpers
# ---------------------------------------------------------------------------


class WebAuthnError(Exception):
    def __init__(self, name: str, message: str = "") -> None:
        super().__init__(message or name)
        self.name = name
        self.message = message or name


def _cose_alg_for(alg: str) -> int:
    return -8 if alg == "EdDSA" else -7


def _alg_from_cose(cose_alg: int) -> str:
    if cose_alg == -8:
        return "EdDSA"
    if cose_alg == -7:
        return "ES256"
    raise WebAuthnError("NotSupportedError", f"Unsupported COSE algorithm: {cose_alg}")


def _make_private_key(alg: str) -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    except ImportError as exc:  # pragma: no cover - dependency error path
        raise WebAuthnError(
            "NotSupportedError",
            "python-cryptography is required for browser passkeys",
        ) from exc

    if alg == "EdDSA":
        return ed25519.Ed25519PrivateKey.generate()
    return ec.generate_private_key(ec.SECP256R1())


def _private_key_pem(key: Any) -> str:
    from cryptography.hazmat.primitives import serialization

    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _load_private_key(pem: str) -> Any:
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_private_key(pem.encode("ascii"), password=None)


def _cose_public_key(key: Any, alg: str) -> dict[int, Any]:
    if alg == "EdDSA":
        from cryptography.hazmat.primitives import serialization

        raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return {1: 1, 3: -8, -1: 6, -2: raw}

    numbers = key.public_key().public_numbers()
    return {
        1: 2,
        3: -7,
        -1: 1,
        -2: numbers.x.to_bytes(32, "big"),
        -3: numbers.y.to_bytes(32, "big"),
    }


def _cose_public_key_bytes(key: Any, alg: str) -> bytes:
    return cbor_encode(_cose_public_key(key, alg))


def _spki_public_key_bytes(key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _sign(key: Any, alg: str, data: bytes) -> bytes:
    if alg == "EdDSA":
        return key.sign(data)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def _client_data(kind: str, challenge: str, origin: str) -> bytes:
    payload = {
        "type": f"webauthn.{kind}",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": False,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _auth_data(
    rp_id: str,
    flags: int,
    sign_count: int,
    attested: tuple[bytes, bytes] | None = None,
    extensions: dict[str, Any] | None = None,
) -> bytes:
    data = bytearray(hashlib.sha256(rp_id.encode("utf-8")).digest())
    data.append(flags & 0xFF)
    data.extend(int(sign_count).to_bytes(4, "big"))
    if attested is not None:
        credential_id, cose = attested
        data.extend(AAGUID)
        data.extend(len(credential_id).to_bytes(2, "big"))
        data.extend(credential_id)
        data.extend(cose)
    if extensions:
        data.extend(cbor_encode(extensions))
    return bytes(data)


def _attestation_object(
    fmt: str,
    auth_data: bytes,
    key: Any | None,
    alg: str,
    client_data_hash: bytes,
) -> bytes:
    if fmt == "packed" and key is not None:
        signature = _sign(key, alg, auth_data + client_data_hash)
        att_stmt: dict[str, Any] = {"alg": _cose_alg_for(alg), "sig": signature}
    else:
        fmt = "none"
        att_stmt = {}
    return cbor_encode({"fmt": fmt, "attStmt": att_stmt, "authData": auth_data})


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def _safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _timeout_seconds(value: Any) -> float:
    ms = _safe_int(value, int(DEFAULT_TIMEOUT * 1000))
    if ms <= 0:
        ms = int(DEFAULT_TIMEOUT * 1000)
    return max(5.0, min(ms / 1000.0, MAX_TIMEOUT))


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _decode_master_key(text: str) -> bytes:
    key = b64u_decode(text.strip().splitlines()[0])
    if len(key) != 32:
        raise ValueError("Master key must be 32 bytes")
    return key


def _user_name() -> str:
    if pwd is not None:
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except Exception:
            pass
    return os.environ.get("USER", "user")


def _normalize_host(value: str) -> str:
    return value.strip().strip("[]").rstrip(".").lower()


def _validate_rp_origin(rp_id_value: Any, origin_value: Any) -> tuple[str, str]:
    origin = str(origin_value or "").strip().rstrip("/")
    rp_id = _normalize_host(str(rp_id_value or ""))
    parsed = urlparse(origin)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise WebAuthnError("SecurityError", "A valid HTTPS or localhost origin is required")
    host = _normalize_host(parsed.hostname)
    if parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
        raise WebAuthnError("SecurityError", "WebAuthn requires HTTPS or localhost")
    if not rp_id:
        rp_id = host
    if ":" in rp_id or "/" in rp_id:
        raise WebAuthnError("SecurityError", "Invalid relying party ID")
    if not (host == rp_id or host.endswith("." + rp_id)):
        raise WebAuthnError("SecurityError", "Relying party ID does not match the page origin")
    return rp_id, origin


# ---------------------------------------------------------------------------
# Daemon
# ---------------------------------------------------------------------------


class PasskeyDaemon:
    def __init__(
        self,
        data_dir: str | Path | None = None,
        runtime_dir: str | Path | None = None,
        key: bytes | str | None = None,
        verify_user: Any | None = None,
        auto_prompt: bool | None = None,
    ) -> None:
        self.data_dir = Path(data_dir or DATA_DIR)
        self.runtime_dir = Path(runtime_dir or RUNTIME_DIR)
        self.vault_file = self.data_dir / "vault.enc"
        self.master_key_file = self.data_dir / "master.key"
        self.state_file = self.runtime_dir / "state.json"
        self.socket_path = self.runtime_dir / "passkeyd.sock"

        self._lock = threading.RLock()
        self._approval_lock = threading.Lock()
        self._verify_lock = threading.Lock()
        self._pending: dict[str, Any] | None = None
        self._pending_result: dict[str, Any] | None = None
        self._pending_account_id: str | None = None
        self._pending_event = threading.Event()
        self._verification_running = False
        self._verify_proc: subprocess.Popen[Any] | None = None
        self._fingerprint_cache: tuple[float, bool] | None = None
        self._verify_user = verify_user or self._default_verify
        # Management access tokens issued by `unlock`. One per UI surface, so
        # the bar widget and the manager app lock independently.
        self._sessions: dict[str, float] = {}
        self._unlock_failures = 0
        self._unlock_blocked_until = 0.0
        self._key: bytes = b""
        self._vault: dict[str, Any] = {}
        self._recovered_from: str | None = None

        self._key, self._vault = self._load_or_create_vault(key)
        if auto_prompt is not None:
            self._vault["autoPrompt"] = bool(auto_prompt)
            self._save_vault()

        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, 0o700)
        self._publish_state()

    # -- vault ---------------------------------------------------------

    def _fresh_vault(self) -> dict[str, Any]:
        return {
            "version": 2,
            "requireVerificationAlways": True,
            "autoPrompt": True,
            "unlockTimeoutSeconds": int(DEFAULT_UNLOCK_TTL),
            "credentials": [],
            "recent": [],
        }

    def _key_candidates(self) -> list[tuple[str, bytes]]:
        candidates: list[tuple[str, bytes]] = []
        env_key = os.environ.get("LINUX_PASSKEY_MASTER_KEY")
        if env_key:
            try:
                candidates.append(("environment", _decode_master_key(env_key)))
            except Exception:
                pass

        secret_tool = shutil.which("secret-tool")
        if secret_tool and os.environ.get("LINUX_PASSKEY_DISABLE_KEYRING") != "1":
            for attrs in (
                ("service", "linux-passkey", "key", "master"),
                ("service", "linux-passkey", "key", "vault"),
            ):
                try:
                    result = subprocess.run(
                        [secret_tool, "lookup", *attrs],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                except Exception:
                    continue
                if result.returncode == 0 and result.stdout.strip():
                    try:
                        candidates.append(("keyring", _decode_master_key(result.stdout)))
                    except Exception:
                        continue

        if self.master_key_file.exists():
            try:
                candidates.append(
                    ("file", _decode_master_key(self.master_key_file.read_text(encoding="utf-8")))
                )
            except Exception:
                pass

        unique: list[tuple[str, bytes]] = []
        seen: set[bytes] = set()
        for source, candidate in candidates:
            if candidate in seen:
                continue
            seen.add(candidate)
            unique.append((source, candidate))
        return unique

    def _ensure_key_persisted(self, key: bytes) -> None:
        if not self.master_key_file.exists():
            _atomic_write(self.master_key_file, b64u_encode(key).encode("ascii") + b"\n")
        else:
            try:
                existing = _decode_master_key(self.master_key_file.read_text(encoding="utf-8"))
            except Exception:
                existing = b""
            if existing != key:
                _atomic_write(self.master_key_file, b64u_encode(key).encode("ascii") + b"\n")

        secret_tool = shutil.which("secret-tool")
        if not secret_tool or os.environ.get("LINUX_PASSKEY_DISABLE_KEYRING") == "1":
            return

        try:
            lookup = subprocess.run(
                [secret_tool, "lookup", "service", "linux-passkey", "key", "master"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            existing_key = (
                _decode_master_key(lookup.stdout)
                if lookup.returncode == 0 and lookup.stdout.strip()
                else None
            )
        except Exception:
            existing_key = None

        if existing_key == key:
            return
        if existing_key is not None:
            # Do not overwrite a different keyring entry; the vault may not be
            # the only consumer. The file fallback is enough.
            return

        try:
            subprocess.run(
                [
                    secret_tool,
                    "store",
                    "--label=Linux Passkey Master Key",
                    "service",
                    "linux-passkey",
                    "key",
                    "master",
                ],
                input=b64u_encode(key),
                text=True,
                capture_output=True,
                timeout=10,
            )
        except Exception:
            pass

    def _get_or_create_key(self) -> bytes:
        candidates = self._key_candidates()
        if candidates:
            key = candidates[0][1]
            self._ensure_key_persisted(key)
            return key
        key = os.urandom(32)
        self._ensure_key_persisted(key)
        return key

    def _load_or_create_vault(self, provided_key: bytes | str | None) -> tuple[bytes, dict[str, Any]]:
        if isinstance(provided_key, str):
            provided_key = _decode_master_key(provided_key)
        if provided_key is not None and len(provided_key) != 32:
            raise ValueError("Master key must be 32 bytes")

        if self.vault_file.exists():
            blob = self.vault_file.read_bytes()
            keys: list[tuple[str, bytes]] = []
            if provided_key is not None:
                keys.append(("provided", provided_key))
            keys.extend(self._key_candidates())

            seen: set[bytes] = set()
            for _source, candidate in keys:
                if candidate in seen:
                    continue
                seen.add(candidate)
                try:
                    vault = _open_vault(blob, candidate)
                except Exception:
                    continue
                vault = self._normalize_vault(vault)
                self._key = candidate
                self._vault = vault
                self._ensure_key_persisted(candidate)
                self._save_vault()
                return candidate, vault

            # The vault exists but none of the available keys can open it.
            # Preserve it instead of crash-looping, then start a new vault and
            # migrate any local inspection records from credentials.json.
            stamp = time.strftime("%Y%m%d-%H%M%S")
            quarantine = self.vault_file.with_name(f"vault.enc.unreadable-{stamp}")
            try:
                os.replace(self.vault_file, quarantine)
                self._recovered_from = quarantine.name
                print(
                    f"passkeyd: could not decrypt {self.vault_file}; "
                    f"moved it to {quarantine.name} and started a new vault",
                    file=sys.stderr,
                    flush=True,
                )
            except Exception as exc:
                print(f"passkeyd: vault is unreadable and could not be moved: {exc}", file=sys.stderr)

            key = provided_key or self._get_or_create_key()
            if provided_key is not None:
                self._ensure_key_persisted(provided_key)
            vault = self._fresh_vault()
            self._key = key
            self._vault = vault
            self._migrate_legacy_records()
            self._save_vault()
            return key, vault

        key = provided_key or self._get_or_create_key()
        if provided_key is not None:
            self._ensure_key_persisted(provided_key)
        vault = self._fresh_vault()
        self._key = key
        self._vault = vault
        self._migrate_legacy_records()
        self._save_vault()
        return key, vault

    def _normalize_vault(self, vault: dict[str, Any]) -> dict[str, Any]:
        vault.setdefault("version", 2)
        vault.setdefault("requireVerificationAlways", True)
        vault.setdefault("autoPrompt", True)
        vault.setdefault("unlockTimeoutSeconds", int(DEFAULT_UNLOCK_TTL))
        vault.setdefault("credentials", [])
        vault.setdefault("recent", [])
        for credential in vault["credentials"]:
            credential.setdefault(
                "source", "browser" if credential.get("privateKeyPem") else "app"
            )
            credential.setdefault("browserUsable", bool(credential.get("privateKeyPem")))
            credential.setdefault("signCount", 0)
            credential.setdefault("userHandle", "")
            credential.setdefault("publicKeyCose", "")
            credential.setdefault("credProtect", 2)
            credential.setdefault("hmacSecret", False)
        vault["version"] = 2
        return vault

    def _migrate_legacy_records(self) -> None:
        legacy = self.data_dir / "credentials.json"
        if not legacy.exists():
            return
        try:
            payload = json.loads(legacy.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(payload, dict):
            return

        existing = {str(item.get("id", "")) for item in self._vault.get("credentials", [])}
        added = 0
        for record in payload.get("credentials", []):
            if not isinstance(record, dict):
                continue
            record_id = str(record.get("id") or "")
            if not record_id or record_id in existing:
                continue
            record = dict(record)
            record["source"] = "app"
            record["browserUsable"] = False
            record["migratedFrom"] = "credentials.json"
            record.setdefault("alg", "ES256")
            record.setdefault("discoverable", True)
            record.setdefault("credProtect", 2)
            record.setdefault("hmacSecret", False)
            record.setdefault("signCount", 0)
            record.setdefault("userHandle", "")
            self._vault.setdefault("credentials", []).append(record)
            existing.add(record_id)
            added += 1
        if added:
            self._vault.setdefault("recent", []).insert(
                0,
                {
                    "rpId": "local",
                    "action": f"Imported {added} local record(s)",
                    "time": time.strftime("%H:%M"),
                },
            )
            print(
                f"passkeyd: imported {added} record(s) from credentials.json into the encrypted vault",
                file=sys.stderr,
                flush=True,
            )

    def _save_vault(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(self.vault_file, _seal_vault(self._vault, self._key))

    # -- state ---------------------------------------------------------

    def _fingerprint_available(self) -> bool:
        now = time.time()
        if self._fingerprint_cache and now - self._fingerprint_cache[0] < 60:
            return self._fingerprint_cache[1]
        available = False
        if os.environ.get("LINUX_PASSKEY_DISABLE_FINGERPRINT") == "1":
            self._fingerprint_cache = (now, False)
            return False
        if shutil.which("fprintd-list"):
            try:
                result = subprocess.run(
                    ["fprintd-list", _user_name()],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                available = result.returncode == 0 and "Fingerprints for user" in result.stdout
            except Exception:
                available = False
        self._fingerprint_cache = (now, available)
        return available

    def _verification_method(self) -> str:
        if shutil.which("pkexec"):
            return "polkit"
        if self._fingerprint_available() and shutil.which("fprintd-verify"):
            return "fprintd"
        return "none"

    # -- unlock sessions -----------------------------------------------

    def _unlock_ttl(self) -> float:
        try:
            value = float(self._vault.get("unlockTimeoutSeconds", DEFAULT_UNLOCK_TTL))
        except (TypeError, ValueError):
            value = DEFAULT_UNLOCK_TTL
        return max(MIN_UNLOCK_TTL, min(value, MAX_UNLOCK_TTL))

    def _prune_sessions(self) -> None:
        now = time.monotonic()
        for token in [key for key, deadline in self._sessions.items() if deadline <= now]:
            self._sessions.pop(token, None)

    def _token_valid(self, token: Any) -> bool:
        if not isinstance(token, str) or not token:
            return False
        with self._lock:
            self._prune_sessions()
            return any(hmac.compare_digest(token, known) for known in self._sessions)

    def _state_payload(self, token: Any = None) -> dict[str, Any]:
        unlocked = self._token_valid(token)
        pending = self._pending
        if pending is not None and not unlocked:
            # Do not reveal which site or account is being requested until the
            # surface is unlocked. The bar can still show that one is waiting.
            pending = {"kind": str(pending.get("kind") or "get"), "locked": True}
        return {
            "version": VERSION,
            "serviceRunning": True,
            "passkeyCount": len(self._vault.get("credentials", [])) if unlocked else None,
            "requireVerificationAlways": bool(self._vault.get("requireVerificationAlways", True)),
            "autoPrompt": bool(self._vault.get("autoPrompt", True)),
            "unlockTimeoutSeconds": int(self._unlock_ttl()),
            "locked": not unlocked,
            "fingerprintAvailable": self._fingerprint_available(),
            "uhidAvailable": os.path.exists("/dev/uhid")
            and os.access("/dev/uhid", os.R_OK | os.W_OK),
            "hidActive": bool(getattr(self, "_hid_active", False)),
            "verificationMethod": self._verification_method(),
            "pendingRequest": pending,
            "hasPendingRequest": pending is not None,
            "recent": list(self._vault.get("recent", [])[:5]) if unlocked else [],
            "vaultRecovered": self._recovered_from,
        }

    def _publish_state(self) -> None:
        try:
            raw = json.dumps(self._state_payload(), separators=(",", ":")).encode("utf-8")
            _atomic_write(self.state_file, raw)
        except Exception as exc:
            print(f"passkeyd: could not publish state: {exc}", file=sys.stderr)

    def _lock_sessions(self, token: Any = "") -> dict[str, Any]:
        """Revoke one unlock token (or every token when none is given)."""
        with self._lock:
            if isinstance(token, str) and token:
                self._sessions.pop(token, None)
            else:
                self._sessions.clear()
            self._publish_state()
        return {"ok": True, "locked": True}

    def _refuse_if_locked(self, req: dict[str, Any]) -> dict[str, Any] | None:
        op = str(req.get("op") or "")
        if op not in UNLOCK_REQUIRED_OPS:
            return None
        if self._token_valid(req.get("token")):
            return None
        return {
            "ok": False,
            "error": "Locked",
            "message": "Unlock Linux Passkey with your fingerprint first",
        }

    def unlock_session(self, reason: str = "Unlock Linux Passkey") -> dict[str, Any]:
        """Verify the user and mint one short-lived management token."""
        now = time.monotonic()
        with self._lock:
            blocked_until = self._unlock_blocked_until
        if now < blocked_until:
            return {
                "ok": False,
                "error": "TooManyAttempts",
                "message": "Too many failed attempts; wait a moment and try again",
                "retryAfter": round(blocked_until - now, 1),
            }

        verified = False
        try:
            with self._verify_lock:
                verified = bool(self._verify_user(reason))
        except Exception as exc:
            print(f"passkeyd: unlock verification failed: {exc}", file=sys.stderr, flush=True)

        if not verified:
            with self._lock:
                self._unlock_failures += 1
                if self._unlock_failures >= MAX_UNLOCK_FAILURES:
                    self._unlock_failures = 0
                    self._unlock_blocked_until = time.monotonic() + UNLOCK_BLOCK_SECONDS
            return {
                "ok": False,
                "error": "UserVerificationFailed",
                "message": "Fingerprint or password verification was cancelled or failed",
            }

        ttl = self._unlock_ttl()
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._unlock_failures = 0
            self._unlock_blocked_until = 0.0
            self._prune_sessions()
            self._sessions[token] = time.monotonic() + ttl
            self._publish_state()
        return {
            "ok": True,
            "token": token,
            "expiresIn": int(ttl),
            "unlockTimeoutSeconds": int(ttl),
        }

    # -- verification --------------------------------------------------

    def _default_verify(self, reason: str) -> bool:
        if os.environ.get("LINUX_PASSKEY_AUTO_APPROVE") == "1":
            return True

        mode = os.environ.get("LINUX_PASSKEY_VERIFY", "auto").strip().lower()
        if mode == "none":
            return False

        if mode in ("auto", "polkit") and shutil.which("pkexec"):
            if self._polkit_verify(reason):
                return True
            # If pkexec was available, a dismissal or failure should not trigger
            # a second, different prompt. Only fall through when pkexec itself
            # is missing.
            return False

        if mode in ("auto", "fprintd") and self._fingerprint_available():
            return self._fprintd_verify()

        return False

    def _polkit_verify(self, reason: str, timeout: float = 90.0) -> bool:
        pkexec = shutil.which("pkexec")
        if not pkexec:
            return False
        command = ["/usr/bin/true"]
        omarchy_shell = shutil.which("omarchy-shell")
        if omarchy_shell:
            try:
                subprocess.run(
                    [
                        omarchy_shell,
                        "-q",
                        "omarchy.polkit",
                        "expect",
                        " ".join(command),
                        reason[:120],
                    ],
                    capture_output=True,
                    timeout=3,
                )
            except Exception:
                pass

        try:
            proc = subprocess.Popen(
                [pkexec, *command],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
        except Exception:
            return False

        self._verify_proc = proc
        try:
            _stdout, stderr = proc.communicate(timeout=timeout)
            if proc.returncode != 0 and stderr:
                # Surface pkexec's own error (e.g. "pkexec must be setuid
                # root" under a NoNewPrivileges-inflicting sandbox) in the
                # journal instead of making it look like a cancelled prompt.
                detail = stderr.decode("utf-8", "replace").strip().splitlines()[0][:300]
                print(f"passkeyd: pkexec verification failed: {detail}", file=sys.stderr, flush=True)
            return proc.returncode == 0
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
                proc.communicate(timeout=2)
            except Exception:
                pass
            return False
        finally:
            self._verify_proc = None

    def _fprintd_verify(self, timeout: float = 45.0) -> bool:
        verifier = shutil.which("fprintd-verify")
        if not verifier:
            return False
        try:
            proc = subprocess.Popen(
                [verifier, _user_name()],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            return False
        self._verify_proc = proc
        try:
            return proc.wait(timeout=timeout) == 0
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                pass
            return False
        finally:
            self._verify_proc = None

    # -- approval ------------------------------------------------------

    def _approval_reason(self, payload: dict[str, Any]) -> str:
        kind = payload.get("kind", "get")
        rp_id = str(payload.get("rpId") or "a website")
        username = str(payload.get("username") or "").strip()
        if kind == "create":
            return f"Create a passkey for {rp_id}" + (f" as {username}" if username else "")
        return f"Sign in to {rp_id} with a passkey"

    def _request_approval(self, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        if not self._approval_lock.acquire(blocking=False):
            # A previous request is still waiting for approval — usually
            # because its browser dialog was closed without a CTAPHID_CANCEL,
            # or because a second browser asked while the first prompt was
            # still open. Deny the stale request and take over instead of
            # making the new one wait behind it (which browsers show as a
            # hang or "device busy").
            self._cancel_pending()
            if not self._approval_lock.acquire(timeout=5.0):
                return {"approved": False, "error": "busy"}
        try:
            with self._lock:
                self._pending = payload
                self._pending_result = None
                self._pending_account_id = None
                self._pending_event.clear()
                self._verification_running = False
                self._publish_state()

            if self._vault.get("autoPrompt", True):
                self._start_verification()

            if not self._pending_event.wait(timeout):
                self._cancel_pending()
                return {"approved": False, "error": "timeout"}

            return self._pending_result or {"approved": False}
        finally:
            self._approval_lock.release()

    def _start_verification(self) -> None:
        with self._lock:
            if self._verification_running or self._pending is None:
                return
            self._verification_running = True
            payload = dict(self._pending)

        threading.Thread(
            target=self._run_verification,
            args=(payload,),
            name="passkeyd-verify",
            daemon=True,
        ).start()

    def _run_verification(self, payload: dict[str, Any]) -> None:
        verified = False
        try:
            with self._verify_lock:
                verified = bool(self._verify_user(self._approval_reason(payload)))
        except Exception as exc:
            print(f"passkeyd: verification failed: {exc}", file=sys.stderr, flush=True)

        with self._lock:
            self._verification_running = False
            self._verify_proc = None
            if self._pending is None:
                return
            result: dict[str, Any] = {"approved": verified}
            if self._pending_account_id:
                result["accountId"] = self._pending_account_id
            self._pending_result = result
            self._pending = None
            self._publish_state()
            self._pending_event.set()

    def _cancel_pending(self) -> None:
        with self._lock:
            proc = self._verify_proc
            self._verify_proc = None
            self._pending = None
            self._pending_result = {"approved": False}
            self._verification_running = False
            self._publish_state()
            self._pending_event.set()
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass

    def approve_pending(self, account_id: str = "") -> dict[str, Any]:
        start = False
        with self._lock:
            if self._pending is None:
                return {"ok": False, "error": "No pending request"}
            self._pending_account_id = account_id or None
            if not self._verification_running:
                start = True
        if start:
            self._start_verification()
        return {"ok": True, "pending": True}

    def deny_pending(self) -> dict[str, Any]:
        self._cancel_pending()
        return {"ok": True}

    def cancel_request(self, request_id: str) -> dict[str, Any]:
        with self._lock:
            pending = self._pending
        if pending is None or not request_id or pending.get("requestId") == request_id:
            self._cancel_pending()
            return {"ok": True}
        return {"ok": True, "ignored": True}

    # -- command handling ----------------------------------------------

    def handle_command(self, req: dict[str, Any]) -> dict[str, Any]:
        op = str(req.get("op") or "")
        token = req.get("token")
        try:
            if op in ("ping", "webauthn_ping"):
                state = self._state_payload(token)
                state["ok"] = True
                return state
            if op == "status":
                with self._lock:
                    return {"ok": True, **self._state_payload(token)}
            if op == "unlock":
                return self.unlock_session(
                    str(req.get("reason") or "Unlock Linux Passkey")
                )
            if op == "lock":
                return self._lock_sessions(token)
            locked = self._refuse_if_locked(req)
            if locked is not None:
                return locked
            if op == "set_unlock_timeout":
                value = _safe_int(req.get("value"), int(DEFAULT_UNLOCK_TTL))
                value = int(max(MIN_UNLOCK_TTL, min(value, MAX_UNLOCK_TTL)))
                with self._lock:
                    self._vault["unlockTimeoutSeconds"] = value
                    self._save_vault()
                    self._publish_state()
                return {"ok": True, "unlockTimeoutSeconds": value}
            if op == "list":
                with self._lock:
                    items = []
                    for credential in self._vault.get("credentials", []):
                        items.append(
                            {
                                key: credential.get(key)
                                for key in (
                                    "id",
                                    "rpId",
                                    "rpName",
                                    "username",
                                    "displayName",
                                    "alg",
                                    "discoverable",
                                    "credProtect",
                                    "hmacSecret",
                                    "createdAt",
                                    "lastUsedAt",
                                    "source",
                                    "browserUsable",
                                    "signCount",
                                )
                            }
                        )
                    return {"ok": True, "credentials": items}
            if op == "set_require_uv":
                with self._lock:
                    self._vault["requireVerificationAlways"] = bool(req.get("value", True))
                    self._save_vault()
                    self._publish_state()
                    return {"ok": True}
            if op == "set_auto_prompt":
                with self._lock:
                    self._vault["autoPrompt"] = bool(req.get("value", True))
                    self._save_vault()
                    self._publish_state()
                    return {"ok": True}
            if op == "delete":
                credential_id = str(req.get("id", ""))
                with self._lock:
                    before = len(self._vault.get("credentials", []))
                    self._vault["credentials"] = [
                        item
                        for item in self._vault.get("credentials", [])
                        if item.get("id") != credential_id
                    ]
                    self._save_vault()
                    self._publish_state()
                    return {"ok": len(self._vault["credentials"]) < before}
            if op == "reset":
                with self._verify_lock:
                    verified = self._verify_user("Confirm resetting all stored Linux Passkeys")
                if not verified:
                    return {"ok": False, "error": "User verification cancelled"}
                with self._lock:
                    self._vault["credentials"] = []
                    self._vault["recent"] = []
                    self._save_vault()
                    self._publish_state()
                    return {"ok": True}
            if op == "approve_pending":
                return self.approve_pending(str(req.get("accountId", "")))
            if op == "deny_pending":
                return self.deny_pending()
            if op == "webauthn_cancel":
                return self.cancel_request(str(req.get("requestId", "")))
            if op == "webauthn_create":
                return self._handle_create(req)
            if op == "webauthn_get":
                return self._handle_get(req)
            if op == "ctap_make_credential":
                return self._handle_ctap_create(req)
            if op == "ctap_get_assertion":
                return self._handle_ctap_get(req)
            if op == "ctap_u2f_register":
                return self._handle_u2f_register(req)
            if op == "ctap_u2f_authenticate":
                return self._handle_u2f_authenticate(req)
            if op == "create_local_record":
                return self.create_local_record(req)
            if op == "verify_user":
                verified = bool(
                    self._verify_user(str(req.get("reason") or "Verify Linux Passkey access"))
                )
                return {"ok": verified}
            return {"ok": False, "error": f"Unknown op: {op}"}
        except WebAuthnError as exc:
            return {"ok": False, "error": exc.name, "message": exc.message}
        except Exception as exc:
            print(f"passkeyd: error handling {op}: {exc}", file=sys.stderr, flush=True)
            return {"ok": False, "error": "InternalError", "message": str(exc)}

    # -- WebAuthn ------------------------------------------------------

    def _prepare_create(self, req: dict[str, Any]) -> dict[str, Any]:
        rp_id, origin = _validate_rp_origin(req.get("rpId"), req.get("origin"))
        challenge = str(req.get("challenge") or "")
        if not challenge:
            raise WebAuthnError("TypeError", "Missing WebAuthn challenge")
        try:
            b64u_decode(challenge)
        except Exception as exc:
            raise WebAuthnError("TypeError", "Invalid WebAuthn challenge") from exc

        raw_algs = req.get("algs")
        if not isinstance(raw_algs, list) or not raw_algs:
            raw_algs = [req.get("alg", "ES256")]
        cose_algs: list[int] = []
        for item in raw_algs:
            if isinstance(item, str):
                if item == "ES256":
                    cose_algs.append(-7)
                elif item == "EdDSA":
                    cose_algs.append(-8)
            elif isinstance(item, int) and item in (-7, -8):
                cose_algs.append(item)
        if not cose_algs:
            raise WebAuthnError("NotSupportedError", "No supported public-key algorithm")
        cose_alg = -7 if -7 in cose_algs else -8
        alg = _alg_from_cose(cose_alg)

        user_id_value = req.get("userId")
        if user_id_value:
            try:
                user_id = b64u_decode(str(user_id_value))
            except Exception as exc:
                raise WebAuthnError("TypeError", "Invalid user handle") from exc
        else:
            user_id = os.urandom(32)

        username = str(req.get("username") or "user")[:255]
        display_name = str(req.get("displayName") or username)[:255]
        extensions = req.get("extensions")
        if not isinstance(extensions, dict):
            extensions = {}
        cred_protect = max(1, min(3, _safe_int(extensions.get("credProtect"), 2)))
        prf_requested = "prf" in extensions or bool(extensions.get("hmacCreateSecret"))
        exclude = {
            str(item)
            for item in (req.get("excludeCredentialIds") or [])
            if isinstance(item, str)
        }
        return {
            "rpId": rp_id,
            "rpName": str(req.get("rpName") or rp_id)[:255],
            "origin": origin,
            "challenge": challenge,
            "userId": user_id,
            "username": username,
            "displayName": display_name,
            "alg": alg,
            "coseAlg": cose_alg,
            "discoverable": bool(req.get("discoverable", True)),
            "userVerification": str(req.get("userVerification") or "preferred"),
            "attestation": str(req.get("attestation") or "none"),
            "credProtect": cred_protect,
            "prfRequested": prf_requested,
            "excludeIds": exclude,
            "extensions": extensions,
            "timeout": _timeout_seconds(req.get("timeout")),
            "requestId": str(req.get("requestId") or ""),
        }

    def _prepare_get(self, req: dict[str, Any]) -> dict[str, Any]:
        rp_id, origin = _validate_rp_origin(req.get("rpId"), req.get("origin"))
        challenge = str(req.get("challenge") or "")
        if not challenge:
            raise WebAuthnError("TypeError", "Missing WebAuthn challenge")
        try:
            b64u_decode(challenge)
        except Exception as exc:
            raise WebAuthnError("TypeError", "Invalid WebAuthn challenge") from exc

        allow_ids = {
            str(item)
            for item in (req.get("allowCredentialIds") or [])
            if isinstance(item, str)
        }
        user_handle = str(req.get("userHandle") or "") or None
        extensions = req.get("extensions")
        if not isinstance(extensions, dict):
            extensions = {}
        return {
            "rpId": rp_id,
            "origin": origin,
            "challenge": challenge,
            "allowIds": allow_ids,
            "userHandle": user_handle,
            "userVerification": str(req.get("userVerification") or "preferred"),
            "extensions": extensions,
            "timeout": _timeout_seconds(req.get("timeout")),
            "requestId": str(req.get("requestId") or ""),
        }

    def _matching_credentials(self, prepared: dict[str, Any]) -> list[dict[str, Any]]:
        allow_ids = prepared.get("allowIds") or set()
        user_handle = prepared.get("userHandle")
        # U2F-created records only know the RP as its SHA-256 hash (the U2F
        # appParam); match those by hash so CTAP2 login still finds them.
        rp_hash = b64u_encode(hashlib.sha256(prepared["rpId"].encode("utf-8")).digest())
        matches: list[dict[str, Any]] = []
        with self._lock:
            for credential in self._vault.get("credentials", []):
                if credential.get("rpId") != prepared["rpId"] and credential.get("rpIdHash") != rp_hash:
                    continue
                if not credential.get("browserUsable") or not credential.get("privateKeyPem"):
                    continue
                if allow_ids and credential.get("id") not in allow_ids:
                    continue
                if user_handle and credential.get("userHandle") != user_handle:
                    continue
                matches.append(dict(credential))
        return matches

    def _handle_create(self, req: dict[str, Any]) -> dict[str, Any]:
        prepared = self._prepare_create(req)
        with self._lock:
            for credential in self._vault.get("credentials", []):
                if (
                    credential.get("rpId") == prepared["rpId"]
                    and credential.get("id") in prepared["excludeIds"]
                ):
                    raise WebAuthnError(
                        "InvalidStateError",
                        "A passkey for this account already exists",
                    )

        pending = {
            "requestId": prepared["requestId"] or b64u_encode(os.urandom(12)),
            "kind": "create",
            "rpId": prepared["rpId"],
            "rpName": prepared["rpName"],
            "username": prepared["username"],
            "origin": prepared["origin"],
            "accounts": [],
            "startedAt": time.time(),
        }
        decision = self._request_approval(pending, prepared["timeout"])
        if not decision.get("approved"):
            return {"ok": False, "error": "NotAllowedError"}

        return self.create_credential(prepared)

    def _handle_get(self, req: dict[str, Any]) -> dict[str, Any]:
        prepared = self._prepare_get(req)
        matches = self._matching_credentials(prepared)
        if not matches:
            return {"ok": False, "fallback": True, "error": "No matching local passkey"}

        needs_approval = (
            bool(self._vault.get("requireVerificationAlways", True))
            or prepared.get("userVerification") != "discouraged"
            or len(matches) > 1
        )
        user_verified = False
        if needs_approval:
            accounts = [
                {
                    "id": credential["id"],
                    "username": credential.get("username", ""),
                    "displayName": credential.get("displayName", ""),
                }
                for credential in matches
            ]
            pending = {
                "requestId": prepared["requestId"] or b64u_encode(os.urandom(12)),
                "kind": "get",
                "rpId": prepared["rpId"],
                "rpName": matches[0].get("rpName", prepared["rpId"]),
                "username": matches[0].get("username", ""),
                "origin": prepared["origin"],
                "accounts": accounts,
                "startedAt": time.time(),
            }
            decision = self._request_approval(pending, prepared["timeout"])
            if not decision.get("approved"):
                return {"ok": False, "error": "NotAllowedError"}
            user_verified = True
            chosen_id = str(decision.get("accountId") or "")
            chosen = next(
                (credential for credential in matches if credential["id"] == chosen_id),
                matches[0],
            )
        else:
            chosen = matches[0]
        return self.make_assertion(prepared, chosen["id"], user_verified=user_verified)

    # -- CTAP2 (virtual HID authenticator) -------------------------------
    #
    # The browser talks CTAPHID/CTAP2 to uhid_authenticator.py, which forwards
    # to these operations over the daemon Unix socket.
    # The browser builds clientDataJSON itself, so requests carry its hash.
    # Error replies use CTAP2 status codes in "ctapStatus" so the HID layer
    # can return them verbatim.

    @staticmethod
    def _ctap_timeout(value: Any) -> float:
        try:
            seconds = float(value)
        except (TypeError, ValueError):
            return DEFAULT_TIMEOUT
        if seconds <= 0:
            return DEFAULT_TIMEOUT
        return max(5.0, min(seconds, MAX_TIMEOUT))

    @staticmethod
    def _ctap_hash(req: dict[str, Any]) -> str:
        value = str(req.get("clientDataHash") or "")
        try:
            raw = b64u_decode(value)
        except Exception as exc:
            raise WebAuthnError("TypeError", "Invalid clientData hash") from exc
        if len(raw) != 32:
            raise WebAuthnError("TypeError", "clientData hash must be 32 bytes")
        return value

    @staticmethod
    def _ctap_rp_id(req: dict[str, Any]) -> str:
        rp_id = _normalize_host(str(req.get("rpId") or ""))
        if not rp_id or ":" in rp_id or "/" in rp_id:
            raise WebAuthnError("TypeError", "Invalid RP ID")
        return rp_id

    def _prepare_ctap_create(self, req: dict[str, Any]) -> dict[str, Any]:
        rp_id = self._ctap_rp_id(req)
        client_data_hash = self._ctap_hash(req)

        raw_algs = req.get("algs")
        cose_algs = [
            item for item in (raw_algs if isinstance(raw_algs, list) else []) if item in (-7, -8)
        ]
        if not cose_algs:
            raise WebAuthnError("NotSupportedError", "No supported public-key algorithm")
        cose_alg = -7 if -7 in cose_algs else -8

        user_id_value = req.get("userId")
        if user_id_value:
            try:
                user_id = b64u_decode(str(user_id_value))
            except Exception as exc:
                raise WebAuthnError("TypeError", "Invalid user handle") from exc
            if not user_id or len(user_id) > 64:
                raise WebAuthnError("TypeError", "Invalid user handle length")
        else:
            user_id = os.urandom(32)

        options = req.get("options") if isinstance(req.get("options"), dict) else {}
        extensions = req.get("extensions") if isinstance(req.get("extensions"), dict) else {}
        cred_protect = max(1, min(3, _safe_int(extensions.get("credProtect"), 2)))
        username = str(req.get("userName") or req.get("username") or "user")[:255]
        return {
            "rpId": rp_id,
            "rpName": str(req.get("rpName") or rp_id)[:255],
            "origin": "",
            "challenge": "",
            "clientDataHash": client_data_hash,
            "userId": user_id,
            "username": username,
            "displayName": str(req.get("displayName") or username)[:255],
            "alg": _alg_from_cose(cose_alg),
            "coseAlg": cose_alg,
            "discoverable": bool(options.get("rk", True)),
            "userVerification": "required" if options.get("uv") else "preferred",
            # Packed self-attestation: valid for browsers, and tools such as
            # libfido2 expect an attestation signature to be present.
            "attestation": "packed",
            "credProtect": cred_protect,
            "prfRequested": "hmac-secret" in extensions or "prf" in extensions,
            "excludeIds": {
                str(item) for item in (req.get("excludeCredentialIds") or []) if isinstance(item, str)
            },
            "extensions": extensions,
            "timeout": self._ctap_timeout(req.get("timeout")),
            "requestId": str(req.get("requestId") or ""),
            "up": bool(options.get("up", True)),
        }

    def _prepare_ctap_get(self, req: dict[str, Any]) -> dict[str, Any]:
        options = req.get("options") if isinstance(req.get("options"), dict) else {}
        extensions = req.get("extensions") if isinstance(req.get("extensions"), dict) else {}
        return {
            "rpId": self._ctap_rp_id(req),
            "origin": "",
            "challenge": "",
            "clientDataHash": self._ctap_hash(req),
            "allowIds": {
                str(item) for item in (req.get("allowCredentialIds") or []) if isinstance(item, str)
            },
            "userHandle": None,
            "userVerification": "required" if options.get("uv") else "preferred",
            "extensions": extensions,
            "timeout": self._ctap_timeout(req.get("timeout")),
            "requestId": str(req.get("requestId") or ""),
            "up": bool(options.get("up", True)),
            "uv": bool(options.get("uv", False)),
        }

    def _handle_ctap_create(self, req: dict[str, Any]) -> dict[str, Any]:
        prepared = self._prepare_ctap_create(req)
        with self._lock:
            for credential in self._vault.get("credentials", []):
                if (
                    credential.get("rpId") == prepared["rpId"]
                    and credential.get("id") in prepared["excludeIds"]
                ):
                    # CTAP2_ERR_CREDENTIAL_EXCLUDED
                    return {"ok": False, "ctapStatus": 0x19, "error": "CredentialExcluded"}

        if prepared["up"]:
            pending = {
                "requestId": prepared["requestId"] or b64u_encode(os.urandom(12)),
                "kind": "create",
                "rpId": prepared["rpId"],
                "rpName": prepared["rpName"],
                "username": prepared["username"],
                "origin": "",
                "accounts": [],
                "startedAt": time.time(),
            }
            decision = self._request_approval(pending, prepared["timeout"])
            if not decision.get("approved"):
                # CTAP2_ERR_OPERATION_DENIED (user declined / timed out)
                return {"ok": False, "ctapStatus": 0x27, "error": "OperationDenied"}

        result = self.create_credential(prepared)
        attestation = cbor_decode(b64u_decode(result["attestationObject"]))
        return {
            "ok": True,
            "credentialId": result["credentialId"],
            "attestationFormat": attestation.get("fmt", "none"),
            "attestationStatement": b64u_encode(cbor_encode(attestation.get("attStmt", {}))),
            "authenticatorData": b64u_encode(attestation.get("authData", b"")),
            "attestationObject": result["attestationObject"],
            "transports": ["usb"],
        }

    def _handle_ctap_get(self, req: dict[str, Any]) -> dict[str, Any]:
        prepared = self._prepare_ctap_get(req)
        matches = self._matching_credentials(prepared)
        if not matches:
            # CTAP2_ERR_NO_CREDENTIALS
            return {"ok": False, "ctapStatus": 0x2E, "error": "NoCredentials"}

        chosen = matches[0]
        user_verified = False
        if prepared["up"]:
            needs_approval = (
                bool(self._vault.get("requireVerificationAlways", True))
                or prepared.get("userVerification") != "discouraged"
                or len(matches) > 1
            )
            if needs_approval:
                accounts = [
                    {
                        "id": credential["id"],
                        "username": credential.get("username", ""),
                        "displayName": credential.get("displayName", ""),
                    }
                    for credential in matches
                ]
                pending = {
                    "requestId": prepared["requestId"] or b64u_encode(os.urandom(12)),
                    "kind": "get",
                    "rpId": prepared["rpId"],
                    "rpName": matches[0].get("rpName", prepared["rpId"]),
                    "username": matches[0].get("username", ""),
                    "origin": "",
                    "accounts": accounts,
                    "startedAt": time.time(),
                }
                decision = self._request_approval(pending, prepared["timeout"])
                if not decision.get("approved"):
                    return {"ok": False, "ctapStatus": 0x27, "error": "OperationDenied"}
                user_verified = True
                chosen_id = str(decision.get("accountId") or "")
                chosen = next(
                    (credential for credential in matches if credential["id"] == chosen_id),
                    matches[0],
                )

        result = self.make_assertion(
            prepared,
            chosen["id"],
            user_verified=user_verified,
            up=prepared["up"],
        )
        if not result.get("ok"):
            return {"ok": False, "ctapStatus": 0x2E, "error": "NoCredentials"}
        result["type"] = "public-key"
        result["matchCount"] = len(matches)
        result["credentialIds"] = [credential["id"] for credential in matches]
        return result

    # -- CTAP1/U2F (some hosts still probe/register over CTAPHID_MSG) ------
    #
    # U2F knows the relying party only as appParam = SHA-256(appId), so
    # records created here store rpIdHash instead of an rpId string; CTAP2
    # matching handles them by hash (see _matching_credentials).

    @staticmethod
    def _u2f_cert_der(key: Any) -> bytes:
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID

        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Linux Passkey")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.DER)

    def _handle_u2f_register(self, req: dict[str, Any]) -> dict[str, Any]:
        try:
            app_param = b64u_decode(str(req.get("appParam") or ""))
            challenge = b64u_decode(str(req.get("challengeParam") or ""))
        except Exception:
            return {"ok": False, "error": "Invalid U2F parameters"}
        if len(app_param) != 32 or len(challenge) != 32:
            return {"ok": False, "error": "Invalid U2F parameter length"}

        pending = {
            "requestId": str(req.get("requestId") or "") or b64u_encode(os.urandom(12)),
            "kind": "create",
            "rpId": "u2f-" + b64u_encode(app_param)[:12],
            "rpName": "Security key",
            "username": "",
            "origin": "",
            "accounts": [],
            "startedAt": time.time(),
        }
        decision = self._request_approval(pending, self._ctap_timeout(req.get("timeout")))
        if not decision.get("approved"):
            return {"ok": False, "error": "NotAllowedError"}

        key = _make_private_key("ES256")
        credential_id = os.urandom(32)
        numbers = key.public_key().public_numbers()
        public_key = b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
        signature = _sign(key, "ES256", app_param + challenge + credential_id + public_key)
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        record = {
            "id": b64u_encode(credential_id),
            "rpId": "",
            "rpIdHash": b64u_encode(app_param),
            "rpName": "Security key",
            "username": "",
            "displayName": "",
            "userHandle": "",
            "alg": "ES256",
            "coseAlg": -7,
            "publicKeyCose": b64u_encode(_cose_public_key_bytes(key, "ES256")),
            "privateKeyPem": _private_key_pem(key),
            "discoverable": False,
            "credProtect": 1,
            "hmacSecret": False,
            "prfSecret": "",
            "signCount": 0,
            "createdAt": now,
            "lastUsedAt": now,
            "source": "browser",
            "browserUsable": True,
        }
        with self._lock:
            self._vault.setdefault("credentials", []).insert(0, record)
            self._vault["recent"] = (
                [{"rpId": "Security key", "action": "Created", "time": time.strftime("%H:%M")}]
                + self._vault.get("recent", [])
            )[:8]
            self._save_vault()
            self._publish_state()

        return {
            "ok": True,
            "keyHandle": b64u_encode(credential_id),
            "publicKey": b64u_encode(public_key),
            "signature": b64u_encode(signature),
            "certificate": b64u_encode(self._u2f_cert_der(key)),
        }

    def _handle_u2f_authenticate(self, req: dict[str, Any]) -> dict[str, Any]:
        try:
            app_param = b64u_decode(str(req.get("appParam") or ""))
            challenge = b64u_decode(str(req.get("challengeParam") or ""))
            key_handle = b64u_decode(str(req.get("keyHandle") or ""))
        except Exception:
            return {"ok": False, "recognized": False, "error": "Invalid U2F parameters"}
        if len(app_param) != 32 or len(challenge) != 32 or not key_handle:
            return {"ok": False, "recognized": False, "error": "Invalid U2F parameter length"}

        key_handle_b64 = b64u_encode(key_handle)
        with self._lock:
            record = next(
                (item for item in self._vault.get("credentials", []) if item.get("id") == key_handle_b64),
                None,
            )
            record = dict(record) if record else None
        if record is None or not record.get("privateKeyPem"):
            return {"ok": False, "recognized": False, "error": "WrongData"}

        rp_match = record.get("rpIdHash") == b64u_encode(app_param) or (
            bool(record.get("rpId"))
            and hashlib.sha256(record["rpId"].encode("utf-8")).digest() == app_param
        )
        if str(req.get("mode") or "sign") == "check":
            return {"ok": True, "recognized": True, "rpMatch": rp_match}
        if not rp_match or record.get("alg", "ES256") != "ES256":
            return {"ok": False, "recognized": True, "rpMatch": rp_match, "error": "WrongData"}

        pending = {
            "requestId": str(req.get("requestId") or "") or b64u_encode(os.urandom(12)),
            "kind": "get",
            "rpId": record.get("rpId") or ("u2f-" + b64u_encode(app_param)[:12]),
            "rpName": record.get("rpName", ""),
            "username": record.get("username", ""),
            "origin": "",
            "accounts": [
                {
                    "id": record["id"],
                    "username": record.get("username", ""),
                    "displayName": record.get("displayName", ""),
                }
            ],
            "startedAt": time.time(),
        }
        decision = self._request_approval(pending, self._ctap_timeout(req.get("timeout")))
        if not decision.get("approved"):
            return {"ok": False, "recognized": True, "rpMatch": True, "error": "NotAllowedError"}

        with self._lock:
            target = next(
                (item for item in self._vault.get("credentials", []) if item.get("id") == key_handle_b64),
                None,
            )
            if target is None:
                return {"ok": False, "recognized": False, "error": "WrongData"}
            target["signCount"] = _safe_int(target.get("signCount"), 0) + 1
            target["lastUsedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            sign_count = target["signCount"]
            key = _load_private_key(target["privateKeyPem"])
            self._vault["recent"] = (
                [{"rpId": record.get("rpId", ""), "action": "Signed in", "time": time.strftime("%H:%M")}]
                + self._vault.get("recent", [])
            )[:8]
            self._save_vault()
            self._publish_state()

        presence = 0x01
        signature = _sign(
            key,
            "ES256",
            app_param + bytes([presence]) + sign_count.to_bytes(4, "big") + challenge,
        )
        return {
            "ok": True,
            "recognized": True,
            "rpMatch": True,
            "presence": presence,
            "counter": sign_count,
            "signature": b64u_encode(signature),
        }

    def create_credential(
        self,
        prepared: dict[str, Any],
        user_verified: bool = True,
    ) -> dict[str, Any]:
        credential_id = os.urandom(32)
        credential_id_b64 = b64u_encode(credential_id)
        alg = prepared["alg"]
        key = _make_private_key(alg)
        cose = _cose_public_key_bytes(key, alg)
        if prepared.get("clientDataHash"):
            # CTAP2 path: the browser already built clientDataJSON and only
            # hands us its hash. The placeholder is never sent to a relying
            # party; the attestation below signs the real hash.
            client_data = b"{}"
            client_data_hash = b64u_decode(str(prepared["clientDataHash"]))
        else:
            client_data = _client_data("create", prepared["challenge"], prepared["origin"])
            client_data_hash = hashlib.sha256(client_data).digest()
        flags = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT
        if not user_verified:
            flags &= ~FLAG_UV

        auth_extensions: dict[str, Any] | None = None
        if prepared.get("clientDataHash") and "hmac-secret" in prepared.get("extensions", {}):
            auth_extensions = {"hmac-secret": True}
            flags |= FLAG_ED

        auth_data = _auth_data(
            prepared["rpId"],
            flags,
            0,
            attested=(credential_id, cose),
            extensions=auth_extensions,
        )
        fmt = (
            "packed"
            if prepared.get("attestation") in ("direct", "enterprise", "packed")
            else "none"
        )
        attestation = _attestation_object(
            fmt,
            auth_data,
            key,
            alg,
            client_data_hash,
        )

        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        record = {
            "id": credential_id_b64,
            "rpId": prepared["rpId"],
            "rpName": prepared["rpName"],
            "username": prepared["username"],
            "displayName": prepared["displayName"],
            "userHandle": b64u_encode(prepared["userId"]),
            "alg": alg,
            "coseAlg": prepared["coseAlg"],
            "publicKeyCose": b64u_encode(cose),
            "privateKeyPem": _private_key_pem(key),
            "discoverable": bool(prepared["discoverable"]),
            "credProtect": int(prepared["credProtect"]),
            "hmacSecret": bool(prepared["prfRequested"]),
            "prfSecret": b64u_encode(os.urandom(32)) if prepared["prfRequested"] else "",
            "signCount": 0,
            "createdAt": now,
            "lastUsedAt": now,
            "source": "browser",
            "browserUsable": True,
        }

        with self._lock:
            self._vault.setdefault("credentials", []).insert(0, record)
            self._vault["recent"] = (
                [
                    {
                        "rpId": prepared["rpId"],
                        "action": "Created",
                        "time": time.strftime("%H:%M"),
                    }
                ]
                + self._vault.get("recent", [])
            )[:8]
            self._save_vault()
            self._publish_state()

        client_extensions: dict[str, Any] = {}
        if prepared.get("prfRequested"):
            client_extensions["prf"] = {"enabled": True}
        if "credProtect" in prepared.get("extensions", {}):
            client_extensions["credProtect"] = int(prepared["credProtect"])

        return {
            "ok": True,
            "credentialId": credential_id_b64,
            "rawId": credential_id_b64,
            "clientDataJSON": b64u_encode(client_data),
            "attestationObject": b64u_encode(attestation),
            "authenticatorData": b64u_encode(auth_data),
            "publicKey": b64u_encode(cose),
            "publicKeySpki": b64u_encode(_spki_public_key_bytes(key)),
            "publicKeyAlgorithm": prepared["coseAlg"],
            "transports": ["internal"],
            "userHandle": b64u_encode(prepared["userId"]),
            "clientExtensionResults": client_extensions,
            "attestationFormat": fmt,
            "userVerified": user_verified,
            "signCount": 0,
        }

    def make_assertion(
        self,
        prepared: dict[str, Any],
        credential_id: str,
        user_verified: bool = True,
        up: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            record = next(
                (
                    item
                    for item in self._vault.get("credentials", [])
                    if item.get("id") == credential_id
                ),
                None,
            )
            if record is None or not record.get("privateKeyPem"):
                return {"ok": False, "fallback": True, "error": "No matching local passkey"}
            record = dict(record)
            record["signCount"] = _safe_int(record.get("signCount"), 0) + 1
            sign_count = record["signCount"]
            key = _load_private_key(record["privateKeyPem"])

        if prepared.get("clientDataHash"):
            client_data = b"{}"
            client_data_hash = b64u_decode(str(prepared["clientDataHash"]))
        else:
            client_data = _client_data("get", prepared["challenge"], prepared["origin"])
            client_data_hash = hashlib.sha256(client_data).digest()
        extensions = prepared.get("extensions") or {}
        client_extensions: dict[str, Any] = {}
        prf = extensions.get("prf") if isinstance(extensions, dict) else None
        if isinstance(prf, dict):
            evaluation = prf.get("eval") if isinstance(prf.get("eval"), dict) else {}
            salt = evaluation.get("first")
            if salt:
                try:
                    salt_bytes = b64u_decode(str(salt))
                except Exception:
                    salt_bytes = b""
                secret = b64u_decode(record.get("prfSecret") or "") if record.get("prfSecret") else b""
                if not secret:
                    secret = hashlib.sha256(record["id"].encode("ascii")).digest()
                if salt_bytes:
                    output = hmac.new(secret, salt_bytes, hashlib.sha256).digest()
                    client_extensions["prf"] = {"results": {"first": b64u_encode(output)}}

        hmac_get = extensions.get("hmacGetSecret") if isinstance(extensions, dict) else None
        if isinstance(hmac_get, dict):
            secret = b64u_decode(record.get("prfSecret") or "") if record.get("prfSecret") else b""
            if not secret:
                secret = hashlib.sha256(record["id"].encode("ascii")).digest()
            outputs: dict[str, Any] = {}
            client_outputs: dict[str, Any] = {}
            for index, source_key in ((1, "salt1"), (2, "salt2")):
                salt = hmac_get.get(source_key)
                if not salt:
                    continue
                try:
                    salt_bytes = b64u_decode(str(salt))
                except Exception:
                    continue
                output = hmac.new(secret, salt_bytes, hashlib.sha256).digest()
                outputs[f"output{index}"] = output
                client_outputs[f"output{index}"] = b64u_encode(output)
            if outputs:
                client_extensions["hmacGetSecret"] = client_outputs

        # CTAP2 hmac-secret: outputs belong in authenticatorData extensions
        # (key "hmac-secret" -> {1: output1, 2: output2}). The browser shim
        # path keeps PRF results in clientExtensionResults instead.
        auth_extensions: dict[str, Any] | None = None
        ctap_hmac = extensions.get("hmac-secret") if isinstance(extensions, dict) else None
        if prepared.get("clientDataHash") and isinstance(ctap_hmac, dict):
            secret = b64u_decode(record.get("prfSecret") or "") if record.get("prfSecret") else b""
            if not secret:
                secret = hashlib.sha256(record["id"].encode("ascii")).digest()
            outputs_ctap: dict[int, bytes] = {}
            for index in (1, 2):
                salt = ctap_hmac.get(index) or ctap_hmac.get(str(index))
                if not salt:
                    continue
                try:
                    salt_bytes = b64u_decode(str(salt))
                except Exception:
                    continue
                outputs_ctap[index] = hmac.new(secret, salt_bytes, hashlib.sha256).digest()
            if outputs_ctap:
                auth_extensions = {"hmac-secret": outputs_ctap}

        flags = FLAG_BE | FLAG_BS
        if up:
            flags |= FLAG_UP
        if user_verified and up:
            flags |= FLAG_UV
        if auth_extensions:
            flags |= FLAG_ED

        # On the shim path PRF results stay out of authenticatorData so the
        # signed bytes stay minimal; on the CTAP path the browser reads the
        # hmac-secret outputs from the extension data above.
        auth_data = _auth_data(
            prepared["rpId"],
            flags,
            sign_count,
            extensions=auth_extensions,
        )
        alg = record.get("alg", "ES256")
        signature = _sign(key, alg, auth_data + client_data_hash)

        with self._lock:
            target = next(
                (
                    item
                    for item in self._vault.get("credentials", [])
                    if item.get("id") == credential_id
                ),
                None,
            )
            if target is not None:
                target["lastUsedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                target["signCount"] = sign_count
                self._vault["recent"] = (
                    [
                        {
                            "rpId": prepared["rpId"],
                            "action": "Signed in",
                            "time": time.strftime("%H:%M"),
                        }
                    ]
                    + self._vault.get("recent", [])
                )[:8]
                self._save_vault()
                self._publish_state()

        return {
            "ok": True,
            "credentialId": credential_id,
            "rawId": credential_id,
            "clientDataJSON": b64u_encode(client_data),
            "authenticatorData": b64u_encode(auth_data),
            "signature": b64u_encode(signature),
            "userHandle": record.get("userHandle") or "",
            "username": record.get("username") or "",
            "displayName": record.get("displayName") or "",
            "clientExtensionResults": client_extensions,
            "userVerified": user_verified,
            "signCount": sign_count,
        }

    # -- local records -------------------------------------------------

    def create_local_record(self, req: dict[str, Any]) -> dict[str, Any]:
        rp_id = str(req.get("rpId") or "").strip()
        username = str(req.get("username") or "").strip()
        if not rp_id or not username:
            raise WebAuthnError("TypeError", "A website and account name are required")
        if "://" in rp_id or "/" in rp_id:
            rp_id = urlparse(rp_id).hostname or rp_id
        alg = "EdDSA" if req.get("alg") == "EdDSA" else "ES256"
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        record = {
            "id": "cred_" + os.urandom(12).hex(),
            "rpId": rp_id,
            "rpName": rp_id,
            "username": username[:255],
            "displayName": username[:255],
            "alg": alg,
            "discoverable": bool(req.get("discoverable", True)),
            "credProtect": 2,
            "hmacSecret": False,
            "signCount": 0,
            "userHandle": "",
            "publicKeyCose": "",
            "createdAt": now,
            "lastUsedAt": now,
            "source": "app",
            "browserUsable": False,
        }
        with self._lock:
            self._vault.setdefault("credentials", []).insert(0, record)
            self._save_vault()
            self._publish_state()
        return {"ok": True, "id": record["id"]}

    # -- socket --------------------------------------------------------

    def _read_request(self, conn: socket.socket) -> dict[str, Any] | None:
        conn.settimeout(5.0)
        buffer = b""
        while b"\n" not in buffer and len(buffer) < MAX_MESSAGE:
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buffer += chunk
        raw = buffer.split(b"\n", 1)[0].strip()
        if not raw:
            return None
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Request must be a JSON object")
        return value

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            try:
                credentials = conn.getsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_PEERCRED,
                    struct.calcsize("3i"),
                )
                _pid, uid, _gid = struct.unpack("3i", credentials)
                if uid != os.getuid():
                    return
            except OSError:
                pass

            request = self._read_request(conn)
            if request is None:
                return
            response = self.handle_command(request)
            conn.sendall(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")
        except Exception as exc:
            print(f"passkeyd: socket error: {exc}", file=sys.stderr, flush=True)
            try:
                conn.sendall(
                    json.dumps(
                        {"ok": False, "error": "InternalError", "message": str(exc)},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    + b"\n"
                )
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _start_hid(self) -> None:
        """Start the virtual FIDO2 HID authenticator when possible.

        This is what lets Chrome's and Firefox's *native* passkey prompts
        find Linux Passkey as a security-key-like device and then trigger
        the fingerprint/polkit approval. Failure is never fatal: the
        daemon keeps working on its own.
        """
        self._hid_active = False
        self._hid_authenticator = None
        if os.environ.get("LINUX_PASSKEY_DISABLE_HID") == "1":
            return
        if not os.path.exists("/dev/uhid") or not os.access("/dev/uhid", os.R_OK | os.W_OK):
            print(
                "passkeyd: /dev/uhid is not accessible; virtual HID authenticator "
                "disabled (install the udev rule and modules-load snippet from "
                "packaging/, add your user to the input group, then log in again)",
                file=sys.stderr,
                flush=True,
            )
            return
        module = _load_hid_module()
        if module is None:
            return
        try:
            authenticator = module.UhidAuthenticator(str(self.socket_path))
            authenticator.start()
        except Exception as exc:
            print(f"passkeyd: could not start HID authenticator: {exc}", file=sys.stderr, flush=True)
            return
        self._hid_authenticator = authenticator
        self._hid_active = True

    def serve(self) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, 0o700)
        if self.socket_path.exists():
            self.socket_path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o600)
            server.listen(16)
            print(f"passkeyd {VERSION} listening on {self.socket_path}", flush=True)
            self._start_hid()
            if self._hid_active:
                print("passkeyd: virtual FIDO2 HID authenticator active", flush=True)
            while True:
                conn, _address = server.accept()
                threading.Thread(
                    target=self._handle_conn,
                    args=(conn,),
                    name="passkeyd-client",
                    daemon=True,
                ).start()
        finally:
            try:
                server.close()
            except Exception:
                pass
            if self.socket_path.exists():
                try:
                    self.socket_path.unlink()
                except Exception:
                    pass


def _load_hid_module() -> Any | None:
    """Load uhid_authenticator from the install layout, if present.

    Candidates are tried in priority order (explicit override, the directory
    containing this file, then the lib dirs used by the per-user and system
    installers) so a stale copy elsewhere cannot shadow the current one.
    """
    import importlib.util

    here = Path(__file__).resolve().parent
    candidates = [
        here,
        here / "linux-passkey",
        Path.home() / ".local" / "lib" / "linux-passkey",
        Path("/usr/lib/linux-passkey"),
    ]
    env_dir = os.environ.get("LINUX_PASSKEY_MODULE_DIR")
    if env_dir:
        candidates.insert(0, Path(env_dir))

    last_error: Exception | None = None
    for candidate in candidates:
        module_file = candidate / "uhid_authenticator.py"
        if not module_file.exists():
            continue
        try:
            spec = importlib.util.spec_from_file_location("uhid_authenticator", module_file)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            sys.modules.setdefault("uhid_authenticator", module)
            spec.loader.exec_module(module)
            return module
        except Exception as exc:  # keep trying other locations
            last_error = exc
    if last_error is not None:
        print(
            f"passkeyd: uhid_authenticator module unavailable: {last_error}",
            file=sys.stderr,
            flush=True,
        )
    return None


def _harden_process() -> None:
    """Make the decrypted vault harder to lift from the daemon process.

    ``PR_SET_DUMPABLE=0`` stops same-UID processes from opening
    ``/proc/<pid>/mem`` and from using ptrace to read the master key and
    plaintext credentials out of passkeyd. Core dumps are disabled for the
    same reason. Both calls are best-effort: a kernel or environment that
    refuses them must not stop the authenticator.
    """
    if os.environ.get("LINUX_PASSKEY_ALLOW_DEBUG") == "1":
        return
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass
    if sys.platform != "linux":
        return
    try:
        import ctypes

        pr_set_dumpable = 4
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(pr_set_dumpable, 0, 0, 0, 0)
    except Exception:
        pass


def main() -> int:
    os.umask(0o077)
    _harden_process()
    daemon = PasskeyDaemon()
    try:
        daemon.serve()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
