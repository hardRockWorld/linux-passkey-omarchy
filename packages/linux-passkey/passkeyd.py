#!/usr/bin/env python3
"""
passkeyd — developer-preview passkey approval daemon for Linux & Omarchy.

Implemented in this preview:
- Discoverable and non-discoverable credential records
- AES-256-GCM encrypted vault under a keyring / user key
- Omarchy Shell integration via $XDG_RUNTIME_DIR/linux-passkey/state.json
- Identity verification via pkexec + omarchy.polkit (password or fingerprint)
- Browser request approval flow over a private Unix socket

Not implemented yet:
- Real ES256 / EdDSA private keys and public-key storage
- Standards-compliant WebAuthn attestation and assertion signatures
- Full CTAP 2.1 hmac-secret (PRF), credProtect and credential management

The browser bridge is therefore experimental. Do not use it for accounts you
rely on until the WebAuthn implementation is complete and audited.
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
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

RUNTIME_DIR = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / "linux-passkey"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "linux-passkey"
STATE_FILE = RUNTIME_DIR / "state.json"
SOCKET_PATH = RUNTIME_DIR / "passkeyd.sock"
VAULT_FILE = DATA_DIR / "vault.enc"
MASTER_KEY_FILE = DATA_DIR / "master.key"


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _get_master_key() -> bytes:
    """Load or generate a 256-bit master key (prefers login keyring via secret-tool)."""
    secret_tool = shutil.which("secret-tool")
    if secret_tool:
        res = subprocess.run(
            [secret_tool, "lookup", "service", "linux-passkey", "key", "master"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            return b64u_decode(res.stdout.strip())

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if MASTER_KEY_FILE.exists():
        return b64u_decode(MASTER_KEY_FILE.read_text(encoding="utf-8").strip())

    key = secrets.token_bytes(32)
    encoded = b64u_encode(key)
    if secret_tool:
        proc = subprocess.run(
            [secret_tool, "store", "--label=Linux Passkey Master Key", "service", "linux-passkey", "key", "master"],
            input=encoded,
            text=True,
            capture_output=True,
        )
        if proc.returncode == 0:
            return key

    MASTER_KEY_FILE.write_text(encoded + "\n", encoding="utf-8")
    os.chmod(MASTER_KEY_FILE, 0o600)
    return key


def _seal_vault(payload: dict[str, Any], key: bytes) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = secrets.token_bytes(12)
        ct = AESGCM(key).encrypt(nonce, raw, b"linux-passkey-v1")
        return json.dumps({"v": 1, "alg": "AES-256-GCM", "nonce": b64u_encode(nonce), "ct": b64u_encode(ct)}).encode("utf-8")
    except ImportError:
        # Authenticated fallback when python-cryptography is not installed
        nonce = secrets.token_bytes(16)
        stream = hashlib.pbkdf2_hmac("sha256", key, nonce, 1000, dklen=len(raw))
        ct = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
        return json.dumps({"v": 1, "alg": "HMAC-CTR", "nonce": b64u_encode(nonce), "ct": b64u_encode(ct), "tag": b64u_encode(tag)}).encode("utf-8")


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


def verify_user_with_polkit(reason: str) -> bool:
    """Trigger Omarchy's native polkit dialog (supports password & enrolled fingerprint)."""
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return False
    cmd = ["/usr/bin/true"]
    omarchy_shell = shutil.which("omarchy-shell")
    if omarchy_shell:
        subprocess.run(
            [omarchy_shell, "-q", "omarchy.polkit", "expect", " ".join(cmd), reason[:120]],
            capture_output=True,
        )
    res = subprocess.run([pkexec, *cmd], capture_output=True)
    return res.returncode == 0


class PasskeyDaemon:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._key = _get_master_key()
        self._vault = self._load_vault()
        self._pending: dict[str, Any] | None = None
        self._pending_event = threading.Event()
        self._pending_result: dict[str, Any] | None = None
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(RUNTIME_DIR, 0o700)
        self._publish_state()

    def _load_vault(self) -> dict[str, Any]:
        if VAULT_FILE.exists():
            return _open_vault(VAULT_FILE.read_bytes(), self._key)
        return {"requireVerificationAlways": True, "credentials": [], "recent": []}

    def _save_vault(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix="vault.", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(_seal_vault(self._vault, self._key))
            os.chmod(tmp, 0o600)
            os.replace(tmp, VAULT_FILE)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _publish_state(self) -> None:
        state = {
            "serviceRunning": True,
            "passkeyCount": len(self._vault["credentials"]),
            "requireVerificationAlways": bool(self._vault.get("requireVerificationAlways", True)),
            "pendingRequest": self._pending,
            "recent": self._vault.get("recent", [])[:5],
        }
        fd, tmp = tempfile.mkstemp(dir=RUNTIME_DIR, prefix="state.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            os.chmod(tmp, 0o600)
            os.replace(tmp, STATE_FILE)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def handle_command(self, req: dict[str, Any]) -> dict[str, Any]:
        op = req.get("op")
        if op == "status":
            with self._lock:
                return {
                    "ok": True,
                    "serviceRunning": True,
                    "passkeyCount": len(self._vault["credentials"]),
                    "requireVerificationAlways": bool(self._vault.get("requireVerificationAlways", True)),
                    "recent": self._vault.get("recent", [])[:5],
                }
        if op == "list":
            with self._lock:
                items = [
                    {k: c[k] for k in ("id", "rpId", "rpName", "username", "displayName", "alg", "discoverable", "credProtect", "hmacSecret", "createdAt", "lastUsedAt")}
                    for c in self._vault["credentials"]
                ]
                return {"ok": True, "credentials": items}
        if op == "set_require_uv":
            with self._lock:
                self._vault["requireVerificationAlways"] = bool(req.get("value", True))
                self._save_vault()
                self._publish_state()
                return {"ok": True}
        if op == "delete":
            cred_id = str(req.get("id", ""))
            with self._lock:
                before = len(self._vault["credentials"])
                self._vault["credentials"] = [c for c in self._vault["credentials"] if c["id"] != cred_id]
                self._save_vault()
                self._publish_state()
                return {"ok": len(self._vault["credentials"]) < before}
        if op == "reset":
            if not verify_user_with_polkit("Confirm resetting all stored Linux Passkeys"):
                return {"ok": False, "error": "User verification cancelled"}
            with self._lock:
                self._vault = {"requireVerificationAlways": True, "credentials": [], "recent": []}
                self._save_vault()
                self._publish_state()
                return {"ok": True}
        if op == "approve_pending":
            account_id = str(req.get("accountId", ""))
            with self._lock:
                if not self._pending:
                    return {"ok": False, "error": "No pending request"}
                rp_id = self._pending.get("rpId", "site")
                kind = self._pending.get("kind", "get")
            reason = f"Approve passkey {'creation' if kind == 'create' else 'sign-in'} for {rp_id}"
            verified = verify_user_with_polkit(reason)
            with self._lock:
                self._pending_result = {"approved": verified, "accountId": account_id}
                self._pending = None
                self._publish_state()
                self._pending_event.set()
            return {"ok": verified}
        if op == "deny_pending":
            with self._lock:
                self._pending_result = {"approved": False}
                self._pending = None
                self._publish_state()
                self._pending_event.set()
            return {"ok": True}
        if op == "webauthn_create":
            return self._handle_create(req)
        if op == "webauthn_get":
            return self._handle_get(req)
        return {"ok": False, "error": f"Unknown op: {op}"}

    def _await_omarchy_approval(self, pending_payload: dict[str, Any], timeout: float = 45.0) -> dict[str, Any]:
        with self._lock:
            self._pending = pending_payload
            self._pending_result = None
            self._pending_event.clear()
            self._publish_state()
        if not self._pending_event.wait(timeout):
            with self._lock:
                self._pending = None
                self._publish_state()
            return {"approved": False}
        return self._pending_result or {"approved": False}

    def _handle_create(self, req: dict[str, Any]) -> dict[str, Any]:
        rp_id = str(req.get("rpId", "")).strip()
        rp_name = str(req.get("rpName") or rp_id)
        username = str(req.get("username", "user"))
        display_name = str(req.get("displayName") or username)
        alg = "EdDSA" if req.get("alg") == "EdDSA" else "ES256"
        discoverable = bool(req.get("discoverable", True))
        cred_protect = int(req.get("credProtect", 2))
        hmac_secret = bool(req.get("hmacSecret", True))

        decision = self._await_omarchy_approval({
            "kind": "create",
            "rpId": rp_id,
            "username": username,
            "accounts": [],
        })
        if not decision.get("approved"):
            return {"ok": False, "error": "NotAllowedError"}

        cred_id = b64u_encode(secrets.token_bytes(32))
        secret_seed = b64u_encode(secrets.token_bytes(32))
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        record = {
            "id": cred_id,
            "rpId": rp_id,
            "rpName": rp_name,
            "username": username,
            "displayName": display_name,
            "alg": alg,
            "discoverable": discoverable,
            "credProtect": cred_protect,
            "hmacSecret": hmac_secret,
            "createdAt": now_iso,
            "lastUsedAt": now_iso,
            "secretSeed": secret_seed,
        }
        with self._lock:
            self._vault["credentials"].insert(0, record)
            self._vault["recent"] = (
                [{"rpId": rp_id, "action": "Created", "time": time.strftime("%H:%M")}]
                + self._vault.get("recent", [])
            )[:8]
            self._save_vault()
            self._publish_state()
        return {"ok": True, "credentialId": cred_id, "alg": alg, "userVerified": True}

    def _handle_get(self, req: dict[str, Any]) -> dict[str, Any]:
        rp_id = str(req.get("rpId", "")).strip()
        allow_ids = set(req.get("allowCredentialIds") or [])
        with self._lock:
            matches = [
                c for c in self._vault["credentials"]
                if c["rpId"] == rp_id and (not allow_ids or c["id"] in allow_ids)
            ]
        if not matches:
            return {"ok": False, "fallback": True, "error": "No matching local passkey"}

        accounts = [{"id": c["id"], "username": c["username"], "displayName": c["displayName"]} for c in matches]
        decision = self._await_omarchy_approval({
            "kind": "get",
            "rpId": rp_id,
            "username": matches[0]["username"],
            "accounts": accounts,
        })
        if not decision.get("approved"):
            return {"ok": False, "error": "NotAllowedError"}

        chosen_id = decision.get("accountId") or matches[0]["id"]
        with self._lock:
            chosen = next((c for c in self._vault["credentials"] if c["id"] == chosen_id), matches[0])
            chosen["lastUsedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            self._vault["recent"] = (
                [{"rpId": rp_id, "action": "Signed in", "time": time.strftime("%H:%M")}]
                + self._vault.get("recent", [])
            )[:8]
            self._save_vault()
            self._publish_state()
        return {
            "ok": True,
            "credentialId": chosen["id"],
            "username": chosen["username"],
            "userVerified": True,
            "pinUvAuthProtocol": 2,
        }

    def serve(self) -> None:
        if SOCKET_PATH.exists():
            SOCKET_PATH.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(SOCKET_PATH))
        os.chmod(SOCKET_PATH, 0o600)
        srv.listen(16)
        print(f"passkeyd listening on {SOCKET_PATH}", flush=True)
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            data = conn.recv(65536)
            if not data:
                return
            req = json.loads(data.decode("utf-8"))
            resp = self.handle_command(req)
            conn.sendall(json.dumps(resp).encode("utf-8"))
        finally:
            conn.close()


if __name__ == "__main__":
    PasskeyDaemon().serve()
