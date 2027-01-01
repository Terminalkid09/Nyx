"""Owner-only WireGuard key storage, rotation and revocation."""
from __future__ import annotations

import base64
import binascii
import uuid
from pathlib import Path

from core import secrets_store

KEY_PREFIX = "remote_wireguard"
_SECRET_PARTS = ("server_private", "server_public", "peer_private", "peer_public")


def validate_wireguard_key(value: object, *, field: str = "key") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a base64 WireGuard key")
    text = value.strip()
    if len(text) != 44 or not text.endswith("="):
        raise ValueError(f"{field} must be a 32-byte base64 WireGuard key")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{field} must be a 32-byte base64 WireGuard key") from exc
    if len(raw) != 32:
        raise ValueError(f"{field} must be a 32-byte base64 WireGuard key")
    return text


def redact_values(text: str, values) -> str:
    result = str(text or "")
    for value in values:
        if isinstance(value, str) and len(value) >= 8:
            result = result.replace(value, "[REDACTED]")
    return result


class WireGuardKeyStore:
    def __init__(self, secret_file: Path | str | None = None):
        self._secret_file = Path(secret_file) if secret_file is not None else None

    def _name(self, remote_session_id: uuid.UUID | str, part: str) -> str:
        if part not in _SECRET_PARTS:
            raise ValueError("unknown key part")
        return f"{KEY_PREFIX}:{remote_session_id}:{part}"

    def _prefix(self, remote_session_id: uuid.UUID | str) -> str:
        return f"{KEY_PREFIX}:{remote_session_id}:"

    def store(
        self, remote_session_id: uuid.UUID | str, part: str, value: str
    ) -> None:
        name = self._name(remote_session_id, part)
        secrets_store.set_secret(name, value, path=self._secret_file)

    def get(self, remote_session_id: uuid.UUID | str, part: str) -> str | None:
        name = self._name(remote_session_id, part)
        return secrets_store.get_secret(name, path=self._secret_file)

    def store_pair(
        self,
        remote_session_id: uuid.UUID | str,
        role: str,
        private_key: str,
        public_key: str,
    ) -> None:
        if role not in ("server", "peer"):
            raise ValueError("role must be server or peer")
        private_key = validate_wireguard_key(private_key, field="private key")
        public_key = validate_wireguard_key(public_key, field="public key")
        self.store(remote_session_id, f"{role}_private", private_key)
        self.store(remote_session_id, f"{role}_public", public_key)

    def rotate_pair(
        self,
        remote_session_id: uuid.UUID | str,
        role: str,
        private_key: str,
        public_key: str,
    ) -> None:
        self.revoke(remote_session_id, role=role)
        self.store_pair(remote_session_id, role, private_key, public_key)

    def revoke(
        self, remote_session_id: uuid.UUID | str, *, role: str | None = None
    ) -> int:
        prefix = self._prefix(remote_session_id)
        if role is not None:
            if role not in ("server", "peer"):
                raise ValueError("role must be server or peer")
            removed = 0
            for part in (f"{role}_private", f"{role}_public"):
                if secrets_store.delete_secret(
                    self._name(remote_session_id, part), path=self._secret_file
                ):
                    removed += 1
            return removed
        return secrets_store.delete_secrets_with_prefix(prefix, path=self._secret_file)

    def has_private(self, remote_session_id: uuid.UUID | str, role: str) -> bool:
        return bool(self.get(remote_session_id, f"{role}_private"))
