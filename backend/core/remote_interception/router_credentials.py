"""Owner-only storage for OpenWrt router credentials referenced by profile name."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from core import secrets_store

PROFILE_PREFIX = "router_openwrt"
PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_HOST_KEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) ([A-Za-z0-9+/=]{20,})(?: .*)?$"
)
_PRIVATE_KEY_MARKER = "PRIVATE KEY-----"


class RouterCredentialError(ValueError):
    pass


@dataclass(frozen=True)
class RouterProfile:
    name: str
    host: str
    port: int
    username: str
    password: str | None
    private_key: str | None
    host_key: str


def validate_profile_name(value: object) -> str:
    if not isinstance(value, str) or not PROFILE_RE.match(value):
        raise RouterCredentialError("router profile name is invalid")
    return value


def validate_host_key(value: object) -> str:
    if not isinstance(value, str):
        raise RouterCredentialError("router host key must be an OpenSSH public key line")
    text = " ".join(value.strip().split())
    match = _HOST_KEY_RE.match(text)
    if not match:
        raise RouterCredentialError(
            "router host key must be an OpenSSH public key line"
        )
    return f"{match.group(1)} {match.group(2)}"


class OpenWrtCredentialStore:
    def __init__(self, secret_file: Path | str | None = None):
        self._secret_file = Path(secret_file) if secret_file is not None else None

    def _key(self, name: str, field: str) -> str:
        return f"{PROFILE_PREFIX}:{name}:{field}"

    def _prefix(self, name: str) -> str:
        return f"{PROFILE_PREFIX}:{name}:"

    def store_profile(
        self,
        name: str,
        *,
        host: str,
        port: int,
        username: str,
        host_key: str,
        password: str | None = None,
        private_key: str | None = None,
    ) -> None:
        name = validate_profile_name(name)
        if not isinstance(host, str) or not HOST_RE.match(host):
            raise RouterCredentialError("router host is invalid")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RouterCredentialError("router port must be between 1 and 65535")
        if not isinstance(username, str) or not USERNAME_RE.match(username):
            raise RouterCredentialError("router username is invalid")
        host_key = validate_host_key(host_key)
        if password is not None and (not isinstance(password, str) or not password):
            raise RouterCredentialError("router password must be a non-empty string")
        if private_key is not None and (
            not isinstance(private_key, str) or _PRIVATE_KEY_MARKER not in private_key
        ):
            raise RouterCredentialError("router private key is not a PEM private key")
        if password is None and private_key is None:
            raise RouterCredentialError("router profile needs a password or a private key")
        values = {
            "host": host,
            "port": str(port),
            "username": username,
            "host_key": host_key,
        }
        if password is not None:
            values["password"] = password
        if private_key is not None:
            values["private_key"] = private_key
        self.revoke_profile(name)
        for field, value in values.items():
            secrets_store.set_secret(
                self._key(name, field), value, path=self._secret_file
            )

    def get_profile(self, name: str) -> RouterProfile:
        name = validate_profile_name(name)
        host = secrets_store.get_secret(self._key(name, "host"), path=self._secret_file)
        port_text = secrets_store.get_secret(
            self._key(name, "port"), path=self._secret_file
        )
        username = secrets_store.get_secret(
            self._key(name, "username"), path=self._secret_file
        )
        host_key = secrets_store.get_secret(
            self._key(name, "host_key"), path=self._secret_file
        )
        if not host or not port_text or not username or not host_key:
            raise RouterCredentialError("router profile not found")
        try:
            port = int(port_text)
        except ValueError:
            raise RouterCredentialError("router profile port is invalid") from None
        password = secrets_store.get_secret(
            self._key(name, "password"), path=self._secret_file
        )
        private_key = secrets_store.get_secret(
            self._key(name, "private_key"), path=self._secret_file
        )
        if password is None and private_key is None:
            raise RouterCredentialError("router profile has no usable credentials")
        return RouterProfile(
            name=name,
            host=host,
            port=port,
            username=username,
            password=password,
            private_key=private_key,
            host_key=validate_host_key(host_key),
        )

    def rotate_profile(self, name: str, **kwargs) -> None:
        self.store_profile(name, **kwargs)

    def revoke_profile(self, name: str) -> int:
        name = validate_profile_name(name)
        return secrets_store.delete_secrets_with_prefix(
            self._prefix(name), path=self._secret_file
        )

    def list_profiles(self) -> list[str]:
        names = set()
        prefix = f"{PROFILE_PREFIX}:"
        for key in secrets_store.list_secret_names(self._secret_file):
            if key.startswith(prefix):
                rest = key[len(prefix):]
                if ":" in rest:
                    names.add(rest.split(":", 1)[0])
        return sorted(names)
