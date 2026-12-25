"""Single owner of the ``nyx.secret`` file.

Both the settings module (SECRET_KEY) and the API-auth module (API key) need
persisted secrets. This store is the ONLY code that reads/writes the file, so
concurrent first-boot writes can never clobber each other's key.

In packaged builds ``NYX_HOME`` is set by the Electron shell to
``%APPDATA%/nyx-desktop/data/``. In dev mode it falls back to the project's
``backend/data/`` directory (never the project root, which would risk
accidental commits).
"""
import json
import logging
import os
import secrets
import threading
from pathlib import Path

from core.proc import run_hidden

logger = logging.getLogger(__name__)

_SECRET_DIR = Path(
    os.environ.get("NYX_HOME")
    or Path(__file__).resolve().parent.parent / "data"
)
_SECRET_DIR.mkdir(parents=True, exist_ok=True)
SECRET_FILE = _SECRET_DIR / "nyx.secret"

_lock = threading.Lock()


def _resolve_path(path: Path | str | None = None) -> Path:
    return SECRET_FILE if path is None else Path(path)


def _read_all(path: Path | str | None = None) -> dict:
    secret_file = _resolve_path(path)
    if secret_file.exists():
        try:
            data = json.loads(secret_file.read_text())
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _write_all(data: dict, path: Path | str | None = None) -> None:
    secret_file = _resolve_path(path)
    try:
        secret_file.write_text(json.dumps(data, indent=2))
        restrict_to_owner(secret_file)
    except Exception as e:
        logger.warning("Could not persist secrets to %s: %s", secret_file, e)


def restrict_to_owner(path: Path) -> None:
    """Best-effort owner-only permissions on the secrets file.

    ``chmod`` is a no-op on Windows (BUG-14): the file kept inheriting the
    directory ACL, so any local account that could read the folder could read
    the API key. Use icacls there.
    """
    try:
        if os.name == "nt":
            user = os.environ.get("USERNAME")
            if not user:
                return
            run_hidden(
                ["icacls", str(path), "/inheritance:r",
                 "/grant:r", f"{user}:F"],
                shell=False, capture_output=True, timeout=10,
            )
        else:
            os.chmod(str(path), 0o600)
    except Exception as exc:
        logger.warning("Could not restrict permissions on %s: %s", path, exc)


def get_or_create(name: str, generator) -> str:
    """Return the stored secret ``name``, creating and persisting it if absent."""
    with _lock:
        data = _read_all()
        value = data.get(name, "")
        if isinstance(value, str) and len(value) >= 16:
            return value
        value = generator()
        data[name] = value
        _write_all(data)
        return value


def api_key() -> str:
    return get_or_create("api_key", lambda: secrets.token_urlsafe(32))


def secret_key() -> str:
    return get_or_create("secret_key", lambda: secrets.token_hex(32))


def set_secret(name: str, value: str, path: Path | str | None = None) -> None:
    if not isinstance(name, str) or not name:
        raise ValueError("secret name must be a non-empty string")
    if not isinstance(value, str):
        raise ValueError("secret value must be a string")
    with _lock:
        data = _read_all(path)
        data[name] = value
        _write_all(data, path)
        if _read_all(path).get(name) != value:
            raise RuntimeError("secret store write failed")


def get_secret(name: str, path: Path | str | None = None) -> str | None:
    if not isinstance(name, str) or not name:
        return None
    with _lock:
        value = _read_all(path).get(name)
    return value if isinstance(value, str) else None


def delete_secret(name: str, path: Path | str | None = None) -> bool:
    if not isinstance(name, str) or not name:
        return False
    with _lock:
        data = _read_all(path)
        if name not in data:
            return False
        del data[name]
        _write_all(data, path)
        if name in _read_all(path):
            raise RuntimeError("secret store delete failed")
        return True


def list_secret_names(path: Path | str | None = None) -> list[str]:
    with _lock:
        return sorted(_read_all(path).keys())


def delete_secrets_with_prefix(
    prefix: str, path: Path | str | None = None
) -> int:
    if not isinstance(prefix, str) or not prefix:
        return 0
    with _lock:
        data = _read_all(path)
        matches = [key for key in data if key.startswith(prefix)]
        if not matches:
            return 0
        for key in matches:
            del data[key]
        _write_all(data, path)
        remaining = _read_all(path)
        if any(key.startswith(prefix) for key in remaining):
            raise RuntimeError("secret store purge failed")
        return len(matches)
