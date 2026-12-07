"""Single owner of the ``nyx.secret`` file.

Both the settings module (SECRET_KEY) and the API-auth module (API key) need
persisted secrets. This store is the ONLY code that reads/writes the file, so
concurrent first-boot writes can never clobber each other's key.

In packaged builds ``NYX_HOME`` is set by the Electron shell to
``%APPDATA%/nyx-desktop/data/``. In dev mode it falls back to the project's
``backend/data/`` directory (never the project root, which would risk
accidental commits).

The file holds bearer secrets, so it is restricted to the current account:
POSIX mode 600/700, and on Windows an explicit DACL (``os.chmod`` there only
toggles the read-only bit and leaves the inherited ACL untouched).
"""
import json
import logging
import os
import secrets
import subprocess
import tempfile
import threading
from pathlib import Path

logger = logging.getLogger(__name__)

_SECRET_DIR = Path(
    os.environ.get("NYX_HOME")
    or Path(__file__).resolve().parent.parent / "data"
)
# Only a directory this process creates can be safely restricted: applying
# /inheritance:r to an existing data directory strips the inherited ACEs from
# files already inside it (the SQLite DB became unreadable). Existing
# directories are left alone; the secret file itself gets an explicit DACL.
_SECRET_DIR_EXISTED = _SECRET_DIR.exists()
_SECRET_DIR.mkdir(parents=True, exist_ok=True)

_lock = threading.Lock()


def _is_windows() -> bool:
    return os.name == "nt"


def _windows_user_sid() -> str | None:
    """Return the SID of the account running this process, or None.

    ``icacls`` grants are expressed as SIDs so localized group names never
    matter, and the SID is read from the process token instead of trusting
    ``%USERNAME%``.
    """
    try:
        import ctypes
        from ctypes import wintypes

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        TOKEN_QUERY = 0x0008
        TokenUser = 1

        class SID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("Sid", ctypes.c_void_p),
                ("Attributes", wintypes.DWORD),
            ]

        class TOKEN_USER(ctypes.Structure):
            _fields_ = [("User", SID_AND_ATTRIBUTES)]

        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
        ):
            return None
        try:
            size = wintypes.DWORD(0)
            advapi32.GetTokenInformation(
                token, TokenUser, None, 0, ctypes.byref(size)
            )
            if not size.value:
                return None
            buffer = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(
                token, TokenUser, buffer, size.value, ctypes.byref(size)
            ):
                return None
            token_user = ctypes.cast(
                buffer, ctypes.POINTER(TOKEN_USER)
            ).contents
            sid_text = wintypes.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(
                token_user.User.Sid, ctypes.byref(sid_text)
            ):
                return None
            try:
                return sid_text.value
            finally:
                kernel32.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        return None


def _windows_account() -> str | None:
    sid = _windows_user_sid()
    if sid:
        return f"*{sid}"
    user = os.environ.get("USERNAME")
    if not user:
        return None
    domain = os.environ.get("USERDOMAIN")
    return f"{domain}\\{user}" if domain else user


def _secure_windows_acl(path: Path, directory: bool = False) -> None:
    """Replace inherited permissions with an explicit current-user DACL.

    Directory grants carry ``(OI)(CI)`` so children created later inherit the
    restriction; file grants do not need inheritance flags.
    """
    account = _windows_account()
    if not account:
        logger.warning(
            "Could not determine the current Windows account for %s", path
        )
        return
    inherit = "(OI)(CI)" if directory else ""
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    icacls = Path(system_root) / "System32" / "icacls.exe"
    args = [
        str(icacls),
        str(path),
        "/inheritance:r",
        "/grant:r", f"{account}:{inherit}F",
        "/grant:r", f"*S-1-5-18:{inherit}F",     # LOCAL SYSTEM
        "/grant:r", f"*S-1-5-32-544:{inherit}F", # Administrators
    ]
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        logger.warning("Could not restrict permissions on %s: %s", path, exc)
        return
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        logger.warning(
            "Could not restrict permissions on %s (icacls rc=%s): %s",
            path,
            result.returncode,
            detail,
        )


def _secure_path(path: Path, directory: bool | None = None) -> None:
    """Restrict ``path`` to the current account (and system principals)."""
    if not path.exists():
        return
    if directory is None:
        directory = path.is_dir()
    try:
        if _is_windows():
            _secure_windows_acl(path, directory=directory)
        else:
            os.chmod(path, 0o700 if directory else 0o600)
    except OSError as exc:
        logger.warning("Could not restrict permissions on %s: %s", path, exc)


SECRET_FILE = _SECRET_DIR / "nyx.secret"
if not _SECRET_DIR_EXISTED:
    _secure_path(_SECRET_DIR, directory=True)
_secure_path(SECRET_FILE)


def _read_all() -> dict:
    if SECRET_FILE.exists():
        try:
            data = json.loads(SECRET_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _write_all(data: dict) -> None:
    """Persist secrets atomically, with permissions applied before the swap.

    ``write_text`` + ``chmod`` used to expose a briefly world-readable file on
    POSIX (umask) and did nothing at all on Windows. A crash mid-write also
    left truncated JSON, which lost both keys.
    """
    payload = json.dumps(data, indent=2)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{SECRET_FILE.name}.",
            suffix=".tmp",
            dir=str(_SECRET_DIR),
        )
        tmp_path = Path(tmp_name)
        # Restrict the empty temp file before any secret is written into it.
        _secure_path(tmp_path, directory=False)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, SECRET_FILE)
        _secure_path(SECRET_FILE)
    except Exception as e:
        logger.warning("Could not persist secrets to %s: %s", SECRET_FILE, e)
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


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
