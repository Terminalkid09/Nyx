import logging
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings
from sqlalchemy.engine import make_url

from core.secrets_store import secret_key as _stored_secret_key

logger = logging.getLogger(__name__)


def _load_secret_key() -> str:
    return _stored_secret_key()


def _default_data_dir() -> Path:
    """Base directory for local data when NYX_HOME is not configured.

    Mirrors ``core.secrets_store``: source installs keep data in
    ``backend/data``, never in the process CWD (which can be attacker-controlled
    when Nyx is launched from a shortcut, an IDE, or a service wrapper).
    """
    return (Path(__file__).resolve().parent.parent / "data").resolve()


def resolve_database_url(raw_url: str, nyx_home: str = "") -> str:
    """Return a SQLite URL with an absolute, CWD-independent path.

    Relative SQLite paths used to be resolved against the process working
    directory, so launching the backend from two different folders silently
    created two databases — one of them empty, without the scope rules and the
    audit trail. Anchor relative paths to NYX_HOME (or ``backend/data``)
    instead. Non-SQLite URLs and ``:memory:`` are returned unchanged.
    """
    try:
        url = make_url(raw_url)
    except Exception as exc:
        raise ValueError(f"Invalid DATABASE_URL: {exc}") from exc

    if url.get_backend_name() != "sqlite":
        return raw_url

    database = url.database
    if not database or database == ":memory:":
        return raw_url

    path = Path(database).expanduser()
    if path.is_absolute():
        resolved = path.resolve()
    else:
        if nyx_home.strip():
            configured_home = Path(nyx_home).expanduser()
            if not configured_home.is_absolute():
                raise ValueError("NYX_HOME must be an absolute path")
            base = configured_home.resolve()
        else:
            base = _default_data_dir()
        base.mkdir(parents=True, exist_ok=True)
        resolved = (base / path).resolve()
        try:
            resolved.relative_to(base)
        except ValueError as exc:
            raise ValueError(
                "Relative SQLite database paths must stay inside the data directory"
            ) from exc

    logger.info("SQLite database: %s (configured as %r)", resolved, database)
    return url.set(database=resolved.as_posix()).render_as_string(hide_password=False)


class Settings(BaseSettings):
    DATABASE_URL: str = "sqlite+aiosqlite:///nyx.db"
    # Base directory for persisted local data (secrets, default SQLite DB).
    # The desktop shell sets it; source installs fall back to backend/data.
    NYX_HOME: str = ""
    PROXY_HOST: str = "0.0.0.0"
    PROXY_PORT: int = 8080
    API_HOST: str = "127.0.0.1"
    API_PORT: int = 8000
    COLLABORATOR_URL: str = "http://localhost:8000"
    COLLABORATOR_DOMAIN: str = "localhost"
    MAX_BODY_SIZE_BYTES: int = 10 * 1024 * 1024
    DEFAULT_SESSION_NAME: str = "Default Session"
    SECRET_KEY: str = ""
    PROXY_MODE: str = "regular"
    DEBUG: bool = False

    # When False (or when the Nyx CA is NOT installed in the local OS trust
    # store), the proxy stops forcing TLS MITM: HTTPS flows are tunnelled
    # untouched (CONNECT passthrough) and only plain-HTTP traffic is
    # intercepted. This prevents the certificate-alert loop seen on target
    # devices when the CA cannot be trusted yet.
    TLS_MITM: bool = True

    # Interceptor pause safety. A paused flow is killed (never forwarded) after
    # this many seconds, and at most this many flows may be paused at once. The
    # engine clamps both to positive values so a zero/negative setting cannot
    # disable the safeguards.
    INTERCEPTOR_PAUSE_TTL_SECONDS: int = 120
    INTERCEPTOR_MAX_PAUSED_FLOWS: int = 100

    # Hosts that are never MITM'd — traffic to them is tunneled untouched.
    # These are OS vendor connectivity/telemetry endpoints that, when
    # intercepted, trigger "captive portal" / "untrusted network" alerts on
    # the target device (Samsung/Google/iOS captive detection, Play Protect).
    PROXY_IGNORE_HOSTS: list[str] | None = None

    # Capture-side noise filter. Only exact OS/vendor telemetry hosts (and
    # their well-known probe paths) are skipped; target traffic is never
    # filtered by substring. Set to False to capture absolutely everything,
    # including captive-portal checks.
    PROXY_NOISE_FILTER_ENABLED: bool = True

    # EventBus dispatch safety. A handler that hangs (locked DB, stalled
    # WebSocket, call without timeout) must not keep one of the 50 dispatch
    # slots forever: after this many seconds it is cancelled, counted and
    # logged. Without this, 50 stuck handlers silently stopped the bus until
    # the process was restarted (BUG-11).
    EVENT_BUS_HANDLER_TIMEOUT_SECONDS: float = 30.0

    # Traffic retention: how many intercepted requests to keep in the local DB
    # before the janitor starts deleting the oldest ones. 0 = unlimited
    # (dangerous: the DB can grow to hundreds of MB).
    MAX_STORED_REQUESTS: int = 100_000
    # How many hours to keep intercepted requests (0 = unlimited).
    REQUEST_RETENTION_HOURS: int = 168  # 7 days

    # Network layer (passive packet capture). NETWORK_IFACE empty means the
    # capture engine is NOT auto-started at boot — start it via
    # POST /api/network/capture/start instead.
    NETWORK_IFACE: str = ""
    # Includes arp/icmp: the packet-level decoders (ARP/ICMP) and the UI
    # frame list advertise them, so a "tcp or udp"-only filter would silently
    # never capture them by default.
    NETWORK_BPF_FILTER: str = "tcp or udp or arp or icmp"
    NETWORK_PCAP_PATH: str = ""

    model_config = {"env_file": str(Path(__file__).resolve().parent.parent.parent / ".env"), "extra": "ignore"}

    @model_validator(mode="after")
    def _resolve_database_path(self):
        # Canonicalize once, before the engine and Alembic read the URL.
        self.DATABASE_URL = resolve_database_url(self.DATABASE_URL, self.NYX_HOME)
        return self

    @property
    def sqlite_path(self) -> Path | None:
        """Absolute path of the file-backed SQLite database, or None."""
        try:
            url = make_url(self.DATABASE_URL)
        except Exception:
            return None
        if url.get_backend_name() != "sqlite" or not url.database:
            return None
        if url.database == ":memory:":
            return None
        return Path(url.database)

    @property
    def secret_key(self) -> str:
        if not self.SECRET_KEY:
            self.SECRET_KEY = _load_secret_key()
        return self.SECRET_KEY

    @property
    def proxy_ignore_hosts(self) -> list[str]:
        """Hosts excluded from MITM (never intercepted/decrypted).

        mitmproxy treats each entry as a regex matched against the full hostname,
        so we use anchors/escaped dots to avoid accidental broad matches.
        """
        return self.PROXY_IGNORE_HOSTS or [
            r"^connectivitycheck\.(gstatic\.com|google\.com)$",
            r"^clients[0-9]*\.google\.com$",
            r"^clients[0-9]*\.android\.com$",
            r"^mr1\.gvt[0-9]*\.com$",
            r"^mtalk\.google\.com$",
            r"^gcm-http\.googleapis\.com$",
            r"^gcm-x\.googleapis\.com$",
            r"^time\.android\.com$",
            r"^www\.msftconnecttest\.com$",
            r"^connectivity-check\.centralus\.cloudapp\.azure\.com$",
            r"^captive\.apple\.com$",
            r"^gsp[0-9]*\.gs\.apple\.com$",
        ]


settings = Settings()
