import logging
import os
from pathlib import Path

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings
from sqlalchemy.engine import make_url

from core.secrets_store import secret_key as _stored_secret_key

logger = logging.getLogger(__name__)


_PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Values copied from old examples are not secrets. Reject them at startup so a
# deployment cannot silently sign RoE policies or API keys with a known value.
_PLACEHOLDER_SECRETS = {
    "change-me", "changeme", "change_me", "secret", "test-secret",
    "generate_with_python_-c_\"import_secrets;print(secrets.token_hex(32))\"",
}


def _default_data_dir() -> Path:
    return (Path(__file__).resolve().parent.parent / "data").resolve()


def resolve_database_url(raw_url: str, nyx_home: str = "") -> str:
    """Return an absolute SQLite URL, independent of the process CWD (BUG-08).

    The canonical directory is ``NYX_HOME`` when set, otherwise
    ``backend/data`` next to the application. A relative SQLite path is *not*
    resolved against the current working directory: starting Nyx from another
    directory (or from a test with a planted ``nyx.db``) must not open a
    different database.

    Non-SQLite URLs (PostgreSQL, memory databases, ...) pass through unchanged.
    Relative ``NYX_HOME`` is rejected because it would reintroduce CWD
    dependence; an absolute SQLite path is kept as given.
    """
    url = make_url(raw_url)
    if url.get_backend_name() != "sqlite" or not url.database:
        return raw_url
    if url.database == ":memory:":
        return raw_url

    configured_home = (nyx_home or os.environ.get("NYX_HOME") or "").strip()
    if configured_home:
        base = Path(configured_home).expanduser()
        if not base.is_absolute():
            raise ValueError(
                f"NYX_HOME must be an absolute path, got {configured_home!r}"
            )
        base.mkdir(parents=True, exist_ok=True)
        base = base.resolve()
    else:
        base = _default_data_dir()

    db_path = Path(url.database).expanduser()
    if not db_path.is_absolute():
        db_path = (base / db_path).resolve()
        url = url.set(database=db_path.as_posix())
        return url.render_as_string(hide_password=False)
    return raw_url


def _default_database_url() -> str:
    """Return the canonical default SQLite URL (BUG-08).

    Kept as a small helper for callers/tests that check the environment
    fallback; ``Settings`` resolves relative URLs through
    ``resolve_database_url`` so a database in the process CWD is never opened.
    """
    home = os.environ.get("NYX_HOME")
    if home:
        return f"sqlite+aiosqlite:///{(Path(home) / 'nyx.db').as_posix()}"
    return f"sqlite+aiosqlite:///{(_default_data_dir() / 'nyx.db').as_posix()}"


def _load_secret_key() -> str:
    return _stored_secret_key()


class Settings(BaseSettings):
    DATABASE_URL: str = "sqlite+aiosqlite:///nyx.db"
    NYX_HOME: str = ""
    PROXY_HOST: str = "127.0.0.1"
    PROXY_PORT: int = 8080
    API_HOST: str = "127.0.0.1"
    API_PORT: int = 8000
    COLLABORATOR_URL: str = "http://localhost:8000"
    COLLABORATOR_DOMAIN: str = "localhost"
    # The DNS/HTTP listener now runs inside the backend. 53 is the real DNS
    # port but needs a privileged bind; a failure is reported as degraded
    # rather than stopping the app.
    COLLABORATOR_EMBEDDED: bool = True
    COLLABORATOR_DNS_PORT: int = 53
    COLLABORATOR_HTTP_PORT: int = 9999
    MAX_BODY_SIZE_BYTES: int = 10 * 1024 * 1024
    DEFAULT_SESSION_NAME: str = "Default Session"
    SECRET_KEY: str = ""
    PROXY_MODE: str = "regular"
    DEBUG: bool = False

    # Host header values accepted by the API. The default set is the desktop
    # app's loopback addresses; "test"/"testserver" are the Starlette test
    # client defaults. Add a host here only if you deliberately front the API
    # with a reverse proxy (SEC-03: DNS rebinding sends Host: attacker.tld).
    API_ALLOWED_HOSTS: str = ""
    # Reverse proxies allowed to call the API without an X-API-Key. Used by the
    # Docker compose stack (nginx -> backend). Keep empty for a plain desktop
    # install; loopback is always trusted.
    TRUSTED_PROXY_CIDRS: str = ""
    # SEC-03b: loopback alone is not a boundary — any local process can call
    # 127.0.0.1:8000. When True, requests must also carry the X-Nyx-Token that
    # the backend generates at boot and writes to NYX_HOME/session.token; the
    # packaged desktop shell reads that file and hands it to the renderer.
    # Off by default so development and the CLI keep working unchanged.
    API_REQUIRE_SESSION_TOKEN: bool = False
    # Child tokens are minted by the Electron main process for one window and
    # revoked when that window closes. The TTL bounds a leaked renderer token
    # even if the revocation call never arrives.
    SESSION_TOKEN_TTL_SECONDS: int = 12 * 60 * 60
    SESSION_TOKEN_MAX_CHILDREN: int = 64
    # API rate limiting (token bucket per client IP). The previous fixed
    # 100 rps / burst 50 throttled legitimate bulk sweeps of the API: the
    # full-surface sweep tripped 16 x 429 before it reached the last routes.
    # Loopback and trusted-proxy callers — the desktop UI, the CLI and the
    # endpoint sweeps — get their own, much larger budget below, while remote
    # callers keep the conservative defaults so a runaway polling loop is
    # still bounded.
    RATE_LIMIT_RPS: float = 100.0
    RATE_LIMIT_BURST: int = 50
    RATE_LIMIT_RPS_LOCAL: float = 600.0
    RATE_LIMIT_BURST_LOCAL: int = 300
    # A paused interceptor flow resumes automatically after this many seconds
    # (0 disables). Without a TTL the target's connection hangs forever if the
    # user closes the UI while an item is paused (BUG-09).
    INTERCEPTOR_PAUSE_TTL_SECONDS: int = 120
    # Hard limit for a single active check. One hung probe used to block the
    # whole sequential scan (BUG-07).
    SCAN_CHECK_TIMEOUT_SECONDS: float = 60.0
    # Refuse to probe a URL outside the session's scope rules (BUG-06).
    SCAN_ENFORCE_SCOPE: bool = True
    # Independent checks run concurrently (network-bound), bounded so a scan
    # does not flood the target. Results are still deduplicated in order.
    SCAN_MAX_CONCURRENCY: int = 4
    # Multi-location matrix: form, JSON, XML, multipart, cookie, header and
    # path probes run alongside the legacy query checks. It creates extra
    # requests, so the target and payload caps are explicit.
    SCAN_MATRIX_ENABLED: bool = True
    SCAN_MATRIX_MAX_TARGETS: int = 16
    SCAN_MATRIX_MAX_PAYLOADS: int = 4
    # Match & Replace audit trail. The trace is persisted so a rule that
    # rewrote live traffic remains auditable after a restart. It is not
    # unbounded: the oldest rows are pruned beyond the limit and the retention
    # window, and both values are configurable from the environment.
    MATCH_REPLACE_TRACE_LIMIT: int = 1000
    MATCH_REPLACE_TRACE_RETENTION_DAYS: int = 30

    # Domains the proxy logger drops as noise (health checks, OCSP, ...).
    # Empty list means "use the built-in defaults".
    PROXY_NOISE_DOMAINS: str = ""
    # Per-boot secret injected by the desktop shell into requests made by the
    # integrated browser partition. The proxy validates it, marks the record
    # ``source=browser`` and removes the header before forwarding. Empty means
    # browser traffic cannot be distinguished from a manual proxy client.
    BROWSER_PROXY_TOKEN: str = ""

    # When False (or when the Nyx CA is NOT installed in the local OS trust
    # store), the proxy stops forcing TLS MITM: HTTPS flows are tunnelled
    # untouched (CONNECT passthrough) and only plain-HTTP traffic is
    # intercepted. This prevents the certificate-alert loop seen on target
    # devices when the CA cannot be trusted yet.
    TLS_MITM: bool = True

    # Hosts that are never MITM'd — traffic to them is tunneled untouched.
    # These are OS vendor connectivity/telemetry endpoints that, when
    # intercepted, trigger "captive portal" / "untrusted network" alerts on
    # the target device (Samsung/Google/iOS captive detection, Play Protect).
    PROXY_IGNORE_HOSTS: list[str] | None = None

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
    def _canonicalize_database_url(self):
        self.DATABASE_URL = resolve_database_url(self.DATABASE_URL, self.NYX_HOME)
        return self

    @field_validator("SECRET_KEY")
    @classmethod
    def _reject_placeholder_secret(cls, value: str) -> str:
        normalized = (value or "").strip().lower()
        if normalized and (
            normalized in _PLACEHOLDER_SECRETS or "generate_with_python" in normalized
        ):
            raise ValueError(
                "SECRET_KEY contains an example placeholder; generate a random secret"
            )
        return value

    @property
    def secret_key(self) -> str:
        if not self.SECRET_KEY:
            self.SECRET_KEY = _load_secret_key()
        return self.SECRET_KEY

    @property
    def sqlite_path(self) -> Path | None:
        """Filesystem path of the canonical SQLite database, or None."""
        try:
            url = make_url(self.DATABASE_URL)
        except Exception:
            return None
        if url.get_backend_name() != "sqlite":
            return None
        if not url.database or url.database == ":memory:":
            return None
        return Path(url.database)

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
