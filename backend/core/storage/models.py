import uuid
import enum
from datetime import datetime, timezone
from sqlalchemy import (
    String, Text, Integer, Boolean, DateTime, ForeignKey,
    Enum, Index, JSON, LargeBinary, Uuid, Float
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class SeverityEnum(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InteractionTypeEnum(str, enum.Enum):
    DNS = "dns"
    HTTP = "http"
    HTTPS = "https"


def _now():
    return datetime.now(timezone.utc)


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    scope: Mapped[dict] = mapped_column(JSON, default=list)
    notes: Mapped[str | None] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    requests: Mapped[list["Request"]] = relationship(back_populates="session")
    findings: Mapped[list["Finding"]] = relationship(back_populates="session")


class Request(Base):
    __tablename__ = "requests"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)

    method: Mapped[str] = mapped_column(String(16))
    url: Mapped[str] = mapped_column(Text)
    host: Mapped[str] = mapped_column(String(512), index=True)
    path: Mapped[str] = mapped_column(Text)
    query: Mapped[str | None] = mapped_column(Text)
    scheme: Mapped[str | None] = mapped_column(String(8))
    port: Mapped[int | None] = mapped_column(Integer)

    # Where this row came from: proxy capture, Repeater, Intruder, Scanner.
    # Active tools link back to the captured request they were built from via
    # parent_id (soft reference: SQLite cannot add a self-FK in place).
    source: Mapped[str] = mapped_column(
        String(16), default="proxy", server_default="proxy", nullable=False
    )
    parent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True, index=True)

    http_version: Mapped[str] = mapped_column(String(8), default="HTTP/1.1")
    response_http_version: Mapped[str | None] = mapped_column(String(8))
    request_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    request_body: Mapped[str | None] = mapped_column(Text)
    request_body_binary: Mapped[bytes | None] = mapped_column(LargeBinary)
    is_body_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    raw_request: Mapped[str | None] = mapped_column(Text)

    response_status: Mapped[int | None] = mapped_column(Integer, index=True)
    response_reason: Mapped[str | None] = mapped_column(String(128))
    response_headers: Mapped[dict | None] = mapped_column(JSON)
    response_body: Mapped[str | None] = mapped_column(Text)
    response_body_binary: Mapped[bytes | None] = mapped_column(LargeBinary)
    response_content_type: Mapped[str | None] = mapped_column(String(256))
    response_size_bytes: Mapped[int | None] = mapped_column(Integer)
    response_time_ms: Mapped[int | None] = mapped_column(Integer)
    raw_response: Mapped[str | None] = mapped_column(Text)

    is_flagged: Mapped[bool] = mapped_column(Boolean, default=False)
    tags: Mapped[dict] = mapped_column(JSON, default=list)
    api_type: Mapped[str | None] = mapped_column(String(32))
    notes: Mapped[str | None] = mapped_column(Text)

    tls_version: Mapped[str | None] = mapped_column(String(16))
    tls_cipher: Mapped[str | None] = mapped_column(String(128))
    tls_alpn: Mapped[str | None] = mapped_column(String(32))
    tls_sni: Mapped[str | None] = mapped_column(String(255))
    proxy_used: Mapped[str | None] = mapped_column(String(255))

    # Active-tool metadata. ``timing`` is a small dict instead of a dozen
    # mostly-null columns; ``redirect_chain`` keeps the hop-by-hop story that
    # the final status alone hides.
    timing: Mapped[dict | None] = mapped_column(JSON)
    redirect_chain: Mapped[list | None] = mapped_column(JSON)
    set_cookie: Mapped[list | None] = mapped_column(JSON)

    session: Mapped["Session"] = relationship(back_populates="requests")
    findings: Mapped[list["Finding"]] = relationship(back_populates="request")

    __table_args__ = (
        Index("ix_requests_session_timestamp", "session_id", "timestamp"),
        Index("ix_requests_host_method", "host", "method"),
        Index("ix_requests_source_timestamp", "source", "timestamp"),
        # Headers are JSON: a btree index over the blob never served a query and
        # Postgres refuses it outright ("data type json has no default operator
        # class"), which made the Docker stack impossible to start.
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    request_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requests.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    module: Mapped[str] = mapped_column(String(64))
    severity: Mapped[SeverityEnum] = mapped_column(Enum(SeverityEnum), index=True)
    title: Mapped[str] = mapped_column(String(512))
    description: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    cwe: Mapped[str | None] = mapped_column(String(32))
    # First-class finding context. Without these a result says "XSS" but not
    # which input proved it, so two different locations collapse into one and
    # triage cannot replay the evidence. ``details`` holds check-specific data
    # (JSON pointer, header name, probe/baseline status) without adding a
    # sparse column for every check.
    location: Mapped[str | None] = mapped_column(String(24), nullable=True)
    param: Mapped[str | None] = mapped_column(String(255), nullable=True)
    payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(16), nullable=True)
    evidence_request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Cross-scan identity: module + weakness + parameter + URL. Unlike the
    # in-run set, this survives a restart and stops the same finding from being
    # stored again by every queued scan of the same endpoint.
    dedupe_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Triage outcome. A finding stays in the database after being dismissed or
    # retested — deleting it would lose the evidence and let the next scan
    # report the same false positive again — so the workflow lives in these two
    # columns. ``false_positive`` findings are excluded from reports and from
    # the grouped triage view (unless explicitly requested).
    triage_status: Mapped[str] = mapped_column(
        String(16), default="open", server_default="open", nullable=False
    )
    # Operator override (false positives in the check, client risk acceptance).
    # Reports use it in place of the scanner's own severity.
    severity_override: Mapped[str | None] = mapped_column(String(16), nullable=True)

    session: Mapped["Session"] = relationship(back_populates="findings")
    request: Mapped["Request | None"] = relationship(back_populates="findings")

    __table_args__ = (
        Index("ix_findings_session_severity", "session_id", "severity"),
        Index("ix_findings_session_dedupe", "session_id", "dedupe_key"),
        Index("ix_findings_session_location", "session_id", "location"),
    )


class AuthorizationProfile(Base):
    """Signed Rules-of-Engagement profile (F-01).

    Active probing is only allowed when an active profile matches the target
    host, does not exclude it, and the current time is inside the engagement
    window. The signature covers every field an operator could edit, so a
    database tamper is detectable. No active profiles means "no RoE configured"
    (allow), which keeps the desktop workflow unchanged; an active profile with
    an empty target list authorizes nothing.
    """
    __tablename__ = "authorization_profiles"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    targets: Mapped[list] = mapped_column(JSON, default=list)
    exclusions: Mapped[list] = mapped_column(JSON, default=list)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    max_rps: Mapped[float] = mapped_column(Float, default=0.0)
    signature: Mapped[str] = mapped_column(String(128), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class NetworkRoEProfile(Base):
    __tablename__ = "network_roe_profiles"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    targets: Mapped[list] = mapped_column(JSON, default=list)
    exclusions: Mapped[list] = mapped_column(JSON, default=list)
    ports: Mapped[list] = mapped_column(JSON, default=list)
    protocols: Mapped[list] = mapped_column(JSON, default=list)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    max_peers: Mapped[int] = mapped_column(Integer, default=1)
    max_sessions: Mapped[int] = mapped_column(Integer, default=1)
    signature: Mapped[str] = mapped_column(String(128), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (Index("ix_network_roe_profiles_active", "active"),)


class NetworkScopeRule(Base):
    __tablename__ = "network_scope_rules"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sessions.id", ondelete="CASCADE")
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    name: Mapped[str] = mapped_column(String(255))
    rule_type: Mapped[str] = mapped_column(String(16))
    cidr: Mapped[str] = mapped_column(String(64))
    ports: Mapped[list] = mapped_column(JSON, default=list)
    protocols: Mapped[list] = mapped_column(JSON, default=list)
    order: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_network_scope_rules_session_enabled", "session_id", "enabled"),
    )


class RemoteInterceptionSession(Base):
    __tablename__ = "remote_interception_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(String(64), nullable=False)
    session_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False
    )
    roe_profile_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("network_roe_profiles.id", ondelete="SET NULL")
    )
    status: Mapped[str] = mapped_column(String(24), default="starting")
    authorization_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    provider_config: Mapped[dict] = mapped_column(JSON, default=dict)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    journal: Mapped[list["RemoteRollbackJournal"]] = relationship(
        back_populates="remote_session", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_remote_sessions_session_status", "session_id", "status"),
        Index("ix_remote_sessions_roe_status", "roe_profile_id", "status"),
    )


class RemoteRollbackJournal(Base):
    __tablename__ = "remote_rollback_journal"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    remote_session_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("remote_interception_sessions.id", ondelete="CASCADE"), nullable=False
    )
    step_order: Mapped[int] = mapped_column(Integer, default=0)
    operation: Mapped[str] = mapped_column(String(32), default="create")
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    before_state: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    applied_state: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="pending")
    error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    remote_session: Mapped["RemoteInterceptionSession"] = relationship(
        back_populates="journal"
    )

    __table_args__ = (
        Index("ix_remote_rollback_session_step", "remote_session_id", "step_order"),
    )


class MatchReplaceRule(Base):
    __tablename__ = "match_replace_rules"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    name: Mapped[str] = mapped_column(String(255))
    scope: Mapped[str] = mapped_column(String(16))
    match_type: Mapped[str] = mapped_column(String(16))
    match_pattern: Mapped[str] = mapped_column(Text)
    is_regex: Mapped[bool] = mapped_column(Boolean, default=False)
    replacement: Mapped[str] = mapped_column(Text)
    order: Mapped[int] = mapped_column(Integer, default=0)


class MatchReplaceTrace(Base):
    """One Match & Replace application, persisted so it survives a restart.

    The trace is evidence: a rule that silently rewrote live traffic must stay
    auditable after the proxy process exits. Rows are bounded by
    ``MATCH_REPLACE_TRACE_LIMIT`` and ``MATCH_REPLACE_TRACE_RETENTION_DAYS`` so
    "permanent" does not mean "unbounded".
    """

    __tablename__ = "match_replace_traces"
    __table_args__ = (
        Index("ix_match_replace_traces_created_at", "created_at"),
        Index("ix_match_replace_traces_rule_id", "rule_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    # Soft reference: deleting a rule must not erase the audit of what it did.
    rule_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    rule_name: Mapped[str] = mapped_column(String(255), default="")
    scope: Mapped[str] = mapped_column(String(32), default="")
    direction: Mapped[str] = mapped_column(String(16), default="request")
    method: Mapped[str] = mapped_column(String(16), default="")
    url: Mapped[str] = mapped_column(Text, default="")
    changes: Mapped[dict] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class FuzzJob(Base):
    __tablename__ = "fuzz_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    # Nullable: the retention janitor can purge the base request while the job
    # (template + results) is still valuable. The FK stays NO ACTION, so the
    # janitor clears the pointer before deleting requests.
    base_request_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("requests.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    request_template: Mapped[str] = mapped_column(Text)
    attack_type: Mapped[str] = mapped_column(String(16), default="sniper")
    wordlist_name: Mapped[str] = mapped_column(String(255))
    wordlist_path: Mapped[str | None] = mapped_column(Text)
    positions: Mapped[dict] = mapped_column(JSON, default=list)
    grep_matches: Mapped[dict] = mapped_column(JSON, default=list)
    extractors: Mapped[dict] = mapped_column(JSON, default=list)
    # Per-attack transport policy: redirects, TLS verification, HTTP version,
    # proxy, timeout, concurrency, jitter, cookie jar and stop-on-match.
    options: Mapped[dict | None] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    total_requests: Mapped[int] = mapped_column(Integer, default=0)
    completed_requests: Mapped[int] = mapped_column(Integer, default=0)
    rate_limit_rps: Mapped[int] = mapped_column(Integer, default=10)
    # Legacy: results used to live in this JSON column. New jobs write one row
    # per payload to ``fuzz_results`` (BUG-04 fase B) and this stays empty; it
    # is kept so old jobs remain readable through the results endpoint.
    results: Mapped[dict] = mapped_column(JSON, default=list)


class FuzzResult(Base):
    """One fuzzer payload/response pair (BUG-04 fase B).

    Storing each result as its own row keeps the job row small, lets the UI
    page through results, and stops a 100k-payload run from writing a single
    multi-hundred-MB JSON blob. Bodies are truncated before the insert.
    """

    __tablename__ = "fuzz_results"
    __table_args__ = (Index("ix_fuzz_results_job_seq", "job_id", "seq"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("fuzz_jobs.id", ondelete="CASCADE"))
    # Order of arrival within the job; the UI sorts by it when not sorting by
    # a column of its own.
    seq: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[int | None] = mapped_column(Integer)
    size: Mapped[int] = mapped_column(Integer, default=0)
    time_ms: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    waf_detected: Mapped[str | None] = mapped_column(String(64))
    grep_results: Mapped[dict] = mapped_column(JSON, default=dict)
    extracted: Mapped[dict] = mapped_column(JSON, default=dict)
    request: Mapped[str | None] = mapped_column(Text)
    response: Mapped[str | None] = mapped_column(Text)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)


class CollaboratorInteraction(Base):
    __tablename__ = "collaborator_interactions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    token: Mapped[str] = mapped_column(String(64), index=True)
    interaction_type: Mapped[InteractionTypeEnum] = mapped_column(Enum(InteractionTypeEnum))
    source_ip: Mapped[str] = mapped_column(String(64))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    raw_payload: Mapped[str | None] = mapped_column(Text)
    resolved_to_finding: Mapped[bool] = mapped_column(Boolean, default=False)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("findings.id", ondelete="SET NULL"))

    # HTTP/HTTPS interaction details
    method: Mapped[str | None] = mapped_column(String(16))
    url: Mapped[str | None] = mapped_column(Text)
    request_headers: Mapped[dict | None] = mapped_column(JSON)
    body: Mapped[str | None] = mapped_column(Text)
    user_agent: Mapped[str | None] = mapped_column(String(512))

    # DNS interaction details
    query_type: Mapped[str | None] = mapped_column(String(16))
    query_name: Mapped[str | None] = mapped_column(String(512))


class InterceptorRule(Base):
    __tablename__ = "interceptor_rules"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    name: Mapped[str] = mapped_column(String(255))
    scope: Mapped[str] = mapped_column(String(16), default="request")
    intercept_on_match: Mapped[bool] = mapped_column(Boolean, default=True)
    match_type: Mapped[str | None] = mapped_column(String(32))
    match_pattern: Mapped[str | None] = mapped_column(Text)
    is_regex: Mapped[bool] = mapped_column(Boolean, default=False)
    order: Mapped[int] = mapped_column(Integer, default=0)


class InterceptedItem(Base):
    __tablename__ = "intercepted_items"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    direction: Mapped[str] = mapped_column(String(16), default="request")
    status: Mapped[str] = mapped_column(String(16), default="paused")
    modified_method: Mapped[str | None] = mapped_column(String(16))
    modified_url: Mapped[str | None] = mapped_column(Text)
    modified_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    modified_headers: Mapped[dict | None] = mapped_column(JSON)
    modified_body: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str | None] = mapped_column(String(16))


class SessionHandlingRule(Base):
    __tablename__ = "session_handling_rules"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))
    rule_type: Mapped[str] = mapped_column(String(32))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    order: Mapped[int] = mapped_column(Integer, default=0)


class CookieJar(Base):
    __tablename__ = "cookie_jar"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    domain: Mapped[str] = mapped_column(String(512), index=True)
    name: Mapped[str] = mapped_column(String(256))
    value: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(String(512), default="/")
    secure: Mapped[bool] = mapped_column(Boolean, default=False)
    http_only: Mapped[bool] = mapped_column(Boolean, default=False)
    same_site: Mapped[str | None] = mapped_column(String(32))
    expires: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Plugin(Base):
    __tablename__ = "plugins"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    path: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    hook_type: Mapped[str] = mapped_column(String(64))
    description: Mapped[str | None] = mapped_column(Text)
    version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    project_data: Mapped[dict] = mapped_column(JSON, default=dict)


class ComparerItem(Base):
    __tablename__ = "comparer_items"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    left_request_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requests.id", ondelete="SET NULL"))
    right_request_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requests.id", ondelete="SET NULL"))
    left_type: Mapped[str] = mapped_column(String(16), default="request")
    right_type: Mapped[str] = mapped_column(String(16), default="request")
    left_content: Mapped[str | None] = mapped_column(Text)
    right_content: Mapped[str | None] = mapped_column(Text)
    left_label: Mapped[str | None] = mapped_column(String(255))
    right_label: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    notes: Mapped[str | None] = mapped_column(Text)


class WebSocketMessage(Base):
    __tablename__ = "websocket_messages"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"))
    direction: Mapped[str] = mapped_column(String(8))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    payload: Mapped[str | None] = mapped_column(Text)
    is_binary: Mapped[bool] = mapped_column(Boolean, default=False)
    payload_size: Mapped[int] = mapped_column(Integer, default=0)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    scan_type: Mapped[str] = mapped_column(String(16))
    target_url: Mapped[str | None] = mapped_column(Text)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    total_tasks: Mapped[int] = mapped_column(Integer, default=0)
    completed_tasks: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ContentDiscoveryJob(Base):
    __tablename__ = "content_discovery_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    target_url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    wordlist_path: Mapped[str | None] = mapped_column(Text)
    discovered_items: Mapped[dict] = mapped_column(JSON, default=list)
    total_requests: Mapped[int] = mapped_column(Integer, default=0)
    completed_requests: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    config: Mapped[dict] = mapped_column(JSON, default=dict)


class OrganizerItem(Base):
    __tablename__ = "organizer_items"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    request_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("requests.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)
    tags: Mapped[dict] = mapped_column(JSON, default=list)
    color: Mapped[str | None] = mapped_column(String(16))
    is_flagged: Mapped[bool] = mapped_column(Boolean, default=False)


class TargetScopeRule(Base):
    __tablename__ = "target_scope_rules"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    name: Mapped[str] = mapped_column(String(255))
    rule_type: Mapped[str] = mapped_column(String(16))
    pattern: Mapped[str] = mapped_column(String(512))
    is_regex: Mapped[bool] = mapped_column(Boolean, default=False)
    match_domain: Mapped[bool] = mapped_column(Boolean, default=False)
    protocols: Mapped[dict] = mapped_column(JSON, default=list)
    order: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class CustomScannerCheck(Base):
    __tablename__ = "custom_scanner_checks"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    match_type: Mapped[str] = mapped_column(String(16), default="response_body")
    match_pattern: Mapped[str] = mapped_column(String(1024))
    is_regex: Mapped[bool] = mapped_column(Boolean, default=True)
    payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ClickbanditConfig(Base):
    __tablename__ = "clickbandit_configs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sessions.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))
    target_url: Mapped[str] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    layers: Mapped[dict] = mapped_column(JSON, default=list)
    config: Mapped[dict] = mapped_column(JSON, default=dict)


class UpstreamProxy(Base):
    __tablename__ = "upstream_proxies"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    host: Mapped[str] = mapped_column(String(512), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), default="http")
    username: Mapped[str | None] = mapped_column(String(255))
    password: Mapped[str | None] = mapped_column(String(512))
    auth_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    dns_resolution: Mapped[str] = mapped_column(String(16), default="proxy")
    scope_only: Mapped[bool] = mapped_column(Boolean, default=False)
    exclude_hosts: Mapped[dict] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class RepeaterTab(Base):
    __tablename__ = "repeater_tabs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class RepeaterHistory(Base):
    __tablename__ = "repeater_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tab_id: Mapped[str] = mapped_column(String(36), ForeignKey("repeater_tabs.id", ondelete="CASCADE"))
    method: Mapped[str] = mapped_column(String(10))
    url: Mapped[str] = mapped_column(Text)
    headers: Mapped[dict] = mapped_column(JSON)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    response_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    time_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    timestamp: Mapped[str] = mapped_column(String(30))
