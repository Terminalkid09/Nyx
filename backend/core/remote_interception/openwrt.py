"""OpenWrt router provider for remote interception (G2, SSH allowlisted commands)."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from core.authorization import NetworkAuthorizationGrant
from core.remote_interception.contract import (
    RemoteInterceptionError,
    RemoteInterceptionProvider,
    RemoteInterceptionStatus,
    RemoteSessionState,
    RemoteStartRequest,
    RemoteStopRequest,
)
from core.remote_interception.journal import RollbackJournalWriter
from core.remote_interception.router_credentials import (
    PROFILE_RE,
    OpenWrtCredentialStore,
    RouterCredentialError,
    RouterProfile,
)
from core.remote_interception.runner import sanitize_text
from core.scope import NetworkScopeError, parse_network_target
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    RemoteInterceptionSession,
    RemoteRollbackJournal,
)

try:  # pragma: no cover - import availability is covered through capabilities()
    import asyncssh
except ImportError:  # pragma: no cover
    asyncssh = None  # type: ignore[assignment]

_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_TABLE_RE = re.compile(r"^nyx_remote_[0-9a-f]{8}$")
_IPV4_CIDR = r"(?:\d{1,3}\.){3}\d{1,3}(?:/(?:[0-9]|[12][0-9]|3[0-2]))?"
_IFACE = r"[A-Za-z0-9_.-]{1,15}"
_ALLOWED_COMMAND_PATTERNS = (
    re.compile(r"^ubus call system board$"),
    re.compile(r"^nft list ruleset$"),
    re.compile(r"^nft list table inet nyx_remote_[0-9a-f]{8}$"),
    re.compile(r"^nft -f -$"),
    re.compile(r"^nft delete table inet nyx_remote_[0-9a-f]{8}$"),
    re.compile(r"^tc qdisc show$"),
    re.compile(rf"^tc qdisc show dev {_IFACE}$"),
    re.compile(rf"^tc qdisc add dev {_IFACE} handle ffff: ingress$"),
    re.compile(rf"^tc qdisc del dev {_IFACE} handle ffff: ingress$"),
    re.compile(
        rf"^tc filter add dev {_IFACE} parent ffff: protocol ip u32 "
        rf"match ip protocol (?:6|17) 0xff match ip dst {_IPV4_CIDR} "
        rf"match ip dport \d{{1,5}} 0xffff action mirred egress mirror dev {_IFACE}$"
    ),
    re.compile(
        rf"^tc filter add dev {_IFACE} parent ffff: protocol ip u32 "
        rf"match ip protocol (?:1|6|17) 0xff match ip dst {_IPV4_CIDR} "
        rf"action mirred egress mirror dev {_IFACE}$"
    ),
)
_OPTION_KEYS = frozenset(
    {
        "router_ref",
        "mode",
        "lan_interface",
        "nyx_endpoint",
        "redirect_port",
        "span_target",
    }
)
_MODES = frozenset({"redirect", "span", "both"})
_PROTO_NUMBERS = {"icmp": 1, "tcp": 6, "udp": 17}
_MAX_SPAN_FILTERS = 128
_ABSENT_MARKERS = (
    "no such file",
    "no such table",
    "no such file or directory",
    "does not exist",
    "not found",
    "cannot find device",
    "no such device",
    "no such process",
)
_UNSUPPORTED_MARKERS = (
    "operation not supported",
    "not supported",
    "not found",
    "no such file",
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _default_proxy_port() -> int:
    from core.proxy.engine import TRANSPARENT_PORT

    return int(TRANSPARENT_PORT)


def validate_router_command(command: object) -> str:
    if not isinstance(command, str) or not any(
        pattern.match(command) for pattern in _ALLOWED_COMMAND_PATTERNS
    ):
        raise ValueError("router command is not in the fixed allowlist")
    return command


def _validate_interface(value: object, *, field: str) -> str:
    if not isinstance(value, str) or not _IFACE_RE.match(value):
        raise RemoteInterceptionError(
            "invalid_options", f"{field} must match {_IFACE_RE.pattern}"
        )
    return value


def _absent_error(text: str | None) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _ABSENT_MARKERS)


def _unsupported_error(text: str | None) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _UNSUPPORTED_MARKERS)


def build_redirect_ruleset(
    *,
    table: str,
    lan_interface: str,
    targets: list[str] | tuple[str, ...],
    ports: tuple[int, ...],
    nyx_endpoint: str,
    redirect_port: int,
    session_tag: str,
) -> str:
    if not _TABLE_RE.match(table):
        raise RemoteInterceptionError("invalid_options", "invalid nft table name")
    _validate_interface(lan_interface, field="lan_interface")
    if not ports:
        raise RemoteInterceptionError("no_redirect_ports", "no redirect ports")
    targets_text = ", ".join(targets)
    ports_text = ", ".join(str(port) for port in ports)
    return (
        f"table inet {table} {{\n"
        "    set targets {\n"
        "        type ipv4_addr\n"
        "        flags interval\n"
        f"        elements = {{ {targets_text} }}\n"
        "    }\n"
        "    chain prerouting {\n"
        "        type nat hook prerouting priority dstnat; policy accept;\n"
        f'        iifname "{lan_interface}" ip daddr @targets tcp dport {{ {ports_text} }} '
        f"dnat ip to {nyx_endpoint}:{redirect_port}\n"
        "    }\n"
        "    chain forward {\n"
        "        type filter hook forward priority filter + 5; policy accept;\n"
        f'        iifname "{lan_interface}" ip daddr @targets tcp dport {{ {ports_text} }} '
        f'drop comment "nyx-kill-switch-{session_tag}"\n'
        "    }\n"
        "}\n"
    )


def build_span_filters(
    *,
    lan_interface: str,
    span_target: str,
    targets: list[str] | tuple[str, ...],
    ports: int | tuple[int, ...] | list[int] | None,
    protocols: list[str] | tuple[str, ...] | None,
) -> tuple[str, ...]:
    _validate_interface(lan_interface, field="lan_interface")
    _validate_interface(span_target, field="span_target")
    if protocols is None:
        active = {"tcp", "udp", "icmp"}
    else:
        active = {str(proto).lower() for proto in protocols} & set(_PROTO_NUMBERS)
    if not active:
        raise RemoteInterceptionError(
            "no_span_filters", "network RoE has no protocols supported by SPAN"
        )
    commands: list[str] = []
    if ports is not None:
        port_values = sorted({int(port) for port in ports})
        for proto in ("tcp", "udp"):
            if proto not in active:
                continue
            number = _PROTO_NUMBERS[proto]
            for target in targets:
                for port in port_values:
                    commands.append(
                        f"tc filter add dev {lan_interface} parent ffff: protocol ip u32 "
                        f"match ip protocol {number} 0xff match ip dst {target} "
                        f"match ip dport {port} 0xffff action mirred egress mirror dev {span_target}"
                    )
    else:
        for proto in ("icmp", "tcp", "udp"):
            if proto not in active:
                continue
            number = _PROTO_NUMBERS[proto]
            for target in targets:
                commands.append(
                    f"tc filter add dev {lan_interface} parent ffff: protocol ip u32 "
                    f"match ip protocol {number} 0xff match ip dst {target} "
                    f"action mirred egress mirror dev {span_target}"
                )
    if not commands:
        raise RemoteInterceptionError(
            "no_span_filters", "network RoE has no protocol/port combination for SPAN"
        )
    if len(commands) > _MAX_SPAN_FILTERS:
        raise RemoteInterceptionError(
            "invalid_options",
            f"SPAN plan exceeds the maximum of {_MAX_SPAN_FILTERS} tc filters",
        )
    return tuple(validate_router_command(command) for command in commands)


@dataclass(frozen=True)
class _OpenWrtOptions:
    router_ref: str
    mode: str
    lan_interface: str
    nyx_endpoint: str | None
    redirect_port: int | None
    span_target: str | None
    redirect_ports: tuple[int, ...]
    span_filters: tuple[str, ...]


def _parse_options(
    raw: dict | None,
    grant: NetworkAuthorizationGrant,
    *,
    default_proxy_port: int,
) -> _OpenWrtOptions:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise RemoteInterceptionError("invalid_options", "options must be an object")
    if "kill_switch" in raw:
        raise RemoteInterceptionError(
            "kill_switch_required", "the router kill switch cannot be disabled"
        )
    unknown = sorted(set(raw) - _OPTION_KEYS)
    if unknown:
        raise RemoteInterceptionError(
            "invalid_options", f"unknown option(s): {', '.join(unknown)}"
        )
    router_ref = raw.get("router_ref")
    if not isinstance(router_ref, str) or not PROFILE_RE.match(router_ref):
        raise RemoteInterceptionError(
            "invalid_options", "router_ref must be a stored router profile name"
        )
    mode = raw.get("mode", "redirect")
    if not isinstance(mode, str) or mode not in _MODES:
        raise RemoteInterceptionError(
            "invalid_options", "mode must be redirect, span or both"
        )
    lan_interface = _validate_interface(raw.get("lan_interface"), field="lan_interface")

    try:
        targets = [parse_network_target(target) for target in grant.targets]
    except NetworkScopeError:
        raise RemoteInterceptionError(
            "invalid_options", "authorized targets are not valid networks"
        ) from None
    if not targets:
        raise RemoteInterceptionError("invalid_options", "no authorized targets")
    if any(target.version != 4 for target in targets):
        raise RemoteInterceptionError(
            "ipv6_unsupported",
            "IPv6 targets are not supported by the OpenWrt provider",
        )
    target_strings = [str(target) for target in targets]

    nyx_endpoint = raw.get("nyx_endpoint")
    endpoint_ip: ipaddress.IPv4Address | None = None
    if nyx_endpoint is not None or mode in ("redirect", "both"):
        if not isinstance(nyx_endpoint, str):
            raise RemoteInterceptionError(
                "invalid_options", "nyx_endpoint is required for redirect mode"
            )
        try:
            parsed_endpoint = ipaddress.ip_address(nyx_endpoint)
        except ValueError:
            raise RemoteInterceptionError(
                "invalid_options", "nyx_endpoint must be an IPv4 address"
            ) from None
        if not isinstance(parsed_endpoint, ipaddress.IPv4Address):
            raise RemoteInterceptionError(
                "invalid_options", "nyx_endpoint must be an IPv4 address"
            )
        if any(parsed_endpoint in target for target in targets):
            raise RemoteInterceptionError(
                "nyx_endpoint_in_scope",
                "nyx_endpoint must not be inside an authorized target CIDR",
            )
        endpoint_ip = parsed_endpoint
        nyx_endpoint = str(parsed_endpoint)

    redirect_port: int | None = None
    if mode in ("redirect", "both"):
        value = raw.get("redirect_port", default_proxy_port)
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise RemoteInterceptionError(
                "invalid_options", "redirect_port must be between 1 and 65535"
            )
        redirect_port = value

    span_target: str | None = None
    if mode in ("span", "both") or raw.get("span_target") is not None:
        span_target = _validate_interface(raw.get("span_target"), field="span_target")

    protocols: list[str] | None = (
        list(grant.protocols) if grant.protocols is not None else None
    )
    ports_allowed = set(grant.ports) if grant.ports is not None else None

    redirect_ports: tuple[int, ...] = ()
    if mode in ("redirect", "both"):
        tcp_allowed = protocols is None or "tcp" in {p.lower() for p in protocols}
        if not tcp_allowed:
            raise RemoteInterceptionError(
                "no_redirect_ports", "network RoE does not authorize TCP"
            )
        candidates = ports_allowed if ports_allowed is not None else {80, 443}
        redirect_ports = tuple(
            port for port in (80, 443) if port in candidates
        )
        if not redirect_ports:
            raise RemoteInterceptionError(
                "no_redirect_ports",
                "network RoE authorizes neither TCP 80 nor TCP 443",
            )
        assert endpoint_ip is not None and redirect_port is not None

    span_filters: tuple[str, ...] = ()
    if mode in ("span", "both"):
        assert span_target is not None
        span_filters = build_span_filters(
            lan_interface=lan_interface,
            span_target=span_target,
            targets=target_strings,
            ports=sorted(ports_allowed) if ports_allowed is not None else None,
            protocols=protocols,
        )

    return _OpenWrtOptions(
        router_ref=router_ref,
        mode=mode,
        lan_interface=lan_interface,
        nyx_endpoint=nyx_endpoint,
        redirect_port=redirect_port,
        span_target=span_target,
        redirect_ports=redirect_ports,
        span_filters=span_filters,
    )


@dataclass(frozen=True)
class RouterCommandResult:
    returncode: int
    stdout: str
    stderr: str


def _text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


class OpenWrtInterceptionProvider(RemoteInterceptionProvider):
    def __init__(
        self,
        *,
        credential_store: OpenWrtCredentialStore | None = None,
        connect_timeout: float = 10.0,
        command_timeout: float = 15.0,
    ):
        self._store = credential_store or OpenWrtCredentialStore()
        self._connect_timeout = connect_timeout
        self._command_timeout = command_timeout

    @property
    def provider_id(self) -> str:
        return "openwrt"

    def _capabilities(self) -> dict[str, bool | str]:
        base: dict[str, bool | str] = {
            "supported": asyncssh is not None,
            "router_adapter": True,
            "kill_switch": True,
        }
        if asyncssh is None:
            base["reason"] = "asyncssh is not installed"
        return base

    async def _connect(self, profile: RouterProfile):
        if asyncssh is None:
            raise RemoteInterceptionError(
                "capability_unsupported", "asyncssh is not installed"
            )
        host_entry = (
            f"{profile.host} {profile.host_key}\n"
            if profile.port == 22
            else f"[{profile.host}]:{profile.port} {profile.host_key}\n"
        )
        try:
            known_hosts = asyncssh.import_known_hosts(host_entry)
        except Exception:
            raise RemoteInterceptionError(
                "invalid_router_credentials", "stored router host key is invalid"
            ) from None
        client_keys = None
        if profile.private_key is not None:
            try:
                client_keys = [asyncssh.import_private_key(profile.private_key)]
            except Exception:
                raise RemoteInterceptionError(
                    "invalid_router_credentials", "stored router private key is invalid"
                ) from None
        kwargs: dict[str, Any] = {
            "host": profile.host,
            "port": profile.port,
            "username": profile.username,
            "known_hosts": known_hosts,
            "encoding": "utf-8",
            "config": (),
            "agent_path": None,
            "connect_timeout": self._connect_timeout,
            "login_timeout": self._connect_timeout,
        }
        if profile.password is not None:
            kwargs["password"] = profile.password
        if client_keys is not None:
            kwargs["client_keys"] = client_keys
        try:
            return await asyncssh.connect(**kwargs)
        except asyncssh.HostKeyNotVerifiable:
            raise RemoteInterceptionError(
                "ssh_host_key_mismatch",
                "router host key does not match the stored pinned key",
            ) from None
        except asyncssh.PermissionDenied:
            raise RemoteInterceptionError(
                "ssh_auth_failed", "SSH authentication to the router failed"
            ) from None
        except (asyncssh.Error, OSError, asyncio.TimeoutError):
            raise RemoteInterceptionError(
                "ssh_connect_failed", "could not connect to the router"
            ) from None

    async def _close(self, conn) -> None:
        try:
            conn.close()
            await conn.wait_closed()
        except Exception:
            pass

    async def _run(
        self,
        conn,
        command: str,
        *,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> RouterCommandResult:
        try:
            validate_router_command(command)
        except ValueError:
            raise RemoteInterceptionError(
                "command_not_allowed", "router command rejected by allowlist"
            ) from None
        try:
            result = await asyncio.wait_for(
                conn.run(command, input=input_text, check=False),
                timeout=timeout or self._command_timeout,
            )
        except asyncio.TimeoutError:
            raise RemoteInterceptionError(
                "router_command_timeout", "router command timed out"
            ) from None
        except (asyncssh.Error, OSError, EOFError):
            raise RemoteInterceptionError(
                "router_connection_failed", "router connection failed"
            ) from None
        return RouterCommandResult(
            returncode=int(result.exit_status or 0),
            stdout=_text(result.stdout),
            stderr=_text(result.stderr),
        )

    async def _probe_board(self, conn) -> str:
        result = await self._run(conn, "ubus call system board")
        if result.returncode != 0:
            raise RemoteInterceptionError(
                "capability_unsupported",
                "router does not respond as an OpenWrt device (ubus probe failed)",
            )
        try:
            data = json.loads(result.stdout or "{}")
        except (json.JSONDecodeError, TypeError):
            raise RemoteInterceptionError(
                "capability_unsupported",
                "router does not respond as an OpenWrt device (invalid ubus reply)",
            ) from None
        if not isinstance(data, dict) or not (
            isinstance(data.get("release"), dict) or "board_name" in data
        ):
            raise RemoteInterceptionError(
                "capability_unsupported",
                "router does not respond as an OpenWrt device (ubus reply)",
            )
        release = data.get("release") if isinstance(data.get("release"), dict) else {}
        version = release.get("version") or release.get("description") or "OpenWrt"
        return sanitize_text(str(version))[:64] or "OpenWrt"

    async def _probe_mode_support(self, conn, options: _OpenWrtOptions) -> str:
        release = await self._probe_board(conn)
        if options.mode in ("redirect", "both"):
            result = await self._run(conn, "nft list ruleset")
            if result.returncode != 0:
                raise RemoteInterceptionError(
                    "capability_unsupported",
                    "router lacks nftables support required for redirect",
                )
        if options.mode in ("span", "both"):
            result = await self._run(
                conn, f"tc qdisc show dev {options.lan_interface}"
            )
            if result.returncode != 0:
                raise RemoteInterceptionError(
                    "capability_unsupported",
                    "router lacks tc ingress support required for SPAN",
                )
        return release

    async def detect_capabilities(self, router_ref: str) -> dict[str, Any]:
        base: dict[str, Any] = {
            "supported": False,
            "openwrt": False,
            "redirect": False,
            "span": False,
            "release": "",
            "reason": "",
        }
        if asyncssh is None:
            base["reason"] = "asyncssh is not installed"
            return base
        try:
            profile = self._store.get_profile(router_ref)
        except RouterCredentialError:
            base["reason"] = "router_profile_not_found"
            return base
        try:
            conn = await self._connect(profile)
        except RemoteInterceptionError as exc:
            base["reason"] = exc.code
            return base
        try:
            release = await self._probe_board(conn)
            base["openwrt"] = True
            base["supported"] = True
            base["release"] = release
            nft = await self._run(conn, "nft list ruleset")
            base["redirect"] = nft.returncode == 0
            tc_query = await self._run(conn, "tc qdisc show")
            base["span"] = tc_query.returncode == 0
            if not base["redirect"] and not base["span"]:
                base["reason"] = "router has neither nftables nor tc support"
            elif not base["redirect"]:
                base["reason"] = "router lacks nftables (redirect unsupported)"
            elif not base["span"]:
                base["reason"] = "router lacks tc (SPAN unsupported)"
            return base
        except RemoteInterceptionError as exc:
            base["supported"] = False
            base["reason"] = exc.code
            return base
        finally:
            await self._close(conn)

    async def _status(
        self, session_id: uuid.UUID | None
    ) -> RemoteInterceptionStatus:
        capabilities = self._capabilities()
        query = select(RemoteInterceptionSession).where(
            RemoteInterceptionSession.provider_id == self.provider_id
        )
        if session_id is not None:
            query = query.where(RemoteInterceptionSession.session_id == session_id)
        query = query.order_by(
            RemoteInterceptionSession.created_at.desc(),
            RemoteInterceptionSession.id.desc(),
        )
        async with AsyncSessionLocal() as db:
            rows = list((await db.execute(query.limit(1))).scalars().all())
            row = rows[0] if rows else None
            if row is None:
                return RemoteInterceptionStatus(
                    provider_id=self.provider_id,
                    state=RemoteSessionState.IDLE,
                    session_id=session_id,
                    capabilities=capabilities,
                )
            pending = list(
                (
                    await db.execute(
                        select(RemoteRollbackJournal.id).where(
                            RemoteRollbackJournal.remote_session_id == row.id,
                            RemoteRollbackJournal.status.in_(
                                ("pending", "applied", "failed")
                            ),
                        )
                    )
                ).scalars().all()
            ) if row.status not in ("starting", "active") else []
        config = row.provider_config if isinstance(row.provider_config, dict) else {}
        active_caps = dict(capabilities)
        for key in (
            "router_ref",
            "mode",
            "lan_interface",
            "nyx_endpoint",
            "redirect_port",
            "span_target",
            "nft_table",
            "router_release",
            "redirect_ports",
            "span_filters",
        ):
            if config.get(key) is not None:
                value = config[key]
                active_caps[key] = (
                    ",".join(str(item) for item in value)
                    if isinstance(value, (list, tuple))
                    else str(value)
                )
        snapshot = (
            row.authorization_snapshot
            if isinstance(row.authorization_snapshot, dict)
            else {}
        )
        targets = snapshot.get("targets") if isinstance(snapshot.get("targets"), list) else []
        state_map = {
            "starting": (RemoteSessionState.STARTING, False),
            "active": (RemoteSessionState.ACTIVE, True),
            "stopped": (RemoteSessionState.STOPPED, False),
            "failed": (RemoteSessionState.FAILED, False),
            "interrupted": (RemoteSessionState.INTERRUPTED, False),
            "needs_rollback": (RemoteSessionState.NEEDS_ROLLBACK, False),
        }
        state, active = state_map.get(row.status, (RemoteSessionState.IDLE, False))
        warnings = []
        if row.status == "interrupted":
            warnings.append("session was interrupted and local state was rolled back")
        if row.status == "needs_rollback":
            warnings.append("router rollback is pending operator confirmation")
        if pending and row.status not in ("starting", "active"):
            warnings.append("rollback steps are still pending")
        return RemoteInterceptionStatus(
            provider_id=self.provider_id,
            state=state,
            session_id=row.session_id,
            remote_session_id=row.id,
            active=active,
            targets=list(targets),
            capabilities=active_caps,
            rollback_pending=bool(pending),
            warnings=warnings,
            error_code=row.error_code,
            error=row.error_detail,
        )

    async def _start(
        self, request: RemoteStartRequest, grant: NetworkAuthorizationGrant
    ) -> RemoteInterceptionStatus:
        capabilities = self._capabilities()
        if not capabilities.get("supported"):
            raise RemoteInterceptionError(
                "capability_unsupported",
                str(capabilities.get("reason") or "OpenWrt provider is not supported"),
            )
        options = _parse_options(
            request.options, grant, default_proxy_port=_default_proxy_port()
        )
        try:
            profile = self._store.get_profile(options.router_ref)
        except RouterCredentialError as exc:
            raise RemoteInterceptionError("router_profile_missing", str(exc)) from None
        conn = await self._connect(profile)
        try:
            release = await self._probe_mode_support(conn, options)
        except RemoteInterceptionError:
            await self._close(conn)
            raise
        remote_id = uuid.uuid4()
        table = f"nyx_remote_{remote_id.hex[:8]}"
        initial_config: dict[str, Any] = {
            "router_ref": options.router_ref,
            "mode": options.mode,
            "lan_interface": options.lan_interface,
            "nyx_endpoint": options.nyx_endpoint,
            "redirect_port": options.redirect_port,
            "span_target": options.span_target,
            "redirect_ports": list(options.redirect_ports),
            "span_filters": len(options.span_filters),
            "nft_table": table if options.mode in ("redirect", "both") else None,
            "router_release": release,
            "authorized_targets": list(grant.targets),
            "kill_switch": True,
        }
        async with AsyncSessionLocal() as db:
            db.add(
                RemoteInterceptionSession(
                    id=remote_id,
                    provider_id=self.provider_id,
                    session_id=request.session_id,
                    roe_profile_id=uuid.UUID(str(grant.roe_profile_id)),
                    status="starting",
                    authorization_snapshot=grant.snapshot(),
                    provider_config=initial_config,
                )
            )
            await db.commit()
        journal = RollbackJournalWriter(remote_id)
        original_error: RemoteInterceptionError | None = None
        try:
            await self._apply_start(
                conn,
                remote_id,
                options,
                grant,
                journal,
                initial_config,
                table,
                profile,
            )
        except RemoteInterceptionError as exc:
            original_error = exc
        except Exception:
            original_error = RemoteInterceptionError(
                "provider_error", "OpenWrt provider start failed"
            )
        finally:
            await self._close(conn)
        if original_error is not None:
            failures = await self._revert_journal(remote_id, allow_router=True)
            status = "needs_rollback" if failures else "failed"
            detail = sanitize_text(
                str(original_error.args[0] if original_error.args else original_error.code)
            )[:512]
            async with AsyncSessionLocal() as db:
                row = await db.get(RemoteInterceptionSession, remote_id)
                if row is not None:
                    row.status = status
                    row.error_code = original_error.code
                    row.error_detail = detail
                    row.stopped_at = _now()
                    await db.commit()
            raise RemoteInterceptionError(original_error.code, detail) from None

        active_caps = dict(capabilities)
        for key in (
            "router_ref",
            "mode",
            "lan_interface",
            "nyx_endpoint",
            "redirect_port",
            "span_target",
            "nft_table",
            "router_release",
        ):
            if initial_config.get(key) is not None:
                active_caps[key] = str(initial_config[key])
        return RemoteInterceptionStatus(
            provider_id=self.provider_id,
            state=RemoteSessionState.ACTIVE,
            session_id=request.session_id,
            remote_session_id=remote_id,
            active=True,
            targets=list(grant.targets),
            capabilities=active_caps,
            rollback_pending=False,
        )

    async def _apply_start(
        self,
        conn,
        remote_id: uuid.UUID,
        options: _OpenWrtOptions,
        grant: NetworkAuthorizationGrant,
        journal: RollbackJournalWriter,
        config: dict[str, Any],
        table: str,
        profile: RouterProfile,
    ) -> None:
        if options.mode in ("redirect", "both"):
            existing = await self._run(
                conn, f"nft list table inet {table}"
            )
            if existing.returncode == 0:
                raise RemoteInterceptionError(
                    "router_conflict",
                    f"nft table inet {table} already exists on the router",
                )
            if not _absent_error(existing.stdout + " " + existing.stderr):
                raise RemoteInterceptionError(
                    "router_command_failed",
                    sanitize_text(existing.stderr or existing.stdout)
                    or "could not verify nft table absence",
                )
            step = await journal.begin(
                "router_nft_table",
                f"inet {table}",
                before_state={"existed": False},
                applied_state={"table": table, "router_ref": profile.name},
            )
            payload = build_redirect_ruleset(
                table=table,
                lan_interface=options.lan_interface,
                targets=list(grant.targets),
                ports=options.redirect_ports,
                nyx_endpoint=options.nyx_endpoint or "",
                redirect_port=options.redirect_port or 0,
                session_tag=remote_id.hex[:8],
            )
            applied = await self._run(
                conn, "nft -f -", input_text=payload
            )
            if applied.returncode != 0:
                detail = sanitize_text(applied.stderr or applied.stdout)
                if _unsupported_error(detail):
                    raise RemoteInterceptionError(
                        "capability_unsupported",
                        "router nftables did not accept the redirect ruleset",
                    )
                raise RemoteInterceptionError(
                    "router_command_failed",
                    detail or "router rejected the nftables ruleset",
                )
            health = await self._run(conn, f"nft list table inet {table}")
            if health.returncode != 0:
                raise RemoteInterceptionError(
                    "router_health_failed",
                    "nft redirect table was not confirmed on the router",
                )
            await journal.finish(
                step,
                applied_state={
                    "table": table,
                    "router_ref": profile.name,
                    "kill_switch": True,
                },
            )
            config["nft_table"] = table

        if options.mode in ("span", "both"):
            lan = options.lan_interface
            preflight = await self._run(conn, f"tc qdisc show dev {lan}")
            if preflight.returncode != 0:
                raise RemoteInterceptionError(
                    "capability_unsupported",
                    "router lacks tc ingress support required for SPAN",
                )
            if "ffff:" in preflight.stdout:
                raise RemoteInterceptionError(
                    "router_conflict",
                    f"tc ingress qdisc already exists on interface {lan}",
                )
            step = await journal.begin(
                "router_tc_qdisc",
                lan,
                before_state={"existed": False},
                applied_state={
                    "interface": lan,
                    "router_ref": profile.name,
                    "handle": "ffff:",
                },
            )
            added = await self._run(
                conn, f"tc qdisc add dev {lan} handle ffff: ingress"
            )
            if added.returncode != 0:
                detail = sanitize_text(added.stderr or added.stdout)
                if _unsupported_error(detail):
                    raise RemoteInterceptionError(
                        "capability_unsupported",
                        "router does not support tc ingress qdisc",
                    )
                raise RemoteInterceptionError(
                    "router_command_failed",
                    detail or "could not add tc ingress qdisc",
                )
            for command in options.span_filters:
                result = await self._run(conn, command)
                if result.returncode != 0:
                    detail = sanitize_text(result.stderr or result.stdout)
                    if _unsupported_error(detail):
                        raise RemoteInterceptionError(
                            "capability_unsupported",
                            "router SPAN (tc mirred) is not supported",
                        )
                    raise RemoteInterceptionError(
                        "router_command_failed",
                        detail or "could not add tc SPAN filter",
                    )
            health = await self._run(conn, f"tc qdisc show dev {lan}")
            if health.returncode != 0 or "ffff:" not in health.stdout:
                raise RemoteInterceptionError(
                    "router_health_failed",
                    "tc ingress qdisc was not confirmed on the router",
                )
            await journal.finish(
                step,
                applied_state={
                    "interface": lan,
                    "router_ref": profile.name,
                    "handle": "ffff:",
                },
            )
            config["span_qdisc"] = True

        async with AsyncSessionLocal() as db:
            row = await db.get(RemoteInterceptionSession, remote_id)
            if row is None:
                raise RemoteInterceptionError(
                    "session_missing", "remote session row missing"
                )
            row.status = "active"
            row.started_at = _now()
            row.provider_config = dict(config)
            await db.commit()

    async def _stop(self, request: RemoteStopRequest) -> RemoteInterceptionStatus:
        async with AsyncSessionLocal() as db:
            if request.remote_session_id is not None:
                row = await db.get(
                    RemoteInterceptionSession, request.remote_session_id
                )
                if row is not None and row.provider_id != self.provider_id:
                    row = None
            else:
                result = await db.execute(
                    select(RemoteInterceptionSession)
                    .where(
                        RemoteInterceptionSession.provider_id == self.provider_id,
                        RemoteInterceptionSession.session_id == request.session_id,
                        RemoteInterceptionSession.status.in_(
                            ("starting", "active", "interrupted", "needs_rollback")
                        ),
                    )
                    .order_by(
                        RemoteInterceptionSession.created_at.desc(),
                        RemoteInterceptionSession.id.desc(),
                    )
                    .limit(1)
                )
                row = result.scalars().first()
            if row is None:
                return RemoteInterceptionStatus(
                    provider_id=self.provider_id,
                    state=RemoteSessionState.STOPPED,
                    session_id=request.session_id,
                    remote_session_id=request.remote_session_id,
                    active=False,
                    capabilities=self._capabilities(),
                    warnings=["no active session"],
                )
            remote_id = row.id
            session_id = row.session_id
            snapshot = row.authorization_snapshot if isinstance(
                row.authorization_snapshot, dict
            ) else {}
        failures = await self._revert_journal(remote_id, allow_router=True)
        async with AsyncSessionLocal() as db:
            row = await db.get(RemoteInterceptionSession, remote_id)
            if row is not None:
                row.stopped_at = _now()
                row.status = "needs_rollback" if failures else "stopped"
                row.error_code = "rollback_failed" if failures else None
                row.error_detail = sanitize_text("; ".join(failures)) if failures else None
                await db.commit()
        warnings = []
        if failures:
            warnings.append("some router rollback steps failed")
        targets = snapshot.get("targets") if isinstance(snapshot.get("targets"), list) else []
        return RemoteInterceptionStatus(
            provider_id=self.provider_id,
            state=(
                RemoteSessionState.NEEDS_ROLLBACK
                if failures
                else RemoteSessionState.STOPPED
            ),
            session_id=session_id,
            remote_session_id=remote_id,
            active=False,
            targets=list(targets),
            capabilities=self._capabilities(),
            rollback_pending=bool(failures),
            warnings=warnings,
            error_code="rollback_failed" if failures else None,
            error=sanitize_text("; ".join(failures))[:512] if failures else None,
        )

    async def recover_session(
        self, remote_session_id: uuid.UUID
    ) -> tuple[list[str], bool]:
        failures = await self._revert_journal(remote_session_id, allow_router=False)
        pending_remote = await self._has_pending_router_steps(remote_session_id)
        return failures, pending_remote

    async def rollback_session(
        self, remote_session_id: uuid.UUID, *, allow_router: bool = True
    ) -> list[str]:
        return await self._revert_journal(
            remote_session_id, allow_router=allow_router
        )

    async def _has_pending_router_steps(self, remote_session_id: uuid.UUID) -> bool:
        async with AsyncSessionLocal() as db:
            rows = list(
                (
                    await db.execute(
                        select(RemoteRollbackJournal).where(
                            RemoteRollbackJournal.remote_session_id == remote_session_id,
                            RemoteRollbackJournal.status.in_(("pending", "applied")),
                        )
                    )
                )
                .scalars()
                .all()
            )
        return any(row.resource_type.startswith("router_") for row in rows)

    async def _revert_journal(
        self, remote_session_id: uuid.UUID, *, allow_router: bool
    ) -> list[str]:
        async with AsyncSessionLocal() as db:
            rows = list(
                (
                    await db.execute(
                        select(RemoteRollbackJournal)
                        .where(
                            RemoteRollbackJournal.remote_session_id == remote_session_id
                        )
                        .order_by(RemoteRollbackJournal.step_order.desc())
                    )
                )
                .scalars()
                .all()
            )
            session_row = await db.get(RemoteInterceptionSession, remote_session_id)
        retry_statuses = ("pending", "applied", "failed") if allow_router else ("pending", "applied")
        pending_steps = [
            row
            for row in rows
            if row.status in retry_statuses
            and row.resource_type.startswith("router_")
        ]
        if not pending_steps or not allow_router:
            return []
        config = (
            session_row.provider_config
            if session_row is not None
            and isinstance(session_row.provider_config, dict)
            else {}
        )
        router_ref = config.get("router_ref")
        profile: RouterProfile | None = None
        connect_error: str | None = None
        try:
            if not isinstance(router_ref, str):
                raise RouterCredentialError("router profile reference is missing")
            profile = self._store.get_profile(router_ref)
        except RouterCredentialError as exc:
            connect_error = str(exc)
        conn = None
        if profile is not None:
            try:
                conn = await self._connect(profile)
            except RemoteInterceptionError as exc:
                connect_error = exc.code
        failures: list[str] = []
        if conn is None:
            detail = sanitize_text(connect_error or "router_unavailable")
            for row in pending_steps:
                failures.append(f"{row.resource_type}: {detail}")
                await self._mark_step(row.id, "failed", detail)
            return failures
        try:
            for row in pending_steps:
                try:
                    if not row.resource_type.startswith("router_"):
                        continue
                    await self._revert_router_step(conn, row)
                except Exception as exc:
                    detail = sanitize_text(str(exc)) or type(exc).__name__
                    failures.append(f"{row.resource_type}: {detail}")
                    await self._mark_step(row.id, "failed", detail)
                    continue
                await self._mark_step(row.id, "reverted", None)
        finally:
            await self._close(conn)
        return failures

    async def _revert_router_step(
        self, conn, step: RemoteRollbackJournal
    ) -> None:
        applied = step.applied_state if isinstance(step.applied_state, dict) else {}
        if step.resource_type == "router_nft_table":
            table = applied.get("table")
            if not isinstance(table, str) and step.resource_ref:
                table = step.resource_ref.split()[-1]
            if not isinstance(table, str) or not _TABLE_RE.match(table):
                raise RuntimeError("journal entry is missing a valid nft table")
            result = await self._run(conn, f"nft delete table inet {table}")
            if result.returncode != 0 and not _absent_error(
                result.stdout + " " + result.stderr
            ):
                raise RuntimeError(
                    sanitize_text(result.stderr or result.stdout)
                    or "nft table cleanup failed"
                )
            return
        if step.resource_type == "router_tc_qdisc":
            iface = applied.get("interface") or step.resource_ref
            if not isinstance(iface, str) or not _IFACE_RE.match(iface):
                raise RuntimeError("journal entry is missing a valid interface")
            result = await self._run(
                conn, f"tc qdisc del dev {iface} handle ffff: ingress"
            )
            if result.returncode != 0 and not _absent_error(
                result.stdout + " " + result.stderr
            ):
                raise RuntimeError(
                    sanitize_text(result.stderr or result.stdout)
                    or "tc qdisc cleanup failed"
                )
            return
        raise RuntimeError(
            f"unsupported router journal resource type: {step.resource_type}"
        )

    async def _mark_step(
        self,
        step_id: uuid.UUID,
        status: str,
        error: str | None,
    ) -> None:
        async with AsyncSessionLocal() as db:
            stored = await db.get(RemoteRollbackJournal, step_id)
            if stored is not None:
                stored.status = status
                stored.error = error[:512] if error else None
                await db.commit()
