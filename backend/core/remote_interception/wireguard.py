"""WireGuard server provider for remote interception (G1, Linux data plane)."""
from __future__ import annotations

import asyncio
import ipaddress
import os
import platform
import re
import shutil
import socket
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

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
from core.remote_interception.keys import (
    WireGuardKeyStore,
    validate_wireguard_key,
)
from core.remote_interception.registry import (
    RemoteScope,
    RemoteScopeRegistry,
    active_remote_scopes,
)
from core.remote_interception.runner import (
    CommandError,
    CommandResult,
    CommandRunner,
    SystemCommandRunner,
    sanitize_text,
)
from core.scope import NetworkScopeError, parse_network_target
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    RemoteInterceptionSession,
    RemoteRollbackJournal,
)

DEFAULT_INTERFACE = "wg0"
DEFAULT_LISTEN_PORT = 51820
DEFAULT_MTU = 1420
DEFAULT_OVERLAY_CIDR = "10.200.64.0/24"
_OVERLAY_CANDIDATES = tuple(f"10.200.{third}.0/24" for third in range(64, 80))
_REQUIRED_TOOLS = ("wg", "ip", "iptables")
_PROXY_PORTS = (80, 443)
_IFACE_RE = re.compile(r"^[A-Za-z0-9_]{1,15}$")
_ENDPOINT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$")
_OPTION_KEYS = frozenset(
    {
        "interface",
        "listen_port",
        "mtu",
        "peer_public_key",
        "generate_peer_keypair",
        "dns",
        "peer_endpoint",
        "overlay_cidr",
        "transparent_proxy_port",
        "uplink_interface",
    }
)
_ABSENT_MARKERS = (
    "no chain/target/match",
    "bad rule",
    "does not exist",
    "cannot find device",
    "no such file",
    "no such device",
    "no such process",
)
_LOCAL_RESOURCE_TYPES = frozenset(
    {
        "wireguard_secret",
        "wireguard_interface",
        "iptables_chain",
        "iptables_jump",
        "iptables_rule",
        "sysctl",
    }
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def validate_interface(value: object, *, field: str = "interface") -> str:
    if not isinstance(value, str) or not _IFACE_RE.match(value):
        raise RemoteInterceptionError(
            "invalid_options", f"{field} must match {_IFACE_RE.pattern}"
        )
    return value


def _parse_positive_int(value: object, *, low: int, high: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RemoteInterceptionError(
            "invalid_options", f"{field} must be an integer between {low} and {high}"
        )
    return value


def _chunk_ports(ports: Sequence[int] | None) -> list[tuple[int, ...] | None]:
    if ports is None:
        return [None]
    values = list(ports)
    if not values:
        return [None]
    return [tuple(values[start : start + 15]) for start in range(0, len(values), 15)]


@dataclass(frozen=True)
class FirewallOp:
    resource_type: str
    table: str
    add_args: tuple[str, ...]
    delete_args: tuple[str, ...] | None
    journal: bool
    chain: str = ""
    resource_ref: str = ""


@dataclass(frozen=True)
class FirewallPlan:
    ops: tuple[FirewallOp, ...]
    filter_chain: str
    nat_chain: str
    proxy_ports: tuple[int, ...]
    needs_forwarding: bool


def _needs_forwarding(
    ports: Sequence[int] | None, protocols: Sequence[str] | None, dns: str | None
) -> bool:
    protos = set(protocols) if protocols is not None else {"tcp", "udp", "icmp"}
    if protos - {"tcp"}:
        return True
    if ports is None:
        return True
    if any(port not in _PROXY_PORTS for port in ports):
        return True
    return dns is not None


def build_firewall_plan(
    *,
    iface: str,
    suffix: str,
    targets: Sequence[str],
    ports: Sequence[int] | None,
    protocols: Sequence[str] | None,
    proxy_port: int,
    listen_port: int,
    tunnel_cidr: str,
    uplink_iface: str | None,
    dns: str | None,
) -> FirewallPlan:
    filter_chain = f"NYX-R-{suffix}"
    nat_chain = f"NYX-RN-{suffix}"
    protos = set(protocols) if protocols is not None else {"tcp", "udp", "icmp"}
    tcp_allowed = "tcp" in protos
    udp_allowed = "udp" in protos
    icmp_allowed = "icmp" in protos
    chunks = _chunk_ports(ports if ports is not None else None)
    proxy_ports = (
        tuple(port for port in _PROXY_PORTS if port in ports)
        if ports is not None
        else _PROXY_PORTS
    )
    if not tcp_allowed:
        proxy_ports = ()
    ops: list[FirewallOp] = []
    ops.append(
        FirewallOp(
            resource_type="iptables_chain",
            table="filter",
            add_args=("-N", filter_chain),
            delete_args=None,
            journal=True,
            chain=filter_chain,
            resource_ref=f"filter:{filter_chain}",
        )
    )
    ops.append(
        FirewallOp(
            resource_type="iptables_jump",
            table="filter",
            add_args=("-I", "FORWARD", "1", "-i", iface, "-j", filter_chain),
            delete_args=("-D", "FORWARD", "-i", iface, "-j", filter_chain),
            journal=True,
            chain=filter_chain,
            resource_ref=f"filter:FORWARD:{filter_chain}",
        )
    )
    for target in targets:
        if tcp_allowed:
            for chunk in chunks:
                args = ["-A", filter_chain, "-d", target, "-p", "tcp"]
                if chunk is not None:
                    args += [
                        "-m",
                        "multiport",
                        "--dports",
                        ",".join(str(port) for port in chunk),
                    ]
                args += ["-j", "ACCEPT"]
                ops.append(
                    FirewallOp(
                        resource_type="iptables_rule",
                        table="filter",
                        add_args=tuple(args),
                        delete_args=None,
                        journal=False,
                        chain=filter_chain,
                    )
                )
        if udp_allowed:
            for chunk in chunks:
                args = ["-A", filter_chain, "-d", target, "-p", "udp"]
                if chunk is not None:
                    args += [
                        "-m",
                        "multiport",
                        "--dports",
                        ",".join(str(port) for port in chunk),
                    ]
                args += ["-j", "ACCEPT"]
                ops.append(
                    FirewallOp(
                        resource_type="iptables_rule",
                        table="filter",
                        add_args=tuple(args),
                        delete_args=None,
                        journal=False,
                        chain=filter_chain,
                    )
                )
        if icmp_allowed:
            ops.append(
                FirewallOp(
                    resource_type="iptables_rule",
                    table="filter",
                    add_args=("-A", filter_chain, "-d", target, "-p", "icmp", "-j", "ACCEPT"),
                    delete_args=None,
                    journal=False,
                    chain=filter_chain,
                )
            )
    if dns is not None:
        if udp_allowed:
            ops.append(
                FirewallOp(
                    resource_type="iptables_rule",
                    table="filter",
                    add_args=(
                        "-A",
                        filter_chain,
                        "-d",
                        dns,
                        "-p",
                        "udp",
                        "--dport",
                        "53",
                        "-j",
                        "ACCEPT",
                    ),
                    delete_args=None,
                    journal=False,
                    chain=filter_chain,
                )
            )
        if tcp_allowed:
            ops.append(
                FirewallOp(
                    resource_type="iptables_rule",
                    table="filter",
                    add_args=(
                        "-A",
                        filter_chain,
                        "-d",
                        dns,
                        "-p",
                        "tcp",
                        "--dport",
                        "53",
                        "-j",
                        "ACCEPT",
                    ),
                    delete_args=None,
                    journal=False,
                    chain=filter_chain,
                )
            )
    ops.append(
        FirewallOp(
            resource_type="iptables_rule",
            table="filter",
            add_args=("-A", filter_chain, "-j", "DROP"),
            delete_args=None,
            journal=False,
            chain=filter_chain,
        )
    )
    ops.append(
        FirewallOp(
            resource_type="iptables_chain",
            table="nat",
            add_args=("-N", nat_chain),
            delete_args=None,
            journal=True,
            chain=nat_chain,
            resource_ref=f"nat:{nat_chain}",
        )
    )
    for target in targets:
        for port in proxy_ports:
            ops.append(
                FirewallOp(
                    resource_type="iptables_rule",
                    table="nat",
                    add_args=(
                        "-A",
                        nat_chain,
                        "-d",
                        target,
                        "-p",
                        "tcp",
                        "--dport",
                        str(port),
                        "-j",
                        "DNAT",
                        "--to-destination",
                        f"127.0.0.1:{proxy_port}",
                    ),
                    delete_args=None,
                    journal=False,
                    chain=nat_chain,
                )
            )
    ops.append(
        FirewallOp(
            resource_type="iptables_jump",
            table="nat",
            add_args=("-I", "PREROUTING", "1", "-i", iface, "-j", nat_chain),
            delete_args=("-D", "PREROUTING", "-i", iface, "-j", nat_chain),
            journal=True,
            chain=nat_chain,
            resource_ref=f"nat:PREROUTING:{nat_chain}",
        )
    )
    needs_forwarding = _needs_forwarding(ports, protocols, dns)
    if needs_forwarding and uplink_iface is not None:
        ops.append(
            FirewallOp(
                resource_type="iptables_rule",
                table="nat",
                add_args=(
                    "-I",
                    "POSTROUTING",
                    "1",
                    "-s",
                    tunnel_cidr,
                    "-o",
                    uplink_iface,
                    "-j",
                    "MASQUERADE",
                ),
                delete_args=(
                    "-D",
                    "POSTROUTING",
                    "-s",
                    tunnel_cidr,
                    "-o",
                    uplink_iface,
                    "-j",
                    "MASQUERADE",
                ),
                journal=True,
                chain="POSTROUTING",
                resource_ref="nat:POSTROUTING:MASQUERADE",
            )
        )
    ops.append(
        FirewallOp(
            resource_type="iptables_rule",
            table="filter",
            add_args=(
                "-I",
                "INPUT",
                "1",
                "-p",
                "udp",
                "--dport",
                str(listen_port),
                "-j",
                "ACCEPT",
            ),
            delete_args=(
                "-D",
                "INPUT",
                "-p",
                "udp",
                "--dport",
                str(listen_port),
                "-j",
                "ACCEPT",
            ),
            journal=True,
            chain="INPUT",
            resource_ref=f"filter:INPUT:udp:{listen_port}",
        )
    )
    if proxy_ports:
        ops.append(
            FirewallOp(
                resource_type="iptables_rule",
                table="filter",
                add_args=(
                    "-I",
                    "INPUT",
                    "1",
                    "-i",
                    iface,
                    "-p",
                    "tcp",
                    "--dport",
                    str(proxy_port),
                    "-j",
                    "ACCEPT",
                ),
                delete_args=(
                    "-D",
                    "INPUT",
                    "-i",
                    iface,
                    "-p",
                    "tcp",
                    "--dport",
                    str(proxy_port),
                    "-j",
                    "ACCEPT",
                ),
                journal=True,
                chain="INPUT",
                resource_ref=f"filter:INPUT:proxy:{proxy_port}",
            )
        )
    return FirewallPlan(
        ops=tuple(ops),
        filter_chain=filter_chain,
        nat_chain=nat_chain,
        proxy_ports=proxy_ports,
        needs_forwarding=needs_forwarding,
    )


@dataclass(frozen=True)
class _StartOptions:
    interface: str
    listen_port: int
    mtu: int
    peer_public_key: str | None
    generate_peer_keypair: bool
    dns: str | None
    peer_endpoint: str | None
    overlay_cidr: ipaddress.IPv4Network
    proxy_port: int
    uplink_interface: str | None


def _default_proxy_port() -> int:
    from core.proxy.engine import TRANSPARENT_PORT

    return int(TRANSPARENT_PORT)


def default_proxy_probe(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_options(
    raw: dict[str, Any],
    grant: NetworkAuthorizationGrant,
    *,
    default_proxy_port: int,
) -> _StartOptions:
    if not isinstance(raw, dict):
        raise RemoteInterceptionError("invalid_options", "options must be an object")
    if "kill_switch" in raw:
        raise RemoteInterceptionError(
            "kill_switch_required",
            "the kill switch is always active and cannot be configured",
        )
    unknown = sorted(set(raw) - _OPTION_KEYS)
    if unknown:
        raise RemoteInterceptionError(
            "invalid_options", f"unsupported option: {unknown[0]}"
        )

    interface = validate_interface(raw.get("interface", DEFAULT_INTERFACE))
    listen_port = _parse_positive_int(
        raw.get("listen_port", DEFAULT_LISTEN_PORT),
        low=1024,
        high=65535,
        field="listen_port",
    )
    mtu = _parse_positive_int(
        raw.get("mtu", DEFAULT_MTU), low=1280, high=1500, field="mtu"
    )
    proxy_port = _parse_positive_int(
        raw.get("transparent_proxy_port", default_proxy_port),
        low=1,
        high=65535,
        field="transparent_proxy_port",
    )

    peer_public_key = raw.get("peer_public_key")
    if peer_public_key is not None:
        try:
            peer_public_key = validate_wireguard_key(
                peer_public_key, field="peer_public_key"
            )
        except ValueError as exc:
            raise RemoteInterceptionError("invalid_options", str(exc)) from None
    generate = raw.get("generate_peer_keypair", peer_public_key is None)
    if not isinstance(generate, bool):
        raise RemoteInterceptionError(
            "invalid_options", "generate_peer_keypair must be a boolean"
        )
    if peer_public_key is not None and generate:
        raise RemoteInterceptionError(
            "invalid_options",
            "peer_public_key and generate_peer_keypair cannot be combined",
        )
    if peer_public_key is None and not generate:
        raise RemoteInterceptionError(
            "peer_key_required", "peer_public_key is required"
        )

    peer_endpoint = raw.get("peer_endpoint")
    if peer_endpoint is not None:
        if not isinstance(peer_endpoint, str) or not _ENDPOINT_RE.match(peer_endpoint):
            raise RemoteInterceptionError(
                "invalid_options", "peer_endpoint is not a valid host or address"
            )

    uplink_interface = raw.get("uplink_interface")
    if uplink_interface is not None:
        uplink_interface = validate_interface(
            uplink_interface, field="uplink_interface"
        )

    targets = [parse_network_target(target) for target in grant.targets]
    if any(target.version != 4 for target in targets):
        raise RemoteInterceptionError(
            "ipv6_unsupported",
            "IPv6 targets are not supported by the WireGuard provider",
        )

    overlay_raw = raw.get("overlay_cidr", DEFAULT_OVERLAY_CIDR)
    try:
        overlay = ipaddress.ip_network(overlay_raw, strict=False)
    except (ValueError, TypeError):
        raise RemoteInterceptionError(
            "invalid_options", "overlay_cidr is not a valid IPv4 CIDR"
        ) from None
    if (
        not isinstance(overlay, ipaddress.IPv4Network)
        or overlay.prefixlen < 8
        or overlay.prefixlen > 30
        or not overlay.is_private
    ):
        raise RemoteInterceptionError(
            "invalid_options",
            "overlay_cidr must be a private IPv4 network between /8 and /30",
        )
    if "overlay_cidr" not in raw:
        chosen = None
        for candidate in _OVERLAY_CANDIDATES:
            network = ipaddress.ip_network(candidate)
            if not any(network.overlaps(target) for target in targets):
                chosen = network
                break
        if chosen is None:
            raise RemoteInterceptionError(
                "invalid_options", "no free overlay_cidr candidate found"
            )
        overlay = chosen
    elif any(overlay.overlaps(target) for target in targets):
        raise RemoteInterceptionError(
            "invalid_options", "overlay_cidr must not overlap authorized targets"
        )

    dns = raw.get("dns")
    if dns is not None:
        try:
            dns_ip = ipaddress.ip_address(dns)
        except (ValueError, TypeError):
            raise RemoteInterceptionError(
                "invalid_options", "dns must be an IPv4 address"
            ) from None
        if not isinstance(dns_ip, ipaddress.IPv4Address):
            raise RemoteInterceptionError(
                "invalid_options", "dns must be an IPv4 address"
            )
        if not any(dns_ip in target for target in targets):
            raise RemoteInterceptionError(
                "dns_not_authorized", "dns server must be inside an authorized target CIDR"
            )
        if grant.ports is not None and 53 not in grant.ports:
            raise RemoteInterceptionError(
                "dns_not_authorized", "network RoE does not authorize port 53"
            )
        if grant.protocols is not None and not (
            "udp" in grant.protocols or "tcp" in grant.protocols
        ):
            raise RemoteInterceptionError(
                "dns_not_authorized", "network RoE does not authorize DNS protocols"
            )
        dns = str(dns_ip)

    return _StartOptions(
        interface=interface,
        listen_port=listen_port,
        mtu=mtu,
        peer_public_key=peer_public_key,
        generate_peer_keypair=generate,
        dns=dns,
        peer_endpoint=peer_endpoint,
        overlay_cidr=overlay,
        proxy_port=proxy_port,
        uplink_interface=uplink_interface,
    )


class _Journal:
    def __init__(self, remote_session_id: uuid.UUID, start_order: int = 0):
        self.remote_session_id = remote_session_id
        self._order = start_order

    async def begin(
        self,
        resource_type: str,
        resource_ref: str | None,
        *,
        operation: str = "create",
        before_state: dict | None = None,
        applied_state: dict | None = None,
    ) -> uuid.UUID:
        self._order += 1
        step_id = uuid.uuid4()
        async with AsyncSessionLocal() as db:
            db.add(
                RemoteRollbackJournal(
                    id=step_id,
                    remote_session_id=self.remote_session_id,
                    step_order=self._order,
                    operation=operation,
                    resource_type=resource_type,
                    resource_ref=resource_ref[:255] if resource_ref else None,
                    before_state=before_state,
                    applied_state=applied_state,
                    status="pending",
                )
            )
            await db.commit()
        return step_id

    async def finish(
        self, step_id: uuid.UUID, *, applied_state: dict | None = None, status: str = "applied"
    ) -> None:
        async with AsyncSessionLocal() as db:
            row = await db.get(RemoteRollbackJournal, step_id)
            if row is None:
                return
            row.status = status
            if applied_state is not None:
                row.applied_state = applied_state
            await db.commit()


def _absent_error(text: str | None) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _ABSENT_MARKERS)


class WireGuardInterceptionProvider(RemoteInterceptionProvider):
    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        key_store: WireGuardKeyStore | None = None,
        registry: RemoteScopeRegistry | None = None,
        platform_name: str | None = None,
        is_root: Callable[[], bool] | None = None,
        which: Callable[[str], str | None] | None = None,
        proxy_probe: Callable[[int], bool] | None = None,
        sysctl_root: Path | None = None,
        temp_root: Path | None = None,
        addon_attacher: Callable[[], None] | None = None,
    ):
        self._runner = runner or SystemCommandRunner()
        self._key_store = key_store or WireGuardKeyStore()
        self._registry = registry or active_remote_scopes
        self._platform_name = platform_name or platform.system().lower()
        self._is_root = is_root or self._default_is_root
        self._which = which or shutil.which
        self._proxy_probe = proxy_probe or default_proxy_probe
        self._sysctl_root = Path(sysctl_root) if sysctl_root else Path("/proc/sys/net/ipv4")
        self._temp_root = Path(temp_root) if temp_root else None
        self._addon_attacher = addon_attacher

    @staticmethod
    def _default_is_root() -> bool:
        return hasattr(os, "geteuid") and os.geteuid() == 0

    @property
    def provider_id(self) -> str:
        return "wireguard"

    def _capabilities(self) -> dict[str, bool | str]:
        base: dict[str, bool | str] = {
            "supported": False,
            "wireguard": False,
            "kill_switch": True,
        }
        if self._platform_name != "linux":
            base["reason"] = (
                "WireGuard remote interception data plane requires Linux; "
                f"{self._platform_name} is not supported"
            )
            return base
        missing = [name for name in _REQUIRED_TOOLS if not self._which(name)]
        if missing:
            base["reason"] = f"missing required tools: {', '.join(missing)}"
            return base
        if not self._is_root():
            base["reason"] = "root privileges are required for WireGuard and firewall setup"
            return base
        base["supported"] = True
        base["wireguard"] = True
        return base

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
            "interface",
            "listen_port",
            "mtu",
            "proxy_port",
            "overlay_cidr",
            "server_ip",
            "peer_ip",
            "server_public_key",
            "peer_public_key",
            "peer_endpoint",
            "dns",
        ):
            if config.get(key) is not None:
                active_caps[key] = str(config[key])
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
                str(capabilities.get("reason") or "WireGuard provider is not supported"),
            )
        options = _parse_options(
            request.options, grant, default_proxy_port=_default_proxy_port()
        )
        if not self._proxy_probe(options.proxy_port):
            raise RemoteInterceptionError(
                "proxy_unavailable",
                "transparent proxy listener is not reachable on loopback",
            )
        remote_id = uuid.uuid4()
        now = _now()
        initial_config: dict[str, Any] = {
            "interface": options.interface,
            "listen_port": options.listen_port,
            "mtu": options.mtu,
            "proxy_port": options.proxy_port,
            "overlay_cidr": str(options.overlay_cidr),
            "dns": options.dns,
            "peer_endpoint": options.peer_endpoint,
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
        journal = _Journal(remote_id)
        original_error: RemoteInterceptionError | None = None
        try:
            config = await self._apply_start(
                remote_id, options, grant, journal, initial_config
            )
        except RemoteInterceptionError as exc:
            original_error = exc
        except CommandError as exc:
            original_error = RemoteInterceptionError(
                "command_failed",
                sanitize_text(f"{exc.program}: {exc.detail}"),
            )
        except Exception:
            original_error = RemoteInterceptionError(
                "provider_error", "WireGuard provider start failed"
            )
        if original_error is not None:
            failures = await self._revert_journal(remote_id, allow_router=False)
            self._registry.unregister(str(remote_id))
            status = "needs_rollback" if failures else "failed"
            async with AsyncSessionLocal() as db:
                row = await db.get(RemoteInterceptionSession, remote_id)
                if row is not None:
                    row.status = status
                    row.error_code = original_error.code
                    row.error_detail = sanitize_text(
                        original_error.args[0] if original_error.args else original_error.code
                    )[:512]
                    row.stopped_at = _now()
                    await db.commit()
            raise RemoteInterceptionError(
                original_error.code,
                sanitize_text(str(original_error.args[0] if original_error.args else original_error.code)),
            ) from None

        server_public = self._key_store.get(remote_id, "server_public") or ""
        peer_public = self._key_store.get(remote_id, "peer_public") or config.get(
            "peer_public_key", ""
        )
        active_caps = dict(capabilities)
        for key in (
            "interface",
            "listen_port",
            "mtu",
            "proxy_port",
            "overlay_cidr",
            "server_ip",
            "peer_ip",
            "server_public_key",
            "peer_public_key",
            "peer_endpoint",
            "dns",
            "uplink_interface",
        ):
            value = config.get(key)
            if value is not None:
                active_caps[key] = str(value)
        if server_public:
            active_caps["server_public_key"] = server_public
        if peer_public:
            active_caps["peer_public_key"] = peer_public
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
        remote_id: uuid.UUID,
        options: _StartOptions,
        grant: NetworkAuthorizationGrant,
        journal: _Journal,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        iface = options.interface
        preflight = self._runner.run(
            ["ip", "link", "show", "dev", iface], check=False
        )
        if preflight.returncode == 0:
            raise RemoteInterceptionError(
                "interface_in_use", f"interface {iface} already exists"
            )

        secret_step = await journal.begin(
            "wireguard_secret",
            str(remote_id),
            before_state=None,
            applied_state={"prefix": f"remote_wireguard:{remote_id}:"},
        )
        server_private, server_public = self._generate_keypair()
        self._key_store.store_pair(remote_id, "server", server_private, server_public)
        if options.peer_public_key is not None:
            peer_public = options.peer_public_key
        else:
            peer_private, peer_public = self._generate_keypair()
            self._key_store.store_pair(remote_id, "peer", peer_private, peer_public)
        await journal.finish(secret_step)

        server_ip = str(options.overlay_cidr.network_address + 1)
        peer_ip = str(options.overlay_cidr.network_address + 2)
        prefix = options.overlay_cidr.prefixlen

        temp_dir = Path(
            tempfile.mkdtemp(prefix="nyx-wg-", dir=str(self._temp_root) if self._temp_root else None)
        )
        try:
            os.chmod(temp_dir, 0o700)
        except OSError:
            pass
        interface_step = await journal.begin(
            "wireguard_interface",
            iface,
            before_state={"existed": False},
            applied_state={"temp_dir": str(temp_dir)},
        )
        try:
            self._runner.run(["ip", "link", "add", "dev", iface, "type", "wireguard"])
            key_file = temp_dir / "private.key"
            fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(server_private + "\n")
            try:
                self._runner.run(
                    [
                        "wg",
                        "set",
                        iface,
                        "private-key",
                        str(key_file),
                        "listen-port",
                        str(options.listen_port),
                        "peer",
                        peer_public,
                        "allowed-ips",
                        f"{peer_ip}/32",
                        "persistent-keepalive",
                        "25",
                    ]
                )
            finally:
                try:
                    key_file.unlink()
                except OSError:
                    pass
                shutil.rmtree(temp_dir, ignore_errors=True)
            self._runner.run(
                ["ip", "addr", "add", f"{server_ip}/{prefix}", "dev", iface]
            )
            self._runner.run(
                ["ip", "link", "set", "dev", iface, "mtu", str(options.mtu)]
            )
            self._runner.run(["ip", "link", "set", "dev", iface, "up"])
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        await journal.finish(interface_step, applied_state={"temp_dir": None})

        forward_path = self._sysctl_root / "ip_forward"
        before_forward = self._read_sysctl(forward_path)
        if before_forward != "1":
            step = await journal.begin(
                "sysctl",
                "ip_forward",
                operation="modify",
                before_state={"value": before_forward},
                applied_state={"value": "1"},
            )
            self._write_sysctl(forward_path, "1")
            await journal.finish(step, applied_state={"value": "1"})

        route_path = self._sysctl_root / "conf" / iface / "route_localnet"
        before_route = self._read_sysctl(route_path)
        if before_route != "1":
            step = await journal.begin(
                "sysctl",
                f"conf/{iface}/route_localnet",
                operation="modify",
                before_state={"value": before_route},
                applied_state={"value": "1"},
            )
            self._write_sysctl(route_path, "1")
            await journal.finish(step, applied_state={"value": "1"})

        uplink = options.uplink_interface or self._detect_uplink()
        needs_forwarding = _needs_forwarding(
            grant.ports, grant.protocols, options.dns
        )
        if needs_forwarding and not uplink:
            raise RemoteInterceptionError(
                "uplink_unavailable",
                "no uplink interface found for authorized forwarded traffic",
            )
        plan = build_firewall_plan(
            iface=iface,
            suffix=remote_id.hex[:8],
            targets=list(grant.targets),
            ports=grant.ports,
            protocols=grant.protocols,
            proxy_port=options.proxy_port,
            listen_port=options.listen_port,
            tunnel_cidr=str(options.overlay_cidr),
            uplink_iface=uplink,
            dns=options.dns,
        )
        for op in plan.ops:
            if op.resource_type == "iptables_chain":
                existing = self._runner.run(
                    ["iptables", "-w", "-t", op.table, "-L", op.chain], check=False
                )
                if existing.returncode == 0:
                    raise RemoteInterceptionError(
                        "firewall_conflict", f"firewall chain {op.chain} already exists"
                    )
            if not op.journal:
                self._runner.run(
                    ["iptables", "-w", "-t", op.table, *op.add_args]
                )
                continue
            step = await journal.begin(
                op.resource_type,
                op.resource_ref,
                operation="create",
                before_state={"existed": False},
                applied_state={
                    "table": op.table,
                    "add_args": list(op.add_args),
                    "delete_args": list(op.delete_args) if op.delete_args else None,
                },
            )
            self._runner.run(["iptables", "-w", "-t", op.table, *op.add_args])
            await journal.finish(step, applied_state={
                "table": op.table,
                "add_args": list(op.add_args),
                "delete_args": list(op.delete_args) if op.delete_args else None,
            })

        link_check = self._runner.run(
            ["ip", "link", "show", "dev", iface], check=False
        )
        if link_check.returncode != 0:
            raise RemoteInterceptionError(
                "wireguard_health_failed", "WireGuard interface is not present"
            )
        port_check = self._runner.run(
            ["wg", "show", iface, "listen-port"], check=False
        )
        if (
            port_check.returncode != 0
            or port_check.stdout.strip() != str(options.listen_port)
        ):
            raise RemoteInterceptionError(
                "wireguard_health_failed", "WireGuard listener port not confirmed"
            )

        config.update(
            {
                "overlay_cidr": str(options.overlay_cidr),
                "server_ip": server_ip,
                "peer_ip": peer_ip,
                "server_public_key": server_public,
                "peer_public_key": peer_public,
                "uplink_interface": uplink,
                "filter_chain": plan.filter_chain,
                "nat_chain": plan.nat_chain,
                "proxy_ports": list(plan.proxy_ports),
                "needs_forwarding": plan.needs_forwarding,
            }
        )
        self._registry.register(
            RemoteScope(
                remote_session_id=str(remote_id),
                session_id=grant.session_id,
                peer_ips=(peer_ip,),
                targets=tuple(parse_network_target(target) for target in grant.targets),
                ports=grant.ports,
                protocols=grant.protocols,
            )
        )
        if self._addon_attacher is not None:
            try:
                self._addon_attacher()
            except Exception as exc:
                self._registry.unregister(str(remote_id))
                raise RemoteInterceptionError(
                    "proxy_guard_failed", sanitize_text(str(exc))
                ) from None
        async with AsyncSessionLocal() as db:
            row = await db.get(RemoteInterceptionSession, remote_id)
            if row is None:
                raise RemoteInterceptionError("session_missing", "remote session row missing")
            row.status = "active"
            row.started_at = _now()
            row.provider_config = dict(config)
            await db.commit()
        return config

    def _generate_keypair(self) -> tuple[str, str]:
        private = self._runner.run(["wg", "genkey"], timeout=10).stdout.strip()
        try:
            validate_wireguard_key(private, field="private key")
        except ValueError as exc:
            raise RemoteInterceptionError("keygen_failed", str(exc)) from None
        public = self._runner.run(
            ["wg", "pubkey"], timeout=10, input_text=private + "\n"
        ).stdout.strip()
        try:
            validate_wireguard_key(public, field="public key")
        except ValueError as exc:
            raise RemoteInterceptionError("keygen_failed", str(exc)) from None
        return private, public

    def _detect_uplink(self) -> str | None:
        result = self._runner.run(["ip", "route", "show", "default"], check=False)
        if result.returncode != 0:
            return None
        for line in result.stdout.splitlines():
            fields = line.split()
            if "dev" in fields:
                index = fields.index("dev")
                if index + 1 < len(fields):
                    candidate = fields[index + 1]
                    if _IFACE_RE.match(candidate):
                        return candidate
        return None

    def _read_sysctl(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8").strip() or "0"
        except OSError:
            raise RemoteInterceptionError(
                "sysctl_unavailable", "required kernel forwarding control is unavailable"
            ) from None

    def _write_sysctl(self, path: Path, value: str) -> None:
        try:
            path.write_text(value, encoding="utf-8")
        except OSError:
            raise RemoteInterceptionError(
                "sysctl_unavailable", "could not update kernel forwarding control"
            ) from None

    async def _stop(self, request: RemoteStopRequest) -> RemoteInterceptionStatus:
        async with AsyncSessionLocal() as db:
            if request.remote_session_id is not None:
                row = await db.get(RemoteInterceptionSession, request.remote_session_id)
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
            snapshot = row.authorization_snapshot if isinstance(row.authorization_snapshot, dict) else {}
        failures = await self._revert_journal(remote_id, allow_router=True)
        self._registry.unregister(str(remote_id))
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
            warnings.append("some rollback steps failed")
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
        pending_remote = await self._has_pending_remote_steps(remote_session_id)
        self._registry.unregister(str(remote_session_id))
        return failures, pending_remote

    async def rollback_session(
        self, remote_session_id: uuid.UUID, *, allow_router: bool = True
    ) -> list[str]:
        failures = await self._revert_journal(
            remote_session_id, allow_router=allow_router
        )
        self._registry.unregister(str(remote_session_id))
        return failures

    async def _has_pending_remote_steps(self, remote_session_id: uuid.UUID) -> bool:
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
                        .where(RemoteRollbackJournal.remote_session_id == remote_session_id)
                        .order_by(RemoteRollbackJournal.step_order.desc())
                    )
                )
                .scalars()
                .all()
            )
        failures: list[str] = []
        for row in rows:
            if row.status not in ("pending", "applied"):
                continue
            if row.resource_type.startswith("router_") and not allow_router:
                continue
            try:
                self._revert_step(row)
            except Exception as exc:
                detail = sanitize_text(str(exc)) or type(exc).__name__
                failures.append(f"{row.resource_type}: {detail}")
                async with AsyncSessionLocal() as db:
                    stored = await db.get(RemoteRollbackJournal, row.id)
                    if stored is not None:
                        stored.status = "failed"
                        stored.error = detail[:512]
                        await db.commit()
                continue
            async with AsyncSessionLocal() as db:
                stored = await db.get(RemoteRollbackJournal, row.id)
                if stored is not None:
                    stored.status = "reverted"
                    stored.error = None
                    await db.commit()
        return failures

    def _revert_step(self, step: RemoteRollbackJournal) -> None:
        applied = step.applied_state if isinstance(step.applied_state, dict) else {}
        if step.resource_type == "wireguard_secret":
            self._key_store.revoke(step.remote_session_id)
            return
        if step.resource_type == "wireguard_interface":
            iface = step.resource_ref or ""
            if not iface:
                raise ValueError("journal entry is missing the interface name")
            result = self._runner.run(
                ["ip", "link", "del", "dev", iface], check=False
            )
            if result.returncode != 0 and not _absent_error(result.stderr):
                raise RuntimeError(
                    sanitize_text(result.stderr) or "interface delete failed"
                )
            temp_dir = applied.get("temp_dir")
            if isinstance(temp_dir, str) and temp_dir and Path(temp_dir).name.startswith("nyx-wg-"):
                shutil.rmtree(temp_dir, ignore_errors=True)
            return
        if step.resource_type == "iptables_chain":
            table = applied.get("table")
            chain = applied.get("chain")
            if not chain and step.resource_ref and ":" in step.resource_ref:
                ref_table, chain = step.resource_ref.split(":", 1)
                table = table or ref_table
            if not table or not chain:
                raise ValueError("journal entry is missing the firewall chain")
            for args in (("-F", chain), ("-X", chain)):
                result = self._runner.run(
                    ["iptables", "-w", "-t", table, *args], check=False
                )
                if result.returncode != 0 and not _absent_error(result.stderr):
                    raise RuntimeError(
                        sanitize_text(result.stderr) or "firewall chain cleanup failed"
                    )
            return
        if step.resource_type in ("iptables_jump", "iptables_rule"):
            table = applied.get("table")
            delete_args = applied.get("delete_args")
            if not table or not isinstance(delete_args, list):
                raise ValueError("journal entry is missing the firewall rule")
            result = self._runner.run(
                ["iptables", "-w", "-t", str(table), *[str(a) for a in delete_args]],
                check=False,
            )
            if result.returncode != 0 and not _absent_error(result.stderr):
                raise RuntimeError(
                    sanitize_text(result.stderr) or "firewall rule cleanup failed"
                )
            return
        if step.resource_type == "sysctl":
            ref = step.resource_ref or ""
            if not ref or ".." in ref.split("/"):
                raise ValueError("journal entry has an invalid sysctl reference")
            before = step.before_state if isinstance(step.before_state, dict) else {}
            value = str(before.get("value", "0"))
            path = self._sysctl_root / ref
            if path.exists():
                try:
                    path.write_text(value, encoding="utf-8")
                except OSError as exc:
                    raise RuntimeError("sysctl restore failed") from exc
            return
        raise ValueError(f"unsupported journal resource type: {step.resource_type}")

    async def build_peer_config(self, remote_session_id: uuid.UUID) -> str:
        async with AsyncSessionLocal() as db:
            row = await db.get(RemoteInterceptionSession, remote_session_id)
        if row is None or row.provider_id != self.provider_id:
            raise RemoteInterceptionError("session_not_found", "remote session not found")
        config = row.provider_config if isinstance(row.provider_config, dict) else {}
        snapshot = row.authorization_snapshot if isinstance(row.authorization_snapshot, dict) else {}
        targets = snapshot.get("targets") or []
        if not config.get("interface") or not targets:
            raise RemoteInterceptionError("session_not_active", "session has no active configuration")
        peer_private = self._key_store.get(remote_session_id, "peer_private")
        if not peer_private:
            raise RemoteInterceptionError(
                "peer_private_unavailable",
                "peer private key is not stored for this session",
            )
        server_public = self._key_store.get(remote_session_id, "server_public") or config.get(
            "server_public_key"
        )
        if not server_public:
            raise RemoteInterceptionError(
                "session_not_active", "server public key is not available"
            )
        lines = [
            "[Interface]",
            f"PrivateKey = {peer_private}",
            f"Address = {config.get('peer_ip')}/32",
            f"MTU = {config.get('mtu', DEFAULT_MTU)}",
        ]
        if config.get("dns"):
            lines.append(f"DNS = {config['dns']}")
        lines += [
            "",
            "[Peer]",
            f"PublicKey = {server_public}",
            f"AllowedIPs = {', '.join(targets)}",
            "PersistentKeepalive = 25",
        ]
        if config.get("peer_endpoint"):
            lines.insert(
                lines.index("AllowedIPs = " + ", ".join(targets)),
                f"Endpoint = {config['peer_endpoint']}:{config.get('listen_port', DEFAULT_LISTEN_PORT)}",
            )
        return "\n".join(lines) + "\n"
