"""Proxy addon that enforces active remote interception scopes in depth."""
from __future__ import annotations

import ipaddress
import logging

from mitmproxy import http

from core.audit import log_audit
from core.remote_interception.registry import (
    RemoteScopeRegistry,
    active_remote_scopes,
)

logger = logging.getLogger(__name__)


class RemoteScopeAddon:
    def __init__(self, registry: RemoteScopeRegistry | None = None):
        self.registry = registry or active_remote_scopes

    def _peer_ip(self, flow) -> str | None:
        conn = getattr(flow, "client_conn", None)
        peername = getattr(conn, "peername", None)
        if not peername:
            return None
        try:
            return str(ipaddress.ip_address(str(peername[0])))
        except (ValueError, IndexError, TypeError):
            return None

    def _destination(self, flow) -> tuple[str | None, int | None]:
        server_conn = getattr(flow, "server_conn", None)
        address = getattr(server_conn, "address", None)
        if address and len(address) >= 2:
            try:
                ip = str(ipaddress.ip_address(str(address[0])))
            except ValueError:
                ip = None
            if ip:
                return ip, int(address[1])
        request = getattr(flow, "request", None)
        host = getattr(request, "host", None) if request is not None else None
        port = getattr(request, "port", None) if request is not None else None
        if host:
            try:
                return str(ipaddress.ip_address(str(host))), int(port)
            except (ValueError, TypeError):
                return None, port
        return None, port

    def request(self, flow) -> None:
        peer_ip = self._peer_ip(flow)
        if not peer_ip or not self.registry.match_peer(peer_ip):
            return
        dst_ip, dst_port = self._destination(flow)
        if dst_ip is None or dst_port is None:
            allowed, reason, remote_id = False, "invalid_destination", None
        else:
            allowed, reason, remote_id = self.registry.check(
                peer_ip, dst_ip, dst_port, "tcp"
            )
        if allowed:
            return
        target = f"{dst_ip or 'unknown'}:{dst_port if dst_port is not None else 'unknown'}"
        log_audit(
            action="remote_interception.proxy_denied",
            target=target,
            result="denied",
            detail=reason or "out_of_scope",
        )
        logger.warning(
            "Remote proxy guard denied %s (%s) for session %s",
            target,
            reason,
            remote_id,
        )
        flow.response = http.Response.make(
            403,
            b"Blocked by Nyx remote network scope",
            {"Content-Type": "text/plain"},
        )


def attach_remote_scope_guard(engine) -> None:
    if engine is None:
        return
    existing = getattr(engine, "_addons", [])
    if any(isinstance(addon, RemoteScopeAddon) for addon in existing):
        return
    engine.register_addon(RemoteScopeAddon())
