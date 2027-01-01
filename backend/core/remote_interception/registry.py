"""In-process registry of active remote interception scopes for the proxy guard."""
from __future__ import annotations

import ipaddress
import threading
from dataclasses import dataclass


@dataclass(frozen=True)
class RemoteScope:
    remote_session_id: str
    session_id: str
    peer_ips: tuple[str, ...]
    targets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    ports: tuple[int, ...] | None
    protocols: tuple[str, ...] | None

    def allows(self, dst_ip: str, dst_port: int, protocol: str = "tcp") -> tuple[bool, str | None]:
        try:
            address = ipaddress.ip_address(str(dst_ip))
        except ValueError:
            return False, "invalid_destination"
        if not any(
            address.version == target.version and address in target
            for target in self.targets
        ):
            return False, "out_of_scope"
        if self.ports is not None and dst_port not in self.ports:
            return False, "port_not_authorized"
        if self.protocols is not None and protocol.lower() not in self.protocols:
            return False, "protocol_not_authorized"
        return True, None


class RemoteScopeRegistry:
    def __init__(self):
        self._lock = threading.RLock()
        self._scopes: dict[str, RemoteScope] = {}

    def register(self, scope: RemoteScope) -> None:
        if not scope.peer_ips:
            raise ValueError("remote scope requires at least one peer address")
        for peer in scope.peer_ips:
            ipaddress.ip_address(peer)
        if not scope.targets:
            raise ValueError("remote scope requires at least one target network")
        with self._lock:
            self._scopes[scope.remote_session_id] = scope

    def unregister(self, remote_session_id: str) -> bool:
        with self._lock:
            return self._scopes.pop(str(remote_session_id), None) is not None

    def clear(self) -> None:
        with self._lock:
            self._scopes.clear()

    def snapshot(self) -> list[RemoteScope]:
        with self._lock:
            return list(self._scopes.values())

    def _for_peer(self, peer_ip: str) -> list[RemoteScope]:
        try:
            peer = ipaddress.ip_address(str(peer_ip))
        except ValueError:
            return []
        with self._lock:
            return [
                scope
                for scope in self._scopes.values()
                if any(
                    ipaddress.ip_address(item) == peer for item in scope.peer_ips
                )
            ]

    def match_peer(self, peer_ip: str) -> list[RemoteScope]:
        return self._for_peer(peer_ip)

    def check(
        self,
        peer_ip: str,
        dst_ip: str,
        dst_port: int,
        protocol: str = "tcp",
    ) -> tuple[bool, str | None, str | None]:
        scopes = self._for_peer(peer_ip)
        if not scopes:
            return True, None, None
        last_reason = "out_of_scope"
        for scope in scopes:
            allowed, reason = scope.allows(dst_ip, dst_port, protocol)
            if allowed:
                return True, None, scope.remote_session_id
            last_reason = reason
        return False, last_reason, scopes[0].remote_session_id


active_remote_scopes = RemoteScopeRegistry()
