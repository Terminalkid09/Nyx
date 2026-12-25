"""G1 WireGuard provider unit, journal, recovery, scope guard and loopback tests."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import threading
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import and_, delete, or_, select

from core.config import settings
from core.remote_interception import (
    RemoteInterceptionError,
    RemoteScope,
    RemoteScopeRegistry,
    RemoteSessionState,
    RemoteStartRequest,
    RemoteStopRequest,
    WireGuardInterceptionProvider,
    WireGuardKeyStore,
    active_remote_scopes,
)
from core.remote_interception.keys import validate_wireguard_key
from core.remote_interception.recovery import (
    confirm_remote_rollback,
    recover_interrupted_sessions,
)
from core.remote_interception.runner import CommandError, CommandResult, sanitize_text
from core.roe import sign_network_policy
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    NetworkRoEProfile,
    NetworkScopeRule,
    RemoteInterceptionSession,
    RemoteRollbackJournal,
    Session,
)


class FakeRunner:
    def __init__(self):
        self.calls: list[tuple[list[str], str | None]] = []
        self.links: set[str] = set()
        self.addresses: dict[str, list[str]] = {}
        self.wg: dict[str, dict] = {}
        self.chains: dict[tuple[str, str], list[tuple[str, ...]]] = {}
        self.hooks: dict[tuple[str, str], list[tuple[str, ...]]] = {}
        self.generated = 0
        self.private_to_public: dict[str, str] = {}
        self.fail_when = None
        self.key_file_modes: list[int] = []
        self.key_file_contents: list[str] = []
        self.default_uplink = "eth0"

    def _keypair(self) -> tuple[str, str]:
        self.generated += 1
        private = base64.b64encode(
            hashlib.sha256(f"wg-private-{self.generated}".encode()).digest()
        ).decode()
        public = base64.b64encode(
            hashlib.sha256(f"wg-public-{self.generated}".encode()).digest()
        ).decode()
        self.private_to_public[private] = public
        return private, public

    def _table_args(self, argv: list[str]):
        table = "filter"
        rest = argv[1:]
        if rest and rest[0] == "-w":
            rest = rest[1:]
        if len(rest) >= 2 and rest[0] == "-t":
            table = rest[1]
            rest = rest[2:]
        return table, rest

    def _run_iptables(self, argv: list[str]) -> CommandResult:
        table, rest = self._table_args(argv)
        if not rest:
            return CommandResult(1, "", "missing command")
        action = rest[0]
        args = tuple(rest[1:])
        if action in ("-N", "-L", "-F", "-X"):
            chain = rest[1] if len(rest) > 1 else ""
            key = (table, chain)
            if action == "-N":
                if key in self.chains:
                    return CommandResult(1, "", "iptables: Chain already exists.")
                self.chains[key] = []
                return CommandResult(0)
            if action == "-L":
                if key in self.chains or chain in (
                    "INPUT",
                    "FORWARD",
                    "PREROUTING",
                    "POSTROUTING",
                ):
                    return CommandResult(0)
                return CommandResult(
                    1, "", "iptables: No chain/target/match by that name."
                )
            if action == "-F":
                if key not in self.chains:
                    return CommandResult(
                        1, "", "iptables: No chain/target/match by that name."
                    )
                self.chains[key] = []
                return CommandResult(0)
            if action == "-X":
                if key not in self.chains:
                    return CommandResult(
                        1, "", "iptables: No chain/target/match by that name."
                    )
                referenced = any(
                    rule and rule[-1] == chain
                    for (hook_table, hook_chain), rules in self.hooks.items()
                    if hook_table == table
                    and hook_chain in ("FORWARD", "PREROUTING", "POSTROUTING")
                    for rule in rules
                )
                if referenced:
                    return CommandResult(1, "", "iptables: Device or resource busy.")
                del self.chains[key]
                return CommandResult(0)
        if action == "-A":
            chain = rest[1]
            key = (table, chain)
            if key not in self.chains:
                return CommandResult(
                    1, "", "iptables: No chain/target/match by that name."
                )
            self.chains[key].append(args[1:])
            return CommandResult(0)
        if action == "-I":
            chain = rest[1]
            rules = rest[2:]
            if rules and rules[0].isdigit():
                rules = rules[1:]
            rule = tuple(rules)
            if (table, chain) in self.chains:
                self.chains[(table, chain)].insert(0, rule)
            else:
                self.hooks.setdefault((table, chain), []).insert(0, rule)
            return CommandResult(0)
        if action == "-D":
            chain = rest[1]
            rule = tuple(rest[2:])
            key = (table, chain)
            if key in self.chains:
                if rule in self.chains[key]:
                    self.chains[key].remove(rule)
                    return CommandResult(0)
            else:
                hook_rules = self.hooks.get(key, [])
                if rule in hook_rules:
                    hook_rules.remove(rule)
                    return CommandResult(0)
            return CommandResult(
                1,
                "",
                "iptables: Bad rule (does a matching rule exist in that chain?).",
            )
        return CommandResult(1, "", "iptables: unsupported fake action")

    def run(
        self,
        argv,
        *,
        timeout: float = 15.0,
        check: bool = True,
        input_text: str | None = None,
    ) -> CommandResult:
        args = [str(part) for part in argv]
        self.calls.append((args, input_text))
        if self.fail_when is not None and self.fail_when(args):
            raise CommandError(args[0], 1, "simulated failure extra_token=topsecret")
        program = args[0]
        if program == "wg":
            command = args[1] if len(args) > 1 else ""
            if command == "genkey":
                secret, _public = self._keypair()
                return CommandResult(0, secret + "\n")
            if command == "pubkey":
                if input_text and input_text.strip() in self.private_to_public:
                    return CommandResult(0, self.private_to_public[input_text.strip()] + "\n")
                return CommandResult(1, "", "wg: invalid key")
            if command == "set":
                iface = args[2]
                options = args[3:]
                private_key = None
                if "private-key" in options:
                    path = options[options.index("private-key") + 1]
                    with open(path, encoding="utf-8") as handle:
                        private_key = handle.read().strip()
                    import os

                    self.key_file_modes.append(os.stat(path).st_mode & 0o777)
                    self.key_file_contents.append(private_key)
                peer_public = None
                if "peer" in options:
                    peer_public = options[options.index("peer") + 1]
                allowed_ips = None
                if "allowed-ips" in options:
                    allowed_ips = options[options.index("allowed-ips") + 1]
                listen_port = None
                if "listen-port" in options:
                    listen_port = int(options[options.index("listen-port") + 1])
                self.wg[iface] = {
                    "private_key": private_key,
                    "peer_public": peer_public,
                    "allowed_ips": allowed_ips,
                    "listen_port": listen_port,
                }
                return CommandResult(0)
            if command == "show":
                iface = args[2]
                if iface not in self.wg:
                    return CommandResult(1, "", "Unable to access interface")
                if "listen-port" in args:
                    return CommandResult(0, f"{self.wg[iface]['listen_port']}\n")
                return CommandResult(0, self.wg[iface]["allowed_ips"] + "\n")
            return CommandResult(1, "", "unsupported wg command")
        if program == "ip":
            if args[1:4] == ["link", "show", "dev"]:
                iface = args[4]
                if iface in self.links:
                    return CommandResult(0, f"{iface}: <UP>")
                return CommandResult(1, "", f'Device "{iface}" does not exist.')
            if args[1:4] == ["link", "add", "dev"]:
                iface = args[4]
                self.links.add(iface)
                return CommandResult(0)
            if args[1:4] == ["link", "del", "dev"]:
                iface = args[4]
                if iface in self.links:
                    self.links.remove(iface)
                    self.wg.pop(iface, None)
                    return CommandResult(0)
                return CommandResult(1, "", f'Cannot find device "{iface}"')
            if args[1:4] == ["addr", "add", args[3] if len(args) > 3 else ""]:
                address = args[3]
                dev_index = args.index("dev")
                iface = args[dev_index + 1]
                if iface not in self.links:
                    return CommandResult(1, "", "Cannot assign requested address")
                self.addresses.setdefault(iface, []).append(address)
                return CommandResult(0)
            if args[1:4] == ["link", "set", "dev"]:
                iface = args[4]
                if iface not in self.links:
                    return CommandResult(1, "", f'Cannot find device "{iface}"')
                return CommandResult(0)
            if args[1:4] == ["route", "show", "default"]:
                return CommandResult(
                    0, f"default via 10.0.0.1 dev {self.default_uplink}\n"
                )
            return CommandResult(1, "", "unsupported ip command")
        if program == "iptables":
            return self._run_iptables(args)
        return CommandResult(127, "", "not found")


def _policy_fields(**overrides) -> dict:
    fields = {
        "name": "wg-engagement",
        "targets": ["198.51.100.0/24"],
        "exclusions": ["203.0.113.128/25"],
        "ports": [],
        "protocols": [],
        "window_start": None,
        "window_end": None,
        "max_peers": 4,
        "max_sessions": 4,
    }
    fields.update(overrides)
    return fields


async def _create_auth(
    *,
    target: str = "198.51.100.0/24",
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    profile_overrides: dict | None = None,
):
    session_id = uuid.uuid4()
    profile_id = uuid.uuid4()
    fields = _policy_fields(**(profile_overrides or {}))
    signature = sign_network_policy(settings.secret_key, **fields)
    async with AsyncSessionLocal() as db:
        db.add(Session(id=session_id, name=f"wg-{session_id}"))
        await db.flush()
        db.add(
            NetworkScopeRule(
                id=uuid.uuid4(),
                session_id=session_id,
                enabled=True,
                name="wg-scope",
                rule_type="include",
                cidr=target,
                ports=ports or [],
                protocols=protocols or [],
                order=0,
            )
        )
        db.add(
            NetworkRoEProfile(
                id=profile_id,
                signature=signature,
                active=True,
                **fields,
            )
        )
        await db.commit()
    return session_id, profile_id


async def _cleanup_auth(session_id, profile_id) -> None:
    async with AsyncSessionLocal() as db:
        remote_ids = select(RemoteInterceptionSession.id).where(
            or_(
                RemoteInterceptionSession.session_id == session_id,
                RemoteInterceptionSession.roe_profile_id == profile_id,
            )
        )
        await db.execute(
            delete(RemoteRollbackJournal).where(
                RemoteRollbackJournal.remote_session_id.in_(remote_ids)
            )
        )
        await db.execute(
            delete(RemoteInterceptionSession).where(
                or_(
                    RemoteInterceptionSession.session_id == session_id,
                    RemoteInterceptionSession.roe_profile_id == profile_id,
                )
            )
        )
        await db.execute(
            delete(NetworkScopeRule).where(NetworkScopeRule.session_id == session_id)
        )
        await db.execute(
            delete(NetworkRoEProfile).where(NetworkRoEProfile.id == profile_id)
        )
        await db.execute(delete(Session).where(Session.id == session_id))
        await db.commit()


def _make_provider(
    tmp_path,
    runner: FakeRunner,
    *,
    platform_name: str = "linux",
    is_root: bool = True,
    which=lambda name: f"/usr/sbin/{name}",
    proxy_probe=None,
    registry: RemoteScopeRegistry | None = None,
    key_store: WireGuardKeyStore | None = None,
):
    sysctl_root = tmp_path / "sysctl"
    (sysctl_root / "conf" / "wg0").mkdir(parents=True, exist_ok=True)
    (sysctl_root / "conf" / "nyxwg0").mkdir(parents=True, exist_ok=True)
    (sysctl_root / "ip_forward").write_text("0")
    (sysctl_root / "conf" / "wg0" / "route_localnet").write_text("0")
    (sysctl_root / "conf" / "nyxwg0" / "route_localnet").write_text("0")
    return WireGuardInterceptionProvider(
        runner=runner,
        key_store=key_store or WireGuardKeyStore(secret_file=tmp_path / "nyx.secret"),
        registry=registry or RemoteScopeRegistry(),
        platform_name=platform_name,
        is_root=lambda: is_root,
        which=which,
        proxy_probe=proxy_probe or (lambda port: True),
        sysctl_root=sysctl_root,
        key_dir=tmp_path / "keys",
    )


def _default_options(**overrides) -> dict:
    options = {
        "interface": "wg0",
        "listen_port": 51820,
        "mtu": 1420,
        "transparent_proxy_port": 18082,
        "peer_endpoint": "203.0.113.5",
    }
    options.update(overrides)
    return options


def _all_calls(runner: FakeRunner) -> list[list[str]]:
    return [call[0] for call in runner.calls]


async def _rows_for_session(session_id):
    async with AsyncSessionLocal() as db:
        remote_rows = list(
            (
                await db.execute(
                    select(RemoteInterceptionSession).where(
                        RemoteInterceptionSession.session_id == session_id
                    )
                )
            )
            .scalars()
            .all()
        )
        remote_ids = [row.id for row in remote_rows]
        journal = list(
            (
                await db.execute(
                    select(RemoteRollbackJournal)
                    .where(RemoteRollbackJournal.remote_session_id.in_(remote_ids))
                    .order_by(RemoteRollbackJournal.step_order)
                )
            )
            .scalars()
            .all()
        ) if remote_ids else []
    return remote_rows, journal


class TestWireGuardProviderStart:
    async def test_start_provisions_wireguard_and_journal_without_secrets(self, tmp_path):
        runner = FakeRunner()
        registry = RemoteScopeRegistry()
        key_store = WireGuardKeyStore(secret_file=tmp_path / "nyx.secret")
        provider = _make_provider(
            tmp_path, runner, registry=registry, key_store=key_store
        )
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            status = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_default_options(),
                )
            )
            assert status.state == RemoteSessionState.ACTIVE
            assert status.active is True
            assert status.targets == ["198.51.100.10/32"]
            assert status.rollback_pending is False
            assert status.capabilities["kill_switch"] is True
            assert status.capabilities["interface"] == "wg0"
            assert status.capabilities["peer_ip"] == "10.200.64.2"
            assert status.capabilities["server_ip"] == "10.200.64.1"
            server_public = status.capabilities["server_public_key"]
            peer_public = status.capabilities["peer_public_key"]
            assert isinstance(server_public, str) and len(server_public) == 44
            assert isinstance(peer_public, str) and len(peer_public) == 44

            calls = _all_calls(runner)
            wg_set = next(call for call in calls if call[:3] == ["wg", "set", "wg0"])
            assert wg_set[wg_set.index("allowed-ips") + 1] == "10.200.64.2/32"
            assert wg_set[wg_set.index("peer") + 1] == peer_public
            assert wg_set[wg_set.index("listen-port") + 1] == "51820"
            assert all("0.0.0.0/0" not in " ".join(call) for call in calls)
            if __import__("os").name != "nt":
                assert runner.key_file_modes == [0o600]
            assert runner.key_file_contents[0] == key_store.get(
                status.remote_session_id, "server_private"
            )
            assert list((tmp_path / "keys").iterdir()) == []
            assert runner.links == {"wg0"}
            assert runner.wg["wg0"]["allowed_ips"] == "10.200.64.2/32"

            filter_chain = next(key[1] for key in runner.chains if key[0] == "filter")
            filter_rules = runner.chains[("filter", filter_chain)]
            nat_chain = next(key[1] for key in runner.chains if key[0] == "nat")
            nat_rules = runner.chains[("nat", nat_chain)]
            assert any("DROP" in rule for rule in filter_rules)
            assert filter_rules[-1][-1] == "DROP"
            assert any(
                "198.51.100.10/32" in rule
                and "multiport" in rule
                and "80,443" in rule
                and rule[-1] == "ACCEPT"
                for rule in filter_rules
            )
            assert any(
                "198.51.100.10/32" in rule
                and rule[-1] == "127.0.0.1:18082"
                and "--dport" in rule
                and "80" in rule
                for rule in nat_rules
            )
            assert any(
                "198.51.100.10/32" in rule
                and rule[-1] == "127.0.0.1:18082"
                and "443" in rule
                for rule in nat_rules
            )
            assert not any("MASQUERADE" in " ".join(call) for call in calls)
            assert any(
                call[:4] == ["iptables", "-w", "-t", "filter"]
                and "-I" in call
                and "FORWARD" in call
                and "wg0" in call
                for call in calls
            )
            assert any(
                "51820" in call and "ACCEPT" in call and "udp" in call
                for call in calls
            )
            assert any(
                "18082" in call and "ACCEPT" in call and "INPUT" in call
                for call in calls
            )
            assert (tmp_path / "sysctl" / "ip_forward").read_text() == "1"
            assert (
                tmp_path / "sysctl" / "conf" / "wg0" / "route_localnet"
            ).read_text() == "1"

            remote_rows, journal = await _rows_for_session(session_id)
            assert len(remote_rows) == 1
            row = remote_rows[0]
            assert row.status == "active"
            assert row.id == status.remote_session_id
            types = {step.resource_type for step in journal}
            assert types >= {
                "wireguard_secret",
                "wireguard_interface",
                "sysctl",
                "iptables_chain",
                "iptables_jump",
                "iptables_rule",
            }
            assert all(step.status == "applied" for step in journal)
            private_server = key_store.get(row.id, "server_private")
            private_peer = key_store.get(row.id, "peer_private")
            assert private_server and private_peer
            serialized = json.dumps(
                [
                    row.authorization_snapshot,
                    row.provider_config,
                    [step.before_state for step in journal],
                    [step.applied_state for step in journal],
                    [step.resource_ref for step in journal],
                ],
                default=str,
            )
            assert private_server not in serialized
            assert private_peer not in serialized
            assert "server_private" not in serialized
            assert "peer_private" not in serialized
            status_dump = json.dumps(status.model_dump(mode="json"), default=str)
            assert private_server not in status_dump
            assert private_peer not in status_dump

            peer_config = await provider.build_peer_config(row.id)
            assert f"PrivateKey = {private_peer}" in peer_config
            assert f"PublicKey = {server_public}" in peer_config
            assert "AllowedIPs = 198.51.100.10/32" in peer_config
            assert "Endpoint = 203.0.113.5:51820" in peer_config
            assert private_server not in peer_config
            assert registry.check("10.200.64.2", "198.51.100.10", 80)[0] is True
            assert registry.check("10.200.64.2", "198.51.100.10", 8080)[0] is False
            assert registry.check("10.200.64.2", "203.0.113.10", 80)[0] is False

            live_status = await provider.status(session_id)
            assert live_status.state == RemoteSessionState.ACTIVE
            assert live_status.active is True
            assert live_status.rollback_pending is False
        finally:
            await provider.stop(
                RemoteStopRequest(session_id=session_id, reason="test cleanup")
            )
            registry.clear()
            await _cleanup_auth(session_id, profile_id)

    async def test_dns_forwarding_and_port_restrictions(self, tmp_path):
        runner = FakeRunner()
        provider = _make_provider(tmp_path, runner)
        session_id, profile_id = await _create_auth(
            ports=[53, 80, 443], protocols=["tcp", "udp"]
        )
        try:
            status = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.0/24"],
                    options=_default_options(dns="198.51.100.53"),
                )
            )
            assert status.state == RemoteSessionState.ACTIVE
            calls = _all_calls(runner)
            assert any(
                "MASQUERADE" in call and "eth0" in call and "10.200.64.0/24" in call
                for call in calls
            )
            filter_chain = next(key[1] for key in runner.chains if key[0] == "filter")
            rules = runner.chains[("filter", filter_chain)]
            assert any(
                "198.51.100.53" in rule and "53" in rule and "udp" in rule
                for rule in rules
            )
            assert any(
                "198.51.100.53" in rule and "53" in rule and "tcp" in rule
                for rule in rules
            )
            config = await provider.build_peer_config(status.remote_session_id)
            assert "DNS = 198.51.100.53" in config
            assert "AllowedIPs = 198.51.100.0/24" in config
        finally:
            await provider.stop(
                RemoteStopRequest(session_id=session_id, reason="test cleanup")
            )
            await _cleanup_auth(session_id, profile_id)

        runner2 = FakeRunner()
        provider2 = _make_provider(tmp_path / "second", runner2, proxy_probe=lambda p: True)
        session_id, profile_id = await _create_auth(
            ports=[443], protocols=["tcp"]
        )
        try:
            status = await provider2.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_default_options(),
                )
            )
            assert status.state == RemoteSessionState.ACTIVE
            nat_chain = next(key[1] for key in runner2.chains if key[0] == "nat")
            nat_rules = runner2.chains[("nat", nat_chain)]
            assert any("443" in rule for rule in nat_rules)
            assert not any("--dport 80" in " ".join(rule) for rule in nat_rules)
        finally:
            await provider2.stop(
                RemoteStopRequest(session_id=session_id, reason="test cleanup")
            )
            await _cleanup_auth(session_id, profile_id)

    async def test_options_validation_fails_closed_before_running_commands(self, tmp_path):
        runner = FakeRunner()
        provider = _make_provider(tmp_path, runner)
        session_id, profile_id = await _create_auth(
            ports=[443], protocols=["tcp"]
        )
        try:
            bad_options = [
                ({"kill_switch": False}, "kill_switch_required"),
                ({"kill_switch": True}, "kill_switch_required"),
                ({"unexpected": "x"}, "invalid_options"),
                ({"interface": "bad iface"}, "invalid_options"),
                ({"listen_port": 80}, "invalid_options"),
                ({"mtu": 9000}, "invalid_options"),
                ({"peer_public_key": "short"}, "invalid_options"),
                (
                    {
                        "peer_public_key": base64.b64encode(b"x" * 32).decode(),
                        "generate_peer_keypair": True,
                    },
                    "invalid_options",
                ),
                ({"generate_peer_keypair": False}, "peer_key_required"),
                ({"dns": "203.0.113.5"}, "dns_not_authorized"),
                ({"dns": "198.51.100.53"}, "dns_not_authorized"),
                ({"overlay_cidr": "198.51.100.0/24"}, "invalid_options"),
                ({"overlay_cidr": "8.8.8.0/24"}, "invalid_options"),
                ({"overlay_cidr": "0.0.0.0/0"}, "invalid_options"),
                ({"peer_endpoint": "host name"}, "invalid_options"),
            ]
            for options, code in bad_options:
                with pytest.raises(RemoteInterceptionError) as exc:
                    await provider.start(
                        RemoteStartRequest(
                            session_id=session_id,
                            roe_profile_id=profile_id,
                            targets=["198.51.100.10/32"],
                            options=options,
                        )
                    )
                assert exc.value.code == code, (options, exc.value.code)
            assert runner.calls == []
            rows, _journal = await _rows_for_session(session_id)
            assert rows == []
        finally:
            await _cleanup_auth(session_id, profile_id)

        v6_session, v6_profile = await _create_auth(
            target="2001:db8::/64",
            profile_overrides={"targets": ["2001:db8::/64"]},
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=v6_session,
                        roe_profile_id=v6_profile,
                        targets=["2001:db8::10/128"],
                        options=_default_options(),
                    )
                )
            assert exc.value.code == "ipv6_unsupported"
            assert runner.calls == []
        finally:
            await _cleanup_auth(v6_session, v6_profile)

    async def test_unsupported_capabilities_and_proxy_down(self, tmp_path):
        session_id, profile_id = await _create_auth()
        try:
            for kwargs in (
                {"platform_name": "windows"},
                {"which": lambda name: None if name == "wg" else f"/usr/sbin/{name}"},
                {"is_root": False},
            ):
                runner = FakeRunner()
                provider = _make_provider(tmp_path, runner, **kwargs)
                with pytest.raises(RemoteInterceptionError) as exc:
                    await provider.start(
                        RemoteStartRequest(
                            session_id=session_id,
                            roe_profile_id=profile_id,
                            targets=["198.51.100.10/32"],
                            options=_default_options(),
                        )
                    )
                assert exc.value.code == "capability_unsupported"
                status = await provider.status(session_id)
                assert status.capabilities["supported"] is False
                assert status.capabilities["kill_switch"] is True
                assert runner.calls == []

            runner = FakeRunner()
            provider = _make_provider(
                tmp_path, runner, proxy_probe=lambda port: False
            )
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        options=_default_options(),
                    )
                )
            assert exc.value.code == "proxy_unavailable"
            assert runner.calls == []
            rows, _journal = await _rows_for_session(session_id)
            assert rows == []
        finally:
            await _cleanup_auth(session_id, profile_id)

    async def test_start_failure_rolls_back_and_revokes_keys(self, tmp_path):
        runner = FakeRunner()
        runner.fail_when = lambda args: args[:5] == [
            "ip", "link", "add", "dev", "wg0"
        ]
        key_store = WireGuardKeyStore(secret_file=tmp_path / "nyx.secret")
        registry = RemoteScopeRegistry()
        provider = _make_provider(
            tmp_path, runner, registry=registry, key_store=key_store
        )
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        options=_default_options(),
                    )
                )
            assert exc.value.code == "command_failed"
            assert "topsecret" not in str(exc.value)
            rows, journal = await _rows_for_session(session_id)
            assert len(rows) == 1
            assert rows[0].status == "failed"
            assert rows[0].error_detail and "topsecret" not in rows[0].error_detail
            assert key_store.get(rows[0].id, "server_private") is None
            assert key_store.get(rows[0].id, "peer_private") is None
            assert all(step.status == "reverted" for step in journal)
            assert registry.snapshot() == []
        finally:
            await _cleanup_auth(session_id, profile_id)

        runner = FakeRunner()
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        provider = _make_provider(tmp_path / "fail2", runner)
        original_fail_when = runner.fail_when

        def _fail_input(args):
            return "-I" in args and "INPUT" in args and "18082" in args

        runner.fail_when = _fail_input
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        options=_default_options(),
                    )
                )
            assert exc.value.code == "command_failed"
            assert runner.links == set()
            assert runner.chains == {}
            assert not any(runner.hooks.values())
            assert (tmp_path / "fail2" / "sysctl" / "ip_forward").read_text() == "0"
            assert (
                tmp_path / "fail2" / "sysctl" / "conf" / "wg0" / "route_localnet"
            ).read_text() == "0"
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "failed"
            assert all(step.status == "reverted" for step in journal)
            ops = [call[0] for call in runner.calls]
            delete_positions = [
                index
                for index, call in enumerate(ops)
                if call[:4] == ["iptables", "-w", "-t", "nat"] and "-D" in call
            ]
            interface_delete = next(
                index
                for index, call in enumerate(ops)
                if call[:5] == ["ip", "link", "del", "dev", "wg0"]
            )
            assert delete_positions and max(delete_positions) < interface_delete
        finally:
            runner.fail_when = original_fail_when
            await _cleanup_auth(session_id, profile_id)

    async def test_rollback_failure_is_reported_as_needs_rollback(self, tmp_path):
        runner = FakeRunner()
        provider = _make_provider(tmp_path, runner)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            class FailingDeleteRunner(FakeRunner):
                def run(self, argv, *, timeout=15.0, check=True, input_text=None):
                    args = [str(part) for part in argv]
                    if args[:4] == ["iptables", "-w", "-t", "filter"] and "-D" in args:
                        self.calls.append((args, input_text))
                        raise CommandError("iptables", 1, "kernel firewall busy")
                    return super().run(
                        argv, timeout=timeout, check=check, input_text=input_text
                    )

            bad_runner = FailingDeleteRunner()
            bad_runner.fail_when = lambda args: "-I" in args and "INPUT" in args and "18082" in args
            provider = _make_provider(tmp_path / "rb", bad_runner)
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        options=_default_options(),
                    )
                )
            assert exc.value.code == "command_failed"
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "needs_rollback"
            assert any(step.status == "failed" for step in journal)
            status = await provider.status(session_id)
            assert status.state == RemoteSessionState.NEEDS_ROLLBACK
            assert status.rollback_pending is True
        finally:
            await _cleanup_auth(session_id, profile_id)


class TestWireGuardProviderStopAndRecovery:
    async def test_stop_reverts_in_reverse_order_and_is_idempotent(self, tmp_path):
        runner = FakeRunner()
        registry = RemoteScopeRegistry()
        key_store = WireGuardKeyStore(secret_file=tmp_path / "nyx.secret")
        provider = _make_provider(
            tmp_path, runner, registry=registry, key_store=key_store
        )
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            start_status = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_default_options(),
                )
            )
            remote_id = start_status.remote_session_id
            assert registry.snapshot()
            mark = len(runner.calls)
            stop_status = await provider.stop(
                RemoteStopRequest(session_id=session_id, reason="done")
            )
            assert stop_status.state == RemoteSessionState.STOPPED
            assert stop_status.active is False
            assert stop_status.rollback_pending is False
            assert registry.snapshot() == []
            assert runner.links == set()
            assert runner.chains == {}
            assert not any(runner.hooks.values())
            assert (tmp_path / "sysctl" / "ip_forward").read_text() == "0"
            assert (
                tmp_path / "sysctl" / "conf" / "wg0" / "route_localnet"
            ).read_text() == "0"
            assert key_store.get(remote_id, "server_private") is None
            assert key_store.get(remote_id, "peer_private") is None
            rollback_calls = [call[0] for call in runner.calls[mark:]]
            interface_delete = next(
                index
                for index, call in enumerate(rollback_calls)
                if call[:5] == ["ip", "link", "del", "dev", "wg0"]
            )
            input_delete = next(
                index
                for index, call in enumerate(rollback_calls)
                if call[:4] == ["iptables", "-w", "-t", "filter"] and "-D" in call
            )
            chain_x = [
                index
                for index, call in enumerate(rollback_calls)
                if call[:4] == ["iptables", "-w", "-t", "filter"] and "-X" in call
            ]
            assert input_delete < interface_delete
            assert chain_x
            assert max(chain_x) < interface_delete
            assert min(chain_x) > input_delete
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "stopped"
            assert all(step.status == "reverted" for step in journal)
            status_after = await provider.status(session_id)
            assert status_after.state == RemoteSessionState.STOPPED
            assert status_after.active is False
            assert status_after.rollback_pending is False

            before_second_stop = len(runner.calls)
            second = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert second.state == RemoteSessionState.STOPPED
            assert second.warnings == ["no active session"]
            assert len(runner.calls) == before_second_stop
        finally:
            await _cleanup_auth(session_id, profile_id)

    async def test_stop_works_after_roe_is_deactivated(self, tmp_path):
        runner = FakeRunner()
        provider = _make_provider(tmp_path, runner)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_default_options(),
                )
            )
            async with AsyncSessionLocal() as db:
                profile = await db.get(NetworkRoEProfile, profile_id)
                profile.active = False
                await db.commit()
            status = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert status.state == RemoteSessionState.STOPPED
            assert runner.links == set()
        finally:
            await _cleanup_auth(session_id, profile_id)

    async def test_recovery_rolls_back_local_journal_and_reports_router_pending(self, tmp_path):
        runner = FakeRunner()
        registry = RemoteScopeRegistry()
        key_store = WireGuardKeyStore(secret_file=tmp_path / "nyx.secret")
        provider = _make_provider(
            tmp_path, runner, registry=registry, key_store=key_store
        )
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        router_session_id = uuid.uuid4()
        try:
            start_status = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_default_options(),
                )
            )
            remote_id = start_status.remote_session_id
            result = await recover_interrupted_sessions({"wireguard": provider})
            matching = [
                item
                for item in result["sessions"]
                if item["remote_session_id"] == str(remote_id)
            ]
            assert len(matching) == 1
            assert matching[0]["status"] == "interrupted"
            assert matching[0]["failures"] == []
            assert runner.links == set()
            assert runner.chains == {}
            assert key_store.get(remote_id, "server_private") is None
            assert registry.snapshot() == []
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "interrupted"
            assert all(step.status == "reverted" for step in journal)
            status = await provider.status(session_id)
            assert status.state == RemoteSessionState.INTERRUPTED
            assert status.rollback_pending is False

            async with AsyncSessionLocal() as db:
                db.add(
                    RemoteInterceptionSession(
                        id=router_session_id,
                        provider_id="wireguard",
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        status="active",
                        authorization_snapshot={"targets": ["198.51.100.10/32"]},
                        provider_config={},
                    )
                )
                await db.flush()
                db.add(
                    RemoteRollbackJournal(
                        id=uuid.uuid4(),
                        remote_session_id=router_session_id,
                        step_order=1,
                        operation="create",
                        resource_type="router_nft_table",
                        resource_ref="inet nyx_remote_test",
                        before_state={"existed": False},
                        applied_state={"table": "inet nyx_remote_test"},
                        status="applied",
                    )
                )
                await db.commit()
            result = await recover_interrupted_sessions({"wireguard": provider})
            router_result = [
                item
                for item in result["sessions"]
                if item["remote_session_id"] == str(router_session_id)
            ]
            assert router_result
            assert router_result[0]["status"] == "needs_rollback"
            assert router_result[0]["remote_rollback_pending"] is True
            async with AsyncSessionLocal() as db:
                stored = await db.get(RemoteInterceptionSession, router_session_id)
                assert stored.status == "needs_rollback"
                assert stored.error_code == "remote_rollback_required"
                steps = list(
                    (
                        await db.execute(
                            select(RemoteRollbackJournal).where(
                                RemoteRollbackJournal.remote_session_id == router_session_id
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert steps[0].status == "applied"
            confirmation = await confirm_remote_rollback(router_session_id, provider=provider)
            assert confirmation["confirmed"] is False
            assert confirmation["failures"]
        finally:
            await _cleanup_auth(session_id, profile_id)

        unknown_session = uuid.uuid4()
        session_id, profile_id = await _create_auth()
        try:
            async with AsyncSessionLocal() as db:
                db.add(
                    RemoteInterceptionSession(
                        id=unknown_session,
                        provider_id="unknown-provider",
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        status="active",
                        authorization_snapshot={},
                        provider_config={},
                    )
                )
                await db.flush()
                db.add(
                    RemoteRollbackJournal(
                        id=uuid.uuid4(),
                        remote_session_id=unknown_session,
                        step_order=1,
                        operation="create",
                        resource_type="iptables_chain",
                        resource_ref="filter:NYX-R-orphan",
                        applied_state={
                            "table": "filter",
                            "delete_args": None,
                        },
                        status="applied",
                    )
                )
                await db.commit()
            result = await recover_interrupted_sessions({"wireguard": provider})
            item = next(
                entry
                for entry in result["sessions"]
                if entry["remote_session_id"] == str(unknown_session)
            )
            assert item["status"] == "needs_rollback"
            assert any("provider_unavailable" in failure for failure in item["failures"])
        finally:
            await _cleanup_auth(session_id, profile_id)

    async def test_build_peer_config_with_external_key_fails(self, tmp_path):
        runner = FakeRunner()
        provider = _make_provider(tmp_path, runner)
        with pytest.raises(RemoteInterceptionError) as exc:
            await provider.build_peer_config(uuid.uuid4())
        assert exc.value.code == "session_not_found"
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            peer_private, peer_public = runner._keypair()
            status = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_default_options(peer_public_key=peer_public),
                )
            )
            assert status.capabilities["peer_public_key"] == peer_public
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.build_peer_config(status.remote_session_id)
            assert exc.value.code == "peer_private_unavailable"
            genkey_calls = [
                call for call in _all_calls(runner) if call[:2] == ["wg", "genkey"]
            ]
            assert len(genkey_calls) == 1
        finally:
            await provider.stop(RemoteStopRequest(session_id=session_id))
            await _cleanup_auth(session_id, profile_id)


class TestScopeGuardAndSecrets:
    async def test_scope_registry_and_proxy_addon_enforce_targets_and_ports(
        self, monkeypatch
    ):
        registry = RemoteScopeRegistry()
        registry.register(
            RemoteScope(
                remote_session_id="remote-1",
                session_id="session-1",
                peer_ips=("10.200.64.2",),
                targets=(__import__("ipaddress").ip_network("198.51.100.0/24"),),
                ports=(80, 443),
                protocols=("tcp",),
            )
        )
        assert registry.check("10.200.64.2", "198.51.100.10", 80) == (
            True,
            None,
            "remote-1",
        )
        assert registry.check("10.200.64.2", "198.51.100.10", 8080)[0] is False
        assert registry.check("10.200.64.2", "203.0.113.10", 80)[:2] == (
            False,
            "out_of_scope",
        )
        assert registry.check("10.200.64.2", "198.51.100.10", 80, "udp")[:2] == (
            False,
            "protocol_not_authorized",
        )
        assert registry.check("127.0.0.1", "198.51.100.10", 8080) == (
            True,
            None,
            None,
        )
        assert registry.match_peer("10.200.64.9") == []

        from core.proxy.addons.remote_scope import (
            RemoteScopeAddon,
            attach_remote_scope_guard,
        )

        events = []
        monkeypatch.setattr(
            "core.proxy.addons.remote_scope.log_audit",
            lambda **kwargs: events.append(kwargs),
        )
        addon = RemoteScopeAddon(registry)
        allowed_flow = SimpleNamespace(
            client_conn=SimpleNamespace(peername=("10.200.64.2", 50000)),
            server_conn=SimpleNamespace(address=("198.51.100.10", 80)),
            request=SimpleNamespace(host="198.51.100.10", port=80),
            response=None,
            metadata={},
        )
        addon.request(allowed_flow)
        assert allowed_flow.response is None

        denied_flow = SimpleNamespace(
            client_conn=SimpleNamespace(peername=("10.200.64.2", 50001)),
            server_conn=SimpleNamespace(address=("203.0.113.10", 80)),
            request=SimpleNamespace(host="203.0.113.10", port=80),
            response=None,
            metadata={},
        )
        addon.request(denied_flow)
        assert denied_flow.response is not None
        assert denied_flow.response.status_code == 403
        assert events and events[-1]["result"] == "denied"
        assert events[-1]["detail"] == "out_of_scope"

        local_flow = SimpleNamespace(
            client_conn=SimpleNamespace(peername=("127.0.0.1", 51000)),
            server_conn=SimpleNamespace(address=("203.0.113.10", 80)),
            request=SimpleNamespace(host="203.0.113.10", port=80),
            response=None,
            metadata={},
        )
        addon.request(local_flow)
        assert local_flow.response is None

        hostname_flow = SimpleNamespace(
            client_conn=SimpleNamespace(peername=("10.200.64.2", 50002)),
            server_conn=SimpleNamespace(address=None),
            request=SimpleNamespace(host="example.test", port=80),
            response=None,
            metadata={},
        )
        addon.request(hostname_flow)
        assert hostname_flow.response.status_code == 403

        class FakeEngine:
            def __init__(self):
                self._addons = []

            def register_addon(self, addon):
                self._addons.append(addon)

        engine = FakeEngine()
        attach_remote_scope_guard(engine)
        attach_remote_scope_guard(engine)
        assert len(engine._addons) == 1
        assert isinstance(engine._addons[0], RemoteScopeAddon)
        registry.unregister("remote-1")
        assert registry.snapshot() == []

    def test_key_rotation_revocation_validation_and_redaction(self, tmp_path):
        store = WireGuardKeyStore(secret_file=tmp_path / "nyx.secret")
        remote_id = uuid.uuid4()
        first_private, first_public = FakeRunner()._keypair()
        second_private, second_public = FakeRunner()._keypair()
        store.store_pair(remote_id, "server", first_private, first_public)
        assert store.get(remote_id, "server_private") == first_private
        assert store.get(remote_id, "server_public") == first_public
        store.rotate_pair(remote_id, "server", second_private, second_public)
        assert store.get(remote_id, "server_private") == second_private
        assert store.get(remote_id, "server_public") == second_public
        store.store_pair(remote_id, "peer", first_private, first_public)
        assert store.revoke(remote_id, role="peer") == 2
        assert store.get(remote_id, "peer_private") is None
        assert store.get(remote_id, "server_private") == second_private
        assert store.revoke(remote_id) == 2
        assert store.get(remote_id, "server_private") is None
        with pytest.raises(ValueError):
            validate_wireguard_key("not-a-key")
        with pytest.raises(ValueError):
            store.store_pair(remote_id, "server", "short", first_public)
        assert json.loads((tmp_path / "nyx.secret").read_text()) == {}
        assert first_private not in sanitize_text(f"leak {first_private} here")
        assert "topsecret" not in sanitize_text(
            "failed password=topsecret token: abcdef123456"
        )


class TestLoopbackNetwork:
    async def test_real_loopback_proxy_probe_and_scoped_relay(self, tmp_path):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        probe_port = listener.getsockname()[1]
        accepted = []

        def accept_probe():
            try:
                conn, _ = listener.accept()
                accepted.append(True)
                conn.close()
            except OSError:
                pass

        thread = threading.Thread(target=accept_probe, daemon=True)
        thread.start()
        runner = FakeRunner()
        provider = WireGuardInterceptionProvider(
            runner=runner,
            key_store=WireGuardKeyStore(secret_file=tmp_path / "nyx.secret"),
            registry=RemoteScopeRegistry(),
            platform_name="linux",
            is_root=lambda: True,
            which=lambda name: f"/usr/sbin/{name}",
            sysctl_root=_prepare_sysctl(tmp_path),
            key_dir=tmp_path / "keys",
        )
        session_id, profile_id = await _create_auth(
            ports=[80], protocols=["tcp"]
        )
        try:
            status = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_default_options(transparent_proxy_port=probe_port),
                )
            )
            assert status.state == RemoteSessionState.ACTIVE
            thread.join(timeout=2)
            assert accepted == [True]
            listener.close()
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        options=_default_options(
                            interface="wg1",
                            transparent_proxy_port=probe_port,
                        ),
                    )
                )
            assert exc.value.code == "proxy_unavailable"
        finally:
            await provider.stop(RemoteStopRequest(session_id=session_id))
            await _cleanup_auth(session_id, profile_id)
            try:
                listener.close()
            except OSError:
                pass

        target = socket.socket()
        target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        target.bind(("127.0.0.1", 0))
        target.listen(5)
        target_port = target.getsockname()[1]
        target_thread = threading.Thread(
            target=_serve_once, args=(target, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nloopok!!!",), daemon=True
        )
        target_thread.start()
        relay = socket.socket()
        relay.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        relay.bind(("127.0.0.1", 0))
        relay.listen(5)
        relay_port = relay.getsockname()[1]
        registry = RemoteScopeRegistry()
        registry.register(
            RemoteScope(
                remote_session_id="loopback",
                session_id="loopback-session",
                peer_ips=("127.0.0.1",),
                targets=(__import__("ipaddress").ip_network("127.0.0.1/32"),),
                ports=(target_port,),
                protocols=("tcp",),
            )
        )
        outcomes = []
        relay_thread = threading.Thread(
            target=_scoped_relay_once,
            args=(relay, registry, "127.0.0.1", target_port, outcomes),
            daemon=True,
        )
        relay_thread.start()
        client = socket.create_connection(("127.0.0.1", relay_port), timeout=5)
        client.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        response = b""
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            response += chunk
        client.close()
        relay_thread.join(timeout=6)
        target_thread.join(timeout=6)
        assert b"loopok!!!" in response
        assert outcomes == ["allowed"]
        registry.unregister("loopback")
        relay.close()
        target.close()

        relay = socket.socket()
        relay.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        relay.bind(("127.0.0.1", 0))
        relay.listen(5)
        relay_port = relay.getsockname()[1]
        registry.register(
            RemoteScope(
                remote_session_id="loopback",
                session_id="loopback-session",
                peer_ips=("127.0.0.1",),
                targets=(__import__("ipaddress").ip_network("127.0.0.1/32"),),
                ports=(target_port + 1,),
                protocols=("tcp",),
            )
        )
        denied = []
        relay_thread = threading.Thread(
            target=_scoped_relay_once,
            args=(relay, registry, "127.0.0.1", target_port, denied),
            daemon=True,
        )
        relay_thread.start()
        client = socket.create_connection(("127.0.0.1", relay_port), timeout=5)
        client.sendall(b"GET /denied HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        denied_response = client.recv(4096)
        client.close()
        relay_thread.join(timeout=6)
        relay.close()
        assert b"denied" in denied_response.lower() or denied_response == b""
        assert denied == ["denied"]
        registry.clear()


def _prepare_sysctl(root):
    sysctl_root = root / "sysctl-loop"
    (sysctl_root / "conf" / "wg0").mkdir(parents=True, exist_ok=True)
    (sysctl_root / "ip_forward").write_text("0")
    (sysctl_root / "conf" / "wg0" / "route_localnet").write_text("0")
    return sysctl_root


def _serve_once(server: socket.socket, payload: bytes):
    try:
        server.settimeout(8)
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(payload)
    except OSError:
        pass


def _scoped_relay_once(
    server: socket.socket,
    registry: RemoteScopeRegistry,
    peer_ip: str,
    dst_port: int,
    outcomes: list,
):
    try:
        server.settimeout(8)
        conn, peer = server.accept()
        with conn:
            conn.settimeout(3)
            conn.recv(4096)
            allowed, reason, _remote_id = registry.check(
                peer[0] if peer and peer[0] in ("127.0.0.1",) else peer_ip,
                "127.0.0.1",
                dst_port,
                "tcp",
            )
            if not allowed:
                outcomes.append("denied")
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
                return
            upstream = socket.create_connection(("127.0.0.1", dst_port), timeout=3)
            try:
                upstream.sendall(
                    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                data = b""
                while True:
                    chunk = upstream.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                outcomes.append("allowed")
                conn.sendall(data)
            finally:
                upstream.close()
    except OSError:
        outcomes.append("error")
