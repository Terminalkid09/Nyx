"""G2 OpenWrt provider tests using a real AsyncSSH server emulator on loopback."""
from __future__ import annotations

import asyncio
import json
import os
import stat
import uuid

import asyncssh
import pytest
from sqlalchemy import delete, or_, select

from core import secrets_store
from core.config import settings
from core.remote_interception import (
    OpenWrtInterceptionProvider,
    RemoteInterceptionError,
    RemoteSessionState,
    RemoteStartRequest,
    RemoteStopRequest,
    build_redirect_ruleset,
    build_span_filters,
    validate_router_command,
)
from core.remote_interception.recovery import (
    confirm_remote_rollback,
    recover_interrupted_sessions,
)
from core.remote_interception.router_credentials import (
    OpenWrtCredentialStore,
    RouterCredentialError,
)
from core.roe import sign_network_policy
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    NetworkRoEProfile,
    NetworkScopeRule,
    RemoteInterceptionSession,
    RemoteRollbackJournal,
    Session,
)

_EMU_COMMAND_PATTERNS = (
    __import__("re").compile(r"^ubus call system board$"),
    __import__("re").compile(r"^nft list ruleset$"),
    __import__("re").compile(r"^nft list table inet nyx_remote_[0-9a-f]{8}$"),
    __import__("re").compile(r"^nft -f -$"),
    __import__("re").compile(r"^nft delete table inet nyx_remote_[0-9a-f]{8}$"),
    __import__("re").compile(r"^tc qdisc show$"),
    __import__("re").compile(r"^tc qdisc show dev [A-Za-z0-9_.-]{1,15}$"),
    __import__("re").compile(r"^tc qdisc add dev [A-Za-z0-9_.-]{1,15} handle ffff: ingress$"),
    __import__("re").compile(r"^tc qdisc del dev [A-Za-z0-9_.-]{1,15} handle ffff: ingress$"),
    __import__("re").compile(r"^tc filter add dev [A-Za-z0-9_.-]{1,15} parent ffff: .+ action mirred egress mirror dev [A-Za-z0-9_.-]{1,15}$"),
)


class _EmulatorState:
    def __init__(self):
        self.username = "root"
        self.password = "lab-password"
        self.authorized_keys: list = []
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self.host_key_line = self.host_key.export_public_key().decode().strip()
        self.capabilities = {"ubus": True, "nft": True, "tc": True, "mirred": True}
        self.commands: list[str] = []
        self.denied: list[str] = []
        self.connections = 0
        self.nft_tables: dict[str, str] = {}
        self.qdiscs: dict[str, list[str]] = {}
        self.filters: list[str] = []
        self.fail_commands: dict[str, tuple[int, str]] = {}
        self.authenticated: list[tuple[str, str]] = []
        self.acceptor = None
        self.port = 0

    async def start(self, port: int = 0):
        self.port = port
        self.acceptor = await asyncssh.create_server(
            lambda: _EmulatorSSHServer(self),
            "127.0.0.1",
            port,
            server_host_keys=[self.host_key],
            process_factory=_make_process_factory(self),
            encoding="utf-8",
        )
        sockets = getattr(self.acceptor, "sockets", None)
        if sockets:
            self.port = sockets[0].getsockname()[1]
        else:
            self.port = self.acceptor.get_port()
        return self

    async def stop(self):
        if self.acceptor is not None:
            self.acceptor.close()
            await self.acceptor.wait_closed()
            self.acceptor = None

    def snapshot_router_state(self) -> dict:
        return {
            "nft_tables": dict(self.nft_tables),
            "qdiscs": {key: list(value) for key, value in self.qdiscs.items()},
            "filters": list(self.filters),
        }

    def execute(self, command: str, stdin_text: str) -> tuple[int, str, str]:
        self.commands.append(command)
        if not any(pattern.match(command) for pattern in _EMU_COMMAND_PATTERNS):
            self.denied.append(command)
            return 1, "", "command not allowlisted\n"
        for needle, (code, error) in self.fail_commands.items():
            if needle in command:
                return code, "", error
        caps = self.capabilities
        if command == "ubus call system board":
            if not caps["ubus"]:
                return 1, "", "ubus: not found\n"
            return (
                0,
                json.dumps(
                    {
                        "release": {
                            "version": "24.10.0",
                            "description": "OpenWrt 24.10.0",
                        },
                        "board_name": "emulated",
                    }
                ),
                "",
            )
        if command == "nft list ruleset":
            if not caps["nft"]:
                return 127, "", "nft: not found\n"
            return 0, "\n".join(self.nft_tables.values()), ""
        if command.startswith("nft list table inet "):
            if not caps["nft"]:
                return 127, "", "nft: not found\n"
            table = command.rsplit(" ", 1)[1]
            if table in self.nft_tables:
                return 0, self.nft_tables[table], ""
            return 1, "", "Error: No such file or directory\n"
        if command == "nft -f -":
            if not caps["nft"]:
                return 127, "", "nft: not found\n"
            match = __import__("re").search(
                r"table inet (nyx_remote_[0-9a-f]{8})", stdin_text
            )
            if (
                not match
                or "set targets" not in stdin_text
                or "dnat ip to" not in stdin_text
                or "nyx-kill-switch-" not in stdin_text
            ):
                return 1, "", "Error: syntax error, unexpected token\n"
            table = match.group(1)
            if table in self.nft_tables:
                return 1, "", "Error: File exists\n"
            self.nft_tables[table] = stdin_text
            return 0, "", ""
        if command.startswith("nft delete table inet "):
            if not caps["nft"]:
                return 127, "", "nft: not found\n"
            table = command.rsplit(" ", 1)[1]
            if table not in self.nft_tables:
                return 1, "", "Error: No such file or directory\n"
            del self.nft_tables[table]
            return 0, "", ""
        if command == "tc qdisc show":
            if not caps["tc"]:
                return 127, "", "tc: not found\n"
            return (
                0,
                "\n".join(
                    f"qdisc ingress ffff: dev {name} parent ffff:fff1"
                    for name in self.qdiscs
                ),
                "",
            )
        if command.startswith("tc qdisc show dev "):
            if not caps["tc"]:
                return 127, "", "tc: not found\n"
            iface = command.rsplit(" ", 1)[1]
            if iface in self.qdiscs:
                return 0, "qdisc ingress ffff: parent ffff:fff1 ----------------\n", ""
            return 0, "qdisc noqueue 0: root refcnt 2\n", ""
        if command.startswith("tc qdisc add dev "):
            if not caps["tc"]:
                return 127, "", "tc: not found\n"
            iface = command.split()[4]
            if iface in self.qdiscs:
                return 2, "", "RTNETLINK answers: File exists\n"
            self.qdiscs[iface] = []
            return 0, "", ""
        if command.startswith("tc qdisc del dev "):
            if not caps["tc"]:
                return 127, "", "tc: not found\n"
            iface = command.split()[4]
            if iface not in self.qdiscs:
                return 2, "", "RTNETLINK answers: No such file or directory\n"
            del self.qdiscs[iface]
            self.filters = [
                line
                for line in self.filters
                if f"tc filter add dev {iface} " not in line
            ]
            return 0, "", ""
        if command.startswith("tc filter add dev "):
            if not caps["tc"]:
                return 127, "", "tc: not found\n"
            if not caps["mirred"]:
                return 2, "", "RTNETLINK answers: Operation not supported\n"
            iface = command.split()[4]
            if iface not in self.qdiscs:
                return 2, "", "RTNETLINK answers: No such file or directory\n"
            self.filters.append(command)
            return 0, "", ""
        return 1, "", "unhandled command\n"


class _EmulatorSSHServer(asyncssh.SSHServer):
    def __init__(self, state: _EmulatorState):
        self.state = state

    def connection_made(self, conn):
        self.state.connections += 1

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        ok = (
            username == self.state.username
            and self.state.password is not None
            and password == self.state.password
        )
        if ok:
            self.state.authenticated.append(("password", username))
        return ok

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        if username != self.state.username:
            return False
        exported = key.export_public_key()
        ok = any(
            exported == allowed.export_public_key()
            for allowed in self.state.authorized_keys
        )
        if ok:
            self.state.authenticated.append(("publickey", username))
        return ok


def _make_process_factory(state: _EmulatorState):
    async def handle(process):
        command = process.command or ""
        stdin_data = ""
        if command == "nft -f -":
            try:
                stdin_data = await process.stdin.read()
            except Exception:
                stdin_data = ""
            if isinstance(stdin_data, bytes):
                stdin_data = stdin_data.decode("utf-8", "replace")
        code, out, err = state.execute(command, stdin_data or "")
        if out:
            process.stdout.write(out)
        if err:
            process.stderr.write(err)
        process.exit(code)

    return handle


def _policy_fields(**overrides) -> dict:
    fields = {
        "name": "openwrt-engagement",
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
        db.add(Session(id=session_id, name=f"openwrt-{session_id}"))
        await db.flush()
        db.add(
            NetworkScopeRule(
                id=uuid.uuid4(),
                session_id=session_id,
                enabled=True,
                name="openwrt-scope",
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
        journal = (
            list(
                (
                    await db.execute(
                        select(RemoteRollbackJournal)
                        .where(
                            RemoteRollbackJournal.remote_session_id.in_(remote_ids)
                        )
                        .order_by(RemoteRollbackJournal.step_order)
                    )
                )
                .scalars()
                .all()
            )
            if remote_ids
            else []
        )
    return remote_rows, journal


def _make_store(tmp_path) -> OpenWrtCredentialStore:
    return OpenWrtCredentialStore(tmp_path / "router.secret")


def _store_profile(
    store: OpenWrtCredentialStore,
    state: _EmulatorState,
    *,
    name: str = "lab-router",
    password: str | None = "lab-password",
    private_key: str | None = None,
    host_key: str | None = None,
) -> None:
    store.store_profile(
        name,
        host="127.0.0.1",
        port=state.port,
        username="root",
        host_key=host_key or state.host_key_line,
        password=password,
        private_key=private_key,
    )


def _redirect_options(**overrides) -> dict:
    options = {
        "router_ref": "lab-router",
        "mode": "redirect",
        "lan_interface": "br-lan",
        "nyx_endpoint": "192.0.2.50",
        "redirect_port": 8082,
    }
    options.update(overrides)
    return options


def _span_options(**overrides) -> dict:
    options = {
        "router_ref": "lab-router",
        "mode": "span",
        "lan_interface": "br-lan",
        "span_target": "wg0",
    }
    options.update(overrides)
    return options


async def _start_redirect(provider, session_id, profile_id, options=None, **request):
    payload = {
        "session_id": session_id,
        "roe_profile_id": profile_id,
        "targets": ["198.51.100.10/32"],
        "options": options or _redirect_options(),
    }
    payload.update(request)
    return await provider.start(RemoteStartRequest(**payload))


class TestOpenWrtRedirectAndLifecycle:
    async def test_detect_redirect_start_status_stop_and_journal(self, tmp_path):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            idle = await provider.status(session_id)
            assert idle.state == RemoteSessionState.IDLE
            assert idle.capabilities["supported"] is True
            assert idle.capabilities["kill_switch"] is True

            caps = await provider.detect_capabilities("lab-router")
            assert caps["supported"] is True
            assert caps["openwrt"] is True
            assert caps["redirect"] is True
            assert caps["span"] is True
            assert caps["release"] == "24.10.0"
            assert state.denied == []

            start = await _start_redirect(
                provider,
                session_id,
                profile_id,
                ports=[80, 443],
                protocols=["tcp"],
            )
            assert start.state == RemoteSessionState.ACTIVE
            assert start.active is True
            assert start.provider_id == "openwrt"
            assert start.capabilities["kill_switch"] is True
            assert start.capabilities["mode"] == "redirect"
            assert start.capabilities["router_ref"] == "lab-router"
            assert start.capabilities["lan_interface"] == "br-lan"
            assert start.capabilities["nyx_endpoint"] == "192.0.2.50"
            table = start.capabilities["nft_table"]
            assert table.startswith("nyx_remote_")
            assert table in state.nft_tables
            ruleset = state.nft_tables[table]
            assert f"table inet {table} {{" in ruleset
            assert "elements = { 198.51.100.10/32 }" in ruleset
            assert 'iifname "br-lan"' in ruleset
            assert "tcp dport { 80, 443 }" in ruleset
            assert "dnat ip to 192.0.2.50:8082" in ruleset
            assert 'drop comment "nyx-kill-switch-' in ruleset
            assert "priority filter + 5" in ruleset
            assert "nft -f -" in state.commands
            assert state.denied == []

            rows, journal = await _rows_for_session(session_id)
            assert len(rows) == 1
            assert rows[0].provider_id == "openwrt"
            assert rows[0].status == "active"
            config = rows[0].provider_config
            assert config["router_ref"] == "lab-router"
            assert config["kill_switch"] is True
            assert config["nft_table"] == table
            blob = json.dumps(
                {
                    "config": config,
                    "snapshot": rows[0].authorization_snapshot,
                    "journal": [
                        (step.resource_type, step.resource_ref, step.applied_state)
                        for step in journal
                    ],
                }
            )
            assert "lab-password" not in blob
            assert state.host_key_line not in blob
            assert [(step.resource_type, step.status) for step in journal] == [
                ("router_nft_table", "applied")
            ]
            assert journal[0].applied_state["kill_switch"] is True

            active = await provider.status(session_id)
            assert active.state == RemoteSessionState.ACTIVE
            assert active.active is True
            assert active.capabilities["nft_table"] == table
            assert active.rollback_pending is False

            stop = await provider.stop(
                RemoteStopRequest(session_id=session_id, reason="done")
            )
            assert stop.state == RemoteSessionState.STOPPED
            assert stop.active is False
            assert stop.rollback_pending is False
            assert table not in state.nft_tables
            assert f"nft delete table inet {table}" in state.commands
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "stopped"
            assert journal[0].status == "reverted"
            assert state.denied == []

            after = await provider.status(session_id)
            assert after.state == RemoteSessionState.STOPPED
            assert after.active is False

            before = len(state.commands)
            second = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert second.state == RemoteSessionState.STOPPED
            assert second.warnings == ["no active session"]
            assert len(state.commands) == before
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_redirect_uses_only_authorized_ports_and_rejects_missing_ports(
        self, tmp_path
    ):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[443], protocols=["tcp"]
        )
        try:
            start = await _start_redirect(
                provider,
                session_id,
                profile_id,
                ports=[443],
                protocols=["tcp"],
            )
            table = start.capabilities["nft_table"]
            ruleset = state.nft_tables[table]
            assert "tcp dport { 443 }" in ruleset
            assert "80" not in ruleset.split("dnat ip to", 1)[0].split("tcp dport", 1)[1]
            stop = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert stop.state == RemoteSessionState.STOPPED
            assert not state.nft_tables
        finally:
            await _cleanup_auth(session_id, profile_id)

        session_id, profile_id = await _create_auth(
            ports=[8080], protocols=["tcp"]
        )
        try:
            before = len(state.commands)
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[8080],
                    protocols=["tcp"],
                )
            assert exc.value.code == "no_redirect_ports"
            assert len(state.commands) == before
            rows, _ = await _rows_for_session(session_id)
            assert rows == []
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_redirect_rejects_ipv6_and_udp_only_scope(self, tmp_path):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            target="2001:db8::/64",
            ports=[443],
            protocols=["tcp"],
            profile_overrides={
                "targets": ["2001:db8::/64"],
                "exclusions": ["2001:db8:ffff::/64"],
            },
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["2001:db8::10/128"],
                        ports=[443],
                        protocols=["tcp"],
                        options=_redirect_options(),
                    )
                )
            assert exc.value.code == "ipv6_unsupported"
            assert state.commands == []
        finally:
            await _cleanup_auth(session_id, profile_id)

        session_id, profile_id = await _create_auth(
            ports=[443], protocols=["udp"]
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[443],
                    protocols=["udp"],
                )
            assert exc.value.code == "no_redirect_ports"
            assert state.commands == []
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_start_failure_after_nft_apply_rolls_back_router(self, tmp_path):
        state = await _EmulatorState().start()
        state.fail_commands = {
            "nft -f -": (1, "Error: simulated nft failure\n")
        }
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[80, 443],
                    protocols=["tcp"],
                )
            assert exc.value.code == "router_command_failed"
            assert not state.nft_tables
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "failed"
            assert rows[0].error_code == "router_command_failed"
            assert all(step.status == "reverted" for step in journal)
            assert state.denied == []
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_failure_detail_is_sanitized(self, tmp_path):
        state = await _EmulatorState().start()
        state.fail_commands = {
            "nft -f -": (1, "Error: password=topsecret rejected\n")
        }
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[80, 443],
                    protocols=["tcp"],
                )
            assert "topsecret" not in str(exc.value)
            assert exc.value.code == "router_command_failed"
            rows, _ = await _rows_for_session(session_id)
            assert "topsecret" not in (rows[0].error_detail or "")
            assert "password=[REDACTED]" in (rows[0].error_detail or "")
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()


class TestOpenWrtSpanAndBothModes:
    async def test_span_filters_scope_and_stop_removes_qdisc(self, tmp_path):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            start = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    ports=[80, 443],
                    protocols=["tcp"],
                    options=_span_options(),
                )
            )
            assert start.state == RemoteSessionState.ACTIVE
            assert start.capabilities["mode"] == "span"
            assert "br-lan" in state.qdiscs
            assert not state.nft_tables
            assert len(state.filters) == 2
            for line in state.filters:
                assert line.startswith(
                    "tc filter add dev br-lan parent ffff: protocol ip u32 "
                    "match ip protocol 6 0xff "
                )
                assert "match ip dst 198.51.100.10/32" in line
                assert "match ip dport " in line
                assert "action mirred egress mirror dev wg0" in line
            assert any("match ip dport 80 0xffff" in line for line in state.filters)
            assert any("match ip dport 443 0xffff" in line for line in state.filters)
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].provider_config["span_qdisc"] is True
            assert [(step.resource_type, step.status) for step in journal] == [
                ("router_tc_qdisc", "applied")
            ]
            assert state.denied == []

            stop = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert stop.state == RemoteSessionState.STOPPED
            assert state.qdiscs == {}
            assert state.filters == []
            rows, journal = await _rows_for_session(session_id)
            assert journal[0].status == "reverted"
            assert rows[0].status == "stopped"
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_span_without_port_restriction_mirrors_authorized_protocols(
        self, tmp_path
    ):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth()
        try:
            start = await provider.start(
                RemoteStartRequest(
                    session_id=session_id,
                    roe_profile_id=profile_id,
                    targets=["198.51.100.10/32"],
                    options=_span_options(),
                )
            )
            assert start.state == RemoteSessionState.ACTIVE
            assert len(state.filters) == 3
            protocols_seen = set()
            for line in state.filters:
                assert "match ip dport" not in line
                for number in ("1", "6", "17"):
                    if f"match ip protocol {number} 0xff" in line:
                        protocols_seen.add(number)
            assert protocols_seen == {"1", "6", "17"}
            stop = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert stop.state == RemoteSessionState.STOPPED
            assert state.qdiscs == {}
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_both_mode_applies_and_reverts_nft_and_tc(self, tmp_path):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            options = _redirect_options(
                mode="both", span_target="wg0"
            )
            start = await _start_redirect(
                provider,
                session_id,
                profile_id,
                options=options,
                ports=[80, 443],
                protocols=["tcp"],
            )
            assert start.state == RemoteSessionState.ACTIVE
            assert start.capabilities["mode"] == "both"
            table = start.capabilities["nft_table"]
            assert table in state.nft_tables
            assert "br-lan" in state.qdiscs
            assert len(state.filters) == 2
            rows, journal = await _rows_for_session(session_id)
            assert [step.resource_type for step in journal] == [
                "router_nft_table",
                "router_tc_qdisc",
            ]
            stop = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert stop.state == RemoteSessionState.STOPPED
            assert not state.nft_tables
            assert state.qdiscs == {}
            assert state.filters == []
            rows, journal = await _rows_for_session(session_id)
            assert all(step.status == "reverted" for step in journal)
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_span_filter_limit_fails_before_connecting(self, tmp_path):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        ports = list(range(100, 164))
        session_id, profile_id = await _create_auth(
            ports=ports, protocols=["tcp"]
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=[
                            "198.51.100.10/32",
                            "198.51.100.11/32",
                            "198.51.100.12/32",
                        ],
                        ports=ports,
                        protocols=["tcp"],
                        options=_span_options(),
                    )
                )
            assert exc.value.code == "invalid_options"
            assert "SPAN plan exceeds" in str(exc.value)
            assert state.commands == []
            rows, _ = await _rows_for_session(session_id)
            assert rows == []
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_span_without_protocol_support_fails_filters(self):
        with pytest.raises(RemoteInterceptionError) as exc:
            build_span_filters(
                lan_interface="br-lan",
                span_target="wg0",
                targets=["198.51.100.10/32"],
                ports=None,
                protocols=["gre"],
            )
        assert exc.value.code == "no_span_filters"


class TestOpenWrtCapabilitiesAndSSHSecurity:
    async def test_capability_detection_and_unsupported_errors(self, tmp_path):
        state = await _EmulatorState().start()
        state.capabilities["nft"] = False
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            caps = await provider.detect_capabilities("lab-router")
            assert caps["supported"] is True
            assert caps["openwrt"] is True
            assert caps["redirect"] is False
            assert caps["span"] is True
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[80, 443],
                    protocols=["tcp"],
                )
            assert exc.value.code == "capability_unsupported"
            assert "nftables" in str(exc.value)
            rows, _ = await _rows_for_session(session_id)
            assert rows == []
            assert not state.nft_tables
        finally:
            await _cleanup_auth(session_id, profile_id)

        state.capabilities["nft"] = True
        state.capabilities["tc"] = False
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            caps = await provider.detect_capabilities("lab-router")
            assert caps["redirect"] is True
            assert caps["span"] is False
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        ports=[80, 443],
                        protocols=["tcp"],
                        options=_span_options(),
                    )
                )
            assert exc.value.code == "capability_unsupported"
            assert "tc ingress" in str(exc.value)
            rows, _ = await _rows_for_session(session_id)
            assert rows == []
        finally:
            await _cleanup_auth(session_id, profile_id)

        state.capabilities["tc"] = True
        state.capabilities["mirred"] = False
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            caps = await provider.detect_capabilities("lab-router")
            assert caps["span"] is True
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        ports=[80, 443],
                        protocols=["tcp"],
                        options=_span_options(),
                    )
                )
            assert exc.value.code == "capability_unsupported"
            assert "mirred" in str(exc.value)
            assert state.qdiscs == {}
            assert state.filters == []
            assert any(
                command.startswith("tc qdisc del dev br-lan")
                for command in state.commands
            )
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "failed"
            assert rows[0].error_code == "capability_unsupported"
            assert all(step.status == "reverted" for step in journal)
        finally:
            await _cleanup_auth(session_id, profile_id)

        state.capabilities["mirred"] = True
        state.capabilities["ubus"] = False
        try:
            caps = await provider.detect_capabilities("lab-router")
            assert caps["supported"] is False
            assert caps["openwrt"] is False
            assert caps["reason"] == "capability_unsupported"
            session_id, profile_id = await _create_auth(
                ports=[80, 443], protocols=["tcp"]
            )
            try:
                with pytest.raises(RemoteInterceptionError) as exc:
                    await _start_redirect(
                        provider,
                        session_id,
                        profile_id,
                        ports=[80, 443],
                        protocols=["tcp"],
                    )
                assert exc.value.code == "capability_unsupported"
                rows, _ = await _rows_for_session(session_id)
                assert rows == []
            finally:
                await _cleanup_auth(session_id, profile_id)
        finally:
            await state.stop()

    async def test_missing_profile_and_auth_failures_do_not_create_sessions(
        self, tmp_path
    ):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    options=_redirect_options(router_ref="missing"),
                    ports=[80, 443],
                    protocols=["tcp"],
                )
            assert exc.value.code == "router_profile_missing"
            assert state.commands == []

            _store_profile(store, state, password="wrong-password")
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[80, 443],
                    protocols=["tcp"],
                )
            assert exc.value.code == "ssh_auth_failed"
            assert "wrong-password" not in str(exc.value)
            rows, _ = await _rows_for_session(session_id)
            assert rows == []

            other_key = asyncssh.generate_private_key("ssh-ed25519")
            _store_profile(
                store,
                state,
                password="lab-password",
                host_key=other_key.export_public_key().decode().strip(),
            )
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[80, 443],
                    protocols=["tcp"],
                )
            assert exc.value.code == "ssh_host_key_mismatch"
            rows, _ = await _rows_for_session(session_id)
            assert rows == []
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_public_key_auth_and_invalid_private_key(self, tmp_path):
        state = await _EmulatorState().start()
        client_key = asyncssh.generate_private_key("ssh-ed25519")
        state.authorized_keys = [client_key]
        store = _make_store(tmp_path)
        _store_profile(
            store,
            state,
            password=None,
            private_key=client_key.export_private_key().decode(),
        )
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            start = await _start_redirect(
                provider,
                session_id,
                profile_id,
                ports=[80, 443],
                protocols=["tcp"],
            )
            assert start.state == RemoteSessionState.ACTIVE
            assert ("publickey", "root") in state.authenticated
            stop = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert stop.state == RemoteSessionState.STOPPED

            _store_profile(
                store,
                state,
                password=None,
                private_key=(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    "invalid\n"
                    "-----END OPENSSH PRIVATE KEY-----\n"
                ),
            )
            with pytest.raises(RemoteInterceptionError) as exc:
                await _start_redirect(
                    provider,
                    session_id,
                    profile_id,
                    ports=[80, 443],
                    protocols=["tcp"],
                )
            assert exc.value.code == "invalid_router_credentials"
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_router_conflicts_fail_closed(self, tmp_path, monkeypatch):
        import core.remote_interception.openwrt as openwrt_module

        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            start = await _start_redirect(
                provider,
                session_id,
                profile_id,
                ports=[80, 443],
                protocols=["tcp"],
            )
            table = start.capabilities["nft_table"]
            await provider.stop(RemoteStopRequest(session_id=session_id))
            fixed_id = uuid.uuid4()
            conflict_table = f"nyx_remote_{fixed_id.hex[:8]}"
            state.nft_tables[conflict_table] = "preexisting table"
            with monkeypatch.context() as patch:
                patch.setattr(openwrt_module.uuid, "uuid4", lambda: fixed_id)
                with pytest.raises(RemoteInterceptionError) as exc:
                    await _start_redirect(
                        provider,
                        session_id,
                        profile_id,
                        ports=[80, 443],
                        protocols=["tcp"],
                    )
            assert exc.value.code == "router_conflict"
            assert state.nft_tables[conflict_table] == "preexisting table"

            state.qdiscs["br-lan"] = []
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(
                    RemoteStartRequest(
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        targets=["198.51.100.10/32"],
                        ports=[80, 443],
                        protocols=["tcp"],
                        options=_span_options(),
                    )
                )
            assert exc.value.code == "router_conflict"
            rows, _ = await _rows_for_session(session_id)
            assert rows[0].status == "failed"
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()


class TestOpenWrtRecoveryAndRollback:
    async def test_recovery_requires_operator_confirmation_for_router_state(
        self, tmp_path
    ):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            start = await _start_redirect(
                provider,
                session_id,
                profile_id,
                ports=[80, 443],
                protocols=["tcp"],
            )
            remote_id = start.remote_session_id
            table = start.capabilities["nft_table"]
            result = await recover_interrupted_sessions({"openwrt": provider})
            matching = [
                item
                for item in result["sessions"]
                if item["remote_session_id"] == str(remote_id)
            ]
            assert len(matching) == 1
            assert matching[0]["status"] == "needs_rollback"
            assert matching[0]["remote_rollback_pending"] is True
            assert matching[0]["failures"] == []
            assert table in state.nft_tables
            assert not any(
                command.startswith("nft delete table")
                for command in state.commands
            )
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "needs_rollback"
            assert rows[0].error_code == "remote_rollback_required"
            assert journal[0].status == "applied"
            status = await provider.status(session_id)
            assert status.state == RemoteSessionState.NEEDS_ROLLBACK
            assert status.rollback_pending is True

            confirmation = await confirm_remote_rollback(
                remote_id, provider=provider
            )
            assert confirmation["confirmed"] is True
            assert confirmation["failures"] == []
            assert table not in state.nft_tables
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "interrupted"
            assert rows[0].error_code is None
            assert journal[0].status == "reverted"
            status = await provider.status(session_id)
            assert status.state == RemoteSessionState.INTERRUPTED
            assert status.rollback_pending is False
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_stop_with_unreachable_router_needs_rollback_then_confirm_retries(
        self, tmp_path
    ):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        replacement = None
        try:
            start = await _start_redirect(
                provider,
                session_id,
                profile_id,
                ports=[80, 443],
                protocols=["tcp"],
            )
            remote_id = start.remote_session_id
            table = start.capabilities["nft_table"]
            preserved = state.snapshot_router_state()
            await state.stop()

            stop = await provider.stop(RemoteStopRequest(session_id=session_id))
            assert stop.state == RemoteSessionState.NEEDS_ROLLBACK
            assert stop.rollback_pending is True
            assert stop.error_code == "rollback_failed"
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "needs_rollback"
            assert journal[0].status == "failed"
            failed = await confirm_remote_rollback(remote_id, provider=provider)
            assert failed["confirmed"] is False
            assert failed["failures"]

            replacement = await _EmulatorState().start()
            replacement.nft_tables = preserved["nft_tables"]
            replacement.qdiscs = preserved["qdiscs"]
            replacement.filters = preserved["filters"]
            _store_profile(store, replacement)
            confirmed = await confirm_remote_rollback(remote_id, provider=provider)
            assert confirmed["confirmed"] is True
            assert confirmed["failures"] == []
            assert table not in replacement.nft_tables
            rows, journal = await _rows_for_session(session_id)
            assert rows[0].status == "interrupted"
            assert journal[0].status == "reverted"
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()
            if replacement is not None:
                await replacement.stop()


class TestOpenWrtOptionsAndAllowlist:
    async def test_invalid_options_fail_closed_before_any_ssh_command(
        self, tmp_path
    ):
        state = await _EmulatorState().start()
        store = _make_store(tmp_path)
        _store_profile(store, state)
        provider = OpenWrtInterceptionProvider(credential_store=store)
        session_id, profile_id = await _create_auth(
            ports=[80, 443], protocols=["tcp"]
        )
        try:
            cases = [
                (_redirect_options(kill_switch=False), "kill_switch_required"),
                (_redirect_options(unknown="x"), "invalid_options"),
                (_redirect_options(router_ref="bad ref"), "invalid_options"),
                (_redirect_options(lan_interface="br-lan;reboot"), "invalid_options"),
                (_redirect_options(nyx_endpoint="198.51.100.10"), "nyx_endpoint_in_scope"),
                (_redirect_options(redirect_port=0), "invalid_options"),
                (_redirect_options(redirect_port=True), "invalid_options"),
                (_redirect_options(nyx_endpoint=None), "invalid_options"),
                (_redirect_options(nyx_endpoint="2001:db8::1"), "invalid_options"),
                (_redirect_options(mode="mirror"), "invalid_options"),
                (_redirect_options(mode="span"), "invalid_options"),
                (_redirect_options(redirect_port=None), "invalid_options"),
            ]
            for options, expected in cases:
                with pytest.raises(RemoteInterceptionError) as exc:
                    await _start_redirect(
                        provider,
                        session_id,
                        profile_id,
                        options=options,
                        ports=[80, 443],
                        protocols=["tcp"],
                    )
                assert exc.value.code == expected, (options, exc.value.code)
            assert state.commands == []
            rows, _ = await _rows_for_session(session_id)
            assert rows == []
        finally:
            await _cleanup_auth(session_id, profile_id)
            await state.stop()

    async def test_command_allowlist_rejects_shell_metacharacters_and_unknowns(self):
        allowed = [
            "ubus call system board",
            "nft list ruleset",
            "nft list table inet nyx_remote_deadbeef",
            "nft -f -",
            "nft delete table inet nyx_remote_deadbeef",
            "tc qdisc show",
            "tc qdisc show dev br-lan",
            "tc qdisc add dev br-lan handle ffff: ingress",
            "tc qdisc del dev br-lan handle ffff: ingress",
            (
                "tc filter add dev br-lan parent ffff: protocol ip u32 "
                "match ip protocol 6 0xff match ip dst 198.51.100.10/32 "
                "match ip dport 443 0xffff action mirred egress mirror dev wg0"
            ),
            (
                "tc filter add dev br-lan parent ffff: protocol ip u32 "
                "match ip protocol 1 0xff match ip dst 198.51.100.0/24 "
                "action mirred egress mirror dev wg0"
            ),
        ]
        for command in allowed:
            assert validate_router_command(command) == command
        rejected = [
            "",
            "ubus call system board; id",
            "nft list ruleset && id",
            "nft list ruleset | tee /tmp/x",
            "cat /etc/shadow",
            "nft -f /tmp/rules.nft",
            "nft delete table inet other_table",
            "ubus call system board\nnft list ruleset",
            "tc qdisc show dev br-lan; reboot",
            "tc qdisc show dev br lan",
            (
                "tc filter add dev br-lan parent ffff: protocol ip u32 "
                "match ip protocol 6 0xff match ip dst 198.51.100.10/32 "
                "match ip dport 443 0xffff action mirred egress mirror dev wg0; reboot"
            ),
            None,
        ]
        for command in rejected:
            with pytest.raises(ValueError):
                validate_router_command(command)

    def test_ruleset_builder_rejects_invalid_table_and_empty_ports(self):
        with pytest.raises(RemoteInterceptionError):
            build_redirect_ruleset(
                table="bad; table",
                lan_interface="br-lan",
                targets=["198.51.100.10/32"],
                ports=(80,),
                nyx_endpoint="192.0.2.50",
                redirect_port=8082,
                session_tag="deadbeef",
            )
        with pytest.raises(RemoteInterceptionError) as exc:
            build_redirect_ruleset(
                table="nyx_remote_deadbeef",
                lan_interface="br-lan",
                targets=["198.51.100.10/32"],
                ports=(),
                nyx_endpoint="192.0.2.50",
                redirect_port=8082,
                session_tag="deadbeef",
            )
        assert exc.value.code == "no_redirect_ports"


class TestRouterCredentialStore:
    def test_store_rotate_revoke_and_owner_only_permissions(self, tmp_path):
        secret_file = tmp_path / "router.secret"
        store = OpenWrtCredentialStore(secret_file)
        host_key = "ssh-ed25519 " + "A" * 43 + "="
        with pytest.raises(RouterCredentialError):
            store.get_profile("missing")
        assert store.list_profiles() == []
        secrets_store.set_secret("unrelated_key", "keep-me", path=secret_file)
        store.store_profile(
            "r1",
            host="192.0.2.1",
            port=22,
            username="root",
            host_key=host_key,
            password="first-password",
        )
        profile = store.get_profile("r1")
        assert profile.host == "192.0.2.1"
        assert profile.port == 22
        assert profile.username == "root"
        assert profile.password == "first-password"
        assert profile.private_key is None
        assert profile.host_key == host_key
        assert store.list_profiles() == ["r1"]
        raw = secret_file.read_text()
        assert "first-password" in raw
        if os.name != "nt":
            assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600

        store.rotate_profile(
            "r1",
            host="192.0.2.2",
            port=2222,
            username="admin",
            host_key=host_key,
            password="second-password",
        )
        rotated = store.get_profile("r1")
        assert rotated.host == "192.0.2.2"
        assert rotated.port == 2222
        assert rotated.username == "admin"
        assert rotated.password == "second-password"
        raw = secret_file.read_text()
        assert "first-password" not in raw
        assert "second-password" in raw

        private_key = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "fake-key-body\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        )
        store.rotate_profile(
            "r1",
            host="192.0.2.2",
            port=2222,
            username="admin",
            host_key=host_key,
            private_key=private_key,
        )
        key_profile = store.get_profile("r1")
        assert key_profile.password is None
        assert key_profile.private_key == private_key

        removed = store.revoke_profile("r1")
        assert removed >= 4
        assert store.list_profiles() == []
        with pytest.raises(RouterCredentialError):
            store.get_profile("r1")
        assert secret_file.read_text().count("192.0.2.2") == 0
        assert secrets_store.get_secret("unrelated_key", path=secret_file) == "keep-me"

    def test_store_validation_rejects_bad_inputs(self):
        store = OpenWrtCredentialStore()
        host_key = "ssh-ed25519 " + "B" * 43 + "="
        base = {
            "host": "192.0.2.1",
            "port": 22,
            "username": "root",
            "host_key": host_key,
            "password": "pw",
        }
        invalid_overrides = [
            {"name": "bad name"},
            {"name": ""},
            {"name": "x" * 33},
            {"host": "bad host"},
            {"host": "-leading.example"},
            {"port": 0},
            {"port": 65536},
            {"port": True},
            {"port": "22"},
            {"username": "root;id"},
            {"username": ""},
            {"host_key": "not-a-key"},
            {"host_key": "ssh-ed25519 short"},
            {"password": ""},
            {"password": None, "private_key": None},
            {"private_key": "not a pem key"},
        ]
        for override in invalid_overrides:
            kwargs = dict(base)
            name = override.pop("name", "r1")
            kwargs.update(override)
            with pytest.raises(RouterCredentialError):
                store.store_profile(name, **kwargs)
        with pytest.raises(RouterCredentialError):
            store.get_profile("bad name")
        with pytest.raises(RouterCredentialError):
            store.revoke_profile("bad name")
