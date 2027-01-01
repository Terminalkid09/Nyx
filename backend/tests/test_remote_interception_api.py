"""G3 API tests for remote interception scope, network RoE, routers and lifecycle."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select 

from core.remote_interception import (
    RemoteInterceptionError,
    RemoteInterceptionProvider,
    RemoteInterceptionStatus,
    RemoteSessionState,
    RemoteStartRequest,
    RemoteStopRequest,
)
from core.remote_interception.openwrt import OpenWrtInterceptionProvider
from core.remote_interception.router_credentials import OpenWrtCredentialStore
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    NetworkRoEProfile,
    NetworkScopeRule,
    RemoteInterceptionSession,
    RemoteRollbackJournal,
    Session,
)

import api.routes.remote_interception as ri_route


class FakeProvider(RemoteInterceptionProvider):
    def __init__(self, provider_id: str = "wireguard"):
        self._pid = provider_id
        self.started: list[tuple[RemoteStartRequest, object]] = []
        self.fail_code: str | None = None
        self.fail_detail = ""
        self.rollback_calls: list[tuple[uuid.UUID, bool]] = []
        self.rollback_failures: list[str] = []

    @property
    def provider_id(self) -> str:
        return self._pid

    def _caps(self) -> dict:
        return {"supported": True, "kill_switch": True, "fake": True}

    def _status_for(self, row: RemoteInterceptionSession, pending: bool):
        state_map = {
            "starting": RemoteSessionState.STARTING,
            "active": RemoteSessionState.ACTIVE,
            "stopped": RemoteSessionState.STOPPED,
            "failed": RemoteSessionState.FAILED,
            "interrupted": RemoteSessionState.INTERRUPTED,
            "needs_rollback": RemoteSessionState.NEEDS_ROLLBACK,
        }
        snapshot = (
            row.authorization_snapshot
            if isinstance(row.authorization_snapshot, dict)
            else {}
        )
        warnings = []
        if row.status == "needs_rollback":
            warnings.append("router rollback is pending operator confirmation")
        return RemoteInterceptionStatus(
            provider_id=self._pid,
            state=state_map.get(row.status, RemoteSessionState.IDLE),
            session_id=row.session_id,
            remote_session_id=row.id,
            active=row.status == "active",
            targets=list(snapshot.get("targets") or []),
            capabilities={**self._caps(), "mode": "fake"},
            rollback_pending=pending,
            warnings=warnings,
            error_code=row.error_code,
            error=row.error_detail,
        )

    async def _start(self, request: RemoteStartRequest, grant) -> RemoteInterceptionStatus:
        if self.fail_code is not None:
            raise RemoteInterceptionError(self.fail_code, self.fail_detail or "simulated failure")
        self.started.append((request, grant))
        remote_id = uuid.uuid4()
        async with AsyncSessionLocal() as db:
            db.add(
                RemoteInterceptionSession(
                    id=remote_id,
                    provider_id=self._pid,
                    session_id=request.session_id,
                    roe_profile_id=uuid.UUID(str(grant.roe_profile_id)),
                    status="active",
                    authorization_snapshot=grant.snapshot(),
                    provider_config={
                        "kill_switch": True,
                        "mode": "redirect" if self._pid == "openwrt" else "fake",
                        "server_private_key": "MUST_NOT_LEAK",
                    },
                    started_at=datetime.now(timezone.utc),
                )
            )
            await db.commit()
        return RemoteInterceptionStatus(
            provider_id=self._pid,
            state=RemoteSessionState.ACTIVE,
            session_id=request.session_id,
            remote_session_id=remote_id,
            active=True,
            targets=list(grant.targets),
            capabilities={**self._caps(), "mode": "fake"},
            rollback_pending=False,
        )

    async def _stop(self, request: RemoteStopRequest) -> RemoteInterceptionStatus:
        async with AsyncSessionLocal() as db:
            if request.remote_session_id is not None:
                row = await db.get(RemoteInterceptionSession, request.remote_session_id)
                if row is not None and row.provider_id != self._pid:
                    row = None
            else:
                result = await db.execute(
                    select(RemoteInterceptionSession)
                    .where(
                        RemoteInterceptionSession.provider_id == self._pid,
                        RemoteInterceptionSession.session_id == request.session_id,
                        RemoteInterceptionSession.status.in_(
                            ("starting", "active", "interrupted", "needs_rollback")
                        ),
                    )
                    .order_by(RemoteInterceptionSession.created_at.desc())
                    .limit(1)
                )
                row = result.scalars().first()
            if row is None:
                return RemoteInterceptionStatus(
                    provider_id=self._pid,
                    state=RemoteSessionState.STOPPED,
                    session_id=request.session_id,
                    remote_session_id=request.remote_session_id,
                    active=False,
                    capabilities=self._caps(),
                    warnings=["no active session"],
                )
            row.status = "stopped"
            row.error_code = None
            row.error_detail = None
            row.stopped_at = datetime.now(timezone.utc)
            remote_id = row.id
            session_id = row.session_id
            snapshot = (
                row.authorization_snapshot
                if isinstance(row.authorization_snapshot, dict)
                else {}
            )
            await db.commit()
        return RemoteInterceptionStatus(
            provider_id=self._pid,
            state=RemoteSessionState.STOPPED,
            session_id=session_id,
            remote_session_id=remote_id,
            active=False,
            targets=list(snapshot.get("targets") or []),
            capabilities=self._caps(),
            rollback_pending=False,
        )

    async def _status(
        self, session_id: uuid.UUID | None
    ) -> RemoteInterceptionStatus:
        async with AsyncSessionLocal() as db:
            query = select(RemoteInterceptionSession).where(
                RemoteInterceptionSession.provider_id == self._pid
            )
            if session_id is not None:
                query = query.where(RemoteInterceptionSession.session_id == session_id)
            query = query.order_by(
                RemoteInterceptionSession.created_at.desc(),
                RemoteInterceptionSession.id.desc(),
            )
            rows = list((await db.execute(query.limit(1))).scalars().all())
            row = rows[0] if rows else None
            if row is None:
                return RemoteInterceptionStatus(
                    provider_id=self._pid,
                    state=RemoteSessionState.IDLE,
                    session_id=session_id,
                    capabilities=self._caps(),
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
                )
                .scalars()
                .all()
            ) if row.status not in ("starting", "active") else []
        return self._status_for(row, bool(pending))

    async def rollback_session(
        self, remote_session_id: uuid.UUID, *, allow_router: bool = True
    ) -> list[str]:
        self.rollback_calls.append((remote_session_id, allow_router))
        if self.rollback_failures:
            return list(self.rollback_failures)
        async with AsyncSessionLocal() as db:
            row = await db.get(RemoteInterceptionSession, remote_session_id)
            if row is not None:
                row.status = "interrupted"
                row.error_code = None
                row.error_detail = None
                steps = list(
                    (
                        await db.execute(
                            select(RemoteRollbackJournal).where(
                                RemoteRollbackJournal.remote_session_id == remote_session_id
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                for step in steps:
                    if step.status in ("pending", "applied", "failed"):
                        step.status = "reverted"
                        step.error = None
                await db.commit()
        return []

    async def build_peer_config(self, remote_session_id: uuid.UUID) -> str:
        return "[Interface]\nPrivateKey = FAKE-PEER-KEY\n"


@pytest.fixture
async def client():
    from main import app

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as async_client:
        yield async_client


@pytest.fixture
def fake_providers(monkeypatch, tmp_path):
    wireguard = FakeProvider("wireguard")
    openwrt = FakeProvider("openwrt")
    store = OpenWrtCredentialStore(tmp_path / "router.secret")
    monkeypatch.setattr(
        ri_route,
        "_providers_cache",
        {"wireguard": wireguard, "openwrt": openwrt},
    )
    monkeypatch.setattr(ri_route, "_router_store_cache", store)
    return wireguard, openwrt, store


async def _new_engagement_session() -> uuid.UUID:
    session_id = uuid.uuid4()
    async with AsyncSessionLocal() as db:
        db.add(Session(id=session_id, name=f"remote-api-{session_id}"))
        await db.commit()
    return session_id


async def _cleanup(session_id: uuid.UUID, roe_ids: list[uuid.UUID] | None = None) -> None:
    async with AsyncSessionLocal() as db:
        remote_ids = select(RemoteInterceptionSession.id).where(
            RemoteInterceptionSession.session_id == session_id
        )
        await db.execute(
            delete(RemoteRollbackJournal).where(
                RemoteRollbackJournal.remote_session_id.in_(remote_ids)
            )
        )
        await db.execute(
            delete(RemoteInterceptionSession).where(
                RemoteInterceptionSession.session_id == session_id
            )
        )
        await db.execute(
            delete(NetworkScopeRule).where(NetworkScopeRule.session_id == session_id)
        )
        await db.execute(
            delete(NetworkRoEProfile).where(
                NetworkRoEProfile.id.in_(roe_ids or [])
            )
        )
        await db.execute(delete(Session).where(Session.id == session_id))
        await db.commit()


async def _scope_and_roe(
    client: AsyncClient,
    session_id: uuid.UUID,
    *,
    target: str = "198.51.100.0/24",
) -> uuid.UUID:
    scope = await client.post(
        "/api/remote-interception/scope",
        json={
            "session_id": str(session_id),
            "name": "lab include",
            "rule_type": "include",
            "cidr": target,
            "ports": [80, 443],
            "protocols": ["tcp"],
            "order": 0,
        },
    )
    assert scope.status_code == 201, scope.text
    roe = await client.post(
        "/api/remote-interception/roe",
        json={
            "name": "lab network RoE",
            "targets": [target],
            "exclusions": [],
            "ports": [80, 443],
            "protocols": ["tcp"],
            "max_peers": 2,
            "max_sessions": 2,
        },
    )
    assert roe.status_code == 201, roe.text
    payload = roe.json()
    assert payload["signature_valid"] is True
    assert payload["active"] is True
    return uuid.UUID(payload["id"])


def _host_key() -> str:
    return "ssh-ed25519 " + "A" * 43 + "="


class TestRemoteInterceptionProvidersAndGate:
    async def test_providers_list_status_and_gate_denials(
        self, client, fake_providers
    ):
        providers = await client.get("/api/remote-interception/providers")
        assert providers.status_code == 200
        body = providers.json()
        ids = [item["provider_id"] for item in body["providers"]]
        assert ids == ["wireguard", "openwrt"]
        for item in body["providers"]:
            assert item["capabilities"]["kill_switch"] is True
            assert item["state"] == "idle"

        session_id = await _new_engagement_session()
        roe_ids: list[uuid.UUID] = []
        try:
            status = await client.get(
                "/api/remote-interception/status",
                params={"provider_id": "wireguard", "session_id": str(session_id)},
            )
            assert status.status_code == 200
            assert status.json()["state"] == "idle"
            assert status.json()["provider_id"] == "wireguard"

            unknown = await client.get(
                "/api/remote-interception/status", params={"provider_id": "unknown"}
            )
            assert unknown.status_code == 404

            unknown_start = await client.post(
                "/api/remote-interception/start",
                json={
                    "session_id": str(session_id),
                    "roe_profile_id": str(uuid.uuid4()),
                    "provider_id": "unknown",
                    "targets": ["198.51.100.10/32"],
                },
            )
            assert unknown_start.status_code == 404

            missing_roe = await client.post(
                "/api/remote-interception/start",
                json={
                    "session_id": str(session_id),
                    "roe_profile_id": str(uuid.uuid4()),
                    "provider_id": "wireguard",
                    "targets": ["198.51.100.10/32"],
                    "ports": [443],
                    "protocols": ["tcp"],
                },
            )
            assert missing_roe.status_code == 403
            assert "network RoE profile does not exist" in missing_roe.json()["detail"]

            secret_option = await client.post(
                "/api/remote-interception/start",
                json={
                    "session_id": str(session_id),
                    "roe_profile_id": str(uuid.uuid4()),
                    "provider_id": "wireguard",
                    "targets": ["198.51.100.10/32"],
                    "options": {"password": "leak"},
                },
            )
            assert secret_option.status_code == 422
            assert "credentials or secret material" in secret_option.json()["detail"]

            wildcard = await client.post(
                "/api/remote-interception/start",
                json={
                    "session_id": str(session_id),
                    "roe_profile_id": str(uuid.uuid4()),
                    "provider_id": "wireguard",
                    "targets": ["0.0.0.0/0"],
                },
            )
            assert wildcard.status_code == 422

            roe_id = await _scope_and_roe(client, session_id)
            roe_ids.append(roe_id)
            out_of_scope = await client.post(
                "/api/remote-interception/start",
                json={
                    "session_id": str(session_id),
                    "roe_profile_id": str(roe_id),
                    "provider_id": "wireguard",
                    "targets": ["203.0.113.10/32"],
                    "ports": [443],
                    "protocols": ["tcp"],
                },
            )
            assert out_of_scope.status_code == 403

            wrong_port = await client.post(
                "/api/remote-interception/start",
                json={
                    "session_id": str(session_id),
                    "roe_profile_id": str(roe_id),
                    "provider_id": "wireguard",
                    "targets": ["198.51.100.10/32"],
                    "ports": [8080],
                    "protocols": ["tcp"],
                },
            )
            assert wrong_port.status_code == 403
            assert fake_providers[0].started == []
        finally:
            await _cleanup(session_id, roe_ids)


class TestNetworkScopeApi:
    async def test_scope_crud_and_validation(self, client, fake_providers):
        session_id = await _new_engagement_session()
        try:
            created = await client.post(
                "/api/remote-interception/scope",
                json={
                    "session_id": str(session_id),
                    "name": "include lab",
                    "rule_type": "include",
                    "cidr": "198.51.100.10/32",
                    "ports": [443, 80, 443],
                    "protocols": ["TCP"],
                    "order": 2,
                },
            )
            assert created.status_code == 201
            rule = created.json()
            assert rule["cidr"] == "198.51.100.10/32"
            assert rule["ports"] == [80, 443]
            assert rule["protocols"] == ["tcp"]
            assert rule["rule_type"] == "include"
            assert rule["enabled"] is True

            listed = await client.get(
                "/api/remote-interception/scope",
                params={"session_id": str(session_id)},
            )
            assert listed.status_code == 200
            assert [item["id"] for item in listed.json()["rules"]] == [rule["id"]]

            for body, expected in [
                (
                    {
                        "session_id": str(session_id),
                        "name": "bad cidr",
                        "cidr": "not-a-cidr",
                    },
                    400,
                ),
                (
                    {
                        "session_id": str(session_id),
                        "name": "wildcard",
                        "cidr": "0.0.0.0/0",
                    },
                    400,
                ),
                (
                    {
                        "session_id": str(session_id),
                        "name": "bad type",
                        "rule_type": "allow",
                        "cidr": "198.51.100.10/32",
                    },
                    400,
                ),
                (
                    {
                        "session_id": str(session_id),
                        "name": "bad protocol",
                        "cidr": "198.51.100.10/32",
                        "protocols": ["gre"],
                    },
                    400,
                ),
                (
                    {
                        "session_id": str(session_id),
                        "name": "   ",
                        "cidr": "198.51.100.10/32",
                    },
                    400,
                ),
            ]:
                response = await client.post(
                    "/api/remote-interception/scope", json=body
                )
                assert response.status_code == expected, (body, response.text)

            missing_session = await client.post(
                "/api/remote-interception/scope",
                json={
                    "session_id": str(uuid.uuid4()),
                    "name": "missing",
                    "cidr": "198.51.100.10/32",
                },
            )
            assert missing_session.status_code == 404

            deleted = await client.delete(
                f"/api/remote-interception/scope/{rule['id']}"
            )
            assert deleted.status_code == 204
            again = await client.delete(
                f"/api/remote-interception/scope/{rule['id']}"
            )
            assert again.status_code == 404
            listed = await client.get(
                "/api/remote-interception/scope",
                params={"session_id": str(session_id)},
            )
            assert listed.json()["rules"] == []
        finally:
            await _cleanup(session_id)


class TestNetworkRoeApi:
    async def test_network_roe_create_sign_tamper_and_lifecycle(
        self, client, fake_providers
    ):
        session_id = await _new_engagement_session()
        created_ids: list[uuid.UUID] = []
        try:
            created = await client.post(
                "/api/remote-interception/roe",
                json={
                    "name": "lab network RoE",
                    "targets": ["198.51.100.0/24", "198.51.100.0/24"],
                    "exclusions": ["203.0.113.128/25"],
                    "ports": [80, 443],
                    "protocols": ["tcp"],
                    "max_peers": 2,
                    "max_sessions": 3,
                },
            )
            assert created.status_code == 201
            profile = created.json()
            created_ids.append(uuid.UUID(profile["id"]))
            assert profile["targets"] == ["198.51.100.0/24"]
            assert profile["signature_valid"] is True
            assert profile["active"] is True
            assert profile["max_peers"] == 2
            assert profile["max_sessions"] == 3

            listed = await client.get("/api/remote-interception/roe")
            assert listed.status_code == 200
            assert any(
                item["id"] == profile["id"] for item in listed.json()["profiles"]
            )

            deactivated = await client.post(
                f"/api/remote-interception/roe/{profile['id']}/deactivate"
            )
            assert deactivated.status_code == 200
            assert deactivated.json()["active"] is False
            assert deactivated.json()["signature_valid"] is True

            activated = await client.post(
                f"/api/remote-interception/roe/{profile['id']}/activate"
            )
            assert activated.status_code == 200
            assert activated.json()["active"] is True

            async with AsyncSessionLocal() as db:
                row = await db.get(NetworkRoEProfile, uuid.UUID(profile["id"]))
                row.targets = ["198.51.100.0/16"]
                await db.commit()
            tampered = await client.get("/api/remote-interception/roe")
            entry = next(
                item
                for item in tampered.json()["profiles"]
                if item["id"] == profile["id"]
            )
            assert entry["signature_valid"] is False

            for body, expected in [
                (
                    {"name": "bad cidr", "targets": ["nope"]},
                    400,
                ),
                (
                    {"name": "wildcard", "targets": ["0.0.0.0/0"]},
                    400,
                ),
                (
                    {"name": "bad window", "targets": ["198.51.100.0/24"],
                     "window_start": "2026-12-26T10:00:00Z",
                     "window_end": "2026-12-25T10:00:00Z"},
                    400,
                ),
                (
                    {"name": "bad protocol", "targets": ["198.51.100.0/24"],
                     "protocols": ["gre"]},
                    400,
                ),
                (
                    {"name": "no targets", "targets": []},
                    422,
                ),
            ]:
                response = await client.post(
                    "/api/remote-interception/roe", json=body
                )
                assert response.status_code == expected, (body, response.text)

            deleted = await client.delete(
                f"/api/remote-interception/roe/{profile['id']}"
            )
            assert deleted.status_code == 204
            again = await client.delete(
                f"/api/remote-interception/roe/{profile['id']}"
            )
            assert again.status_code == 404
            created_ids.clear()
        finally:
            await _cleanup(session_id, created_ids)


class TestRouterProfilesApi:
    async def test_router_profiles_never_expose_secrets(
        self, client, monkeypatch, tmp_path
    ):
        store = OpenWrtCredentialStore(tmp_path / "router.secret")
        openwrt = OpenWrtInterceptionProvider(credential_store=store)
        monkeypatch.setattr(
            ri_route,
            "_providers_cache",
            {"wireguard": FakeProvider("wireguard"), "openwrt": openwrt},
        )
        monkeypatch.setattr(ri_route, "_router_store_cache", store)
        secret = "super-secret-password"
        private_key = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "secret-body\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        )
        created = await client.post(
            "/api/remote-interception/routers",
            json={
                "name": "lab-router",
                "host": "127.0.0.1",
                "port": 1,
                "username": "root",
                "host_key": _host_key(),
                "password": secret,
            },
        )
        assert created.status_code == 201, created.text
        metadata = created.json()
        assert metadata == {
            "name": "lab-router",
            "host": "127.0.0.1",
            "port": 1,
            "username": "root",
            "auth_mode": "password",
            "has_password": True,
            "has_private_key": False,
        }
        assert secret not in created.text
        assert _host_key() not in created.text

        listed = await client.get("/api/remote-interception/routers")
        assert listed.status_code == 200
        assert listed.json()["routers"][0]["name"] == "lab-router"
        assert secret not in listed.text
        assert _host_key() not in listed.text

        rotated = await client.put(
            "/api/remote-interception/routers/lab-router",
            json={
                "host": "127.0.0.2",
                "port": 1,
                "username": "admin",
                "host_key": _host_key(),
                "private_key": private_key,
            },
        )
        assert rotated.status_code == 200, rotated.text
        assert rotated.json()["auth_mode"] == "private_key"
        assert rotated.json()["has_password"] is False
        assert rotated.json()["has_private_key"] is True
        assert "secret-body" not in rotated.text
        assert "PRIVATE KEY" not in rotated.text

        probe = await client.post(
            "/api/remote-interception/routers",
            json={
                "name": "probe-router",
                "host": "127.0.0.1",
                "port": 1,
                "username": "root",
                "host_key": _host_key(),
                "password": "probe-password",
            },
        )
        assert probe.status_code == 201, probe.text
        capabilities = await client.post(
            "/api/remote-interception/routers/probe-router/capabilities"
        )
        assert capabilities.status_code == 200
        caps = capabilities.json()
        assert caps["supported"] is False
        assert caps["reason"] == "ssh_connect_failed"

        for body, expected in [
            (
                {
                    "name": "bad name",
                    "host": "127.0.0.1",
                    "port": 22,
                    "username": "root",
                    "host_key": _host_key(),
                    "password": "pw",
                },
                400,
            ),
            (
                {
                    "name": "no-auth",
                    "host": "127.0.0.1",
                    "port": 22,
                    "username": "root",
                    "host_key": _host_key(),
                },
                400,
            ),
            (
                {
                    "name": "bad-key",
                    "host": "127.0.0.1",
                    "port": 22,
                    "username": "root",
                    "host_key": "not-a-key",
                    "password": "pw",
                },
                400,
            ),
            (
                {
                    "name": "bad-host",
                    "host": "bad host",
                    "port": 22,
                    "username": "root",
                    "host_key": _host_key(),
                    "password": "pw",
                },
                400,
            ),
        ]:
            response = await client.post(
                "/api/remote-interception/routers", json=body
            )
            assert response.status_code == expected, (body, response.text)

        deleted = await client.delete("/api/remote-interception/routers/lab-router")
        assert deleted.status_code == 204
        again = await client.delete("/api/remote-interception/routers/lab-router")
        assert again.status_code == 404
        probe_deleted = await client.delete(
            "/api/remote-interception/routers/probe-router"
        )
        assert probe_deleted.status_code == 204


class TestRemoteLifecycleApi:
    async def test_start_status_sessions_peer_config_and_stop(
        self, client, fake_providers
    ):
        wireguard, _openwrt, _store = fake_providers
        session_id = await _new_engagement_session()
        roe_id = await _scope_and_roe(client, session_id)
        try:
            started = await client.post(
                "/api/remote-interception/start",
                json={
                    "session_id": str(session_id),
                    "roe_profile_id": str(roe_id),
                    "provider_id": "wireguard",
                    "targets": ["198.51.100.10/32"],
                    "ports": [80, 443],
                    "protocols": ["tcp"],
                    "options": {"interface": "wg0"},
                },
            )
            assert started.status_code == 200, started.text
            start_body = started.json()
            assert start_body["state"] == "active"
            assert start_body["active"] is True
            assert start_body["provider_id"] == "wireguard"
            assert start_body["targets"] == ["198.51.100.10/32"]
            assert start_body["capabilities"]["kill_switch"] is True
            remote_id = start_body["remote_session_id"]
            assert wireguard.started
            request, grant = wireguard.started[0]
            assert request.options == {"interface": "wg0"}
            assert grant.targets == ("198.51.100.10/32",)
            assert grant.ports == (80, 443)
            assert grant.protocols == ("tcp",)

            status = await client.get(
                "/api/remote-interception/status",
                params={"provider_id": "wireguard", "session_id": str(session_id)},
            )
            assert status.status_code == 200
            assert status.json()["state"] == "active"
            assert status.json()["remote_session_id"] == remote_id

            sessions = await client.get(
                "/api/remote-interception/sessions",
                params={"session_id": str(session_id)},
            )
            assert sessions.status_code == 200
            items = sessions.json()["sessions"]
            assert len(items) == 1
            item = items[0]
            assert item["id"] == remote_id
            assert item["status"] == "active"
            assert item["targets"] == ["198.51.100.10/32"]
            assert item["provider_config"]["kill_switch"] is True
            assert "MUST_NOT_LEAK" not in json.dumps(item)

            peer_config = await client.get(
                f"/api/remote-interception/sessions/{remote_id}/peer-config"
            )
            assert peer_config.status_code == 200
            assert "- no-store" not in peer_config.headers["cache-control"]
            assert "no-store" in peer_config.headers["cache-control"]
            assert "FAKE-PEER-KEY" in peer_config.json()["config"]

            stopped = await client.post(
                "/api/remote-interception/stop",
                json={
                    "session_id": str(session_id),
                    "provider_id": "wireguard",
                    "remote_session_id": remote_id,
                    "reason": "done",
                },
            )
            assert stopped.status_code == 200
            assert stopped.json()["state"] == "stopped"
            assert stopped.json()["active"] is False

            again = await client.post(
                "/api/remote-interception/stop",
                json={"session_id": str(session_id), "provider_id": "wireguard"},
            )
            assert again.status_code == 200
            assert again.json()["state"] == "stopped"
            assert again.json()["warnings"] == ["no active session"]
        finally:
            await _cleanup(session_id, [roe_id])

    async def test_start_error_mapping_and_sanitization(
        self, client, fake_providers
    ):
        wireguard, _openwrt, _store = fake_providers
        session_id = await _new_engagement_session()
        roe_id = await _scope_and_roe(client, session_id)
        try:
            body = {
                "session_id": str(session_id),
                "roe_profile_id": str(roe_id),
                "provider_id": "wireguard",
                "targets": ["198.51.100.10/32"],
                "ports": [443],
                "protocols": ["tcp"],
            }
            for code, status_code in [
                ("router_conflict", 409),
                ("firewall_conflict", 409),
                ("interface_in_use", 409),
                ("capability_unsupported", 400),
                ("invalid_options", 400),
                ("router_profile_missing", 400),
                ("ssh_auth_failed", 502),
                ("ssh_host_key_mismatch", 502),
                ("router_command_failed", 502),
                ("provider_error", 500),
            ]:
                wireguard.fail_code = code
                wireguard.fail_detail = "router says password=topsecret"
                response = await client.post(
                    "/api/remote-interception/start", json=body
                )
                assert response.status_code == status_code, (code, response.text)
                assert code not in response.text
                assert "topsecret" not in response.text
                assert "password=[REDACTED]" in response.json()["detail"]
            assert wireguard.started == []
        finally:
            await _cleanup(session_id, [roe_id])

    async def test_confirm_rollback_success_failure_and_not_found(
        self, client, fake_providers
    ):
        wireguard, _openwrt, _store = fake_providers
        session_id = await _new_engagement_session()
        roe_id = await _scope_and_roe(client, session_id)

        async def make_pending_session(step_status: str = "applied") -> uuid.UUID:
            remote_id = uuid.uuid4()
            async with AsyncSessionLocal() as db:
                db.add(
                    RemoteInterceptionSession(
                        id=remote_id,
                        provider_id="wireguard",
                        session_id=session_id,
                        roe_profile_id=roe_id,
                        status="needs_rollback",
                        authorization_snapshot={"targets": ["198.51.100.10/32"]},
                        provider_config={"interface": "wg0", "kill_switch": True},
                        error_code="remote_rollback_required",
                    )
                )
                await db.flush()
                db.add(
                    RemoteRollbackJournal(
                        id=uuid.uuid4(),
                        remote_session_id=remote_id,
                        step_order=1,
                        operation="create",
                        resource_type="router_nft_table",
                        resource_ref="inet nyx_remote_deadbeef",
                        before_state={"existed": False},
                        applied_state={"table": "nyx_remote_deadbeef"},
                        status=step_status,
                    )
                )
                await db.commit()
            return remote_id

        try:
            missing = await client.post(
                f"/api/remote-interception/rollback/{uuid.uuid4()}/confirm"
            )
            assert missing.status_code == 404

            remote_id = await make_pending_session()
            confirmed = await client.post(
                f"/api/remote-interception/rollback/{remote_id}/confirm"
            )
            assert confirmed.status_code == 200
            assert confirmed.json()["confirmed"] is True
            assert confirmed.json()["failures"] == []
            assert confirmed.json()["pending_steps"] == 0
            assert wireguard.rollback_calls == [(remote_id, True)]
            async with AsyncSessionLocal() as db:
                row = await db.get(RemoteInterceptionSession, remote_id)
                assert row.status == "interrupted"
                steps = list(
                    (
                        await db.execute(
                            select(RemoteRollbackJournal).where(
                                RemoteRollbackJournal.remote_session_id == remote_id
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert steps[0].status == "reverted"

            failing_id = await make_pending_session("failed")
            wireguard.rollback_failures = ["router_nft_table: ssh_connect_failed"]
            failed = await client.post(
                f"/api/remote-interception/rollback/{failing_id}/confirm"
            )
            assert failed.status_code == 200
            payload = failed.json()
            assert payload["confirmed"] is False
            assert payload["failures"] == ["router_nft_table: ssh_connect_failed"]
            assert payload["pending_steps"] == 1
            async with AsyncSessionLocal() as db:
                row = await db.get(RemoteInterceptionSession, failing_id)
                assert row.status == "needs_rollback"
                assert row.error_code == "rollback_failed"
        finally:
            await _cleanup(session_id, [roe_id])
