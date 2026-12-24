"""G0 remote interception contract, fail-closed authorization and journal tests."""
from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import and_, delete, or_, select

from core.authorization import authorize_network_start
from core.config import settings
from core.remote_interception import (
    RemoteInterceptionAuthorizationError,
    RemoteInterceptionError,
    RemoteInterceptionProvider,
    RemoteInterceptionStatus,
    RemoteSessionState,
    RemoteStartRequest,
    RemoteStopRequest,
)
from core.roe import (
    NetworkRoEPolicy,
    network_policy_allows,
    network_policy_from_model,
    sign_network_policy,
    verify_network_policy,
)
from core.scope import (
    NetworkScopeError,
    check_network_scope,
    check_scope,
    network_contains,
    network_overlaps,
    normalize_network_cidrs,
    normalize_network_ports,
    normalize_network_protocols,
)
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    NetworkRoEProfile,
    NetworkScopeRule,
    RemoteInterceptionSession,
    RemoteRollbackJournal,
    Session,
)


def _policy_fields(**overrides) -> dict:
    fields = {
        "name": "remote-engagement",
        "targets": ["198.51.100.0/24"],
        "exclusions": ["203.0.113.0/24"],
        "ports": [],
        "protocols": [],
        "window_start": None,
        "window_end": None,
        "max_peers": 4,
        "max_sessions": 2,
    }
    fields.update(overrides)
    return fields


def _signed_fields(**overrides) -> dict:
    fields = _policy_fields(**overrides)
    fields["signature"] = sign_network_policy(settings.secret_key, **fields)
    return fields


def _policy(**overrides) -> NetworkRoEPolicy:
    fields = _signed_fields(**overrides)
    return NetworkRoEPolicy(
        id="network-policy",
        name=fields["name"],
        targets=tuple(fields["targets"]),
        exclusions=tuple(fields["exclusions"]),
        ports=tuple(fields["ports"]),
        protocols=tuple(fields["protocols"]),
        window_start=fields["window_start"],
        window_end=fields["window_end"],
        max_peers=fields["max_peers"],
        max_sessions=fields["max_sessions"],
        signature=fields["signature"],
    )


def _rule(**overrides) -> SimpleNamespace:
    data = {
        "enabled": True,
        "name": "rule",
        "rule_type": "include",
        "cidr": "198.51.100.0/24",
        "ports": [],
        "protocols": [],
    }
    data.update(overrides)
    return SimpleNamespace(**data)


async def _create_authorization(
    *,
    scope_rules=None,
    profile_overrides=None,
    active: bool = True,
    session_exists: bool = True,
):
    session_id = uuid.uuid4()
    profile_id = uuid.uuid4()
    fields = _policy_fields(**(profile_overrides or {}))
    signature = sign_network_policy(settings.secret_key, **fields)
    if scope_rules is None:
        scope_rules = [
            {
                "name": "lab-scope",
                "rule_type": "include",
                "cidr": "198.51.100.0/24",
            }
        ]
    async with AsyncSessionLocal() as db:
        if session_exists:
            db.add(Session(id=session_id, name=f"remote-{session_id}"))
            await db.flush()
            for index, rule in enumerate(scope_rules):
                db.add(
                    NetworkScopeRule(
                        id=uuid.uuid4(),
                        session_id=session_id
                        if rule.get("session_scoped", True)
                        else None,
                        enabled=rule.get("enabled", True),
                        name=rule.get("name", f"rule-{index}"),
                        rule_type=rule.get("rule_type", "include"),
                        cidr=rule.get("cidr", "198.51.100.0/24"),
                        ports=rule.get("ports", []),
                        protocols=rule.get("protocols", []),
                        order=index,
                    )
                )
        db.add(
            NetworkRoEProfile(
                id=profile_id,
                signature=signature,
                active=active,
                **fields,
            )
        )
        await db.commit()
    return session_id, profile_id


async def _cleanup(session_id, profile_id) -> None:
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
            delete(NetworkScopeRule).where(
                or_(
                    NetworkScopeRule.session_id == session_id,
                    and_(
                        NetworkScopeRule.session_id.is_(None),
                        NetworkScopeRule.name == "global-scope",
                    ),
                )
            )
        )
        await db.execute(
            delete(NetworkRoEProfile).where(NetworkRoEProfile.id == profile_id)
        )
        await db.execute(delete(Session).where(Session.id == session_id))
        await db.commit()


class TestNetworkScope:
    def test_scope_denies_without_explicit_include_rule(self):
        target = ["198.51.100.10/32"]
        assert check_network_scope(target, []).reason == "no_scope"
        assert (
            check_network_scope(
                target, [_rule(rule_type="exclude", cidr="203.0.113.0/24")]
            ).reason
            == "no_scope"
        )
        assert (
            check_network_scope(target, [_rule(enabled=False)]).reason == "no_scope"
        )

    def test_scope_requires_full_containment_and_honours_exclusions(self):
        allowed = check_network_scope(["198.51.100.10"], [_rule()])
        assert allowed.allowed is True
        assert allowed.matched_rules == ("rule",)

        broader = check_network_scope(["198.51.0.0/16"], [_rule()])
        assert broader.allowed is False and broader.reason == "out_of_scope"

        excluded = check_network_scope(
            ["198.51.100.130/32"],
            [
                _rule(),
                _rule(
                    name="exclude-lab",
                    rule_type="exclude",
                    cidr="198.51.100.128/25",
                ),
            ],
        )
        assert excluded.allowed is False
        assert excluded.reason == "excluded"
        assert excluded.rule_name == "exclude-lab"

        other_exclusion = check_network_scope(
            ["198.51.100.10/32"],
            [
                _rule(),
                _rule(
                    name="exclude-other",
                    rule_type="exclude",
                    cidr="203.0.113.0/24",
                ),
            ],
        )
        assert other_exclusion.allowed is True

        cross_family = check_network_scope(["2001:db8::1/128"], [_rule()])
        assert cross_family.allowed is False and cross_family.reason == "out_of_scope"

    def test_scope_intersects_ports_and_protocols(self):
        rule = _rule(ports=[80, 443], protocols=["tcp", "udp"])
        any_request = check_network_scope(["198.51.100.0/24"], [rule])
        assert any_request.allowed is True
        assert any_request.ports == (80, 443)
        assert any_request.protocols == ("tcp", "udp")

        narrowed = check_network_scope(
            ["198.51.100.0/24"],
            [rule],
            ports=[443, 80],
            protocols=["udp"],
        )
        assert narrowed.allowed is True
        assert narrowed.ports == (80, 443)
        assert narrowed.protocols == ("udp",)

        denied_port = check_network_scope(
            ["198.51.100.0/24"], [rule], ports=[8080]
        )
        assert denied_port.allowed is False
        assert denied_port.reason == "port_not_authorized"

        denied_protocol = check_network_scope(
            ["198.51.100.0/24"], [rule], protocols=["icmp"]
        )
        assert denied_protocol.allowed is False
        assert denied_protocol.reason == "protocol_not_authorized"

    def test_invalid_scope_and_target_values_fail_closed(self):
        assert check_network_scope(["not-a-cidr"], [_rule()]).reason == "invalid_target"
        assert check_network_scope(["0.0.0.0/0"], [_rule()]).reason == "invalid_target"
        assert check_network_scope(["::/0"], [_rule()]).reason == "invalid_target"
        assert (
            check_network_scope(["198.51.100.0/24"], [_rule(cidr="bad")]).reason
            == "invalid_scope_rule"
        )
        assert (
            check_network_scope(
                ["198.51.100.0/24"], [_rule(rule_type="maybe")]
            ).reason
            == "invalid_scope_rule"
        )

    def test_network_helpers_and_legacy_scope_stay_separate(self):
        assert normalize_network_cidrs(["198.51.100.7/24"]) == ["198.51.100.0/24"]
        assert normalize_network_ports([443, 80, 80]) == [80, 443]
        assert normalize_network_protocols(["TCP", "udp", "tcp"]) == ["tcp", "udp"]
        assert network_contains("198.51.100.0/24", "198.51.100.10/32") is True
        assert network_contains("198.51.100.0/25", "198.51.100.0/24") is False
        assert network_overlaps("198.51.100.0/24", "198.51.100.128/25") is True
        assert network_overlaps("198.51.100.0/24", "203.0.113.0/24") is False
        with pytest.raises(NetworkScopeError):
            normalize_network_cidrs(["0.0.0.0/0"])
        with pytest.raises(NetworkScopeError):
            normalize_network_ports([0])
        with pytest.raises(NetworkScopeError):
            normalize_network_protocols(["sctp"])
        assert check_scope("https://example.com/", []) == (True, None, None)


class TestNetworkRoeSigning:
    def test_signature_roundtrip_and_field_tampering(self):
        policy = _policy()
        assert verify_network_policy(policy, settings.secret_key) is True
        assert verify_network_policy(policy, "wrong-secret") is False
        tampered_fields = {
            "targets": ("203.0.113.0/24",),
            "exclusions": (),
            "ports": (443,),
            "protocols": ("tcp",),
            "max_peers": 99,
            "max_sessions": 99,
            "window_start": datetime.now(timezone.utc),
        }
        for key, value in tampered_fields.items():
            assert verify_network_policy(
                replace(policy, **{key: value}), settings.secret_key
            ) is False

    def test_naive_and_aware_windows_sign_identically(self):
        aware = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        naive = datetime(2026, 1, 1, 12, 0)
        first = _policy_fields(window_start=aware, window_end=aware)
        second = _policy_fields(window_start=naive, window_end=naive)
        assert sign_network_policy(settings.secret_key, **first) == sign_network_policy(
            settings.secret_key, **second
        )


class TestNetworkPolicy:
    def test_policy_allows_subnets_and_honours_limits(self):
        policy = _policy(max_peers=2, max_sessions=1)
        assert network_policy_allows(policy, ["198.51.100.10/32"]) == (True, None)
        assert network_policy_allows(policy, ["198.51.0.0/16"]) == (
            False,
            "not_targeted",
        )
        assert network_policy_allows(policy, ["192.0.2.10/32"]) == (
            False,
            "not_targeted",
        )
        assert network_policy_allows(policy, ["203.0.113.130/32"]) == (
            False,
            "excluded",
        )
        assert network_policy_allows(
            policy, ["198.51.100.10/32"], peer_count=3
        ) == (False, "peer_limit_exceeded")
        assert network_policy_allows(
            policy, ["198.51.100.10/32"], active_sessions=1
        ) == (False, "session_limit_exceeded")

    def test_policy_window_and_exclusions(self):
        now = datetime.now(timezone.utc)
        expired = _policy(
            window_start=now - timedelta(hours=2),
            window_end=now - timedelta(hours=1),
        )
        assert network_policy_allows(expired, ["198.51.100.10/32"], now=now) == (
            False,
            "outside_window",
        )
        excluding = _policy(exclusions=["198.51.100.128/25"])
        assert network_policy_allows(
            excluding, ["198.51.100.130/32"], now=now
        ) == (False, "excluded")
        assert network_policy_allows(
            excluding, ["198.51.100.10/32"], now=now
        ) == (True, None)


class TestAuthorizeNetworkStart:
    async def test_valid_authorization_returns_frozen_grant(self):
        session_id, profile_id = await _create_authorization(
            scope_rules=[
                {
                    "name": "lab-scope",
                    "rule_type": "include",
                    "cidr": "198.51.100.0/24",
                    "ports": [80, 443],
                    "protocols": ["tcp", "udp"],
                }
            ],
            profile_overrides={
                "ports": [443],
                "protocols": ["tcp"],
                "max_peers": 3,
                "max_sessions": 1,
            },
        )
        try:
            result = await authorize_network_start(
                session_id=str(session_id),
                roe_profile_id=str(profile_id),
                targets=["198.51.100.10"],
            )
            assert result.allowed is True
            assert result.grant is not None
            grant = result.grant
            assert grant.session_id == str(session_id)
            assert grant.roe_profile_id == str(profile_id)
            assert grant.roe_profile_name == "remote-engagement"
            assert grant.targets == ("198.51.100.10/32",)
            assert grant.ports == (443,)
            assert grant.protocols == ("tcp",)
            assert grant.peer_limit == 3
            assert grant.session_limit == 1
            assert grant.matched_scope_rules == ("lab-scope",)
            assert grant.snapshot()["targets"] == ["198.51.100.10/32"]
            assert grant.snapshot()["ports"] == [443]
        finally:
            await _cleanup(session_id, profile_id)

    async def test_missing_invalid_and_unknown_context_is_denied(self):
        assert (
            await authorize_network_start(
                session_id=None,
                roe_profile_id=uuid.uuid4(),
                targets=["198.51.100.10/32"],
            )
        ).reason == "missing_session"
        assert (
            await authorize_network_start(
                session_id="not-a-uuid",
                roe_profile_id=uuid.uuid4(),
                targets=["198.51.100.10/32"],
            )
        ).reason == "invalid_session"
        assert (
            await authorize_network_start(
                session_id=uuid.uuid4(),
                roe_profile_id="not-a-uuid",
                targets=["198.51.100.10/32"],
            )
        ).reason == "invalid_roe_profile"
        assert (
            await authorize_network_start(
                session_id=uuid.uuid4(),
                roe_profile_id=uuid.uuid4(),
                targets=["198.51.100.10/32"],
            )
        ).reason == "session_not_found"
        assert (
            await authorize_network_start(
                session_id=uuid.uuid4(),
                roe_profile_id=None,
                targets=["198.51.100.10/32"],
            )
        ).reason == "missing_roe_profile"
        assert (
            await authorize_network_start(
                session_id=uuid.uuid4(),
                roe_profile_id=uuid.uuid4(),
                targets=["198.51.100.10/32"],
            )
        ).reason == "session_not_found"

    async def test_missing_profile_inactive_and_tampered_profiles_fail(self):
        session_id, profile_id = await _create_authorization(
            scope_rules=[], session_exists=True
        )
        try:
            missing_profile = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=uuid.uuid4(),
                targets=["198.51.100.10/32"],
            )
            assert missing_profile.reason == "roe_not_found"
            no_scope = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            assert no_scope.reason == "no_scope"
        finally:
            await _cleanup(session_id, profile_id)

        session_id, profile_id = await _create_authorization(active=False)
        try:
            inactive = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            assert inactive.reason == "roe_inactive"
        finally:
            await _cleanup(session_id, profile_id)

        session_id, profile_id = await _create_authorization()
        try:
            async with AsyncSessionLocal() as db:
                row = await db.get(NetworkRoEProfile, profile_id)
                row.targets = ["203.0.113.0/24"]
                await db.commit()
            tampered = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            assert tampered.reason == "invalid_signature"
        finally:
            await _cleanup(session_id, profile_id)

    async def test_out_of_window_exclusion_and_scope_denials(self):
        now = datetime.now(timezone.utc)
        session_id, profile_id = await _create_authorization(
            profile_overrides={
                "window_start": now - timedelta(hours=2),
                "window_end": now - timedelta(hours=1),
            }
        )
        try:
            expired = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            assert expired.reason == "outside_window"
        finally:
            await _cleanup(session_id, profile_id)

        session_id, profile_id = await _create_authorization(
            profile_overrides={"exclusions": ["198.51.100.128/25"]}
        )
        try:
            excluded = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.130/32"],
            )
            assert excluded.reason == "excluded"
            scope_denied = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["203.0.113.10/32"],
            )
            assert scope_denied.reason == "out_of_scope"
            wildcard_denied = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["0.0.0.0/0"],
            )
            assert wildcard_denied.reason == "invalid_request"
        finally:
            await _cleanup(session_id, profile_id)

    async def test_global_scope_rules_and_peer_limit(self):
        session_id, profile_id = await _create_authorization(
            scope_rules=[
                {
                    "name": "global-scope",
                    "rule_type": "include",
                    "cidr": "198.51.100.0/24",
                    "session_scoped": False,
                }
            ],
            profile_overrides={"max_peers": 1},
        )
        try:
            too_many_peers = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
                peer_count=2,
            )
            assert too_many_peers.reason == "peer_limit_exceeded"
            allowed = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
                peer_count=1,
            )
            assert allowed.allowed is True
            assert allowed.grant.matched_scope_rules == ("global-scope",)
        finally:
            await _cleanup(session_id, profile_id)

    async def test_active_session_limit_blocks_start_until_stopped(self):
        session_id, profile_id = await _create_authorization(
            profile_overrides={"max_sessions": 1}
        )
        remote_id = uuid.uuid4()
        try:
            async with AsyncSessionLocal() as db:
                db.add(
                    RemoteInterceptionSession(
                        id=remote_id,
                        provider_id="test-provider",
                        session_id=session_id,
                        roe_profile_id=profile_id,
                        status="active",
                        authorization_snapshot={},
                        provider_config={},
                    )
                )
                await db.commit()
            blocked = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            assert blocked.reason == "session_limit_exceeded"
            async with AsyncSessionLocal() as db:
                row = await db.get(RemoteInterceptionSession, remote_id)
                row.status = "stopped"
                await db.commit()
            allowed = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            assert allowed.allowed is True
        finally:
            await _cleanup(session_id, profile_id)

    async def test_request_ports_and_protocols_are_intersected(self):
        session_id, profile_id = await _create_authorization(
            scope_rules=[
                {
                    "name": "lab-scope",
                    "rule_type": "include",
                    "cidr": "198.51.100.0/24",
                    "ports": [80, 443],
                    "protocols": ["tcp", "udp"],
                }
            ],
            profile_overrides={"ports": [443], "protocols": ["tcp"]},
        )
        try:
            allowed = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
                ports=[443],
                protocols=["tcp"],
            )
            assert allowed.allowed is True
            assert allowed.grant.ports == (443,)
            assert allowed.grant.protocols == ("tcp",)

            denied_port = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
                ports=[80],
            )
            assert denied_port.reason == "port_not_authorized"

            denied_protocol = await authorize_network_start(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
                protocols=["udp"],
            )
            assert denied_protocol.reason == "protocol_not_authorized"
        finally:
            await _cleanup(session_id, profile_id)


class RecordingProvider(RemoteInterceptionProvider):
    def __init__(self, *, fail_start=None, fail_stop=None):
        self.start_calls = []
        self.stop_calls = []
        self.status_calls = []
        self.fail_start = fail_start
        self.fail_stop = fail_stop

    @property
    def provider_id(self) -> str:
        return "test-provider"

    async def _start(self, request, grant):
        self.start_calls.append((request, grant))
        if self.fail_start is not None:
            raise self.fail_start
        return RemoteInterceptionStatus(
            provider_id=self.provider_id,
            state=RemoteSessionState.ACTIVE,
            session_id=request.session_id,
            active=True,
            targets=list(grant.targets),
            capabilities={"redirect": True},
        )

    async def _stop(self, request):
        self.stop_calls.append(request)
        if self.fail_stop is not None:
            raise self.fail_stop
        return RemoteInterceptionStatus(
            provider_id=self.provider_id,
            state=RemoteSessionState.STOPPED,
            session_id=request.session_id,
            active=False,
        )

    async def _status(self, session_id):
        self.status_calls.append(session_id)
        return RemoteInterceptionStatus(
            provider_id=self.provider_id,
            state=RemoteSessionState.IDLE,
            session_id=session_id,
            capabilities={"redirect": True, "span": False},
        )


def _capture_audit(monkeypatch):
    events = []

    def _record(**kwargs):
        events.append(kwargs)

    monkeypatch.setattr("core.remote_interception.contract.log_audit", _record)
    return events


class TestProviderContract:
    async def test_start_without_scope_never_reaches_provider(self, monkeypatch):
        events = _capture_audit(monkeypatch)
        session_id, profile_id = await _create_authorization(scope_rules=[])
        provider = RecordingProvider()
        try:
            request = RemoteStartRequest(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            with pytest.raises(RemoteInterceptionAuthorizationError) as exc:
                await provider.start(request)
            assert exc.value.code == "no_scope"
            assert provider.start_calls == []
            assert events[-1]["result"] == "denied"
            assert events[-1]["detail"] == "no_scope"
        finally:
            await _cleanup(session_id, profile_id)

    async def test_start_without_roe_or_session_never_reaches_provider(self, monkeypatch):
        _capture_audit(monkeypatch)
        provider = RecordingProvider()
        request = RemoteStartRequest(
            session_id=uuid.uuid4(),
            roe_profile_id=uuid.uuid4(),
            targets=["198.51.100.10/32"],
        )
        with pytest.raises(RemoteInterceptionAuthorizationError) as exc:
            await provider.start(request)
        assert exc.value.code == "session_not_found"
        assert provider.start_calls == []

    async def test_start_with_valid_grant_passes_effective_scope(self, monkeypatch):
        events = _capture_audit(monkeypatch)
        session_id, profile_id = await _create_authorization(
            scope_rules=[
                {
                    "name": "lab-scope",
                    "rule_type": "include",
                    "cidr": "198.51.100.0/24",
                    "ports": [80, 443],
                    "protocols": ["tcp", "udp"],
                }
            ],
            profile_overrides={"ports": [443], "protocols": ["tcp"]},
        )
        provider = RecordingProvider()
        try:
            request = RemoteStartRequest(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            status = await provider.start(request)
            assert status.state == RemoteSessionState.ACTIVE
            assert status.active is True
            assert status.targets == ["198.51.100.10/32"]
            assert len(provider.start_calls) == 1
            _, grant = provider.start_calls[0]
            assert grant.targets == ("198.51.100.10/32",)
            assert grant.ports == (443,)
            assert grant.protocols == ("tcp",)
            assert [event["result"] for event in events] == ["authorized", "success"]
        finally:
            await _cleanup(session_id, profile_id)

    async def test_provider_failure_is_sanitized_and_audited(self, monkeypatch):
        events = _capture_audit(monkeypatch)
        session_id, profile_id = await _create_authorization()
        provider = RecordingProvider(fail_start=RuntimeError("password=topsecret"))
        try:
            request = RemoteStartRequest(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(request)
            assert exc.value.code == "provider_error"
            assert "topsecret" not in str(exc.value)
            assert events[-1]["result"] == "failed"
            assert events[-1]["detail"] == "provider_error"
        finally:
            await _cleanup(session_id, profile_id)

        provider = RecordingProvider(
            fail_start=RemoteInterceptionError("capability_unsupported", "SPAN unavailable")
        )
        session_id, profile_id = await _create_authorization()
        try:
            request = RemoteStartRequest(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=["198.51.100.10/32"],
            )
            with pytest.raises(RemoteInterceptionError) as exc:
                await provider.start(request)
            assert exc.value.code == "capability_unsupported"
            assert events[-1]["detail"] == "capability_unsupported"
        finally:
            await _cleanup(session_id, profile_id)

    async def test_stop_works_after_authorization_expires(self, monkeypatch):
        events = _capture_audit(monkeypatch)
        session_id, profile_id = await _create_authorization()
        provider = RecordingProvider()
        try:
            async with AsyncSessionLocal() as db:
                row = await db.get(NetworkRoEProfile, profile_id)
                row.active = False
                await db.commit()
            status = await provider.stop(
                RemoteStopRequest(session_id=session_id, reason="operator stop")
            )
            assert status.state == RemoteSessionState.STOPPED
            assert status.active is False
            assert len(provider.stop_calls) == 1
            assert events[-1]["action"] == "remote_interception.stop"
            assert events[-1]["result"] == "success"
        finally:
            await _cleanup(session_id, profile_id)

    async def test_status_returns_capabilities_without_authorization(self, monkeypatch):
        _capture_audit(monkeypatch)
        provider = RecordingProvider()
        session_id = uuid.uuid4()
        status = await provider.status(session_id)
        assert status.state == RemoteSessionState.IDLE
        assert status.capabilities == {"redirect": True, "span": False}
        assert provider.status_calls == [session_id]

        class WrongProviderId(RecordingProvider):
            @property
            def provider_id(self) -> str:
                return "other-provider"

            async def _status(self, session_id):
                return RemoteInterceptionStatus(
                    provider_id="test-provider", state=RemoteSessionState.IDLE
                )

        with pytest.raises(ValueError):
            await WrongProviderId().status(session_id)

        class FailingStatusProvider(RecordingProvider):
            async def _status(self, session_id):
                raise RuntimeError("token=topsecret")

        with pytest.raises(RemoteInterceptionError) as exc:
            await FailingStatusProvider().status(session_id)
        assert exc.value.code == "provider_error"
        assert "topsecret" not in str(exc.value)

    def test_lifecycle_methods_cannot_be_overridden_or_reassigned(self):
        provider = RecordingProvider()
        with pytest.raises(AttributeError):
            provider.start = lambda request: None
        with pytest.raises(AttributeError):
            provider.stop = lambda request: None
        with pytest.raises(AttributeError):
            provider.status = lambda session_id: None

        with pytest.raises(TypeError):
            class OverrideStart(RecordingProvider):
                async def start(self, request):
                    return None

        with pytest.raises(TypeError):
            class OverrideStop(RecordingProvider):
                async def stop(self, request):
                    return None

        with pytest.raises(TypeError):
            class OverrideStatus(RecordingProvider):
                async def status(self, session_id):
                    return None

        with pytest.raises(TypeError):
            class SneakyOverride(RecordingProvider):
                _GATED_METHODS = frozenset()

                async def start(self, request):
                    return None

    def test_request_validation_rejects_wildcards_ports_protocols_and_secrets(self):
        valid = RemoteStartRequest(
            session_id=uuid.uuid4(),
            roe_profile_id=uuid.uuid4(),
            targets=["198.51.100.7/24"],
            ports=[443, 80],
            protocols=["TCP"],
            options={"interface": "wg0", "peer_public_key": "public"},
        )
        assert valid.targets == ["198.51.100.0/24"]
        assert valid.ports == [80, 443]
        assert valid.protocols == ["tcp"]

        invalid_bodies = [
            {"targets": ["0.0.0.0/0"]},
            {"targets": ["::/0"]},
            {"targets": ["not-a-cidr"]},
            {"targets": ["198.51.100.0/24"], "ports": [0]},
            {"targets": ["198.51.100.0/24"], "ports": [70000]},
            {"targets": ["198.51.100.0/24"], "protocols": ["sctp"]},
            {"targets": ["198.51.100.0/24"], "options": {"password": "x"}},
            {
                "targets": ["198.51.100.0/24"],
                "options": {"router": {"private_key": "x"}},
            },
            {"targets": ["198.51.100.0/24"], "options": {"api_token": "x"}},
        ]
        for body in invalid_bodies:
            payload = {
                "session_id": uuid.uuid4(),
                "roe_profile_id": uuid.uuid4(),
                **body,
            }
            with pytest.raises(ValidationError):
                RemoteStartRequest(**payload)


class TestRollbackJournalModels:
    async def test_session_and_journal_persist_and_cascade(self):
        session_id = uuid.uuid4()
        remote_id = uuid.uuid4()
        journal_id = uuid.uuid4()
        try:
            async with AsyncSessionLocal() as db:
                db.add(Session(id=session_id, name=f"journal-{session_id}"))
                await db.flush()
                db.add(
                    RemoteInterceptionSession(
                        id=remote_id,
                        provider_id="wireguard",
                        session_id=session_id,
                        status="starting",
                        authorization_snapshot={"targets": ["198.51.100.10/32"]},
                        provider_config={"interface": "wg0"},
                    )
                )
                await db.flush()
                db.add(
                    RemoteRollbackJournal(
                        id=journal_id,
                        remote_session_id=remote_id,
                        step_order=1,
                        operation="create",
                        resource_type="wireguard_interface",
                        resource_ref="wg0",
                        before_state=None,
                        applied_state={"listen_port": 51820},
                        status="applied",
                    )
                )
                await db.commit()

            async with AsyncSessionLocal() as db:
                remote = await db.get(RemoteInterceptionSession, remote_id)
                journal = await db.get(RemoteRollbackJournal, journal_id)
                assert remote is not None and remote.status == "starting"
                assert remote.provider_config == {"interface": "wg0"}
                assert journal is not None
                assert journal.resource_type == "wireguard_interface"
                assert journal.applied_state == {"listen_port": 51820}
                journal.status = "reverted"
                remote.status = "rolled_back"
                await db.commit()

            async with AsyncSessionLocal() as db:
                journal = await db.get(RemoteRollbackJournal, journal_id)
                remote = await db.get(RemoteInterceptionSession, remote_id)
                assert journal.status == "reverted"
                assert remote.status == "rolled_back"
                await db.execute(delete(Session).where(Session.id == session_id))
                await db.commit()

            async with AsyncSessionLocal() as db:
                assert await db.get(RemoteInterceptionSession, remote_id) is None
                assert await db.get(RemoteRollbackJournal, journal_id) is None
                rows = (
                    await db.execute(
                        select(RemoteRollbackJournal).where(
                            RemoteRollbackJournal.id == journal_id
                        )
                    )
                ).scalars().all()
                assert rows == []
        finally:
            await _cleanup(session_id, uuid.uuid4())
