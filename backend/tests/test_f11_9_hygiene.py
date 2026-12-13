"""§11.9 — check registry dedupe and MITM platform helper extraction."""
from modules.scanner.active.checks.registry import dedupe_checks


class _Check:
    def __init__(self, name: str):
        self.name = name


def test_dedupe_checks_preserves_order_and_drops_aliases():
    checks = [_Check("a"), _Check("b"), _Check("a"), _Check("c"), _Check("b")]

    result = dedupe_checks(checks)

    assert [c.name for c in result] == ["a", "b", "c"]
    assert result[0] is checks[0]


def test_active_scanner_exposes_unique_check_names():
    from modules.scanner.active.scanner import ActiveScanner

    names = [check.name for check in ActiveScanner().checks]

    assert len(names) == len(set(names))
    assert len(names) > 80


def test_mitm_routes_keep_platform_helpers_and_endpoints():
    from api.routes import mitm
    from api.routes import mitm_platform

    assert mitm._is_admin is mitm_platform._is_admin
    assert mitm._probe_target_reachability is mitm_platform._probe_target_reachability

    paths = {route.path for route in mitm.router.routes}
    assert "/api/mitm/start" in paths
    assert "/api/mitm/stop" in paths
    assert "/api/mitm/status" in paths
    assert "/api/mitm/quic" in paths
    assert "/api/mitm/udp" in paths
    assert "/api/mitm/tls" in paths
