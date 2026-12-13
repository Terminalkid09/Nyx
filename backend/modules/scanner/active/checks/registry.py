"""Helpers for the active-check registry.

Several legacy modules define implementations with the same check name
(for example ``nosql_injection`` and ``nosqli``). Instantiating all of them
produced duplicate findings, so the registry keeps the first check for each
name and drops the aliases.
"""


def dedupe_checks(checks: list) -> list:
    """Return ``checks`` without repeated ``name`` values, order preserved."""
    unique: list = []
    seen: set[str] = set()
    for check in checks:
        name = getattr(check, "name", type(check).__name__)
        if name in seen:
            continue
        seen.add(name)
        unique.append(check)
    return unique
