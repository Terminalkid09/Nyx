"""Regression coverage for SQL error signatures seen on real targets."""
import re

from modules.scanner.active.checks.sqli import SQLI_ERROR_PATTERNS


def test_sqlite_driver_prefix_is_detected():
    # Juice Shop returns this HTML body for a UNION/incomplete-input payload.
    body = '<title>Error: SQLITE_ERROR: near "UNION": syntax error</title>'
    assert any(re.search(pattern, body, re.IGNORECASE) for pattern, _ in SQLI_ERROR_PATTERNS)


def test_known_patterns_still_match():
    samples = {
        "you have an error in your sql syntax": "MySQL",
        "ORA-01756": "Oracle",
        "pg_query(): Query failed": "PostgreSQL",
        "SQLITE_CONSTRAINT: UNIQUE constraint failed": "SQLite",
    }
    for body, db in samples.items():
        matches = [
            name
            for pattern, name in SQLI_ERROR_PATTERNS
            if re.search(pattern, body, re.IGNORECASE)
        ]
        assert db in matches, (body, matches)
