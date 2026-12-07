"""Regression tests for BUG-15: the SQLCipher key must never reach SQL raw.

``PRAGMA key = '{key}'`` broke on any passphrase containing a quote (and the
driver's syntax error echoed a fragment of the key). The key is now escaped as
a SQL literal, NUL bytes are rejected, and failures are logged/raised without
the original driver message so no key fragment leaks.
"""
import sqlite3

import pytest

import core.storage.encrypted as enc


class _FakeCursor:
    def __init__(self, fail_on: str | None = None):
        self.statements: list[str] = []
        self.fail_on = fail_on
        self.closed = False

    def execute(self, sql):
        self.statements.append(sql)
        if self.fail_on and self.fail_on in sql:
            raise sqlite3.OperationalError('near "staple": syntax error')

    def close(self):
        self.closed = True


class _FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor


@pytest.mark.parametrize(
    "key, literal",
    [
        ("plain", "'plain'"),
        ("pa'ss", "'pa''ss'"),
        ("a'b'c", "'a''b''c'"),
        ("'", "''''"),
    ],
)
def test_pragma_literal_escapes_quotes(key, literal):
    assert enc._pragma_literal(key) == literal


def test_nul_byte_is_rejected():
    with pytest.raises(ValueError):
        enc._pragma_literal("a\x00b")


def test_key_with_quote_is_executed_as_escaped_literal(monkeypatch):
    monkeypatch.setattr(enc, "_SQLCIPHER_KEY", "pa'ss")
    cursor = _FakeCursor()

    enc._apply_sqlcipher_key(cursor)

    assert cursor.statements == [
        "PRAGMA key = 'pa''ss'",
        "PRAGMA cipher_compatibility = 3",
        "PRAGMA kdf_iter = 256000",
    ]


def test_nul_key_fails_closed_without_executing_or_leaking(monkeypatch, caplog):
    key = "a\x00SUPER-SECRET"
    monkeypatch.setattr(enc, "_SQLCIPHER_KEY", key)
    cursor = _FakeCursor()

    with caplog.at_level("ERROR", logger="core.storage.encrypted"):
        with pytest.raises(RuntimeError) as excinfo:
            enc._set_sqlcipher_key(_FakeConnection(cursor), None)

    assert cursor.closed is True
    assert cursor.statements == []
    assert key not in caplog.text
    assert "SUPER-SECRET" not in caplog.text
    assert key not in str(excinfo.value)
    assert "SUPER-SECRET" not in str(excinfo.value)


def test_driver_error_is_sanitized_and_cursor_is_closed(monkeypatch, caplog):
    key = "correct-horse-'staple"
    monkeypatch.setattr(enc, "_SQLCIPHER_KEY", key)
    cursor = _FakeCursor(fail_on="PRAGMA key")

    with caplog.at_level("ERROR", logger="core.storage.encrypted"):
        with pytest.raises(RuntimeError) as excinfo:
            enc._set_sqlcipher_key(_FakeConnection(cursor), None)

    assert cursor.closed is True
    assert cursor.statements == ["PRAGMA key = 'correct-horse-''staple'"]
    assert key not in caplog.text
    assert "staple" not in caplog.text
    assert key not in str(excinfo.value)
    assert "staple" not in str(excinfo.value)
    assert "SQLCipher key could not be applied" in str(excinfo.value)


def test_key_is_the_first_statement(monkeypatch):
    monkeypatch.setattr(enc, "_SQLCIPHER_KEY", "a-b-c")
    cursor = _FakeCursor()

    enc._apply_sqlcipher_key(cursor)

    assert cursor.statements[0].startswith("PRAGMA key = ")


def test_listener_is_registered_on_connect(monkeypatch):
    calls = []
    monkeypatch.setattr(enc, "_SQLCIPHER_KEY", "test-key")
    monkeypatch.setattr(enc, "is_sqlcipher_available", lambda: True)
    monkeypatch.setattr(
        enc, "_apply_sqlcipher_key", lambda cursor: calls.append(cursor)
    )

    from types import SimpleNamespace

    from sqlalchemy import create_engine

    sync_engine = create_engine("sqlite://")
    try:
        enc.configure_sqlcipher_engine(SimpleNamespace(sync_engine=sync_engine))
        with sync_engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
        assert calls
    finally:
        sync_engine.dispose()


def test_key_with_quote_round_trips_with_real_sqlcipher(monkeypatch, tmp_path):
    sqlcipher = pytest.importorskip("sqlcipher3")
    if not hasattr(sqlcipher, "connect"):
        sqlcipher = pytest.importorskip("sqlcipher3.dbapi2")

    key = "correct-horse-'staple"
    monkeypatch.setattr(enc, "_SQLCIPHER_KEY", key)
    database = tmp_path / "encrypted.db"

    connection = sqlcipher.connect(str(database))
    try:
        cursor = connection.cursor()
        enc._apply_sqlcipher_key(cursor)
        cursor.close()
        connection.execute("CREATE TABLE t (value TEXT)")
        connection.execute("INSERT INTO t VALUES ('ok')")
        connection.commit()
    finally:
        connection.close()

    connection = sqlcipher.connect(str(database))
    try:
        cursor = connection.cursor()
        enc._apply_sqlcipher_key(cursor)
        cursor.close()
        assert connection.execute("SELECT value FROM t").fetchone() == ("ok",)
    finally:
        connection.close()
