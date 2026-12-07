"""Regression tests for BUG-14: secrets file permissions on Windows.

``os.chmod`` on Windows only toggles the read-only attribute; it never sets a
DACL, so the file kept the permissions inherited from its directory. The
store must apply an explicit DACL (current user + SYSTEM + Administrators) and
write the file atomically so a crash cannot truncate both keys.
"""
import json
import os
import stat
import subprocess

import pytest

import core.secrets_store as store


@pytest.fixture
def secret_paths(tmp_path, monkeypatch):
    secret = tmp_path / "nyx.secret"
    monkeypatch.setattr(store, "_SECRET_DIR", tmp_path)
    monkeypatch.setattr(store, "SECRET_FILE", secret)
    return tmp_path, secret


def test_write_is_atomic_and_valid(secret_paths):
    directory, secret = secret_paths
    store._write_all({"api_key": "x" * 32, "secret_key": "y" * 64})

    assert json.loads(secret.read_text(encoding="utf-8")) == {
        "api_key": "x" * 32,
        "secret_key": "y" * 64,
    }
    assert not list(directory.glob("*.tmp"))
    if os.name != "nt":
        assert stat.S_IMODE(secret.stat().st_mode) == 0o600


def test_existing_permissive_file_is_repaired(secret_paths):
    _, secret = secret_paths
    secret.write_text('{"api_key": "old"}', encoding="utf-8")
    if os.name != "nt":
        os.chmod(secret, 0o644)

    store._write_all({"api_key": "new"})

    assert json.loads(secret.read_text(encoding="utf-8")) == {"api_key": "new"}
    if os.name != "nt":
        assert stat.S_IMODE(secret.stat().st_mode) == 0o600


def test_failed_replace_keeps_the_previous_secret(secret_paths, monkeypatch):
    directory, secret = secret_paths
    secret.write_text('{"api_key": "keep"}', encoding="utf-8")

    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(store.os, "replace", boom)
    store._write_all({"api_key": "lost"})

    assert json.loads(secret.read_text(encoding="utf-8")) == {"api_key": "keep"}
    assert not list(directory.glob("*.tmp"))


def test_posix_directory_is_private(tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX mode bits")
    store._secure_path(tmp_path)
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700


def test_windows_acl_command_uses_sids(monkeypatch, tmp_path):
    path = tmp_path / "secret"
    path.write_text("x", encoding="utf-8")
    calls = []

    monkeypatch.setattr(store, "_is_windows", lambda: True)
    monkeypatch.setattr(store, "_windows_account", lambda: "*S-1-5-21-1-2-3-1001")

    def fake_run(args, **_kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(store.subprocess, "run", fake_run)
    store._secure_path(path)

    args = calls[0]
    assert "/inheritance:r" in args
    assert "*S-1-5-21-1-2-3-1001:F" in args
    assert "*S-1-5-18:F" in args
    assert "*S-1-5-32-544:F" in args
    assert not any("(OI)(CI)" in arg for arg in args)


def test_windows_directory_acl_is_inheritable(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(store, "_is_windows", lambda: True)
    monkeypatch.setattr(store, "_windows_account", lambda: "*S-1-5-21-1-2-3-1001")

    def fake_run(args, **_kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(store.subprocess, "run", fake_run)
    store._secure_path(tmp_path, directory=True)

    args = calls[0]
    assert "*S-1-5-21-1-2-3-1001:(OI)(CI)F" in args
    assert "*S-1-5-18:(OI)(CI)F" in args
    assert "*S-1-5-32-544:(OI)(CI)F" in args


def test_windows_acl_failure_is_logged_not_raised(
    monkeypatch, tmp_path, caplog
):
    path = tmp_path / "secret"
    path.write_text("x", encoding="utf-8")

    monkeypatch.setattr(store, "_is_windows", lambda: True)
    monkeypatch.setattr(store, "_windows_account", lambda: "*S-1-5-21-1")

    def fake_run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 5, "", "access denied")

    monkeypatch.setattr(store.subprocess, "run", fake_run)
    with caplog.at_level("WARNING", logger="core.secrets_store"):
        store._secure_path(path)

    assert "Could not restrict permissions" in caplog.text


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL")
def test_windows_acl_has_no_inherited_entries(secret_paths):
    _, secret = secret_paths
    store._write_all({"api_key": "x" * 32})

    result = subprocess.run(
        ["icacls", str(secret)],
        capture_output=True,
        text=True,
        check=True,
    )
    # No "(I)" markers means inheritance is gone; exactly three explicit
    # grants remain: current user, SYSTEM and Administrators.
    assert "(I)" not in result.stdout
    assert result.stdout.count(":(") == 3
