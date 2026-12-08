"""Hidden subprocess helpers: no PowerShell/netsh flash on Windows."""
from types import SimpleNamespace

import pytest

import core.proc as proc


def test_hidden_kwargs_are_empty_off_windows(monkeypatch):
    monkeypatch.setattr(proc.os, "name", "posix")
    assert proc.hidden_kwargs() == {}


def test_hidden_kwargs_set_no_window_on_windows(monkeypatch):
    monkeypatch.setattr(proc.os, "name", "nt")
    monkeypatch.setattr(proc.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    assert proc.hidden_kwargs() == {
        "creationflags": 0x08000000,
        "windowsHide": True,
    }


def test_run_hidden_forwards_caller_arguments(monkeypatch):
    monkeypatch.setattr(proc.os, "name", "nt")
    monkeypatch.setattr(proc.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(proc.subprocess, "run", fake_run)
    proc.run_hidden(["powershell", "-Command", "Get-Date"], timeout=5, text=True)

    args, kwargs = calls[0]
    assert args == ["powershell", "-Command", "Get-Date"]
    assert kwargs["timeout"] == 5
    assert kwargs["text"] is True
    assert kwargs["windowsHide"] is True
    assert kwargs["creationflags"] == 0x08000000


def test_engine_powershell_uses_the_hidden_runner(monkeypatch):
    import core.proxy.engine as engine

    monkeypatch.setattr(engine.platform, "system", lambda: "Windows")
    calls = []

    def fake_hidden(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(engine, "run_hidden", fake_hidden)
    engine._run_powershell("Get-Date", timeout=7)

    args, kwargs = calls[0]
    assert args[0] == "powershell"
    assert kwargs["timeout"] == 7
