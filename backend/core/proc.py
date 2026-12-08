"""Run helper processes without opening a console window on Windows.

The packaged backend is a GUI child process: it has no attached console. When it
starts a console-subsystem tool (PowerShell, netsh, icacls, taskkill) Windows
creates a new console window for it, which looks like an unexplained elevated
PowerShell flash. These wrappers apply ``CREATE_NO_WINDOW`` and ``windowsHide``
everywhere, while staying no-ops on macOS and Linux.
"""
from __future__ import annotations

import os
import subprocess
from typing import Any


def hidden_kwargs() -> dict[str, Any]:
    """Popen keyword arguments that suppress a console window on Windows."""
    if os.name != "nt":
        return {}
    # Python 3.15 removed the ``windowsHide`` keyword from Popen; passing it
    # raised TypeError before netsh/taskkill even started, so MITM firewall
    # setup silently failed. CREATE_NO_WINDOW is the supported way to keep the
    # console hidden and exists on every Windows build Python supports.
    return {
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
    }


def run_hidden(args, **kwargs):
    """``subprocess.run`` with a hidden console window."""
    for key, value in hidden_kwargs().items():
        kwargs.setdefault(key, value)
    return subprocess.run(args, **kwargs)


def check_output_hidden(args, **kwargs):
    """``subprocess.check_output`` with a hidden console window."""
    for key, value in hidden_kwargs().items():
        kwargs.setdefault(key, value)
    return subprocess.check_output(args, **kwargs)


def popen_hidden(args, **kwargs):
    """``subprocess.Popen`` with a hidden console window."""
    for key, value in hidden_kwargs().items():
        kwargs.setdefault(key, value)
    return subprocess.Popen(args, **kwargs)
