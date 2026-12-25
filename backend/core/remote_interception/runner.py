"""Fixed-argv command execution and output sanitisation for remote providers."""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import Protocol, Sequence

from core.proc import run_hidden

_KEY_PATTERN = re.compile(r"[A-Za-z0-9+/]{43}=")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(password|passwd|secret|token|private[_ ]?key)\s*[=:]\s*\S+"
)
_MAX_DETAIL = 240


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class CommandError(RuntimeError):
    def __init__(self, program: str, returncode: int, detail: str = ""):
        self.program = program
        self.returncode = returncode
        self.detail = detail
        super().__init__(f"{program} exited with code {returncode}")


def sanitize_text(text: object, secrets: Sequence[str] = ()) -> str:
    value = str(text or "")
    for secret in secrets:
        if isinstance(secret, str) and len(secret) >= 8:
            value = value.replace(secret, "[REDACTED]")
    value = _KEY_PATTERN.sub("[REDACTED]", value)
    value = _SECRET_ASSIGNMENT.sub(r"\1=[REDACTED]", value)
    value = " ".join(value.split())
    return value[:_MAX_DETAIL]


class CommandRunner(Protocol):
    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 15.0,
        check: bool = True,
        input_text: str | None = None,
    ) -> CommandResult:
        ...


class SystemCommandRunner:
    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 15.0,
        check: bool = True,
        input_text: str | None = None,
    ) -> CommandResult:
        args = [str(part) for part in argv]
        if not args:
            raise ValueError("command argv must not be empty")
        try:
            completed = run_hidden(
                args,
                shell=False,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                input=input_text,
            )
        except FileNotFoundError as exc:
            raise CommandError(args[0], 127, "not found") from exc
        except subprocess.TimeoutExpired as exc:
            raise CommandError(args[0], 124, "timeout") from exc
        result = CommandResult(
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
        if check and result.returncode != 0:
            detail = sanitize_text(result.stderr or result.stdout)
            raise CommandError(args[0], result.returncode, detail)
        return result
