"""Real integration coverage against the disposable Docker lab.

The lab is intentionally vulnerable and is never part of the product. These
tests run only when ``NYX_DOCKER_LAB`` points at a running instance; the CI job
``Format lab (Docker)`` starts it first. The terminal hand-off is executed in a
throw-away curl container on the lab network, never on the host.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess

import httpx
import pytest

from modules.auto_exploit.handoff import build_terminal_handoff, sign_handoff
from modules.scanner.active.checks.active_cmdi import CommandInjectionCheck
from modules.scanner.active.checks.active_path_traversal import PathTraversalCheck
from modules.scanner.active.matrix import MatrixScanner

LAB = os.environ.get("NYX_DOCKER_LAB", "").rstrip("/")
# The hand-off runs inside ``nyx-lab-runner`` on the compose network, where
# the target is reachable as ``lab:8099``; the host-mapped 127.0.0.1 URL is
# only for the test process itself.
LAB_INTERNAL = "http://lab:8099"
LAB_NETWORK = os.environ.get("NYX_LAB_NETWORK", "nyx-format-lab")
pytestmark = pytest.mark.skipif(
    not LAB,
    reason="set NYX_DOCKER_LAB to run the Docker format lab",
)

LOCATIONS = [
    "query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path",
]
FAMILIES = {
    "sqli": ("CWE-89", "sqli"),
    "cmdi": ("CWE-78", "cmdi"),
    "lfi": ("CWE-22", "lfi"),
}


def _request(location: str, mode: str) -> tuple[dict, str]:
    base = f"{LAB}/api/{location}?mode={mode}"
    if location == "query":
        return {"method": "GET", "url": f"{base}&value=alice", "headers": {}}, "value"
    if location == "form":
        return (
            {
                "method": "POST",
                "url": base,
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": "value=alice&other=keep",
            },
            "value",
        )
    if location == "json":
        return (
            {
                "method": "POST",
                "url": base,
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps({"value": "alice", "other": "keep"}),
            },
            "value",
        )
    if location == "xml":
        return (
            {
                "method": "POST",
                "url": base,
                "headers": {"Content-Type": "application/xml"},
                "body": "<root><value>alice</value><other>keep</other></root>",
            },
            "value",
        )
    if location == "multipart":
        return (
            {
                "method": "POST",
                "url": base,
                "headers": {"Content-Type": 'multipart/form-data; boundary="nyx-boundary"'},
                "body": (
                    '--nyx-boundary\r\n'
                    'Content-Disposition: form-data; name="value"\r\n'
                    '\r\n'
                    'alice\r\n'
                    '--nyx-boundary--\r\n'
                ),
            },
            "value",
        )
    if location == "graphql":
        return (
            {
                "method": "POST",
                "url": base,
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps({
                    "query": "query Lookup($value: String!) { lookup(value: $value) }",
                    "variables": {"value": "alice"},
                }),
            },
            "value",
        )
    if location == "cookie":
        return (
            {
                "method": "GET",
                "url": base,
                "headers": {"Cookie": "value=alice; other=keep"},
            },
            "value",
        )
    if location == "header":
        return (
            {
                "method": "GET",
                "url": base,
                "headers": {"X-Nyx-Input": "alice"},
            },
            "X-Nyx-Input",
        )
    if location == "path":
        return {"method": "GET", "url": f"{LAB}/api/path/alice?mode={mode}", "headers": {}}, "path[2]"
    raise AssertionError(location)


@pytest.mark.asyncio
@pytest.mark.parametrize("location", LOCATIONS)
@pytest.mark.parametrize("family", list(FAMILIES))
async def test_matrix_detects_family_in_every_location(location, family):
    expected_cwe, checks_filter = FAMILIES[family]
    event, param = _request(location, family)

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, max_payloads=6)
    results = await scanner.run(
        event,
        checks_filter=[checks_filter],
        locations={location},
        target_params=[param],
    )
    assert any(result.cwe == expected_cwe for result in results), (
        f"{family} not detected in {location}: {[r.title for r in results]}"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("location", LOCATIONS)
async def test_specialized_cmdi_check_detects_every_location(location):
    event, param = _request(location, "cmdi")
    results = await CommandInjectionCheck().run(event, [param])
    assert any(result.cwe == "CWE-78" for result in results), location


@pytest.mark.asyncio
@pytest.mark.parametrize("location", LOCATIONS)
async def test_specialized_traversal_check_detects_every_location(location):
    event, param = _request(location, "lfi")
    results = await PathTraversalCheck().run(event, [param])
    assert any(result.cwe == "CWE-22" for result in results), location


def _stats() -> dict:
    return httpx.get(f"{LAB}/stats", timeout=5).json()


def _run_handoff_in_runner(handoff: dict, lines: list[str]) -> subprocess.CompletedProcess:
    """Run a generated script as a file inside the disposable runner.

    Passing the script through ``bash -s`` lets bash parse the REPL input as
    further script lines. Writing the script to a file first keeps stdin free
    for the console, which is exactly what happens in a real system terminal.
    """
    encoded = base64.b64encode(handoff["content"].encode("utf-8")).decode("ascii")
    script = (
        f"printf '%s' '{encoded}' | base64 -d > /tmp/nyx-handoff.sh && "
        "exec bash /tmp/nyx-handoff.sh"
    )
    return subprocess.run(
        [
            "docker", "run", "--rm", "-i",
            "--network", LAB_NETWORK,
            "--entrypoint", "bash",
            "nyx-lab-runner",
            "-c", script,
        ],
        input=("\n".join(lines) + "\n").encode("utf-8"),
        capture_output=True,
        timeout=120,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cwe,url,param,indicator",
    [
        ("CWE-78", f"{LAB}/api/query?mode=cmdi&value=alice", "value", "uid="),
        ("CWE-89", f"{LAB}/api/query?mode=sqli&value=alice", "value", "SQLITE_ERROR"),
    ],
)
async def test_generated_poc_executes_against_the_lab(cwe, url, param, indicator):
    from modules.auto_exploit.engine import AutoExploitEngine

    engine = AutoExploitEngine()
    exploit = engine.generate_exploit(
        finding={"cwe": cwe, "title": cwe, "location": "query"},
        url=url,
        param=param,
        context="query",
    )
    assert exploit, cwe
    result = await engine.execute_exploit(exploit, timeout=8)
    assert result["steps"], cwe
    assert result["vulnerable"] is True, result
    combined = "\n".join(
        f"{step.get('response_snippet', '')}" for step in result["steps"]
    )
    assert indicator.lower() in combined.lower(), combined[:1000]


def test_handoff_is_signed_and_executes_only_inside_the_lab_container():
    before = _stats()["requests"]
    # The script runs inside the compose network, where the service is ``lab``.
    handoff = build_terminal_handoff(
        url="http://lab:8099/cmdi",
        param="cmd",
        cwe="CWE-78",
        context="query",
        payload="; id",
        shell="bash",
    )
    signature = sign_handoff(handoff["filename"], handoff["content"], "test-secret")
    assert len(signature) == 64
    # Generating the script must not send anything to the target.
    assert _stats()["requests"] == before

    completed = _run_handoff_in_runner(handoff, ["id", "pwd", "exit"])
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")
    assert completed.returncode == 0, stderr
    assert "Nyx hand-off ready" in stdout
    assert "nyx-cmd[lab:8099]>" in stdout, stdout
    assert "uid=" in stdout, stdout
    assert "/app" in stdout, stdout
    assert _stats()["requests"] > before


def test_sql_handoff_is_an_interactive_raw_payload_console():
    before = _stats()["requests"]
    handoff = build_terminal_handoff(
        url="http://lab:8099/api/query?mode=sqli",
        param="value",
        cwe="CWE-89",
        context="query",
        payload="' OR '1'='1",
        shell="bash",
    )
    completed = _run_handoff_in_runner(handoff, ["' OR '1'='1", "exit"])
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")
    assert completed.returncode == 0, stderr
    assert "nyx-sql[lab:8099]>" in stdout, stdout
    assert "item-" in stdout, stdout
    assert _stats()["requests"] > before


def test_command_handoff_keeps_cd_for_following_commands():
    """A command injection is stateless; the console must retain ``cd``."""
    handoff = build_terminal_handoff(
        url="http://lab:8099/cmdi",
        param="cmd",
        cwe="CWE-78",
        context="query",
        payload="; id",
        shell="bash",
    )
    completed = _run_handoff_in_runner(
        handoff, ["cd files", "ls", "cd ..", "ls", "exit"]
    )
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")
    assert completed.returncode == 0, stderr
    assert "cwd -> cd files" in stdout, stdout
    assert "readme.txt" in stdout, stdout
    assert "target.py" in stdout, stdout


@pytest.mark.parametrize(
    "cwe,url,payload,indicator",
    [
        ("CWE-22", f"{LAB_INTERNAL}/api/query?mode=lfi", "readme.txt", "nyx lab file"),
        ("CWE-918", f"{LAB_INTERNAL}/api/echo", "NYX-URL-OK", "echo:NYX-URL-OK"),
        ("CWE-94", f"{LAB_INTERNAL}/api/echo", "NYX-EXPR-OK", "echo:NYX-EXPR-OK"),
        ("CWE-611", f"{LAB_INTERNAL}/api/echo", "NYX-XML-OK", "echo:NYX-XML-OK"),
        ("CWE-90", f"{LAB_INTERNAL}/api/echo", "NYX-LDAP-OK", "echo:NYX-LDAP-OK"),
        ("CWE-643", f"{LAB_INTERNAL}/api/echo", "NYX-XPATH-OK", "echo:NYX-XPATH-OK"),
        ("CWE-943", f"{LAB_INTERNAL}/api/echo", "NYX-NOSQL-OK", "echo:NYX-NOSQL-OK"),
        ("CWE-79", f"{LAB_INTERNAL}/api/echo", "NYX-PAYLOAD-OK", "echo:NYX-PAYLOAD-OK"),
    ],
)
def test_every_raw_handoff_mode_sends_its_payload(cwe, url, payload, indicator):
    handoff = build_terminal_handoff(
        url=url,
        param="value",
        cwe=cwe,
        context="query",
        payload=payload,
        shell="bash",
    )
    completed = _run_handoff_in_runner(handoff, [payload, "exit"])
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")
    assert completed.returncode == 0, stderr
    assert handoff["interactive"] is True
    assert indicator in stdout, stdout
    assert "Nyx session closed." in stdout, stdout
