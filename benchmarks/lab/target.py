"""Deliberately vulnerable target for Nyx integration tests.

This process exists only inside the disposable Docker lab. It is not a product
module, it is bound to a private compose network, and it must never be exposed
to a real network. It implements one input (``value``) in every supported
location and routes that input to a SQL sink, a shell sink or a filesystem sink.
"""
from __future__ import annotations

import json
import sqlite3
from http.cookies import SimpleCookie
import subprocess
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.etree import ElementTree

LAB_ROOT = Path("/app/files")
DB_PATH = "/tmp/nyx-lab.db"
MODES = {"sqli", "cmdi", "lfi"}
_STATS = {"requests": 0, "by_mode": {"sqli": 0, "cmdi": 0, "lfi": 0}}
_STATS_LOCK = threading.Lock()


def _db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.execute("CREATE TABLE IF NOT EXISTS items (name TEXT)")
    if connection.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
        connection.executemany(
            "INSERT INTO items (name) VALUES (?)",
            [(f"item-{index}",) for index in range(20)],
        )
        connection.commit()
    return connection


def _sql(value: str) -> str:
    try:
        connection = _db()
        rows = connection.execute(
            f"SELECT name FROM items WHERE name = '{value}'"
        ).fetchall()
        return " ".join(row[0] for row in rows) or "no rows"
    except Exception as exc:
        return f"SQLITE_ERROR: {exc}"


def _cmd(value: str) -> str:
    # The shell template is what makes an injected ``; id`` observable. A bare
    # ``sh -c '; id'`` would only be a syntax error.
    try:
        completed = subprocess.run(
            f"echo {value}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return (completed.stdout or "") + (completed.stderr or "") or "no output"
    except Exception as exc:
        return f"command error: {exc}"


def _lfi(value: str) -> str:
    try:
        candidate = (LAB_ROOT / value).resolve()
        return candidate.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return "not found"


def _run_mode(mode: str, value: str) -> str:
    if mode == "cmdi":
        return _cmd(value)
    if mode == "lfi":
        return _lfi(value)
    return _sql(value)


def _multipart_value(body: bytes, content_type: str) -> str:
    boundary = content_type.split("boundary=", 1)[-1].strip().strip('"')
    if not boundary:
        return ""
    marker = f"--{boundary}".encode()
    for part in body.split(marker):
        if b'name="value"' not in part:
            continue
        _, _, content = part.partition(b"\r\n\r\n")
        return content.rstrip(b"\r\n-").decode("utf-8", errors="replace")
    return ""


class Handler(BaseHTTPRequestHandler):
    server_version = "NyxLab/1.0"
    sys_version = ""

    def log_message(self, _format: str, *_args) -> None:
        return

    def _send(self, status: int, body: str, content_type: str = "text/plain") -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _mode(self, query: dict[str, list[str]]) -> str:
        mode = (query.get("mode") or ["sqli"])[0]
        return mode if mode in MODES else "sqli"

    def _query_value(self, query: dict[str, list[str]], name: str = "value") -> str:
        return (query.get(name) or query.get("value") or ["alice"])[0]

    def _cookie_value(self) -> str:
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:
            return "alice"
        if "value" not in jar:
            return "alice"
        return urllib.parse.unquote(jar["value"].value)

    def _body_value(self, content_type: str, body: bytes) -> str:
        lowered = content_type.lower()
        if "multipart/form-data" in lowered:
            return _multipart_value(body, content_type)
        if "xml" in lowered:
            try:
                root = ElementTree.fromstring(body)
                node = root.find(".//value")
                return node.text if node is not None and node.text else ""
            except ElementTree.ParseError:
                return ""
        if "json" in lowered or "graphql" in lowered:
            try:
                document = json.loads(body or b"{}")
            except (TypeError, ValueError):
                return ""
            if isinstance(document.get("variables"), dict):
                return str(document["variables"].get("value", ""))
            return str(document.get("value", ""))
        return urllib.parse.parse_qs(body.decode("utf-8", errors="replace")).get(
            "value", [""]
        )[0]

    def _handle(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/health":
            self._send(200, '{"ok":true}', "application/json")
            return
        if parsed.path == "/stats":
            with _STATS_LOCK:
                self._send(200, json.dumps(_STATS), "application/json")
            return

        mode = "cmdi" if parsed.path == "/cmdi" else self._mode(query)
        if method == "GET":
            if parsed.path.startswith("/api/path/"):
                value = urllib.parse.unquote(parsed.path[len("/api/path/"):])
            elif parsed.path == "/api/header":
                value = self.headers.get("X-Nyx-Input", "alice")
            elif parsed.path == "/api/cookie":
                value = self._cookie_value()
            elif parsed.path == "/cmdi":
                value = self._query_value(query, "cmd")
            else:
                value = self._query_value(query)
        else:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length else b""
            value = self._body_value(self.headers.get("Content-Type", ""), body)

        with _STATS_LOCK:
            _STATS["requests"] += 1
            _STATS["by_mode"][mode] += 1

        # Echo endpoint used by the terminal hand-off tests: it proves the
        # generated console sent the payload in the requested location without
        # adding another dangerous sink to the lab.
        if parsed.path == "/api/echo":
            self._send(200, f"echo:{value}")
            return

        result = _run_mode(mode, value)
        if parsed.path == "/api/graphql":
            if result.startswith(("SQLITE_ERROR", "command error")):
                self._send(200, json.dumps({"errors": [{"message": result}]}), "application/json")
            else:
                self._send(200, json.dumps({"data": {"lookup": result}}), "application/json")
            return
        self._send(200, result)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")


def main() -> None:
    LAB_ROOT.mkdir(parents=True, exist_ok=True)
    (LAB_ROOT / "readme.txt").write_text("nyx lab file\n", encoding="utf-8")
    _db()
    ThreadingHTTPServer(("0.0.0.0", 8099), Handler).serve_forever()


if __name__ == "__main__":
    main()
