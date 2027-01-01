"""Standalone AsyncSSH OpenWrt emulator for the Electron E2E suite.

It listens on loopback with a freshly generated SSH host key and speaks the
fixed allowlisted OpenWrt CLI subset used by the G2 provider. On startup it
prints one JSON line with the connection details so the Node harness can pin
the host key and store a router profile through the real Nyx API.
"""
from __future__ import annotations

import asyncio
import json
import re
import sys

import asyncssh

COMMAND_PATTERNS = (
    re.compile(r"^ubus call system board$"),
    re.compile(r"^nft list ruleset$"),
    re.compile(r"^nft list table inet nyx_remote_[0-9a-f]{8}$"),
    re.compile(r"^nft -f -$"),
    re.compile(r"^nft delete table inet nyx_remote_[0-9a-f]{8}$"),
    re.compile(r"^tc qdisc show$"),
    re.compile(r"^tc qdisc show dev [A-Za-z0-9_.-]{1,15}$"),
    re.compile(r"^tc qdisc add dev [A-Za-z0-9_.-]{1,15} handle ffff: ingress$"),
    re.compile(r"^tc qdisc del dev [A-Za-z0-9_.-]{1,15} handle ffff: ingress$"),
    re.compile(
        r"^tc filter add dev [A-Za-z0-9_.-]{1,15} parent ffff: .+ action mirred egress mirror dev [A-Za-z0-9_.-]{1,15}$"
    ),
)


class EmulatorState:
    def __init__(self) -> None:
        self.username = "root"
        self.password = "lab-password"
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self.host_key_line = self.host_key.export_public_key().decode().strip()
        self.nft_tables: dict[str, str] = {}
        self.qdiscs: dict[str, list[str]] = {}
        self.filters: list[str] = []
        self.commands: list[str] = []

    def execute(self, command: str, stdin_text: str) -> tuple[int, str, str]:
        self.commands.append(command)
        if not any(pattern.match(command) for pattern in COMMAND_PATTERNS):
            return 1, "", "command not allowlisted\n"
        if command == "ubus call system board":
            return (
                0,
                json.dumps(
                    {
                        "release": {
                            "version": "24.10.0",
                            "description": "OpenWrt 24.10.0",
                        },
                        "board_name": "emulated",
                    }
                ),
                "",
            )
        if command == "nft list ruleset":
            return 0, "\n".join(self.nft_tables.values()), ""
        if command.startswith("nft list table inet "):
            table = command.rsplit(" ", 1)[1]
            if table in self.nft_tables:
                return 0, self.nft_tables[table], ""
            return 1, "", "Error: No such file or directory\n"
        if command == "nft -f -":
            match = re.search(r"table inet (nyx_remote_[0-9a-f]{8})", stdin_text)
            if (
                not match
                or "set targets" not in stdin_text
                or "dnat ip to" not in stdin_text
                or "nyx-kill-switch-" not in stdin_text
            ):
                return 1, "", "Error: syntax error, unexpected token\n"
            table = match.group(1)
            if table in self.nft_tables:
                return 1, "", "Error: File exists\n"
            self.nft_tables[table] = stdin_text
            return 0, "", ""
        if command.startswith("nft delete table inet "):
            table = command.rsplit(" ", 1)[1]
            if table not in self.nft_tables:
                return 1, "", "Error: No such file or directory\n"
            del self.nft_tables[table]
            return 0, "", ""
        if command == "tc qdisc show":
            return (
                0,
                "\n".join(
                    f"qdisc ingress ffff: dev {name} parent ffff:fff1"
                    for name in self.qdiscs
                ),
                "",
            )
        if command.startswith("tc qdisc show dev "):
            iface = command.rsplit(" ", 1)[1]
            if iface in self.qdiscs:
                return 0, "qdisc ingress ffff: parent ffff:fff1 ----------------\n", ""
            return 0, "qdisc noqueue 0: root refcnt 2\n", ""
        if command.startswith("tc qdisc add dev "):
            iface = command.split()[4]
            if iface in self.qdiscs:
                return 2, "", "RTNETLINK answers: File exists\n"
            self.qdiscs[iface] = []
            return 0, "", ""
        if command.startswith("tc qdisc del dev "):
            iface = command.split()[4]
            if iface not in self.qdiscs:
                return 2, "", "RTNETLINK answers: No such file or directory\n"
            del self.qdiscs[iface]
            self.filters = [
                line for line in self.filters if f"tc filter add dev {iface} " not in line
            ]
            return 0, "", ""
        if command.startswith("tc filter add dev "):
            iface = command.split()[4]
            if iface not in self.qdiscs:
                return 2, "", "RTNETLINK answers: No such file or directory\n"
            self.filters.append(command)
            return 0, "", ""
        return 1, "", "unhandled command\n"


class EmulatorSSHServer(asyncssh.SSHServer):
    def __init__(self, state: EmulatorState) -> None:
        self.state = state

    def connection_made(self, conn) -> None:
        pass

    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return username == self.state.username and password == self.state.password

    def public_key_auth_supported(self) -> bool:
        return False


def make_process_factory(state: EmulatorState):
    async def handle(process) -> None:
        command = process.command or ""
        stdin_data = ""
        if command == "nft -f -":
            try:
                stdin_data = await process.stdin.read()
            except Exception:
                stdin_data = ""
            if isinstance(stdin_data, bytes):
                stdin_data = stdin_data.decode("utf-8", "replace")
        code, out, err = state.execute(command, stdin_data or "")
        if out:
            process.stdout.write(out)
        if err:
            process.stderr.write(err)
        process.exit(code)

    return handle


async def main() -> None:
    state = EmulatorState()
    acceptor = await asyncssh.create_server(
        lambda: EmulatorSSHServer(state),
        "127.0.0.1",
        0,
        server_host_keys=[state.host_key],
        process_factory=make_process_factory(state),
        encoding="utf-8",
    )
    sockets = getattr(acceptor, "sockets", None)
    if sockets:
        port = sockets[0].getsockname()[1]
    else:
        port = acceptor.get_port()
    print(
        json.dumps(
            {
                "port": port,
                "host_key": state.host_key_line,
                "username": state.username,
                "password": state.password,
            }
        ),
        flush=True,
    )
    try:
        await asyncio.Event().wait()
    finally:
        acceptor.close()
        await acceptor.wait_closed()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
