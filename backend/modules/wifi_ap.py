"""WiFi Access Point / hotspot mode — the ultimate MITM bypass.

When a laptop turns its WiFi card into an Access Point, the target phone
connects to *us* and we become the legitimate DHCP server + gateway. There
is nothing to spoof — no ARP flooding, no NDP poisoning, no DHCP race. The
target simply routes through us the way it would through any router, so
Android/Samsung's "suspicious activity" detectors never fire (they detect
*spoofed* responses, not a normal router).

How it works per platform:
  - Linux:  hostapd (AP) + dnsmasq (DHCP/DNS) — the classic stack.
  - Windows: `netsh wlan set hostednetwork` (legacy) or the Windows Mobile
    Hotspot API via PowerShell. Falls back gracefully if the driver does not
    support hosted network.
  - macOS:  Internet Sharing via `networksetup`.

This module is **opportunistic**: it probes the platform capabilities and
returns a clear "not supported" if the wireless driver can't do it. The MITM
UI offers AP mode as an option; if unavailable it explains why.
"""
import asyncio
import logging
import os
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from core.proc import check_output_hidden, run_hidden

logger = logging.getLogger(__name__)

_SSID = "Nyx"
_PASSPHRASE = "nyxmitm2026"
_SUBNET = "192.168.42.0/24"
_GATEWAY = "192.168.42.1"
_DHCP_RANGE = "192.168.42.10,192.168.42.100,12h"

# These values reach shell-adjacent calls (netsh) and generated hostapd.conf
# lines. They are validated at the API boundary AND here, so the manager is
# safe even when someone constructs it directly from a script or a plugin.
# - SSID: printable ASCII except the double quote (would break netsh quoting);
#   no CR/LF/NUL (would inject hostapd.conf directives on Linux).
# - Passphrase: WPA requires 8-63 chars; restricting the alphabet also keeps
#   the value out of shell/config metacharacters.
_SSID_RE = re.compile(r'^[^\x00-\x1f\x7f"]{1,32}$')
_PASSPHRASE_RE = re.compile(r"^[A-Za-z0-9!@#$%^&*._-]{8,63}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")


def validate_mac_list(macs: list[str]) -> list[str]:
    """Normalise and validate an AP target allowlist.

    An empty allowlist is rejected by the manager: a target-scoped AP that
    accepts everyone is exactly the unethical-by-default behaviour this
    feature is supposed to remove.
    """
    cleaned = []
    for mac in macs or []:
        value = str(mac).strip().upper()
        if not _MAC_RE.match(value):
            raise ValueError(f"Invalid MAC address in AP allowlist: {mac!r}")
        if value not in cleaned:
            cleaned.append(value)
    return cleaned


def validate_ssid(value: str) -> str:
    if not isinstance(value, str) or not _SSID_RE.match(value):
        raise ValueError(
            "SSID must be 1-32 printable characters and must not contain "
            "quotes or control characters"
        )
    return value


def validate_passphrase(value: str) -> str:
    if not isinstance(value, str) or not _PASSPHRASE_RE.match(value):
        raise ValueError(
            "WPA passphrase must be 8-63 characters from "
            "[A-Za-z0-9!@#$%^&*._-]"
        )
    return value


def validate_iface(value: str) -> str:
    if not isinstance(value, str) or not _IFACE_RE.match(value):
        raise ValueError(f"Unsafe network interface name: {value!r}")
    return value


class WiFiAPError(Exception):
    """Raised when AP mode cannot be started on this platform."""


def _platform() -> str:
    return platform.system().lower()


def _hosted_network_supported(output: str) -> bool:
    """Read the hosted-network line on localized Windows builds."""
    for line in output.splitlines():
        key, _sep, value = line.partition(":")
        key = key.strip().lower()
        if "hosted network supported" in key or "rete ospitata supportata" in key:
            return value.strip().lower() in {"yes", "sì", "si"}
    return False


def is_supported() -> dict:
    """Probe whether AP mode is possible on this machine.

    Returns a dict with ``supported`` bool and a human-readable ``reason``.
    """
    sys_platform = _platform()
    if sys_platform == "linux":
        missing = [
            name for name in ("hostapd", "dnsmasq", "iptables")
            if not shutil.which(name)
        ]
        if not missing:
            return {"supported": True, "reason": "hostapd + dnsmasq + iptables available"}
        return {
            "supported": False,
            "reason": "Linux AP mode requires hostapd + dnsmasq + iptables. "
            f"Missing: {', '.join(missing)}. Install: sudo apt install "
            "hostapd dnsmasq iptables",
        }
    if sys_platform == "windows":
        # Probe hostednetwork support via netsh (works on most Intel/Realtek).
        try:
            out = check_output_hidden(
                ["netsh", "wlan", "show", "drivers"], shell=False, timeout=8,
                stderr=subprocess.DEVNULL,
            ).decode("utf-8", errors="replace")
            if _hosted_network_supported(out):
                return {"supported": True, "reason": "Windows hosted network available"}
            return {
                "supported": False,
                "reason": "Wireless driver does not support hosted network. "
                "Use Windows 'Mobile Hotspot' manually, or use Linux with hostapd.",
            }
        except Exception as e:
            return {"supported": False, "reason": f"Could not probe: {e}"}
    if sys_platform == "darwin":
        # start() cannot enable Internet Sharing without user interaction.
        # Report it as unsupported instead of offering a mode that always
        # fails after the operator clicks Start.
        return {
            "supported": False,
            "reason": "macOS requires manual Internet Sharing setup in "
            "System Settings; Nyx cannot start the AP automatically.",
        }
    return {"supported": False, "reason": f"Unsupported platform: {sys_platform}"}


class WiFiAPManager:
    """Start/stop a rogue access point with DHCP so targets route through us."""

    def __init__(
        self,
        ssid: str = _SSID,
        passphrase: str = _PASSPHRASE,
        allowed_macs: list[str] | None = None,
    ):
        try:
            self.ssid = validate_ssid(ssid)
            self.passphrase = validate_passphrase(passphrase)
            self.allowed_macs = (
                None if allowed_macs is None else validate_mac_list(allowed_macs)
            )
        except ValueError as exc:
            raise WiFiAPError(str(exc)) from exc
        if self.allowed_macs == []:
            raise WiFiAPError(
                "Refusing to start a target-scoped AP with an empty allowlist"
            )
        self._accept_file: str | None = (
            str(Path(tempfile.gettempdir()) / "nyx_hostapd_accept.conf")
            if self.allowed_macs is not None else None
        )
        self._running = False
        self._started = False
        self._proc: subprocess.Popen | None = None
        self._dnsmasq_proc: subprocess.Popen | None = None
        self._hostapd_conf: str | None = None
        self._dnsmasq_conf: str | None = None
        self._iface: str | None = None
        self._uplink: str | None = None
        self._ip_forward_before: str | None = None
        self._nat_rules: list[list[str]] = []

    async def start(self) -> dict:
        """Start the AP. Returns status dict. Raises WiFiAPError on failure."""
        sys_platform = _platform()
        if sys_platform == "linux":
            return await self._start_linux()
        if sys_platform == "windows":
            return await self._start_windows()
        if sys_platform == "darwin":
            raise WiFiAPError(
                "macOS AP mode requires manual Internet Sharing setup."
            )
        raise WiFiAPError(f"Unsupported platform: {sys_platform}")

    async def stop(self) -> None:
        """Tear down the AP and restore the interface."""
        was_started = self._started
        self._running = False
        self._started = False
        if self._proc:
            try:
                self._proc.terminate()
                await asyncio.wait_for(asyncio.to_thread(self._proc.wait), timeout=5)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None
        if self._dnsmasq_proc:
            try:
                self._dnsmasq_proc.terminate()
                await asyncio.wait_for(
                    asyncio.to_thread(self._dnsmasq_proc.wait), timeout=5
                )
            except Exception:
                try:
                    self._dnsmasq_proc.kill()
                except Exception:
                    pass
            self._dnsmasq_proc = None
        # Cleanup temp configs
        for path in (self._hostapd_conf, self._dnsmasq_conf, self._accept_file):
            if path:
                try:
                    Path(path).unlink(missing_ok=True)
                except Exception:
                    pass
        sys_platform = _platform()
        try:
            if sys_platform == "windows" and was_started:
                # Do not stop a hosted network that another application owns.
                run_hidden(
                    ["netsh", "wlan", "stop", "hostednetwork"],
                    shell=False, timeout=10, capture_output=True,
                )
            elif sys_platform == "linux" and was_started:
                # Only our own Popen objects are terminated above. Never run
                # pkill -f hostapd/dnsmasq: that kills unrelated AP services
                # the operator may be running on the same machine.
                if self._iface:
                    subprocess.run(
                        ["ip", "addr", "del", f"{_GATEWAY}/24", "dev", self._iface],
                        shell=False, timeout=10, capture_output=True,
                    )
                if self._ip_forward_before == "0":
                    subprocess.run(
                        ["sysctl", "-w", "net.ipv4.ip_forward=0"],
                        shell=False, timeout=10, capture_output=True,
                    )
        except Exception:
            pass
        # NAT rules are separate from the address/forwarding cleanup: remove
        # them even if the process stop above failed.
        for rule in reversed(self._nat_rules):
            try:
                subprocess.run(
                    self._rule_with(rule, "-D"),
                    shell=False, timeout=10, capture_output=True,
                )
            except Exception:
                pass
        self._nat_rules = []
        self._hostapd_conf = None
        self._dnsmasq_conf = None
        self._iface = None
        self._uplink = None
        self._ip_forward_before = None
        logger.info("WiFi AP stopped")

    async def _start_linux(self) -> dict:
        """hostapd + dnsmasq on Linux. Requires root."""
        if os.geteuid() != 0:
            raise WiFiAPError(
                "Linux AP mode requires root. Run Nyx as root (sudo)."
            )
        iface = self._find_wifi_iface_linux()
        if not iface:
            raise WiFiAPError("No WiFi interface found for AP mode")
        iface = validate_iface(iface)
        self._iface = iface
        try:
            self._ip_forward_before = Path(
                "/proc/sys/net/ipv4/ip_forward"
            ).read_text().strip()
        except OSError:
            self._ip_forward_before = None

        # Target-scoped AP: hostapd serves only the MACs in the accept file,
        # and dnsmasq only leases to hosts it knows. Config is generated from
        # validated values (no user string is concatenated raw).
        if self._accept_file:
            Path(self._accept_file).write_text(
                "\n".join(self.allowed_macs or []) + "\n"
            )

        self._hostapd_conf = str(Path(tempfile.gettempdir()) / "nyx_hostapd.conf")
        Path(self._hostapd_conf).write_text(self._hostapd_config(iface))

        # dnsmasq config: DHCP and DNS for AP clients. TCP 80/443 is
        # redirected to the transparent proxy by the NAT rules.
        self._dnsmasq_conf = str(Path(tempfile.gettempdir()) / "nyx_dnsmasq.conf")
        Path(self._dnsmasq_conf).write_text(self._dnsmasq_config(iface))

        try:
            # Mark the manager as owning system state before the first
            # mutation, so a failure below runs the cleanup path.
            self._started = True
            subprocess.run(["ip", "link", "set", iface, "up"],
                           shell=False, check=True, timeout=10)
            subprocess.run(
                ["ip", "addr", "add", f"{_GATEWAY}/24", "dev", iface],
                shell=False, check=True, timeout=10,
            )
            subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"],
                           shell=False, timeout=10)
            self._uplink = self._find_uplink_iface()
            if not self._uplink:
                raise WiFiAPError(
                    "No default-route uplink found; AP mode cannot share internet"
                )
            self._uplink = validate_iface(self._uplink)
            if self._uplink == iface:
                raise WiFiAPError(
                    "The WiFi interface is also the default-route uplink. "
                    "Use a separate uplink (Ethernet or a second WiFi adapter)."
                )
            if not shutil.which("iptables"):
                raise WiFiAPError(
                    "iptables is required for AP NAT. Install iptables and retry."
                )
            self._nat_rules = self._nat_commands(iface, self._uplink)
            for rule in self._nat_rules:
                subprocess.run(
                    rule, shell=False, check=True, timeout=10,
                    capture_output=True,
                )
            self._proc = subprocess.Popen(
                ["hostapd", self._hostapd_conf],
                shell=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            # Popen only proves the fork succeeded. Catch a driver/config
            # failure here instead of reporting an AP that is not running.
            await asyncio.sleep(0.7)
            if self._proc.poll() is not None:
                raise WiFiAPError(
                    "hostapd exited immediately; the interface may be busy "
                    "or the driver may not support AP mode"
                )
            self._dnsmasq_proc = subprocess.Popen(
                ["dnsmasq", f"--conf-file={self._dnsmasq_conf}"],
                shell=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            await asyncio.sleep(0.3)
            if self._dnsmasq_proc.poll() is not None:
                raise WiFiAPError(
                    "dnsmasq exited immediately; UDP/53 or UDP/67 may be in use"
                )
            self._running = True
            return {
                "status": "ok",
                "mode": "wifi-ap",
                "ssid": self.ssid,
                "gateway": _GATEWAY,
                "dhcp_range": _DHCP_RANGE,
                "note": f"Target joins '{self.ssid}' — no spoofing. "
                "HTTP/HTTPS is redirected to the transparent proxy "
                "automatically.",
            }
        except Exception as e:
            await self.stop()
            if isinstance(e, WiFiAPError):
                raise
            raise WiFiAPError(f"Linux AP start failed: {e}")

    def _hostapd_config(self, iface: str) -> str:
        """Render hostapd.conf. Pure function: easy to assert in tests."""
        lines = [
            f"interface={iface}",
            f"ssid={self.ssid}",
            "hw_mode=g",
            "channel=6",
            "wmm_enabled=0",
            "ap_isolate=1",
            "macaddr_acl=1" if self.allowed_macs is not None else "macaddr_acl=0",
        ]
        if self._accept_file:
            lines.append(f"accept_mac_file={self._accept_file}")
        lines += [
            "auth_algs=1",
            "ignore_broadcast_ssid=0",
            "wpa=2",
            f"wpa_passphrase={self.passphrase}",
            "wpa_key_mgmt=WPA-PSK",
            "wpa_pairwise=TKIP",
            "rsn_pairwise=CCMP",
        ]
        return "\n".join(lines) + "\n"

    def _dnsmasq_config(self, iface: str) -> str:
        """Render dnsmasq.conf, including the DHCP allowlist when scoped."""
        # Let dnsmasq use the host resolver. "no-resolv" plus server=gateway
        # makes dnsmasq forward to itself, so DNS never resolves for clients.
        lines = [
            f"interface={iface}",
            f"dhcp-range={_DHCP_RANGE}",
            f"dhcp-option=3,{_GATEWAY}",
            f"dhcp-option=6,{_GATEWAY}",
            "log-queries",
        ]
        if self.allowed_macs is not None:
            lines.append("dhcp-ignore=tag:!known")
            lines += [f"dhcp-host={mac}" for mac in self.allowed_macs]
        return "\n".join(lines) + "\n"

    async def _start_windows(self) -> dict:
        """Windows hosted network (netsh). Requires Administrator."""
        if self.allowed_macs is not None:
            raise WiFiAPError(
                "A target-scoped AP needs hostapd MAC filtering, which the "
                "Windows hosted-network API does not expose. Use Linux."
            )
        try:
            # Set the SSID/passphrase and start
            # Argument list + shell=False: an SSID can no longer break out of
            # the quoting and become a command (SEC-01).
            run_hidden(
                ["netsh", "wlan", "set", "hostednetwork", "mode=allow",
                 f"ssid={self.ssid}", f"key={self.passphrase}"],
                shell=False, check=True, timeout=15, capture_output=True,
            )
            # The hosted-network settings now belong to this manager; a
            # failure on the start call must stop them again.
            self._started = True
            run_hidden(
                ["netsh", "wlan", "start", "hostednetwork"],
                shell=False, check=True, timeout=15, capture_output=True,
            )
            self._running = True
            return {
                "status": "ok",
                "mode": "wifi-ap",
                "ssid": self.ssid,
                "gateway": "192.168.137.1",  # Windows default ICS gateway
                "dhcp_range": "192.168.137.10-192.168.137.100",
                "note": f"Target connects to '{self.ssid}'. Windows Internet "
                "Connection Sharing (ICS) must be enabled on the WiFi adapter "
                "(Control Panel > Network > Adapter > Sharing).",
            }
        except subprocess.CalledProcessError as e:
            await self.stop()
            raise WiFiAPError(
                f"Windows hosted network failed (driver may not support it): {e}"
            )
        except Exception as e:
            await self.stop()
            raise WiFiAPError(f"Windows AP start failed: {e}")

    @staticmethod
    def _rule_with(rule: list[str], action: str) -> list[str]:
        """Turn an -A rule into the matching -D rule (same match fields)."""
        return [action if part == "-A" else part for part in rule]

    @staticmethod
    def _nat_commands(ap_iface: str, uplink: str) -> list[list[str]]:
        """NAT, forwarding and transparent-redirect rules for the AP subnet."""
        from core.proxy.engine import TRANSPARENT_PORT

        subnet = "192.168.42.0/24"
        redirect = str(TRANSPARENT_PORT)
        return [
            ["iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet,
             "!", "-o", uplink, "-j", "MASQUERADE"],
            ["iptables", "-A", "FORWARD", "-i", ap_iface, "-o", uplink,
             "-j", "ACCEPT"],
            ["iptables", "-A", "FORWARD", "-i", uplink, "-o", ap_iface,
             "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED",
             "-j", "ACCEPT"],
            ["iptables", "-t", "nat", "-A", "PREROUTING", "-i", ap_iface,
             "-p", "tcp", "--dport", "80", "-j", "REDIRECT",
             "--to-port", redirect],
            ["iptables", "-t", "nat", "-A", "PREROUTING", "-i", ap_iface,
             "-p", "tcp", "--dport", "443", "-j", "REDIRECT",
             "--to-port", redirect],
        ]

    @staticmethod
    def _find_uplink_iface() -> str | None:
        """Return the interface that carries the default route."""
        try:
            out = check_output_hidden(
                ["ip", "route", "show", "default"], shell=False, timeout=5
            ).decode()
            for line in out.splitlines():
                fields = line.split()
                if "dev" in fields:
                    return fields[fields.index("dev") + 1]
        except Exception as e:
            logger.debug("Uplink detection failed: %s", e)
        return None

    @staticmethod
    def _find_wifi_iface_linux() -> str | None:
        """Find a WiFi interface (wlan0, wlpXsY) on Linux."""
        try:
            for iface in os.listdir("/sys/class/net"):
                if iface.startswith(("wlan", "wl", "wlp", "wifi")):
                    return iface
            # Fallback: iw dev, without a shell pipeline.
            out = check_output_hidden(
                ["iw", "dev"], shell=False, timeout=5
            ).decode()
            for line in out.splitlines():
                fields = line.strip().split()
                if len(fields) >= 2 and fields[0] == "Interface":
                    return fields[1]
        except Exception as e:
            logger.debug("WiFi iface detection failed: %s", e)
        return None