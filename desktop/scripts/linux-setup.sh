#!/usr/bin/env bash
# Grant the packaged backend the capabilities Nyx needs for raw capture and
# transparent MITM on Linux. Run this once after installing the .deb; AppImage
# users must extract the image and repeat it after every update.
set -euo pipefail

BIN="${1:-/opt/Nyx/resources/backend/nyx-backend}"

if [[ ! -x "$BIN" ]]; then
  echo "nyx-backend not found or not executable: $BIN" >&2
  echo "Usage: $0 [/path/to/nyx-backend]" >&2
  echo "For the .deb the default path is /opt/Nyx/resources/backend/nyx-backend." >&2
  exit 1
fi

if ! command -v setcap >/dev/null 2>&1; then
  echo "setcap is missing. Install libcap2-bin (Debian/Ubuntu) and retry." >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -- "$0" "$BIN"
fi

# cap_sys_ptrace lets the PyInstaller onefile child validate its parent's
# /proc/<pid>/exe. Without it, PyInstaller >= 6.22's security check rejects the
# backend on modern Ubuntu when file capabilities are present.
setcap cap_net_raw,cap_net_admin,cap_sys_ptrace+eip "$BIN"
echo "Capabilities set on $BIN:"
getcap "$BIN"
