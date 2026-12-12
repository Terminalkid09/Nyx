#!/usr/bin/env bash
# Install the backend that ships in this AppImage as a root-owned copy with
# the capabilities needed for raw capture and transparent MITM.
#
# Why this exists: an AppImage is a read-only squashfs, so file capabilities
# cannot be stored inside it and survive an update. The Electron shell invokes
# this script through pkexec. The script derives the source from its own path
# and accepts no user-supplied source or destination: an arbitrary root-owned
# executable with CAP_NET_RAW would be a local privilege-escalation primitive.
set -euo pipefail

DEST="/opt/nyx/backend"
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$SELF_DIR/backend/nyx-backend"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  echo "Installs $SOURCE to $DEST/nyx-backend with CAP_NET_RAW/CAP_NET_ADMIN/CAP_SYS_PTRACE."
  echo "Run through pkexec; it accepts no arguments."
  exit 0
fi
if [[ $# -ne 0 ]]; then
  echo "This helper accepts no arguments." >&2
  exit 2
fi

if [[ ! -f "$SOURCE" ]]; then
  echo "Packaged backend not found beside the helper: $SOURCE" >&2
  exit 1
fi

if ! command -v setcap >/dev/null 2>&1; then
  echo "setcap is missing. Install libcap2-bin (Ubuntu: sudo apt install libcap2-bin)." >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  exec pkexec "$0"
fi

install -d -m 0755 -o root -g root "$DEST"
TMP="$DEST/.nyx-backend.new.$$"
trap 'rm -f "$TMP"' EXIT
install -m 0755 -o root -g root "$SOURCE" "$TMP"
# cap_sys_ptrace lets the PyInstaller onefile child validate its parent's
# /proc/<pid>/exe when the backend carries file capabilities.
setcap cap_net_raw,cap_net_admin,cap_sys_ptrace+eip "$TMP"
mv -f "$TMP" "$DEST/nyx-backend"
trap - EXIT

echo "Installed $DEST/nyx-backend"
getcap "$DEST/nyx-backend"
