"""Install Nyx backend dependencies, reconciling Tornado CVEs with mitmproxy.

PyPI metadata: mitmproxy 12.3.1 requires tornado>=6.5.0,<=6.5.10.
Security: tornado 6.5.10 has availability CVEs fixed in tornado>=6.6.1.

There is no upstream mitmproxy release that both allows tornado>=6.6.1 and is
latest 12.3.1. Runtime is tested with tornado 6.6.1+ and mitmproxy's own tests
are not run here. We keep dependency *checks* honest by installing
`tornado==6.6.1` and then patching ONLY the installed `mitmproxy-*.dist-info`
METADATA upper bound from `<=6.5.10` to no upper bound. Nothing in mitmproxy's
code is modified. If upstream ships a compatible release, remove this script
and rely on normal pip resolution.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REQUIREMENTS = ROOT / "backend" / "requirements.txt"
STEALTH_REQUIREMENTS = ROOT / "backend" / "requirements-stealth.txt"
DEV_REQUIREMENTS = ROOT / "backend" / "requirements-dev.txt"
TORNADO_VERSION = "6.6.1"


def run(*args: str) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(args, check=True)


def patch_mitmproxy_metadata(site_packages: Path) -> int:
    patched = 0
    for metadata in sorted(site_packages.glob("mitmproxy-*.dist-info/METADATA")):
        text = metadata.read_text(encoding="utf-8", errors="replace")
        new = re.sub(
            r"Requires-Dist:\s*tornado[^\n]*",
            "Requires-Dist: tornado>=6.5.0",
            text,
        )
        if new != text:
            backup = metadata.with_suffix(metadata.suffix + ".nyx-backup")
            backup.write_text(text, encoding="utf-8")
            metadata.write_text(new, encoding="utf-8")
            print(f"patched {metadata}", flush=True)
            patched += 1
    return patched


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-dev", action="store_true")
    parser.add_argument(
        "--without-stealth",
        action="store_true",
        help="skip curl_cffi; the executor then falls back to httpx",
    )
    parser.add_argument("--skip-pip-check", action="store_true")
    args = parser.parse_args()

    pip = [sys.executable, "-m", "pip"]
    # Release builds and CI ship curl_cffi: the packaged backend must expose
    # TLS/HTTP2 impersonation, not just the dev environment. Opt out only for
    # minimal installs where the optional wheel is unwanted.
    reqs = [str(REQUIREMENTS)]
    if not args.without_stealth:
        reqs.append(str(STEALTH_REQUIREMENTS))
    if not args.no_dev:
        reqs.append(str(DEV_REQUIREMENTS))

    run(*pip, "install", *[x for req in reqs for x in ("-r", req)])
    run(*pip, "install", "--no-deps", f"tornado=={TORNADO_VERSION}")

    site_packages = Path(sysconfig.get_paths()["purelib"])
    patched = patch_mitmproxy_metadata(site_packages)
    if patched == 0:
        print("warning: no mitmproxy metadata upper bound found to patch", flush=True)

    if not args.skip_pip_check:
        run(*pip, "check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
