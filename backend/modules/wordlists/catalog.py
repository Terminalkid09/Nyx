"""Shared wordlist catalog.

Fuzzer and Content Discovery used to expose two different lists: one returned
bare absolute paths, the other returned metadata, and neither had a license,
a preview with line numbers, or an estimated request count. This module is the
single source of truth for both, and for the scanner's payload picker.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

MAX_LINES = 200_000
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.txt$")

_CATEGORY_HINTS = (
    ("sqli", "SQL injection"),
    ("xss", "Cross-site scripting"),
    ("lfi", "Path traversal / LFI"),
    ("ssrf", "SSRF"),
    ("ssti", "Template injection"),
    ("password", "Passwords"),
    ("user", "Usernames"),
    ("subdomain", "Subdomains"),
    ("director", "Directories and files"),
    ("api", "API routes"),
    ("param", "Parameter names"),
    ("payload", "Payloads"),
)


def _backend_root() -> Path:
    return Path(__file__).resolve().parents[2]


def custom_root() -> Path:
    """Writable custom-list directory.

    In a packaged build the bundled lists are extracted under a temporary
    ``_MEI`` directory. Uploads written there would disappear when the process
    exits, so packaged/custom lists live under NYX_HOME. Source runs keep using
    the repository folder so the catalog remains easy to inspect.
    """
    home = os.environ.get("NYX_HOME")
    if home:
        return Path(home) / "wordlists"
    return _backend_root() / "wordlists" / "custom"


def _roots() -> list[Path]:
    root = _backend_root()
    roots = [
        root / "wordlists",
        root / "modules" / "fuzzer" / "wordlists",
    ]
    custom = custom_root()
    if custom not in roots:
        roots.append(custom)
    return roots


def _manifest(root: Path) -> dict:
    try:
        data = json.loads((root / "catalog.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _category(name: str) -> str:
    lowered = name.lower()
    for needle, label in _CATEGORY_HINTS:
        if needle in lowered:
            return label
    return "General"


def _allowed(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return any(
        resolved == root.resolve() or resolved.is_relative_to(root.resolve())
        for root in _roots()
    )


def safe_path(raw: str) -> Path | None:
    if not raw or ".." in raw:
        return None
    candidate = Path(raw)
    if not candidate.is_absolute():
        for root in _roots():
            possible = root / raw
            if possible.is_file() and _allowed(possible):
                return possible
        return None
    if candidate.suffix.lower() != ".txt" or not candidate.is_file() or not _allowed(candidate):
        return None
    return candidate


def _read_lines(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    return lines[:MAX_LINES]


def describe(path: Path, manifest: dict | None = None) -> dict:
    data = (manifest or {}).get(path.name, {})
    try:
        raw = path.read_bytes()
    except OSError:
        raw = b""
    lines = _read_lines(path)
    duplicates = max(0, len(lines) - len(set(lines)))
    return {
        "id": str(path.resolve()),
        "path": str(path.resolve()),
        "name": path.name,
        "category": data.get("category") or _category(path.name),
        "description": data.get("description") or "",
        "tags": data.get("tags") or [],
        "source": data.get("source") or ("Nyx bundled catalog" if _is_bundled(path) else "Local upload"),
        "license": data.get("license") or ("Internal" if _is_bundled(path) else "Operator-provided"),
        "attribution": data.get("attribution") or "",
        "lines": len(lines),
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "encoding": "utf-8",
        "has_duplicates": duplicates > 0,
        "duplicate_lines": duplicates,
        "bundled": _is_bundled(path),
        "read_only": _is_bundled(path),
    }


def _is_bundled(path: Path) -> bool:
    try:
        return not path.resolve().is_relative_to(custom_root().resolve())
    except OSError:
        return True


def list_catalog() -> list[dict]:
    items: dict[str, dict] = {}
    for root in _roots():
        if not root.exists():
            continue
        manifest = _manifest(root)
        for path in sorted(root.iterdir(), key=lambda item: item.name.lower()):
            if not path.is_file() or path.suffix.lower() != ".txt":
                continue
            if not _allowed(path):
                continue
            item = describe(path, manifest)
            items[item["id"]] = item
    return sorted(items.values(), key=lambda item: (item["category"], item["name"]))


def preview(raw: str, limit: int = 50) -> dict | None:
    path = safe_path(raw)
    if path is None:
        return None
    lines = _read_lines(path)
    limit = max(1, min(int(limit), 200))
    return {
        "id": str(path.resolve()),
        "name": path.name,
        "lines": len(lines),
        "preview": [
            {"line": index + 1, "value": value}
            for index, value in enumerate(lines[:limit])
        ],
    }


def compose(paths: list[str], dedupe: bool = True) -> dict:
    """Append lists in order, optionally collapsing duplicates once."""
    merged: list[str] = []
    seen: set[str] = set()
    sources = []
    for raw in paths or []:
        path = safe_path(raw)
        if path is None:
            continue
        lines = _read_lines(path)
        sources.append({"path": str(path.resolve()), "lines": len(lines)})
        for line in lines:
            if dedupe and line in seen:
                continue
            seen.add(line)
            merged.append(line)
    return {
        "lines": len(merged),
        "preview": merged[:200],
        "sources": sources,
        "sha256": hashlib.sha256("\n".join(merged).encode("utf-8")).hexdigest(),
    }


def estimate(
    paths: list[str],
    positions: int = 1,
    attack_type: str = "sniper",
    encoders: int = 1,
) -> dict:
    """Estimate outbound requests before a 100k-payload run.

    Fuzzer semantics: sniper sums the payloads of each position, pitchfork and
    batteringram are bounded by the shortest list, clusterbomb is the product.
    """
    counts = []
    for raw in paths or []:
        path = safe_path(raw)
        if path is not None:
            counts.append(len(_read_lines(path)))
    if not counts:
        return {"total_requests": 0, "lists": [], "attack_type": attack_type}
    positions = max(1, int(positions))
    # If the caller selected one list for N positions, repeat it per position.
    # For clusterbomb that means count^N, not count*N.
    if len(counts) < positions:
        counts = counts + [counts[-1]] * (positions - len(counts))
    if attack_type == "clusterbomb":
        total = 1
        for count in counts:
            total *= count
    elif attack_type in ("pitchfork", "batteringram"):
        total = min(counts)
    else:
        total = sum(counts)
    total = max(0, total * max(1, int(encoders)))
    return {
        "total_requests": total,
        "attack_type": attack_type,
        "positions": positions,
        "encoders": max(1, int(encoders)),
        "lists": counts,
    }


def save_custom(name: str, content: str) -> dict:
    if not NAME_RE.match(name or ""):
        return {"error": "Invalid wordlist name (expected file.txt)"}
    raw = (content or "").encode("utf-8")
    if len(raw) > MAX_UPLOAD_BYTES:
        return {"error": f"Wordlist exceeds {MAX_UPLOAD_BYTES} bytes"}
    lines = [
        line.strip()
        for line in (content or "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        return {"error": "Wordlist is empty"}
    seen: set[str] = set()
    unique = [line for line in lines if not (line in seen or seen.add(line))]
    target_dir = custom_root()
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / name
    target.write_text("\n".join(unique) + "\n", encoding="utf-8")
    return describe(target)


def delete_custom(raw: str) -> dict:
    path = safe_path(raw)
    if path is None or _is_bundled(path):
        return {"error": "Only custom wordlists can be deleted"}
    try:
        path.unlink()
    except OSError as exc:
        return {"error": str(exc)}
    return {"deleted": path.name}
