"""Small durable checkpoints for long crawls.

A crawl can take minutes and the backend can restart. Keeping the queue in
memory meant every restart lost the work and re-fetched pages that had already
been visited. The checkpoint is a JSON file under NYX_HOME (or the backend
directory in development), written atomically so a crash cannot leave a
half-written state.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


def checkpoint_dir() -> Path:
    home = os.environ.get("NYX_HOME")
    base = Path(home) if home else Path(__file__).resolve().parents[2]
    path = base / "crawl-checkpoints"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _path(job_id: str) -> Path:
    safe = "".join(ch for ch in str(job_id) if ch.isalnum() or ch in "-_")
    return checkpoint_dir() / f"{safe}.json"


def save(job_id: str, payload: dict) -> None:
    target = _path(job_id)
    fd, temporary = tempfile.mkstemp(dir=str(target.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False)
        os.replace(temporary, target)
    finally:
        try:
            if os.path.exists(temporary):
                os.unlink(temporary)
        except OSError:
            pass


def load(job_id: str) -> dict | None:
    try:
        with _path(job_id).open(encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def delete(job_id: str) -> None:
    try:
        _path(job_id).unlink()
    except OSError:
        pass


def list_all() -> list[dict]:
    items: list[dict] = []
    for path in sorted(checkpoint_dir().glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            with path.open(encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                data["checkpoint_path"] = str(path)
                items.append(data)
        except (OSError, ValueError):
            continue
    return items
