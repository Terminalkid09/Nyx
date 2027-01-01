"""Replay and fuzz captured WebSocket frames.

The caller supplies a ws(s) URL, headers and a bounded list of text frames.
Every frame is sent in order; replies are collected until the read timeout.
The ws URL is converted to http(s) and checked by the same scope checker used
by the active scanner before any connection is opened.
"""
import asyncio
import inspect
import ssl
import time
from urllib.parse import urlparse

import websockets

from core.scope import ScopeViolation

MAX_FRAMES = 50
MAX_FRAME_CHARS = 64 * 1024
MAX_TOTAL_CHARS = 512 * 1024
MAX_REPLIES = 100

# websockets renamed extra_headers -> additional_headers and added the proxy
# argument in newer releases; CI still runs older Python/websockets builds.
_CONNECT_PARAMS = inspect.signature(websockets.connect).parameters


def _scope_url(ws_url: str) -> str:
    parsed = urlparse(ws_url)
    scheme = "https" if parsed.scheme.lower() == "wss" else "http"
    return f"{scheme}://{parsed.netloc}{parsed.path or '/'}" + (
        f"?{parsed.query}" if parsed.query else ""
    )


async def replay_frames(
    ws_url: str,
    headers: dict | None,
    frames: list[str],
    *,
    scope_checker,
    delay_ms: int = 50,
    read_timeout: float = 1.0,
) -> dict:
    parsed = urlparse(ws_url)
    if (parsed.scheme or "").lower() not in ("ws", "wss") or not parsed.hostname:
        raise ValueError("WebSocket URL must be ws:// or wss:// with a host")
    if not frames:
        raise ValueError("At least one frame is required")
    if len(frames) > MAX_FRAMES:
        raise ValueError(f"At most {MAX_FRAMES} frames are allowed")
    if any(len(frame) > MAX_FRAME_CHARS for frame in frames):
        raise ValueError(f"Each frame must be at most {MAX_FRAME_CHARS} characters")
    if sum(len(frame) for frame in frames) > MAX_TOTAL_CHARS:
        raise ValueError(f"The frames total more than {MAX_TOTAL_CHARS} characters")

    allowed, rule = await scope_checker(_scope_url(ws_url))
    if not allowed:
        raise ScopeViolation(_scope_url(ws_url), rule)

    ssl_context = None
    if parsed.scheme.lower() == "wss":
        # Nyx scans self-signed/lab targets; active HTTPS probes do the same.
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE

    connect_kwargs = {
        "ssl": ssl_context,
        "open_timeout": min(10.0, read_timeout * 5),
        "close_timeout": 2,
        "max_size": 1024 * 1024,
    }
    if "additional_headers" in _CONNECT_PARAMS:
        connect_kwargs["additional_headers"] = headers or None
    elif "extra_headers" in _CONNECT_PARAMS:
        connect_kwargs["extra_headers"] = headers or None
    if "proxy" in _CONNECT_PARAMS:
        connect_kwargs["proxy"] = None

    started = time.monotonic()
    replies: list[str] = []
    errors: list[str] = []
    try:
        async with websockets.connect(ws_url, **connect_kwargs) as socket:
            for frame in frames:
                await socket.send(frame)
                await asyncio.sleep(max(0, delay_ms) / 1000)
                try:
                    while len(replies) < MAX_REPLIES:
                        replies.append(
                            await asyncio.wait_for(socket.recv(), timeout=read_timeout)
                        )
                except asyncio.TimeoutError:
                    pass
    except asyncio.TimeoutError:
        errors.append("connection or read timed out")
    except Exception as exc:
        errors.append(str(exc))

    return {
        "url": ws_url,
        "sent": len(frames),
        "received": replies,
        "errors": errors,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
