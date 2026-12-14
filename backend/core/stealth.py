"""Adaptive request shaping for low-observability scans.

Nyx used to probe as fast as the network allowed and the high-volume features
sent a fixed ``Nyx-*`` User-Agent. Both are easy to fingerprint: a WAF sees a
constant client string, a perfectly regular request cadence and a burst of
concurrent probes from one address.

This module adds a process-wide stealth profile:

* paces requests per target host and adds jitter, so there is no fixed rhythm;
* supplies realistic browser headers (User-Agent, Accept, Accept-Language)
  only when the caller did not set them, so a captured request keeps its own;
* backs off when the target answers 403/429/503 and resumes gradually.

Profiles are ``off``, ``balanced`` (default) and ``paranoid``. The default can
be changed with ``NYX_STEALTH_PROFILE`` or at runtime with ``PUT /api/stealth``.
The controller is deliberately in-memory: a restart returns to the configured
default and never persists target state.
"""

from __future__ import annotations

import asyncio
import os
import random
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from core.version import VERSION

# Header order is not significant to the target, but a pool of current browser
# strings is: one fixed UA across an engagement is a single rule to block.
#
# A User-Agent without matching User-Agent Client Hints is itself a fingerprint:
# Chromium always sends Sec-CH-UA* over HTTPS, so the strings, platform and
# mobile flag below must stay in sync with the UA. Firefox does not send them.
@dataclass(frozen=True)
class BrowserProfile:
    user_agent: str
    platform: str = ""
    mobile: bool = False
    sec_ch_ua: str = ""


BROWSER_PROFILES: tuple[BrowserProfile, ...] = (
    BrowserProfile(
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        platform="Windows",
        sec_ch_ua='"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
    ),
    BrowserProfile(
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0"
        ),
        platform="Windows",
        sec_ch_ua='"Chromium";v="130", "Microsoft Edge";v="130", "Not?A_Brand";v="99"',
    ),
    BrowserProfile(
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        platform="macOS",
        sec_ch_ua='"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
    ),
    BrowserProfile(
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) "
            "Gecko/20100101 Firefox/133.0"
        ),
    ),
    BrowserProfile(
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
            "Gecko/20100101 Firefox/133.0"
        ),
    ),
    BrowserProfile(
        user_agent=(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
        ),
        platform="Linux",
        sec_ch_ua='"Chromium";v="130", "Not_A Brand";v="24", "Google Chrome";v="130"',
    ),
)

USER_AGENTS: tuple[str, ...] = tuple(profile.user_agent for profile in BROWSER_PROFILES)

ACCEPT_LANGUAGES: tuple[str, ...] = (
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9,en;q=0.8",
    "en-US,en;q=0.9,es;q=0.8",
    "en-US,en;q=0.9,fr;q=0.8",
)

ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"

# Hosts tracked for pacing/backoff. A scan normally touches a handful; the cap
# only exists so a crawler pointed at thousands of hosts cannot grow the dict
# without bound.
_MAX_TRACKED_HOSTS = 512


@dataclass(frozen=True)
class StealthProfile:
    name: str
    min_interval: float
    jitter: float
    rotate_headers: bool
    adaptive_backoff: bool
    description: str = ""


PROFILES: dict[str, StealthProfile] = {
    "off": StealthProfile(
        name="off",
        min_interval=0.0,
        jitter=0.0,
        rotate_headers=False,
        adaptive_backoff=False,
        description="No shaping; Nyx identifies itself. Use only on targets you own.",
    ),
    "balanced": StealthProfile(
        name="balanced",
        min_interval=0.05,
        jitter=0.15,
        rotate_headers=True,
        adaptive_backoff=True,
        description="Default. Small per-host spacing with jitter and browser headers.",
    ),
    "paranoid": StealthProfile(
        name="paranoid",
        min_interval=0.40,
        jitter=0.80,
        rotate_headers=True,
        adaptive_backoff=True,
        description="Slow, irregular probing for monitored targets. Scans take longer.",
    ),
}

DEFAULT_PROFILE = "balanced"


@dataclass
class StealthStats:
    requests_paced: int = 0
    sleep_seconds: float = 0.0
    blocked_responses: int = 0
    backoffs: int = 0
    header_sets: int = 0


def _host_of(target: str) -> str:
    """Return a stable pacing key for a URL or bare host."""
    if not target:
        return ""
    parsed = urlparse(target if "://" in target else f"//{target}")
    return (parsed.netloc or parsed.path or "").lower()


class StealthController:
    def __init__(self, profile: str | None = None):
        requested = (profile or os.environ.get("NYX_STEALTH_PROFILE") or DEFAULT_PROFILE).strip().lower()
        self._profile = PROFILES.get(requested, PROFILES[DEFAULT_PROFILE])
        self._lock = threading.Lock()
        self._next_at: dict[str, float] = {}
        self._blocked_until: dict[str, float] = {}
        self._consecutive_blocks: dict[str, int] = {}
        self._stats = StealthStats()
        self._random = random.Random()

    # ── configuration ────────────────────────────────────────────────────────
    @property
    def profile(self) -> StealthProfile:
        return self._profile

    def set_profile(self, name: str) -> StealthProfile:
        normalized = (name or "").strip().lower()
        if normalized not in PROFILES:
            raise ValueError(f"profile must be one of {tuple(PROFILES)}")
        with self._lock:
            self._profile = PROFILES[normalized]
            # A profile change is a fresh start: old slots and block windows
            # belong to the previous cadence and would stall the first request.
            self._next_at.clear()
            self._blocked_until.clear()
            self._consecutive_blocks.clear()
        return self._profile

    def reset_stats(self) -> None:
        with self._lock:
            self._stats = StealthStats()

    # ── headers ──────────────────────────────────────────────────────────────
    def user_agent(self) -> str:
        if self._profile.rotate_headers:
            return self._random.choice(BROWSER_PROFILES).user_agent
        return f"Nyx/{VERSION}"

    def headers(self, existing: dict | None = None) -> dict:
        """Merge stealth defaults under the caller's headers.

        Per-request values always win: a captured request must reach the target
        with the headers the browser actually sent, and an explicit
        ``User-Agent`` from the operator is respected. Client hints are only
        added together with a UA from Nyx's own profile: attaching Chrome hints
        to an operator-supplied Firefox UA would be a stronger fingerprint than
        sending no hints at all.
        """
        merged = dict(existing or {})
        if not self._profile.rotate_headers:
            return merged

        present = {str(key).lower() for key in merged}
        if "user-agent" not in present:
            profile = self._random.choice(BROWSER_PROFILES)
            merged["User-Agent"] = profile.user_agent
            if profile.sec_ch_ua:
                if "sec-ch-ua" not in present:
                    merged["Sec-CH-UA"] = profile.sec_ch_ua
                if "sec-ch-ua-mobile" not in present:
                    merged["Sec-CH-UA-Mobile"] = "?1" if profile.mobile else "?0"
                if "sec-ch-ua-platform" not in present:
                    merged["Sec-CH-UA-Platform"] = f'"{profile.platform}"'
        if "accept" not in present:
            merged["Accept"] = ACCEPT
        if "accept-language" not in present:
            merged["Accept-Language"] = self._random.choice(ACCEPT_LANGUAGES)
        with self._lock:
            self._stats.header_sets += 1
        return merged

    # ── pacing and backoff ───────────────────────────────────────────────────
    async def pace(self, target: str) -> None:
        """Wait for this host's next allowed slot, then reserve it."""
        profile = self._profile
        host = _host_of(target)
        if not host:
            return
        if profile.min_interval <= 0 and profile.jitter <= 0:
            return

        now = time.monotonic()
        with self._lock:
            slot = max(now, self._next_at.get(host, now), self._blocked_until.get(host, now))
            delay = slot - now + self._random.uniform(0, profile.jitter)
            self._next_at[host] = slot + profile.min_interval
            if len(self._next_at) > _MAX_TRACKED_HOSTS:
                self._next_at.clear()
                self._next_at[host] = slot + profile.min_interval
            self._stats.requests_paced += 1
            self._stats.sleep_seconds += delay

        if delay > 0:
            await asyncio.sleep(delay)

    def note_response(self, target: str, status: int | None) -> float:
        """Adapt the host's cadence to a blocking response.

        Returns the backoff in seconds (0 when nothing changed) so a caller can
        log or surface it. Increments are capped: a target that keeps answering
        403 must not turn into a permanent 30-second stall per request.
        """
        if not self._profile.adaptive_backoff or not status:
            return 0.0
        host = _host_of(target)
        if not host:
            return 0.0

        now = time.monotonic()
        with self._lock:
            if status in (403, 429, 503):
                blocks = min(self._consecutive_blocks.get(host, 0) + 1, 6)
                self._consecutive_blocks[host] = blocks
                delay = min(2.0 ** (blocks - 1), 30.0)
                self._blocked_until[host] = max(self._blocked_until.get(host, now), now + delay)
                self._stats.blocked_responses += 1
                self._stats.backoffs += 1
                return delay

            # Success (or an ordinary 4xx) returns to the normal cadence by one
            # step instead of clearing the counter outright: a noisy WAF often
            # alternates blocks and successes.
            self._consecutive_blocks[host] = max(
                0, self._consecutive_blocks.get(host, 0) - 1
            )
            return 0.0

    # ── introspection ────────────────────────────────────────────────────────
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "profile": self._profile.name,
                "available_profiles": {
                    name: {
                        "min_interval_ms": int(profile.min_interval * 1000),
                        "jitter_ms": int(profile.jitter * 1000),
                        "rotate_headers": profile.rotate_headers,
                        "adaptive_backoff": profile.adaptive_backoff,
                        "description": profile.description,
                    }
                    for name, profile in PROFILES.items()
                },
                "ua_client_hints": sum(1 for profile in BROWSER_PROFILES if profile.sec_ch_ua),
                "browser_profiles": len(BROWSER_PROFILES),
                "stats": {
                    "requests_paced": self._stats.requests_paced,
                    "sleep_seconds": round(self._stats.sleep_seconds, 3),
                    "blocked_responses": self._stats.blocked_responses,
                    "backoffs": self._stats.backoffs,
                    "header_sets": self._stats.header_sets,
                },
                "hosts_tracked": len(self._next_at),
            }


stealth = StealthController()
