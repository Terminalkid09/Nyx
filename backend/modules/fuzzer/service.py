import os
import re
import hashlib
import base64
import asyncio
import uuid
import binascii
import urllib.parse
import time
import logging
from pathlib import Path
from itertools import product
import httpx

logger = logging.getLogger(__name__)
from core.events.bus import EventBus
from core.storage.models import FuzzJob, FuzzResult
from core.storage.database import AsyncSessionLocal


MARKER = "§"
MAX_CARTESIAN_PRODUCT = 500_000
MAX_PAYLOADS_PER_JOB = 20_000
FUZZ_WORKERS = 20
FUZZ_RESULT_BATCH = 50
FUZZ_MAX_ANALYSIS_BYTES = 2 * 1024 * 1024
FUZZ_PREVIEW_BYTES = 64 * 1024
FUZZ_REQUEST_PREVIEW_BYTES = 16 * 1024


class TokenBucket:
    def __init__(self, rate: float, burst: int | None = None):
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = rate
        self.burst = burst or max(1, int(rate))
        self.tokens = float(self.burst)
        self.last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self):
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_refill
            self.tokens = min(float(self.burst), self.tokens + elapsed * self.rate)
            self.last_refill = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return
            sleep = (1.0 - self.tokens) / self.rate
            self.tokens = 0.0
            self.last_refill = now + sleep
        await asyncio.sleep(sleep)
MAX_WORDLIST_SIZE = 100_000


class PayloadProcessor:
    @staticmethod
    def add_prefix(payload: str, prefix: str = "") -> str:
        return prefix + payload

    @staticmethod
    def add_suffix(payload: str, suffix: str = "") -> str:
        return payload + suffix

    @staticmethod
    def url_encode(payload: str) -> str:
        return urllib.parse.quote(payload, safe="")

    @staticmethod
    def double_url_encode(payload: str) -> str:
        return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")

    @staticmethod
    def base64_encode(payload: str) -> str:
        return base64.b64encode(payload.encode()).decode()

    @staticmethod
    def hex_encode(payload: str) -> str:
        return payload.encode().hex()

    @staticmethod
    def hex_decode(payload: str) -> str:
        try:
            return bytes.fromhex(payload).decode(errors="replace")
        except (ValueError, binascii.Error):
            return payload

    @staticmethod
    def unicode_encode(payload: str) -> str:
        return "".join(f"\\u{ord(c):04x}" for c in payload)

    @staticmethod
    def reverse(payload: str) -> str:
        return payload[::-1]

    @staticmethod
    def md5_hash(payload: str) -> str:
        return hashlib.md5(payload.encode()).hexdigest()

    @staticmethod
    def sha1_hash(payload: str) -> str:
        return hashlib.sha1(payload.encode()).hexdigest()

    @staticmethod
    def sha256_hash(payload: str) -> str:
        return hashlib.sha256(payload.encode()).hexdigest()

    @staticmethod
    def to_upper(payload: str) -> str:
        return payload.upper()

    @staticmethod
    def to_lower(payload: str) -> str:
        return payload.lower()


WAF_SIGNATURES: list[dict] = [
    {"name": "cloudflare", "body": re.compile(r"cloudflare|cf-ray|__cfduid", re.I)},
    {"name": "cloudflare", "status": 503, "body": re.compile(r"Just a moment|Checking your browser", re.I)},
    {"name": "aws_waf", "headers": ["x-amzn-requestid", "x-amzn-trace-id"]},
    {"name": "aws_waf", "status": 403, "body": re.compile(r"Request blocked|WAF|AWS.WAF", re.I)},
    {"name": "akamai", "headers": ["x-akamai-transformed"]},
    {"name": "akamai", "status": 403, "body": re.compile(r"Reference #|Akamai", re.I)},
    {"name": "modsecurity", "headers": ["x-modsecurity"]},
    {"name": "modsecurity", "body": re.compile(r"ModSecurity|Not Acceptable|406 Not Acceptable", re.I)},
    {"name": "sucuri", "headers": ["x-sucuri-id", "x-sucuri-cache"]},
    {"name": "sucuri", "body": re.compile(r"Sucuri|cloudproxy", re.I)},
    {"name": "f5_bigip", "headers": ["x-sb-error"]},
    {"name": "f5_bigip", "body": re.compile(r"The requested URL was rejected|F5 Networks", re.I)},
    {"name": "imperva", "headers": ["x-iinfo"]},
    {"name": "imperva", "body": re.compile(r"Incapsula|imperva", re.I)},
    {"name": "wordfence", "body": re.compile(r"Wordfence|blocked by Wordfence", re.I)},
    {"name": "comodo", "body": re.compile(r"Comodo|cwatch", re.I)},
    {"name": "barracuda", "body": re.compile(r"Barracuda|Blocked by Barracuda", re.I)},
    {"name": "generic_waf", "status": 406, "body": re.compile(r"blocked|rejected|forbidden|denied|attack detected", re.I)},
    {"name": "generic_waf", "status": 429, "body": re.compile(r"rate limit|too many requests|slow down", re.I)},
    {"name": "generic_waf", "status": 403, "body": re.compile(r"blocked|rejected|forbidden|denied|attack detected", re.I)},
]

WAF_BLOCK_STATUSES: set[int] = {403, 429, 503, 406}


class FuzzerService:
    def __init__(self, event_bus: EventBus, wordlists_dir: str | Path | None = None):
        self.event_bus = event_bus
        self._cancel_flags: set[uuid.UUID] = set()
        self._waf_detected: dict[str, bool] = {}
        self._waf_backoff_until: dict[str, float] = {}
        self._consecutive_blocks: dict[str, int] = {}
        if wordlists_dir:
            self.wordlists_dir = Path(wordlists_dir)
        else:
            self.wordlists_dir = Path(__file__).parent / "wordlists"

    def detect_waf(self, status: int | None, headers: dict | None, body: str | None, target: str) -> str | None:
        if not headers:
            headers = {}
        if not body:
            body = ""
        for sig in WAF_SIGNATURES:
            sig_name = sig["name"]
            if "status" in sig and status != sig["status"]:
                continue
            if "body" in sig and not sig["body"].search(body):
                continue
            if "headers" in sig:
                if not any(h.lower() in {k.lower() for k in headers} for h in sig["headers"]):
                    continue
            return sig_name
        if status in WAF_BLOCK_STATUSES:
            return "unknown_waf"
        return None

    def apply_waf_backoff(self, target: str, waf_name: str | None) -> float:
        now = time.time()
        if waf_name is None:
            self._consecutive_blocks[target] = max(0, self._consecutive_blocks.get(target, 0) - 2)
            if target in self._waf_backoff_until:
                del self._waf_backoff_until[target]
            return 0.0

        self._waf_detected[target] = True
        self._consecutive_blocks[target] = self._consecutive_blocks.get(target, 0) + 1
        blocks = self._consecutive_blocks[target]

        delay = min(0.5 * (2 ** (blocks - 1)), 30.0)
        self._waf_backoff_until[target] = now + delay
        return delay

    def extract_positions(self, template: str) -> list[tuple[str, str, str]]:
        pattern = re.compile(r"§([^§]+)§")
        positions = []
        last_end = 0
        for m in pattern.finditer(template):
            name = m.group(1)
            before = template[last_end:m.start()]
            after = template[m.end():]
            positions.append((name, before, after))
            last_end = m.end()
        return positions

    def expand_wordlist(self, path: str) -> list[str]:
        if ".." in path:
            logger.warning("Blocked path traversal in wordlist: %s", path)
            return []

        p = Path(path)
        # Windows-style drive letters must be treated as absolute on every OS:
        # on POSIX, Path("C:/Windows/win.ini").is_absolute() is False and it
        # would fall through to the relative branch and raise. PurePath cannot
        # parse foreign-platform syntax, so match the drive prefix explicitly.
        _looks_abs = p.is_absolute() or os.path.isabs(path) or re.match(r"^[A-Za-z]:[/\\]", path)
        if _looks_abs:
            # Absolute paths are only honored for the wordlist directories Nyx
            # itself exposes via list_wordlists() — reading arbitrary files
            # from anywhere on disk is not acceptable.
            allowed_roots = [
                self.wordlists_dir.resolve(),
                (Path(__file__).parent / "wordlists").resolve(),
            ]
            try:
                resolved = p.resolve()
            except OSError:
                return []
            if not any(resolved.is_relative_to(root) for root in allowed_roots):
                logger.warning("Blocked wordlist outside allowed directories: %s", path)
                return []
            if not resolved.exists() or not resolved.is_file():
                logger.warning("Wordlist not found: %s", path)
                return []
            if resolved.suffix not in (".txt",):
                logger.warning("Only .txt wordlists allowed: %s", path)
                return []
            lines = [line.strip() for line in resolved.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
            return lines[:MAX_WORDLIST_SIZE]

        wl_path = self.wordlists_dir / path
        if wl_path.exists():
            lines = [line.strip() for line in wl_path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
            return lines[:MAX_WORDLIST_SIZE]
        try:
            import importlib.resources as res
            text = res.read_text("modules.fuzzer.wordlists", path)
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            return lines[:MAX_WORDLIST_SIZE]
        except (FileNotFoundError, ModuleNotFoundError):
            return []

    def list_wordlists(self) -> list[str]:
        """Return absolute paths for all built-in wordlists so the UI can pass them directly."""
        files: list[str] = []

        # Primary wordlists directory (configured by caller, usually backend/wordlists/)
        if self.wordlists_dir.exists():
            for f in sorted(self.wordlists_dir.iterdir()):
                if f.is_file() and f.suffix == ".txt":
                    files.append(str(f.resolve()))

        # Secondary: modules/fuzzer/wordlists/ for security payloads (sqli, xss, etc.)
        secondary = Path(__file__).parent / "wordlists"
        if secondary.exists() and secondary.resolve() != self.wordlists_dir.resolve():
            for f in sorted(secondary.iterdir()):
                if f.is_file() and f.suffix == ".txt":
                    abs_path = str(f.resolve())
                    if abs_path not in files:
                        files.append(abs_path)

        return files

    def generate_payloads(self, positions: list[dict], wordlists: dict[str, list[str]], attack_type: str) -> list[dict[str, str]]:
        pos_names = [p["name"] for p in positions]
        if not positions:
            return []

        if attack_type == "sniper":
            results = []
            for pos in positions:
                pname = pos["name"]
                wl = wordlists.get(pname, [])
                processors_list = pos.get("processors", [])
                for payload in wl:
                    processed = self.apply_processing(payload, processors_list)
                    mapping = {n: "" for n in pos_names}
                    mapping[pname] = processed
                    results.append(mapping)
            return results

        elif attack_type == "batteringram":
            first_pos = positions[0]
            wl = wordlists.get(first_pos["name"], [])
            results = []
            for payload in wl:
                mapping = {}
                for pos in positions:
                    pname = pos["name"]
                    processors_list = pos.get("processors", [])
                    mapping[pname] = self.apply_processing(payload, processors_list)
                results.append(mapping)
            return results

        elif attack_type == "pitchfork":
            max_len = max((len(wordlists.get(p["name"], [])) for p in positions), default=0)
            results = []
            for i in range(max_len):
                mapping = {}
                for pos in positions:
                    pname = pos["name"]
                    wl = wordlists.get(pname, [])
                    processors_list = pos.get("processors", [])
                    payload = wl[i] if i < len(wl) else ""
                    mapping[pname] = self.apply_processing(payload, processors_list)
                results.append(mapping)
            return results

        elif attack_type == "clusterbomb":
            all_wordlists = [wordlists.get(p["name"], []) for p in positions]
            total = 1
            for wl in all_wordlists:
                total *= len(wl)
                if total > MAX_CARTESIAN_PRODUCT:
                    logger.warning("Cartesian product %d exceeds limit %d, truncating", total, MAX_CARTESIAN_PRODUCT)
                    break
            results = []
            count = 0
            for combo in product(*all_wordlists):
                if count >= MAX_CARTESIAN_PRODUCT:
                    break
                mapping = {}
                for i, pos in enumerate(positions):
                    pname = pos["name"]
                    processors_list = pos.get("processors", [])
                    mapping[pname] = self.apply_processing(combo[i], processors_list)
                results.append(mapping)
                count += 1
            return results

        return []

    def apply_processing(self, payload: str, processors: list[str]) -> str:
        result = payload
        for proc in processors:
            if proc == "url_encode":
                result = PayloadProcessor.url_encode(result)
            elif proc == "double_url_encode":
                result = PayloadProcessor.double_url_encode(result)
            elif proc == "base64_encode":
                result = PayloadProcessor.base64_encode(result)
            elif proc == "hex_encode":
                result = PayloadProcessor.hex_encode(result)
            elif proc == "hex_decode":
                result = PayloadProcessor.hex_decode(result)
            elif proc == "unicode_encode":
                result = PayloadProcessor.unicode_encode(result)
            elif proc == "reverse":
                result = PayloadProcessor.reverse(result)
            elif proc == "md5_hash":
                result = PayloadProcessor.md5_hash(result)
            elif proc == "sha1_hash":
                result = PayloadProcessor.sha1_hash(result)
            elif proc == "sha256_hash":
                result = PayloadProcessor.sha256_hash(result)
            elif proc == "to_upper":
                result = PayloadProcessor.to_upper(result)
            elif proc == "to_lower":
                result = PayloadProcessor.to_lower(result)
            elif proc.startswith("add_prefix:"):
                result = PayloadProcessor.add_prefix(result, proc[len("add_prefix:"):])
            elif proc.startswith("add_suffix:"):
                result = PayloadProcessor.add_suffix(result, proc[len("add_suffix:"):])
        return result

    def _substitute(self, template: str, payloads: dict[str, str]) -> str:
        result = template
        for name, value in payloads.items():
            result = result.replace(f"§{name}§", value)
        return result

    VALID_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"}

    def _parse_raw_http(self, raw: str) -> dict:
        lines = raw.split("\r\n") if "\r\n" in raw else raw.split("\n")
        parts = lines[0].split(" ", 2)
        if len(parts) < 3 or parts[0].upper() not in self.VALID_HTTP_METHODS:
            raise ValueError("Invalid HTTP request line")
        method = parts[0]
        path = parts[1]
        headers = {}
        i = 1
        while i < len(lines) and lines[i].strip():
            key, _, value = lines[i].partition(":")
            headers[key.strip()] = value.strip()
            i += 1
        body = "\n".join(lines[i + 1:]) if i + 1 < len(lines) else None
        host = headers.get("Host", "")
        scheme = "https"
        url = f"{scheme}://{host}{path}"
        return {"method": method, "url": url, "headers": headers, "content": body}

    async def _flush_results(self, job_id: uuid.UUID, results: list[dict]):
        """Persist a bounded batch of results outside the job JSON column."""
        if not results:
            return
        async with AsyncSessionLocal() as db:
            db.add_all([FuzzResult(job_id=job_id, **result) for result in results])
            await db.commit()

    async def _set_progress(self, job_id: uuid.UUID, completed: int, total: int):
        async with AsyncSessionLocal() as db:
            job = await db.get(FuzzJob, job_id)
            if job is None:
                return
            job.completed_requests = completed
            await db.commit()
        await self.event_bus.publish({
            "type": "fuzz.progress",
            "job_id": job_id,
            "completed": completed,
            "total": total,
        })

    async def _finalize_job(self, job_id: uuid.UUID, completed: int, failed: bool = False):
        """Always leave a terminal status, even after cancellation or errors."""
        try:
            async with AsyncSessionLocal() as db:
                job = await db.get(FuzzJob, job_id)
                if job is None:
                    return
                if job_id in self._cancel_flags:
                    job.status = "cancelled"
                elif failed:
                    job.status = "failed"
                else:
                    job.status = "done"
                job.completed_requests = completed
                await db.commit()
        except Exception as exc:
            logger.error("Could not finalize fuzz job %s: %s", job_id, exc)
        finally:
            self._cancel_flags.discard(job_id)

    @staticmethod
    def validate_matchers(
        extractors: list[dict], grep_matches: list[dict]
    ) -> str | None:
        """Return why an extractor/grep config is invalid, or None.

        The API rejects these at creation time; this check also covers jobs
        replayed from stored JSON and runs before any request is sent.
        """
        for ext in extractors:
            name = ext.get("name", "")
            pattern = ext.get("pattern", "")
            if not isinstance(pattern, str):
                return f"extractor {name!r}: pattern must be a string"
            if not ext.get("is_regex"):
                continue
            group = ext.get("group", 0)
            if not isinstance(group, int) or isinstance(group, bool) or group < 0:
                return f"extractor {name!r}: group must be a non-negative integer"
            try:
                compiled = re.compile(pattern)
            except (re.error, TypeError) as exc:
                return f"extractor {name!r}: invalid regex: {exc}"
            if group > compiled.groups:
                return (
                    f"extractor {name!r}: group {group} does not exist in a "
                    f"pattern with {compiled.groups} group(s)"
                )
        for gm in grep_matches:
            name = gm.get("name", "")
            pattern = gm.get("pattern", "")
            if not isinstance(pattern, str):
                return f"grep {name!r}: pattern must be a string"
            if not gm.get("is_regex"):
                continue
            try:
                re.compile(pattern)
            except (re.error, TypeError) as exc:
                return f"grep {name!r}: invalid regex: {exc}"
        return None

    def _extract_values(
        self, body_text: str, extractors: list[dict], job_id: uuid.UUID
    ) -> dict:
        """Run every extractor in isolation so one bad entry cannot erase a result.

        ``m.lastindex`` is the last group that participated in the match, not
        the number of groups: using it made an optional group silently fall
        back to the whole match. ``pattern.groups`` is the real bound, and
        ``m.group(group)`` is None when the group exists but did not match.
        """
        extracted: dict = {}
        for ext in extractors:
            name = ext.get("name", "")
            pattern = ext.get("pattern", "")
            group = ext.get("group", 0)
            if not isinstance(pattern, str):
                extracted[name] = None
                logger.warning(
                    "Fuzzer job %s: extractor %r has a non-string pattern",
                    job_id,
                    name,
                )
                continue
            if not ext.get("is_regex"):
                idx = body_text.find(pattern)
                extracted[name] = pattern if idx != -1 else None
                continue
            try:
                if not isinstance(group, int) or isinstance(group, bool) or group < 0:
                    raise ValueError("group must be a non-negative integer")
                m = re.search(pattern, body_text)
                if m is None:
                    extracted[name] = None
                elif group > m.re.groups:
                    raise ValueError(
                        f"group {group} does not exist in a pattern with "
                        f"{m.re.groups} group(s)"
                    )
                else:
                    extracted[name] = m.group(group)
            except (re.error, TypeError, ValueError) as exc:
                extracted[name] = None
                logger.warning(
                    "Fuzzer job %s: extractor %r failed: %s", job_id, name, exc
                )
        return extracted

    def _grep_values(
        self, body_text: str, grep_matches: list[dict], job_id: uuid.UUID
    ) -> dict:
        """Run every grep in isolation so an invalid regex cannot drop the result."""
        matches: dict = {}
        for gm in grep_matches:
            name = gm.get("name", "")
            pattern = gm.get("pattern", "")
            if not isinstance(pattern, str):
                matches[name] = False
                logger.warning(
                    "Fuzzer job %s: grep %r has a non-string pattern", job_id, name
                )
                continue
            try:
                if gm.get("is_regex"):
                    matches[name] = bool(re.search(pattern, body_text))
                else:
                    matches[name] = pattern in body_text
            except (re.error, TypeError) as exc:
                matches[name] = False
                logger.warning(
                    "Fuzzer job %s: grep %r failed: %s", job_id, name, exc
                )
        return matches

    async def _send_payload(
        self,
        client: httpx.AsyncClient,
        template: str,
        payload_map: dict[str, str],
        grep_matches: list[dict],
        extractors: list[dict],
        job_id: uuid.UUID,
    ) -> dict | None:
        """Send one request, keeping memory bounded for hostile response bodies."""
        if job_id in self._cancel_flags:
            return None

        request_str = self._substitute(template, payload_map)
        request_preview = request_str[:FUZZ_REQUEST_PREVIEW_BYTES]
        try:
            parsed = self._parse_raw_http(request_str)
        except ValueError:
            return {
                "payload": payload_map,
                "error": "Invalid HTTP request line",
                "status": None,
                "size": 0,
                "time_ms": 0,
                "waf_detected": None,
                "grep_results": {},
                "extracted": {},
                "request_preview": request_preview,
                "response_preview": None,
                "body_truncated": False,
                "body_sha256": None,
            }

        try:
            started = time.perf_counter()
            async with client.stream(**parsed) as resp:
                body = bytearray()
                received = 0
                truncated = False
                async for chunk in resp.aiter_bytes():
                    received += len(chunk)
                    room = FUZZ_MAX_ANALYSIS_BYTES - len(body)
                    if room > 0:
                        body.extend(chunk[:room])
                    if len(body) >= FUZZ_MAX_ANALYSIS_BYTES:
                        truncated = True
                        break

                body_text = bytes(body).decode(resp.encoding or "utf-8", errors="replace")
                body_sha256 = hashlib.sha256(bytes(body)).hexdigest()
                resp_headers_str = "\r\n".join(
                    f"{k}: {v}" for k, v in resp.headers.items()
                )[:FUZZ_REQUEST_PREVIEW_BYTES]
                response_str = (
                    f"HTTP/1.1 {resp.status_code} {resp.reason_phrase}\r\n"
                    f"{resp_headers_str}\r\n\r\n{body_text[:FUZZ_PREVIEW_BYTES]}"
                )[: FUZZ_PREVIEW_BYTES + FUZZ_REQUEST_PREVIEW_BYTES]

                target_host = parsed.get("url", "")
                waf_name = self.detect_waf(
                    resp.status_code, dict(resp.headers), body_text, target_host
                )
                backoff_seconds = self.apply_waf_backoff(target_host, waf_name)
                if backoff_seconds > 0 and job_id not in self._cancel_flags:
                    await asyncio.sleep(backoff_seconds)
                if job_id in self._cancel_flags:
                    return None

                content_length = resp.headers.get("content-length", "")
                size = int(content_length) if content_length.isdigit() else received
                if size < received:
                    size = received

                result = {
                    "payload": payload_map,
                    "status": resp.status_code,
                    "size": size,
                    "time_ms": int((time.perf_counter() - started) * 1000),
                    "error": None,
                    "waf_detected": waf_name,
                    "grep_results": {},
                    "extracted": {},
                    "request_preview": request_preview,
                    "response_preview": response_str,
                    "body_truncated": truncated,
                    "body_sha256": body_sha256,
                }

                result["grep_results"] = self._grep_values(
                    body_text, grep_matches, job_id
                )
                result["extracted"] = self._extract_values(
                    body_text, extractors, job_id
                )

                return result
        except Exception as exc:
            return {
                "payload": payload_map,
                "error": str(exc),
                "status": None,
                "size": 0,
                "time_ms": 0,
                "waf_detected": None,
                "grep_results": {},
                "extracted": {},
                "request_preview": request_preview,
                "response_preview": None,
                "body_truncated": False,
                "body_sha256": None,
            }

    async def run_job(
        self,
        job_id: uuid.UUID,
        template: str,
        positions: list[dict],
        wordlists: dict[str, list[str]],
        attack_type: str,
        processors: list[str],
        grep_matches: list[dict],
        extractors: list[dict],
        rate_limit_rps: int,
    ):
        config_error = self.validate_matchers(extractors, grep_matches)
        if config_error:
            logger.error(
                "Fuzz job %s rejected before sending traffic: %s",
                job_id,
                config_error,
            )
            await self._finalize_job(job_id, 0, failed=True)
            return

        try:
            rate_limiter = TokenBucket(rate=float(rate_limit_rps))
        except ValueError:
            logger.error("Invalid fuzzer rate limit for job %s: %s", job_id, rate_limit_rps)
            await self._finalize_job(job_id, 0, failed=True)
            return

        payload_mappings = self.generate_payloads(positions, wordlists, attack_type)
        if len(payload_mappings) > MAX_PAYLOADS_PER_JOB:
            logger.warning(
                "Fuzz job %s would send %s requests; capping at %s",
                job_id,
                len(payload_mappings),
                MAX_PAYLOADS_PER_JOB,
            )
            payload_mappings = payload_mappings[:MAX_PAYLOADS_PER_JOB]
        total = len(payload_mappings)

        async with AsyncSessionLocal() as db:
            job = await db.get(FuzzJob, job_id)
            if job is None:
                return
            job.status = "running"
            job.total_requests = total
            job.completed_requests = 0
            await db.commit()

        if total == 0:
            await self._finalize_job(job_id, 0)
            return

        queue: asyncio.Queue = asyncio.Queue()
        for mapping in payload_mappings:
            queue.put_nowait(mapping)

        lock = asyncio.Lock()
        buffer: list[dict] = []
        completed = 0
        failed = False

        async def worker():
            nonlocal completed, failed
            while True:
                try:
                    mapping = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                try:
                    if job_id in self._cancel_flags:
                        continue
                    await rate_limiter.acquire()
                    if job_id in self._cancel_flags:
                        continue
                    result = await self._send_payload(
                        client, template, mapping, grep_matches, extractors, job_id
                    )
                    if result is None:
                        continue
                    async with lock:
                        buffer.append(result)
                        completed += 1
                        if len(buffer) >= FUZZ_RESULT_BATCH:
                            await self._flush_results(job_id, buffer)
                            buffer.clear()
                            await self._set_progress(job_id, completed, total)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.error("Fuzzer worker failed for job %s: %s", job_id, exc)
                    failed = True
                    return
                finally:
                    queue.task_done()

        limits = httpx.Limits(
            max_connections=FUZZ_WORKERS,
            max_keepalive_connections=FUZZ_WORKERS,
        )
        async with httpx.AsyncClient(verify=False, timeout=10, limits=limits) as client:
            workers = [
                asyncio.create_task(worker())
                for _ in range(min(FUZZ_WORKERS, total))
            ]
            try:
                await asyncio.gather(*workers)
            except asyncio.CancelledError:
                failed = True
                for task in workers:
                    task.cancel()
                await asyncio.gather(*workers, return_exceptions=True)
                raise
            finally:
                async with lock:
                    if buffer:
                        try:
                            await self._flush_results(job_id, buffer)
                            buffer.clear()
                        except Exception as exc:
                            logger.error(
                                "Could not flush final fuzz results for %s: %s", job_id, exc
                            )
                            failed = True
                    try:
                        await self._set_progress(job_id, completed, total)
                    except Exception as exc:
                        logger.error(
                            "Could not persist fuzz progress for %s: %s", job_id, exc
                        )
                        failed = True
                await self._finalize_job(job_id, completed, failed=failed)

    def cancel_job(self, job_id: uuid.UUID):
        self._cancel_flags.add(job_id)
