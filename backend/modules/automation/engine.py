import asyncio
import logging
import re
import uuid
from collections import defaultdict
from urllib.parse import urlparse, parse_qs, urljoin
from datetime import datetime, timezone, timedelta

from core.stealth import stealth

logger = logging.getLogger(__name__)

URL_PATTERN = re.compile(r'(?:href|src|action)=["\']([^"\']+)["\']', re.IGNORECASE)
API_PATTERNS = re.compile(r'/api/|/v\d+/|/graphql|/rest/', re.IGNORECASE)
STATIC_EXTENSIONS = re.compile(r'\.(jpg|jpeg|png|gif|css|js|woff|ttf|ico|svg|webp|bmp|ico|pdf)$', re.IGNORECASE)


class AutoScanEngine:
    def __init__(self, event_bus, passive_scanner, active_scanner):
        self.event_bus = event_bus
        self.passive_scanner = passive_scanner
        self.active_scanner = active_scanner
        self.discovered_urls: dict[str, dict] = {}
        self.pending_queue: list[dict] = []
        self._subscriptions = []
        self._queue_task = None
        self._running = False

        # Active auto-scanning is OFF by default: a full active scan (148
        # checks) on every captured URL with query params saturated the event
        # loop (health took ~13s, the whole UI froze — Proxy tab and Activity
        # Monitor stopped updating). The passive scanner still analyses every
        # request for free; active scanning is opt-in via the config API.
        self.auto_active_scan = False
        self.max_concurrent_active_scans = 1
        self.scan_delay_ms = 500
        # Even when enabled, never scan more than this many params per URL.
        self.max_params_per_scan = 12
        # Both default OFF/ON respectively; Live Audit flips them through its
        # toggles. They used to exist only in the UI and were never read.
        self.auto_param_discovery = False
        self.enforce_scope = True
        self._param_discovery_inflight: set[str] = set()
        self._param_discovery_sem = asyncio.Semaphore(1)

        self._learning_mode = True
        self._learning_domains: set[str] = set()
        self._learning_paths: dict[str, int] = defaultdict(int)
        self._learning_start: datetime | None = None
        self._auto_scope: dict = {"include": [], "exclude": []}

    async def start(self):
        self._running = True
        self.event_bus.subscribe('request.captured', self._on_request_captured)
        self.event_bus.subscribe('response.received', self._on_response_received)
        self._queue_task = asyncio.create_task(self._queue_loop())
        logger.info("AutoScanEngine started")

    def stop(self):
        self._running = False
        self.event_bus.unsubscribe('request.captured', self._on_request_captured)
        self.event_bus.unsubscribe('response.received', self._on_response_received)
        if self._queue_task:
            self._queue_task.cancel()
        self.pending_queue.clear()
        logger.info("AutoScanEngine stopped")

    async def _on_request_captured(self, event: dict):
        url = event.get('url', '')
        if not url:
            return

        await self._learn_from_traffic(url)

        self._add_discovered(url, 'request', event)

        new_params = self._extract_new_params(url)
        if new_params and self.auto_active_scan:
            self._enqueue_scan(url, new_params, event)

        if self.auto_param_discovery and not parse_qs(urlparse(url).query):
            self._schedule_param_discovery(url, event)

        extracted = self._extract_urls_from_request(event)
        for u in extracted:
            self._add_discovered(u, 'request_extracted', event)

    async def _on_response_received(self, event: dict):
        body = event.get('body', '') or ''
        extracted = self._extract_urls_from_body(body, event.get('content_type', ''))
        for u in extracted:
            self._add_discovered(u, 'response_body', event)

        if API_PATTERNS.search(body):
            endpoints = self._extract_api_endpoints(body)
            for ep in endpoints:
                self._add_discovered(ep, 'api_endpoint', event)

        redirect_url = self._get_redirect_url(event)
        if redirect_url:
            self._add_discovered(redirect_url, 'redirect', event)

    @staticmethod
    def _absolute_url(url: str, event: dict) -> str | None:
        """Resolve a discovered link against the request that carried it.

        Response bodies are full of relative links (``href="/admin"``). They
        used to be stored verbatim, producing entries with ``host=''`` that the
        scope check rejected and no scan could ever reach (BUG-13).
        """
        if not url:
            return None
        base = event.get("url") or ""
        if url.startswith(("http://", "https://")):
            resolved = url
        elif url.startswith("//"):
            scheme = urlparse(base).scheme or "https"
            resolved = f"{scheme}:{url}"
        elif base:
            resolved = urljoin(base, url)
        else:
            return None
        parsed = urlparse(resolved)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        return resolved

    def _add_discovered(self, url: str, source: str, event: dict):
        url = self._absolute_url(url, event)
        if not url:
            return
        if url not in self.discovered_urls:
            self.discovered_urls[url] = {
                'url': url,
                'source': source,
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'host': urlparse(url).hostname or '',
            }
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                # No event loop (unit tests, sync context): record the URL but
                # skip the broadcast. Calling create_task here would build a
                # coroutine that is never awaited.
                return
            loop.create_task(self._publish_url_discovered(url, source))

    async def _publish_url_discovered(self, url: str, source: str):
        await self.event_bus.publish({
            'type': 'automation.url_discovered',
            'url': url,
            'source': source,
        })

    def _extract_urls_from_request(self, event: dict) -> list[str]:
        urls = []
        url = event.get('url', '')
        if url:
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            for values in qs.values():
                for v in values:
                    if v.startswith('http://') or v.startswith('https://'):
                        urls.append(v)
        return urls

    def _extract_urls_from_body(self, body: str, content_type: str) -> list[str]:
        urls = set()
        for match in URL_PATTERN.finditer(body):
            val = match.group(1)
            if val.startswith('http://') or val.startswith('https://') or val.startswith('/') or val.startswith('.'):
                urls.add(val)
        return list(urls)

    def _extract_api_endpoints(self, body: str) -> list[str]:
        endpoints = set()
        for match in URL_PATTERN.finditer(body):
            val = match.group(1)
            if API_PATTERNS.search(val):
                endpoints.add(val)
        return list(endpoints)

    def _get_redirect_url(self, event: dict) -> str | None:
        headers = event.get('headers', {}) or {}
        location = headers.get('location') or headers.get('Location')
        if location:
            return location
        return None

    def _extract_new_params(self, url: str) -> list[str] | None:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if not qs:
            return None
        params = list(qs.keys())
        for item in self.pending_queue:
            if item.get('url') == url:
                existing = set(item.get('params', []))
                new = [p for p in params if p not in existing]
                if new:
                    item['params'].extend(new)
                return None
        return params

    def _enqueue_scan(self, url: str, params: list[str], event: dict):
        parsed = urlparse(url)
        priority = 2 if API_PATTERNS.search(url) else 1
        self.pending_queue.append({
            'url': url,
            # Carry the originating session/request so findings from the queue
            # land in the session the user is looking at. Without these,
            # persist_results() fell back to DEFAULT_SESSION_ID (BUG-16).
            'session_id': event.get('session_id'),
            'request_id': event.get('request_id'),
            # Cap the param set: scanning hundreds of params per URL (video
            # stream URLs with 17+ params were common) multiplies the request
            # count by 148 checks each — the resource bomb that froze the app.
            'params': params[:self.max_params_per_scan],
            'priority': priority,
            'host': parsed.hostname or '',
            'discovered_at': datetime.now(timezone.utc).isoformat(),
        })

    async def _queue_loop(self):
        while self._running:
            await self._process_batch()
            await asyncio.sleep(self.scan_delay_ms / 1000.0)

    async def _process_batch(self):
        if not self.pending_queue or not self.auto_active_scan:
            return

        self.pending_queue.sort(key=lambda x: (-x['priority'], x['host']))

        batch = self.pending_queue[:self.max_concurrent_active_scans]
        self.pending_queue = self.pending_queue[self.max_concurrent_active_scans:]

        tasks = []
        for item in batch:
            tasks.append(self._scan_url(item))
        if tasks:
            await asyncio.gather(*tasks)

    def _schedule_param_discovery(self, url: str, event: dict) -> None:
        """Probe a parameter-less URL for hidden params, at most once at a time."""
        if url in self._param_discovery_inflight:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._param_discovery_inflight.add(url)
        loop.create_task(self._discover_params(url, event))

    async def _discover_params(self, url: str, event: dict) -> None:
        try:
            async with self._param_discovery_sem:
                discovered = await self.active_scanner.discover_params(url) or []
            names = []
            for entry in discovered:
                name = entry.get("name") if isinstance(entry, dict) else str(entry)
                if name and name not in names:
                    names.append(name)
            await self.event_bus.publish({
                "type": "automation.params_discovered",
                "url": url,
                "params": names,
                "session_id": event.get("session_id"),
            })
            if names and self.auto_active_scan:
                self._enqueue_scan(url, names, event)
        except Exception as exc:
            logger.warning("Param discovery failed for %s: %s", url, exc)
        finally:
            self._param_discovery_inflight.discard(url)

    async def _scan_url(self, item: dict):
        url = item['url']
        params = item['params']

        # Scope is a barrier, not a UI filter: never probe a host the session
        # owner did not authorize. No rules configured means "allow", matching
        # the pre-existing behaviour of check_scope().
        if self.enforce_scope:
            try:
                session_uuid = uuid.UUID(str(item['session_id'])) if item.get('session_id') else None
            except (TypeError, ValueError):
                session_uuid = None
            from core.authorization import authorize
            allowed, kind, detail = await authorize(session_uuid, url)
            if not allowed:
                logger.info("AutoScan skipped %s (%s: %s)", url, kind, detail)
                await self.event_bus.publish({
                    "type": "automation.scan_skipped",
                    "url": url,
                    "session_id": item.get('session_id'),
                    "reason": kind,
                    "rule": detail,
                })
                return

        logger.info("Active scanning %s with params %s", url, params)

        await self.event_bus.publish({
            'type': 'automation.scan_started',
            'url': url,
            'checks_count': len(params),
        })

        base_request = {
            'method': 'GET',
            'url': url,
            'headers': stealth.headers(),
            'body': None,
        }

        findings = 0
        error = None
        try:
            # "fast" depth: skips heavy checks (blind/time-based/OAST) and
            # caps payloads — full-depth scans on every captured URL are what
            # froze the backend (see __init__ note). Passing ``item`` as the
            # event keeps the session attribution (BUG-16).
            results = await self.active_scanner.run_checks(
                base_request, params, event=item, depth="fast"
            )
            findings = len(results or [])
            logger.info("Scan of %s complete: %d findings", url, findings)
        except Exception as e:
            error = str(e)
            logger.error("Active scan of %s failed: %s", url, e)
        finally:
            await self.event_bus.publish({
                "type": "automation.scan_completed",
                "url": url,
                "session_id": item.get("session_id"),
                "findings": findings,
                "error": error,
            })

    async def _learn_from_traffic(self, url: str):
        if not self._learning_mode:
            return

        if self._learning_start is None:
            self._learning_start = datetime.now(timezone.utc)

        elapsed = datetime.now(timezone.utc) - self._learning_start
        if elapsed > timedelta(minutes=2):
            self._learning_mode = False
            self._auto_scope = self._build_auto_scope()
            logger.info("AutoScope: learned scope for domains %s", list(self._learning_domains))
            await self.event_bus.publish({
                "type": "automation.scope_learned",
                "scope": self._auto_scope,
            })
            return

        parsed = urlparse(url)
        domain = parsed.hostname or ""
        if domain:
            self._learning_domains.add(domain)
        path = parsed.path or "/"
        self._learning_paths[path] += 1

    def _build_auto_scope(self) -> dict:
        include = list(self._learning_domains)
        exclude = [f".*{ext}$" for ext in [".jpg", ".jpeg", ".png", ".gif", ".css", ".js", ".woff", ".ttf", ".ico", ".svg", ".webp", ".bmp", ".pdf"]]
        return {"include": include, "exclude": exclude}

    def get_auto_scope(self) -> dict:
        return dict(self._auto_scope)

    def get_discovered_urls(self) -> list[dict]:
        return list(self.discovered_urls.values())

    def get_pending_scans(self) -> list[dict]:
        return [
            {'url': item['url'], 'priority': item['priority']}
            for item in self.pending_queue
        ]

    def get_config(self) -> dict:
        return {
            'auto_active_scan': self.auto_active_scan,
            'auto_param_discovery': self.auto_param_discovery,
            'enforce_scope': self.enforce_scope,
            'max_concurrent': self.max_concurrent_active_scans,
            'scan_delay_ms': self.scan_delay_ms,
        }

    def update_config(self, config: dict):
        if 'auto_active_scan' in config:
            self.auto_active_scan = bool(config['auto_active_scan'])
        if 'auto_param_discovery' in config:
            self.auto_param_discovery = bool(config['auto_param_discovery'])
        if 'enforce_scope' in config:
            self.enforce_scope = bool(config['enforce_scope'])
        if 'max_concurrent' in config:
            self.max_concurrent_active_scans = int(config['max_concurrent'])
        if 'scan_delay_ms' in config:
            self.scan_delay_ms = int(config['scan_delay_ms'])
