import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from urllib.parse import urlparse
from core.config import settings
from core.events.bus import EventBus
from core.stealth import stealth
from core.storage.finding_events import persist_results
from modules.scanner.fingerprint import fingerprint_server, select_checks_for_target
from modules.scanner.cvss_mapper import get_cvss_for_cwe
from modules.scanner.context import RequestContext
from modules.scanner.finding_metadata import derive_finding_metadata
from modules.scanner.active.matrix import MatrixScanner

logger = logging.getLogger(__name__)


_HTTPX_REQUEST_FIELDS = frozenset({
    "method", "url", "headers", "params", "cookies", "auth",
    "content", "data", "files", "json", "follow_redirects", "timeout",
    "extensions",
})


def normalize_base_request(base_request: dict) -> dict:
    """Translate the UI/CLI event shape into what httpx understands.

    Checks call ``client.request(**request)``. A captured request also carries
    evidence-only keys such as ``request_headers``, ``request_body`` and
    ``response_status``; passing those through raised TypeError inside each
    check's ``except Exception: continue``, so a real vulnerable target yielded
    zero findings. Keep only httpx's request fields and map ``body`` to
    ``content``. The original event is still used for evidence.
    """
    request = {k: v for k, v in base_request.items() if k in _HTTPX_REQUEST_FIELDS}
    body = base_request.get("body")
    if body is not None and "content" not in request and "data" not in request:
        request["content"] = body
    return request


def remember_finding(result, seen: set) -> bool:
    """Return True the first time a weakness is reported for a parameter.

    Several checks cover the same weakness (error-based and variant XSS, LDAP
    payload families): keying on the title kept every one of them and a single
    reflected parameter produced three findings. The stable identity of a
    finding is (CWE, parameter); the title is only a fallback for checks that
    do not set a CWE. Different parameters stay distinct (BUG-02).
    """
    cwe = str(getattr(result, "cwe", None) or "")
    param = str(getattr(result, "param", None) or "")
    # A parameter name is not unique across locations: ``id`` in the query and
    # ``id`` in a JSON body are different findings. Query keeps the historical
    # key so existing scans do not start duplicating themselves.
    location = str(getattr(result, "location", None) or "")
    if location and location != "query":
        key = ("cwe", cwe, location, param) if cwe else ("title", str(getattr(result, "title", None) or ""), location, param)
    elif cwe:
        key = ("cwe", cwe, param)
    else:
        key = ("title", str(getattr(result, "title", None) or ""), param)
    if key in seen:
        return False
    seen.add(key)
    return True


class ActiveScanner:
    def __init__(self, event_bus: EventBus | None = None):
        self.event_bus = event_bus
        self._checks: list | None = None

    @property
    def checks(self):
        if self._checks is None:
            self._checks = self._build_checks()
        return self._checks

    def _build_checks(self) -> list:
        # Registration lives in the checks package: importing a new check
        # module is the only step needed to make it run.
        from modules.scanner.active.registry import active_checks

        return active_checks()

    async def fingerprint(self, target_url: str) -> dict:
        return await fingerprint_server(target_url)

    async def discover_params(self, target_url: str, concurrency: int = 5, session_id: str | None = None) -> list[dict]:
        try:
            from modules.automations.param_chain import ParamDiscoveryService
            service = ParamDiscoveryService(self.event_bus or EventBus())
            result = await service.discover(target_url, concurrency, session_id=session_id)
            return result.get("discovered_params", [])
        except Exception as e:
            logger.error("Param discovery failed for %s: %s", target_url, e)
            return []

    async def run_checks(
        self,
        base_request: dict,
        target_params: list[str],
        event: dict | None = None,
        fingerprint_info: dict | None = None,
        checks_filter: list[str] | None = None,
        depth: str | None = None,
        deadline_seconds: float | None = None,
        progress_callback: Callable[[int, int], Awaitable[None]] | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> list[dict]:
        """Run the selected checks against one request.

        Checks execute concurrently behind a semaphore (they are independent
        and network-bound), but results are processed in registration order so
        deduplication and persisted findings stay deterministic. A wall-clock
        deadline returns the checks that finished instead of cancelling the
        whole scan.
        """
        from modules.scanner.scan_depth import get_depth
        from modules.scanner.base_check import (
            reset_payload_budget,
            set_payload_budget,
        )

        depth_profile = get_depth(depth)

        all_results: list[dict] = []
        checks_to_run = list(self.checks)

        if checks_filter:
            checks_to_run = [
                c for c in checks_to_run
                if c.name in checks_filter or any(f in c.name for f in checks_filter)
            ]

        # Depth-based filtering: fast profile skips heavy checks (blind/time/OAST)
        checks_to_run = [
            c for c in checks_to_run if not depth_profile.skip_check(c.name)
        ]

        if fingerprint_info:
            selection = select_checks_for_target(fingerprint_info)
            prioritize_names = selection.get("prioritize", [])
            skip_names = selection.get("skip", [])
            if skip_names:
                # A detected WAF already told us these probes will be blocked
                # or answered by the WAF itself. Requesting them anyway burns
                # the rate budget and produces WAF findings, not target ones.
                checks_to_run = [
                    c for c in checks_to_run
                    if not any(name in c.name for name in skip_names)
                ]
            if prioritize_names:
                prioritized = [c for c in checks_to_run if c.name in prioritize_names]
                rest = [c for c in checks_to_run if c.name not in prioritize_names]
                checks_to_run = prioritized + rest

        # Depth-based budget: the profile caps BOTH how many parameters a check
        # sees and how many payloads it sends per parameter.
        max_payloads = depth_profile.max_payloads_per_param
        # Query checks only know how to build a query string. Give them the
        # query parameters (and only those) so a form field is not turned into
        # a meaningless ?field= probe. The matrix below owns every other
        # location.
        try:
            # The captured event and the normalized request are not the same
            # thing: tests and older callers pass a partial event (session id
            # only) plus a complete base_request. Merge with base_request last
            # so its URL/query/method always win, then parse once.
            context_source = {**(event or {}), **base_request}
            request_context = RequestContext.from_event(context_source)
            selected_refs = request_context.filter(target_params)
        except Exception:
            logger.debug("Could not parse request context", exc_info=True)
            request_context = None
            selected_refs = []
        query_params = [ref.name for ref in selected_refs if ref.location == "query"]
        if not query_params and request_context is not None:
            query_params = request_context.query_names()
        # Query checks build a query string themselves. If the caller passed
        # target parameters but the URL has no query (e.g. an explicit scan of
        # /sqli?id=), keep the old behaviour instead of silently scanning
        # nothing. When the parameters are in a non-query location, the matrix
        # below owns them and this fallback must not turn a form field into a
        # meaningless query probe.
        if not query_params and target_params:
            non_query_refs = [ref for ref in selected_refs if ref.location != "query"]
            if not non_query_refs:
                query_params = list(target_params)
        params_for_scan = query_params[:max_payloads]

        # Scope is a hard barrier, not a UI filter: resolve the session that
        # produced this request and refuse to probe URLs it did not authorize.
        # No rules configured means "allow", matching check_scope().
        raw_session_id = event.get("session_id") if event else None
        session_id = None
        if raw_session_id:
            try:
                session_id = uuid.UUID(str(raw_session_id))
            except (TypeError, ValueError):
                session_id = None
        if settings.SCAN_ENFORCE_SCOPE:
            from core.authorization import authorize
            # Pass the raw value: authorize() fails closed on malformed ids
            # instead of degrading to an unscoped scan.
            allowed, kind, detail = await authorize(
                raw_session_id, base_request.get("url", "")
            )
            if not allowed:
                logger.info(
                    "Active scan refused: %s (%s: %s)",
                    base_request.get("url", ""), kind, detail,
                )
                if self.event_bus:
                    await self.event_bus.publish({
                        "type": "scan.skipped",
                        "url": base_request.get("url", ""),
                        "session_id": str(session_id) if session_id else None,
                        "reason": kind,
                        "rule": detail,
                    })
                return []

        request_for_checks = normalize_base_request(base_request)

        seen_findings: set = set()
        started = time.monotonic()
        deadline = started + deadline_seconds if deadline_seconds else None
        semaphore = asyncio.Semaphore(max(1, int(settings.SCAN_MAX_CONCURRENCY)))
        budget_reported = False
        target_url = base_request.get("url", "")

        async def run_one(check):
            nonlocal budget_reported
            if cancel_event is not None and cancel_event.is_set():
                return check, None
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                if self.event_bus and not budget_reported:
                    budget_reported = True
                    await self.event_bus.publish({
                        "type": "scan.budget_exhausted",
                        "url": target_url,
                        "session_id": str(session_id) if session_id else None,
                    })
                return check, None

            async with semaphore:
                if cancel_event is not None and cancel_event.is_set():
                    return check, None
                # Re-check authorization for every check: a long scan can run
                # past its RoE window, and a profile can be deactivated while
                # the scan is in flight. The initial gate alone is not enough.
                if settings.SCAN_ENFORCE_SCOPE:
                    from core.authorization import authorize
                    allowed, kind, detail = await authorize(
                        raw_session_id, target_url
                    )
                    if not allowed:
                        logger.info(
                            "Active check %s refused (%s: %s)",
                            check.name, kind, detail,
                        )
                        if self.event_bus:
                            await self.event_bus.publish({
                                "type": "scan.skipped",
                                "url": target_url,
                                "check": check.name,
                                "session_id": str(session_id) if session_id else None,
                                "reason": kind,
                                "rule": detail,
                            })
                        return check, None

                # RoE pacing is enforced per probe, not once per engagement:
                # a signed max_rps is a ceiling on what actually leaves the box.
                try:
                    from core.roe import pace
                    await pace(target_url)
                except Exception:
                    logger.debug("RoE pacing lookup failed", exc_info=True)

                # Stealth pacing is per host and jittered. It sits next to RoE
                # because both are ceilings on what leaves the machine, but it
                # is independent: RoE is a signed commitment, stealth is
                # observability.
                await stealth.pace(target_url)

                timeout = settings.SCAN_CHECK_TIMEOUT_SECONDS
                if remaining is not None:
                    timeout = min(timeout, max(0.01, remaining))
                supported = getattr(check, "supported_locations", None)
                params_for_check = (
                    list(target_params or [])
                    if supported and supported != {"query"}
                    else params_for_scan
                )
                try:
                    results = await asyncio.wait_for(
                        check.run(request_for_checks, params_for_check),
                        timeout=timeout,
                    )
                except asyncio.TimeoutError:
                    logger.warning(
                        "Check %s timed out after %.0fs on %s",
                        check.name, timeout, target_url,
                    )
                    if self.event_bus:
                        await self.event_bus.publish({
                            "type": "scan.check_timeout",
                            "check": check.name,
                            "url": target_url,
                            "session_id": str(session_id) if session_id else None,
                        })
                    return check, []
                except Exception as e:
                    logger.error("Active check %s failed: %s", check.name, e)
                    return check, []
            return check, results

        token = set_payload_budget(max_payloads)
        try:
            completed = await asyncio.gather(*(run_one(c) for c in checks_to_run))
        finally:
            reset_payload_budget(token)

        # Multi-location matrix. It runs after the query checks so it can use
        # the same budget and dedupe pass, but it owns a separate client and
        # only tests locations the query checks cannot express.
        if settings.SCAN_MATRIX_ENABLED and request_context is not None:
            async def matrix_guard(url: str) -> bool:
                if settings.SCAN_ENFORCE_SCOPE:
                    from core.authorization import authorize
                    allowed, kind, detail = await authorize(raw_session_id, url)
                    if not allowed:
                        logger.info("Matrix probe refused (%s: %s)", kind, detail)
                        return False
                try:
                    from core.roe import pace
                    await pace(url)
                except Exception:
                    logger.debug("RoE pacing lookup failed", exc_info=True)
                await stealth.pace(url)
                return True

            matrix = MatrixScanner(
                guard=matrix_guard,
                max_targets=settings.SCAN_MATRIX_MAX_TARGETS,
                max_payloads=min(max_payloads, settings.SCAN_MATRIX_MAX_PAYLOADS),
            )
            non_query = {"form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
            matrix_results = await matrix.run(
                {**base_request, "session_id": str(session_id) if session_id else None},
                checks_filter=checks_filter,
                locations=non_query,
                target_params=target_params,
            )
            if matrix_results:
                completed.append((SimpleNamespace(name="active_matrix"), matrix_results))

        total_checks = max(1, len(checks_to_run))
        completed_checks = 0
        for check, results in completed:
            completed_checks += 1
            if progress_callback is not None:
                try:
                    await progress_callback(completed_checks, total_checks)
                except Exception:
                    logger.debug("Scan progress callback failed", exc_info=True)
            if cancel_event is not None and cancel_event.is_set():
                break
            if not results:
                continue

            # Apply CVSS and deduplicate in registration order.
            unique_results = []
            for r in results:
                if not r.triggered:
                    continue
                # Enrich query-check results before dedupe/persist: the check may
                # have written the parameter in its evidence but never set the
                # structured field. Matrix results already carry everything.
                derive_finding_metadata(r, event or base_request, default_location="query")
                if not remember_finding(r, seen_findings):
                    continue
                cvss_info = get_cvss_for_cwe(r.cwe) if r.cwe else None
                if cvss_info:
                    r.cvss_score = cvss_info["score"]
                    r.cvss_vector = cvss_info["vector"]
                    if not hasattr(r, "severity") or r.severity == "info":
                        r.severity = cvss_info["severity"]
                unique_results.append(r)

            if unique_results and self.event_bus:
                await persist_results(
                    self.event_bus, unique_results, event or base_request,
                    check.name, source="active",
                )

            for r in unique_results:
                all_results.append({
                    "check": check.name,
                    "severity": r.severity,
                    "title": r.title,
                    "description": r.description,
                    "evidence": r.evidence,
                    "remediation": r.remediation,
                    "cwe": r.cwe,
                    "param": r.param,
                    "location": r.location,
                    "payload": r.payload,
                    "confidence": r.confidence,
                    "metadata": r.metadata,
                    "cvss_score": getattr(r, "cvss_score", None),
                    "cvss_vector": getattr(r, "cvss_vector", None),
                })
                logger.info(
                    "Active check %s: %s (CVSS: %s)",
                    check.name, r.title, getattr(r, "cvss_score", "N/A"),
                )
        return all_results
