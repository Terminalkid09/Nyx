import asyncio
import json
import logging
import re
import time
import uuid
from typing import Optional

from sqlalchemy import select

from core.http.executor import ExecutorConfigError, HttpExecutor, RequestSpec
from core.storage.database import AsyncSessionLocal
from core.storage.models import RepeaterHistory as RepeaterHistoryModel
from core.storage.models import RepeaterTab as RepeaterTabModel
from core.workbench.records import save_execution

logger = logging.getLogger(__name__)


class RequestEntry:
    def __init__(
        self,
        method,
        url,
        headers,
        body=None,
        response_status=None,
        response_headers=None,
        response_body=None,
        time_ms=None,
        timestamp=None,
        *,
        http_version=None,
        redirect_chain=None,
        set_cookie=None,
        cookies=None,
        timing=None,
        error=None,
        error_kind=None,
        backend=None,
        raw_request=None,
        raw_response=None,
        record_id=None,
    ):
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
        self.response_status = response_status
        self.response_headers = response_headers
        self.response_body = response_body
        self.time_ms = time_ms
        self.timestamp = timestamp or time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        self.http_version = http_version
        self.redirect_chain = redirect_chain or []
        self.set_cookie = set_cookie or []
        self.cookies = cookies or {}
        self.timing = timing or {}
        self.error = error
        self.error_kind = error_kind
        self.backend = backend
        self.raw_request = raw_request
        self.raw_response = raw_response
        self.record_id = record_id


class RepeaterTab:
    def __init__(self, id, name):
        self.id = id
        self.name = name
        self.request_history = []
        # Cookies belong to the tab, not to one request: a login in Repeater
        # must be usable on the next send without the operator copying headers.
        self.cookie_jar: dict[str, str] = {}


class RepeaterService:
    def __init__(self, executor: HttpExecutor | None = None):
        self._tabs: dict[str, RepeaterTab] = {}
        self.executor = executor or HttpExecutor()

    async def startup(self):
        try:
            await self._load_tabs()
        except Exception as e:
            logger.warning("Repeater: could not load tabs from DB: %s", e)

    async def _load_tabs(self):
        try:
            async with AsyncSessionLocal() as session:
                stmt = select(RepeaterTabModel)
                result = await session.execute(stmt)
                for db_tab in result.scalars().all():
                    tab = RepeaterTab(id=db_tab.id, name=db_tab.name)
                    hist_stmt = select(RepeaterHistoryModel).where(
                        RepeaterHistoryModel.tab_id == db_tab.id
                    )
                    hist_result = await session.execute(hist_stmt)
                    for h in hist_result.scalars().all():
                        entry = RequestEntry(
                            method=h.method,
                            url=h.url,
                            headers=h.headers,
                            body=h.body,
                            response_status=h.response_status,
                            response_headers=h.response_headers,
                            response_body=h.response_body,
                            time_ms=h.time_ms,
                            timestamp=h.timestamp,
                        )
                        tab.request_history.append(entry)
                    self._tabs[db_tab.id] = tab
        except Exception as e:
            logger.exception("Repeater: failed to load tabs: %s", e)

    async def _save_tab(self, tab_id: str, name: str):
        try:
            async with AsyncSessionLocal() as session:
                session.add(RepeaterTabModel(id=tab_id, name=name))
                await session.commit()
        except Exception as e:
            logger.exception("Repeater: failed to save tab %s: %s", tab_id, e)

    async def _delete_tab(self, tab_id: str):
        try:
            async with AsyncSessionLocal() as session:
                stmt = select(RepeaterTabModel).where(RepeaterTabModel.id == tab_id)
                result = await session.execute(stmt)
                db_tab = result.scalar_one_or_none()
                if db_tab:
                    await session.delete(db_tab)
                    await session.commit()
        except Exception as e:
            logger.exception("Repeater: failed to delete tab %s: %s", tab_id, e)

    async def _save_history(self, tab_id: str, entry: RequestEntry):
        try:
            async with AsyncSessionLocal() as session:
                session.add(
                    RepeaterHistoryModel(
                        tab_id=tab_id,
                        method=entry.method,
                        url=entry.url,
                        headers=entry.headers,
                        body=entry.body,
                        response_status=entry.response_status,
                        response_headers=entry.response_headers,
                        response_body=entry.response_body,
                        time_ms=entry.time_ms,
                        timestamp=entry.timestamp,
                    )
                )
                await session.commit()
        except Exception as e:
            logger.exception("Repeater: failed to save history for tab %s: %s", tab_id, e)

    def create_tab(self, name: str = "Untitled", request_data: Optional[dict] = None) -> RepeaterTab:
        tab_id = str(uuid.uuid4())[:8]
        tab = RepeaterTab(id=tab_id, name=name)
        if request_data:
            entry = RequestEntry(
                method=request_data.get("method", "GET"),
                url=request_data.get("url", ""),
                headers=request_data.get("headers", {}),
                body=request_data.get("body"),
            )
            tab.request_history.append(entry)
        self._tabs[tab_id] = tab
        try:
            asyncio.get_running_loop().create_task(self._save_tab(tab_id, name))
        except RuntimeError:
            logger.debug("Repeater: no event loop for _save_tab (tab %s)", tab_id)
        return tab

    def close_tab(self, tab_id: str) -> bool:
        tab = self._tabs.pop(tab_id, None)
        if tab:
            try:
                asyncio.get_running_loop().create_task(self._delete_tab(tab_id))
            except RuntimeError:
                logger.debug("Repeater: no event loop for _delete_tab (tab %s)", tab_id)
            return True
        return False

    def get_tabs(self) -> list[RepeaterTab]:
        return list(self._tabs.values())

    def get_tab(self, tab_id: str) -> Optional[RepeaterTab]:
        return self._tabs.get(tab_id)

    def get_history(self, tab_id: str) -> list:
        tab = self._tabs.get(tab_id)
        if not tab:
            return []
        return tab.request_history

    @staticmethod
    def _cookie_header(tab: RepeaterTab) -> str:
        return "; ".join(f"{name}={value}" for name, value in tab.cookie_jar.items())

    @staticmethod
    def _merge_cookies(tab: RepeaterTab, cookies: dict) -> None:
        for name, value in (cookies or {}).items():
            if value:
                tab.cookie_jar[str(name)] = str(value)

    async def send_request(
        self,
        tab_id: str,
        method: str,
        url: str,
        headers: dict,
        body: Optional[str],
        *,
        http_version: str = "auto",
        follow_redirects: bool = False,
        verify_tls: bool = False,
        timeout: float = 30.0,
        proxy: str | None = None,
        impersonate: str | None = None,
        session_id: str | None = None,
        parent_id: str | None = None,
        use_cookies: bool = True,
        stealth: bool = False,
    ) -> Optional[dict]:
        if not self._tabs:
            await self._load_tabs()
        tab = self._tabs.get(tab_id)
        if not tab:
            return None

        request_headers = dict(headers or {})
        has_cookie_header = any(key.lower() == "cookie" for key in request_headers)
        if use_cookies and tab.cookie_jar and not has_cookie_header:
            request_headers["Cookie"] = self._cookie_header(tab)

        entry = RequestEntry(
            method=method,
            url=url,
            headers=request_headers,
            body=body,
            http_version=http_version,
        )
        try:
            spec = RequestSpec(
                method=method,
                url=url,
                headers=request_headers,
                body=body,
                http_version=http_version if http_version in {"auto", "1.1", "2"} else "auto",
                follow_redirects=follow_redirects,
                verify_tls=verify_tls,
                timeout=timeout,
                proxy=proxy,
                impersonate=impersonate,
                cookies=dict(tab.cookie_jar) if use_cookies else None,
                stealth=stealth,
                source="repeater",
                parent_id=parent_id,
            ).normalized()
            result = await self.executor.execute(spec)
        except ExecutorConfigError as exc:
            entry.response_status = 0
            entry.response_headers = {}
            entry.response_body = str(exc)
            entry.error = str(exc)
            entry.error_kind = "config"
            entry.time_ms = 0
            tab.request_history.append(entry)
            await self._save_history(tab_id, entry)
            return self._payload(entry)

        entry.backend = result.backend
        entry.raw_request = result.raw_request
        entry.raw_response = result.raw_response
        entry.timing = result.timing
        entry.time_ms = result.timing.get("total_ms", 0)
        entry.http_version = (
            result.response.http_version
            if result.response is not None
            else entry.http_version
        )

        if result.response is not None:
            response = result.response
            entry.response_status = response.status
            entry.response_headers = response.headers
            entry.response_body = response.body_text
            entry.redirect_chain = response.redirect_chain
            entry.set_cookie = response.set_cookie
            entry.cookies = response.cookies
            entry.time_ms = response.elapsed_ms or entry.time_ms
            self._merge_cookies(tab, response.cookies)
        else:
            entry.response_status = 504 if result.error_kind == "timeout" else 0
            entry.response_headers = {}
            entry.response_body = result.error or "Request failed"
            entry.error = result.error
            entry.error_kind = result.error_kind

        tab.request_history.append(entry)
        await self._save_history(tab_id, entry)

        if session_id:
            saved = await save_execution(
                None,
                session_id,
                spec,
                result,
                source="repeater",
                parent_id=parent_id,
            )
            if saved is not None:
                entry.record_id = saved.id

        return self._payload(entry)

    @staticmethod
    def _payload(entry: RequestEntry) -> dict:
        return {
            "status": entry.response_status,
            "headers": entry.response_headers or {},
            "body": entry.response_body,
            "time_ms": entry.time_ms or 0,
            "http_version": entry.http_version,
            "redirect_chain": entry.redirect_chain,
            "set_cookie": entry.set_cookie,
            "cookies": entry.cookies,
            "timing": entry.timing,
            "error": entry.error,
            "error_kind": entry.error_kind,
            "backend": entry.backend,
            "raw_request": entry.raw_request,
            "raw_response": entry.raw_response,
            "record_id": entry.record_id,
        }

    @staticmethod
    def _parse_response_body(body_text: str, content_type: str) -> dict:
        if not body_text:
            return {"raw": "", "pretty": "", "hex": ""}
        pretty = body_text
        if content_type:
            ct = content_type.lower()
            if "json" in ct:
                try:
                    parsed = json.loads(body_text)
                    pretty = json.dumps(parsed, indent=2)
                except (json.JSONDecodeError, TypeError):
                    pass
            elif "html" in ct:
                indent = 0
                parts = re.split(r"(</?[^>]+>)", body_text)
                result_parts = []
                for part in parts:
                    if not part:
                        continue
                    if part.startswith("</") and part.endswith(">"):
                        indent = max(0, indent - 1)
                        result_parts.append("\n" + "  " * indent + part)
                    elif (
                        part.startswith("<")
                        and not part.startswith("</")
                        and not part.startswith("<!")
                    ):
                        result_parts.append("\n" + "  " * indent + part)
                        if not part.endswith("/>"):
                            indent += 1
                    elif part.strip():
                        result_parts.append("\n" + "  " * indent + part.strip())
                pretty = "".join(result_parts).strip()
        hex_view = " ".join(f"{b:02x}" for b in body_text.encode("utf-8"))
        return {"raw": body_text, "pretty": pretty, "hex": hex_view}
