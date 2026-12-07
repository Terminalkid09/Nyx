from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, Field


class ExecuteRequest(BaseModel):
    """Payload shared by the workbench executor and future active tools."""

    session_id: uuid.UUID
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    http_version: Literal["auto", "1.1", "2"] = "auto"
    follow_redirects: bool = False
    max_redirects: int = Field(10, ge=0, le=50)
    verify_tls: bool = False
    timeout: float = Field(30.0, ge=0.1, le=600.0)
    proxy: str | None = None
    impersonate: str | None = None
    stealth: bool = True
    cookies: dict[str, str] | None = None
    source: str = "workbench"
    parent_id: uuid.UUID | None = None


class ExecuteResponse(BaseModel):
    record_id: str | None = None
    status: int | None = None
    reason: str | None = None
    headers: dict = Field(default_factory=dict)
    body: str | None = None
    body_encoding: str = "text"
    content_type: str | None = None
    size_bytes: int = 0
    http_version: str = ""
    time_ms: int = 0
    redirect_chain: list = Field(default_factory=list)
    set_cookie: list = Field(default_factory=list)
    cookies: dict = Field(default_factory=dict)
    tls: dict = Field(default_factory=dict)
    timing: dict = Field(default_factory=dict)
    error: str | None = None
    error_kind: str | None = None
    backend: str = "httpx"
    raw_request: str = ""
    raw_response: str = ""
