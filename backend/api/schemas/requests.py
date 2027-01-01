from pydantic import BaseModel, field_serializer
import uuid
from datetime import datetime

from api.schemas._time import serialize_utc


class RequestResponse(BaseModel):
    id: uuid.UUID
    session_id: uuid.UUID
    timestamp: datetime
    method: str
    url: str
    host: str
    path: str
    query: str | None = None
    scheme: str | None = None
    port: int | None = None
    source: str = "proxy"
    parent_id: uuid.UUID | None = None
    http_version: str
    response_http_version: str | None = None
    request_headers: dict
    request_body: str | None
    raw_request: str | None = None
    response_status: int | None
    response_reason: str | None
    response_headers: dict | None
    response_body: str | None
    response_content_type: str | None
    response_size_bytes: int | None
    response_time_ms: int | None
    raw_response: str | None = None
    is_flagged: bool
    tags: list
    api_type: str | None
    tls_version: str | None
    tls_cipher: str | None
    tls_alpn: str | None = None
    tls_sni: str | None = None
    proxy_used: str | None = None
    timing: dict | None = None
    redirect_chain: list | None = None
    set_cookie: list | None = None
    notes: str | None

    model_config = {"from_attributes": True}

    @field_serializer("timestamp")
    def _serialize_timestamp(self, value: datetime) -> str:
        """Emit timestamps with an explicit UTC offset (see api.schemas._time)."""
        return serialize_utc(value)


class RequestListResponse(BaseModel):
    items: list[RequestResponse]
    total: int
    page: int
    per_page: int
