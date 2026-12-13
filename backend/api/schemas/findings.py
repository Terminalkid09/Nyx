from typing import Literal

from pydantic import BaseModel, Field, field_serializer
import uuid
from datetime import datetime

from api.schemas._time import serialize_utc


class FindingResponse(BaseModel):
    id: uuid.UUID
    session_id: uuid.UUID
    request_id: uuid.UUID | None
    created_at: datetime
    module: str
    severity: str
    title: str
    description: str
    evidence: str | None
    remediation: str | None
    cwe: str | None
    cvss_score: float | None
    cvss_vector: str | None = None
    is_false_positive: bool = False
    retest_status: str | None = None
    retested_at: datetime | None = None

    model_config = {"from_attributes": True}

    @field_serializer("created_at")
    def _serialize_created_at(self, value: datetime) -> str:
        """Emit an explicit UTC offset (see api.schemas._time)."""
        return serialize_utc(value)


class FindingListResponse(BaseModel):
    items: list[FindingResponse]
    total: int
    page: int
    per_page: int


class FindingUpdate(BaseModel):
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = Field(default=None, max_length=64)
    is_false_positive: bool | None = None


class FindingRetestRequest(BaseModel):
    status: Literal["confirmed", "fixed", "false_positive"]
    evidence: str | None = Field(default=None, max_length=4096)


class EvidenceRequestSnapshot(BaseModel):
    method: str
    url: str
    http_version: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    body_truncated: bool = False


class EvidenceResponseSnapshot(BaseModel):
    status: int | None = None
    reason: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    body_truncated: bool = False
    content_type: str | None = None
    size_bytes: int | None = None
    time_ms: int | None = None


class RepeaterPayload(BaseModel):
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None


class FindingEvidenceResponse(BaseModel):
    finding_id: uuid.UUID
    request_id: uuid.UUID | None
    evidence: str | None
    request: EvidenceRequestSnapshot | None
    response: EvidenceResponseSnapshot | None
    curl: str | None
    repeater: RepeaterPayload | None
