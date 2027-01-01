from pydantic import BaseModel, field_serializer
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
    location: str | None = None
    param: str | None = None
    payload: str | None = None
    confidence: str | None = None
    evidence_request_id: uuid.UUID | None = None
    details: dict | None = None
    cvss_score: float | None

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


class EvidenceRequestSnapshot(BaseModel):
    method: str | None
    url: str | None
    http_version: str | None = None
    headers: dict[str, str]
    body: str | None = None
    body_truncated: bool = False


class EvidenceResponseSnapshot(BaseModel):
    status: int | None = None
    reason: str | None = None
    headers: dict[str, str]
    body: str | None = None
    body_truncated: bool = False
    content_type: str | None = None
    size_bytes: int | None = None
    time_ms: int | None = None


class EvidenceRepeater(BaseModel):
    method: str
    url: str
    headers: dict[str, str]
    body: str | None = None


class FindingEvidenceResponse(BaseModel):
    finding_id: uuid.UUID
    request_id: uuid.UUID | None = None
    evidence: str | None = None
    request: EvidenceRequestSnapshot | None = None
    response: EvidenceResponseSnapshot | None = None
    curl: str | None = None
    repeater: EvidenceRepeater | None = None
