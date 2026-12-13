import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import get_db
from core.scope import ScopeViolation, make_scope_checker
from core.storage.finding_events import persist_finding
from core.storage.models import Request as CapturedRequest
from modules.scanner.authz_ab import replay_pair

router = APIRouter(prefix="/api/authz", tags=["authz"])


class ABTestRequest(BaseModel):
    request_id_a: uuid.UUID
    request_id_b: uuid.UUID
    session_id: uuid.UUID | None = None
    record_finding: bool = True


class ABSide(BaseModel):
    status: int
    length: int
    content_type: str | None = None


class ABTestResponse(BaseModel):
    url: str
    method: str
    a: ABSide
    b: ABSide
    similarity: float
    suspected: bool
    reason: str
    diff: str
    finding_recorded: bool = False


@router.post("/ab-test", response_model=ABTestResponse)
async def run_ab_test(
    body: ABTestRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Replay A's request as A and as B; flag identical successful resources.

    Both requests must already be in the capture history. The target is still
    checked against the session/global scope before any traffic is sent.
    """
    if body.request_id_a == body.request_id_b:
        raise HTTPException(
            422,
            detail="request_id_a and request_id_b must be different requests",
        )

    captured_a = await db.get(CapturedRequest, body.request_id_a)
    captured_b = await db.get(CapturedRequest, body.request_id_b)
    if captured_a is None or captured_b is None:
        raise HTTPException(404, detail="One or both requests were not found")
    if body.session_id and captured_a.session_id != body.session_id:
        raise HTTPException(404, detail="Request does not belong to this session")

    scope_checker = make_scope_checker(body.session_id or captured_a.session_id)
    try:
        result = await replay_pair(captured_a, captured_b, scope_checker)
    except ScopeViolation as exc:
        raise HTTPException(403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc))
    except Exception as exc:
        raise HTTPException(502, detail=f"A/B replay failed: {exc}")

    recorded = False
    if result["suspected"] and body.record_finding:
        event_bus = getattr(request.app.state, "event_bus", None)
        if event_bus is not None:
            recorded = await persist_finding(
                event_bus,
                session_id=captured_a.session_id,
                module="authz_ab",
                severity="high",
                title="Possible IDOR / broken object-level authorization",
                description=(
                    "Identity B received the same successful resource as identity A "
                    "for the captured request. Verify that B is not entitled to it."
                ),
                evidence=(
                    f"A: {result['a']['status']} ({result['a']['length']} bytes), "
                    f"B: {result['b']['status']} ({result['b']['length']} bytes), "
                    f"similarity: {result['similarity']:.0%}"
                ),
                remediation=(
                    "Enforce object-level authorization on the server: verify that the "
                    "authenticated subject owns or may access the requested object."
                ),
                cwe="CWE-639",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                request_id=captured_a.id,
                source="active",
            )

    return ABTestResponse(**result, finding_recorded=recorded)
