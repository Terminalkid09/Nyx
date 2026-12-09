import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import get_db
from core.scope import ScopeViolation, make_scope_checker
from modules.ws_replay import replay_frames

router = APIRouter(prefix="/api/ws", tags=["websocket"])


class WSReplayRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict)
    frames: list[str] = Field(min_length=1, max_length=50)
    session_id: uuid.UUID | None = None
    delay_ms: int = Field(default=50, ge=0, le=1000)
    read_timeout: float = Field(default=1.0, ge=0.1, le=30)


class WSReplayResponse(BaseModel):
    url: str
    sent: int
    received: list[str]
    errors: list[str]
    elapsed_seconds: float


@router.post("/replay", response_model=WSReplayResponse)
async def replay(body: WSReplayRequest, db: AsyncSession = Depends(get_db)):
    """Replay/fuzz bounded text frames against one WebSocket target."""
    try:
        result = await replay_frames(
            body.url,
            body.headers,
            body.frames,
            scope_checker=make_scope_checker(body.session_id),
            delay_ms=body.delay_ms,
            read_timeout=body.read_timeout,
        )
    except ScopeViolation as exc:
        raise HTTPException(403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc))
    return WSReplayResponse(**result)
