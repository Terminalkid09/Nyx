"""Per-window API tokens.

The Electron main process holds the boot token (root) and mints one child per
window. The renderer only ever sees its own child, and closing the window
revokes it. The root is required for both operations: a child cannot mint or
revoke another child.
"""
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from core.api_auth import SESSION_TOKENS, validate_session_token

router = APIRouter(prefix="/api/session-tokens", tags=["session"])


class RevokeToken(BaseModel):
    token: str = Field(min_length=16, max_length=512)


def _root_token(request: Request) -> str:
    token = request.headers.get("x-nyx-token", "")
    if not SESSION_TOKENS.is_root(token):
        raise HTTPException(403, "Only the boot token can manage session tokens")
    return token


@router.post("")
async def mint_token(request: Request):
    _root_token(request)
    token, expires_at = SESSION_TOKENS.mint()
    return {
        "token": token,
        "expires_at": datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat(),
        "active_children": SESSION_TOKENS.child_count(),
    }


@router.post("/revoke")
async def revoke_token(body: RevokeToken, request: Request):
    _root_token(request)
    revoked = SESSION_TOKENS.revoke(body.token)
    return {"revoked": revoked, "active_children": SESSION_TOKENS.child_count()}


@router.get("/status")
async def token_status(request: Request):
    if not validate_session_token(request.headers.get("x-nyx-token", "")):
        raise HTTPException(403, "Missing or invalid X-Nyx-Token")
    return {"active_children": SESSION_TOKENS.child_count()}
