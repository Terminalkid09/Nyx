"""Runtime control for the scan stealth profile."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from core.stealth import PROFILES, stealth

router = APIRouter(prefix="/api/stealth", tags=["stealth"])


class StealthUpdate(BaseModel):
    profile: str = Field(..., description="off, balanced or paranoid")


@router.get("")
async def get_stealth():
    """Current profile, its parameters and live pacing/backoff counters."""
    return stealth.snapshot()


@router.put("")
async def update_stealth(update: StealthUpdate):
    """Switch profile for subsequent requests; no target state is persisted."""
    try:
        stealth.set_profile(update.profile)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return stealth.snapshot()


@router.get("/profiles")
async def list_stealth_profiles():
    return {
        name: {
            "min_interval_ms": int(profile.min_interval * 1000),
            "jitter_ms": int(profile.jitter * 1000),
            "rotate_headers": profile.rotate_headers,
            "adaptive_backoff": profile.adaptive_backoff,
            "description": profile.description,
        }
        for name, profile in PROFILES.items()
    }
