"""Shared wordlist catalog API for Fuzzer, Discovery and Scanner."""

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from modules.wordlists import catalog

router = APIRouter(prefix="/api/wordlists", tags=["wordlists"])


class ComposeRequest(BaseModel):
    paths: list[str]
    dedupe: bool = True


class EstimateRequest(BaseModel):
    paths: list[str]
    positions: int = 1
    attack_type: str = "sniper"
    encoders: int = 1


class UploadRequest(BaseModel):
    name: str
    content: str


@router.get("/")
async def list_wordlists():
    return {"items": catalog.list_catalog()}


@router.get("/preview")
async def preview_wordlist(path: str = Query(...), limit: int = Query(50, ge=1, le=200)):
    result = catalog.preview(path, limit=limit)
    if result is None:
        raise HTTPException(404, detail="Wordlist not found")
    return result


@router.post("/compose")
async def compose_wordlists(body: ComposeRequest):
    return catalog.compose(body.paths, dedupe=body.dedupe)


@router.post("/estimate")
async def estimate_requests(body: EstimateRequest):
    return catalog.estimate(
        body.paths,
        positions=body.positions,
        attack_type=body.attack_type,
        encoders=body.encoders,
    )


@router.post("/upload")
async def upload_wordlist(body: UploadRequest):
    result = catalog.save_custom(body.name, body.content)
    if "error" in result:
        raise HTTPException(400, detail=result["error"])
    return result


@router.delete("/{name}")
async def delete_wordlist(name: str):
    result = catalog.delete_custom(name)
    if "error" in result:
        raise HTTPException(400, detail=result["error"])
    return result
