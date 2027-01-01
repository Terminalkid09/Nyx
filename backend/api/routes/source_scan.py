"""Source-assisted review API.

The endpoint accepts source text, not a filesystem path. That is deliberate:
the backend must never be turned into an arbitrary file reader by a request.
Callers that already have the code (the desktop project picker, the CLI, the
OWASP Benchmark adapter) send a bounded batch, and the answer is a list of
review leads with file/line evidence.
"""
from dataclasses import asdict

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from modules.scanner.source_scan import (
    MAX_FILES,
    MAX_FILE_BYTES,
    MAX_TOTAL_BYTES,
    SourceFile,
    scan_files,
)

router = APIRouter(prefix="/api/source-scan", tags=["source-scan"])


class SourceFileModel(BaseModel):
    path: str = Field(..., min_length=1, max_length=500)
    content: str = Field(..., max_length=MAX_FILE_BYTES)
    language: str | None = Field(default=None, max_length=32)


class SourceScanRequest(BaseModel):
    files: list[SourceFileModel] = Field(..., min_length=1, max_length=MAX_FILES)
    categories: list[str] | None = None
    # Optional .properties/.env-style values used to resolve a source-level
    # getProperty("hashAlg1", "...") call. The benchmark stores MD5 there.
    properties: dict[str, str] | None = None


@router.post("")
async def run_source_scan(body: SourceScanRequest):
    total_bytes = sum(
        len(item.content.encode("utf-8", errors="replace")) for item in body.files
    )
    if total_bytes > MAX_TOTAL_BYTES:
        raise HTTPException(
            413,
            detail=(
                f"source batch is {total_bytes} bytes; the limit is "
                f"{MAX_TOTAL_BYTES}"
            ),
        )
    files = [
        SourceFile(
            path=item.path,
            content=item.content,
            language=item.language,
        )
        for item in body.files
    ]
    result = scan_files(
        files,
        categories=body.categories,
        properties=body.properties or {},
    )
    return {
        "findings": [asdict(finding) for finding in result.findings],
        "scanned_files": result.scanned_files,
        "skipped_files": result.skipped_files,
        "total": result.total,
    }
