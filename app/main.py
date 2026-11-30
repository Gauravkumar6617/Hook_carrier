from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import apps, auth, deliveries, endpoints, events
from app.config import get_settings
from app.db import get_session

app = FastAPI(
    title="Hook_carrier",
    description="Reliable webhook delivery: signed, retried, never lost.",
    version="0.3.0",
)


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    """Reject oversized payloads before reading them into memory."""
    max_bytes = get_settings().max_payload_bytes
    length = request.headers.get("content-length")
    if length is not None and length.isdigit() and int(length) > max_bytes:
        return JSONResponse(
            status_code=413, content={"detail": f"Payload larger than {max_bytes} bytes"}
        )
    return await call_next(request)


app.include_router(auth.router)
app.include_router(apps.router)
app.include_router(endpoints.router)
app.include_router(events.router)
app.include_router(deliveries.router)

DASHBOARD = Path(__file__).parent / "static" / "index.html"


@app.get("/", include_in_schema=False)
async def dashboard() -> FileResponse:
    return FileResponse(DASHBOARD)


@app.get("/healthz", tags=["health"])
async def healthz() -> dict[str, str]:
    """Liveness: the process is up."""
    return {"status": "ok"}


@app.get("/readyz", tags=["health"])
async def readyz(session: AsyncSession = Depends(get_session)) -> dict[str, str]:
    """Readiness: the database is reachable."""
    await session.execute(text("SELECT 1"))
    return {"status": "ready"}
