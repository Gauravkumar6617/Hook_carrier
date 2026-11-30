import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app import worker
from app.api import apps, assistant, auth, deliveries, endpoints, events
from app.config import get_settings
from app.db import get_session


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Single-process mode (free hosting): the delivery worker runs inside the API.
    task = asyncio.create_task(worker.main()) if get_settings().embedded_worker else None
    yield
    if task:
        task.cancel()


app = FastAPI(
    lifespan=lifespan,
    title="Hook_carrier",
    description="Reliable webhook delivery: signed, retried, never lost.",
    version="0.4.0",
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
app.include_router(assistant.router)

if get_settings().embed_receiver:
    from receiver.main import app as receiver_app

    app.mount("/receiver", receiver_app)


@app.get("/v1/config", tags=["health"])
async def public_config() -> dict:
    """What the dashboard needs to know about this deployment."""
    s = get_settings()
    return {"demo_receiver_url": s.demo_receiver_url, "receiver_public_url": s.receiver_public_url,
            "assistant_enabled": bool(s.anthropic_api_key)}

DASHBOARD = Path(__file__).parent / "static" / "index.html"


PAGES = ["/", "/home", "/login", "/signup", "/deliveries", "/events", "/charts", "/endpoints",
         "/signatures", "/assistant", "/team", "/settings"]


async def dashboard() -> FileResponse:
    """Every page is the same file; a small router in it shows the right one."""
    return FileResponse(DASHBOARD)


for _path in PAGES:
    app.add_api_route(_path, dashboard, include_in_schema=False)


@app.get("/healthz", tags=["health"])
async def healthz() -> dict[str, str]:
    """Liveness: the process is up."""
    return {"status": "ok"}


@app.get("/readyz", tags=["health"])
async def readyz(session: AsyncSession = Depends(get_session)) -> dict[str, str]:
    """Readiness: the database is reachable."""
    await session.execute(text("SELECT 1"))
    return {"status": "ready"}
