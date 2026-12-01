import asyncio
import base64
import hashlib
import re
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app import worker
from app.api import apps, assistant, auth, deliveries, endpoints, events, sources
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
app.include_router(sources.router)

if get_settings().embed_receiver:
    from receiver.main import app as receiver_app

    app.mount("/receiver", receiver_app)


@app.get("/v1/config", tags=["health"])
async def public_config() -> dict:
    """What the dashboard needs to know about this deployment."""
    s = get_settings()
    return {"demo_receiver_url": s.demo_receiver_url, "receiver_public_url": s.receiver_public_url,
            "assistant_enabled": bool(s.anthropic_api_key), "email_enabled": bool(s.smtp_host),
            "retention_days": s.retention_days}

STATIC = Path(__file__).parent / "static"
DASHBOARD = STATIC / "index.html"
app.mount("/static/fonts", StaticFiles(directory=STATIC / "fonts"), name="fonts")


def _content_security_policy() -> str:
    """Only our own inline script may run: it's allowed by its SHA-256, computed from the
    file at startup so it can never drift. No third-party origins at all."""
    html = DASHBOARD.read_text()
    hashes = " ".join(
        "'sha256-" + base64.b64encode(hashlib.sha256(js.encode()).digest()).decode() + "'"
        for js in re.findall(r"<script>(.*?)</script>", html, re.S)
    )
    receiver = urlsplit(get_settings().receiver_public_url)
    connect = "'self'" + (f" {receiver.scheme}://{receiver.netloc}" if receiver.netloc else "")
    return "; ".join([
        "default-src 'self'", f"script-src {hashes}", "style-src 'self' 'unsafe-inline'",
        "font-src 'self'", "img-src 'self' data:", f"connect-src {connect}",
        "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'", "object-src 'none'",
    ])


CSP = _content_security_policy()


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")  # nobody may put our pages in a frame
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.scheme == "https":
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


PAGES = ["/", "/home", "/guide", "/login", "/signup", "/forgot-password", "/reset-password",
         "/verify-email", "/dashboard", "/deliveries", "/events", "/charts", "/endpoints",
         "/signatures", "/assistant", "/team", "/settings"]


async def dashboard() -> FileResponse:
    """Every page is the same file; a small router in it shows the right one."""
    return FileResponse(DASHBOARD, headers={"Content-Security-Policy": CSP,
                                            "Cache-Control": "no-cache"})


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
