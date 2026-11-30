from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import App
from app.schemas import AppCreate, AppCreated
from app.security import generate_api_key, hash_api_key, require_admin

router = APIRouter(prefix="/v1/apps", tags=["apps"])


@router.post(
    "",
    response_model=AppCreated,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin)],
)
async def create_app(body: AppCreate, session: AsyncSession = Depends(get_session)) -> AppCreated:
    """Create a tenant and return its API key once."""
    api_key = generate_api_key()
    app = App(name=body.name, api_key_hash=hash_api_key(api_key))
    session.add(app)
    await session.commit()
    return AppCreated(id=app.id, name=app.name, api_key=api_key)
