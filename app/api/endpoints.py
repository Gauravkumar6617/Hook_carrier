import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import App, Endpoint
from app.schemas import EndpointCreate, EndpointCreated, EndpointOut
from app.security import UnsafeDestination, check_destination, get_current_app
from app.signing import generate_secret

router = APIRouter(prefix="/v1/endpoints", tags=["endpoints"])


@router.post("", response_model=EndpointCreated, status_code=status.HTTP_201_CREATED)
async def create_endpoint(
    body: EndpointCreate,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> EndpointCreated:
    """Register a URL to receive webhooks. https only; private networks are refused (SSRF)."""
    try:
        await check_destination(body.url)
    except UnsafeDestination as e:
        raise HTTPException(status_code=422, detail=str(e)) from None
    secret = generate_secret()
    endpoint = Endpoint(app_id=app.id, url=body.url, event_types=body.event_types, secret=secret)
    session.add(endpoint)
    await session.commit()
    await session.refresh(endpoint)
    return EndpointCreated(**EndpointOut.model_validate(endpoint).model_dump(), secret=secret)


@router.get("", response_model=list[EndpointOut])
async def list_endpoints(
    app: App = Depends(get_current_app), session: AsyncSession = Depends(get_session)
):
    return await session.scalars(
        select(Endpoint).where(Endpoint.app_id == app.id).order_by(Endpoint.created_at)
    )


@router.delete("/{endpoint_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_endpoint(
    endpoint_id: uuid.UUID,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> None:
    """Delete an endpoint and its delivery history."""
    result = await session.execute(
        delete(Endpoint).where(Endpoint.id == endpoint_id, Endpoint.app_id == app.id)
    )
    await session.commit()
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Endpoint not found")
