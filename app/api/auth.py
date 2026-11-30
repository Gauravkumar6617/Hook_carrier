"""People and organizations: sign up, log in, switch org, invite teammates, rotate API key.

Servers authenticate with an API key. People authenticate with a session cookie:
HttpOnly (scripts can't read it), Secure, SameSite=Lax (other sites can't make the
browser send it with a POST, which is what stops CSRF here).
"""

import secrets
import time
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import App, Invite, LoginSession, Membership, User
from app.schemas import (
    ApiKeyOut,
    InviteCreate,
    InviteCreated,
    LoginIn,
    Me,
    OrgOut,
    SignupIn,
    SwitchIn,
    TokenIn,
)
from app.security import (
    DUMMY_PASSWORD_HASH,
    SESSION_COOKIE,
    Login,
    generate_api_key,
    get_login,
    hash_api_key,
    hash_password,
    hash_token,
    require_owner,
    verify_password,
)

router = APIRouter(prefix="/v1", tags=["auth"])

DUPLICATE_EMAIL = "An account with this email already exists. Log in instead."
NEED_ORG = "Name your organization, or use an invite link."
SESSION_DAYS = 14
INVITE_DAYS = 7

# --- brute-force guard ------------------------------------------------------------------
# ponytail: per-process memory; with several API replicas move the counter to Postgres.
_failures: dict[str, list[float]] = defaultdict(list)
MAX_FAILURES, WINDOW_SECONDS = 5, 15 * 60


def _check_throttle(key: str) -> None:
    now = time.monotonic()
    _failures[key] = [t for t in _failures[key] if now - t < WINDOW_SECONDS]
    if len(_failures[key]) >= MAX_FAILURES:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Wait 15 minutes and try again.",
        )


# --- helpers ----------------------------------------------------------------------------


async def _start_session(
    session: AsyncSession, response: Response, user_id: uuid.UUID, app_id: uuid.UUID
) -> None:
    token = secrets.token_urlsafe(32)
    session.add(LoginSession(
        token_hash=hash_token(token), user_id=user_id, app_id=app_id,
        expires_at=datetime.now(UTC) + timedelta(days=SESSION_DAYS),
    ))
    await session.commit()
    response.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_DAYS * 86400,
        httponly=True, secure=True, samesite="lax", path="/",
    )


async def _me(session: AsyncSession, user: User, app_id: uuid.UUID) -> Me:
    rows = (
        await session.execute(
            select(App.id, App.name, Membership.role)
            .join(Membership, Membership.app_id == App.id)
            .where(Membership.user_id == user.id)
            .order_by(Membership.created_at)
        )
    ).all()
    orgs = [OrgOut(id=i, name=n, role=r) for i, n, r in rows]
    current = next(o for o in orgs if o.id == app_id)
    return Me(id=user.id, name=user.name, email=user.email, org=current, orgs=orgs)


async def _redeem_invite(session: AsyncSession, token: str, user_id: uuid.UUID) -> uuid.UUID:
    """Mark the invite used (atomically, so it works once) and add the membership."""
    invite = await session.scalar(
        update(Invite)
        .where(Invite.token_hash == hash_token(token), Invite.accepted_at.is_(None),
               Invite.expires_at > func.now())
        .values(accepted_at=func.now())
        .returning(Invite)
    )
    if invite is None:
        raise HTTPException(status_code=400, detail="This invite link is invalid, used or expired.")
    exists = await session.scalar(
        select(Membership).where(Membership.user_id == user_id, Membership.app_id == invite.app_id)
    )
    if exists is None:
        session.add(Membership(user_id=user_id, app_id=invite.app_id, role=invite.role))
    return invite.app_id


# --- auth -------------------------------------------------------------------------------


@router.post("/auth/signup", response_model=Me, status_code=status.HTTP_201_CREATED)
async def signup(
    body: SignupIn, response: Response, session: AsyncSession = Depends(get_session)
) -> Me:
    """Create an account. Either start a new organization or join one with an invite."""
    email = body.email.lower()
    user = User(email=email, name=body.name, password_hash=hash_password(body.password))
    session.add(user)
    try:
        await session.flush()  # the unique index decides, even for two signups at once
    except IntegrityError:
        raise HTTPException(status_code=409, detail=DUPLICATE_EMAIL) from None
    if body.invite:
        app_id = await _redeem_invite(session, body.invite, user.id)
    else:
        if not body.org_name:
            raise HTTPException(status_code=422, detail=NEED_ORG)
        # The API key is created unseen; an owner rotates it to get one they can copy.
        app = App(name=body.org_name, api_key_hash=hash_api_key(generate_api_key()))
        session.add(app)
        await session.flush()
        session.add(Membership(user_id=user.id, app_id=app.id, role="owner"))
        app_id = app.id
    await _start_session(session, response, user.id, app_id)
    return await _me(session, user, app_id)


@router.post("/auth/login", response_model=Me)
async def login(
    body: LoginIn, request: Request, response: Response,
    session: AsyncSession = Depends(get_session),
) -> Me:
    email = body.email.lower()
    keys = (f"email:{email}", f"ip:{request.client.host if request.client else '?'}")
    for k in keys:
        _check_throttle(k)
    user = await session.scalar(select(User).where(User.email == email))
    if not verify_password(body.password, user.password_hash if user else DUMMY_PASSWORD_HASH) \
            or user is None:
        for k in keys:
            _failures[k].append(time.monotonic())
        raise HTTPException(status_code=401, detail="Wrong email or password.")
    app_id = await session.scalar(
        select(Membership.app_id).where(Membership.user_id == user.id)
        .order_by(Membership.created_at).limit(1)
    )
    if app_id is None:
        raise HTTPException(status_code=403, detail="You're not in any organization anymore.")
    await _start_session(session, response, user.id, app_id)
    return await _me(session, user, app_id)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    response: Response,
    hc_session: str | None = Cookie(default=None),
    session: AsyncSession = Depends(get_session),
) -> None:
    if hc_session:
        await session.execute(
            delete(LoginSession).where(LoginSession.token_hash == hash_token(hc_session))
        )
        await session.commit()
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")


@router.get("/auth/me", response_model=Me)
async def me(login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)):
    return await _me(session, login.user, login.app.id)


@router.post("/auth/switch", response_model=Me)
async def switch_org(
    body: SwitchIn, login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)
) -> Me:
    """Act for another organization you belong to."""
    if not await session.scalar(select(Membership.role).where(
        Membership.user_id == login.user.id, Membership.app_id == body.org_id
    )):
        raise HTTPException(status_code=404, detail="You're not a member of that organization.")
    login.session.app_id = body.org_id
    await session.merge(login.session)
    await session.commit()
    return await _me(session, login.user, body.org_id)


@router.post("/auth/accept-invite", response_model=Me)
async def accept_invite(
    body: TokenIn, login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)
) -> Me:
    """Join an organization with an invite link while logged in, and switch to it."""
    app_id = await _redeem_invite(session, body.token, login.user.id)
    login.session.app_id = app_id
    await session.merge(login.session)
    await session.commit()
    return await _me(session, login.user, app_id)


# --- organization -------------------------------------------------------------------------


@router.get("/org/members")
async def members(login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)):
    """Everyone in the current organization, plus invites nobody has used yet."""
    people = (
        await session.execute(
            select(User.id, User.name, User.email, Membership.role, Membership.created_at)
            .join(Membership, Membership.user_id == User.id)
            .where(Membership.app_id == login.app.id)
            .order_by(Membership.created_at)
        )
    ).all()
    invites = (
        await session.execute(
            select(Invite.id, Invite.email, Invite.role, Invite.expires_at)
            .where(Invite.app_id == login.app.id, Invite.accepted_at.is_(None),
                   Invite.expires_at > func.now())
            .order_by(Invite.created_at.desc())
        )
    ).all()
    return {
        "members": [dict(r._mapping, joined_at=r.created_at) for r in people],
        "invites": [dict(r._mapping) for r in invites],
    }


@router.post("/org/invites", response_model=InviteCreated, status_code=status.HTTP_201_CREATED)
async def create_invite(
    body: InviteCreate, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> InviteCreated:
    """Make a single-use invite link (valid 7 days). Send it to your teammate yourself."""
    token = secrets.token_urlsafe(24)
    expires = datetime.now(UTC) + timedelta(days=INVITE_DAYS)
    session.add(Invite(app_id=login.app.id, token_hash=hash_token(token), role=body.role,
                       email=body.email, created_by=login.user.id, expires_at=expires))
    await session.commit()
    return InviteCreated(token=token, role=body.role, expires_at=expires)


@router.delete("/org/invites/{invite_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_invite(
    invite_id: uuid.UUID, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> None:
    await session.execute(
        delete(Invite).where(Invite.id == invite_id, Invite.app_id == login.app.id)
    )
    await session.commit()


@router.delete("/org/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    user_id: uuid.UUID, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> None:
    """Remove someone. Their sessions for this organization stop working immediately."""
    if user_id == login.user.id:
        raise HTTPException(status_code=400, detail="You can't remove yourself.")
    result = await session.execute(
        delete(Membership).where(Membership.user_id == user_id, Membership.app_id == login.app.id)
    )
    await session.execute(
        delete(LoginSession).where(LoginSession.user_id == user_id,
                                   LoginSession.app_id == login.app.id)
    )
    await session.commit()
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="That person isn't in this organization.")


@router.post("/org/api-key", response_model=ApiKeyOut)
async def rotate_api_key(
    login: Login = Depends(require_owner), session: AsyncSession = Depends(get_session)
) -> ApiKeyOut:
    """Issue a new API key for your servers. The old one stops working right away."""
    key = generate_api_key()
    await session.execute(
        update(App).where(App.id == login.app.id).values(api_key_hash=hash_api_key(key))
    )
    await session.commit()
    return ApiKeyOut(api_key=key)
