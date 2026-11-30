"""People and organizations: accounts, sessions, two-factor login, teams, API keys,
the audit log, data export and deletion.

Servers authenticate with an API key. People authenticate with a session cookie:
HttpOnly (scripts can't read it), Secure, SameSite=Lax (other sites can't make the
browser send it with a POST, which is what stops CSRF here).
"""

import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app import mail
from app.config import get_settings
from app.crypto import check_totp, decrypt, encrypt, new_totp_secret, otpauth_uri
from app.db import SessionLocal, get_session
from app.guards import client_ip, hit, over, record
from app.models import (
    ApiKey,
    App,
    Attempt,
    AuditLog,
    Delivery,
    EmailToken,
    Endpoint,
    Event,
    Invite,
    LoginSession,
    Membership,
    User,
)
from app.schemas import (
    ApiKeyCreate,
    ApiKeyCreated,
    ApiKeyOut,
    CodeIn,
    ConfirmIn,
    EmailIn,
    InviteCreate,
    InviteCreated,
    LoginIn,
    Me,
    OrgOut,
    PasswordIn,
    ResetIn,
    RoleIn,
    SignupIn,
    SwitchIn,
    TokenIn,
    TwoFactorSetup,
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
TWO_FACTOR_REQUIRED = "two_factor_required"  # the dashboard shows the code field on this
SESSION_DAYS, INVITE_DAYS = 14, 7
LOGIN_FAILURES, LOGIN_WINDOW = 5, 15 * 60  # 5 wrong tries per email or IP per 15 minutes


# --- helpers ------------------------------------------------------------------------------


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
    return Me(id=user.id, name=user.name, email=user.email, org=current, orgs=orgs,
              email_verified=user.email_verified_at is not None,
              two_factor_enabled=user.totp_enabled)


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


def _base_url(request: Request) -> str:
    return get_settings().public_url.rstrip("/") or str(request.base_url).rstrip("/")


def _email_token(session: AsyncSession, user: User, purpose: str, ttl: timedelta) -> str:
    token = secrets.token_urlsafe(32)
    session.add(EmailToken(token_hash=hash_token(token), user_id=user.id, purpose=purpose,
                           expires_at=datetime.now(UTC) + ttl))
    return token


async def _use_token(session: AsyncSession, token: str, purpose: str) -> User:
    user_id = await session.scalar(
        update(EmailToken)
        .where(EmailToken.token_hash == hash_token(token), EmailToken.purpose == purpose,
               EmailToken.used_at.is_(None), EmailToken.expires_at > func.now())
        .values(used_at=func.now())
        .returning(EmailToken.user_id)
    )
    if user_id is None:
        raise HTTPException(status_code=400, detail="This link is invalid, used or expired.")
    return await session.get(User, user_id)


async def _send_verification(request: Request, user: User, token: str) -> None:
    await mail.send(user.email, "Confirm your email for Hook_carrier",
                    f"Hi {user.name},\n\nConfirm your email address by opening this link:\n\n"
                    f"{_base_url(request)}/verify-email#token={token}\n\n"
                    "The link works once and expires in 48 hours. If you didn't sign up, "
                    "ignore this email.\n")


def _require_verified(login: Login) -> None:
    if get_settings().require_email_verification and login.user.email_verified_at is None:
        raise HTTPException(status_code=403,
                            detail="Confirm your email first. Check your inbox for the link.")


async def _count_failure(keys: tuple[str, ...]) -> None:
    for k in keys:
        await hit(k, LOGIN_WINDOW, LOGIN_FAILURES)


# --- accounts -------------------------------------------------------------------------------


@router.post("/auth/signup", response_model=Me, status_code=status.HTTP_201_CREATED)
async def signup(
    body: SignupIn, request: Request, response: Response,
    session: AsyncSession = Depends(get_session),
) -> Me:
    """Create an account. Either start a new organization or join one with an invite."""
    email = body.email.lower()
    user = User(email=email, name=body.name, password_hash=hash_password(body.password))
    session.add(user)
    try:
        await session.flush()  # the unique index decides, even for two signups at once
    except IntegrityError:
        raise HTTPException(status_code=409, detail=DUPLICATE_EMAIL) from None
    request.state.actor = (email, user.id)
    if body.invite:
        app_id = await _redeem_invite(session, body.invite, user.id)
        record(session, request, app_id, "member.joined", email)
    else:
        if not body.org_name:
            raise HTTPException(status_code=422, detail=NEED_ORG)
        app = App(name=body.org_name)
        session.add(app)
        await session.flush()
        session.add(Membership(user_id=user.id, app_id=app.id, role="owner"))
        app_id = app.id
        record(session, request, app_id, "organization.created", body.org_name)
    token = _email_token(session, user, "verify", timedelta(hours=48))
    await _start_session(session, response, user.id, app_id)
    await _send_verification(request, user, token)
    return await _me(session, user, app_id)


@router.post("/auth/login", response_model=Me)
async def login(
    body: LoginIn, request: Request, response: Response,
    session: AsyncSession = Depends(get_session),
) -> Me:
    email = body.email.lower()
    keys = (f"login:email:{email}", f"login:ip:{client_ip(request)}")
    for k in keys:
        if await over(k, LOGIN_WINDOW, LOGIN_FAILURES):
            raise HTTPException(status_code=429,
                                detail="Too many failed attempts. Wait 15 minutes and try again.")
    user = await session.scalar(select(User).where(User.email == email))
    # Check a real hash even for unknown emails, so timing doesn't reveal which exist.
    stored = user.password_hash if user else DUMMY_PASSWORD_HASH
    password_ok = verify_password(body.password, stored)
    if user is None or not password_ok:
        await _count_failure(keys)
        raise HTTPException(status_code=401, detail="Wrong email or password.")
    if user.totp_enabled:
        if not body.code:
            raise HTTPException(status_code=401, detail=TWO_FACTOR_REQUIRED)
        step = check_totp(decrypt(user.totp_secret), body.code.strip(), user.totp_last_step)
        # Store the step atomically so the same code can't log in twice, even at once.
        used = step is not None and await session.scalar(
            update(User).where(User.id == user.id, or_(User.totp_last_step.is_(None),
                                                        User.totp_last_step < step))
            .values(totp_last_step=step).returning(User.id))
        if not used:
            await _count_failure(keys)
            raise HTTPException(401, "That code isn't right. Enter the current one from your app.")
    app_id = await session.scalar(
        select(Membership.app_id).where(Membership.user_id == user.id)
        .order_by(Membership.created_at).limit(1)
    )
    if app_id is None:
        raise HTTPException(status_code=403, detail="You're not in any organization anymore.")
    request.state.actor = (user.email, user.id)
    record(session, request, app_id, "user.logged_in", user.email)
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


@router.post("/auth/sessions/revoke-others")
async def revoke_other_sessions(
    login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)
) -> dict[str, int]:
    """Log out every other browser signed in as you."""
    result = await session.execute(
        delete(LoginSession).where(LoginSession.user_id == login.user.id,
                                   LoginSession.id != login.session.id)
    )
    await session.commit()
    return {"revoked": result.rowcount}


@router.get("/auth/me", response_model=Me)
async def me(login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)):
    return await _me(session, login.user, login.app.id)


@router.delete("/auth/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_account(
    body: PasswordIn, response: Response,
    login: Login = Depends(get_login), session: AsyncSession = Depends(get_session),
) -> None:
    """Delete your account. Organizations where you're the only member are deleted too;
    an organization with other members needs another owner first."""
    if not verify_password(body.password, login.user.password_hash):
        raise HTTPException(status_code=403, detail="That password isn't right.")
    other = aliased(Membership)  # everyone else in each of your organizations
    rows = (
        await session.execute(
            select(App.id, App.name, Membership.role,
                   select(func.count()).where(other.app_id == App.id,
                                              other.user_id != login.user.id)
                   .correlate(App).scalar_subquery(),
                   select(func.count()).where(other.app_id == App.id,
                                              other.user_id != login.user.id,
                                              other.role == "owner")
                   .correlate(App).scalar_subquery())
            .join(Membership, Membership.app_id == App.id)
            .where(Membership.user_id == login.user.id)
        )
    ).all()
    for _, name, role, others, other_owners in rows:
        if role == "owner" and others and not other_owners:
            raise HTTPException(status_code=409, detail=(
                f"Make someone else an owner of {name} first, or delete that organization."))
    solo = [app_id for app_id, _, _, others, _ in rows if not others]
    if solo:
        await session.execute(delete(App).where(App.id.in_(solo)))
    await session.execute(delete(User).where(User.id == login.user.id))
    await session.commit()
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")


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
    await session.commit()
    return await _me(session, login.user, body.org_id)


@router.post("/auth/accept-invite", response_model=Me)
async def accept_invite(
    body: TokenIn, request: Request,
    login: Login = Depends(get_login), session: AsyncSession = Depends(get_session),
) -> Me:
    """Join an organization with an invite link while logged in, and switch to it."""
    app_id = await _redeem_invite(session, body.token, login.user.id)
    record(session, request, app_id, "member.joined", login.user.email)
    login.session.app_id = app_id
    await session.commit()
    return await _me(session, login.user, app_id)


# --- email verification and password reset ------------------------------------------------


@router.post("/auth/verify-email", status_code=status.HTTP_204_NO_CONTENT)
async def verify_email(body: TokenIn, session: AsyncSession = Depends(get_session)) -> None:
    user = await _use_token(session, body.token, "verify")
    user.email_verified_at = user.email_verified_at or datetime.now(UTC)
    await session.commit()


@router.post("/auth/resend-verification", status_code=status.HTTP_202_ACCEPTED)
async def resend_verification(
    request: Request, login: Login = Depends(get_login),
    session: AsyncSession = Depends(get_session),
) -> dict[str, bool]:
    if login.user.email_verified_at is not None:
        return {"sent": False}
    if not await hit(f"verify:{login.user.id}", 3600, 5):
        raise HTTPException(429, "We've sent a few already. Check your spam folder.")
    token = _email_token(session, login.user, "verify", timedelta(hours=48))
    await session.commit()
    await _send_verification(request, login.user, token)
    return {"sent": True}


@router.post("/auth/forgot-password", status_code=status.HTTP_202_ACCEPTED)
async def forgot_password(
    body: EmailIn, request: Request, session: AsyncSession = Depends(get_session)
) -> dict[str, str]:
    """Always answers the same, so it can't be used to find out who has an account."""
    email = body.email.lower()
    answer = {"detail": "If that email has an account, a reset link is on its way."}
    if not (await hit(f"forgot:email:{email}", 3600, 3)
            and await hit(f"forgot:ip:{client_ip(request)}", 3600, 20)):
        return answer
    user = await session.scalar(select(User).where(User.email == email))
    if user:
        token = _email_token(session, user, "reset", timedelta(hours=1))
        await session.commit()
        await mail.send(user.email, "Reset your Hook_carrier password",
                        f"Hi {user.name},\n\nSomeone asked to reset your password. If it was you, "
                        f"open this link within an hour:\n\n"
                        f"{_base_url(request)}/reset-password#token={token}\n\n"
                        "If it wasn't you, ignore this email: your password stays the same.\n")
    return answer


@router.post("/auth/reset-password", status_code=status.HTTP_204_NO_CONTENT)
async def reset_password(body: ResetIn, session: AsyncSession = Depends(get_session)) -> None:
    """Set a new password and sign out everywhere. Two-factor login stays on, so a reset
    link alone can't get past it."""
    user = await _use_token(session, body.token, "reset")
    user.password_hash = hash_password(body.password)
    user.email_verified_at = user.email_verified_at or datetime.now(UTC)  # they proved it
    await session.execute(delete(LoginSession).where(LoginSession.user_id == user.id))
    await session.commit()


# --- two-factor login (authenticator app codes) ---------------------------------------------


@router.post("/auth/2fa/setup", response_model=TwoFactorSetup)
async def two_factor_setup(
    login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)
) -> TwoFactorSetup:
    """Start setup: add the secret to an authenticator app, then confirm with a code."""
    if login.user.totp_enabled:
        raise HTTPException(status_code=409, detail="Two-factor login is already on.")
    secret = new_totp_secret()
    login.user.totp_secret = encrypt(secret)
    await session.commit()
    return TwoFactorSetup(secret=secret, otpauth_uri=otpauth_uri(secret, login.user.email))


@router.post("/auth/2fa/enable", response_model=Me)
async def two_factor_enable(
    body: CodeIn, request: Request,
    login: Login = Depends(get_login), session: AsyncSession = Depends(get_session),
) -> Me:
    user = login.user
    if not user.totp_secret or user.totp_enabled:
        raise HTTPException(status_code=409, detail="Start two-factor setup first.")
    step = check_totp(decrypt(user.totp_secret), body.code.strip(), None)
    if step is None:
        raise HTTPException(status_code=400, detail="That code isn't right. Try the current one.")
    user.totp_enabled, user.totp_last_step = True, step
    record(session, request, login.app.id, "user.two_factor_on", user.email)
    await session.commit()
    return await _me(session, user, login.app.id)


@router.post("/auth/2fa/disable", response_model=Me)
async def two_factor_disable(
    body: CodeIn, request: Request,
    login: Login = Depends(get_login), session: AsyncSession = Depends(get_session),
) -> Me:
    user = login.user
    if not user.totp_enabled:
        raise HTTPException(status_code=409, detail="Two-factor login is already off.")
    if check_totp(decrypt(user.totp_secret), body.code.strip(), user.totp_last_step) is None:
        raise HTTPException(status_code=400, detail="That code isn't right. Try the current one.")
    user.totp_enabled, user.totp_secret, user.totp_last_step = False, None, None
    record(session, request, login.app.id, "user.two_factor_off", user.email)
    await session.commit()
    return await _me(session, user, login.app.id)


# --- organization: members and invites -------------------------------------------------------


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
    body: InviteCreate, request: Request, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> InviteCreated:
    """Make a single-use invite link (valid 7 days). Send it to your teammate yourself."""
    _require_verified(login)
    token = secrets.token_urlsafe(24)
    expires = datetime.now(UTC) + timedelta(days=INVITE_DAYS)
    session.add(Invite(app_id=login.app.id, token_hash=hash_token(token), role=body.role,
                       email=body.email, created_by=login.user.id, expires_at=expires))
    record(session, request, login.app.id, "invite.created", body.email or "", role=body.role)
    await session.commit()
    return InviteCreated(token=token, role=body.role, expires_at=expires)


@router.delete("/org/invites/{invite_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_invite(
    invite_id: uuid.UUID, request: Request, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> None:
    email = await session.scalar(
        delete(Invite).where(Invite.id == invite_id, Invite.app_id == login.app.id)
        .returning(Invite.email)
    )
    record(session, request, login.app.id, "invite.revoked", email or "")
    await session.commit()


async def _owner_count(session: AsyncSession, app_id: uuid.UUID) -> int:
    return await session.scalar(select(func.count()).where(
        Membership.app_id == app_id, Membership.role == "owner"))


@router.patch("/org/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def change_role(
    user_id: uuid.UUID, body: RoleIn, request: Request,
    login: Login = Depends(require_owner), session: AsyncSession = Depends(get_session),
) -> None:
    member = await session.scalar(select(Membership).where(
        Membership.user_id == user_id, Membership.app_id == login.app.id))
    if member is None:
        raise HTTPException(status_code=404, detail="That person isn't in this organization.")
    demoting = member.role == "owner" and body.role != "owner"
    if demoting and await _owner_count(session, login.app.id) < 2:
        raise HTTPException(status_code=400, detail="An organization needs at least one owner.")
    member.role = body.role
    email = await session.scalar(select(User.email).where(User.id == user_id))
    record(session, request, login.app.id, "member.role_changed", email, role=body.role)
    await session.commit()


@router.delete("/org/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    user_id: uuid.UUID, request: Request, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> None:
    """Remove someone. Their sessions for this organization stop working immediately."""
    if user_id == login.user.id:
        raise HTTPException(status_code=400, detail="You can't remove yourself.")
    result = await session.execute(
        delete(Membership).where(Membership.user_id == user_id, Membership.app_id == login.app.id)
    )
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="That person isn't in this organization.")
    await session.execute(
        delete(LoginSession).where(LoginSession.user_id == user_id,
                                   LoginSession.app_id == login.app.id)
    )
    email = await session.scalar(select(User.email).where(User.id == user_id))
    record(session, request, login.app.id, "member.removed", email or "")
    await session.commit()


# --- organization: API keys --------------------------------------------------------------------


@router.get("/org/api-keys", response_model=list[ApiKeyOut])
async def list_api_keys(
    login: Login = Depends(get_login), session: AsyncSession = Depends(get_session)
):
    """Active keys: names, first characters, scope, expiry, when each was last used."""
    return await session.scalars(
        select(ApiKey).where(ApiKey.app_id == login.app.id, ApiKey.revoked_at.is_(None))
        .order_by(ApiKey.created_at.desc())
    )


@router.post("/org/api-keys", response_model=ApiKeyCreated, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    body: ApiKeyCreate, request: Request,
    login: Login = Depends(require_owner), session: AsyncSession = Depends(get_session),
) -> ApiKeyCreated:
    """A new key for your servers, shown once. Old keys keep working until you revoke them,
    so you can switch servers over without downtime."""
    _require_verified(login)
    key = generate_api_key()
    row = ApiKey(app_id=login.app.id, name=body.name, prefix=key[:12], key_hash=hash_api_key(key),
                 scope=body.scope, created_by=login.user.id,
                 expires_at=(datetime.now(UTC) + timedelta(days=body.expires_in_days)
                             if body.expires_in_days else None))
    session.add(row)
    await session.flush()
    record(session, request, login.app.id, "api_key.created", body.name, scope=body.scope,
           expires_in_days=body.expires_in_days)
    await session.commit()
    await session.refresh(row)
    return ApiKeyCreated(**ApiKeyOut.model_validate(row).model_dump(), api_key=key)


@router.delete("/org/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: uuid.UUID, request: Request,
    login: Login = Depends(require_owner), session: AsyncSession = Depends(get_session),
) -> None:
    """Stop a key working, immediately."""
    name = await session.scalar(
        update(ApiKey).where(ApiKey.id == key_id, ApiKey.app_id == login.app.id,
                             ApiKey.revoked_at.is_(None))
        .values(revoked_at=func.now()).returning(ApiKey.name)
    )
    if name is None:
        raise HTTPException(status_code=404, detail="No active key with that ID.")
    record(session, request, login.app.id, "api_key.revoked", name)
    await session.commit()


# --- organization: audit log, export, deletion ------------------------------------------------


@router.get("/org/audit")
async def audit_log(
    limit: int = Query(100, ge=1, le=500),
    before: datetime | None = Query(None, description="Cursor: created_at of the last row seen"),
    login: Login = Depends(require_owner), session: AsyncSession = Depends(get_session),
) -> list[dict]:
    """Who did what, newest first. Owners only."""
    q = (select(AuditLog.created_at, AuditLog.actor, AuditLog.action, AuditLog.target,
                AuditLog.details, AuditLog.ip)
         .where(AuditLog.app_id == login.app.id).order_by(AuditLog.created_at.desc()).limit(limit))
    if before:
        q = q.where(AuditLog.created_at < before)
    return [dict(r._mapping) for r in await session.execute(q)]


SECRET_COLUMNS = {"secret", "old_secret", "password_hash", "totp_secret", "key_hash",
                  "rl_window", "rl_count"}


def _row(obj) -> dict:
    return jsonable_encoder({c.key: getattr(obj, c.key) for c in obj.__table__.columns
                             if c.key not in SECRET_COLUMNS})


@router.get("/org/export")
async def export_org(
    request: Request, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> StreamingResponse:
    """Everything this organization has stored, as one JSON object per line. Secrets,
    password and key hashes are left out."""
    app_id = login.app.id
    record(session, request, app_id, "organization.exported")
    await session.commit()

    async def lines():
        async with SessionLocal() as s:  # its own session: the response outlives the request's
            yield json.dumps({"type": "organization", **_row(await s.get(App, app_id))}) + "\n"
            for kind, query in [
                ("member", select(User.name, User.email, Membership.role, Membership.created_at)
                 .join(Membership, Membership.user_id == User.id)
                 .where(Membership.app_id == app_id)),
            ]:
                for r in await s.execute(query):
                    yield json.dumps({"type": kind, **jsonable_encoder(dict(r._mapping))}) + "\n"
            for kind, query in [
                ("api_key", select(ApiKey).where(ApiKey.app_id == app_id)),
                ("endpoint", select(Endpoint).where(Endpoint.app_id == app_id)),
                ("event", select(Event).where(Event.app_id == app_id).order_by(Event.created_at)),
                ("delivery", select(Delivery).where(Delivery.app_id == app_id)),
                ("attempt", select(Attempt).join(Delivery, Delivery.id == Attempt.delivery_id)
                 .where(Delivery.app_id == app_id)),
                ("audit", select(AuditLog).where(AuditLog.app_id == app_id)),
            ]:
                async for obj in await s.stream_scalars(query.execution_options(yield_per=500)):
                    yield json.dumps({"type": kind, **_row(obj)}) + "\n"

    stamp = datetime.now(UTC).strftime("%Y%m%d")
    return StreamingResponse(lines(), media_type="application/x-ndjson", headers={
        "Content-Disposition": f'attachment; filename="hook_carrier-export-{stamp}.ndjson"'})


@router.delete("/org", status_code=status.HTTP_204_NO_CONTENT)
async def delete_org(
    body: ConfirmIn, login: Login = Depends(require_owner),
    session: AsyncSession = Depends(get_session),
) -> None:
    """Delete this organization and everything in it, for everyone. Can't be undone."""
    if body.confirm != login.app.name:
        raise HTTPException(400, "Type the organization's exact name to confirm.")
    await session.execute(delete(App).where(App.id == login.app.id))
    await session.commit()
