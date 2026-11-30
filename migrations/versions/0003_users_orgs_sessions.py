"""users, memberships, sessions, invites

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)


def _id():
    return sa.Column("id", UUID, primary_key=True, server_default=sa.text("gen_random_uuid()"))


def _fk(name: str, target: str, **kw):
    return sa.Column(name, UUID, sa.ForeignKey(target, ondelete="CASCADE"), nullable=False, **kw)


def _ts(name: str, nullable: bool = False, default: bool = True):
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable,
                     server_default=sa.func.now() if default else None)


def upgrade() -> None:
    op.create_table(
        "users",
        _id(),
        sa.Column("email", sa.Text(), nullable=False, unique=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        _ts("created_at"),
        sa.CheckConstraint("email = lower(email)", name="ck_users_email_lower"),
    )
    op.create_table(
        "memberships",
        _fk("user_id", "users.id", primary_key=True),
        _fk("app_id", "apps.id", primary_key=True),
        sa.Column("role", sa.Text(), nullable=False),
        _ts("created_at"),
        sa.CheckConstraint("role IN ('owner', 'member')", name="ck_memberships_role"),
    )
    op.create_index("ix_memberships_app_id", "memberships", ["app_id"])
    op.create_table(
        "sessions",
        _id(),
        sa.Column("token_hash", sa.Text(), nullable=False, unique=True),
        _fk("user_id", "users.id"),
        _fk("app_id", "apps.id"),
        _ts("expires_at", default=False),
        _ts("created_at"),
    )
    op.create_table(
        "invites",
        _id(),
        _fk("app_id", "apps.id"),
        sa.Column("token_hash", sa.Text(), nullable=False, unique=True),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("email", sa.Text(), nullable=True),
        _fk("created_by", "users.id"),
        _ts("expires_at", default=False),
        _ts("accepted_at", nullable=True, default=False),
        _ts("created_at"),
        sa.CheckConstraint("role IN ('owner', 'member')", name="ck_invites_role"),
    )
    op.create_index("ix_invites_app_id", "invites", ["app_id"])


def downgrade() -> None:
    op.drop_table("invites")
    op.drop_table("sessions")
    op.drop_table("memberships")
    op.drop_table("users")
