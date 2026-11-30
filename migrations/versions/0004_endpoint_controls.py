"""endpoint controls: filter, transform, rate limit, circuit breaker, secret rotation

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column("endpoints", sa.Column("old_secret_expires_at", TS, nullable=True))
    op.add_column("endpoints", sa.Column("filter", postgresql.JSONB(), nullable=True))
    op.add_column("endpoints", sa.Column("transform", postgresql.JSONB(), nullable=True))
    op.add_column("endpoints", sa.Column("rate_limit_per_second", sa.Integer(), nullable=True))
    op.add_column("endpoints", sa.Column("rl_window", TS, nullable=True))
    op.add_column("endpoints", sa.Column("rl_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("endpoints", sa.Column("consecutive_failures", sa.Integer(), nullable=False,
                                         server_default="0"))
    op.add_column("endpoints", sa.Column("circuit_open_until", TS, nullable=True))
    op.create_check_constraint("ck_endpoints_rate_limit", "endpoints",
                               "rate_limit_per_second IS NULL OR rate_limit_per_second > 0")


def downgrade() -> None:
    op.drop_constraint("ck_endpoints_rate_limit", "endpoints")
    for col in ["circuit_open_until", "consecutive_failures", "rl_count", "rl_window",
                "rate_limit_per_second", "transform", "filter", "old_secret_expires_at"]:
        op.drop_column("endpoints", col)
