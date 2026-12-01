"""inbound webhooks: sources, and events.source_id

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    op.create_table(
        "sources",
        sa.Column("id", UUID, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("app_id", UUID, sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False),
        sa.Column("endpoint_id", UUID, sa.ForeignKey("endpoints.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("provider", sa.Text(), nullable=False),
        sa.Column("secret", sa.Text(), nullable=False),
        sa.Column("signature_header", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.CheckConstraint("provider IN ('stripe', '2c2p', 'hmac')", name="ck_sources_provider"),
    )
    op.create_index("ix_sources_app_id", "sources", ["app_id"])
    op.add_column("events", sa.Column("source_id", UUID, sa.ForeignKey(
        "sources.id", ondelete="CASCADE"), nullable=True))


def downgrade() -> None:
    op.drop_column("events", "source_id")
    op.drop_table("sources")
