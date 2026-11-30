"""security: API keys table, audit log, shared rate limits, email tokens, 2FA,
signing secrets encrypted at rest

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)


def _id():
    return sa.Column("id", UUID, primary_key=True, server_default=sa.text("gen_random_uuid()"))


def _now(name: str = "created_at"):
    return sa.Column(name, TS, nullable=False, server_default=sa.func.now())


def upgrade() -> None:
    op.create_table(
        "api_keys",
        _id(),
        sa.Column("app_id", UUID, sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("prefix", sa.Text(), nullable=False),
        sa.Column("key_hash", sa.Text(), nullable=False, unique=True),
        sa.Column("scope", sa.Text(), nullable=False, server_default="full"),
        sa.Column("expires_at", TS, nullable=True),
        sa.Column("last_used_at", TS, nullable=True),
        sa.Column("created_by", UUID, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        _now(),
        sa.Column("revoked_at", TS, nullable=True),
        sa.CheckConstraint("scope IN ('full', 'send')", name="ck_api_keys_scope"),
    )
    op.create_index("ix_api_keys_app_id", "api_keys", ["app_id"])
    # Every existing organization keeps working with the key it already has.
    op.execute("""INSERT INTO api_keys (app_id, name, prefix, key_hash, scope, created_at)
                  SELECT id, 'Original key', 'hf_live_', api_key_hash, 'full', created_at FROM apps""")
    op.drop_column("apps", "api_key_hash")

    op.create_table(
        "audit_log",
        _id(),
        sa.Column("app_id", UUID, sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("actor_user_id", UUID, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("target", sa.Text(), nullable=False, server_default=""),
        sa.Column("details", postgresql.JSONB(), nullable=True),
        sa.Column("ip", sa.Text(), nullable=True),
        _now(),
    )
    op.create_index("ix_audit_log_app_created", "audit_log", ["app_id", "created_at"])

    op.create_table(
        "rate_buckets",
        sa.Column("key", sa.Text(), primary_key=True),
        _now("window_start"),
        sa.Column("count", sa.Integer(), nullable=False),
    )
    op.create_table(
        "email_tokens",
        sa.Column("token_hash", sa.Text(), primary_key=True),
        sa.Column("user_id", UUID, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("used_at", TS, nullable=True),
        sa.CheckConstraint("purpose IN ('verify', 'reset')", name="ck_email_tokens_purpose"),
    )
    op.add_column("users", sa.Column("email_verified_at", TS, nullable=True))
    op.add_column("users", sa.Column("totp_secret", sa.Text(), nullable=True))
    op.add_column("users", sa.Column("totp_enabled", sa.Boolean(), nullable=False, server_default="false"))
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger(), nullable=True))

    # Encrypt signing secrets that are still stored in plain text.
    from app.crypto import PREFIX, encrypt

    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT id, secret, old_secret FROM endpoints")).all()
    for endpoint_id, secret, old_secret in rows:
        conn.execute(
            sa.text("UPDATE endpoints SET secret = :s, old_secret = :o WHERE id = :id"),
            {"id": endpoint_id,
             "s": secret if secret.startswith(PREFIX) else encrypt(secret),
             "o": old_secret if old_secret is None or old_secret.startswith(PREFIX) else encrypt(old_secret)},
        )


def downgrade() -> None:
    from app.crypto import decrypt

    conn = op.get_bind()
    for endpoint_id, secret, old_secret in conn.execute(
            sa.text("SELECT id, secret, old_secret FROM endpoints")).all():
        conn.execute(sa.text("UPDATE endpoints SET secret = :s, old_secret = :o WHERE id = :id"),
                     {"id": endpoint_id, "s": decrypt(secret), "o": decrypt(old_secret)})
    for col in ["totp_last_step", "totp_enabled", "totp_secret", "email_verified_at"]:
        op.drop_column("users", col)
    op.drop_table("email_tokens")
    op.drop_table("rate_buckets")
    op.drop_table("audit_log")
    op.add_column("apps", sa.Column("api_key_hash", sa.Text(), nullable=True))
    op.execute("""UPDATE apps SET api_key_hash = k.key_hash FROM api_keys k
                  WHERE k.app_id = apps.id AND k.revoked_at IS NULL""")
    op.drop_table("api_keys")
