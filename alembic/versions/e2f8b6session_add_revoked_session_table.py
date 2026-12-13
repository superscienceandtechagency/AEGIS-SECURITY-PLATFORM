"""add revoked session table

Revision ID: e2f8b6session
Revises: d1e7f3finding
Create Date: 2026-12-12

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e2f8b6session"
down_revision: Union[str, Sequence[str], None] = "d1e7f3finding"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "revoked_sessions" not in set(inspector.get_table_names()):
        op.create_table(
            "revoked_sessions",
            sa.Column("jti", sa.String(length=36), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("jti"),
        )


def downgrade() -> None:
    bind = op.get_bind()
    if "revoked_sessions" in set(sa.inspect(bind).get_table_names()):
        op.drop_table("revoked_sessions")
