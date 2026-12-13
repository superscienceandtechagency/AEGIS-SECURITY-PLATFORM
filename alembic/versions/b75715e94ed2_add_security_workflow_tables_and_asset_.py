"""add security workflow tables and asset status

Revision ID: b75715e94ed2
Revises: b36fb2536d81
Create Date: 2026-12-11 11:52:27.323149

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b75715e94ed2'
down_revision: Union[str, Sequence[str], None] = 'b36fb2536d81'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    asset_columns = {column["name"] for column in inspector.get_columns("assets")}
    if "status" not in asset_columns:
        with op.batch_alter_table("assets", schema=None) as batch_op:
            batch_op.add_column(
                sa.Column("status", sa.String(length=30), nullable=False, server_default="active")
            )

    tables = set(inspector.get_table_names())
    if "audit_events" not in tables:
        op.create_table(
            "audit_events",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("organization_id", sa.String(length=36), nullable=False),
            sa.Column("actor", sa.String(length=300), nullable=False),
            sa.Column("action", sa.String(length=200), nullable=False),
            sa.Column("target_type", sa.String(length=100), nullable=True),
            sa.Column("target_id", sa.String(length=36), nullable=True),
            sa.Column("result", sa.String(length=30), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
            sa.PrimaryKeyConstraint("id"),
        )
    if "reports" not in tables:
        op.create_table(
            "reports",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("organization_id", sa.String(length=36), nullable=False),
            sa.Column("title", sa.String(length=300), nullable=False),
            sa.Column("asset_count", sa.Integer(), nullable=False),
            sa.Column("finding_count", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
            sa.PrimaryKeyConstraint("id"),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())
    if "reports" in tables:
        op.drop_table("reports")
    if "audit_events" in tables:
        op.drop_table("audit_events")
    asset_columns = {column["name"] for column in inspector.get_columns("assets")}
    if "status" in asset_columns:
        with op.batch_alter_table("assets", schema=None) as batch_op:
            batch_op.drop_column("status")
