"""add finding asset association

Revision ID: d1e7f3finding
Revises: c9d3a84rbac
Create Date: 2026-12-12

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d1e7f3finding"
down_revision: Union[str, Sequence[str], None] = "c9d3a84rbac"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {column["name"] for column in inspector.get_columns("findings")}
    if "asset_id" not in columns:
        with op.batch_alter_table("findings", schema=None) as batch_op:
            batch_op.add_column(sa.Column("asset_id", sa.String(length=36), nullable=True))
            batch_op.create_foreign_key(
                "fk_findings_asset_id_assets",
                "assets",
                ["asset_id"],
                ["id"],
            )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {column["name"] for column in inspector.get_columns("findings")}
    if "asset_id" in columns:
        with op.batch_alter_table("findings", schema=None) as batch_op:
            batch_op.drop_constraint("fk_findings_asset_id_assets", type_="foreignkey")
            batch_op.drop_column("asset_id")
