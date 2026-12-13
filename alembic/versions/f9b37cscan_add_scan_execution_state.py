"""persist scan execution state and finding relationships

Revision ID: f9b37cscan
Revises: e2f8b6session
Create Date: 2026-12-13

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "f9b37cscan"
down_revision: str | Sequence[str] | None = "e2f8b6session"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    scan_columns = {column["name"] for column in inspector.get_columns("scan_jobs")}
    scan_additions = [
        ("results_json", sa.Text(), False, sa.text("'[]'")),
        ("error_reason", sa.String(length=100), True, None),
        ("worker_id", sa.String(length=36), True, None),
        ("lease_expires_at", sa.DateTime(timezone=True), True, None),
        ("completed_at", sa.DateTime(timezone=True), True, None),
    ]
    missing_scan_columns = [
        sa.Column(name, column_type, nullable=nullable, server_default=default)
        for name, column_type, nullable, default in scan_additions
        if name not in scan_columns
    ]
    if missing_scan_columns:
        with op.batch_alter_table("scan_jobs") as batch_op:
            for column in missing_scan_columns:
                batch_op.add_column(column)

    finding_columns = {column["name"] for column in inspector.get_columns("findings")}
    if "scan_job_id" not in finding_columns:
        with op.batch_alter_table("findings") as batch_op:
            batch_op.add_column(sa.Column("scan_job_id", sa.String(length=36), nullable=True))
            batch_op.create_foreign_key(
                "fk_findings_scan_job_id_scan_jobs",
                "scan_jobs",
                ["scan_job_id"],
                ["id"],
            )
    indexes = {index["name"] for index in sa.inspect(bind).get_indexes("findings")}
    if "ix_findings_scan_job_id" not in indexes:
        op.create_index("ix_findings_scan_job_id", "findings", ["scan_job_id"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    indexes = {index["name"] for index in inspector.get_indexes("findings")}
    if "ix_findings_scan_job_id" in indexes:
        op.drop_index("ix_findings_scan_job_id", table_name="findings")
    finding_columns = {column["name"] for column in inspector.get_columns("findings")}
    if "scan_job_id" in finding_columns:
        with op.batch_alter_table("findings") as batch_op:
            batch_op.drop_constraint("fk_findings_scan_job_id_scan_jobs", type_="foreignkey")
            batch_op.drop_column("scan_job_id")
    scan_columns = {column["name"] for column in inspector.get_columns("scan_jobs")}
    scan_drops = {
        "results_json",
        "error_reason",
        "worker_id",
        "lease_expires_at",
        "completed_at",
    } & scan_columns
    if scan_drops:
        with op.batch_alter_table("scan_jobs") as batch_op:
            for column in sorted(scan_drops):
                batch_op.drop_column(column)
