"""software a user runs; vendor keys for package entries

Revision ID: 0022
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

from cvenom.vendors import derive_keys, merge_keys

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "software_item",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("app_user.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vendor", sa.String(128), nullable=False),
        sa.Column("product", sa.String(128), nullable=False),
        sa.Column("version", sa.String(64), nullable=False, server_default=""),
        sa.Column("label", sa.String(260), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "vendor", "product", "version", name="uq_software_item"),
    )
    conn = op.get_bind()
    rows = conn.execute(sa.text(
        'SELECT cve_id, vendor_keys, affected_versions, "references" FROM cve '
        "WHERE affected_versions @> '[{\"source\": \"OSV\"}]'"
    )).all()
    for cve_id, keys, versions, refs in rows:
        conn.execute(sa.text("UPDATE cve SET vendor_keys = :keys WHERE cve_id = :id"),
                     {"keys": merge_keys(keys, derive_keys(versions, refs)), "id": cve_id})


def downgrade() -> None:
    op.drop_table("software_item")
