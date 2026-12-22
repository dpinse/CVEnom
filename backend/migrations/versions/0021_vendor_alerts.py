"""vendor alerts by email; stamp events and stories when written, not when their transaction began

Revision ID: 0021
Revises: 0020
"""
import sqlalchemy as sa
from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None

_STAMPED = ("cve_event", "story")


def upgrade() -> None:
    # A collector's transaction stays open during its download: now() would date its rows before a
    # brief that was read meanwhile, and the next brief would skip them.
    for table in _STAMPED:
        op.alter_column(table, "created_at", server_default=sa.func.clock_timestamp())
    op.add_column("app_user", sa.Column("vendor_alerts", sa.Boolean(), nullable=False, server_default="false"))
    op.create_table(
        "watch_alert",
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("app_user.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("sent_at", sa.DateTime(timezone=True)),
    )


def downgrade() -> None:
    op.drop_table("watch_alert")
    op.drop_column("app_user", "vendor_alerts")
    for table in _STAMPED:
        op.alter_column(table, "created_at", server_default=sa.func.now())
