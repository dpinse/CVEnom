"""CVEs a user follows; when a fix was first seen

Revision ID: 0024
Revises: 0023
"""
import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "followed_cve",
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("app_user.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.add_column("cve", sa.Column("patched_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    op.drop_column("cve", "patched_at")
    op.drop_table("followed_cve")
