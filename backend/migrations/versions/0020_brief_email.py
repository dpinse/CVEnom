"""daily brief email settings

Revision ID: 0020
Revises: 0019
"""
import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("app_user", sa.Column("brief_hour", sa.SmallInteger()))
    op.add_column("app_user", sa.Column("brief_tz", sa.String(64), nullable=False, server_default="UTC"))
    op.add_column("app_user", sa.Column("brief_emailed_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    op.drop_column("app_user", "brief_emailed_at")
    op.drop_column("app_user", "brief_tz")
    op.drop_column("app_user", "brief_hour")
