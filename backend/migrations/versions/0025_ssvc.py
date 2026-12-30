"""CISA's SSVC assessment on each CVE

Revision ID: 0025
Revises: 0024
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cve", sa.Column("ssvc", JSONB()))


def downgrade() -> None:
    op.drop_column("cve", "ssvc")
