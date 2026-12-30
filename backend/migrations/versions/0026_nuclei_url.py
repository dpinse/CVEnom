"""Nuclei detection template of each CVE

Revision ID: 0026
Revises: 0025
"""
import sqlalchemy as sa
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cve", sa.Column("nuclei_url", sa.Text()))


def downgrade() -> None:
    op.drop_column("cve", "nuclei_url")
