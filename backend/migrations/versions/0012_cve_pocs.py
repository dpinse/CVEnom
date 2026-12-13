"""cve.pocs: public PoC/exploit links per CVE

Revision ID: 0012
Revises: 0011
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cve", sa.Column("pocs", postgresql.JSONB(), nullable=False, server_default="[]"))
    # poc_github fetches its list with an ETag: forget it so the next run gets a full body (and
    # fills pocs) instead of a 304, even if the upstream README has not changed since.
    op.execute("UPDATE collector_run SET state = state - 'etag' WHERE collector = 'poc_github'")


def downgrade() -> None:
    op.drop_column("cve", "pocs")
