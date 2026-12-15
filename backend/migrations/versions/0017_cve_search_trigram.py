"""trigram indexes for the CVE text search

Revision ID: 0017
Revises: 0016
"""
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

# cve_search_filters matches q with ILIKE '%q%' on these; without them every search scanned the table.
# Expressions must match the query's exactly (cast(affected, Text)) for the planner to use them.
_INDEXES = {
    "ix_cve_id_trgm": "cve_id",
    "ix_cve_summary_trgm": "summary",
    "ix_cve_kev_name_trgm": "kev_name",
    "ix_cve_affected_trgm": "(CAST(affected AS TEXT))",
}


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    for name, expr in _INDEXES.items():
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON cve USING gin ({expr} gin_trgm_ops)")


def downgrade() -> None:
    for name in _INDEXES:
        op.execute(f"DROP INDEX IF EXISTS {name}")
    # pg_trgm stays: other objects may use it, and dropping an extension needs more privilege.
