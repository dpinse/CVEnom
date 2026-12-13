"""patch_available from a fixed version already stored in affected_versions

Revision ID: 0013
Revises: 0012
"""
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Same rule the NVD and OSV collectors apply on ingest: a listed fixed version means a fix
    # exists. IS NOT TRUE matches upsert_cve, where True is sticky and wins over False.
    op.execute(
        """
        UPDATE cve SET patch_available = true
        WHERE patch_available IS NOT TRUE
          AND jsonb_typeof(affected_versions) = 'array'
          AND EXISTS (
            SELECT 1 FROM jsonb_array_elements(affected_versions) v
            WHERE jsonb_typeof(v) = 'object' AND jsonb_typeof(v->'fixed') = 'string' AND v->>'fixed' <> ''
          )
        """
    )


def downgrade() -> None:
    # The values replaced were NULL (or a False that upsert_cve would also have overridden).
    pass
