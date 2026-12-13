"""patch_available from NVD "Patch"-tagged references already stored

Revision ID: 0011
Revises: 0010
"""
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Same rule as the NVD collector now applies on ingest: a "Patch"-tagged reference means
    # a fix exists. IS NOT TRUE matches upsert_cve, where True is sticky and wins over False.
    op.execute(
        """
        UPDATE cve SET patch_available = true
        WHERE patch_available IS NOT TRUE
          AND jsonb_typeof("references") = 'array'
          AND EXISTS (
            SELECT 1 FROM jsonb_array_elements("references") r
            WHERE jsonb_typeof(r) = 'object' AND jsonb_typeof(r->'tags') = 'array' AND r->'tags' ? 'Patch'
          )
        """
    )


def downgrade() -> None:
    # The values replaced were NULL (or a False that upsert_cve would also have overridden):
    # there is nothing meaningful to restore.
    pass
