"""indexes the read queries can use: every dashboard load was scanning the whole cve table

Revision ID: 0023
Revises: 0022
"""
import sqlalchemy as sa
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None

JSON_COLS = ("affected", "affected_versions", "cwes")


def upgrade() -> None:
    # Updates move rows around, so published is not in disk order and the BRIN index matched nearly every block.
    op.create_index("ix_cve_published", "cve", [sa.text("published DESC NULLS LAST"), "cve_id"])
    op.drop_index("ix_cve_published_brin", table_name="cve")
    # The queries say "kev IS true"; Postgres never matches that to a "WHERE kev" partial index.
    op.drop_index("ix_cve_kev_added", table_name="cve")
    op.create_index("ix_cve_kev_added", "cve", ["kev_added", "kev_due"], postgresql_where=sa.text("kev IS true"))
    for col in JSON_COLS:
        op.create_index(f"ix_cve_{col}", "cve", [col], postgresql_using="gin", postgresql_ops={col: "jsonb_path_ops"})


def downgrade() -> None:
    for col in JSON_COLS:
        op.drop_index(f"ix_cve_{col}", table_name="cve")
    op.drop_index("ix_cve_kev_added", table_name="cve")
    op.create_index("ix_cve_kev_added", "cve", ["kev_added"], postgresql_where=sa.text("kev"))
    op.create_index("ix_cve_published_brin", "cve", ["published"], postgresql_using="brin")
    op.drop_index("ix_cve_published", table_name="cve")
