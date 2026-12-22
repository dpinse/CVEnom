"""vendor keys on CVEs, per-user watchlist, daily brief read marker

Revision ID: 0019
Revises: 0018
"""
import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from cvenom.vendors import derive_keys, merge_keys

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None

_BATCH = 5000


def _backfill() -> None:
    """Keys for stored CVEs. KEV's own vendor names are not stored apart from the product: the next KEV
    collector run (hourly) sends the whole catalogue again and adds them."""
    conn = op.get_bind()
    after = ""
    while True:
        rows = conn.execute(
            sa.text(
                'SELECT cve_id, affected_versions, "references" FROM cve '
                "WHERE cve_id > :after ORDER BY cve_id LIMIT :n"
            ),
            {"after": after, "n": _BATCH},
        ).all()
        if not rows:
            return
        after = rows[-1][0]
        found = [
            {"id": r[0], "keys": keys} for r in rows if (keys := merge_keys(None, derive_keys(r[1], r[2])))
        ]
        if found:
            conn.execute(
                sa.text(
                    "UPDATE cve SET vendor_keys = ARRAY(SELECT jsonb_array_elements_text(x.keys)) "
                    "FROM jsonb_to_recordset(CAST(:rows AS jsonb)) AS x(id text, keys jsonb) "
                    "WHERE cve.cve_id = x.id"
                ),
                {"rows": json.dumps(found)},
            )


def upgrade() -> None:
    op.add_column(
        "cve", sa.Column("vendor_keys", postgresql.ARRAY(sa.Text()), nullable=False, server_default="{}")
    )
    op.add_column("cve", sa.Column("scored_at", sa.DateTime(timezone=True)))
    op.add_column("app_user", sa.Column("brief_seen_at", sa.DateTime(timezone=True)))
    op.create_table(
        "watch_item",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("app_user.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vendor", sa.String(128), nullable=False),
        sa.Column("product", sa.String(128), nullable=False, server_default=""),
        sa.Column("label", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "vendor", "product", name="uq_watch_item_user_vendor_product"),
    )
    _backfill()
    op.create_index("ix_cve_vendor_keys", "cve", ["vendor_keys"], postgresql_using="gin")


def downgrade() -> None:
    op.drop_index("ix_cve_vendor_keys", table_name="cve")
    op.drop_table("watch_item")
    op.drop_column("app_user", "brief_seen_at")
    op.drop_column("cve", "scored_at")
    op.drop_column("cve", "vendor_keys")
