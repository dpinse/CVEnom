"""indicators (IOCs), threat actors and story-actor links

Revision ID: 0010
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "indicator",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("host", sa.Text()),
        sa.Column("network", postgresql.CIDR()),
        sa.Column("malware", sa.Text()),
        sa.Column("threat", sa.String(length=64)),
        sa.Column("tags", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("confidence", sa.Integer()),
        sa.Column("reference", sa.Text()),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("source", "type", "value", name="uq_indicator_source_type_value"),
    )
    op.create_index("ix_indicator_value", "indicator", ["value"])
    op.create_index("ix_indicator_host", "indicator", ["host"])
    op.create_index("ix_indicator_last_seen", "indicator", ["last_seen"])
    op.create_table(
        "threat_actor",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("aliases", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("country", sa.String(length=2)),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("mitre_id", sa.String(length=16)),
        sa.Column("refs", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_threat_actor_name", "threat_actor", ["name"])
    op.create_table(
        "story_actor_link",
        sa.Column("story_id", sa.Integer(), sa.ForeignKey("story.id", ondelete="CASCADE"), primary_key=True),
        sa.Column(
            "actor_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"), primary_key=True,
        ),
    )
    op.create_index("ix_story_actor_link_actor_id", "story_actor_link", ["actor_id"])


def downgrade() -> None:
    op.drop_index("ix_story_actor_link_actor_id", table_name="story_actor_link")
    op.drop_table("story_actor_link")
    op.drop_index("ix_threat_actor_name", table_name="threat_actor")
    op.drop_table("threat_actor")
    op.drop_index("ix_indicator_last_seen", table_name="indicator")
    op.drop_index("ix_indicator_host", table_name="indicator")
    op.drop_index("ix_indicator_value", table_name="indicator")
    op.drop_table("indicator")
