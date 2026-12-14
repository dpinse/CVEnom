"""allow ntfy and teams alert recipients

Revision ID: 0016
Revises: 0015
"""
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_alert_recipient_channel", "alert_recipient", type_="check")
    op.create_check_constraint("ck_alert_recipient_channel", "alert_recipient",
                               "channel in ('email','webhook','ntfy','teams')")


def downgrade() -> None:
    op.execute("DELETE FROM alert_recipient WHERE channel IN ('ntfy','teams')")
    op.drop_constraint("ck_alert_recipient_channel", "alert_recipient", type_="check")
    op.create_check_constraint("ck_alert_recipient_channel", "alert_recipient",
                               "channel in ('email','webhook')")
