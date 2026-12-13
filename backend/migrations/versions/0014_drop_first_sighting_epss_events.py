"""drop epss_crossed events stamped at first sighting

Revision ID: 0014
Revises: 0013
"""
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Until now any CVE at/above the threshold got "EPSS crossed" dated when the EPSS collector
    # first saw it (Log4Shell: 2026, not 2021). Which stored events were real crossings was never
    # recorded, so all go; from here on only an observed crossing (below -> above) creates one.
    op.execute("DELETE FROM cve_event WHERE kind = 'epss_crossed'")


def downgrade() -> None:
    # The deleted events were artefacts of first sighting: nothing to restore.
    pass
