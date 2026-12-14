"""drop PoC-in-GitHub exploit dates far older than their CVE

Revision ID: 0015
Revises: 0014
"""
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # PoC-in-GitHub entries were dated at the earliest listed repo's creation, which can be an
    # older repo later reused for the CVE (CVE-2026-142748: a Sentinel content repo from April,
    # 234 days before publication). Drop those more than 30 days (PRE_PUBLICATION_GRACE) before
    # publication: the collector's dating queue picks the CVEs up again under the new rule.
    # Metasploit / Exploit-DB entries carry their own dates and are kept.
    op.execute(
        """
        DELETE FROM cve_event e
        USING cve c
        WHERE e.cve_id = c.cve_id
          AND e.kind = 'poc_published'
          AND e.source = 'PoC-in-GitHub'
          AND c.published IS NOT NULL
          AND e.occurred_at < c.published - interval '30 days'
        """
    )


def downgrade() -> None:
    # The deleted dates were wrong; the collector re-dates those CVEs. Nothing to restore.
    pass
