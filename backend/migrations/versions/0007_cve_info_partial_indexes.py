"""cve_info: partial indexes on the exploited CVEs (CISA KEV, ENISA dump, EU KEV) for the advisories filters
(measured on production: "Solo KEV" 1.6 s -> 0.17 s)

Revision ID: 0007
Revises: 0006
"""
from alembic import op


revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE INDEX ix_cve_info_kev ON cve_info (cve) WHERE kev_added <> ''")
    op.execute("CREATE INDEX ix_cve_info_euvd ON cve_info (cve) WHERE euvd_added <> ''")
    op.execute("CREATE INDEX ix_cve_info_eukev ON cve_info (cve) WHERE euvd_sources LIKE '%eukev%'")


def downgrade():
    for i in ('ix_cve_info_eukev', 'ix_cve_info_euvd', 'ix_cve_info_kev'):
        op.execute(f"DROP INDEX {i}")
