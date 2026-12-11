"""advisory_cve: the CVEs listed by each advisory as indexed rows (KEV / EPSS filters on the advisories page)

Revision ID: 0005
Revises: 0004
"""
from alembic import op
import sqlalchemy as sa


revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'advisory_cve',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('advisory_pk', sa.Integer(), sa.ForeignKey('advisory.pk'), nullable=False),
        sa.Column('cve', sa.String(30), nullable=False))
    op.execute("INSERT INTO advisory_cve (advisory_pk, cve) "
               "SELECT pk, left(c, 30) FROM advisory, json_array_elements_text(cves) AS c")
    op.create_index('ix_advisory_cve_advisory_pk', 'advisory_cve', ['advisory_pk'])
    op.create_index('ix_advisory_cve_cve', 'advisory_cve', ['cve'])


def downgrade():
    op.drop_table('advisory_cve')
