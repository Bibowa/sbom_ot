"""cve_info: ENISA EUVD KEV dump columns (euvd_id, euvd_added, euvd_sources)

Revision ID: 0006
Revises: 0005
"""
from alembic import op
import sqlalchemy as sa


revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('cve_info') as b:
        b.add_column(sa.Column('euvd_id', sa.String(30), nullable=False, server_default=''))
        b.add_column(sa.Column('euvd_added', sa.String(20), nullable=False, server_default=''))
        b.add_column(sa.Column('euvd_sources', sa.String(100), nullable=False, server_default=''))


def downgrade():
    with op.batch_alter_table('cve_info') as b:
        for c in ('euvd_sources', 'euvd_added', 'euvd_id'):
            b.drop_column(c)
