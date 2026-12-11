"""component: ref (bom-ref, identity inside the revision) and tag (station name, IP)

Revision ID: 0012
Revises: 0011
"""
from alembic import op
import sqlalchemy as sa


revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('component', sa.Column('ref', sa.String(200), nullable=False, server_default=''))
    op.add_column('component', sa.Column('tag', sa.String(200), nullable=False, server_default=''))


def downgrade():
    op.drop_column('component', 'tag')
    op.drop_column('component', 'ref')
