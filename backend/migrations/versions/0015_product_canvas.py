"""canvas layout of an inventory object (segments, component positions)

Revision ID: 0015
Revises: 0014
"""
from alembic import op
import sqlalchemy as sa


revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('product', sa.Column('canvas', sa.JSON(), nullable=False, server_default='{}'))


def downgrade():
    op.drop_column('product', 'canvas')
