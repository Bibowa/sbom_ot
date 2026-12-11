"""device catalog with photo

Revision ID: 0010
Revises: 0009
"""
from alembic import op
import sqlalchemy as sa


revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'device',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(200), nullable=False),
        sa.Column('vendor', sa.String(200), nullable=False, server_default=''),
        sa.Column('model', sa.String(100), nullable=False, server_default='', index=True),
        sa.Column('cpe', sa.String(500), nullable=False, server_default=''),
        sa.Column('category', sa.String(100), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('photo_type', sa.String(50), nullable=False, server_default=''),
        sa.Column('photo_at', sa.DateTime(), nullable=True),
        sa.Column('photo', sa.LargeBinary(), nullable=True),
    )


def downgrade():
    op.drop_table('device')
