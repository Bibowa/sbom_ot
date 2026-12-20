"""structured remediations of an advisory (CSAF: category, products); CSAF sources download again to fill them

Revision ID: 0016
Revises: 0015
"""
from alembic import op
import sqlalchemy as sa


revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('advisory', sa.Column('remediations', sa.JSON(), nullable=False, server_default='[]'))
    op.execute("UPDATE source SET watermark = '' WHERE type = 'csaf'")


def downgrade():
    op.drop_column('advisory', 'remediations')
