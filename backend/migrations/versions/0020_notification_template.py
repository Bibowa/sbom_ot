"""notification.template: which fixed text it uses (services/mail_templates.py)

Revision ID: 0020
Revises: 0019
"""
from alembic import op
import sqlalchemy as sa


revision = '0020'
down_revision = '0019'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('notification', sa.Column('template', sa.String(20), nullable=False, server_default='avviso'))


def downgrade():
    op.drop_column('notification', 'template')
