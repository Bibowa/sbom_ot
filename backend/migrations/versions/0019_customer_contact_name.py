"""customer contact as first and last name (what was in `contact` becomes the last name)

Revision ID: 0019
Revises: 0018
"""
from alembic import op
import sqlalchemy as sa


revision = '0019'
down_revision = '0018'
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column('customer', 'contact', new_column_name='contact_last')
    op.add_column('customer', sa.Column('contact_first', sa.String(100), nullable=False, server_default=''))


def downgrade():
    op.execute("UPDATE customer SET contact_last = left(trim(contact_first || ' ' || contact_last), 200)")
    op.drop_column('customer', 'contact_first')
    op.alter_column('customer', 'contact_last', new_column_name='contact')
