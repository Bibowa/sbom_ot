"""mail_template: texts of the customer mails edited in the app (a missing row = the original in services/mail_templates.py)

Revision ID: 0021
Revises: 0020
"""
from alembic import op
import sqlalchemy as sa


revision = '0021'
down_revision = '0020'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'mail_template',
        sa.Column('key', sa.String(20), primary_key=True),
        sa.Column('subject', sa.String(200), nullable=False),
        sa.Column('opening', sa.Text(), nullable=False),
        sa.Column('closing', sa.Text(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('updated_by', sa.String(100), nullable=False))


def downgrade():
    op.drop_table('mail_template')
