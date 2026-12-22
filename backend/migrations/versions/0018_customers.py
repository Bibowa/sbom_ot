"""customers (contacts, cyber maintenance contract), their objects, notifications of new vulnerabilities;
whoever administers users also gets the new "customers" permission

Revision ID: 0018
Revises: 0017
"""
from alembic import op
import sqlalchemy as sa


revision = '0018'
down_revision = '0017'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'customer',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(200), nullable=False, unique=True),
        sa.Column('contact', sa.String(200), nullable=False),
        sa.Column('phone', sa.String(50), nullable=False),
        sa.Column('address', sa.String(300), nullable=False),
        sa.Column('emails', sa.JSON(), nullable=False),
        sa.Column('notes', sa.Text(), nullable=False),
        sa.Column('contract', sa.Boolean(), nullable=False),
        sa.Column('contract_ref', sa.String(100), nullable=False),
        sa.Column('contract_start', sa.Date(), nullable=True),
        sa.Column('contract_end', sa.Date(), nullable=True),
        sa.Column('notify', sa.Boolean(), nullable=False),
        sa.Column('min_severity', sa.String(20), nullable=False),
        sa.Column('muted', sa.JSON(), nullable=False))
    op.create_table(
        'notification',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('customer_id', sa.Integer(), sa.ForeignKey('customer.id', ondelete='CASCADE'), nullable=False),
        sa.Column('status', sa.String(10), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('closed_at', sa.DateTime(), nullable=True),
        sa.Column('closed_by', sa.String(100), nullable=False),
        sa.Column('sent', sa.JSON(), nullable=False))
    op.create_index('ix_notification_customer_id', 'notification', ['customer_id'])
    op.create_index('uq_notification_draft', 'notification', ['customer_id'], unique=True,
                    postgresql_where=sa.text("status = 'draft'"))
    op.add_column('product', sa.Column('customer_id', sa.Integer(), nullable=True))
    op.create_foreign_key('fk_product_customer', 'product', 'customer', ['customer_id'], ['id'], ondelete='SET NULL')
    op.create_index('ix_product_customer_id', 'product', ['customer_id'])
    op.add_column('finding', sa.Column('notification_id', sa.Integer(), nullable=True))
    op.create_foreign_key('fk_finding_notification', 'finding', 'notification', ['notification_id'], ['id'], ondelete='SET NULL')
    op.create_index('ix_finding_notification_id', 'finding', ['notification_id'])
    op.execute("""UPDATE app_user SET permissions = (permissions::jsonb || '["customers"]')::json
                  WHERE permissions::jsonb ? 'users' AND NOT permissions::jsonb ? 'customers'""")


def downgrade():
    op.execute("UPDATE app_user SET permissions = (permissions::jsonb - 'customers')::json")
    op.drop_column('finding', 'notification_id')
    op.drop_column('product', 'customer_id')
    op.drop_table('notification')
    op.drop_table('customer')
