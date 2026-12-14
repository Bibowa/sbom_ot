"""users and login sessions

Revision ID: 0013
Revises: 0012
"""
from alembic import op
import sqlalchemy as sa


revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('app_user',
                    sa.Column('id', sa.Integer(), primary_key=True),
                    sa.Column('username', sa.String(100), nullable=False, unique=True),
                    sa.Column('password_hash', sa.String(200), nullable=False),
                    sa.Column('is_admin', sa.Boolean(), nullable=False, server_default=sa.false()),
                    sa.Column('created_at', sa.DateTime(), nullable=False))
    op.create_table('user_session',
                    sa.Column('token_hash', sa.String(64), primary_key=True),
                    sa.Column('user_id', sa.Integer(), sa.ForeignKey('app_user.id', ondelete='CASCADE'), nullable=False, index=True),
                    sa.Column('expires_at', sa.DateTime(), nullable=False))


def downgrade():
    op.drop_table('user_session')
    op.drop_table('app_user')
