"""per-user permissions replace is_admin: admins get them all, the others keep portfolio writes

Revision ID: 0014
Revises: 0013
"""
from alembic import op
import sqlalchemy as sa


revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('app_user', sa.Column('permissions', sa.JSON(), nullable=False, server_default='[]'))
    op.execute("""UPDATE app_user SET permissions = CASE WHEN is_admin
                  THEN '["portfolio", "sources", "documents", "users"]' ELSE '["portfolio"]' END::json""")
    op.drop_column('app_user', 'is_admin')


def downgrade():
    op.add_column('app_user', sa.Column('is_admin', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.execute("UPDATE app_user SET is_admin = permissions::jsonb ? 'users'")
    op.drop_column('app_user', 'permissions')
