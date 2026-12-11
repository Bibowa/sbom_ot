"""product as an inventory object (machine, plant, software): kind, order reference, notes;
finding.created_at / resolved_at for the vulnerability history chart

Revision ID: 0008
Revises: 0007
"""
from alembic import op
import sqlalchemy as sa


revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('product', sa.Column('kind', sa.String(20), nullable=False, server_default='macchina'))
    op.add_column('product', sa.Column('order_ref', sa.String(100), nullable=False, server_default=''))
    op.add_column('product', sa.Column('notes', sa.Text(), nullable=False, server_default=''))
    op.add_column('finding', sa.Column('created_at', sa.DateTime(), nullable=True))
    op.add_column('finding', sa.Column('resolved_at', sa.DateTime(), nullable=True))
    # existing findings: best guess from the last change
    op.execute("UPDATE finding SET created_at = updated_at")
    op.execute("UPDATE finding SET resolved_at = updated_at WHERE status NOT IN ('in_triage', 'affected')")
    op.alter_column('finding', 'created_at', nullable=False)


def downgrade():
    op.drop_column('finding', 'resolved_at')
    op.drop_column('finding', 'created_at')
    op.drop_column('product', 'notes')
    op.drop_column('product', 'order_ref')
    op.drop_column('product', 'kind')
