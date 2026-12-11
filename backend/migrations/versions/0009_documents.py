"""documents: document types with templates (doc_type), documents required by each object (product_document)

Revision ID: 0009
Revises: 0008
"""
from alembic import op
import sqlalchemy as sa


revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'doc_type',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(200), nullable=False, unique=True),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('template_name', sa.String(300), nullable=False, server_default=''),
        sa.Column('template_type', sa.String(200), nullable=False, server_default=''),
        sa.Column('template', sa.LargeBinary(), nullable=True),
    )
    op.create_table(
        'product_document',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('product_id', sa.Integer(), sa.ForeignKey('product.id'), nullable=False, index=True),
        sa.Column('doc_type_id', sa.Integer(), sa.ForeignKey('doc_type.id'), nullable=False, index=True),
        sa.Column('file_name', sa.String(300), nullable=False, server_default=''),
        sa.Column('content_type', sa.String(200), nullable=False, server_default=''),
        sa.Column('data', sa.LargeBinary(), nullable=True),
        sa.Column('uploaded_at', sa.DateTime(), nullable=True),
        sa.UniqueConstraint('product_id', 'doc_type_id'),
    )


def downgrade():
    op.drop_table('product_document')
    op.drop_table('doc_type')
