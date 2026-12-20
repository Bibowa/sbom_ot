"""component.parent_id: the component it is nested in (device -> firmware, modules); filled for the components
already imported from their bom-ref (PRONETA: pn-<MAC>-fw, pn-<MAC>-slot1-… sit under pn-<MAC>)

Revision ID: 0017
Revises: 0016
"""
from alembic import op
import sqlalchemy as sa


revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('component', sa.Column('parent_id', sa.Integer(), nullable=True))
    op.create_foreign_key('fk_component_parent', 'component', 'component', ['parent_id'], ['id'], ondelete='SET NULL')
    op.create_index('ix_component_parent_id', 'component', ['parent_id'])
    op.execute("""
        UPDATE component c SET parent_id = (
            SELECT p.id FROM component p
            WHERE p.release_id = c.release_id AND p.id <> c.id AND p.ref <> ''
              AND left(c.ref, length(p.ref) + 1) = p.ref || '-'
            ORDER BY length(p.ref) DESC LIMIT 1)
        WHERE c.ref <> ''""")


def downgrade():
    op.drop_index('ix_component_parent_id', 'component')
    op.drop_constraint('fk_component_parent', 'component')
    op.drop_column('component', 'parent_id')
