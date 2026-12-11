"""device: unique identifier (uid); component: catalog device link and matching status

Revision ID: 0011
Revises: 0010
"""
from alembic import op
import sqlalchemy as sa


revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('device', sa.Column('uid', sa.String(100), nullable=True))
    # existing devices: their order number when no other device shares it, else DEV-<id>
    op.execute("UPDATE device SET uid = 'DEV-' || lpad(id::text, 5, '0')")
    op.execute("UPDATE device d SET uid = trim(model) WHERE trim(model) <> '' AND "
               "(SELECT count(*) FROM device x WHERE upper(trim(x.model)) = upper(trim(d.model))) = 1")
    op.alter_column('device', 'uid', nullable=False)
    op.create_unique_constraint('uq_device_uid', 'device', ['uid'])
    op.add_column('component', sa.Column('device_id', sa.Integer(), nullable=True))
    op.create_foreign_key('fk_component_device', 'component', 'device', ['device_id'], ['id'], ondelete='SET NULL')
    op.create_index('ix_component_device_id', 'component', ['device_id'])
    # "": not matched yet; the engine runs at the next SBOM import or from the review page
    op.add_column('component', sa.Column('device_status', sa.String(10), nullable=False, server_default=''))


def downgrade():
    op.drop_column('component', 'device_status')
    op.drop_index('ix_component_device_id', 'component')
    op.drop_constraint('fk_component_device', 'component', type_='foreignkey')
    op.drop_column('component', 'device_id')
    op.drop_constraint('uq_device_uid', 'device', type_='unique')
    op.drop_column('device', 'uid')
