"""source groups: parent_id + options; CERT@VDE providers and OSV ecosystems become members of two groups

Revision ID: 0004
Revises: f8d4a7ed827f
"""
from alembic import op
import sqlalchemy as sa


revision = '0004'
down_revision = 'f8d4a7ed827f'
branch_labels = None
depends_on = None

GROUPS = [  # frozen copy of the group defaults (app/db.py DEFAULT_SOURCES)
    dict(name="CERT@VDE", type="csaf_agg", category="CERT@VDE", member_type="csaf", match=".csaf-tp.certvde.com/",
         location="https://aggregator.certvde.com/.well-known/csaf-aggregator/aggregator.json", auto=True),
    dict(name="OSV", type="osv_group", category="Open source", member_type="osv", match=None,
         location="https://osv-vulnerabilities.storage.googleapis.com", auto=False),
]


def upgrade():
    with op.batch_alter_table('source', schema=None) as batch_op:
        batch_op.add_column(sa.Column('parent_id', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('options', sa.JSON(), nullable=False, server_default=sa.text("'{}'")))
        batch_op.create_index(batch_op.f('ix_source_parent_id'), ['parent_id'], unique=False)
        batch_op.create_foreign_key('fk_source_parent_id', 'source', ['parent_id'], ['id'])

    # existing installs: group the members (a fresh DB gets the groups from DEFAULT_SOURCES in init_db)
    conn = op.get_bind()
    if not conn.execute(sa.text("SELECT count(*) FROM source")).scalar():
        return
    for g in GROUPS:
        if conn.execute(sa.text("SELECT count(*) FROM source WHERE type = :t"), {"t": g["type"]}).scalar():
            continue
        # a member may already carry the group's name (the CERT@VDE provider itself): rename it
        conn.execute(sa.text("UPDATE source SET name = name || ' (membro)' WHERE name = :n"), {"n": g["name"]})
        gid = conn.execute(sa.text(
            "INSERT INTO source (name, type, category, location, enabled, interval_hours, status, message, watermark, "
            "api_key, options) VALUES (:n, :t, :c, :l, true, 24, 'mai', '', '', '', CAST(:o AS JSON)) RETURNING id"),
            {"n": g["name"], "t": g["type"], "c": g["category"], "l": g["location"],
             "o": '{"auto_enable": %s}' % ("true" if g["auto"] else "false")}).scalar()
        cond = "type = :mt AND parent_id IS NULL AND id != :gid"
        params = {"mt": g["member_type"], "gid": gid}
        if g["match"]:
            cond += " AND location LIKE :m"
            params["m"] = f"%{g['match']}%"
        conn.execute(sa.text(f"UPDATE source SET parent_id = :gid, category = :c WHERE {cond}"),
                     dict(params, c=g["category"]))


def downgrade():
    op.execute("UPDATE source SET parent_id = NULL")
    op.execute("DELETE FROM source WHERE type IN ('csaf_agg', 'osv_group')")
    with op.batch_alter_table('source', schema=None) as batch_op:
        batch_op.drop_constraint('fk_source_parent_id', type_='foreignkey')
        batch_op.drop_index(batch_op.f('ix_source_parent_id'))
        batch_op.drop_column('options')
        batch_op.drop_column('parent_id')
