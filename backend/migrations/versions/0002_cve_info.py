"""cve_info (CISA KEV + EPSS) and their sources

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('cve_info',
    sa.Column('cve', sa.String(length=30), nullable=False),
    sa.Column('kev_added', sa.String(length=20), nullable=False),
    sa.Column('kev_due', sa.String(length=20), nullable=False),
    sa.Column('kev_ransomware', sa.Boolean(), nullable=False),
    sa.Column('kev_action', sa.Text(), nullable=False),
    sa.Column('epss', sa.Float(), nullable=True),
    sa.Column('epss_pct', sa.Float(), nullable=True),
    sa.PrimaryKeyConstraint('cve')
    )
    # existing installs only: a fresh DB gets them from DEFAULT_SOURCES in init_db
    PRIORITY_SOURCES = [
        dict(name="CISA KEV", type="kev", category="Priorità",
             location="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
        dict(name="FIRST EPSS", type="epss", category="Priorità",
             location="https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"),
    ]
    conn = op.get_bind()
    if conn.execute(sa.text("SELECT count(*) FROM source")).scalar():
        names = set(conn.execute(sa.text("SELECT name FROM source")).scalars())
        src = sa.table('source', *(sa.column(c) for c in (
            'name', 'type', 'category', 'location', 'enabled', 'interval_hours', 'status', 'message', 'watermark')))
        op.bulk_insert(src, [dict(d, enabled=True, interval_hours=24, status='mai', message='', watermark='')
                             for d in PRIORITY_SOURCES if d['name'] not in names])


def downgrade():
    op.execute("DELETE FROM source WHERE type IN ('kev', 'epss')")
    op.drop_table('cve_info')
