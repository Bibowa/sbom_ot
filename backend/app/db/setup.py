"""Database startup: migrations to head, then the default sources missing from the database."""
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select

from ..config.settings import DATABASE_URL
from ..config.sources import DEFAULT_SOURCES
from .models import Source
from .session import Session, engine

BACKEND_DIR = Path(__file__).resolve().parents[2]  # holds alembic.ini and migrations/


def init_db():
    tables = inspect(engine).get_table_names()
    if "csaf_provider" in tables and "alembic_version" not in tables:
        raise RuntimeError("Database creato dalla prima versione di sbom_ot (senza migrazioni): ricrealo, "
                           "es. `docker compose down -v` e poi `docker compose up --build`")
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.set_main_option("sqlalchemy.url", DATABASE_URL.replace("%", "%%"))
    command.upgrade(cfg, "head")
    with Session() as s:  # a default source added in a later version appears in existing databases too
        have = s.execute(select(Source.name, Source.location)).all()
        names, locations = {n for n, _ in have}, {loc for _, loc in have}  # renamed or relocated: still known
        s.add_all(Source(**d) for d in DEFAULT_SOURCES if d["name"] not in names and d["location"] not in locations)
        s.commit()
