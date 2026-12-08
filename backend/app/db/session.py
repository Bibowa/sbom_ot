"""Engine, session factory, declarative base and the timestamp convention."""
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from ..config.settings import DATABASE_URL

if not DATABASE_URL.startswith("postgresql"):
    raise RuntimeError("DATABASE_URL mancante o non PostgreSQL: atteso postgresql+psycopg://utente:password@host/db "
                       "(con docker compose è impostata da docker-compose.yml)")
engine = create_engine(DATABASE_URL)
Session = sessionmaker(engine, expire_on_commit=False)


def now():
    """Naive UTC (columns are TIMESTAMP WITHOUT TIME ZONE)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass
