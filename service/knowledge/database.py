from contextlib import contextmanager
import os
from pathlib import Path
from typing import Iterator, Optional

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()


def create_db_engine(db_path: Optional[str | Path] = None) -> Engine:
    """Create a SQLite SQLAlchemy engine with WAL mode and foreign keys enabled."""
    resolved = str(db_path or os.getenv("DB_PATH") or "knowledge.db")
    url = resolved if resolved.startswith("sqlite:") else f"sqlite:///{resolved}"
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_conn, _connection_record) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(autocommit=False, autoflush=False, bind=engine, expire_on_commit=False)


def init_db(engine: Engine) -> None:
    """Create all ORM tables and ensure schema_version=1 is recorded."""
    import service.knowledge.models  # noqa: F401  # ensure ORM models are registered on Base

    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)"
            )
        )
        existing = conn.execute(text("SELECT version FROM schema_version LIMIT 1")).fetchone()
        if existing is None:
            conn.execute(text("INSERT INTO schema_version (version) VALUES (1)"))


@contextmanager
def session_scope(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Transactional session scope that commits on success and rolls back on error."""
    session = session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
