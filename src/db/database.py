from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.pool import StaticPool
from pathlib import Path
from typing import Generator

Base = declarative_base()


def get_database_url() -> str:
    """Get database URL from environment or default."""
    import os
    return os.getenv("DATABASE_URL", "sqlite:///cis_sbom.db")


def create_engine_func(database_url: str | None = None, connect_args: dict | None = None):
    """Create SQLAlchemy engine with appropriate settings."""
    url = database_url or get_database_url()

    if url.startswith("sqlite"):
        connect_args = connect_args or {}
        engine = create_engine(
            url,
            connect_args=connect_args,
            poolclass=StaticPool,
            echo=False,
        )
    else:
        engine = create_engine(url, echo=False)
    return engine


def get_engine(database_url: str | None = None):
    """Get or create the database engine."""
    return create_engine_func(database_url)


def get_session_maker(engine):
    """Create session maker from engine."""
    return sessionmaker(bind=engine, expire_on_commit=False)


def get_db_session(engine) -> Generator:
    """Yield a database session."""
    SessionLocal = get_session_maker(engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def get_session(engine) -> sessionmaker:
    """Get session class for dependency injection."""
    return sessionmaker(bind=engine, expire_on_commit=False)


def init_database(engine):
    """Initialize database: create all tables."""
    Base.metadata.create_all(bind=engine)


def drop_all_tables(engine):
    """Drop all tables (for testing)."""
    Base.metadata.drop_all(bind=engine)