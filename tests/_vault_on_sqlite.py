"""A session on a throwaway SQLite database that holds every table of the vault, for a test that calls a route and reads
what it wrote. The columns stand without their constraints and indexes, and an array or a JSONB column is kept as JSON.
The application's own session flags: nothing is flushed before a query unless asked."""
import tempfile
from contextlib import contextmanager
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import sessionmaker


@contextmanager
def every_table():
    from app.core.models import Base
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'vault.db'}")
        copies = sa.MetaData()
        for table in Base.metadata.sorted_tables:
            sa.Table(table.name, copies, *[
                sa.Column(c.name, sa.JSON() if isinstance(c.type, (ARRAY, JSONB)) else c.type,
                          primary_key=c.primary_key)
                for c in table.columns])
        copies.create_all(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        try:
            yield session
        finally:
            session.close()
            engine.dispose()
