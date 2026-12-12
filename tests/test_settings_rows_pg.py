"""A test's raw write of the general settings, as tests/_settings_rows.py writes it, is seen by the settings store
(app/core/settings_store.py) on a real PostgreSQL, in a throwaway container; the same write without the stamp is not,
which is why every such write goes through those statements. The README's reset after an interrupted run is checked
the same way. The store keeps one copy of the row per process and reads it again only when its version or updated_at
moves; that is what the reader below holds.
"""
import re
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _settings_rows import ensure_row, set_json, set_value  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_store as store  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-setrows-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def pg():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=setrowsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    base = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(base + "setrowsdb")
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                engine.dispose()
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        yield base
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def engine(pg):
    """A database of its own on the throwaway server, with the vault's tables."""
    name = "t_" + secrets.token_hex(6)
    admin = create_engine(pg + "setrowsdb", isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    made = create_engine(pg + name)
    m.Base.metadata.create_all(made)
    try:
        yield made
    finally:
        made.dispose()


def _read_after(engine, statement, saved=None):
    """What a reader that already holds the store's copy reads in its next transaction after ``statement`` runs on a
    connection of its own (a test's psql, outside the app). ``saved`` is first written through the store."""
    with sessionmaker(bind=engine)() as db:
        if saved is not None:
            store.write(db, store.GLOBAL, saved)
            db.commit()
    with sessionmaker(bind=engine)() as reader:
        before = store.global_settings(reader)
        reader.commit()
        assert store.global_settings(reader) == before          # its copy, by the stamp
        reader.commit()
        with engine.begin() as c:
            c.execute(text(statement))
        return before, store.global_settings(reader)


def test_a_write_without_the_stamp_is_not_seen_so_the_reader_holds_a_copy(engine):
    # The control: the instrument shows the stale read the statements below exist to prevent.
    before, after = _read_after(engine, "UPDATE system_settings SET value = '{\"max_login_attempts\": 0}'::json "
                                        "WHERE key = 'global'", saved={"max_login_attempts": 5})
    assert before == after == {"max_login_attempts": 5}


def test_a_value_set_with_the_stamp_is_seen(engine):
    _before, after = _read_after(engine, set_json('{"max_login_attempts": 0}'), saved={"max_login_attempts": 5})
    assert after == {"max_login_attempts": 0}


def test_an_expression_over_the_value_with_the_stamp_is_seen(engine):
    _before, after = _read_after(engine, set_value("(value::jsonb - 'max_login_attempts')::json"),
                                 saved={"max_login_attempts": 5, "sharing_enabled": True})
    assert after == {"sharing_enabled": True}
    _before, after = _read_after(engine, set_value("(value::jsonb || '{\"rate_limit_vault_attempts\": 3}'::jsonb)::json"))
    assert after == {"sharing_enabled": True, "rate_limit_vault_attempts": 3}


def test_a_value_with_a_quote_is_kept_as_written(engine):
    _before, after = _read_after(engine, set_json('{"brand_name": "O\'Neill"}'), saved={})
    assert after == {"brand_name": "O'Neill"}


def test_a_row_made_when_there_is_none_is_stamped_and_an_existing_row_is_left_alone(engine):
    with engine.begin() as c:
        c.execute(text(ensure_row()))
        assert c.execute(text("SELECT value::text, version, updated_at IS NOT NULL FROM system_settings "
                              "WHERE key = 'global'")).one() == ("{}", 1, True)
    _before, after = _read_after(engine, ensure_row(value='{"max_login_attempts": 9}'))
    assert after == {}, "an existing row is not replaced"
    with engine.begin() as c:
        assert c.execute(text("SELECT value::text, version FROM system_settings WHERE key = 'global'")
                         ).one() == ("{}", 1)
    _before, after = _read_after(engine, set_json('{"max_login_attempts": 9}'))
    assert after == {"max_login_attempts": 9}


def test_another_rows_key_is_written_and_stamped(engine):
    with engine.begin() as c:
        c.execute(text(ensure_row("cond-lapsed")))
        c.execute(text(set_json('{"at": 1}', "cond-lapsed")))
        assert c.execute(text("SELECT value::text, version FROM system_settings WHERE key = 'cond-lapsed'")
                         ).one() == ('{"at": 1}', 2)


def test_the_readmes_reset_after_an_interrupted_run_is_seen(engine):
    readme = (ROOT / "tests" / "README.md").read_text(encoding="utf-8")
    found = re.findall(r"`(UPDATE system_settings SET value = jsonb_set\([^`]*)`", readme)
    assert len(found) == 1, found
    _before, after = _read_after(engine, found[0], saved={"max_login_attempts": 3, "sharing_enabled": True})
    assert after == {"max_login_attempts": 0, "sharing_enabled": True}
