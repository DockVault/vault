"""A case's legal basis on a real PostgreSQL in a throwaway container (docker): the column a release before 0.37.0
made (16 characters) refuses 'legitimate_interests' (20), as it did every case and hold on that basis; the start's
own statement (app/api/api_server.py, _run_lightweight_migrations, read from the source) widens it to the model's
width, keeps the rows already there, and changes nothing when it runs again. SQLite keeps a string of any length,
so only PostgreSQL shows either half. test_compliance_schema.py checks the widths and the statement offline.
"""
import re
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, exc, text
from sqlalchemy.orm import Session

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import case_rules  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-casebasis-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
LONGEST = max(case_rules.LEGAL_BASES, key=len)


@pytest.fixture(scope="module")
def engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=casebasisdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/casebasisdb"
    made = None
    try:
        last = None
        for _ in range(45):
            try:
                made = create_engine(url)
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as error:  # noqa: BLE001
                last = error
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(made)
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _width(c):
    return c.execute(text("SELECT character_maximum_length FROM information_schema.columns WHERE table_schema = "
                          "current_schema() AND table_name = 'compliance_cases' AND column_name = 'legal_basis'")
                     ).scalar_one()


def _case(c, auditor_id, basis):
    case_id = uuid.uuid4()
    c.execute(text("INSERT INTO compliance_cases (id, status, purpose, legal_basis, lia_reference, auditor_id, "
                   "auditor_username, justification_enc, owner_note_enc, hold_requested, access_days, requested_at, "
                   "created_at, updated_at) VALUES (:id, 'hold_only', 'litigation_hold', :basis, 'LIA-2026-014', "
                   ":auditor, 'uma', 'sealed', 'sealed', true, 0, now(), now(), now())"),
              {"id": case_id, "basis": basis, "auditor": auditor_id})
    return case_id


def _start_statement():
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    found = re.findall(r'"(ALTER TABLE compliance_cases ALTER COLUMN legal_basis TYPE VARCHAR\(\d+\))"', source)
    assert len(found) == 1, found
    return found[0]


def test_the_start_widens_an_older_releases_legal_basis_and_keeps_its_cases(engine):
    width = m.Base.metadata.tables["compliance_cases"].c.legal_basis.type.length
    assert len(LONGEST) > 16 and len(LONGEST) <= width, (LONGEST, width)
    auditor_id = uuid.uuid4()
    with Session(engine) as db:
        db.add(m.User(id=auditor_id, username="uma", password_hash="x", role=m.RoleEnum.USER, is_active=True))
        db.commit()
    with engine.begin() as c:
        assert _width(c) == width, "a fresh install is built at the model's width"
        c.execute(text("ALTER TABLE compliance_cases ALTER COLUMN legal_basis TYPE VARCHAR(16)"))   # as 0.36.1 made it
        kept = _case(c, auditor_id, "legal_obligation")
    with pytest.raises(exc.DataError, match="value too long"):
        with engine.begin() as c:
            _case(c, auditor_id, LONGEST)
    statement = _start_statement()
    for _ in range(2):                                     # the start runs it on every boot
        with engine.begin() as c:
            c.execute(text(statement))
            assert _width(c) == width
    with engine.begin() as c:
        assert c.execute(text("SELECT legal_basis FROM compliance_cases WHERE id = :id"),
                         {"id": kept}).scalar_one() == "legal_obligation"
        added = _case(c, auditor_id, LONGEST)
        assert c.execute(text("SELECT legal_basis FROM compliance_cases WHERE id = :id"),
                         {"id": added}).scalar_one() == LONGEST
