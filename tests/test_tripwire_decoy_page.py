"""The decoys' page and their rotation (app/core/tripwire_decoys.py, app/api/tripwire_router.py).

An administrator sees, for each decoy, its id, what it is, whether it is in place, its epoch, the epochs it is armed
at and the last detection that named it, with what the response filter and its detectors do; never a value. A
rotation of the database's row asks the detection step-up, starts the row's next epoch, puts the row in place at it
and writes its audit row; the epoch before stays armed for the grace period and is armed no more after it. A
restart leaves a rotated row at its epoch, and a process that did not rotate looks for the new epoch once it reads
the epochs again.

The routes run against a SQLite copy of the tables they touch; the page's script is read as text.
"""
import ast
import inspect
import json
import re
import textwrap
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import tripwire_router as routes  # noqa: E402
from app.core import audit_catalog, audit_privacy, audit_signal, fixed_step_up, otp_service  # noqa: E402
from app.core import response_tripwire as rt, surfaces, tripwire, tripwire_canary as C  # noqa: E402
from app.core import second_factor as sf  # noqa: E402
from app.core import tripwire_decoys as D  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.models import (AuditLog, BackupCredentialDecoy, OtpCode, RoleEnum, SecondFactorAction,  # noqa: E402
                             SecondFactorEnrollment, SecondFactorRecoveryCode, SecurityAlert, SystemSetting, User)
from _route_walk import served_routes  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
SECRET = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="     # a well-formed Fernet key of the bytes 0 to 31
DETECTION = "admin.detection.write"
ROW = D.DATABASE_ROW.id
GRACE = C.GRACE_SECONDS
# The variable's value as setup writes it: the env decoy's at epoch 1.
FROZEN_ENV = C.token(D.ENV_VARIABLE.id, 1, C.decoy_key(SECRET))


def _every_needle(epochs=range(1, 6)):
    """A matcher for every decoy's value at every epoch from 1 to 5, whatever is armed."""
    key = C.decoy_key(SECRET)
    return C.Matcher(n for decoy in D.DECOYS for epoch in epochs for n in C.needles(decoy.id, epoch, key))


def _no_value_in(*things):
    found = _every_needle()
    for thing in things:
        data = thing if isinstance(thing, bytes) else json.dumps(thing, default=str, sort_keys=True).encode()
        assert found.scan(data) is None, thing


@pytest.fixture(autouse=True)
def _fresh_copy(monkeypatch):
    monkeypatch.setattr(settings, "encryption_key", SECRET)
    D.hold({})
    rt.forget()
    yield
    D.stop_refresh()
    D.hold({})
    rt.forget()


@pytest.fixture
def db(monkeypatch, tmp_path):
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'decoys.db'}")
    copies = sa.MetaData()
    for model in (User, AuditLog, OtpCode, SecondFactorAction, SecondFactorEnrollment, SecondFactorRecoveryCode,
                  SecurityAlert, SystemSetting, BackupCredentialDecoy):
        table = model.__table__.to_metadata(copies)
        for column in table.columns:
            if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
    copies.create_all(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = factory()
    session.info["factory"] = factory
    monkeypatch.setattr(otp_service, "_resolve_redis", lambda redis: None)
    from app.core import rate_limiter
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(api, "_current_session_hash", lambda request: request.headers.get("x-test-session"))
    monkeypatch.setattr(D, "file_path", lambda storage_root=None: tmp_path / "storage" / D.FILE_NAME)
    yield session
    session.close()
    engine.dispose()


def _admin(db, name="ada"):
    user = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=RoleEnum.ADMIN,
                is_active=True, is_locked=False)
    db.add(user)
    db.commit()
    return user


def _request(receipt=None, session="session-1"):
    headers = [(b"x-test-session", session.encode())]
    if receipt:
        headers.append((b"x-second-factor", receipt.encode()))
    return Request({"type": "http", "method": "POST", "path": f"/detection/decoys/{ROW}/rotate", "headers": headers,
                    "client": ("192.0.2.10", 50000), "query_string": b""})


def _receipt(db, user, action=DETECTION, session="session-1"):
    return sf.issue_step_up_receipt(db, user_id=user.id, action=action, session_hash=session)


def _rotate(db, user, request, decoy_id=ROW):
    return routes.rotate_decoy(decoy_id, request=request, current_user=user, db=db)


def _refused(fn, *args, **kw):
    with pytest.raises(HTTPException) as refused:
        fn(*args, **kw)
    return refused.value


def _state(db):
    db.expire_all()
    row = db.get(SystemSetting, D.EPOCHS_KEY)
    return None if row is None else row.value


def _row(db):
    db.expire_all()
    return tuple(db.query(BackupCredentialDecoy.secret, BackupCredentialDecoy.key_version).one())


# --------------------------------------------------------------------------- the page

def _hit(db, action, decoy_id, when, detector="response_hit"):
    db.add(AuditLog(id=uuid.uuid4(), action=action, status="failure", resource_type="detector", resource_id=detector,
                    details={"detector": detector, "severity": "critical", "decoy_id": decoy_id}, timestamp=when))
    db.commit()


def test_the_page_lists_each_decoy_with_its_epoch_and_what_the_detectors_do_and_never_a_value(db, monkeypatch):
    monkeypatch.setenv(D.ENV_NAME, FROZEN_ENV)
    ada = _admin(db)
    assert D.plant_table(db, SECRET) == D.PLANTED
    t0 = datetime(2026, 12, 1, 8, 0, 0)
    _hit(db, tripwire.RESPONSE_HIT, ROW, t0)
    _hit(db, tripwire.DECOY_PRESENTED, ROW, t0 + timedelta(hours=2), detector="decoy_presented")
    _hit(db, tripwire.RESPONSE_HIT, ROW, t0 + timedelta(hours=1))                     # older than the last
    _hit(db, tripwire.EXPECTED, D.ENV_VARIABLE.id, t0 + timedelta(hours=3))
    _hit(db, tripwire.SELF_TEST, "self-test", t0 + timedelta(hours=4))                 # names no decoy of these
    _hit(db, tripwire.RESPONSE_HIT, "other-decoy", t0 + timedelta(hours=5))
    db.add(AuditLog(id=uuid.uuid4(), action="file_download", status="success", resource_type="file",
                    resource_id="x", details={"decoy_id": D.STORAGE_FILE.id}, timestamp=t0))     # not a detection
    db.commit()

    page = routes.list_decoys(current_user=ada, db=db)

    assert page["filter"] == rt.ON and page["grace_days"] == 90
    assert page["modes"] == {"response_hit": tripwire.OBSERVE, "decoy_presented": tripwire.OBSERVE}
    by_id = {d["id"]: d for d in page["decoys"]}
    assert [d["id"] for d in page["decoys"]] == ["env-variable", "database-row", "storage-file"]
    assert {i: (d["status"], d["epoch"], d["armed_epochs"], d["rotatable"], d["since"]) for i, d in by_id.items()} == {
        "env-variable": (D.NOT_READ, 1, [1], False, None),
        "database-row": (D.IN_PLACE, 1, [1], True, None),
        "storage-file": (D.ABSENT, 1, [1], False, None)}
    assert by_id[ROW]["last_hit"] == {"at": "2026-12-01T10:00:00Z", "detector": "decoy_presented", "expected": False}
    assert by_id["env-variable"]["last_hit"] == {"at": "2026-12-01T11:00:00Z", "detector": "response_hit",
                                                 "expected": True}
    assert by_id["storage-file"]["last_hit"] is None
    assert set(by_id[ROW]) == {"id", "where", "label", "status", "epoch", "since", "armed_epochs", "rotatable",
                               "last_hit"}
    _no_value_in(page)


def test_the_page_says_the_env_decoy_is_not_in_place_when_its_variable_is_not_set(db, monkeypatch):
    """The page tells the variable set in .env (by name, never its value) from one an update or a kept .env left
    out."""
    ada = _admin(db)
    monkeypatch.delenv(D.ENV_NAME, raising=False)
    assert {d["id"]: d["status"] for d in routes.list_decoys(current_user=ada, db=db)["decoys"]}[
        "env-variable"] == D.ABSENT
    monkeypatch.setenv(D.ENV_NAME, FROZEN_ENV)
    page = routes.list_decoys(current_user=ada, db=db)
    assert {d["id"]: d["status"] for d in page["decoys"]}["env-variable"] == D.NOT_READ
    _no_value_in(page)


def test_the_page_says_what_became_of_the_row_and_the_file(db, tmp_path):
    ada = _admin(db)
    assert {d["id"]: d["status"] for d in routes.list_decoys(current_user=ada, db=db)["decoys"]}[ROW] == D.ABSENT
    D.plant_table(db, SECRET)
    db.execute(sa.text("UPDATE backup_credentials SET secret = 'changed by hand'"))
    db.commit()
    (tmp_path / "storage").mkdir()
    (tmp_path / "storage" / D.FILE_NAME).write_bytes(b"x")
    statuses = {d["id"]: d["status"] for d in routes.list_decoys(current_user=ada, db=db)["decoys"]}
    assert (statuses[ROW], statuses["storage-file"]) == (D.CHANGED, D.IN_PLACE)
    assert D.row_status(db, "") == D.NO_KEY
    db.execute(sa.text("DROP TABLE backup_credentials"))
    db.commit()
    assert {d["id"]: d["status"] for d in routes.list_decoys(current_user=ada, db=db)["decoys"]}[ROW] == D.NO_TABLE


def test_the_filter_switched_off_and_a_detector_off_are_shown(db, monkeypatch):
    ada = _admin(db)
    monkeypatch.setattr(settings, "response_tripwire", "off", raising=False)
    monkeypatch.setattr(tripwire, "mode", lambda detector_id: tripwire.OFF if detector_id == "response_hit"
                        else tripwire.OBSERVE)
    page = routes.list_decoys(current_user=ada, db=db)
    assert page["filter"] == rt.OFF
    assert page["modes"] == {"response_hit": tripwire.OFF, "decoy_presented": tripwire.OBSERVE}


# --------------------------------------------------------------------------- rotation

def test_a_rotation_asks_the_detection_step_up_and_nothing_changes_without_it(db):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    before = _row(db)
    refused = _refused(_rotate, db, ada, _request())
    assert refused.status_code == 403
    assert (refused.detail["action"], refused.detail["reason"]) == (DETECTION, "step_up_required")
    for other in ("admin.records.write", "admin.audit_privacy.write", "admin.settings.write"):
        refused = _refused(_rotate, db, ada, _request(_receipt(db, ada, other)))
        assert refused.status_code == 403 and refused.detail["action"] == DETECTION, other
    refused = _refused(_rotate, db, ada, _request(_receipt(db, ada, DETECTION, "session-2")))
    assert refused.status_code == 403 and refused.detail["action"] == DETECTION
    receipt = _receipt(db, ada)
    ada._is_temp_session = True
    refused = _refused(_rotate, db, ada, _request(receipt))
    assert refused.status_code == 403 and "temporary credential" in refused.detail
    ada._is_temp_session = False

    assert _state(db) is None and _row(db) == before and D.held_epochs() == {}
    assert db.query(AuditLog).filter(AuditLog.action == routes.ROTATED_ACTION).count() == 0


def test_a_rotation_moves_the_row_to_its_next_epoch_and_records_it_and_says_no_value(db, capsys):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    key = C.decoy_key(SECRET)

    out = _rotate(db, ada, _request(_receipt(db, ada)))

    assert out == {"status": "rotated", "id": ROW, "epoch": 2, "armed_epochs": [2, 1]}
    assert _row(db) == (C.token(ROW, 2, key), 2)
    state = _state(db)
    assert state[ROW]["epoch"] == 2 and list(state[ROW]["retired"]) == ["1"]
    assert abs(state[ROW]["retired"]["1"] - time.time()) < 60
    (row,) = db.query(AuditLog).filter(AuditLog.action == routes.ROTATED_ACTION).all()
    assert (row.user_id, row.username, row.status, row.resource_type, row.resource_id, row.ip_address) == (
        ada.id, "ada", "success", "decoy", ROW, "192.0.2.10")
    assert row.details == {"decoy_id": ROW, "epoch": 2}
    assert D.epoch_of(ROW) == 2                                          # held in this process at once

    page = routes.list_decoys(current_user=ada, db=db)
    entry = {d["id"]: d for d in page["decoys"]}[ROW]
    assert (entry["status"], entry["epoch"], entry["armed_epochs"]) == (D.IN_PLACE, 2, [2, 1])
    assert entry["since"] is not None and entry["since"].endswith("Z")
    printed = capsys.readouterr()
    _no_value_in(out, page, row.details, state, printed.out.encode(), printed.err.encode())


def test_the_epoch_before_stays_armed_for_the_grace_and_no_longer(db):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    key = C.decoy_key(SECRET)
    old, new = C.token(ROW, 1, key), C.token(ROW, 2, key)
    assert rt.scanner().find([new.encode()]) == {}                       # before: only epoch 1

    _rotate(db, ada, _request(_receipt(db, ada)))

    # The process's scanner is built again at the new epochs: the new value and the old one are both found.
    assert rt.scanner().find([old.encode()]) == {ROW: "raw"}
    assert rt.scanner().find([b"x " + new.upper().encode()]) == {ROW: "upper"}
    retired_at = _state(db)[ROW]["retired"]["1"]
    epochs = D.held_epochs()
    assert D.armed_epochs(ROW, epochs, now=retired_at + GRACE - 1) == (2, 1)
    assert D.armed_epochs(ROW, epochs, now=retired_at + GRACE) == (2,)
    later = D.matcher(SECRET, epochs=epochs, now=retired_at + GRACE)
    assert later.scan(old.encode()) is None and later.scan(new.encode()).epoch == 2
    # The other decoys stay at their epoch.
    assert D.armed(epochs) == (("env-variable", 1), ("database-row", 2), ("storage-file", 1))


def test_a_second_rotation_keeps_both_earlier_epochs_and_drops_one_past_the_grace(db):
    D.plant_table(db, SECRET)
    t = 1_800_000_000.0
    D.rotate(db, ROW, secret=SECRET, now=t)
    db.commit()
    rotated = D.rotate(db, ROW, secret=SECRET, now=t + 10)
    db.commit()
    assert rotated.epochs[ROW] == D.Epochs(3, {1: t, 2: t + 10})
    assert D.armed_epochs(ROW, rotated.epochs, now=t + 20) == (3, 2, 1)
    rotated = D.rotate(db, ROW, secret=SECRET, now=t + GRACE + 5)
    db.commit()
    assert rotated.epochs[ROW] == D.Epochs(4, {2: t + 10, 3: t + GRACE + 5})
    assert _row(db) == (C.token(ROW, 4, C.decoy_key(SECRET)), 4)


def test_a_rotation_past_four_epochs_is_refused_until_the_oldest_ends_and_none_is_retired_early(db):
    D.plant_table(db, SECRET)
    key = C.decoy_key(SECRET)
    t = 1_800_000_000.0
    for step in range(3):
        D.rotate(db, ROW, secret=SECRET, now=t + 10 * step)
        db.commit()
    epochs = D.parse_epochs(_state(db))
    assert D.armed_epochs(ROW, epochs, now=t + 30) == (4, 3, 2, 1) and D.MAX_ARMED == 4
    before = (_state(db), _row(db))

    # A fourth rotation would make a fifth epoch: refused, saying when the oldest (epoch 1) ends; nothing moves.
    with pytest.raises(D.RotationRefused) as refused:
        D.rotate(db, ROW, secret=SECRET, now=t + GRACE - 1)
    db.rollback()
    ends = datetime.fromtimestamp(t + GRACE, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
    assert str(refused.value) == (f"the decoy is already looked for at 4 epochs, the most there can be; the oldest, "
                                  f"epoch 1, is looked for until {ends} UTC, and the decoy can be rotated again "
                                  f"after that")
    assert (_state(db), _row(db)) == before
    assert C.Matcher(C.needles(ROW, 1, key)).scan(str(refused.value).encode()) is None

    # Once epoch 1 is past its grace the rotation is made, and the decoy is again looked for at four epochs.
    rotated = D.rotate(db, ROW, secret=SECRET, now=t + GRACE)
    db.commit()
    assert rotated.epochs[ROW] == D.Epochs(5, {2: t + 10, 3: t + 20, 4: t + GRACE})
    assert D.armed_epochs(ROW, rotated.epochs, now=t + GRACE) == (5, 4, 3, 2)
    assert _row(db) == (C.token(ROW, 5, key), 5)


def test_the_refusal_past_four_epochs_reaches_the_administrator_and_records_nothing(db):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    for _step in range(3):
        _rotate(db, ada, _request(_receipt(db, ada)))
    held, before = D.held_epochs(), (_state(db), _row(db))
    assert D.armed_epochs(ROW) == (4, 3, 2, 1)

    # Refused before the second factor is asked for, so none is spent on it.
    early = _refused(_rotate, db, ada, _request())
    assert early.status_code == 409 and early.detail.startswith("the decoy is already looked for at 4 epochs")
    refused = _refused(_rotate, db, ada, _request(_receipt(db, ada)))

    assert refused.status_code == 409
    assert refused.detail.startswith("the decoy is already looked for at 4 epochs") and "epoch 1" in refused.detail
    assert (_state(db), _row(db)) == before and D.held_epochs() is held
    assert db.query(AuditLog).filter(AuditLog.action == routes.ROTATED_ACTION).count() == 3
    page = routes.list_decoys(current_user=ada, db=db)
    assert page["max_armed"] == 4 and {d["id"]: d for d in page["decoys"]}[ROW]["armed_epochs"] == [4, 3, 2, 1]
    _no_value_in(refused.detail, page)


def _epochs_looked_for(scanner):
    """decoy id -> the epochs the scanner's matcher of that decoy looks for."""
    return {decoy_id: {needle.hit.epoch for needle in matcher._needles} for decoy_id, matcher in scanner._matchers}


def test_the_filter_looks_for_at_most_four_epochs_of_a_decoy_whatever_is_kept(db):
    D.plant_table(db, SECRET)
    t = time.time()
    for step in range(3):
        D.rotate(db, ROW, secret=SECRET, now=t + step)
        db.commit()
    D.hold(D.parse_epochs(_state(db)))
    rt.forget()
    assert _epochs_looked_for(rt.scanner()) == {"env-variable": {1}, ROW: {4, 3, 2, 1}, "storage-file": {1}}

    # A row changed by hand to keep nine epochs still armed: the filter looks for the newest four, no more.
    D.hold(D.parse_epochs({ROW: {"epoch": 10, "retired": {str(e): t for e in range(1, 10)}}}))
    rt.forget()
    looked_for = _epochs_looked_for(rt.scanner())
    assert looked_for[ROW] == {10, 9, 8, 7}
    assert all(len(epochs) <= D.MAX_ARMED for epochs in looked_for.values())
    assert D.armed_epochs(ROW) == (10, 9, 8, 7)
    assert len(D.decoy_matcher(ROW, secret=SECRET)) == 4 * len(C.needles(ROW, 1, C.decoy_key(SECRET)))


def test_only_the_row_can_be_rotated_and_a_refusal_comes_before_the_step_up(db):
    ada = _admin(db)
    for decoy_id in ("env-variable", "storage-file"):
        refused = _refused(_rotate, db, ada, _request(), decoy_id)
        assert refused.status_code == 400 and "put in place by the host" in refused.detail, decoy_id
    assert _refused(_rotate, db, ada, _request(), "no-such-decoy").status_code == 404
    assert _state(db) is None
    with pytest.raises(D.NotRotatable):
        D.rotate(db, "env-variable", secret=SECRET)


def test_a_rotation_without_a_key_or_a_table_is_refused_and_changes_nothing(db):
    ada = _admin(db)
    with pytest.raises(D.RotationRefused):
        D.rotate(db, ROW, secret="")
    db.execute(sa.text("DROP TABLE backup_credentials"))
    db.commit()
    refused = _refused(_rotate, db, ada, _request())       # before the second factor is asked for
    assert refused.status_code == 409 and "missing" in refused.detail
    assert _state(db) is None and D.held_epochs() == {}


# --------------------------------------------------------------------------- a restart, another process

def test_a_restart_leaves_a_rotated_row_at_its_epoch(db):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    _rotate(db, ada, _request(_receipt(db, ada)))
    rotated = _row(db)
    D.hold({})                                                           # a new process: nothing held yet

    loaded = D.load(db, secret=SECRET)

    assert loaded.status[ROW] == D.IN_PLACE and _row(db) == rotated
    assert loaded.armed == (("env-variable", 1), ("database-row", 2), ("storage-file", 1))
    assert D.armed_epochs(ROW) == (2, 1)                                 # the start held what it read


def test_a_start_that_cannot_read_the_epochs_leaves_the_row_alone(db, monkeypatch):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    _rotate(db, ada, _request(_receipt(db, ada)))
    rotated = _row(db)

    def unreadable(*args, **kwargs):
        raise sa.exc.OperationalError("SELECT", {}, Exception("gone"))
    monkeypatch.setattr(D, "read_epochs", unreadable)

    assert D.plant_table(db, SECRET) == D.NOT_PLANTED
    assert _row(db) == rotated


def test_another_process_looks_for_the_new_epoch_once_it_reads_the_epochs(db):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    new = C.token(ROW, 2, C.decoy_key(SECRET)).encode()
    first = rt.scanner()
    assert rt.scanner() is first

    _rotate(db, ada, _request(_receipt(db, ada)))
    D.hold({})                                                           # the other process: it holds what it read
    rt.forget()
    stale = rt.scanner()
    assert stale.find([new]) == {}

    assert D.refresh_epochs(db.info["factory"]) is True
    fresh = rt.scanner()
    assert fresh is not stale and fresh.find([new]) == {ROW: "raw"}
    assert rt.scanner() is fresh                                         # kept until the copy moves again


def test_a_reading_that_fails_keeps_the_copy_held(db):
    D.hold({ROW: D.Epochs(5, {4: time.time()})})
    held = D.held_epochs()

    def broken():
        raise RuntimeError("the database is gone")

    assert D.refresh_epochs(broken) is False
    assert D.held_epochs() is held and D.REFRESH_FAILURES["RuntimeError"] >= 1


def test_the_web_server_reads_the_epochs_on_a_thread_of_its_own(db):
    ada = _admin(db)
    D.plant_table(db, SECRET)
    _rotate(db, ada, _request(_receipt(db, ada)))
    D.hold({})
    read = threading.Event()
    factory = db.info["factory"]

    def counted():
        read.set()
        return factory()

    thread = D.start_refresh(counted, interval=0.05)
    assert D.start_refresh(counted) is thread                           # one thread a process
    try:
        assert read.wait(30)
        deadline = time.monotonic() + 30                                 # at once; on a loaded host within seconds
        while D.epoch_of(ROW) != 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert D.epoch_of(ROW) == 2
    finally:
        D.stop_refresh()
        thread.join(30)
    assert not thread.is_alive()


def test_the_web_servers_start_reads_the_epochs_and_its_end_stops_the_reading():
    tree = ast.parse(textwrap.dedent(inspect.getsource(api.lifespan)))
    lines = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            lines.setdefault(ast.unparse(node), []).append(node.lineno)
    # The lifespan's own yield, a statement of its body (a helper inside it has one of its own).
    (yielded,) = [node.lineno for node in tree.body[0].body
                  if isinstance(node, ast.Expr) and isinstance(node.value, ast.Yield)]
    (started,) = lines["tripwire_decoys.start_refresh()"]
    (stopped,) = lines["tripwire_decoys.stop_refresh()"]
    assert started < yielded < stopped


# --------------------------------------------------------------------------- what is kept, read as stored

@pytest.mark.parametrize("value, expected", [
    (None, {}),
    ([], {}),
    ({ROW: {"epoch": 3, "retired": {"1": 10.0, "2": 20}}}, {ROW: D.Epochs(3, {1: 10.0, 2: 20.0})}),
    ({ROW: {"epoch": 3, "retired": {"3": 1.0, "4": 1.0, "0": 1.0, "x": 1.0, "01": 1.0, "²": 1.0, "2": "soon",
                                    "1": True, "9" * 5000: 1.0}}}, {ROW: D.Epochs(3, {})}),
    ({ROW: {"epoch": 0}}, {}),
    ({ROW: {"epoch": True}}, {}),
    ({ROW: {"epoch": C.MAX_EPOCH + 1}}, {}),
    ({ROW: {"epoch": "2"}}, {ROW: D.Epochs(2, {})}),
    ({ROW: {"epoch": 2, "retired": [1]}}, {ROW: D.Epochs(2, {})}),
    ({"env-variable": {"epoch": 4}, "storage-file": {"epoch": 4}}, {}),  # put in place by the host: never moved
    ({ROW: {"epoch": 2, "retired": {"1": float("nan")}}}, {ROW: D.Epochs(2, {})}),
])
def test_what_is_kept_is_read_part_by_part_and_never_raises(value, expected):
    assert D.parse_epochs(value) == expected


def test_what_is_kept_reads_back_as_it_was_written():
    epochs = {ROW: D.Epochs(3, {1: 10.5, 2: 20.0})}
    assert D.parse_epochs(json.loads(json.dumps(D.stored(epochs)))) == epochs


# --------------------------------------------------------------------------- the routes, the record

def _route(method, path):
    (route,) = [r for p, r in served_routes(api.app.routes) if p == path and method in (getattr(r, "methods", None)
                                                                                          or ())]
    return route


def test_the_routes_are_administration_for_an_interactive_administrator_and_the_rotation_is_stepped_up():
    from app.api.user_management_api import require_interactive_admin
    for method, path in (("GET", "/detection/decoys"), ("POST", "/detection/decoys/{decoy_id}/rotate")):
        assert surfaces.ROUTES[f"{method} {path}"] == surfaces.ADMIN
        calls = [d.call for d in _route(method, path).dependant.dependencies]
        assert require_interactive_admin in calls, path
    assert DETECTION in fixed_step_up.GUARDED and routes._step_up.action == DETECTION
    body = inspect.getsource(routes.rotate_decoy)
    assert body.index("_step_up(db, current_user, request)") < body.index("decoys.rotate(db, decoy_id)")


def test_the_rotation_is_a_catalogued_security_action_with_classified_details():
    entry = audit_catalog.lookup(routes.ROTATED_ACTION)
    assert entry is not None and entry.category == "security" and entry.automatic is False
    assert audit_signal.category_of(routes.ROTATED_ACTION) == "security"
    for key in ("decoy_id", "epoch"):
        assert audit_privacy.kind_of(key) == audit_privacy.IDENTIFIER, key


# --------------------------------------------------------------------------- the page in the panel

SCRIPT = ROOT / "static" / "js" / "settings-decoys.js"


def test_the_records_page_draws_the_decoys_and_asks_before_a_rotation():
    script = SCRIPT.read_text(encoding="utf-8")
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert re.search(r'<script src="/static/js/settings-decoys\.js\?v=\w+" integrity="sha384-[A-Za-z0-9+/]+={0,2}"></script>', html)
    records = html[html.index('id="settings-tab-records"'):]
    records = records[:records.find('class="settings-tab-content"', len('id="settings-tab-records" class=""'))]
    assert 'id="decoys-card"' in records and 'id="decoys-list"' in records
    assert "apiRequest('/detection/decoys'" in script
    assert "/detection/decoys/${encodeURIComponent(d.id)}/rotate" in script
    assert "showConfirm(" in script and "method: 'POST'" in script
    assert "innerHTML" not in script
    # It shows what the page says, and a rotation only for a decoy the server says can be rotated.
    for field in ("d.epoch", "d.armed_epochs", "d.last_hit", "d.status", "page.modes", "page.filter",
                  "d.rotatable"):
        assert field in script, field
