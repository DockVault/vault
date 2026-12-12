"""An administrator's deletion of an account while a compliance case naming it is opened, on a real PostgreSQL in a
throwaway container (docker; app/api/api_server.py delete_user).

The deletion asks whether a case keeps the account (its auditor's, or an open case about the person) under the turn
of holds and deletions, which it takes shared before anything else and holds to its commit; a step that opens a case
or places a hold takes that turn exclusively before it writes. So no case naming the account commits between the
check and the delete:

  * a case opened just before, still being written when the deletion starts: the deletion waits for the turn, then
    reads the case and is refused (409), in the host's words, for an auditor and for a person the case names alike.
    Asked before the turn was granted, the check read nothing; the delete then met the auditor's key and answered
    500, or went through and left the open case naming an account that was gone;
  * a case opened while the deletion is under way, its check made: the opening waits for the turn until the deletion
    has committed, and then finds no account to name as its auditor. Without the turn the case committed in between,
    and the delete met the auditor's key (500);
  * a hold placed on a vault the person owns, alone (a hold-only case: not open, naming no custodian), still being
    written when the deletion starts: the deletion waits for the turn, then reads the hold and is refused (409),
    naming the case, rather than only for the vault the person owns.

And the other way round: a case asked for (app/core/cases.py request_case), a hold placed, confirmed or its release
undone (app/core/legal_holds.py place_hold_only, confirm, undo_release), after its checks found the people it names
and before it has the turn, while the deletion of one of them holds the turn. The step waits for the deletion to
commit, then reads those people again and is refused, with nothing written: a person named, as one that does not
exist (404); its auditor, as one whose right is not in force (403); a placer, as one who may not place a hold (403);
whoever confirms or undoes, as one who may not act (403). Without the reading again, the case was written naming the
person who was gone, or met the auditor's key, or the step's own (the confirmer, the audit row), as an error (a
500).

And a step that takes no turn (saying a hold is still needed, releasing it, closing its case): the administrator
who takes it is deleted just before it writes. Its rows naming them meet the users key, and the step is refused as
one by an administrator who is not able (403), with nothing written, where the key's refusal came out as an error.
When the step holds a row that names them (a revoke, the grant they proposed; extending a case, the case they
approved), the deletion and the step wait for each other and the database ends one: the step is then refused in
the same way, or the deletion is answered as busy (503), to try again, with nothing deleted.

Last, a vault deleted alone by its owner (a deletion that takes no turn) while a request for a case covering it
waits for the turn: the request reads what it covers again in its turn and is refused as for a vault that does not
exist (404), with nothing written. Without that reading the case was written naming a vault that was gone.

The deletions run as processes of their own, as web workers would (one, a statement held open in a thread of its
own); the steps run here.
tests/test_deleting_a_case_auditor.py, tests/test_cases.py and tests/test_legal_holds.py cover the rest offline.
"""
import itertools
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import case_numbers, host_accounts, legal_holds  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-casedelete-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
TURN_CLASS, TURN_KEY = legal_holds.HOLD_TURN
NOW = datetime(2026, 12, 8, 9, 0)
_REQUEST = SimpleNamespace(headers={}, client=None)
# The numbers of the cases written here by hand: one each, never repeated in a run (the module's database is shared by
# all its tests), and from 9001 up, clear of the numbers a hold placed here is given (from 0001, in order).
_HAND_NUMBERS = itertools.count(9001)


def _case_number():
    """A case number, in the format approvals give, that no other case of this run has."""
    return case_numbers.format_number(NOW.year, next(_HAND_NUMBERS))


def test_the_case_numbers_written_here_never_repeat_and_stay_clear_of_the_ones_holds_are_given():
    """No database needed. Far more numbers than a run writes, each in the format approvals give (the column is
    unique, String(20)), none twice, none from the range a hold placed here is given."""
    drawn = [_case_number() for _ in range(300)]
    assert len(set(drawn)) == len(drawn)
    for number in drawn:
        prefix, year, serial = number.split("-")
        assert (prefix, year) == (case_numbers.PREFIX, str(NOW.year)) and len(number) <= 20, number
        assert serial.isdigit() and len(serial) >= 4 and int(serial) > 9000, number


@pytest.fixture(scope="module")
def pg_url():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=casedeletedb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/casedeletedb"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(url)
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(engine)
        m.KeptBase.metadata.create_all(engine)      # the kept rows an undo of a release sets the purge time of
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _person(c, name, role="USER"):
    uid = uuid.uuid4()
    c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                   "sftp_enabled, sftp_password_auth, created_at, updated_at) VALUES (:id, :name, 'x', :role, true, "
                   "false, 0, true, true, now() AT TIME ZONE 'utc', now() AT TIME ZONE 'utc')"),
              {"id": uid, "name": name, "role": role})
    return uid


def _people(url):
    """An administrator who deletes, the person deleted, and an administrator who audits; their ids."""
    tag = secrets.token_hex(3)
    engine = create_engine(url)
    with engine.begin() as c:
        ids = {"root": _person(c, "root-" + tag, "ADMIN"), "cy": _person(c, "cy-" + tag),
               "bea": _person(c, "bea-" + tag, "ADMIN")}
    engine.dispose()
    ids["cy_name"] = "cy-" + tag
    return ids


# The administrator's deletion of an account, through the real route. Given a file, it is held just after its checks
# (as it starts to mark the rotations the account's keys owe: under the turn, before any row is locked) until that
# file exists, and writes the file named with ".held" added when it is held. Given options, its connection is opened
# with them (a setting of its own, "-c deadlock_timeout=3s").
_DELETE = textwrap.dedent('''
    import asyncio, json, os, sys, time, uuid
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    set_bare_api_env()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.api import api_server as api
    from app.api import ecc_router
    from app.core.models import User
    target, root, go, options = uuid.UUID(sys.argv[1]), uuid.UUID(sys.argv[2]), sys.argv[3], sys.argv[4]
    api.get_client_ip = lambda request: "192.0.2.9"
    if go != "-":
        real = ecc_router.record_rotations_owed_by
        def held(db, user_id):
            open(go + ".held", "w").close()
            deadline = time.monotonic() + 120
            while not os.path.exists(go) and time.monotonic() < deadline:
                time.sleep(0.05)
            return real(db, user_id)
        ecc_router.record_rotations_owed_by = held
    f = api.delete_user
    while hasattr(f, "__wrapped__"):
        f = f.__wrapped__
    engine = create_engine({url!r}, connect_args={{"options": options}} if options != "-" else {{}})
    db = sessionmaker(bind=engine)()
    try:
        asyncio.run(f(user_id=target, current_user=db.get(User, root), db=db, request=None))
        print(json.dumps({{"status": 200}}))
    except api.HTTPException as refused:
        print(json.dumps({{"status": refused.status_code, "detail": refused.detail}}))
    except Exception as failed:  # noqa: BLE001 -- the answer says what failed (the database's refusal, say)
        print(json.dumps({{"status": "failed", "failed": type(failed).__name__, "text": str(failed)[:400]}}))
''')


def _delete(url, tmp_path, target, root, go="-", options="-"):
    storage = tmp_path / "storage"
    storage.mkdir(exist_ok=True)
    code = _DELETE.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage))
    return subprocess.Popen([sys.executable, "-c", code, str(target), str(root), go, options], cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                            env={**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"})


def _answer(proc):
    out, err = proc.communicate(timeout=240)
    assert proc.returncode == 0, err[-3000:]
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert lines, err[-3000:]
    return json.loads(lines[-1])


def _turn_waited_for(url, proc=None, timeout=120) -> bool:
    """True once somebody waits for the turn of holds and deletions; False when ``proc`` ended first."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with engine.begin() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c "
                                  "AND objid = :k AND NOT granted"), {"c": TURN_CLASS, "k": TURN_KEY}).scalar():
                    return True
            if proc is not None and proc.poll() is not None:
                return False
            time.sleep(0.05)
        raise AssertionError("nobody waited for the turn")
    finally:
        engine.dispose()


def _open_a_case(db, ids, how):
    """A case written as opening one writes it, after the turn of holds and deletions taken exclusively: ``how``
    "auditor", with the deleted person as its auditor, or "named", naming them (bea audits it). Not committed."""
    legal_holds.take_turn(db, shared=False)
    auditor = ids["cy"] if how == "auditor" else ids["bea"]
    case = m.ComplianceCase(id=uuid.uuid4(), number=_case_number(), status="active",
                            purpose="litigation_hold", legal_basis="legal_obligation", justification_enc="sealed",
                            owner_note_enc="sealed", auditor_id=auditor, auditor_username="whoever",
                            requested_at=NOW, created_at=NOW, updated_at=NOW)
    db.add(case)
    db.flush()
    if how == "named":
        db.add(m.ComplianceCasePerson(case_id=case.id, user_id=ids["cy"], why="named"))
        db.flush()
    return case


def _account_and_cases(url, ids):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            there = c.execute(text("SELECT count(*) FROM users WHERE id = :i"), {"i": ids["cy"]}).scalar()
            naming = c.execute(text(
                "SELECT count(*) FROM compliance_cases cc WHERE cc.auditor_id = :i OR EXISTS (SELECT 1 FROM "
                "compliance_case_people p WHERE p.case_id = cc.id AND p.user_id = :i)"), {"i": ids["cy"]}).scalar()
        return there, naming
    finally:
        engine.dispose()


@pytest.mark.docker
@pytest.mark.parametrize("how", ["auditor", "named"])
def test_a_case_opened_as_the_deletion_starts_is_read_once_the_turn_is_granted(pg_url, tmp_path, how):
    """Mutations: the case check moved before the turn is taken (custodian_keeping): the deletion read nothing, then
    answered 500 for the auditor (the key) and deleted the account the case names; the turn taken out of
    custodian_keeping: the deletion never waited, with the same answers. Each caught."""
    ids = _people(pg_url)
    engine = create_engine(pg_url)
    db = sessionmaker(bind=engine)()
    try:
        number = _open_a_case(db, ids, how).number
        deleting = _delete(pg_url, tmp_path, ids["cy"], ids["root"])
        waited = _turn_waited_for(pg_url, deleting)
        db.commit()
    finally:
        db.close()
        engine.dispose()
    answer = _answer(deleting)
    assert waited, "the deletion did not wait for the turn of holds and deletions"
    sentence = host_accounts.AN_AUDITOR if how == "auditor" else host_accounts.IN_A_CASE
    expected = sentence.format(name=ids["cy_name"], case=f"compliance case {number}", status="active")
    assert answer == {"status": 409, "detail": expected}, answer
    assert _account_and_cases(pg_url, ids) == (1, 1), "the account and the case naming it both stay"


@pytest.mark.docker
def test_a_case_opened_while_the_deletion_is_under_way_waits_until_it_has_committed(pg_url, tmp_path):
    """Mutation: the turn taken out of custodian_keeping: the case committed while the deletion was held, and the
    delete met the auditor's key (500), caught."""
    ids = _people(pg_url)
    go = tmp_path / ("go-" + secrets.token_hex(3))
    deleting = _delete(pg_url, tmp_path, ids["cy"], ids["root"], go=str(go))
    deadline = time.monotonic() + 120
    while not Path(str(go) + ".held").exists() and deleting.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert Path(str(go) + ".held").exists(), "the deletion was never held after its checks: " + str(_answer(deleting))
    engine = create_engine(pg_url)
    opened = {}

    def opening():
        db = sessionmaker(bind=engine)()
        try:
            _open_a_case(db, ids, "auditor")
            db.commit()
            opened["outcome"] = "committed"
        except Exception as failed:  # noqa: BLE001 -- the account it names is gone
            opened["outcome"] = type(failed).__name__
            db.rollback()
        finally:
            db.close()
    thread = threading.Thread(target=opening, daemon=True)
    thread.start()
    try:
        waited = _turn_waited_for(pg_url, timeout=20) if thread.is_alive() else False
    except AssertionError:
        waited = False
    committed_meanwhile = opened.get("outcome") == "committed"
    go.write_text("go", encoding="utf-8")
    answer = _answer(deleting)
    thread.join(60)
    engine.dispose()
    assert not committed_meanwhile and waited, "the case was opened while the deletion held the turn"
    assert answer == {"status": 200}, answer
    assert opened.get("outcome") == "IntegrityError", opened
    assert _account_and_cases(pg_url, ids) == (0, 0)


# --------------------------------------------------------------------------- a step that waits for the deletion

TEXT = dict(purpose="litigation_hold", legal_basis="legal_obligation",
            justification="Preserve the records named in the claim served on 2026-10-30.",
            owner_note="Files deleted from your vaults are kept for a legal matter.")


@pytest.fixture
def quiet(monkeypatch):
    """The steps run here as the routes run them, with the settings at their defaults, nothing told after a commit,
    every SFTP server of this version, and an auditor's right in force (its standing is not what these tests are
    about: read before the turn, it was in force)."""
    from types import SimpleNamespace
    from app.core import after_commit, auditor_rights, cases, sftp_versions
    from app.core import compliance_settings as cs
    from app.core import owner_notices as on
    values = {key: cs.current(key) for key in cs.KEYS}
    monkeypatch.setattr(cs, "current", lambda key: values[key])
    after_commit.handler(cases._NOTICES, lambda notices: None)
    after_commit.handler(on._NUDGES, lambda items: None)
    monkeypatch.setattr(legal_holds, "deliver", lambda notices: None)
    monkeypatch.setattr(auditor_rights, "deliver", lambda notices: None)
    monkeypatch.setattr(sftp_versions, "sftp_same_version",
                        lambda db_, **_k: sftp_versions.VersionCheck(True, sftp_versions.SAME, ("0.34.0",)))
    monkeypatch.setattr(auditor_rights, "auditor_live",
                        lambda db_, user, now=None: auditor_rights.Standing(True, None, SimpleNamespace(id=None)))
    yield
    after_commit.handler(cases._NOTICES, cases._deliver)
    after_commit.handler(on._NUDGES, on._nudge)


def _step_people(url):
    """_people's three, with uma (who asks for cases), ann (an administrator) and olga, who owns a vault."""
    ids = _people(url)
    tag = secrets.token_hex(3)
    engine = create_engine(url)
    with engine.begin() as c:
        ids.update(uma=_person(c, "uma-" + tag), ann=_person(c, "ann-" + tag, "ADMIN"), olga=_person(c, "olga-" + tag))
    engine.dispose()
    db = sessionmaker(bind=create_engine(url))()
    try:
        vault = m.Vault(id=uuid.uuid4(), name="Payroll", owner_id=ids["olga"], type="standard", file_count=0,
                        total_size_bytes=0)
        db.add(vault)
        db.commit()
        ids["vault"] = vault.id
    finally:
        db.get_bind().dispose()
        db.close()
    return ids


def _deleted_while_the_step_waits(monkeypatch, url, tmp_path, target, root):
    """The first time a step asks for the turn exclusively, an administrator's deletion of ``target`` (the real route,
    in a process of its own) is started and held after its checks, holding the turn; the step then asks for the turn
    and waits, and the deletion is let go once it does. Returns what happened: ``held``, ``waited``, ``deleting``."""
    real = legal_holds.take_turn
    state = {}

    def turn(db_, *, shared):
        if not shared and "deleting" not in state:
            go = tmp_path / ("go-" + secrets.token_hex(3))
            state["deleting"] = deleting = _delete(url, tmp_path, target, root, go=str(go))
            deadline = time.monotonic() + 120
            while not Path(str(go) + ".held").exists() and deleting.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            state["held"] = Path(str(go) + ".held").exists()

            def let_go():
                try:
                    state["waited"] = _turn_waited_for(url, deleting, timeout=60)
                except AssertionError:
                    state["waited"] = False
                finally:
                    go.write_text("go", encoding="utf-8")
            state["thread"] = threading.Thread(target=let_go, daemon=True)
            state["thread"].start()
        return real(db_, shared=shared)
    monkeypatch.setattr(legal_holds, "take_turn", turn)
    return state


def _take(url, step):
    """``step(db)`` in a session of its own, committed: "made", the refusal's (reason, code), or what failed."""
    from app.core import cases
    engine = create_engine(url)
    db = sessionmaker(bind=engine)()
    try:
        step(db)
        db.commit()
        return "made"
    except (cases.CaseRefused, legal_holds.HoldRefused) as refused:
        db.rollback()
        return refused.reason, refused.code
    except Exception as failed:  # noqa: BLE001 -- the answer says what failed (the database's key, say)
        db.rollback()
        return type(failed).__name__
    finally:
        db.close()
        engine.dispose()


def _cases_naming(url, person) -> int:
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return c.execute(text(
                "SELECT count(*) FROM compliance_cases cc WHERE cc.auditor_id = :i OR EXISTS (SELECT 1 FROM "
                "compliance_case_people p WHERE p.case_id = cc.id AND p.user_id = :i)"), {"i": person}).scalar()
    finally:
        engine.dispose()


def _waited_for_and_deleted(state):
    state["thread"].join(90)
    answer = _answer(state["deleting"])
    assert state["held"], "the deletion was never held after its checks: " + str(answer)
    assert state["waited"], "the step did not wait for the deletion's turn"
    assert answer == {"status": 200}, answer


@pytest.mark.docker
@pytest.mark.parametrize("gone,expected", [
    ("cy", ("no_such_person", 404)),
    ("uma", ("auditor_not_live", 403)),
], ids=["named", "auditor"])
def test_a_case_asked_for_while_a_person_it_names_is_deleted_is_refused_once_it_has_its_turn(
        pg_url, tmp_path, monkeypatch, quiet, gone, expected):
    """uma asks for a case on olga's vault naming cy; cy's account (or uma's own) is deleted after the request's
    checks found it, and the request waits for the deletion's turn. Mutation: the reading again in the turn taken out
    of request_case: the case was made naming cy, who was gone; for uma the database's key refused it
    (IntegrityError, a 500). Each caught."""
    from app.core import cases
    ids = _step_people(pg_url)
    state = _deleted_while_the_step_waits(monkeypatch, pg_url, tmp_path, ids[gone], ids["root"])
    outcome = _take(pg_url, lambda db: cases.request_case(
        db, db.get(m.User, ids["uma"]), scope=[{"kind": "vault", "target_id": ids["vault"]}],
        named_user_ids=[ids["cy"]], **TEXT))
    _waited_for_and_deleted(state)
    assert outcome == expected, outcome
    assert _cases_naming(pg_url, ids[gone]) == 0 and _cases_naming(pg_url, ids["olga"]) == 0


@pytest.mark.docker
def test_a_hold_placed_while_its_placer_is_deleted_is_refused_once_it_has_its_turn(pg_url, tmp_path, monkeypatch,
                                                                                    quiet):
    """ann, an administrator, places a hold on olga's vault; root deletes ann's account after the placing's checks
    found it, and the placing waits for the deletion's turn. Mutation: the reading again in the turn taken out of
    place_hold_only: the database's key refused the case naming ann as its auditor (IntegrityError, a 500), caught."""
    ids = _step_people(pg_url)
    state = _deleted_while_the_step_waits(monkeypatch, pg_url, tmp_path, ids["ann"], ids["root"])
    outcome = _take(pg_url, lambda db: legal_holds.place_hold_only(db, db.get(m.User, ids["ann"]), [ids["vault"]],
                                                                   **TEXT))
    _waited_for_and_deleted(state)
    assert outcome == ("not_allowed", 403), outcome
    assert _cases_naming(pg_url, ids["ann"]) == 0 and _cases_naming(pg_url, ids["olga"]) == 0


@pytest.mark.docker
def test_a_step_that_waits_for_the_deletion_of_someone_it_does_not_name_is_made(pg_url, tmp_path, monkeypatch, quiet):
    """The control, on the same path: bea's account is deleted while uma's request waits for the turn; the request
    names cy, so it is made, and names cy and olga."""
    from app.core import cases
    ids = _step_people(pg_url)
    state = _deleted_while_the_step_waits(monkeypatch, pg_url, tmp_path, ids["bea"], ids["root"])
    outcome = _take(pg_url, lambda db: cases.request_case(
        db, db.get(m.User, ids["uma"]), scope=[{"kind": "vault", "target_id": ids["vault"]}],
        named_user_ids=[ids["cy"]], **TEXT))
    _waited_for_and_deleted(state)
    assert outcome == "made", outcome
    assert _cases_naming(pg_url, ids["cy"]) == 1 and _cases_naming(pg_url, ids["olga"]) == 1


@pytest.mark.docker
def test_a_hold_placed_on_the_persons_only_vault_as_the_deletion_starts_refuses_it_once_the_turn_is_granted(
        pg_url, tmp_path, quiet):
    """ann places a hold on olga's only vault alone (legal_holds.place_hold_only: a hold-only case, not open, naming
    no custodian), and root's deletion of olga starts while the placing holds the turn of holds and deletions. The
    deletion waits for the turn, then reads the hold and is refused, naming the case, as an open case's refusal is,
    recorded under it; the account, the vault and the case stay. Mutations: the hold asked before the turn is taken
    (it read nothing, and the deletion answered only that olga owns a vault), or not asked at all: caught."""
    ids = _step_people(pg_url)
    engine = create_engine(pg_url)
    db = sessionmaker(bind=engine)()
    try:
        name = db.get(m.User, ids["olga"]).username
        case = legal_holds.place_hold_only(db, db.get(m.User, ids["ann"]), [ids["vault"]], **TEXT)
        case_id, number = case.id, case.number
        deleting = _delete(pg_url, tmp_path, ids["olga"], ids["root"])
        waited = _turn_waited_for(pg_url, deleting)
        db.commit()
    finally:
        db.close()
        engine.dispose()
    answer = _answer(deleting)
    assert waited, "the deletion did not wait for the turn of holds and deletions"
    assert answer == {"status": 409, "detail": f"A vault {name} owns is under a legal hold until case {number} ends: "
                                               "neither the vault nor the account can be deleted while it is."}, answer
    engine = create_engine(pg_url)
    try:
        with engine.begin() as c:
            there = c.execute(text("SELECT (SELECT count(*) FROM users WHERE id = :o), (SELECT count(*) FROM vaults "
                                   "WHERE id = :v), (SELECT status FROM compliance_cases WHERE id = :c)"),
                              {"o": ids["olga"], "v": ids["vault"], "c": case_id}).one()
            recorded = c.execute(text("SELECT details ->> 'kind', details ->> 'vault_id', details ->> "
                                      "'target_user_id' FROM audit_logs WHERE action = 'hold_blocked_delete' AND "
                                      "case_id = :c"), {"c": case_id}).all()
    finally:
        engine.dispose()
    assert tuple(there) == (1, 1, "hold_only"), there
    assert [tuple(r) for r in recorded] == [("account", str(ids["vault"]), str(ids["olga"]))], recorded


def _a_vault(url, owner):
    """Another vault of ``owner``'s; its id."""
    db = sessionmaker(bind=create_engine(url))()
    try:
        vault = m.Vault(id=uuid.uuid4(), name="Contracts", owner_id=owner, type="standard", file_count=0,
                        total_size_bytes=0)
        db.add(vault)
        db.commit()
        return vault.id
    finally:
        db.get_bind().dispose()
        db.close()


def _asked_by(url, auditor) -> tuple:
    """(the vaults of the cases ``auditor`` asked for, sorted, and how many audit rows name ``auditor``)."""
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            vaults = c.execute(text("SELECT v.vault_id FROM compliance_case_vaults v JOIN compliance_cases cc ON "
                                    "cc.id = v.case_id WHERE cc.auditor_id = :a ORDER BY v.vault_id"),
                               {"a": auditor}).scalars().all()
            vaults = [str(v) for v in vaults]
            rows = c.execute(text("SELECT count(*) FROM audit_logs WHERE user_id = :a"), {"a": auditor}).scalar()
        return vaults, rows
    finally:
        engine.dispose()


@pytest.mark.docker
@pytest.mark.parametrize("which,expected", [("asked", ("no_such_vault", 404)), ("other", "made")],
                         ids=["the-vault-asked-for", "another-vault"])
def test_a_case_asked_for_while_its_vault_is_deleted_alone_is_refused_once_it_has_its_turn(pg_url, quiet, which,
                                                                                         expected):
    """A deletion step holds the turn of holds and deletions (shared, as an erase or an account's deletion holds it)
    while uma asks for a case on olga's vault; once the request's checks found the vault and it waits for the turn,
    olga deletes the vault (the service's deletion, which takes no turn and commits), then the turn is let go. The
    request reads the vault again in its turn and is refused as for one that does not exist, with nothing written.
    The control: olga deletes another of her vaults, and the case is made naming exactly the one asked for.

    Mutation: the reading again of what the case covers taken out of request_case: the case was made naming the
    vault that was gone, caught."""
    from app.core import cases
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    ids = _step_people(pg_url)
    ids["other"] = _a_vault(pg_url, ids["olga"])
    engine = create_engine(pg_url)
    holder = engine.connect()
    held = holder.begin()
    holder.execute(text("SELECT pg_advisory_xact_lock_shared(:c, :k)"), {"c": TURN_CLASS, "k": TURN_KEY})
    outcome = {}

    def asking():
        outcome["is"] = _take(pg_url, lambda db: cases.request_case(
            db, db.get(m.User, ids["uma"]), scope=[{"kind": "vault", "target_id": ids["vault"]}], **TEXT))
    thread = threading.Thread(target=asking, daemon=True)
    try:
        thread.start()
        waited = _turn_waited_for(pg_url, timeout=60)
        db = sessionmaker(bind=engine)()
        try:
            VaultService(db, PermissionService(db)).delete_vault_rows(
                ids["vault"] if which == "asked" else ids["other"], db.get(m.User, ids["olga"]))
        finally:
            db.close()
    finally:
        held.commit()                   # the turn let go
        holder.close()
    thread.join(90)
    engine.dispose()
    assert waited and not thread.is_alive(), "the request did not wait for the turn"
    assert outcome.get("is") == expected, outcome
    assert _asked_by(pg_url, ids["uma"]) == (([str(ids["vault"])], 1) if expected == "made" else ([], 0))


def _a_hold(url, ids, *, released: bool):
    """A hold-only case ann placed on olga's vault at NOW, as the placing writes it: unconfirmed, or with
    ``released`` confirmed by root and released a day later, its purge ten days after that. Its id."""
    db = sessionmaker(bind=create_engine(url))()
    try:
        case = m.ComplianceCase(id=uuid.uuid4(), number=_case_number(), status="hold_only",
                                purpose="litigation_hold", legal_basis="legal_obligation", justification_enc="sealed",
                                owner_note_enc="sealed", auditor_id=ids["ann"], auditor_username="ann",
                                requested_at=NOW, hold_requested=True, access_days=0, created_at=NOW, updated_at=NOW)
        db.add(case)
        db.flush()
        db.add(m.ComplianceCaseVault(case_id=case.id, vault_id=ids["vault"], vault_type_at_approval="standard",
                                     owner_id_at_approval=ids["olga"], notice_written_at=NOW))
        hold = m.LegalHoldVault(case_id=case.id, vault_id=ids["vault"], placed_by=ids["ann"], placed_by_username="ann",
                                placed_at=NOW, confirm_by_deadline=NOW + timedelta(days=5))
        if released:
            hold.confirmed_at, hold.confirmed_by, hold.confirmed_by_username = NOW, ids["root"], "root"
            hold.released_at, hold.released_by_username = NOW + timedelta(days=1), "ann"
            hold.purge_after = NOW + timedelta(days=11)
        db.add(hold)
        db.commit()
        return case.id
    finally:
        db.get_bind().dispose()
        db.close()


def _hold_as_it_is(url, case_id):
    """(confirmed_by, released_at is set) of the case's hold, and the (action, user) of each audit row of a hold step
    under the case."""
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            confirmed_by, released = c.execute(text(
                "SELECT confirmed_by, released_at IS NOT NULL FROM legal_hold_vaults WHERE case_id = :c"),
                {"c": case_id}).one()
            rows = c.execute(text("SELECT action, user_id FROM audit_logs WHERE case_id = :c AND action LIKE 'hold%' "
                                  "ORDER BY action"), {"c": case_id}).all()
        return confirmed_by, released, [tuple(r) for r in rows]
    finally:
        engine.dispose()


def _hold_step(how):
    """The step that names the administrator who takes it: confirming the case's hold, or undoing its release."""
    if how == "confirm":
        return lambda db, case_id, by: legal_holds.confirm(db, db.get(m.ComplianceCase, case_id),
                                                            by=db.get(m.User, by), now=NOW + timedelta(hours=1))
    return lambda db, case_id, by: legal_holds.undo_release(db, db.get(m.ComplianceCase, case_id),
                                                             by=db.get(m.User, by), now=NOW + timedelta(days=2))


@pytest.mark.docker
@pytest.mark.parametrize("how", ["confirm", "undo"])
def test_a_hold_step_whose_administrator_is_deleted_is_refused_once_it_has_its_turn(pg_url, tmp_path, monkeypatch,
                                                                                     quiet, how):
    """bea, an administrator, confirms ann's hold (or undoes its release); root deletes bea's account after the
    step's checks found it, and the step waits for the deletion's turn. Mutation: the reading again in the turn taken
    out of confirm (undo_release): the database's key refused the confirmation naming bea (the audit row naming her)
    as an error (IntegrityError, a 500), caught."""
    monkeypatch.setattr(legal_holds, "utcnow", lambda: NOW + timedelta(days=2))
    ids = _step_people(pg_url)
    case_id = _a_hold(pg_url, ids, released=how == "undo")
    state = _deleted_while_the_step_waits(monkeypatch, pg_url, tmp_path, ids["bea"], ids["root"])
    outcome = _take(pg_url, lambda db: _hold_step(how)(db, case_id, ids["bea"]))
    _waited_for_and_deleted(state)
    assert outcome == ("not_able", 403), outcome
    assert _hold_as_it_is(pg_url, case_id) == (ids["root"] if how == "undo" else None, how == "undo", [])


@pytest.mark.docker
@pytest.mark.parametrize("how", ["confirm", "undo"])
def test_a_hold_step_that_waits_for_the_deletion_of_someone_else_is_made(pg_url, tmp_path, monkeypatch, quiet, how):
    """The control, on the same path: cy's account is deleted while bea's step waits for the turn; bea confirms the
    hold (or undoes its release)."""
    monkeypatch.setattr(legal_holds, "utcnow", lambda: NOW + timedelta(days=2))
    ids = _step_people(pg_url)
    case_id = _a_hold(pg_url, ids, released=how == "undo")
    state = _deleted_while_the_step_waits(monkeypatch, pg_url, tmp_path, ids["cy"], ids["root"])
    outcome = _take(pg_url, lambda db: _hold_step(how)(db, case_id, ids["bea"]))
    _waited_for_and_deleted(state)
    assert outcome == "made", outcome
    action = "hold_confirmed" if how == "confirm" else "hold_release_undone"
    assert _hold_as_it_is(pg_url, case_id) == (ids["bea"] if how == "confirm" else ids["root"], False,
                                               [(action, ids["bea"])])


# --------------------------------------------------------------------------- a step that takes no turn

def _deleted_as_the_step_writes(url, tmp_path, engine, target, root):
    """Just before the step's first statement that writes (its checks made, nothing of it written), an
    administrator's deletion of ``target`` (the real route, in a process of its own) runs to its end. Returns a record
    whose ``answer`` is the deletion's."""
    state = {}

    def first_write(_conn, _cursor, statement, _parameters, _context, _executemany):
        if "answer" not in state and statement.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")):
            state["answer"] = _answer(_delete(url, tmp_path, target, root))
    event.listen(engine, "before_cursor_execute", first_write)
    state["stop"] = lambda: event.remove(engine, "before_cursor_execute", first_write)
    return state


def _a_proposal(url, ids):
    """ann's proposal of the auditor right for uma, as proposing writes it; its id."""
    from app.core import auditor_rights
    db = sessionmaker(bind=create_engine(url))()
    try:
        grant = auditor_rights.propose(db, db.get(m.User, ids["uma"]), proposer=db.get(m.User, ids["ann"]))
        db.commit()
        return grant.id
    finally:
        db.get_bind().dispose()
        db.close()


def _no_turn_step(how, target, by, db):
    from app.api import compliance_router as cr
    reason = cr.Reason(reason="The claim was withdrawn.")
    if how == "still_needed":
        return cr.review_hold(target, current_user=by, db=db)
    if how == "release":
        return cr.release_hold(target, reason, _REQUEST, current_user=by, db=db)
    return cr.reject_auditor_grant(target, reason, _REQUEST, current_user=by, db=db)


def _as_it_is(url, how, target):
    """What the step changes: for a hold step, _hold_as_it_is and the case's status; for turning a proposal down,
    the grant's status and the (action, user) of the audit rows about its holder since the proposal."""
    if how != "reject":
        engine = create_engine(url)
        try:
            with engine.begin() as c:
                status = c.execute(text("SELECT status FROM compliance_cases WHERE id = :c"), {"c": target}).scalar()
        finally:
            engine.dispose()
        return _hold_as_it_is(url, target) + (status,)
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            status, holder = c.execute(text("SELECT status, user_id FROM auditor_grants WHERE id = :g"),
                                       {"g": target}).one()
            rows = c.execute(text("SELECT action, user_id FROM audit_logs WHERE resource_id = :u AND action <> "
                                  "'auditor_grant_proposed' ORDER BY action"), {"u": str(holder)}).all()
        return status, [tuple(r) for r in rows]
    finally:
        engine.dispose()


@pytest.mark.docker
@pytest.mark.parametrize("gone", ["bea", "cy"], ids=["the_caller", "someone_else"])
@pytest.mark.parametrize("how", ["still_needed", "release", "reject"])
def test_a_step_that_takes_no_turn_whose_caller_is_deleted_as_it_writes_is_refused(pg_url, tmp_path, monkeypatch,
                                                                                     quiet, how, gone):
    """bea, an administrator, says ann's hold is still needed (or releases it, or turns down ann's proposal of the
    auditor right for uma): steps that take no turn of holds and deletions. Just before the step writes, root
    deletes bea's account; the step's rows naming bea then meet the users key, and the step is refused as one by an
    administrator who is not able (403), with nothing written. Before, the key's refusal came out as an error (a
    500). Mutation: the catch taken out of the compliance routes' _caller_kept: caught. The control: cy's account
    deleted at that moment instead; the step is made."""
    from fastapi import HTTPException
    from app.api import compliance_router as cr
    monkeypatch.setattr(legal_holds, "utcnow", lambda: NOW + timedelta(days=2))
    monkeypatch.setattr(cr, "STEP_UP_HOLD_DECIDE", lambda db_, user, request: None)
    monkeypatch.setattr(cr, "STEP_UP_GRANT_APPROVE", lambda db_, user, request: None)
    ids = _step_people(pg_url)
    target = _a_proposal(pg_url, ids) if how == "reject" else _a_hold(pg_url, ids, released=False)
    before = _as_it_is(pg_url, how, target)
    engine = create_engine(pg_url)
    db = sessionmaker(bind=engine)()
    state = _deleted_as_the_step_writes(pg_url, tmp_path, engine, ids[gone], ids["root"])
    try:
        try:
            _no_turn_step(how, target, db.get(m.User, ids["bea"]), db)
            outcome = "made"
        except HTTPException as refused:
            outcome = (refused.status_code, refused.detail)
    finally:
        state["stop"]()
        db.close()
        engine.dispose()
    assert state.get("answer") == {"status": 200}, state
    if gone == "bea":
        assert outcome == (403, {"reason": "not_able", "text": legal_holds.text("not_able")}), outcome
        assert _as_it_is(pg_url, how, target) == before
        return
    assert outcome == "made", outcome
    made = {"still_needed": (None, False, [("hold_reviewed", ids["bea"])], "hold_only"),
            "release": (None, True, [("hold_released", ids["bea"])], "closed"),
            "reject": ("rejected", [("auditor_grant_rejected", ids["bea"])])}
    assert _as_it_is(pg_url, how, target) == made[how]


# --------------------------------------------------------------------------- a step that holds a row naming its caller

def _a_row_naming_bea(url, ids, how):
    """The row the step locks, which names bea: for "revoke", uma's auditor right in force, which bea proposed; for
    "extend", an active case ann audits on olga's vault, which bea approved. Its id, and the case's version."""
    proposer, holder = ("bea", "uma") if how == "revoke" else ("root", "ann")
    db = sessionmaker(bind=create_engine(url))()
    try:
        grant = m.AuditorGrant(id=uuid.uuid4(), user_id=ids[holder], username_at_grant=holder, status="active",
                               proposed_by=ids[proposer], proposed_by_username=proposer,
                               proposed_at=NOW - timedelta(days=9), approved_by=ids["cy"], approved_by_username="cy",
                               approved_at=NOW - timedelta(days=8), expires_at=NOW + timedelta(days=300),
                               credential_changers=[])
        db.add(grant)
        db.flush()
        if how == "revoke":
            db.commit()
            return grant.id, None
        case = m.ComplianceCase(id=uuid.uuid4(), number=_case_number(), status="active",
                                purpose="litigation_hold", legal_basis="legal_obligation", justification_enc="sealed",
                                owner_note_enc="sealed", auditor_id=ids["ann"], auditor_username="ann",
                                grant_id=grant.id, requested_at=NOW - timedelta(days=2), hold_requested=False,
                                access_days=5, approved_by=ids["bea"], approved_by_username="bea",
                                approved_at=NOW - timedelta(days=1),
                                access_starts_at=NOW - timedelta(days=1), access_ends_at=NOW + timedelta(days=4),
                                total_access_days=5, version=1, created_at=NOW, updated_at=NOW)
        db.add(case)
        db.flush()
        db.add(m.ComplianceCaseVault(case_id=case.id, vault_id=ids["vault"], vault_type_at_approval="standard",
                                     owner_id_at_approval=ids["olga"], notice_written_at=NOW))
        db.commit()
        return case.id, case.version
    finally:
        db.get_bind().dispose()
        db.close()


def _holding_step(monkeypatch, how, ids, row, version):
    """The step bea takes, which locks ``row`` first: revoking uma's right, or extending the case by a day. The
    case's checks are not what these tests are about. The case's clock reads NOW, the date its rows are written
    at: its access, which ends four days after NOW, is open whatever day the test runs."""
    from app.api import compliance_router as cr
    from app.core import cases
    monkeypatch.setattr(cr, "STEP_UP_CASE_APPROVE", lambda db_, user, request: None)
    monkeypatch.setattr(cr, "_case_check", lambda *a, **k: None)
    monkeypatch.setattr(cases, "auditor_standing", lambda *a, **k: (True, None))
    monkeypatch.setattr(cases, "utcnow", lambda: NOW)
    if how == "revoke":
        return lambda db, by: cr.revoke_auditor_right(ids["uma"], None, current_user=by, db=db)
    return lambda db, by: cr.extend_case(row, cr.Extension(days=1), _REQUEST, if_match=f'"{version}"',
                                         current_user=by, db=db)


def _the_row(url, how, row):
    """What the step changes: the grant's status and who revoked it, or the case's version and access end; and the
    actions of the audit rows about it."""
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            if how == "revoke":
                state = tuple(c.execute(text("SELECT status, revoked_by FROM auditor_grants WHERE id = :g"),
                                        {"g": row}).one())
                rows = c.execute(text("SELECT action FROM audit_logs WHERE resource_id = :u ORDER BY action"),
                                 {"u": str(c.execute(text("SELECT user_id FROM auditor_grants WHERE id = :g"),
                                                     {"g": row}).scalar())}).scalars().all()
            else:
                state = tuple(c.execute(text("SELECT version, access_ends_at FROM compliance_cases WHERE id = :c"),
                                        {"c": row}).one())
                rows = c.execute(text("SELECT action FROM audit_logs WHERE case_id = :c ORDER BY action"),
                                 {"c": row}).scalars().all()
        return state, list(rows)
    finally:
        engine.dispose()


def _there(url, person) -> bool:
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return bool(c.execute(text("SELECT count(*) FROM users WHERE id = :i"), {"i": person}).scalar())
    finally:
        engine.dispose()


def _waiting_for_a_lock(watch, but=()) -> set:
    """The backends that wait for a lock now, but ``but`` (pids) and ``watch`` itself (a connection in autocommit,
    so each look is taken anew)."""
    pids = watch.execute(text("SELECT pid FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                              "AND pid <> pg_backend_pid()")).scalars().all()
    return set(pids) - set(but)


def _until(what, timeout) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if what():
            return True
        time.sleep(0.01)
    return False


def _deletion_waits_as_the_step_writes(engine, url, start):
    """Just before the step's first statement that writes (its row naming bea locked, nothing written), ``start()``
    begins the deletion of bea's account (and returns whether it has ended); the step goes on once the deletion waits
    for a lock: the step's row, whose column naming bea it sets to null. The step's write naming bea then waits for
    the deletion, which holds bea's row: a deadlock. Returns a record: ``waited``, whether the deletion waited."""
    state = {}
    watch = create_engine(url, isolation_level="AUTOCOMMIT")

    def first_write(_conn, cursor, statement, _parameters, _context, _executemany):
        if "started" in state or not statement.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")):
            return
        state["started"] = True
        step = cursor.connection.get_backend_pid()
        ended = start()
        with watch.connect() as c:
            state["waited"] = _until(lambda: _waiting_for_a_lock(c, but=[step]) or ended(), 120) and not ended()
    event.listen(engine, "before_cursor_execute", first_write)

    def stop():
        event.remove(engine, "before_cursor_execute", first_write)
        watch.dispose()
    state["stop"] = stop
    return state


def _a_deletion_ended_when_the_step_reads_again(url, person, state, *, ends):
    """root's deletion of ``person``'s account as one statement in a transaction of its own (a thread), whose
    deadlock check waits 10 s (the step's, 20 ms, runs first). Once the row is deleted, it waits until another
    backend waits for a lock (the step, reading the account again) or 10 s, then ``ends``: "commit" or "rollback".
    What happened goes into ``state``."""

    def run():
        engine = create_engine(url, connect_args={"options": "-c deadlock_timeout=10s"})
        watch = create_engine(url, isolation_level="AUTOCOMMIT")
        try:
            with engine.connect() as c, watch.connect() as w:
                pid = c.execute(text("SELECT pg_backend_pid()")).scalar()
                c.execute(text("DELETE FROM users WHERE id = :u"), {"u": person})
                state["deleted"] = True
                state["read_waited"] = _until(lambda: _waiting_for_a_lock(w, but=[pid]), 10)
                (c.commit if ends == "commit" else c.rollback)()
                state["ended"] = ends
        except Exception as failed:  # noqa: BLE001 -- the record says what failed (the deadlock, say)
            state["failed"] = type(failed).__name__
        finally:
            engine.dispose()
            watch.dispose()
    state["thread"] = threading.Thread(target=run, daemon=True)
    state["thread"].start()


@pytest.mark.docker
@pytest.mark.parametrize("ends", ["commit", "rollback"], ids=["deleted", "kept"])
@pytest.mark.parametrize("how", ["revoke", "extend"])
def test_a_step_the_database_ends_in_a_deadlock_with_its_callers_deletion_is_refused(pg_url, monkeypatch, quiet,
                                                                                      how, ends):
    """bea revokes uma's right, which she proposed (or extends a case she approved): the step locks that row, which
    names her. Her account's deletion starts as the step first writes: it waits at that row (its key sets the column
    to null), and the step's write naming bea waits for the deletion, which holds her row. The database ends one of
    the two; here the step (its deadlock check runs first). The deletion commits once the step reads bea's account
    again, and the step is refused as one by an administrator who is not able (403), with nothing written. Before,
    the database's error came out (a 500). Mutations: the deadlock not taken in _caller_kept (the error came out),
    and the account read again without the lock (read before the deletion committed, it was there, and the error
    came out): each caught. The control: the deletion rolled back instead; bea's account is there, and the error is
    raised as it was."""
    from fastapi import HTTPException
    from sqlalchemy.exc import OperationalError
    ids = _step_people(pg_url)
    row, version = _a_row_naming_bea(pg_url, ids, how)
    step = _holding_step(monkeypatch, how, ids, row, version)
    before = _the_row(pg_url, how, row)
    engine = create_engine(pg_url, connect_args={"options": "-c deadlock_timeout=20ms"})
    db = sessionmaker(bind=engine)()
    deleting = {}

    def start():
        _a_deletion_ended_when_the_step_reads_again(pg_url, ids["bea"], deleting, ends=ends)
        return lambda: "deleted" in deleting or "failed" in deleting
    state = _deletion_waits_as_the_step_writes(engine, pg_url, start)
    try:
        try:
            step(db, db.get(m.User, ids["bea"]))
            outcome = "made"
        except HTTPException as refused:
            outcome = (refused.status_code, refused.detail)
        except OperationalError as failed:
            outcome = ("OperationalError", getattr(failed.orig, "pgcode", None))
    finally:
        state["stop"]()
        db.close()
        engine.dispose()
    deleting["thread"].join(60)
    assert state.get("waited"), "the deletion never waited for the step's row"
    assert deleting.get("ended") == ends and "failed" not in deleting, deleting
    assert _the_row(pg_url, how, row) == before, "the step wrote something"
    if ends == "rollback":
        assert outcome == ("OperationalError", "40P01"), outcome
        assert _there(pg_url, ids["bea"])
        return
    assert deleting.get("read_waited"), "the step did not wait for the deletion as it read the account again"
    assert outcome == (403, {"reason": "not_able", "text": legal_holds.text("not_able")}), outcome
    assert not _there(pg_url, ids["bea"])


@pytest.mark.docker
@pytest.mark.parametrize("how", ["revoke", "extend"])
def test_a_deletion_the_database_ends_in_a_deadlock_with_the_persons_step_is_answered_busy(pg_url, tmp_path,
                                                                                            monkeypatch, quiet, how):
    """The same two, the deletion through the real route, whose deadlock check runs first (3 s; the step's, 30 s):
    the database ends the deletion. It is answered as busy, to try again (503), with nothing deleted, and the step is
    made. Before, the deletion's answer was the database's error (a 500). Mutation: the deadlock not taken in
    delete_user: caught."""
    from app.api import api_server as api
    ids = _step_people(pg_url)
    row, version = _a_row_naming_bea(pg_url, ids, how)
    step = _holding_step(monkeypatch, how, ids, row, version)
    before = _the_row(pg_url, how, row)
    engine = create_engine(pg_url, connect_args={"options": "-c deadlock_timeout=30s"})
    db = sessionmaker(bind=engine)()
    deleting = {}

    def start():
        deleting["proc"] = _delete(pg_url, tmp_path, ids["bea"], ids["root"], options="-c deadlock_timeout=3s")
        return lambda: deleting["proc"].poll() is not None
    state = _deletion_waits_as_the_step_writes(engine, pg_url, start)
    try:
        step(db, db.get(m.User, ids["bea"]))
    finally:
        state["stop"]()
        db.close()
        engine.dispose()
    answer = _answer(deleting["proc"])
    assert state.get("waited"), "the deletion never waited for the step's row: " + str(answer)
    assert answer == {"status": 503, "detail": api.BUSY_TRY_AGAIN}, answer
    assert _there(pg_url, ids["bea"])
    after = _the_row(pg_url, how, row)
    if how == "revoke":
        assert after == (("revoked", ids["bea"]), before[1] + ["auditor_revoked"]), after
    else:
        assert after[0][0] > before[0][0] and after[0][1] > before[0][1], after
        assert "case_extended" in after[1] and "case_extended" not in before[1], after
