"""What an administrator turned off of a person's SFTP access stays off until an administrator turns it on
(app/core/sftp_switches.py).

An administrator turned off SFTP access, or signing in there with the password, on the Users page, and the person
turned it on again under "Your account".

- The person's own save that would is refused (403) with a sentence, by PATCH /users/me and by PATCH /users/{their own
  id}; nothing of that save is stored, and the refusal is recorded. GET /users/me says which switch is held.
- An administrator held off may be the only one by now: the sentence says how to turn it on then.
- What a person turned off themselves is theirs to turn on, an administrator's own account included; so is a switch
  that was off before the vault kept who turned it off.
- Of two saves at once, the later goes by what the earlier one wrote (the docker test: PostgreSQL, two requests).
- A provider whose people hold no password, and an administrator made on the host: tests/test_sso_only.py,
  test_sso_resolution.py and test_run_admins.py. The page: tests/test_ui_sftp_held_off.py.
"""
import secrets
import threading
import time
import uuid
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from _async_run import run_coroutine  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from test_host_accounts import _person, _rows, world  # noqa: E402,F401
from test_run_admin_kept_from_people import personal  # noqa: E402,F401
from test_run_admin_doors import _as  # noqa: E402
from test_run_admin_link import _ask, linked  # noqa: E402,F401
from test_run_admin_refusals import team  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import database, models as m, redis_guard, run_admins, sftp_switches, sso_only  # noqa: E402

pytestmark = pytest.mark.unit

SWITCHES = {"sftp_enabled": ("sftp_off_by_admin", "SFTP access"),
            "sftp_password_auth": ("sftp_password_off_by_admin", "SFTP password sign-in")}
REFUSED = "An administrator turned off {} for your account. Ask them to turn it on."


def _set(w, uid, **values):
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == uid).values(**values))


def _stands(w, uid, switch):
    (row,) = _rows(w, "users", id=uid)
    return row[switch], row[SWITCHES[switch][0]]


def _call(w, uid, method, path, body=None):
    with _as(w, uid):
        return _ask(w, method, path, body, headers=[("X-Requested-With", "XMLHttpRequest")])


def _own(w, uid, **body):
    return _call(w, uid, "PATCH", "/users/me", body)


@pytest.mark.parametrize("switch", SWITCHES)
@pytest.mark.parametrize("own_id", [False, True], ids=["me", "own id"])
def test_what_an_administrator_turned_off_the_person_cannot_turn_on(team, switch, own_id):
    """Mutations: either route without the refusal; the column not written; the refusal not recorded: caught."""
    w, ann = team.w, _person(team.w, "ann")
    held, called = SWITCHES[switch]
    status, answer = _call(w, team.root, "PATCH", f"/users/{ann}", {switch: False})
    assert (status, answer[switch], answer[held]) == (200, False, True), answer
    row = _rows(w, "audit_logs", action="user_updated")[-1]
    assert row["details"]["changes"] == {switch: {"old": True, "new": False}, held: {"old": False, "new": True}}
    status, mine = _call(w, ann, "GET", "/users/me")
    assert (status, {field: mine[field] for field, _ in SWITCHES.values()}) == (
        200, {field: field == held for field, _ in SWITCHES.values()})
    before = _rows(w, "users", id=ann)
    answer = _call(w, ann, "PATCH", f"/users/{ann}" if own_id else "/users/me", {switch: True, "full_name": "Ann A."})
    assert answer == (403, {"detail": REFUSED.format(called)})
    assert _rows(w, "users", id=ann) == before and not _rows(w, "person_details"), "nothing of the save is stored"
    (row,) = _rows(w, "audit_logs", action="self_account_update")
    assert (row["user_id"], row["status"], row["details"]) == (
        ann, "failure", {"fields": [switch], "reason": "turned_off_by_an_administrator"})
    # Saving what stands is no attempt at it, and anything else of the account is theirs as before.
    assert _own(w, ann, **{switch: False, "full_name": "Ann A."})[0] == 200
    assert _stands(w, ann, switch) == (False, True)
    # The administrator turns it on: from then on it is the person's again.
    status, answer = _call(w, team.root, "PATCH", f"/users/{ann}", {switch: True})
    assert (status, answer[switch], answer[held]) == (200, True, False), answer
    for on in (False, True):
        assert _own(w, ann, **{switch: on})[0] == 200 and _stands(w, ann, switch) == (on, False)


@pytest.mark.parametrize("own_id", [False, True], ids=["me", "own id"])
@pytest.mark.parametrize("both", [False, True], ids=["one switch", "both"])
def test_an_administrator_with_nobody_left_to_ask_is_told_the_way_out(team, own_id, both):
    """One administrator turned it off for another and went. A temporary administrator, whom the host makes, can make
    nobody an administrator and is told whom to ask alone. Mutations: the way out left out, or said to everybody or to
    a temporary administrator; "it" said of two: caught."""
    w, boss = team.w, team.managers["administrator"]
    asked = dict.fromkeys(list(SWITCHES)[:1 + both], True)
    them = "them" if both else "it"
    way_out = (f" If you are the only administrator, the person who runs the server can turn {them} on (python "
               "dockvault.py accounts), or you can as another account that you make an administrator.")
    for uid, told in ((boss, True), (team.temporary, False), (_person(w, "ann"), False)):
        for switch in asked:
            _set(w, uid, **{switch: False, SWITCHES[switch][0]: True})
        status, answer = _call(w, uid, "PATCH", f"/users/{uid}" if own_id else "/users/me", asked)
        assert status == 403 and answer["detail"].endswith(way_out if told else f"Ask them to turn {them} on."), answer


def test_a_refusal_repeated_within_the_hour_is_recorded_once(team, monkeypatch):
    """A client that goes on trying wrote a row at every try, by either route. Mutations: no window; one window for all
    accounts, or for all switches; nothing recorded when the cache cannot say: caught."""
    w, noted, asked = team.w, {}, []

    class _Cache:
        def set(self, key, value, nx=False, ex=None):
            asked.append((key, ex))
            assert nx
            return None if key in noted else not noted.update({key: ex})
    monkeypatch.setattr(database, "redis_client", _Cache())
    monkeypatch.setattr(redis_guard, "guard_is_open", lambda now: False)

    def refused(uid):
        return [r["details"]["fields"] for r in _rows(w, "audit_logs", action="self_account_update", user_id=uid)]
    ann, bob = _person(w, "ann"), _person(w, "bob")
    for uid in (ann, bob):
        _set(w, uid, **{k: v for switch, (held, _) in SWITCHES.items() for k, v in ((switch, False), (held, True))})
        for _ in range(3):
            assert _own(w, uid, sftp_enabled=True)[0] == 403
            assert _call(w, uid, "PATCH", f"/users/{uid}", {"sftp_enabled": True})[0] == 403
        assert refused(uid) == [["sftp_enabled"]]
    assert _own(w, ann, sftp_password_auth=True)[0] == 403 and _own(w, ann, sftp_password_auth=True)[0] == 403
    assert refused(ann) == [["sftp_enabled"], ["sftp_password_auth"]]
    assert set(noted.values()) == {3600} and all(str(ann) in key or str(bob) in key for key in noted)
    noted.clear()                                              # the hour is over
    assert _own(w, ann, sftp_enabled=True)[0] == 403 and len(refused(ann)) == 3

    def down(*a, **k):
        raise ConnectionError("down")
    monkeypatch.setattr(database, "redis_client", SimpleNamespace(set=down))
    for _ in range(2):
        assert _own(w, bob, sftp_enabled=True)[0] == 403
    assert len(refused(bob)) == 3, "with no answer from the cache each is recorded"


@pytest.mark.parametrize("switch", SWITCHES)
@pytest.mark.parametrize("who", ["person", "administrator"])
@pytest.mark.parametrize("own_id", [False, True], ids=["me", "own id"])
def test_a_save_that_leaves_it_as_it_is_keeps_who_turned_it_off(team, switch, who, own_id):
    """The page sends every box with a save, by either route. Saved "off" again it was still somebody else's: were it
    taken for the person's own from then on, a second save turned it on. One that is on, and marked by a vault that
    went back a release and came again, is saved as it stands. Mutations: ``turn`` without its first question, with
    the route's own left out: caught."""
    w = team.w
    uid = _person(w, "ann") if who == "person" else team.managers["administrator"]
    path = f"/users/{uid}" if own_id else "/users/me"
    held = SWITCHES[switch][0]
    assert _call(w, team.root, "PATCH", f"/users/{uid}", {switch: False})[0] == 200
    assert _call(w, uid, "PATCH", path, {switch: False, "full_name": "Ann A."})[0] == 200
    assert _stands(w, uid, switch) == (False, True)
    assert _call(w, uid, "PATCH", path, {switch: True})[0] == 403
    _set(w, uid, **{switch: True, held: True})
    assert _call(w, uid, "PATCH", path, {switch: True, "full_name": "Ann B."})[0] == 200
    assert _stands(w, uid, switch) == (True, True)


@pytest.mark.parametrize("switch", SWITCHES)
def test_what_people_turn_off_themselves_is_theirs_to_turn_on(team, switch):
    """An administrator's own account by both routes too, and a switch that was off already. Mutations: a person's own
    save written as somebody else's in either route: caught."""
    w, ann = team.w, _person(team.w, "ann")
    for who, path in ((ann, "/users/me"), (team.root, "/users/me"), (team.root, f"/users/{team.root}")):
        for on in (False, True):
            assert _call(w, who, "PATCH", path, {switch: on})[0] == 200, path
            assert _stands(w, who, switch) == (on, False), path
    _set(w, ann, **{switch: False})             # as the upgrade finds it: off, and nobody knows by whom
    assert _own(w, ann, **{switch: True})[0] == 200 and _stands(w, ann, switch) == (True, False)
    # Turned off by the person, then by an administrator as well: from now on the administrator's.
    assert _own(w, ann, **{switch: False})[0] == 200
    assert _call(w, team.root, "PATCH", f"/users/{ann}", {switch: False})[0] == 200
    assert _stands(w, ann, switch) == (False, True) and _own(w, ann, **{switch: True})[0] == 403


@pytest.mark.parametrize("switch", SWITCHES)
def test_a_switch_an_earlier_release_turned_on_holds_nothing(team, switch):
    """0.40.0 turns it on and leaves the column as it was. Mutations: the column read while the switch is on, or left
    by the person's own save: caught."""
    w, ann = team.w, _person(team.w, "ann")
    held = SWITCHES[switch][0]
    _set(w, ann, **{switch: True, held: True})
    status, mine = _call(w, ann, "GET", "/users/me")
    assert (status, mine[switch], mine[held]) == (200, True, False)
    # The page sends both boxes with every save: one that is on already is turned on by nobody.
    assert _own(w, ann, **{switch: True, "full_name": "Ann A."})[0] == 200
    for on in (False, True):
        assert _own(w, ann, **{switch: on})[0] == 200 and _stands(w, ann, switch) == (on, False)


def test_both_are_named_and_an_account_without_a_password_is_told_that_first(team, monkeypatch):
    w, ann = team.w, _person(team.w, "ann")
    assert _call(w, team.root, "PATCH", f"/users/{ann}", dict.fromkeys(SWITCHES, False))[0] == 200
    assert _own(w, ann, **dict.fromkeys(SWITCHES, True)) == (403, {"detail": (
        "An administrator turned off SFTP access and SFTP password sign-in for your account. "
        "Ask them to turn them on.")})
    bob = _person(w, "bob")
    monkeypatch.setattr("app.core.security.hash_password", lambda secret: "argon2:x")
    with w.factory() as db:
        sso_only.make_sso_only(db, db.get(m.User, bob))
        db.commit()
    assert _stands(w, bob, "sftp_password_auth") == (False, True)
    status, answer = _own(w, bob, sftp_password_auth=True)
    assert status == 409 and "only through its organisation's provider" in answer["detail"], answer


def test_a_temporary_administrator_takes_no_managers_switch_from_them(team):
    """A manager's password sign-in that the manager turned off: turning it off again would make it an administrator's.
    Mutation: a switch that is off already counted as no change: caught."""
    w = team.w
    for kind, uid in team.managers.items():
        _set(w, uid, sftp_password_auth=False)
        status, answer = _call(w, team.temporary, "PATCH", f"/users/{uid}", {"sftp_password_auth": False})
        assert status == 403 and run_admins.NO_SFTP_ACCESS in answer["detail"], (kind, answer)
        assert _stands(w, uid, "sftp_password_auth") == (False, False), kind


@pytest.mark.parametrize("own_id", [False, True], ids=["me", "own id"])
def test_one_turned_off_while_the_persons_save_waits_is_not_turned_on(team, monkeypatch, own_id):
    """The administrator's change is committed after the person's save read the account, before it has the account's
    turn. Mutation: the account not read again in the turn, in either route: caught."""
    w, ann = team.w, _person(team.w, "ann")
    _set(w, ann, sftp_enabled=False)
    real = api._sessions_turn

    def turn(db, user_id):
        _set(w, ann, sftp_enabled=False, sftp_off_by_admin=True)
        return real(db, user_id)
    monkeypatch.setattr(api, "_sessions_turn", turn)
    answer = _call(w, ann, "PATCH", f"/users/{ann}" if own_id else "/users/me", {"sftp_enabled": True})
    assert answer == (403, {"detail": REFUSED.format("SFTP access")})
    assert _stands(w, ann, "sftp_enabled") == (False, True)


# --------------------------------------------------------------------------- PostgreSQL, two requests at once

_PG_NAME = "dvhx-pg-sftpswitch-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def pg_url():
    import shutil
    import socket
    import subprocess
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=switches", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/switches"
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
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _endpoint(f):
    while hasattr(f, "__wrapped__"):
        f = f.__wrapped__
    return f


@pytest.mark.docker
@pytest.mark.parametrize("administrator_first", [True, False], ids=["administrator first", "person first"])
def test_of_two_saves_at_once_the_administrators_switch_holds(pg_url, monkeypatch, administrator_first):
    """The person, who had turned SFTP off, turns it on while an administrator turns it off. The first of the two holds
    the account's turn, its change written, until the second is seen waiting for the turn with the account read before.
    Whichever comes first, SFTP is off in the end and held, and the person's later save is refused. Mutations: the turn
    not taken by the person's save; the account not read again in the turn (the administrator's "off" was then no change
    of what it had read, and the person's "on" stood): caught."""
    engine = create_engine(pg_url)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        root = m.User(id=uuid.uuid4(), username="root-" + uuid.uuid4().hex[:6], password_hash="x",
                      role=m.RoleEnum.ADMIN, is_active=True, is_locked=False)
        ann = m.User(id=uuid.uuid4(), username="ann-" + uuid.uuid4().hex[:6], password_hash="x",
                     role=m.RoleEnum.USER, is_active=True, is_locked=False, sftp_enabled=False)
        db.add_all([root, ann])
        db.commit()
        root, ann = root.id, ann.id
    monkeypatch.setattr(api, "_guarded_publish_force", lambda channel, message: True)
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9"), url=SimpleNamespace(path="/"),
                              method="PATCH", state=SimpleNamespace(), cookies={})
    written, waiting = threading.Event(), threading.Event()
    real = sftp_switches.turn

    def turn(user, switch, on, *, by_themselves):
        real(user, switch, on, by_themselves=by_themselves)
        if by_themselves is not administrator_first and not written.is_set():
            written.set()
            assert waiting.wait(60), "the second save never waited for the turn"
    monkeypatch.setattr(sftp_switches, "turn", turn)
    answers = {}

    def save(who):
        try:
            with factory() as db:
                if who == "administrator":
                    run_coroutine(_endpoint(api.update_user)(
                        user_id=ann, user_update=api.UserUpdate(sftp_enabled=False), current_user=db.get(m.User, root),
                        db=db, request=request))
                else:
                    run_coroutine(_endpoint(api.update_own_account)(
                        body=api.SelfUpdate(sftp_enabled=True), request=request, current_user=db.get(m.User, ann),
                        db=db))
            answers[who] = 200
        except api.HTTPException as refused:
            answers[who] = refused.status_code
        except Exception as exc:  # noqa: BLE001 -- shown by the assertion below
            answers[who] = repr(exc)
    first, second = ("administrator", "person") if administrator_first else ("person", "administrator")
    threads = [threading.Thread(target=save, args=(who,)) for who in (first, second)]
    try:
        threads[0].start()
        assert written.wait(60), answers
        threads[1].start()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and threads[1].is_alive():
            with engine.begin() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                                  "AND NOT granted")).scalar():
                    break
            time.sleep(0.05)
        waiting.set()
        for thread in threads:
            thread.join(60)
        assert answers == {"administrator": 200, "person": 403 if administrator_first else 200}
        with engine.begin() as c:
            assert tuple(c.execute(text("SELECT sftp_enabled, sftp_off_by_admin FROM users WHERE id = :id"),
                                   {"id": ann}).one()) == (False, True)
        save("person")
        assert answers["person"] == 403
    finally:
        waiting.set()
        engine.dispose()
