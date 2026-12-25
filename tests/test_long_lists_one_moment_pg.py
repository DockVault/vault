"""A long list made in parts is the list of one moment (WholeList, app/core/long_lists.py), on a real PostgreSQL.

Its ids are asked for once and its rows are read part by part, and meanwhile others go on working. A file that is
replaced is another row with another id: it was in no part of a list that asked for the old one, though it was there all
the time, and a backup program replaces files in long folders all day. So each change is made here at a given moment of
the making (before the first part, between two, before the last look, within it), and what the client gets must be, byte
for byte, what a short list says before the change or after it.
"""
import json
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from test_host_accounts import _insert  # noqa: E402
from test_long_lists_whole import IN_A_THREAD, ON_THE_LOOP, _got, _list, _raw, _request  # noqa: E402
from test_long_lists_whole import folder, places, signed_in  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import data_requirements, one_at_a_time, settings_registry  # noqa: E402
from app.core import long_lists as ll, models as m, upload_marker  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
_PG_NAME, _PG_PW = "dvhx-pg-onemoment-" + secrets.token_hex(4), secrets.token_hex(16)


@pytest.fixture(scope="module")
def server():
    """A PostgreSQL with an empty vault database, ``empty``, that each test's own is a copy of."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=empty", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/"
    try:
        for left in range(45, -1, -1):
            engine = sa.create_engine(url + "empty")
            try:
                m.Base.metadata.create_all(engine)
                break
            except sa.exc.OperationalError:
                if not left:
                    pytest.skip("throwaway postgres never accepted a connection")
                time.sleep(1)
        one_at_a_time.mark_ready(data_requirements.running_version(), engine=engine)
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def world(server, tmp_path, monkeypatch):
    name = "t" + secrets.token_hex(4)
    main = sa.create_engine(server + "postgres", isolation_level="AUTOCOMMIT")
    with main.connect() as c:
        c.execute(sa.text(f"CREATE DATABASE {name} TEMPLATE empty"))
    engine = sa.create_engine(server + name)
    monkeypatch.setattr(settings_registry, "_cache", settings_registry._Cache())
    yield SimpleNamespace(engine=engine, factory=sessionmaker(bind=engine, autocommit=False, autoflush=False),
                          md=m.Base.metadata, storage=tmp_path)
    engine.dispose()
    main.dispose()


@pytest.fixture
def busy_folder(signed_in, monkeypatch):
    """olga's folder of a folder and three files, in parts of two rows, and an upload under way into it."""
    w = signed_in
    w.who, w.markers = "olga", []
    monkeypatch.setattr(ll, "PART_ROWS", 2)
    monkeypatch.setattr(upload_marker, "list_folder", lambda vault_id, folder_id: list(w.markers))
    monkeypatch.setattr("app.core.security.decrypt_upload_marker_name", lambda vault, folder_id, name: name)
    return w


# ---------------------------------------------------------------------------------- what others do meanwhile

def _run(w, *statements):
    with w.engine.begin() as c:
        return [c.execute(one) for one in statements][-1]


def _named(w, name):
    return _run(w, sa.select(m.File.__table__).where(m.File.original_name == name)).mappings().one()


def _replace(w, name="f4.txt"):
    """As an upload of the same name does: the row goes and another comes, in one transaction."""
    old = dict(_named(w, name))
    files = m.File.__table__
    _run(w, files.delete().where(files.c.id == old["id"]),
         files.insert().values(**{**old, "id": uuid.uuid4(), "size_bytes": old["size_bytes"] + 1}))


def _change(w, name, **values):
    files = m.File.__table__
    _run(w, files.update().where(files.c.original_name == name).values(updated_at=datetime.utcnow(), **values))


def _upload_ends(w):
    """The file is there before its marker goes, as an upload does it."""
    _insert(w, "files", vault_id=w.V, folder_id=w.top, name="new.txt", original_name="new.txt", size_bytes=9,
            storage_path="new", is_encrypted=True, uploaded_by=w.olga)
    w.markers.clear()


CHANGES = {
    "replaced": _replace,
    "moved in": lambda w: _change(w, "f6.txt", folder_id=w.top),
    "moved out": lambda w: _change(w, "f4.txt", folder_id=w.other),
    "renamed": lambda w: _change(w, "f3.txt", original_name="another name.txt"),
    "an upload ends": _upload_ends,
}


def _at(monkeypatch, changes):
    """Make the changes just before the step of the making they are given for: 0 asks how
    much it is and 1 for the rows, then come the parts, then the last look. Returns the steps there were."""
    steps, made = [], ll.Lists.made

    async def step(self, *args, **kw):
        for change in changes.get(len(steps), ()):
            change()
        steps.append(args)
        return await made(self, *args, **kw)
    monkeypatch.setattr(ll.Lists, "made", step)
    return steps


def _answer(w, monkeypatch, ask, at_once=IN_A_THREAD):
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", at_once)
    with w.factory() as db:
        answer = run_coroutine(ask(db))
    assert isinstance(answer, ll.WholeList) == (at_once == IN_A_THREAD)
    return answer


def _none_held(w):
    """Whether every connection comes back: a list's own are back once it is made, and the vault's writer of who was
    there last (app/core/vault_access.py) has one for a moment after a request."""
    until = time.monotonic() + 5
    while w.engine.pool.checkedout() and time.monotonic() < until:
        time.sleep(0.005)
    return not w.engine.pool.checkedout()


def _short(w, monkeypatch, ask):
    return _got(_answer(w, monkeypatch, ask, ON_THE_LOOP))


def _folder(w):
    return lambda db: _list(w, db, "olga", w.top)


def _names(got):
    return sorted(one["name"] for one in json.loads(got[2])["items"])


# ---------------------------------------------------------------------------------- the files of a folder

@pytest.mark.parametrize("step", (2, 3, 4), ids=("before the first part", "between two parts", "before the last look"))
@pytest.mark.parametrize("change", CHANGES)
def test_a_folder_in_which_something_changes_is_listed_as_it_stands_after_it(busy_folder, monkeypatch, change, step):
    """Mutation: without the last look, all but one or two of these were red."""
    w = busy_folder
    if change == "an upload ends":
        w.markers.append({"enc_name": "new.txt", "member_id": str(w.max), "web": False})
    steps = _at(monkeypatch, {step: [lambda: CHANGES[change](w)]})
    got = _got(_answer(w, monkeypatch, _folder(w)))
    assert len(steps) == 5, "two parts and one look: the one row that is new is made in it"
    assert got == _short(w, monkeypatch, _folder(w))
    assert _none_held(w)


def _within_the_look(answer, after, *, rows=3):
    """Call ``after()`` in the last look, once it has asked for the rows."""
    ask, asked = answer._rows, []

    def noted(*args):
        asked.append(list(ask(*args)))
        if len(asked) == rows:
            after()
        return asked[-1]
    answer._rows = noted


def test_the_last_look_reads_its_rows_as_they_stood_when_it_asked_for_them(busy_folder, monkeypatch):
    """Mutation: read as they stand at each statement -> the file that is replaced within the look is missing."""
    w, before = busy_folder, []

    def renamed():
        _change(w, "f4.txt", original_name="renamed.txt")
        before.append(_short(w, monkeypatch, _folder(w)))
    _at(monkeypatch, {4: [renamed]})
    answer = _answer(w, monkeypatch, _folder(w))
    _within_the_look(answer, lambda: _replace(w, "renamed.txt"))
    assert _got(answer) == before[0]
    with w.engine.connect() as c:                         # the connection goes back as it came
        assert c.execute(sa.text("SHOW transaction_isolation")).scalar() == "read committed"


def test_a_commit_within_the_last_look_is_an_error_and_not_a_list_of_two_moments(busy_folder, monkeypatch):
    w = busy_folder
    answer = _answer(w, monkeypatch, _folder(w))
    ask, asked = answer._rows, []

    def ends_it(session, who):
        found = list(ask(session, who))
        asked.append(found)
        if len(asked) == 3:
            session.commit()
        return found
    answer._rows = ends_it
    with pytest.raises(RuntimeError):
        _got(answer)


def test_an_upload_that_ends_within_the_last_look_is_shown(busy_folder, monkeypatch):
    """Mutation: the uploads under way asked for after the rows -> it is neither a file nor under way."""
    w = busy_folder
    w.markers.append({"enc_name": "new.txt", "member_id": str(w.max), "web": False})
    answer = _answer(w, monkeypatch, _folder(w))
    _within_the_look(answer, lambda: _upload_ends(w))
    assert "new.txt" in _names(_got(answer))


def test_a_folder_in_which_everything_changes_all_the_time_gets_its_list(busy_folder, monkeypatch):
    """All its files are replaced before every step and within every look: whole, without an end of its own it had not.
    Mutation: the last look asks again like the others -> it never ends, or ends without a list."""
    w = busy_folder
    names = _names(_short(w, monkeypatch, _folder(w)))

    def all_replaced():
        for name in ("f3.txt", "f4.txt", "f5.txt"):
            _replace(w, name)
    steps = _at(monkeypatch, dict.fromkeys(range(100), [all_replaced]))
    answer = _answer(w, monkeypatch, _folder(w))
    _within_the_look(answer, all_replaced, rows=2 + ll.LOOKS)
    got = _got(answer)
    assert got[0] == 200 and _names(got) == names
    assert len(steps) == 2 + ll.LOOKS * 3, "each time two parts and a look"


# ---------------------------------------------------------------------------------- the shares

def _share(w, target="folder", **values):
    where = {"target_folder_id": w.top} if target == "folder" else {"target_file_id": _named(w, "f6.txt")["id"]}
    return _insert(w, "shares", **{**dict(
        creator_id=w.olga, vault_id=w.V, tag_id=_run(w, sa.select(m.ShareTag.id)).scalar(), target_type=target,
        claim_audience="users", audience_user_ids=[str(w.sam)], audience_department_ids=[],
        expires_at=datetime.utcnow() + timedelta(days=1), view_only=False, view_only_preview=False, status="active",
        created_at=datetime.utcnow()), **where, **values})


def _shares(w, route, who):
    return lambda db: _raw(getattr(api, route))(request=_request(), current_user=db.get(m.User, getattr(w, who)), db=db)


def _cards(w, monkeypatch, ask):
    """What the short list says, as the web framework writes it."""
    from fastapi.encoders import jsonable_encoder
    from fastapi.responses import JSONResponse
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", ON_THE_LOOP)
    with w.factory() as db:
        return JSONResponse(jsonable_encoder(run_coroutine(ask(db)))).body


@pytest.mark.parametrize("step", (2, 3), ids=("before the part", "before the last look"))
@pytest.mark.parametrize("places_left", (0, 1), ids=("for one person", "for two"))
def test_a_share_that_is_claimed_meanwhile_is_shown_as_claimed(signed_in, monkeypatch, step, places_left):
    """Mutation: without the last look it was in no card, or still offered."""
    w = signed_in
    w.who = "sam"
    share = _share(w, "file", max_recipients=1 + places_left)
    ask = _shares(w, "list_shared_with_me", "sam")
    assert b'"available"' in _cards(w, monkeypatch, ask)
    _at(monkeypatch, {step: [lambda: _insert(w, "share_claims", share_id=share, user_id=w.sam, download_count=0,
                                             claimed_at=datetime.utcnow(), preview_count=0, revoked=False)]})
    got = _got(_answer(w, monkeypatch, ask))[2]
    assert got == _cards(w, monkeypatch, ask) and got.count(b'"active"') == 2 and b'"available"' not in got


@pytest.mark.parametrize("step", (2, 3), ids=("before the part", "before the last look"))
@pytest.mark.parametrize("change", ("made", "taken back"))
def test_a_share_that_is_made_or_taken_back_meanwhile_is_shown_so(signed_in, monkeypatch, step, change):
    w = signed_in
    w.who = "olga"
    shares = m.Share.__table__
    ask = _shares(w, "list_my_shares", "olga")
    _at(monkeypatch, {step: [
        (lambda: _share(w)) if change == "made" else lambda: _run(w, shares.update().values(status="revoked"))]})
    before = _cards(w, monkeypatch, ask)
    got = _got(_answer(w, monkeypatch, ask))[2]
    assert got == _cards(w, monkeypatch, ask) != before


@pytest.mark.parametrize("step", (2, 3), ids=("before the part", "before the last look"))
def test_a_claim_that_is_ended_meanwhile_is_shown_as_ended(signed_in, monkeypatch, step):
    """The share stands: only the claim is written. Mutation: the version of the share alone -> shown as active."""
    w = signed_in
    w.who = "sam"
    ask = _shares(w, "list_shared_with_me", "sam")
    assert b'"active"' in _cards(w, monkeypatch, ask)
    _at(monkeypatch, {step: [lambda: _run(w, m.ShareClaim.__table__.update().values(revoked=True))]})
    got = _got(_answer(w, monkeypatch, ask))[2]
    assert got == _cards(w, monkeypatch, ask) and b'"active"' not in got


@pytest.mark.parametrize("step", (2, 3), ids=("before the part", "before the last look"))
def test_a_claimed_share_that_is_changed_meanwhile_is_shown_as_it_is_now(signed_in, monkeypatch, step):
    """The claim stands: only the share is written. Mutation: the version of the claim alone -> the old end."""
    w = signed_in
    w.who, until = "sam", datetime.utcnow().replace(microsecond=0) + timedelta(days=5)
    ask = _shares(w, "list_shared_with_me", "sam")
    before = _cards(w, monkeypatch, ask)
    _at(monkeypatch, {step: [lambda: _run(w, m.Share.__table__.update().values(expires_at=until))]})
    got = _got(_answer(w, monkeypatch, ask))[2]
    assert got == _cards(w, monkeypatch, ask) != before and until.isoformat().encode() in got


def test_many_shares_that_nobody_claimed_make_a_long_list_too(signed_in, monkeypatch):
    """Mutation: only the claimed ones counted -> hundreds of cards made on the event loop."""
    w = signed_in
    w.who = "sam"
    ask = _shares(w, "list_shared_with_me", "sam")
    for _ in range(3):
        _share(w, "file")
    short = _cards(w, monkeypatch, ask)
    assert len(json.loads(short)) == 4
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", 3)
    with w.factory() as db:
        answer = run_coroutine(ask(db))
    assert isinstance(answer, ll.WholeList) and _got(answer)[2] == short


def test_whether_a_list_goes_at_once_is_known_after_a_few_rows(signed_in, monkeypatch):
    """Mutation: all of them counted -> every request for a folder reads the whole folder on the event loop."""
    w, asked = signed_in, []
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", 2)

    def noted(*args):
        asked.append(args[2])
    sa.event.listen(w.engine, "before_cursor_execute", noted)
    with w.factory() as db:
        assert not ll.goes_at_once(db, *api._listed_texts(db, w.V, w.top))
    sa.event.remove(w.engine, "before_cursor_execute", noted)
    assert len(asked) == 1 and asked[0].count("LIMIT") == 4, asked


def test_a_note_that_leaves_the_list_before_its_part_is_made_is_not_in_it(signed_in, monkeypatch):
    """Its row is there still, and the part asks for it by its id. Mutation: asked by that alone -> it is shown."""
    w = signed_in
    notes = [_insert(w, "notes", owner_id=w.olga, title=f"n{n}", body="x", is_favorite=False, adopted=True,
                     created_at=datetime.utcnow(), updated_at=datetime.utcnow()) for n in range(3)]
    monkeypatch.setattr(ll, "SHORT_ROWS", -1)
    with w.factory() as db:
        answer = run_coroutine(_raw(api.list_notes)(request=_request(), page=None, db=db,
                                                    current_user=db.get(m.User, w.olga)))
    assert isinstance(answer, ll.LongList)
    answer._ended = None
    table = m.Note.__table__
    _run(w, table.update().where(table.c.id == notes[1]).values(owner_id=w.max))
    assert sorted(one["title"] for one in json.loads(_got(answer)[2])["notes"]) == ["n0", "n2"]


@pytest.mark.parametrize("kept_from", ("taken back", "expired", "for somebody else"))
@pytest.mark.parametrize("rows", (ON_THE_LOOP, IN_A_THREAD), ids=("short", "long"))
def test_a_share_that_is_not_on_offer_is_not_named_to_who_never_claimed_it(signed_in, monkeypatch, kept_from, rows):
    """Neither as available nor at all, whichever way the list is made; the one on offer beside it is there.
    Mutation: the share's state, its end or whom it is for left out of the query."""
    w = signed_in
    w.who = "sam"
    _run(w, m.ShareClaim.__table__.delete(), m.Share.__table__.delete())
    offered = _share(w, "file")
    hidden = _share(w, **{"taken back": {"status": "revoked", "revoked_at": datetime.utcnow()},
                          "expired": {"expires_at": datetime.utcnow() - timedelta(seconds=1)},
                          "for somebody else": {"audience_user_ids": [str(w.max)]}}[kept_from])
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", rows)
    with w.factory() as db:
        assert [str(share.id) for share in api._shares_to(db, w.sam)[2]] == [str(offered)]
        got = run_coroutine(_shares(w, "list_shared_with_me", "sam")(db))
    cards = got if isinstance(got, list) else json.loads(_got(got)[2])
    assert [(str(card["share_id"]), card["status"]) for card in cards] == [(str(offered), "available")]
    assert str(hidden) not in json.dumps(cards, default=str)
