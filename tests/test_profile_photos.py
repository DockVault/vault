"""Profile photos (app/core/profile_photos.py, app/api/profile_photos_router.py), offline, through the whole app on a
real database.

  * a person adds, changes and removes their own photo; what is kept is written by the vault, never the file sent;
  * a photo follows the name: a row that names a person carries their photo's version, a row that is not given
    carries nothing, and the picture answers only to that version;
  * the switch hides every photo at once, for everyone, and deletes none;
  * a temporary credential gets no photo, no version and no change;
  * an administrator removes one person's photo, and it is recorded; nobody else can;
  * the places that hand out a version are a closed list: nothing in a notice, a compliance case or a sign-in from a
    provider does;
  * the picture's answer: a browser may keep it, a refusal is never kept, and it can be nothing but a picture.
"""
import ast
import contextlib
import json
import struct
import uuid
import zlib
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import event

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _given_session  # noqa: E402
from _async_run import run_coroutine  # noqa: E402
from test_contacts import _own, _policy, town  # noqa: E402,F401
from test_host_accounts import _insert, _person, _rows, world  # noqa: E402,F401
from test_rooms_core import _add, _aged, _allow, _room, place  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import user_management_api as uma  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import photo_png  # noqa: E402
from app.core import profile_photo_settings as ps  # noqa: E402
from app.core import profile_photos as pp  # noqa: E402
from app.core import rooms as R  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"


def png(shade=90, comment=b"") -> bytes:
    """A photo as a browser sends it: a plain square of one colour, with a comment where one is given."""
    side = photo_png.SIZE
    rows = (b"\0" + bytes([shade, 40, 200]) * side) * side
    extra = photo_png._chunk(b"tEXt", b"Comment\0" + comment) if comment else b""
    return (photo_png.SIGNATURE + photo_png._chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0))
            + extra + photo_png._chunk(b"IDAT", zlib.compress(rows)) + photo_png._chunk(b"IEND", b""))


@contextlib.contextmanager
def _as(w, user_id, *, temp=False):
    """The whole app with ``user_id`` signed in, by a temporary credential of theirs when ``temp``."""
    from fastapi import Depends

    def db_dep():
        s = w.factory()
        try:
            yield s
        finally:
            s.close()

    def user_dep(db=Depends(api.get_db)):
        user = db.get(m.User, user_id)
        user._is_temp_session = temp
        return user

    overrides = {api.get_db: db_dep, api.get_current_user: user_dep, uma.get_current_user: user_dep,
                 **_given_session.answers()}
    api.app.dependency_overrides.update(overrides)
    try:
        yield
    finally:
        for dep in overrides:
            api.app.dependency_overrides.pop(dep, None)


def _send(method, path, body=b"", *, kind=b"image/png", query=b"", kept=None):
    """One request through the whole app: (status, headers, body). ``kept``: the ETag of what the browser kept."""
    sent = []
    asks = [(b"if-none-match", kept.encode())] if kept else []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": query, "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"host", b"testserver"), (b"content-type", kind),
                             (b"authorization", b"Bearer t"), (b"x-requested-with", b"XMLHttpRequest"), *asks]}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)
        await api.app(scope, receive, send)
    run_coroutine(drive())
    start = next(x for x in sent if x["type"] == "http.response.start")
    headers = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    return start["status"], headers, b"".join(x.get("body", b"") for x in sent
                                              if x["type"] == "http.response.body")


def _json(method, path, body=b"", **kw):
    status, _headers, out = _send(method, path, body, **kw)
    return status, json.loads(out)


def _photo(w, user_id, shade=90) -> str:
    with w.factory() as db:
        version = pp.put(db, user_id, png(shade))
        db.commit()
    return version


@pytest.fixture
def switch(monkeypatch):
    """The administrator's switch, as ``switch(False)`` sets it."""
    state = {"on": True}
    monkeypatch.setattr(ps, "enabled", lambda: state["on"])
    return lambda on: state.update(on=on)


def _audits(w, *actions):
    return [r for r in _rows(w, "audit_logs") if r["action"] in actions]


# --------------------------------------------------------------------------- one's own

def test_a_person_adds_changes_and_removes_their_own_photo(town, switch):
    w = town
    with _as(w, w.ada):
        assert _json("GET", "/account/photo") == (200, {"enabled": True, "photo": None, "size": 256,
                                                        "max_bytes": 100 * 1024})
        status, first = _json("PUT", "/account/photo", png(10, b"51.5007N 0.1246W"))
        assert status == 200 and len(first["photo"]) == 32
        status, second = _json("PUT", "/account/photo", png(20))
        assert status == 200 and second["photo"] != first["photo"]
        rows = _rows(w, "person_photos")
        assert len(rows) == 1 and rows[0]["version"] == second["photo"]
        assert rows[0]["png"] == photo_png.rewrite(png(20))
        # The first address is gone with the first photo; the second answers.
        assert _send("GET", f"/people/{w.ada}/photo/{first['photo']}")[0] == 404
        assert _send("GET", f"/people/{w.ada}/photo/{second['photo']}")[2] == rows[0]["png"]
        assert _json("DELETE", "/account/photo")[1]["photo"] is None
        assert _rows(w, "person_photos") == []
        assert _json("DELETE", "/account/photo")[0] == 200         # nothing to remove: no second record
    recorded = _audits(w, "profile_photo_set", "profile_photo_removed")
    assert [r["action"] for r in recorded] == ["profile_photo_set", "profile_photo_set", "profile_photo_removed"]
    assert {str(r["resource_id"]).replace("-", "") for r in recorded} == {str(w.ada).replace("-", "")}
    assert ("photo_change", str(w.ada)) in w.charged


def test_the_file_sent_is_not_what_is_kept(town, switch):
    w = town
    with _as(w, w.ada):
        assert _json("PUT", "/account/photo", png(10, b"51.5007N 0.1246W"))[0] == 200
    assert b"51.5007N" not in _rows(w, "person_photos")[0]["png"]


@pytest.mark.parametrize("body,kind,status", [
    (b"GIF89a" + bytes(40), b"image/png", 400), (b"", b"image/png", 400),
    (b"<svg xmlns='http://www.w3.org/2000/svg'/>", b"image/svg+xml", 415), (png(), b"text/html", 415),
    (b"x" * (photo_png.MAX_UPLOAD_BYTES + 1), b"image/png", 413),
], ids=["a GIF", "nothing", "an SVG", "a photo called a page", "too large"])
def test_anything_but_a_photo_is_refused_and_changes_nothing(town, switch, body, kind, status):
    w = town
    kept = _photo(w, w.ada)
    with _as(w, w.ada):
        assert _send("PUT", "/account/photo", body, kind=kind)[0] == status
    assert [r["version"] for r in _rows(w, "person_photos")] == [kept]
    assert _audits(w, "profile_photo_set") == []


def test_changes_are_held_to_a_limit_and_refused_while_it_cannot_be_read(town, switch):
    w = town
    with _as(w, w.ada):
        w.refuse.add("photo_change")
        assert _send("PUT", "/account/photo", png())[0] == 429
        assert _send("DELETE", "/account/photo", png())[0] == 429
        w.refuse.clear()
        w.down.add("photo_change")
        assert _send("PUT", "/account/photo", png())[0] == 503
    assert _rows(w, "person_photos") == []


def _meanwhile(monkeypatch, act, times=1):
    """``act`` happens in another request after this one read the row and before it writes it, ``times`` times."""
    real, left = pp._new_version, [times]

    def version():
        if left[0]:
            left[0] -= 1
            act()
        return real()
    monkeypatch.setattr(pp, "_new_version", version)


def test_a_photo_taken_away_while_another_is_being_saved_does_not_lose_the_new_one(town, switch, monkeypatch):
    w = town
    old = _photo(w, w.ada)
    photos = w.md.tables["person_photos"]

    def removed():
        with w.engine.begin() as c:
            c.execute(photos.delete())
    _meanwhile(monkeypatch, removed)
    with _as(w, w.ada):
        status, got = _json("PUT", "/account/photo", png(33))
    assert status == 200 and got["photo"] != old
    assert [(r["version"], r["png"]) for r in _rows(w, "person_photos")] == [(got["photo"],
                                                                             photo_png.rewrite(png(33)))]


def test_two_first_photos_at_once_leave_one(town, switch, monkeypatch):
    w = town
    photos = w.md.tables["person_photos"]

    def first():
        with w.engine.begin() as c:
            c.execute(photos.insert().values(user_id=w.ada, version="1" * 32, png=b"x", updated_at=datetime.utcnow()))
    _meanwhile(monkeypatch, first)
    with _as(w, w.ada):
        status, got = _json("PUT", "/account/photo", png(34))
    assert status == 200 and [r["version"] for r in _rows(w, "person_photos")] == [got["photo"]]


def test_a_photo_for_an_account_deleted_meanwhile_is_refused_and_kept_nowhere(town, switch, monkeypatch):
    w = town
    users = w.md.tables["users"]

    def deleted():
        with w.engine.begin() as c:
            c.execute(users.delete().where(users.c.id == w.ada))
    _meanwhile(monkeypatch, deleted)
    with _as(w, w.ada):
        assert _send("PUT", "/account/photo", png())[0] == 401
    assert _rows(w, "person_photos") == []


def test_a_photo_that_keeps_being_changed_elsewhere_is_refused_in_words(town, switch, monkeypatch):
    w = town
    photos = w.md.tables["person_photos"]

    def other_way():
        with w.engine.begin() as c:
            if not c.execute(photos.delete()).rowcount:
                c.execute(photos.insert().values(user_id=w.ada, version="1" * 32, png=b"x",
                                                 updated_at=datetime.utcnow()))
    _meanwhile(monkeypatch, other_way, times=9)
    with _as(w, w.ada):
        status, got = _json("PUT", "/account/photo", png())
    assert status == 409 and "Try again" in got["detail"]


def test_an_account_from_outside_may_have_one(town, switch):
    w = town
    with _as(w, w.eve):
        assert _json("PUT", "/account/photo", png())[0] == 200


@pytest.mark.parametrize("method,status", [("PUT", 401), ("DELETE", 200)])
def test_an_account_deleted_after_its_photo_was_changed_is_answered_in_words(town, switch, monkeypatch, method, status):
    """Between the change's commit and its record. Saving is answered as the next request of a deleted account is, and
    a photo removed is removed. Mutations: the answer read from the account's row again: a program error, caught; the
    account not looked for after a save: the answer says there is no photo, caught."""
    from app.api import profile_photos_router as router
    w = town
    _photo(w, w.ada)
    record = router._audit

    def deleted_first(*a, **k):
        with w.engine.begin() as c:
            c.execute(w.md.tables["users"].delete().where(w.md.tables["users"].c.id == w.ada))
        return record(*a, **k)
    monkeypatch.setattr(router, "_audit", deleted_first)
    with _as(w, w.ada):
        got, out = _json(method, "/account/photo", png(20) if method == "PUT" else b"")
    assert got == status, out
    assert out == ({"detail": "Invalid authentication credentials"} if method == "PUT" else
                   {"enabled": True, "photo": None, "size": 256, "max_bytes": 100 * 1024})
    assert _rows(w, "person_photos") == []


def test_a_deleted_account_takes_its_photo_with_it(town, switch):
    w = town
    _photo(w, w.ada)
    kept = _photo(w, w.bob)
    with w.engine.begin() as c:
        c.execute(w.md.tables["users"].delete().where(w.md.tables["users"].c.id == w.ada))
    assert [r["version"] for r in _rows(w, "person_photos")] == [kept]


# --------------------------------------------------------------------------- the photo follows the name

def test_the_picture_answers_only_to_its_own_version(town, switch):
    w = town
    version = _photo(w, w.ada)
    other = _photo(w, w.bob)
    with _as(w, w.cy):
        assert _send("GET", f"/people/{w.ada}/photo/{version}")[0] == 200
        wrong = [f"/people/{w.ada}/photo/{v}" for v in ("0" * 32, other, version[:-1], version.upper() + "x", "latest")]
        wrong += [f"/people/{w.dee}/photo/{version}", f"/people/{uuid.uuid4()}/photo/{version}"]
        answers = {_send("GET", path)[::2] for path in wrong}
    # A person who has a photo, one who has none and one who does not exist: one answer.
    assert len(answers) == 1 and answers.pop()[0] == 404


def test_the_pictures_answer_can_be_nothing_but_a_picture_and_a_browser_keeps_it_for_a_day(town, switch):
    w = town
    version = _photo(w, w.ada)
    with _as(w, w.bob):
        status, headers, _body = _send("GET", f"/people/{w.ada}/photo/{version}")
        assert status == 200
        assert headers["content-type"] == "image/png"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'; sandbox"
        assert headers["cross-origin-resource-policy"] == "same-origin"
        assert headers["cache-control"] == "private, max-age=86400" and headers["etag"] == f'"{version}"'
        assert "pragma" not in headers
        status, headers, _body = _send("GET", f"/people/{w.ada}/photo/{'0' * 32}")
        assert status == 404 and "no-store" in headers["cache-control"]
        assert "no-store" in _send("GET", "/account/photo")[1]["cache-control"]


def test_a_kept_picture_is_confirmed_without_sending_it_again(town, switch, monkeypatch):
    w = town
    version = _photo(w, w.ada)
    path, kept = f"/people/{w.ada}/photo/{version}", f'"{version}"'
    monkeypatch.setattr(pp, "picture", lambda *a: pytest.fail("the picture was read to say it has not changed"))
    with _as(w, w.bob):
        for tag in (kept, f"W/{kept}", f'"another", {kept}'):
            status, headers, body = _send("GET", path, kept=tag)
            assert (status, body) == (304, b""), tag
            assert headers["cache-control"] == "private, max-age=86400" and headers["etag"] == kept


@pytest.mark.parametrize("why", ["signed out", "a temporary credential", "photos turned off", "removed", "changed",
                                 "another person's address"])
def test_a_kept_picture_is_refused_as_the_picture_itself_would_be(town, switch, why):
    """The ETag a browser kept opens nothing: who is asking, and for what, is settled before the 304."""
    w = town
    version = _photo(w, w.ada)
    path, kept, refused = f"/people/{w.ada}/photo/{version}", f'"{version}"', 404
    with _as(w, w.bob):
        assert _send("GET", path, kept=kept)[0] == 304
    if why == "photos turned off":
        switch(False)
    elif why == "removed":
        with _as(w, w.ada):
            assert _send("DELETE", "/account/photo")[0] == 200
    elif why == "changed":
        _photo(w, w.ada, 20)
    elif why == "another person's address":
        path = f"/people/{w.dee}/photo/{version}"
    if why == "signed out":
        refused = 401
        answers = [_send("GET", path, kept=tag) for tag in (kept, "*", None)]
    else:
        with _as(w, w.bob, temp=why == "a temporary credential"):
            answers = [_send("GET", path, kept=tag) for tag in (kept, "*", None)]
    for status, headers, body in answers:
        assert status == refused and b"PNG" not in body
        assert "etag" not in headers and "no-store" in headers["cache-control"]


def _chat_of(w, me, other):
    with w.factory() as db:
        conv, _made = chat.open_direct(db, db.get(m.User, me), other)
        return conv.id


def _photos(people):
    return {p["username"]: p.get("photo") for p in people}


def test_a_chats_people_carry_their_photos(town, switch, monkeypatch):
    from app.core import endpoint_permissions as ep
    monkeypatch.setattr(ep, "endpoint_permission_denial", lambda db, user, group, kwargs=None: None)
    w = town
    ada, bob = _photo(w, w.ada), _photo(w, w.bob)
    cid = _chat_of(w, w.ada, w.bob)
    other = _chat_of(w, w.ada, w.cy)
    with w.factory() as db:
        me = db.get(m.User, w.ada)
        listed = {c["id"]: _photos(c["members"]) for c in chat.list_for(db, me)}
        assert listed == {str(cid): {"ada": ada, "bob": bob}, str(other): {"ada": ada, "cy": None}}
        found = chat.search_people(db, me, "bo")
        assert _photos(found) == {"bob": bob}
    with _as(w, w.ada):
        status, one = _json("GET", f"/chat/conversations/{cid}")
        assert status == 200 and _photos(one["conversation"]["members"]) == {"ada": ada, "bob": bob}


def test_a_list_of_chats_reads_the_photos_once(town, switch, monkeypatch):
    from app.core import endpoint_permissions as ep
    monkeypatch.setattr(ep, "endpoint_permission_denial", lambda db, user, group, kwargs=None: None)
    w = town
    for who in (w.bob, w.cy, w.dee):
        _photo(w, who)
        _chat_of(w, w.ada, who)
    asked = []

    def heard(_conn, _cursor, statement, _values, _context, _many):
        asked.append(statement)
    event.listen(w.engine, "before_cursor_execute", heard)
    try:
        for on, statements in ((True, 1), (False, 0)):
            switch(on)
            with w.factory() as db:
                me = db.get(m.User, w.ada)
                asked.clear()
                listed = chat.list_for(db, me)
            assert len(listed) == 3
            assert sum("photo" in p for c in listed for p in c["members"]) == (3 if on else 0)
            assert sum("person_photos" in s for s in asked) == statements
    finally:
        event.remove(w.engine, "before_cursor_execute", heard)


def test_a_person_the_search_does_not_give_is_given_no_photo(town, switch):
    """Someone who chose that nobody may find them, and the control: the same search gives a photo with the name."""
    w = town
    _insert(w, "vaults", owner_id=w.ada, name="Mine", type="standard", is_active=True, size_limit=10 ** 9,
            total_size_bytes=0, file_count=0)
    hidden, shown = _photo(w, w.cy), _photo(w, w.bob)
    _own(w, w.cy, findable_by="nobody")
    with _as(w, w.ada):
        assert _json("GET", "/users/search", query=b"q=bo") == (
            200, [{"id": str(w.bob), "username": "bob", "photo": shown}])
        status, _headers, out = _send("GET", "/users/search", query=b"q=cy")
        assert (status, json.loads(out)) == (200, []) and hidden.encode() not in out


def test_the_exact_name_search_gives_a_photo_with_the_name_only(town, switch):
    w = town
    _insert(w, "vaults", owner_id=w.ada, name="Mine", type="standard", is_active=True, size_limit=10 ** 9,
            total_size_bytes=0, file_count=0)
    shown = _photo(w, w.bob)
    _policy(w, directory_discovery="exact_username")
    with _as(w, w.ada):
        assert _json("GET", "/users/search", query=b"q=bob") == (
            200, [{"id": str(w.bob), "username": "bob", "photo": shown}])
        status, _headers, out = _send("GET", "/users/search", query=b"q=bo")
        assert status == 200 and shown.encode() not in out


def test_the_people_a_room_offers_to_add_or_to_be_handed_to_carry_their_photos(place, switch, monkeypatch):
    from app.core import admin_power
    w = place
    rid = _room(w)
    stan = _person(w, "stan", email="stan@vault.example")
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    _aged(w, stan, w.bob, w.ada)
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    version = _photo(w, stan)
    with w.factory() as db:
        assert _photos(R.people_to_add(db, db.get(m.User, w.ada), rid, "st")["people"]) == {"stan": version}
        assert _photos(R.hand_over_people(db, db.get(m.User, sam), rid)["people"]).get("stan") == version


def test_a_rooms_people_carry_their_photos_to_those_who_are_in_it(place, switch):
    """A person from outside sees the photo of whoever the room names to them, and one who is not in it nothing."""
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.eve)
    ada, eve = _photo(w, w.ada), _photo(w, w.eve)
    _photo(w, w.bob)
    with w.factory() as db:
        for who in (w.ada, w.eve):
            assert _photos(R.members(db, db.get(m.User, who), rid)) == {"ada": ada, "eve": eve}
        with pytest.raises(R.RoomError):
            R.members(db, db.get(m.User, w.olga), rid)


# --------------------------------------------------------------------------- the switch

def test_the_switch_hides_every_photo_at_once_and_deletes_none(town, switch):
    w = town
    version = _photo(w, w.bob)
    address = f"/people/{w.bob}/photo/{version}"
    switch(False)
    with w.factory() as db:
        assert pp.versions_for(db, [w.bob]) == {}
        assert "photo" not in pp.add_to(db, db.get(m.User, w.ada), [{"id": str(w.bob), "username": "bob"}])[0]
    with _as(w, w.ada):
        assert _send("GET", address)[0] == 404
        assert _json("PUT", "/account/photo", png()) == (403, {"detail": pp.TURNED_OFF})
        assert _json("GET", "/account/photo")[1]["enabled"] is False
    assert len(_rows(w, "person_photos")) == 1
    switch(True)
    with _as(w, w.ada):
        assert _send("GET", address)[0] == 200
    switch(False)
    with _as(w, w.bob):
        # Their own can still be taken away.
        assert _json("GET", "/account/photo")[1]["photo"] == version
        assert _json("DELETE", "/account/photo")[0] == 200
    assert _rows(w, "person_photos") == []


def test_the_switch_is_a_managed_setting_on_accounts_and_access_on_by_default():
    reg.all_specs()
    spec = reg.spec_for(ps.ENABLED)
    assert (spec.kind, spec.default, spec.page, spec.group, spec.step_up, spec.since) == (
        "bool", True, "accounts", "people", "admin.people.write", "0.41.0")
    assert spec.lockable and spec.editable == reg.ADMIN


def test_the_switch_is_on_under_the_personal_profile_and_off_when_it_cannot_be_read(monkeypatch):
    from app.core import deployment_profile
    assert ps.ENABLED not in getattr(deployment_profile, "PINNED", {})
    source = (APP / "core" / "deployment_profile.py").read_text(encoding="utf-8")
    assert ps.ENABLED not in source
    asked = []

    def broken(key):
        asked.append(key)
        raise RuntimeError("no database")
    monkeypatch.setattr(reg, "resolve", broken)
    assert ps.enabled() is False and asked == [ps.ENABLED]


@pytest.mark.parametrize("who", ["its owner", "an administrator"])
def test_a_removed_photos_address_answers_nobody_at_once_and_is_named_nowhere(town, switch, who):
    """A browser may keep the picture it was shown, so the address must never be used again: nothing names
    it once the photo is gone, it answers 404, and the same picture added again has another."""
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    old = _photo(w, w.bob)

    def seen():
        with w.factory() as db:
            return pp.versions_for(db, [w.bob]), pp.add_to(db, db.get(m.User, w.ada),
                                                           [{"id": str(w.bob), "username": "bob"}])[0].get("photo")
    versions, beside = seen()
    assert list(versions.values()) == [old] and beside == old
    if who == "its owner":
        with _as(w, w.bob):
            assert _send("DELETE", "/account/photo")[0] == 200
    else:
        with _as(w, root):
            assert _send("DELETE", f"/users/{w.bob}/photo")[0] == 200
    assert seen() == ({}, None)
    for reader in (w.ada, w.bob):
        with _as(w, reader):
            assert _send("GET", f"/people/{w.bob}/photo/{old}")[0] == 404
    new = _photo(w, w.bob)
    assert new != old
    with _as(w, w.ada):
        assert _send("GET", f"/people/{w.bob}/photo/{old}")[0] == 404
        assert _send("GET", f"/people/{w.bob}/photo/{new}")[0] == 200


# --------------------------------------------------------------------------- a temporary credential

def test_a_temporary_credential_gets_no_photo_no_version_and_no_change(town, switch, monkeypatch):
    from app.core import endpoint_permissions as ep
    monkeypatch.setattr(ep, "endpoint_permission_denial", lambda db, user, group, kwargs=None: None)
    w = town
    _chat_of(w, w.ada, w.bob)
    version = _photo(w, w.bob)
    mine = _photo(w, w.ada)
    with _as(w, w.ada, temp=True):
        assert _send("GET", f"/people/{w.bob}/photo/{version}")[0] == 404
        for method, body in (("GET", b""), ("PUT", png()), ("DELETE", b"")):
            assert _json(method, "/account/photo", body) == (403, {"detail": pp.NOT_FOR_TEMPORARY}), method
    with w.factory() as db:
        me = db.get(m.User, w.ada)
        me._is_temp_session = True
        assert "photo" not in pp.add_to(db, me, [{"id": str(w.bob), "username": "bob"}])[0]
        listed = chat.list_for(db, me)
        assert listed and [set(_photos(c["members"]).values()) for c in listed] == [{None}]
    assert {r["version"] for r in _rows(w, "person_photos")} == {version, mine}
    assert ("photo_change", str(w.ada)) not in w.charged


# --------------------------------------------------------------------------- the administrator

def test_an_administrator_removes_one_persons_photo_and_it_is_recorded(town, switch):
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _photo(w, w.bob)
    kept = _photo(w, w.cy)
    switch(False)                  # also while photos are turned off
    with _as(w, root):
        assert _json("DELETE", f"/users/{w.bob}/photo") == (200, {"status": "removed"})
        assert _send("DELETE", f"/users/{w.bob}/photo")[0] == 404
        assert _send("DELETE", f"/users/{uuid.uuid4()}/photo")[0] == 404
    assert [r["version"] for r in _rows(w, "person_photos")] == [kept]
    rows = _audits(w, "profile_photo_admin_removed")
    assert len(rows) == 1 and rows[0]["username"] == "root"
    details = rows[0]["details"]
    assert (json.loads(details) if isinstance(details, str) else details) == {"target_username": "bob"}


@pytest.mark.parametrize("guard", ["permission", "step-up", "a higher account"])
def test_an_administrators_removal_passes_every_guard_of_a_change_to_an_account(town, switch, monkeypatch, guard):
    """The permission to manage users, the step-up of such a change, and the rule against changing an account above
    one's own: each refuses on its own, and nothing is removed."""
    from fastapi import HTTPException

    from app.core import endpoint_permissions as ep
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _photo(w, w.bob)
    asked = []

    def refuse(*args, **kw):
        asked.append([a for a in args if isinstance(a, str)] + [v for v in kw.values() if isinstance(v, str)])
        raise HTTPException(status_code=403, detail="refused by this guard")
    where, name = {"permission": (ep, "check_endpoint_permission"), "step-up": (api, "_enforce_step_up"),
                   "a higher account": (api, "_refuse_change_above_caller")}[guard]
    monkeypatch.setattr(where, name, refuse)
    with _as(w, root):
        assert _json("DELETE", f"/users/{w.bob}/photo") == (403, {"detail": "refused by this guard"})
    assert asked == [{"permission": ["USER_MANAGE"], "step-up": ["admin.user.manage"],
                      "a higher account": ["profile_photo_removed"]}[guard]]
    assert len(_rows(w, "person_photos")) == 1


def test_nobody_else_removes_another_persons_photo(town, switch):
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _photo(w, w.bob)
    with _as(w, w.ada):
        assert _send("DELETE", f"/users/{w.bob}/photo")[0] == 403
    with _as(w, root, temp=True):
        assert _send("DELETE", f"/users/{w.bob}/photo")[0] == 403
    assert len(_rows(w, "person_photos")) == 1


def test_the_administrators_list_shows_who_has_one(town, switch):
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    version = _photo(w, w.bob)
    with _as(w, root):
        status, users = _json("GET", "/users")
    assert status == 200
    assert {u["username"]: u["photo"] for u in users if u["photo"]} == {"bob": version}
    assert [u["username"] for u in users if u["has_photo"]] == ["bob"]


def test_the_administrators_list_says_who_has_one_while_photos_are_off_and_gives_no_version(town, switch):
    """An administrator turns photos off to hide one, then removes it: the list must still say whose there is."""
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    version = _photo(w, w.bob)
    switch(False)
    with _as(w, root):
        status, _headers, body = _send("GET", "/users")
    users = json.loads(body)
    assert status == 200 and len(users) > 1
    assert {u["username"] for u in users if u["has_photo"]} == {"bob"}
    assert all(u["photo"] is None for u in users) and version.encode() not in body


# --------------------------------------------------------------------------- where a version may come from

def _calls(tree, *names):
    """The functions of a module that use one of profile_photos' ``names`` (profile_photos.add_to, ...)."""
    found = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for node in ast.walk(fn):
                if (isinstance(node, ast.Attribute) and node.attr in names and isinstance(node.value, ast.Name)
                        and node.value.id == "profile_photos"):
                    found.add(fn.name)
    return found


def _using(*names):
    out = set()
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        out |= {(path.relative_to(ROOT).as_posix(), fn) for fn in _calls(tree, *names)}
    return out


def test_the_lists_that_give_out_a_photo_are_these_and_each_names_its_people():
    """A new place joins this list only with rows that name their person to that viewer; a vault's member whose name is
    withheld has no photo either (tests/test_people_found.py). Not here, and never to be: a notice sent through a push
    service (app/core/push_notices.py), what a compliance case shows, the audit log. The search for a name beside the
    log gives one to an administrator, never to an auditor."""
    assert _using("holders") == {("app/api/api_server.py", "list_users")}, "who has one, without a version"
    server = "app/api/api_server.py"
    assert _using("add_to", "versions_for", "versions_given", "version_beside", "own", "picture") == {
        ("app/core/chat.py", "search_people"), ("app/core/chat.py", "_people_in"),
        ("app/core/rooms.py", "members"), ("app/core/rooms.py", "people_to_add"),
        ("app/core/rooms.py", "hand_over_people"), ("app/core/person_card.py", "_answer"),
        (server, "_found_people"), (server, "list_users"), (server, "activity_usernames"), (server, "get_group"),
        (server, "_claims_shown"), (server, "_vault_people"), ("app/api/user_management_api.py", "list_users"),
        ("app/core/contacts.py", "contacts_shown"), ("app/core/contacts.py", "requests_of"),
        ("app/core/group_invites.py", "people_invited"),
        ("app/core/calendar_read.py", "_whole"), ("app/core/calendar_notices.py", "people_named"),
        ("app/api/profile_photos_router.py", "_state"), ("app/api/profile_photos_router.py", "person_photo")}


def test_a_photo_is_written_only_by_the_person_and_never_from_a_provider():
    assert _using("put") == {("app/api/profile_photos_router.py", "set_my_photo")}
    readers = {}
    for path in sorted(APP.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "PersonPhoto" in text:
            readers[path.relative_to(ROOT).as_posix()] = True
        if "sso" in path.name or "oidc" in path.name:
            words = {n.value for n in ast.walk(ast.parse(text))
                     if isinstance(n, ast.Constant) and isinstance(n.value, str)}
            assert not words & {"picture", "avatar", "photo"}, path.name
    assert set(readers) == {"app/core/models.py", "app/core/profile_photos.py"}
