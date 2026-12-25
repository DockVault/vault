"""The calendar's rules (app/core/calendar.py), offline on a real database with its foreign keys enforced: who may see,
change and answer an event, what a write must name, whose keys go with it, and what a page is told.

The sealed texts here are a stand-in of the test's own (``Toy``): the bytes the calendar's pages write are not settled
in this build, which therefore stores none (test_nothing_is_stored_while_the_format_is_not_settled).
"""
import base64
import hashlib
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, world  # noqa: E402,F401

from app.core import calendar as cal  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import readers, settings_registry  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import zk_key_proof  # noqa: E402

pytestmark = pytest.mark.unit

SCOPE = "deployment"
KEY = b"k" * 32
DAY = datetime(2027, 3, 1)
NINE = (DAY + timedelta(hours=9), DAY + timedelta(hours=10), False)
WEEKLY = tuple((NINE[0] + timedelta(weeks=n), NINE[1] + timedelta(weeks=n), False) for n in range(4))


class Toy:
    """A sealed text of the test: its own words, the key that opens it, and what stands in it."""

    @staticmethod
    def seal(words, key=KEY, **inside):
        return base64.b64encode(json.dumps([words, key.decode(), inside]).encode()).decode()

    @staticmethod
    def check(_kind, raw):
        if not raw.startswith(b"["):
            raise cf.ShapeError("no toy")

    @staticmethod
    def open(key, text, beside):
        _words, its_key, inside = json.loads(text)
        if key.decode() != its_key or any(str(beside[name]) != value for name, value in inside.items()):
            raise ValueError("does not fit")


def _pair():
    pem = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return pem, hashlib.sha384(zk_key_proof.public_point(pem)).hexdigest()


PAIRS = [_pair() for _ in range(6)]
POINT = {sha: base64.b64encode(zk_key_proof.public_point(pem)).decode() for pem, sha in PAIRS}


def wrap_for(person, words="a key", kind=cf.EVENT):
    head = cf.WRAP[kind] + b"\0\0\4"
    said = f"{words[:40]} for {person}".encode()
    return base64.b64encode(head + said.ljust(cf.WRAP_BYTES - len(head), b".")).decode()


@pytest.fixture
def w(world, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cf, "READY", True)
    monkeypatch.setattr(cf, "check_text", Toy.check)
    monkeypatch.setattr(cf, "open_event", Toy.open)
    monkeypatch.setattr(cf, "open_note", Toy.open)
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    world.key = {}
    for name, (pem, sha) in zip(("ada", "bob", "cyd", "dan"), PAIRS):
        setattr(world, name, _person(world, name))
        _insert(world, "user_keypairs", user_id=getattr(world, name), public_key=pem, fingerprint=sha[:64])
        world.key[getattr(world, name)] = sha
    world.eve = _person(world, "eve")                       # has no encryption key

    def rule(value):
        settings_registry._cache.rows = {**settings_registry._cache.rows, "calendar_readers": (value, 1)}
    world.rule = rule
    return world


def _me(db, user_id, **marks):
    user = db.get(m.User, user_id)
    for name, value in marks.items():
        setattr(user, name, value)
    return user


def _wraps(w, *people, **other):
    return {p: (wrap_for(p), w.key[p]) if p in w.key else None for p in people}


def _save(w, organiser, *invited, words="Lunch", times=(NINE,), readers_="nobody", key=None, before=None, inside=None,
          **more):
    return cal.Save(text=Toy.seal(words, **(inside or {})), sender_key=w.key[organiser],
                    shown=cal.Shown(readers_, before, key), people=_wraps(w, organiser, *invited), times=times, **more)


def _create(w, organiser, *invited, id_=None, series=None, replaces=None, **more):
    with w.factory() as db:
        return cal.create(db, _me(db, organiser), id_ or uuid.uuid4(), _save(w, organiser, *invited, **more),
                          scope=SCOPE, series=series, replaces=replaces)


def _change(w, organiser, id_, began_from, *invited, before="nobody", **more):
    with w.factory() as db:
        return cal.change(db, _me(db, organiser), id_, began_from,
                          _save(w, organiser, *invited, before=before, **more), scope=SCOPE)


def _answer(w, who, id_, revision, word="yes", **more):
    with w.factory() as db:
        return cal.answer(db, _me(db, who), id_, revision, word, **more)


def _window(w, who, first=DAY, last=DAY + timedelta(days=30)):
    with w.factory() as db:
        return dict(cal.window(db, _me(db, who), first, last))


def _read(w, who, *ids):
    with w.factory() as db:
        return cal.read(db, _me(db, who), [str(i) for i in ids], scope=SCOPE)["events"]


def _one(w, who, id_):
    return _read(w, who, id_)[0]


def _refused(call, *args, **kwargs):
    with pytest.raises(cal.CalendarError) as refused:
        call(*args, **kwargs)
    return refused.value.status, refused.value.code


# --------------------------------------------------------------------------- who has a calendar

def test_who_has_no_calendar(w):
    with w.factory() as db:
        ada = _me(db, w.ada)
        assert cal.refusal(ada) is None
        settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
        assert "turned off" in cal.refusal(ada)
        settings_registry._cache.rows = {}
        ada._is_temp_session = True
        assert "temporary credential" in cal.refusal(ada)
        assert cal.refusal(_me(db, w.bob, is_active=False)) and cal.refusal(_me(db, w.cyd, role=m.RoleEnum.EXTERNAL))
        db.rollback()


def test_every_door_asks_who(w):
    done = _create(w, w.ada, w.bob)
    settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
    with w.factory() as db:
        ada, bob = _me(db, w.ada), _me(db, w.bob)
        save = _save(w, w.ada)
        for door in (lambda: cal.create(db, ada, uuid.uuid4(), save, scope=SCOPE),
                     lambda: cal.change(db, ada, done.id, 1, save, scope=SCOPE),
                     lambda: cal.add_people(db, ada, done.id, 1, cal.Shown("nobody"), {}, scope=SCOPE),
                     lambda: cal.cancel(db, ada, done.id), lambda: cal.delete(db, ada, done.id),
                     lambda: cal.answer(db, bob, done.id, 1, "yes"),
                     lambda: cal.keep_mine(db, bob, done.id, shows_as="free", reminder_minutes=5),
                     lambda: cal.keys_from_the_vault(db, bob, [str(done.id)]),
                     lambda: cal.window(db, bob, DAY, DAY), lambda: cal.read(db, bob, [str(done.id)], scope=SCOPE)):
            assert _refused(door) == (403, None)


def test_somebody_who_is_not_in_an_event_is_told_there_is_none_an_administrator_too(w):
    done = _create(w, w.ada, w.bob)
    with w.factory() as db:
        db.query(m.User).filter(m.User.id == w.dan).update({"role": m.RoleEnum.ADMIN})
        db.commit()
    for stranger in (w.cyd, w.dan):
        assert _window(w, stranger) == {} and _read(w, stranger, done.id) == []
        with w.factory() as db:
            me = _me(db, stranger)
            for door in (lambda: cal.change(db, me, done.id, 1, _save(w, stranger, before="nobody"), scope=SCOPE),
                         lambda: cal.cancel(db, me, done.id), lambda: cal.delete(db, me, done.id),
                         lambda: cal.answer(db, me, done.id, 1, "yes"),
                         lambda: cal.keep_mine(db, me, done.id, shows_as="busy", reminder_minutes=None),
                         lambda: cal.cancel(db, me, uuid.uuid4()), lambda: cal.cancel(db, me, "no id")):
                assert _refused(door) == (404, None)
    # Somebody invited sees it, and changes nothing of it.
    with w.factory() as db:
        bob = _me(db, w.bob)
        for door in (lambda: cal.change(db, bob, done.id, 1, _save(w, w.bob, before="nobody"), scope=SCOPE),
                     lambda: cal.add_people(db, bob, done.id, 1, cal.Shown("nobody"), _wraps(w, w.cyd), scope=SCOPE),
                     lambda: cal.cancel(db, bob, done.id), lambda: cal.delete(db, bob, done.id)):
            assert _refused(door) == (404, None)
    assert _one(w, w.ada, done.id)["revision"] == 1


# --------------------------------------------------------------------------- saving

def test_an_event_comes_back_as_it_was_sent_with_each_persons_own_key(w):
    done = _create(w, w.ada, w.bob, times=WEEKLY)
    assert done.tell == {str(w.ada), str(w.bob)} and done.invited == {str(w.bob)}
    for who in (w.ada, w.bob):
        got = _one(w, who, done.id)
        assert got["text"] == Toy.seal("Lunch") and got["key"] == wrap_for(who) and got["key_sha384"] == w.key[who]
        assert (got["revision"], got["key_revision"], got["readers"], got["sender_key"]) == (
            1, 1, "nobody", POINT[w.key[w.ada]])
        assert got["own"] is (who == w.ada) and got["organiser"] == str(w.ada)
        assert [(datetime.fromtimestamp(a, None) - datetime.fromtimestamp(0, None), out) for a, _b, out in
                got["times"]] == [(t[0] - datetime(1970, 1, 1), False) for t in WEEKLY]
        assert [p["name"] for p in got["people"]] == sorted(
            ["ada", "bob"], key=lambda n: [p["name"] for p in got["people"]].index(n))
        assert got["months"] == [202703, 202703] and got["invited"] == 1


def test_a_second_device_that_began_from_an_older_revision_changes_nothing(w):
    done = _create(w, w.ada, w.bob)
    _change(w, w.ada, done.id, 1, w.bob, words="Dinner")
    assert _refused(_change, w, w.ada, done.id, 1, w.bob, words="Breakfast") == (409, "changed")
    got = _one(w, w.bob, done.id)
    assert got["text"] == Toy.seal("Dinner") and (got["revision"], got["key_revision"]) == (2, 2)
    assert _refused(_create, w, w.ada, id_=done.id) == (409, "exists")
    assert _refused(_create, w, w.cyd, id_=done.id) == (409, "exists")
    assert _one(w, w.ada, done.id)["text"] == Toy.seal("Dinner")


def test_who_is_taken_out_loses_the_event_and_what_they_answered(w):
    done = _create(w, w.ada, w.bob, w.cyd)
    _answer(w, w.bob, done.id, 1)
    changed = _change(w, w.ada, done.id, 1, w.cyd)
    assert changed.tell == {str(w.ada), str(w.bob), str(w.cyd)} and changed.invited == set()
    assert _window(w, w.bob) == {} and _read(w, w.bob, done.id) == [] and _rows(w, "calendar_answers") == []


def test_a_key_must_be_wrapped_for_the_key_each_person_has_now(w):
    done = _create(w, w.ada, w.eve)                          # eve has none, and is invited all the same
    got = _one(w, w.eve, done.id)
    assert got["key"] is None and got["text"] == Toy.seal("Lunch")
    assert [p["has_key"] for p in _one(w, w.ada, done.id)["people"] if p["name"] == "eve"] == [False]
    for wraps in ({w.bob: None}, {w.bob: (wrap_for(w.bob), w.key[w.cyd])}, {w.eve: (wrap_for(w.eve), w.key[w.bob])}):
        save = _save(w, w.ada)
        save = cal.Save(**{**save.__dict__, "people": {**save.people, **wraps}})
        with w.factory() as db, pytest.raises(cal.CalendarError) as refused:
            cal.create(db, _me(db, w.ada), uuid.uuid4(), save, scope=SCOPE)
        assert (refused.value.code, refused.value.more) == ("keys_changed", {"people": [str(next(iter(wraps)))]})
    # The organiser without a key makes none; the key that sealed it is the one they have.
    save = _save(w, w.ada)
    for wrong, code in (({"people": {w.ada: None}}, "no_key"), ({"people": _wraps(w, w.bob)}, "no_key"),
                        ({"sender_key": w.key[w.bob]}, "keys_changed")):
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, w.ada), uuid.uuid4(), cal.Save(**{**save.__dict__, **wrong}),
                            scope=SCOPE)[1] == code
    assert len(_rows(w, "calendar_events")) == 1


def test_somebody_who_has_a_key_by_now_gets_the_present_one_and_nobody_is_asked_again(w):
    done = _create(w, w.ada, w.bob, w.eve)
    _answer(w, w.bob, done.id, 1)
    _insert(w, "user_keypairs", user_id=w.eve, public_key=PAIRS[4][0], fingerprint="f" * 64)
    w.key[w.eve] = PAIRS[4][1]

    def add(revision=1, shown="nobody", *people):
        with w.factory() as db:
            return cal.add_people(db, _me(db, w.ada), done.id, revision, cal.Shown(shown), _wraps(w, *people),
                                  scope=SCOPE)
    assert _refused(add, 2, "nobody", w.eve) == (409, "changed")
    assert _refused(add, 1, "server", w.eve) == (409, "readers_changed")
    assert _refused(add, 1, None, w.eve) == (409, "readers_not_named")
    assert _refused(add, 1, "nobody", uuid.uuid4()) == (422, "not_invited")
    w.key[w.eve], keep = w.key[w.dan], w.key[w.eve]
    assert _refused(add, 1, "nobody", w.eve) == (409, "keys_changed")
    w.key[w.eve] = keep
    before = _window(w, w.bob)
    added = add(1, "nobody", w.eve, w.cyd)
    assert added.invited == {str(w.cyd)} and added.tell == {str(i) for i in (w.ada, w.bob, w.cyd, w.eve)}
    for who in (w.eve, w.cyd):
        got = _one(w, who, done.id)
        assert (got["key"], got["key_revision"], got["revision"]) == (wrap_for(who), 1, 1)
    bob = [p for p in _one(w, w.ada, done.id)["people"] if p["name"] == "bob"]
    assert bob[0]["answers"][0]["answer"] == "yes" and _window(w, w.bob) != before


@pytest.mark.parametrize("times,code", [
    (((NINE[1], NINE[0], False),), "not_a_time"),
    (((NINE[0], NINE[0] + timedelta(days=32), False),), "not_a_time"),
    (((NINE[0] + timedelta(seconds=1), NINE[1], False),), "not_a_time"),
    (((datetime(1999, 12, 31), datetime(2000, 1, 2), False),), "not_a_time"),
    (((datetime(2060, 1, 1), datetime(2060, 1, 2), False),), "too_far"),
    ((NINE,) * 401, "too_many_times"),
    ((), "not_a_time"),
])
def test_a_time_no_event_can_have_is_refused(w, times, code):
    assert _refused(_create, w, w.ada, times=times) == (422, code)


def test_whole_days_votes_and_an_event_that_tells_only_its_months(w):
    assert _refused(_create, w, w.ada, all_day=True)[1] == "not_a_time"
    whole = _create(w, w.ada, all_day=True, times=((DAY, DAY + timedelta(days=2), False),))
    assert _one(w, w.ada, whole.id)["all_day"] is True
    assert _refused(_create, w, w.ada, state="vote", times=(NINE,) * 11)[1] == "too_many_times"
    assert _refused(_create, w, w.ada, state="cancelled")[1] == "not_sealed"
    assert _refused(_create, w, w.ada, months=(202703, 202703))[1] == "not_sealed", "times and months at once"
    # No times at all: stored, delivered and shown in its months, and in no other.
    quiet = _create(w, w.ada, w.bob, times=(), months=(202703, 202705))
    assert _one(w, w.bob, quiet.id)["times"] == [] and _one(w, w.bob, quiet.id)["months"] == [202703, 202705]
    assert set(_window(w, w.bob)) == {str(quiet.id)}
    assert set(_window(w, w.bob, datetime(2027, 5, 31), datetime(2027, 6, 30))) == {str(quiet.id)}
    assert _window(w, w.bob, datetime(2027, 6, 1), datetime(2027, 7, 1)) == {}
    assert _window(w, w.bob, datetime(2027, 1, 1), datetime(2027, 2, 28)) == {}
    for months in ((202713, 202713), (202705, 202703), (202700, 202701)):
        assert _refused(_create, w, w.ada, times=(), months=months)[1] == "not_a_time"


# --------------------------------------------------------------------------- whom they may invite

def test_whom_one_may_not_share_with_one_may_not_invite_and_is_not_told_why(w, monkeypatch):
    monkeypatch.setattr(settings, "share_with_contacts_only", True)
    a, b = sorted((w.ada, w.bob))
    _insert(w, "contacts", user_a_id=a, user_b_id=b, created_at=DAY)
    nobody = uuid.uuid4()
    save = _save(w, w.ada, w.bob, w.cyd, w.eve, nobody)
    with w.factory() as db, pytest.raises(cal.CalendarError) as refused:
        cal.create(db, _me(db, w.ada), uuid.uuid4(), save, scope=SCOPE)
    assert (refused.value.status, refused.value.code, refused.value.detail) == (422, "not_invited", cal.NOT_INVITED)
    assert refused.value.more == {"people": [str(w.cyd), str(w.eve), str(nobody)]}
    done = _create(w, w.ada, w.bob)
    # Who is in it stays in it when the two are no contacts any more; nobody new comes in.
    with w.factory() as db:
        db.query(m.Contact).delete()
        db.commit()
    _change(w, w.ada, done.id, 1, w.bob, words="Dinner")
    assert _refused(_change, w, w.ada, done.id, 2, w.bob, w.cyd)[1] == "not_invited"


def test_a_full_calendar_and_too_many_invitations(w, monkeypatch):
    monkeypatch.setattr(cal, "MOST_OPEN_INVITATIONS", 2)
    first, _second = _create(w, w.ada, w.bob), _create(w, w.cyd, w.bob)
    assert _refused(_create, w, w.ada, w.bob) == (422, "not_invited"), "as if bob could not be reached"
    _answer(w, w.bob, first.id, 1, "no")
    _create(w, w.ada, w.bob)
    monkeypatch.setattr(cal, "MOST_EVENTS", 3)
    monkeypatch.setattr(cal, "MOST_OPEN_INVITATIONS", 99)
    assert _refused(_create, w, w.ada, w.bob)[1] == "not_invited"
    _create(w, w.ada)
    assert _refused(_create, w, w.ada) == (422, "full")
    monkeypatch.setattr(cal, "MOST_EVENTS", 99)
    monkeypatch.setattr(cal, "MOST_INVITED_A_DAY", 3)
    _create(w, w.ada, w.dan)
    assert _refused(_create, w, w.ada, w.dan) == (429, "too_many")
    monkeypatch.setattr(cal, "MOST_PEOPLE", 2)
    assert _refused(_create, w, w.cyd, w.bob, w.ada)[1] == "too_many_people"
    done = _create(w, w.cyd, w.bob)
    with w.factory() as db:
        assert _refused(cal.add_people, db, _me(db, w.cyd), done.id, 1, cal.Shown("nobody"), _wraps(w, w.ada),
                        scope=SCOPE)[1] == "too_many_people"


# --------------------------------------------------------------------------- who can open it

def _copies(w):
    return sorted((r["kind"], r["number"]) for r in _rows(w, "item_key_copies"))


def test_with_vault_the_server_opens_the_event_at_once_and_compares(w):
    fits = {"organiser": str(w.ada), "revision": "1", "readers": "server"}
    done = _create(w, w.ada, w.bob, readers_="server", key=KEY, inside=fits)
    assert _copies(w) == [("event", 1)] and _one(w, w.bob, done.id)["readers"] == "server"
    for key, inside, code in ((None, fits, "copy_needed"), (b"x" * 32, fits, "copy_does_not_fit"),
                              (KEY, {**fits, "revision": "2"}, "copy_does_not_fit"),
                              (KEY, {"times": "[]"}, "copy_does_not_fit"),
                              (KEY, {"people": "set()"}, "copy_does_not_fit")):
        assert _refused(_create, w, w.ada, readers_="server", key=key, inside=inside) == (422, code)
    assert _refused(_create, w, w.ada, readers_="nobody", key=KEY) == (422, "copy_not_wanted")
    assert len(_rows(w, "calendar_events")) == 1 and _copies(w) == [("event", 1)]


def test_a_write_names_what_the_page_showed_and_fewer_readers_take_the_copy_away(w):
    done = _create(w, w.ada, w.bob, readers_="server", key=KEY)
    assert _refused(_create, w, w.ada, readers_=None) == (409, "readers_not_named")
    change = (_change, w, w.ada, done.id, 1, w.bob)
    assert _refused(*change, readers_=None, before="server", key=KEY) == (409, "readers_not_named")
    assert _refused(*change, readers_="server", before=None, key=KEY) == (409, "readers_not_named")
    assert _refused(*change, readers_="nobody", before="nobody") == (409, "readers_changed")
    assert _copies(w) == [("event", 1)] and _one(w, w.ada, done.id)["revision"] == 1
    told = {"revision": "2", "readers": "server"}
    assert _refused(*change, readers_="server", before="server", key=KEY, inside={**told, "revision": "1"}) == (
        422, "copy_does_not_fit")
    _change(w, w.ada, done.id, 1, w.bob, readers_="server", before="server", key=KEY, inside=told)
    assert _copies(w) == [("event", 2)]
    _change(w, w.ada, done.id, 2, w.bob, readers_="nobody", before="server")
    assert _copies(w) == [] and _one(w, w.bob, done.id)["readers"] == "nobody"
    w.rule("server")
    assert _refused(_change, w, w.ada, done.id, 3, w.bob, readers_="nobody", before="nobody") == (
        409, "readers_not_allowed")
    _change(w, w.ada, done.id, 3, w.bob, readers_="server", before="nobody", key=KEY)
    assert _copies(w) == [("event", 4)]


def test_nothing_is_stored_while_the_format_is_not_settled(w, monkeypatch):
    monkeypatch.undo()
    assert cf.READY is False
    for kind in cf.MOST:
        with pytest.raises(cf.NotReady):
            cf.text_of(kind, Toy.seal("x"))


def test_a_text_or_a_wrap_no_page_writes_is_refused(w):
    done = _create(w, w.ada)
    save = _save(w, w.ada)
    text = save.text
    loose = text[:-4] + "QR=="                               # bits set beyond the last byte: a second spelling
    for wrong in ("", "%%%", text + "=", loose, text[:-4] + " " + text[-4:], base64.b64encode(b"no toy").decode(),
                  "A" * (cf.MOST[cf.EVENT] // 3 * 4 + 8), text.encode()):
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, w.ada), uuid.uuid4(), cal.Save(**{**save.__dict__, "text": wrong}),
                            scope=SCOPE) == (422, "not_sealed"), wrong
    good = base64.b64decode(wrap_for(w.ada))
    for wrong in ("", "x", wrap_for(w.ada, kind=cf.NOTE), wrap_for(w.ada, kind=cf.BOOK), *(
            base64.b64encode(raw).decode() for raw in (
                good[:-1], good + b".", b"DVZ1" + good[4:], good[:4] + b"\3" + good[5:], good[:8] + b"\2" + good[9:],
                b"DVZ2" + b"." * 1717))):
        people = {w.ada: (wrong, w.key[w.ada])}
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, w.ada), uuid.uuid4(),
                            cal.Save(**{**save.__dict__, "people": people}), scope=SCOPE) == (422, "not_sealed"), wrong
    assert [r["id"] for r in _rows(w, "calendar_events")] == [done.id]


def _keys(w, who, *ids):
    with w.factory() as db:
        return cal.keys_from_the_vault(db, _me(db, who), [str(i) for i in ids])


def test_somebody_without_a_key_reads_through_the_vault_and_it_is_written_down(w, monkeypatch):
    both = _create(w, w.ada, w.bob, w.eve, readers_="server", key=KEY).id
    people_only, not_theirs = _create(w, w.ada, w.eve).id, _create(w, w.ada, w.bob, readers_="server", key=KEY).id
    b64 = base64.b64encode(KEY).decode()
    assert _keys(w, w.eve, both, people_only, not_theirs, uuid.uuid4()) == [
        {"id": str(both), "revision": 1, "key": b64}]
    (row,) = _rows(w, "audit_logs")
    assert (row["action"], row["user_id"], row["details"]["reason"]) == (
        "item_copies_opened", w.eve, "person_without_key")
    assert row["details"]["item_ids"] == [str(both)] and b64 not in json.dumps(row["details"])
    # Who has their key needs no copy, and nothing is opened or written.
    assert _keys(w, w.bob, both, not_theirs) == [] and len(_rows(w, "audit_logs")) == 1
    # With a new key of theirs, the event was wrapped for the one before.
    with w.factory() as db:
        db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == w.bob).update({"public_key": PAIRS[5][0]})
        db.commit()
    assert [k["key"] for k in _keys(w, w.bob, both)] == [b64]
    monkeypatch.setattr(settings, "encryption_key", settings.encryption_key + "x")
    assert _keys(w, w.eve, both) == [{"id": str(both), "revision": 1, "why": "cannot_open"}]
    monkeypatch.setattr(cal, "READ_AT_ONCE", 1)
    assert _refused(_keys, w, w.eve, both, people_only) == (422, "too_long")


# --------------------------------------------------------------------------- an account goes

def _leaves(w, monkeypatch, who, now):
    """``who``'s account is deleted, at ``now``. What the pages of the others are told."""
    told = []
    monkeypatch.setattr(cal, "_now", lambda: now)
    monkeypatch.setattr(cal, "nudge", lambda people, event_id=None: told.append((set(people), event_id)))
    with w.factory() as db:
        coming = cal.coming_with_others(db, who)
        cal.person_leaves(db, who)
        assert told == []
        db.delete(db.get(m.User, who))
        db.commit()
    return coming, told


def test_what_an_organiser_leaves_behind(w, monkeypatch):
    week = timedelta(days=7)
    alone, begins_now = _create(w, w.ada, times=(WEEKLY[3],)).id, _create(w, w.ada, w.bob).id
    left_out = _create(w, w.ada, w.bob, times=(NINE, (*WEEKLY[1][:2], True))).id
    called_off = _create(w, w.ada, w.bob, times=(WEEKLY[3],)).id
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), called_off)
    coming = _create(w, w.ada, w.bob, w.cyd, times=(WEEKLY[3],)).id
    past = _create(w, w.ada, w.bob, times=((NINE[0] - 9 * week, NINE[1] - 9 * week, False),)).id
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    moved = _create(w, w.ada, w.cyd, series=series, replaces=1, times=(WEEKLY[1],)).id
    others = _create(w, w.bob, w.ada, w.dan, times=(NINE,)).id
    _answer(w, w.bob, coming, 1)
    before = {(who, id_): _one(w, who, id_) for who, id_ in ((w.bob, past), (w.bob, series), (w.dan, others))}
    now = WEEKLY[0][0]                                              # the first of the series begins just now
    count, told = _leaves(w, monkeypatch, w.ada, now)
    assert count == 3                                               # the coming one, the series, the one time of it
    assert told == [({str(w.bob), str(w.cyd), str(w.dan)}, None)]
    with w.factory() as db:
        assert db.get(m.CalendarEvent, alone) is None
    for id_ in (begins_now, left_out):                              # nothing of them is still to come
        assert (_one(w, w.bob, id_)["state"], _one(w, w.bob, id_)["cancelled_from"]) == ("planned", None)
    assert _one(w, w.bob, called_off)["state"] == "cancelled"
    # A past one is as it was, but for the organiser.
    got = _one(w, w.bob, past)
    assert (got["state"], got["cancelled_from"], got["organiser_deleted"], got["own"]) == ("planned", None, True, False)
    for field in ("text", "key", "sender_key", "organiser", "revision", "times", "mine", "invited"):
        assert got[field] == before[w.bob, past][field]
    assert [p["id"] for p in got["people"]] == [str(w.bob)] and got["tag"] != before[w.bob, past]["tag"]
    for who in (w.bob, w.cyd):
        got = _one(w, who, coming)
        assert (got["state"], got["cancelled_from"], got["invited"]) == ("cancelled", None, 2)
    # Of a series only what is still to come is cancelled.
    got = _one(w, w.bob, series)
    assert (got["state"], got["cancelled_from"]) == ("planned", cal._seconds(now)) and len(got["times"]) == len(WEEKLY)
    assert _one(w, w.cyd, moved)["state"] == "cancelled"
    # Somebody else's event they were in goes on, without them.
    got = _one(w, w.dan, others)
    assert (got["state"], got["organiser_deleted"], got["invited"]) == ("planned", False, 1)
    assert got["tag"] != before[w.dan, others]["tag"]


def test_every_deletion_of_an_account_says_so_to_the_calendar_first():
    """The database would only empty the organiser: coming events would stay planned, and nobody could cancel them."""
    root, found = Path(cal.__file__).resolve().parents[1], 0
    for path in root.rglob("*.py"):
        lines = path.read_text(encoding="utf-8").split("\n")
        for n, line in enumerate(lines):
            if line.strip() in ("db.delete(user)", "db.delete(account)", "db.delete(person)"):
                found += 1
                assert "person_leaves(db, " in lines[n - 1], f"{path.name}:{n + 1}"
    assert found == 2


def test_an_event_that_tells_only_its_months_is_to_come_until_the_last_is_over(w, monkeypatch):
    def made(first, last):
        return _create(w, w.ada, w.bob, times=(), months=(first, last)).id
    over, running, to_come = made(202612, 202701), made(202701, 202703), made(202702, 202702)
    assert _leaves(w, monkeypatch, w.ada, datetime(2027, 2, 1))[0] == 2
    got = {id_: _one(w, w.bob, id_) for id_ in (over, running, to_come)}
    assert {id_: (g["state"], bool(g["cancelled_from"])) for id_, g in got.items()} == {
        over: ("planned", False), running: ("planned", True), to_come: ("cancelled", False)}


def test_nobody_answers_or_changes_an_event_without_an_organiser_and_the_last_one_out_takes_it_along(w, monkeypatch):
    id_ = _create(w, w.ada, w.bob, w.cyd).id
    voted, called_off = _create(w, w.ada, w.bob, times=WEEKLY, state="vote").id, _create(w, w.ada, w.bob).id
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), called_off)
    _leaves(w, monkeypatch, w.ada, WEEKLY[0][0])
    assert _one(w, w.bob, voted)["state"] == "cancelled"            # nobody is left who could choose a time
    assert (_one(w, w.bob, called_off)["state"], _one(w, w.bob, called_off)["cancelled_from"]) == ("cancelled", None)
    assert _refused(_answer, w, w.bob, id_, 1)[1] == "no_organiser"
    assert _refused(_change, w, w.bob, id_, 1)[0] == 404
    with w.factory() as db:
        assert _refused(cal.cancel, db, _me(db, w.bob), id_)[0] == 404
        done = cal.delete(db, _me(db, w.bob), id_)
        assert done.tell == {str(w.bob), str(w.cyd)} and _read(w, w.bob, id_) == []
        assert _one(w, w.cyd, id_)["invited"] == 1
        cal.delete(db, _me(db, w.cyd), id_)
        assert db.get(m.CalendarEvent, id_) is None


def test_a_series_nobody_else_was_in_stays_while_somebody_has_one_of_its_times(w, monkeypatch):
    series = _create(w, w.ada, times=WEEKLY).id
    moved = _create(w, w.ada, w.cyd, series=series, replaces=1, times=(WEEKLY[1],)).id
    _leaves(w, monkeypatch, w.ada, NINE[0] - timedelta(days=1))
    assert _one(w, w.cyd, moved)["state"] == "cancelled"
    with w.factory() as db:
        assert db.get(m.CalendarEvent, series) is not None
        cal.delete(db, _me(db, w.cyd), moved)
    assert _rows(w, "calendar_events") == []


def test_a_time_that_was_moved_stays_known_to_the_series(w, monkeypatch):
    """Nobody else was in the moved one; without it the series would show its old time again."""
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    moved = _create(w, w.ada, series=series, replaces=1, times=(WEEKLY[1],)).id
    _leaves(w, monkeypatch, w.ada, NINE[0] + timedelta(days=400))
    assert len(_one(w, w.bob, series)["replaced"]) == 1
    with w.factory() as db:
        assert db.get(m.CalendarEvent, moved) is not None
        cal.delete(db, _me(db, w.bob), series)
        assert _rows(w, "calendar_events") == []


# --------------------------------------------------------------------------- one of a series

def test_an_event_that_stands_for_one_time_of_a_series(w):
    series = _create(w, w.ada, w.bob, times=WEEKLY)
    before = _window(w, w.bob)[str(series.id)]
    one = _create(w, w.ada, w.cyd, series=series.id, replaces=2)
    assert one.tell == {str(w.ada), str(w.bob), str(w.cyd)}
    # Bob, who is in the series only, learns that this time is another event's.
    assert _one(w, w.bob, series.id)["replaced"] == [2] and _window(w, w.bob)[str(series.id)] != before
    got = _one(w, w.cyd, one.id)
    assert (got["series"], got["replaces"], got["replaced"]) == (str(series.id), 2, [])
    assert _refused(_create, w, w.ada, series=series.id, replaces=2) == (409, "changed")
    assert _refused(_create, w, w.ada, series=series.id, replaces=4) == (409, "changed")
    assert _refused(_create, w, w.ada, series=one.id, replaces=0) == (409, "changed")
    assert _refused(_create, w, w.bob, series=series.id, replaces=1) == (404, None)
    before = _window(w, w.bob)[str(series.id)]
    with w.factory() as db:
        gone = cal.delete(db, _me(db, w.ada), one.id)
    assert gone.tell == one.tell and _one(w, w.bob, series.id)["replaced"] == []
    assert _window(w, w.bob)[str(series.id)] != before
    _create(w, w.ada, w.cyd, series=series.id, replaces=1)
    with w.factory() as db:
        assert cal.delete(db, _me(db, w.ada), series.id).tell == one.tell
    assert all(_rows(w, table) == [] for table in ("calendar_events", "calendar_times", "calendar_people"))


# --------------------------------------------------------------------------- answering

def _note(w, who, organiser, number, words="I am late", readers_="nobody", key=None, inside=None):
    return cal.Note(Toy.seal(words, **(inside or {})), number, (wrap_for(organiser, words, cf.NOTE), w.key[organiser]),
                    (wrap_for(who, words, cf.NOTE), w.key[who]), cal.Shown(readers_, None, key))


def test_an_answer_and_its_note_are_read_by_the_organiser_and_the_writer_only(w):
    done = _create(w, w.ada, w.bob, w.cyd)
    said = _answer(w, w.bob, done.id, 1, "maybe", note=_note(w, w.bob, w.ada, 1))
    assert said.tell == {str(i) for i in (w.ada, w.bob, w.cyd)}

    def bobs(who):
        return next(p for p in _one(w, who, done.id)["people"] if p["name"] == "bob")["answers"]
    for who, key in ((w.ada, wrap_for(w.ada, "I am late", cf.NOTE)), (w.bob, wrap_for(w.bob, "I am late", cf.NOTE))):
        (one,) = bobs(who)
        assert (one["answer"], one["time"], one["number"], one["revision"]) == ("maybe", -1, 1, 1)
        assert one["note"] == {"text": Toy.seal("I am late"), "readers": "nobody", "key": key,
                               "key_sha384": w.key[who], "sender_key": POINT[w.key[w.bob]]}
    assert bobs(w.cyd) == [{"answer": "maybe", "time": -1, "revision": 1, "number": 1}]
    # An answer without a note leaves none behind.
    _answer(w, w.bob, done.id, 1, "yes")
    assert bobs(w.ada) == [{"answer": "yes", "time": -1, "revision": 1, "number": 2}]


def test_where_the_organiser_hides_the_people_nobody_invited_sees_another(w):
    done = _create(w, w.ada, w.bob, w.cyd, people_visible=False)
    assert _answer(w, w.cyd, done.id, 1).tell == {str(w.ada), str(w.cyd)}
    got = _one(w, w.bob, done.id)
    assert {p["name"] for p in got["people"]} == {"ada", "bob"} and "cyd" not in json.dumps(got)
    assert str(w.cyd) not in json.dumps(got)
    assert {p["name"] for p in _one(w, w.ada, done.id)["people"]} == {"ada", "bob", "cyd"}


def test_answers_to_single_times_and_to_all(w):
    done = _create(w, w.ada, w.bob, times=WEEKLY)
    for number, word in ((0, "no"), (3, "maybe"), (0, "yes")):
        _answer(w, w.bob, done.id, 1, word, time_number=number)

    def bobs():
        return [(a["time"], a["answer"]) for p in _one(w, w.ada, done.id)["people"] for a in p["answers"]]
    assert bobs() == [(0, "yes"), (3, "maybe")]
    _answer(w, w.bob, done.id, 1, "no")
    assert bobs() == [(-1, "no")]
    _answer(w, w.bob, done.id, 1, "yes", time_number=1)
    assert bobs() == [(-1, "no"), (1, "yes")]
    for more, code in (({"time_number": 4}, "not_an_answer"), ({"time_number": -2}, "not_an_answer"),
                       ({"word": "perhaps"}, "not_an_answer")):
        assert _refused(_answer, w, w.bob, done.id, 1, **more)[1] == code
    assert _refused(_answer, w, w.bob, done.id, 2)[1] == "changed"
    assert _refused(_answer, w, w.ada, done.id, 1)[1] == "own_event"


def test_a_note_names_what_holds_carries_the_next_number_and_goes_to_the_vault_with_the_event(w):
    done = _create(w, w.ada, w.bob, readers_="server", key=KEY)

    def say(number, readers_, key=KEY):
        return _answer(w, w.bob, done.id, 1, note=_note(w, w.bob, w.ada, number, readers_=readers_, key=key))
    assert _refused(say, 1, "nobody", None) == (409, "readers_changed")
    assert _refused(say, 1, None) == (409, "readers_not_named")
    assert _refused(say, 1, "server", None) == (422, "copy_needed")
    assert _refused(say, 2, "server") == (409, "changed")
    fits = {"event": str(done.id), "person": str(w.bob), "number": "1", "revision": "1", "answer": "yes",
            "time_number": "-1", "readers": "server"}

    def says(inside):
        return _answer(w, w.bob, done.id, 1, note=_note(w, w.bob, w.ada, 1, readers_="server", key=KEY, inside=inside))
    for name in fits:
        assert _refused(says, {**fits, name: "x"}) == (422, "copy_does_not_fit"), name
    says(fits)
    assert _copies(w) == [("answer", 1), ("event", 1)]
    say(2, "server")
    assert _copies(w) == [("answer", 2), ("event", 1)]
    _answer(w, w.bob, done.id, 1, "no")
    assert _copies(w) == [("event", 1)]
    w.key[w.ada], keep = w.key[w.cyd], w.key[w.ada]
    assert _refused(say, 4, "server")[1] == "keys_changed"
    w.key[w.ada] = keep


def test_a_change_of_the_time_asks_everybody_again_and_a_change_of_the_text_does_not(w):
    done = _create(w, w.ada, w.bob)
    _answer(w, w.bob, done.id, 1)

    def stands():
        got = _one(w, w.ada, done.id)
        (said,) = next(p for p in got["people"] if p["name"] == "bob")["answers"]
        return said["revision"] >= got["asked_revision"]
    _change(w, w.ada, done.id, 1, w.bob, words="Dinner")
    assert stands()
    _change(w, w.ada, done.id, 2, w.bob, times=((NINE[0], NINE[1] + timedelta(minutes=30), False),))
    assert not stands()
    _answer(w, w.bob, done.id, 3, "no")
    assert stands()


def test_a_cancelled_event_stays_and_takes_nothing_more(w):
    done = _create(w, w.ada, w.bob)
    before = _window(w, w.bob)
    with w.factory() as db:
        assert cal.cancel(db, _me(db, w.ada), done.id).tell == {str(w.ada), str(w.bob)}
    got = _one(w, w.bob, done.id)
    assert got["state"] == "cancelled" and got["text"] == Toy.seal("Lunch") and _window(w, w.bob) != before
    assert _refused(_change, w, w.ada, done.id, 1, w.bob)[1] == "cancelled"
    assert _refused(_answer, w, w.bob, done.id, 1)[1] == "cancelled"
    with w.factory() as db:
        assert _refused(cal.add_people, db, _me(db, w.ada), done.id, 1, cal.Shown("nobody"), _wraps(w, w.cyd),
                        scope=SCOPE)[1] == "cancelled"
        again = _window(w, w.bob)
        cal.cancel(db, _me(db, w.ada), done.id)
    assert _window(w, w.bob) == again


def test_what_one_keeps_for_oneself_is_told_to_nobody(w):
    done = _create(w, w.ada, w.bob)
    ada, bob = _window(w, w.ada), _window(w, w.bob)
    with w.factory() as db:
        assert cal.keep_mine(db, _me(db, w.bob), done.id, shows_as="free", reminder_minutes=-1).tell == {str(w.bob)}
    assert _one(w, w.bob, done.id)["mine"] == {"shows_as": "free", "reminder_minutes": -1, "answers": 0}
    assert _window(w, w.ada) == ada and _window(w, w.bob) != bob
    assert "free" not in json.dumps(_one(w, w.ada, done.id))


# --------------------------------------------------------------------------- what a page asks

def test_the_tag_is_the_one_the_event_comes_with(w):
    done = _create(w, w.ada, w.bob)
    _answer(w, w.bob, done.id, 1)
    for who in (w.ada, w.bob):
        assert _window(w, who) == {str(done.id): _one(w, who, done.id)["tag"]}


def test_a_window_is_at_most_62_days(w):
    for last in (DAY - timedelta(days=1), DAY + timedelta(days=63)):
        assert _refused(_window, w, w.ada, DAY, last) == (422, "too_long")
    assert _window(w, w.ada, DAY, DAY + timedelta(days=62)) == {}


def test_an_answer_takes_so_much_and_says_what_is_left(w, monkeypatch):
    ids = [_create(w, w.ada, words="x" * 100).id for _ in range(3)]
    monkeypatch.setattr(cal, "READ_BYTES", 250)
    strangers = _create(w, w.bob).id

    def ask(*asked):
        with w.factory() as db:
            return cal.read(db, _me(db, w.ada), [str(i) for i in asked], scope=SCOPE)
    got = ask(ids[0], strangers, ids[1], ids[2], ids[0])
    assert [e["id"] for e in got["events"]] == [str(ids[0])] and got["more"] == [str(ids[1]), str(ids[2])]
    monkeypatch.setattr(cal, "READ_BYTES", 1)
    assert len(ask(ids[2])["events"]) == 1, "one always fits"
    monkeypatch.setattr(cal, "READ_AT_ONCE", 2)
    assert _refused(ask, *ids) == (422, "too_long")


def test_what_an_event_takes_of_an_answer_is_counted_with_its_people_times_answers_and_notes(w):
    small = _create(w, w.ada, w.bob).id
    large = _create(w, w.ada, w.bob, w.cyd, w.dan, times=WEEKLY, words="x" * 400).id
    _answer(w, w.bob, large, 1, note=_note(w, w.bob, w.ada, 1, words="y" * 200))
    _answer(w, w.cyd, large, 1)
    sizes = {}
    for who in (w.ada, w.bob, w.cyd):
        with w.factory() as db:
            sizes[who] = cal._sizes(db, _me(db, who), [small, large, uuid.uuid4()])
    text = {id_: len(Toy.seal(words)) for id_, words in ((small, "Lunch"), (large, "x" * 400))}
    assert w.bob in sizes and small not in sizes[w.cyd]
    assert abs(sizes[w.ada][small] - (cal.AN_EVENT + text[small] + 2 * cal.A_PERSON + cal.A_TIME)) < 4
    without_note = cal.AN_EVENT + text[large] + 4 * cal.A_PERSON + 4 * cal.A_TIME + 2 * cal.AN_ANSWER
    assert abs(sizes[w.cyd][large] - without_note) < 4
    note = cal.A_NOTE + len(Toy.seal("y" * 200))
    for who in (w.ada, w.bob):
        assert abs(sizes[who][large] - without_note - note) < 6
    # What is counted is not less than what is answered.
    for who, counted in sizes.items():
        for id_, size in counted.items():
            assert len(json.dumps(_one(w, who, id_))) <= size


def test_a_name_the_people_search_keeps_from_somebody_is_kept_here_too(w, monkeypatch):
    done = _create(w, w.ada, w.bob)
    monkeypatch.setattr(settings, "directory_discovery", "exact_username")
    names = {p["id"]: p["name"] for p in _one(w, w.ada, done.id)["people"]}
    assert names == {str(w.ada): "ada", str(w.bob): None}


def test_an_answer_and_a_place_in_an_event_go_with_the_account(w, monkeypatch):
    kept = _create(w, w.ada, w.bob)
    _answer(w, w.bob, kept.id, 1)
    _leaves(w, monkeypatch, w.bob, DAY)
    assert _one(w, w.ada, kept.id)["invited"] == 0 and _rows(w, "calendar_answers") == []


# --------------------------------------------------------------------------- one's own calendar

STARTS = {"working_days": 31, "work_from": 540, "work_to": 1020, "zone": None, "pause_minutes": 5,
          "reminder_minutes": 10, "busy_shown": True}


def _book(w, who):
    with w.factory() as db:
        return cal.read_book(db, _me(db, who))


def test_ones_own_calendar_starts_with_what_the_table_says_and_keeps_what_one_says(w):
    empty = {"revision": 0, "text": None, "key": None, "key_sha384": None}
    assert _book(w, w.ada) == {**STARTS, **empty} and _rows(w, "calendar_books") == []
    mine = {"working_days": 15, "work_from": 0, "work_to": 1440, "zone": "Europe/Athens", "pause_minutes": 0,
            "reminder_minutes": -1, "busy_shown": False}
    for _ in range(2):
        with w.factory() as db:
            cal.keep_habits(db, _me(db, w.ada), cal.Habits(**mine))
    assert _book(w, w.ada) == {**mine, **empty} and _book(w, w.bob) == {**STARTS, **empty}
    for zone in ("Mars/Base", "../../etc/passwd", "", "x" * 65):
        with w.factory() as db:
            assert _refused(cal.keep_habits, db, _me(db, w.ada), cal.Habits(**{**mine, "zone": zone})) == (
                422, "not_a_zone")
    assert _book(w, w.ada)["zone"] == "Europe/Athens"


def test_the_sealed_part_of_ones_calendar_is_saved_from_the_revision_it_began_from(w):
    def keep(began_from, words, wrap=(wrap_for(w.ada, kind=cf.BOOK), w.key[w.ada])):
        with w.factory() as db:
            return cal.keep_book(db, _me(db, w.ada), began_from, Toy.seal(words), wrap)
    assert keep(0, "red: work") == 1 and keep(1, "red: home") == 2
    assert _refused(keep, 1, "blue") == (409, "changed")
    assert _refused(keep, 2, "blue", (wrap_for(w.bob, kind=cf.BOOK), w.key[w.bob])) == (409, "keys_changed")
    got = _book(w, w.ada)
    assert (got["revision"], got["text"], got["key"], got["key_sha384"]) == (
        2, Toy.seal("red: home"), wrap_for(w.ada, kind=cf.BOOK), w.key[w.ada])
    assert {k: got[k] for k in STARTS} == STARTS and _copies(w) == []
    settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
    with w.factory() as db:
        ada = _me(db, w.ada)
        for door in (lambda: cal.read_book(db, ada), lambda: cal.keep_habits(db, ada, cal.Habits(**STARTS)),
                     lambda: cal.keep_book(db, ada, 2, Toy.seal("x"), ("", ""))):
            assert _refused(door) == (403, None)


def test_the_readers_rule_is_asked_for_an_event_and_its_notes():
    assert {"event", "answer"} <= set(readers.kinds())
