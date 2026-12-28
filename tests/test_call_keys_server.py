"""Encrypted calls through the vault's own routes, offline on a real database (app/core/call_keys.py, call_list.py).

  * the vault checks the form and the size of every message about keys and refuses any other field; it opens none;
  * pages with keys and pages without never meet in one call, and each is told what to do;
  * group calls: the list with names, keys and numbers in the answer to a join, each change to everyone in the call
    exactly once and to nobody else, whatever ended a place (leave, move, silence, removal, a deleted account);
  * a secret only from the keeper, to each tab its own; pairs to the tab of the named key; asks and marks through the
    routes; the check's rounds; the way back to the mesh;
  * two people: the key with the answer, the keys an offer and its answer must carry, a browser that cannot take the
    call, the check;
  * nothing of the keys stays once a place or a call ends;
  * the columns are added to a database an earlier release made.

Two requests at once: tests/test_call_keys_pg.py. The rules on their own: tests/test_call_list.py.
"""
import base64
import hashlib
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_core import _db, _direct, _me, room  # noqa: E402,F401
from test_group_calls_core import _server_up_for_long, tab, team  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.api import chat_router as routes  # noqa: E402
from app.core import call_keys as ck  # noqa: E402
from app.core import call_list as cl  # noqa: E402
from app.core import calls  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import group_calls as gc  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import socket_frames  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
V1 = {"v": 1}
PLACE_FIELDS = cl._PLACE + ("out_cause", "stopped", "rounds_begun")


def value(length, seed=""):
    """``length`` characters made from ``seed``, in that value's own alphabet, written the one way they can be."""
    size = length * 3 // 4
    raw = b"".join(hashlib.sha256(f"{seed}{i}".encode()).digest() for i in range(size // 32 + 1))[:size]
    encode = base64.b64encode if length in (ck.KEY, ck.HALF, ck.SEALED) else base64.urlsafe_b64encode
    return encode(raw).decode().rstrip("=")


def key(who, again=""):
    return value(ck.KEY, f"key {who}{again}")


def kn(who, again=""):
    return ck.name_of(key(who, again))


HALF = value(ck.HALF, "half")
TAG, OTHER_TAG = value(ck.TAG, "right"), value(ck.TAG, "wrong")


def sealed(who):
    return value(ck.SEALED, f"sealed {who}")


# --------------------------------------------------------------------------- form and size

OFFER = {"type": "pair", "to": kn("ada"), "kind": "offer", "number": 1, "key": key("ben"), "half": HALF}
GOOD = [
    OFFER,
    {"type": "pair", "to": kn("ada"), "kind": "answer", "number": 2 ** 31 - 1, "half": HALF},
    {"type": "secrets", "n": 1, "sealed": [[kn(str(i)), sealed(i)] for i in range(49)]},
    {"type": "tag", "n": 1, "tag": TAG},
    {"type": "no-secret", "n": 1},
    {"type": "stopped"},
    {"type": "check", "kind": "begin"},
    {"type": "check", "kind": "begin", "after": 3},
    {"type": "check", "kind": "promise", "round": 1, "promise": value(64)},
    {"type": "check", "kind": "value", "round": 1, "value": value(43)},
    {"type": "check", "kind": "different", "round": 1, "name": kn("ada")},
]


@pytest.mark.parametrize("message", GOOD, ids=lambda g: g["type"] + "-" + str(g.get("kind", "")))
def test_each_message_is_rebuilt_as_it_is_and_any_other_field_or_form_is_refused(message):
    assert ck.clean(message) == message
    assert len(json.dumps(message, separators=(",", ":"))) <= ck.SIZES[message["type"]]
    bad = [dict(message, more="x"), [message], "x", None, dict(message, type="nothing"), dict(message, type=["pair"])]
    for field in message:
        if field != "after":                                             # the one field a message may do without
            bad.append({k: v for k, v in message.items() if k != field})
        bad += [dict(message, **{field: v}) for v in (None, "", 0, -1, True, 1.0, 2 ** 31, [], {}, "x" * 3000)]
        if isinstance(message[field], str) and field not in ("type", "kind"):
            whole = message[field]
            other = "-_" if field in ("key", "half") else "+/"           # the other alphabet
            bad += [dict(message, **{field: v}) for v in (whole[:-1], whole + "A", whole[:-1] + "=", other + whole[2:],
                                                          whole[:-1] + "\n", whole[:-1] + "\u0661")]
    for one in bad:
        with pytest.raises(chat.ChatError) as e:
            ck.clean(one)
        assert e.value.status == 400


@pytest.mark.parametrize("rows", [
    [[kn(str(i)), sealed(i)] for i in range(50)],                        # more than a call of 50 has
    [[kn("ada"), sealed("a")], [kn("ada"), sealed("b")]],                # two for one person
    [[kn("ada"), sealed("a"), "x"]], [[kn("ada")]], [kn("ada")], [[sealed("a"), kn("ada")]],
    [[kn("ada"), "-_" + sealed("a")[2:]]],
    [{"to": kn("ada")}], "x" * 50])
def test_a_list_of_sealed_secrets_of_another_form_is_refused(rows):
    with pytest.raises(chat.ChatError):
        ck.clean({"type": "secrets", "n": 1, "sealed": rows})


def test_a_value_has_one_way_to_be_written():
    for length in (ck.TAG, ck.VALUE):
        good = value(length, "x")
        ways = [good[:-1] + c for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                if base64.urlsafe_b64decode(good[:-1] + c + "=" * (-length % 4))
                == base64.urlsafe_b64decode(good + "=" * (-length % 4))]
        assert len(ways) in (4, 16) and [w for w in ways if ck.coded(w, length)] == [good]


def test_what_the_pages_make_is_of_the_form_the_vault_checks():
    """The frozen vectors both the pages' module and its second implementation are held to: a key and its name, the
    sealed secret and its mark, a check's promise and value, each as the pages write it."""
    vectors = json.loads((ROOT / "tests/fixtures/crypto/call-v1/call-v1.json").read_text(encoding="utf-8"))
    names = set()
    for t in vectors["tabs"]:
        whole = base64.b64encode(bytes.fromhex("".join(t["public_key_hex"]))).decode()
        assert ck.clean_key(whole) == whole and ck.name_of(whole) == t["name"]
        names.add(t["name"])
    for s in vectors["secrets"]:
        ck.clean({"type": "secrets", "n": s["number"], "sealed": [[min(names), s["sealed"]]]})
        ck.clean({"type": "tag", "n": s["number"], "tag": s["mark"]})
    for t in vectors["check"]["tabs"]:
        ck.clean({"type": "check", "kind": "promise", "round": 1, "promise": t["promise"]})
        ck.clean({"type": "check", "kind": "value", "round": 1, "value": t["value"]})
    assert "half: toBase64(" in (ROOT / "static/js/call_keys.js").read_text(encoding="utf-8")       # halves too


@pytest.mark.parametrize("media", [{}, {"v": 2}, {"v": 0}, {"v": True}, {"v": 1.0}, {"v": "1"}, {"v": 1, "x": 1}, [1]])
def test_a_page_of_another_version_is_told_to_reload(media):
    with pytest.raises(chat.ChatError) as e:
        ck.page_version(media)
    assert (e.value.status, e.value.detail) == (409, ck.OLD_PAGE)


# --------------------------------------------------------------------------- group calls, through the routes

class Net:
    """The people of a group conversation at their pages: each request through its route, each frame as the person's
    own socket passes it on."""

    def __init__(self, w, cid, names):
        self.w, self.cid, self.call_id, self.got, self.skew = w, cid, None, [], timedelta(0)
        self.ids = {n: getattr(w, n) for n in names}

    def wait(self, seconds):
        self.skew += timedelta(seconds=seconds)

    def route(self, fn, who, *args, request=True):
        self.got.clear()
        with _db(self.w) as db:
            out = fn(*args, *([None] if request else []), current_user=_me(db, self.ids[who]), db=db)
            return json.loads(out.body) if hasattr(out, "body") else out

    def start(self, who, media=V1, again="", device=None):
        out = self.route(routes.start_group_call, who, self.cid, routes.CallStart(
            kind="audio", device=device or tab(who), media=media, key=key(who, again) if media else None))
        self.call_id = uuid.UUID(out["call"]["id"])
        return out

    def join(self, who, media=V1, again="", device=None):
        return self.route(routes.join_group_call, who, self.call_id, routes.CallDevice(
            device=device or tab(who), media=media, key=key(who, again) if media else None))

    def leave(self, who):
        return self.route(routes.leave_group_call, who, self.call_id, routes.CallDevice(device=tab(who)))

    def alive(self, who):
        return self.route(routes.group_call_alive, who, self.call_id, routes.GroupAlive(device=tab(who)))["call"]

    def say(self, who, device=None, **data):
        return self.route(routes.group_call_keys_message, who, self.call_id,
                          routes.CallSignal(device=device or tab(who), data=data), request=False)

    def list(self, who, device=None):
        return self.route(routes.group_call_list, who, self.call_id, device or tab(who), request=False)

    def secret(self, *who, n=None):
        """The keeper seals the newest secret for ``who`` (everyone else in it), and all of them confirm it."""
        listed = self.list(next(iter(self.inside())))
        by_name = {kn(x, again): x for x in self.ids for again in ("", "2")}
        keeper = by_name[listed["keeper"]]
        others = who or [by_name[p[2]] for p in listed["people"] if p[2] != listed["keeper"]]
        self.say(keeper, type="secrets", n=n or listed["n"], sealed=[[kn(o), sealed(o)] for o in others])
        for one in [keeper, *others]:
            self.say(one, type="tag", n=n or listed["n"], tag=TAG)

    def inside(self):
        with _db(self.w) as db:
            held = {p.user_id for p in gc._live_places(db, self.call_id)}
        return [n for n, i in self.ids.items() if i in held]

    def frames(self, event, who=None):
        """What each person's page got of ``event`` in the last request: [(person, what it says, for which tab)]."""
        out = []
        for channel, raw in self.got:
            for n, uid in self.ids.items():
                frame = socket_frames.frame_for(socket_frames.Viewer(str(uid), False, False), channel, raw)
                if frame and frame["event"].get("call_event") == event and who in (None, n):
                    out.append((n, frame["event"].get("about_keys"), frame["event"].get("to_device")))
        return out

    def changes(self):
        """The change everyone in the call was told in the last request: (who, the change), or None."""
        got = self.frames("change")
        if not got:
            return None
        assert all(g[1] == got[0][1] for g in got) and len({g[0] for g in got}) == len(got)
        return sorted(g[0] for g in got), got[0][1]

    def rows(self, table):
        with _db(self.w) as db:
            return db.query(table).filter((m.ChatGroupCall.id if table is m.ChatGroupCall
                                           else m.ChatGroupCallParticipant.call_id) == self.call_id).all()


@pytest.fixture
def net(team, monkeypatch):  # noqa: F811
    from app.api import api_server as api
    n = Net(team, team.gid, ["ada", "bob", "cy", "dee", "fay", "gus", "hal"])

    class Clock(datetime):
        @classmethod
        def utcnow(cls):
            return datetime.utcnow() + n.skew
    monkeypatch.setattr(gc, "datetime", Clock)
    monkeypatch.setattr(routes, "_charge", lambda user, limits, **kw: True)
    monkeypatch.setattr(api, "_guarded_publish_shared", lambda message: False)   # each person's frame by itself
    monkeypatch.setattr(api, "_guarded_publish_many",
                        lambda channel, frames: n.got.extend((channel, json.loads(f)) for f in frames))
    return n


@pytest.fixture
def server(net, monkeypatch):
    monkeypatch.setattr(gc, "_path_of_new_call", lambda: cl.SERVER)
    return net


def refused(fn, *a, **kw):
    with pytest.raises(HTTPException) as e:
        fn(*a, **kw)
    return e.value.status_code, e.value.detail


def _asked(net, who, **data):
    """What ``who``'s message reads from the database: [(statement, how many values it was given)]."""
    from sqlalchemy import event
    from sqlalchemy.engine import Engine
    seen = []

    def note(conn, cursor, statement, parameters, context, many):
        if statement.startswith("SELECT"):
            seen.append((" ".join(statement.split()), len(parameters)))
    event.listen(Engine, "before_cursor_execute", note)
    try:
        net.say(who, **data)
    finally:
        event.remove(Engine, "before_cursor_execute", note)
    return seen


def test_saying_what_one_holds_asks_no_more_of_the_database_when_more_people_are_in_the_call(server):
    """Each of 50 people says it for every change, one after the other under the call's lock. When one of them read
    all 50 people twice, a server with one core fell behind and nobody got a secret any more."""
    seen = {}
    server.start("ada")
    for who in ("bob", "cy", "dee", "fay", "gus", "hal"):
        server.join(who)
        if who not in ("cy", "hal"):
            continue
        n = server.list("ada")["n"]
        server.say("ada", type="secrets", n=n, sealed=[[kn("bob"), sealed("bob")]])
        server.say("ada", type="tag", n=n, tag=TAG)
        seen[who] = [_asked(server, "bob", type="tag", n=n, tag=TAG), _asked(server, "bob", type="no-secret", n=n)]
        assert not server.got, "nothing changed, so nobody is told anything"
    for few, many in zip(seen["cy"], seen["hal"]):
        assert many == few
        places = [s for s, _ in many if "FROM chat_group_call_participants" in s]
        assert places and not [s for s in places if "chat_group_call_participants.key " in s + " "]
        assert "chat_group_call_participants.key_name" in places[0]
    # The keeper's own place and one's own, looked at before and after the row is shared; for an ask everybody's, once.
    of_all = [sum("FROM chat_group_call_participants" in s and " OR " not in s for s, _ in one) for one in seen["hal"]]
    assert of_all == [0, 1]


def test_everybody_is_told_once_all_of_them_hold_the_newest_secret(server):
    """By the last one's word, whoever that is, and only for the number of the newest list."""
    server.start("ada")
    for who in ("bob", "cy"):
        server.join(who)
    rows = [[kn(w), sealed(w)] for w in ("bob", "cy")]
    server.say("ada", type="secrets", n=3, sealed=rows)
    for who in ("bob", "ada"):
        server.say(who, type="tag", n=3, tag=TAG)
        assert not server.got, who
    server.say("cy", type="tag", n=3, tag=TAG)
    assert sorted(server.frames("held")) == [(w, {"n": 3}, None) for w in ("ada", "bob", "cy")]
    server.say("cy", type="tag", n=3, tag=TAG)
    assert not server.got, "said again"

    server.join("dee")
    server.say("ada", type="secrets", n=4, sealed=rows + [[kn("dee"), sealed("dee")]])
    for who in ("bob", "cy", "dee"):
        server.say(who, type="tag", n=4, tag=TAG)
        assert not server.got, who
    server.say("ada", type="tag", n=4, tag=TAG)
    assert len(server.frames("held")) == 4, "the keeper's own mark, when it is the last"


def test_nobody_is_told_that_all_hold_the_secret_while_one_does_not(server):
    server.start("ada")
    for who in ("bob", "cy", "dee"):
        server.join(who)
    rows = [[kn(w), sealed(w)] for w in ("bob", "cy", "dee")]
    server.say("ada", type="secrets", n=4, sealed=rows)
    for who in ("ada", "bob", "cy"):
        server.say(who, type="tag", n=4, tag=TAG)
    # Somebody came meanwhile: the secret is no longer of the newest list, and the newcomer has none.
    server.join("fay")
    server.say("dee", type="tag", n=4, tag=TAG)
    assert not server.frames("held")
    # Somebody left meanwhile: all who are still there hold it, but another one is on its way.
    server.say("ada", type="secrets", n=5, sealed=rows + [[kn("fay"), sealed("fay")]])
    for who in ("ada", "bob", "dee"):
        server.say(who, type="tag", n=5, tag=TAG)
    server.leave("cy")
    server.say("fay", type="tag", n=5, tag=TAG)
    assert not server.frames("held")
    # Out of step: a mark that is another one is no confirmation.
    server.say("ada", type="secrets", n=6, sealed=[[kn(w), sealed(w)] for w in ("bob", "dee", "fay")])
    for who in ("ada", "bob", "dee"):
        server.say(who, type="tag", n=6, tag=TAG)
    server.say("fay", type="tag", n=6, tag=OTHER_TAG)
    assert server.frames("step") and not server.frames("held")


def test_a_page_that_holds_no_secrets_any_more_is_not_waited_for(server):
    server.start("ada")
    for who in ("bob", "cy"):
        server.join(who)
    server.say("cy", type="stopped")
    n = server.list("ada")["n"]
    server.say("ada", type="secrets", n=n, sealed=[[kn("bob"), sealed("bob")]])
    server.say("ada", type="tag", n=n, tag=TAG)
    server.say("bob", type="tag", n=n, tag=TAG)
    assert {f[0] for f in server.frames("held")} == {"ada", "bob", "cy"}


def test_only_what_changes_nothing_is_not_waited_for_on_the_disk(server, monkeypatch):
    seen = []
    monkeypatch.setattr(gc, "not_awaited", lambda db: seen.append(1))

    def soon(fn, *a, **kw):
        del seen[:]
        out = fn(*a, **kw)
        assert not (seen and server.changes()), "a change to the list is on the disk before anybody is told"
        return bool(seen)
    assert not soon(server.start, "ada")
    for who in ("bob", "cy", "dee", "fay"):
        assert not soon(server.join, who)
    assert soon(server.say, "bob", type="pair", to=kn("ada"), kind="offer", number=5, key=key("bob"), half=HALF)
    assert soon(server.say, "ada", type="secrets", n=5, sealed=[[kn("bob"), sealed("bob")]])
    assert soon(server.say, "ada", type="tag", n=5, tag=TAG) and soon(server.say, "bob", type="tag", n=5, tag=TAG)
    assert soon(server.alive, "cy")
    assert not soon(server.say, "ada", type="check", kind="begin"), "a round's number is used once"
    assert not soon(server.say, "dee", type="no-secret", n=5) and server.changes()       # another keeper for it
    assert soon(server.say, "cy", type="no-secret", n=5) and not server.changes()        # about the one before
    assert not soon(server.say, "bob", type="stopped") and server.changes()
    assert not soon(server.leave, "cy") and server.changes()


@pytest.fixture
def before(monkeypatch):
    """A vault before the update that brought the calls' keys, in which a page says no version; called, it is updated."""
    assert ck.REQUIRED is True                                           # as shipped
    monkeypatch.setattr(ck, "REQUIRED", False)
    return lambda: monkeypatch.setattr(ck, "REQUIRED", True)


def test_a_page_from_before_the_update_starts_and_joins_no_call(net):
    assert refused(net.start, "bob", media=None) == (409, ck.OLD_PAGE)
    net.start("ada")
    for asks in (net.start, net.join):
        assert refused(asks, "bob", media=None) == (409, ck.OLD_PAGE)
    assert net.inside() == ["ada"]


def test_a_group_call_from_before_the_update_goes_on_and_takes_nobody_new(net, before):
    out = net.start("ada", media=None)
    net.join("bob", media=None)
    before()
    assert "list" not in out and "n" not in out["call"] and "media" not in out["call"]
    for asks in (net.join, net.start):
        assert refused(asks, "cy") == (409, ck.OLD_CALL)
        assert refused(asks, "cy", media=None) == (409, ck.OLD_PAGE)
    assert net.alive("ada")["state"] == "active" and net.inside() == ["ada", "bob"]      # its people talk on
    with _db(net.w) as db:                                                                # with no keys asked for
        gc.signal(db, _me(db, net.ids["ada"]), net.call_id, tab("ada"), net.ids["bob"], tab("bob"),
                  {"type": "offer", "sdp": SDP})
    assert net.changes() is None and refused(net.list, "ada") == (409, gc.NO_KEYS)
    assert refused(net.say, "ada", type="check", kind="begin") == (409, gc.NO_KEYS)
    net.leave("ada")
    net.leave("bob")
    assert net.start("ada")["list"]["n"] == 1                                             # and the next one has keys


def test_a_join_without_a_key_of_its_form_is_refused(net):
    net.start("ada")
    for bad in (None, "", key("bob")[:-1], key("bob")[:-1] + "="):
        with _db(net.w) as db:
            with pytest.raises(chat.ChatError) as e:
                gc.join(db, _me(db, net.ids["bob"]), net.call_id, tab("bob"), V1, bad)
            assert e.value.status == 400
    with _db(net.w) as db:                                               # nor another person's key
        with pytest.raises(chat.ChatError) as e:
            gc.join(db, _me(db, net.ids["bob"]), net.call_id, tab("bob"), V1, key("ada"))
        assert (e.value.status, e.value.detail) == (409, gc.KEY_TAKEN)


def test_a_join_answers_the_list_and_tells_the_people_in_the_call_the_change(server):
    net = server
    first = net.start("ada")
    ada = [str(net.ids["ada"]), "ada", kn("ada")]
    assert first["call"]["media"] == V1 and first["call"]["n"] == 1
    assert first["list"] == {"n": 1, "path": "server", "people": [ada], "keeper": kn("ada"), "next": None, "out": [],
                             "keys": {kn("ada"): key("ada")}}
    out = net.join("bob")
    bob = [str(net.ids["bob"]), "bob", kn("bob")]
    assert out["list"]["people"] == [ada, bob] and set(out["list"]["keys"]) == {kn("ada"), kn("bob")}
    who, change = net.changes()
    assert who == ["ada", "bob"]                                         # nobody outside the call
    assert change == {"n": 2, "path": "server", "joined": [bob], "left": [], "keeper": kn("ada"), "next": kn("bob"),
                      "keys": {kn("bob"): key("bob")}}
    third = net.join("cy")
    assert third["list"]["n"] == 3 and set(third["list"]["keys"]) == {kn("ada"), kn("bob")}
    assert net.list("cy") == third["list"]
    assert net.alive("ada")["n"] == 3 and net.changes() is None
    with _db(net.w) as db:                                               # the card in the conversation says no number
        assert gc.call_dict(db, db.get(m.ChatGroupCall, net.call_id), net.ids["dee"])["n"] is None


def test_the_same_join_again_changes_nothing(server):
    server.start("ada")
    server.join("bob")
    server.join("cy")
    before = server.list("ada")
    again = server.join("bob")                                           # its answer was lost on the way
    assert again["list"] == before and before["n"] == 3 and server.changes() is None    # nor its place in the order


def test_the_list_is_for_a_tab_in_the_call_only(server):
    server.start("ada")
    assert refused(server.list, "bob") == (409, gc.NOT_FROM_HERE)
    assert refused(server.list, "ada", device=tab("other")) == (409, gc.NOT_FROM_HERE)
    server.leave("ada")
    assert refused(server.list, "ada") == (409, gc.ENDED_TEXT)


def test_reading_the_list_does_not_use_up_the_words_that_keep_a_place(server, monkeypatch):
    server.start("ada")
    counted = []
    monkeypatch.setattr(routes, "_charge", lambda user, limits, **kw: counted.append(limits) or True)
    server.list("ada"), server.say("ada", type="tag", n=1, tag=TAG), server.alive("ada")
    assert len({limits[2] for limits in counted}) == 3


def test_a_name_stays_as_it_was_when_the_person_joined(server):
    net = server
    net.start("ada")
    net.join("bob")
    with _db(net.w) as db:
        db.get(m.User, net.ids["bob"]).username = "robert"
        db.commit()
    net.join("cy")
    net.join("bob", again="2", device=tab("bobtwo"))                     # another window
    _, change = net.changes()
    assert change["joined"] == [[str(net.ids["bob"]), "bob", kn("bob", "2")]] and change["left"] == [kn("bob")]
    assert [p[1] for p in net.list("ada")["people"]] == ["ada", "cy", "bob"]


def test_a_long_name_is_cut_for_the_tile(server):
    net = server
    with _db(net.w) as db:
        db.get(m.User, net.ids["ada"]).username = "x" * 200
        db.commit()
    assert net.start("ada")["list"]["people"][0][1] == "x" * 100


def test_each_way_a_place_ends_is_one_change_told_once(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy", "dee", "fay"):
        net.join(who)
    net.leave("bob")
    assert net.changes() == (["ada", "cy", "dee", "fay"], {
        "n": 6, "path": "server", "joined": [], "left": [kn("bob")], "keeper": kn("ada"), "next": kn("cy"),
        "keys": {kn("cy"): key("cy")}})
    # Silent for 75 seconds: found by the next word of anybody.
    net.wait(gc.STALE_SECONDS - 5)
    for who in ("ada", "cy", "dee"):
        net.alive(who)
    assert net.changes() is None
    net.wait(10)
    assert net.alive("dee")["n"] == 7
    who, change = net.changes()
    assert who == ["ada", "cy", "dee"] and change["left"] == [kn("fay")]
    # Taken out of the group.
    with _db(net.w) as db:
        db.query(m.ChatMember).filter(m.ChatMember.conversation_id == net.cid,
                                      m.ChatMember.user_id == net.ids["cy"]).delete()
        db.commit()
        net.got.clear()
        routes.group_calls_member_gone(db, net.ids["cy"], conversations=[net.cid])
    who, change = net.changes()
    assert who == ["ada", "dee"] and (change["n"], change["left"], change["next"]) == (8, [kn("cy")], kn("dee"))
    # An account deleted, its rows gone with it.
    with _db(net.w) as db:
        places = gc.places_of(db, net.ids["dee"])
        db.query(m.ChatGroupCallParticipant).filter_by(user_id=net.ids["dee"]).delete()
        db.query(m.ChatMember).filter_by(user_id=net.ids["dee"]).delete()
        db.commit()
        net.got.clear()
        routes.group_calls_lost_standing(db, net.ids["dee"], places)
    who, change = net.changes()
    assert who == ["ada"] and (change["n"], change["left"], change["next"]) == (9, [kn("dee")], None)


def test_somebody_taken_out_by_their_own_word_is_a_change_too(server):
    net = server
    net.start("ada")
    net.join("bob")
    with _db(net.w) as db:
        db.query(m.ChatMember).filter(m.ChatMember.conversation_id == net.cid,
                                      m.ChatMember.user_id == net.ids["bob"]).delete()
        db.commit()
    assert refused(net.alive, "bob")[0] == 404
    assert net.changes()[0] == ["ada"] and net.changes()[1]["left"] == [kn("bob")]


def test_when_the_vault_itself_was_away_nobody_leaves_the_list_and_the_keeper_stays(server):
    net = server
    net.start("ada")
    net.join("bob")
    net.alive("bob")
    net.wait(gc.STALE_SECONDS + 20)                                      # no tab was heard: it was not they who left
    assert net.alive("bob")["n"] == 2 and net.changes() is None
    assert net.list("ada")["keeper"] == kn("ada") and net.inside() == ["ada", "bob"]


# --------------------------------------------------------------------------- what passes between the tabs

def test_a_pair_message_goes_to_the_tab_of_the_named_key_and_says_whom_it_is_from(server):
    net = server
    net.start("ada")
    net.join("bob")
    net.join("cy")
    net.say("cy", type="pair", to=kn("ada"), kind="offer", number=1, key=key("cy"), half=HALF)
    assert net.frames("pair") == [("ada", {"type": "pair", "to": kn("ada"), "from": kn("cy"), "kind": "offer",
                                           "number": 1, "key": key("cy"), "half": HALF}, tab("ada"))]
    net.say("ada", type="pair", to=kn("cy"), kind="answer", number=1, half=HALF)
    assert [(f[0], f[1]["from"], f[2]) for f in net.frames("pair")] == [("cy", kn("ada"), tab("cy"))]
    assert refused(net.say, "cy", type="pair", to=kn("dee"), kind="answer", number=1, half=HALF)[0] == 409
    assert refused(net.say, "cy", type="pair", to=kn("cy"), kind="answer", number=1, half=HALF)[0] == 409
    assert refused(net.say, "cy", type="pair", to=kn("ada"), kind="offer", number=1, key=key("bob"),
                   half=HALF)[0] == 400                                  # a key other than the one it joined with
    assert refused(net.say, "dee", type="pair", to=kn("ada"), kind="answer", number=1, half=HALF)[0] == 409
    assert refused(net.say, "cy", device=tab("other"), type="pair", to=kn("ada"), kind="answer", number=1,
                   half=HALF)[0] == 409


def test_each_tab_gets_its_own_sealed_secret_and_only_from_the_keeper(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy", "dee"):
        net.join(who)
    rows = [[kn(o), sealed(o)] for o in ("bob", "cy", "gus")]            # gus is not in it (any more)
    out = net.say("ada", type="secrets", n=4, sealed=rows)
    assert out == {"n": 4, "status": "sent"}
    assert sorted(net.frames("secret")) == [
        (o, {"n": 4, "from": kn("ada"), "sealed": sealed(o)}, tab(o)) for o in ("bob", "cy")]
    assert refused(net.say, "bob", type="secrets", n=4, sealed=rows) == (409, gc.NOT_KEEPER)
    assert refused(net.say, "ada", type="secrets", n=5, sealed=rows) == (409, gc.NOT_KEEPER)
    net.leave("ada")
    assert refused(net.say, "bob", type="secrets", n=4, sealed=rows) == (409, gc.NOT_KEEPER)   # from before its turn
    net.say("bob", type="secrets", n=5, sealed=[[kn("cy"), sealed("cy")]])
    assert [f[0] for f in net.frames("secret")] == ["cy"]


def test_a_secret_for_a_list_a_moment_old_is_passed_on(server):
    net = server
    net.start("ada")
    net.join("bob")
    net.join("cy")                                                       # while the one for two was on its way
    net.say("ada", type="secrets", n=2, sealed=[[kn("bob"), sealed("bob")]])
    assert [f[1]["n"] for f in net.frames("secret")] == [2]
    [call] = net.rows(m.ChatGroupCall)
    assert call.keeper_sent == 2 and call.owed_at is not None            # it still owes the one for three
    net.say("ada", type="secrets", n=3, sealed=[[kn("bob"), sealed("bob")], [kn("cy"), sealed("cy")]])
    [call] = net.rows(m.ChatGroupCall)
    assert call.keeper_sent == 3 and call.owed_at is None


def test_a_next_in_line_found_asleep_by_somebodys_word_is_told_to_everyone(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy"):
        net.join(who)
    net.secret("cy")
    net.wait(cl.NEXT_SECONDS + 1)
    assert net.alive("ada")["n"] == 4
    who, change = net.changes()
    assert who == ["ada", "bob", "cy"] and (change["keeper"], change["next"]) == (kn("ada"), kn("cy"))


def test_a_silent_keeper_is_passed_over_and_everyone_is_told(server):
    net = server
    net.start("ada")
    net.join("bob")
    net.join("cy")
    net.wait(4)
    assert net.say("cy", type="no-secret", n=3) == {"n": 4, "status": "sent"}
    who, change = net.changes()
    assert who == ["ada", "bob", "cy"]
    assert (change["n"], change["keeper"], change["next"]) == (4, kn("bob"), kn("cy"))
    assert net.list("cy")["keeper"] == kn("bob")


def test_the_keepers_pairing_is_noted_once_for_a_change_and_only_while_it_is_the_keeper(server):
    net = server
    net.start("ada")
    net.join("bob")
    net.join("cy")

    def paired():
        return net.rows(m.ChatGroupCall)[0].keeper_paired_at
    net.say("bob", type="pair", to=kn("ada"), kind="offer", number=1, key=key("bob"), half=HALF)
    assert paired() is None
    net.wait(1)
    net.say("ada", type="pair", to=kn("bob"), kind="answer", number=1, half=HALF)
    at = paired()
    assert at is not None
    net.wait(1)
    net.say("ada", type="pair", to=kn("cy"), kind="answer", number=1, half=HALF)
    assert paired() == at
    net.wait(1)
    net.say("cy", type="no-secret", n=3)
    assert net.changes() is not None                                     # one page alone, the lone ask
    net.wait(2.5)
    net.say("cy", type="no-secret", n=4)
    assert net.changes() is not None                                     # and the next, silent, on one ask again


def test_a_page_that_has_stopped_says_so_and_another_makes_the_secret(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy"):
        net.join(who)
    assert net.say("ada", type="stopped") == {"n": 4, "status": "sent"}
    who, change = net.changes()
    assert who == ["ada", "bob", "cy"] and change["left"] == []
    assert (change["n"], change["keeper"], change["next"]) == (4, kn("bob"), kn("cy"))
    assert net.say("cy", type="stopped") == {"n": 4, "status": "sent"} and net.changes() is None      # nobody else
    net.say("bob", type="stopped")
    assert net.got == [] and [p[2] for p in net.list("ada")["people"]] == [kn("ada"), kn("bob"), kn("cy")]


def test_each_page_is_told_after_the_commit_and_the_change_before_the_steps(server, monkeypatch):
    from app.api import api_server as api
    net, stored = server, []
    plain = api._guarded_publish_many

    def publish(channel, frames):
        with _db(net.w) as other:                                        # what somebody else can read by now
            stored.append(other.get(m.ChatGroupCall, net.call_id).number)
        plain(channel, frames)
    net.start("ada")
    for who in ("bob", "cy", "dee"):
        net.join(who)
    monkeypatch.setattr(api, "_guarded_publish_many", publish)
    net.secret("bob", "cy")
    del stored[:]
    net.say("dee", type="tag", n=4, tag=OTHER_TAG)
    assert net.changes()[1]["n"] == 5 and stored and set(stored) == {5}
    said = [json.dumps(raw) for _, raw in net.got]
    assert max(i for i, s in enumerate(said) if '"change"' in s) < min(i for i, s in enumerate(said) if '"step"' in s)


def test_where_a_second_factor_is_asked_every_frame_says_so(server, monkeypatch):
    from app.core import chat as chat_core
    net = server
    monkeypatch.setattr(chat_core, "asks_second_factor", lambda db, cid: True)
    seen = {}

    def note(what):
        assert net.got, what
        for _, raw in net.got:
            assert raw["event"][socket_frames.SECOND_FACTOR_KEY] is True, (what, raw)
            seen.setdefault(raw["event"]["call_event"], what)
    net.start("ada"), note("start")
    for who in ("bob", "cy", "dee"):
        net.join(who), note("join")
    net.say("bob", type="pair", to=kn("ada"), kind="offer", number=1, key=key("bob"), half=HALF), note("pair")
    net.say("ada", type="secrets", n=4, sealed=[[kn("bob"), sealed("bob")]]), note("secrets")
    net.say("ada", type="check", kind="begin"), note("check")
    for who in ("ada", "bob", "cy"):
        net.say(who, type="tag", n=4, tag=TAG)
    net.say("dee", type="tag", n=4, tag=OTHER_TAG), note("tag")
    net.leave("dee"), note("leave")
    n = net.list("bob")["n"]
    net.secret(n=n), note("held")
    assert {"change", "pair", "secret", "check", "step", "held"} <= set(seen)


def test_somebody_taken_out_of_the_conversation_is_told_nothing_more(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy"):
        net.join(who)
    with _db(net.w) as db:
        db.query(m.ChatMember).filter_by(conversation_id=net.cid, user_id=net.ids["cy"]).delete()
        db.commit()
    net.say("ada", type="check", kind="begin")
    assert sorted(f[0] for f in net.frames("check")) == ["ada", "bob"]
    net.say("bob", type="stopped")
    assert "cy" not in (net.changes() or ([],))[0]


def test_messages_that_go_to_many_have_limits_of_their_own(net, monkeypatch):
    charged = []
    monkeypatch.setattr(routes, "_charge", lambda user, limits, **kw: charged.append(limits[2]) or True)
    net.start("ada")
    net.join("bob")
    del charged[:]
    net.say("ada", type="check", kind="begin")
    assert charged == ["chat_signal", "chat_call_check"]
    rows = [[kn(str(i)), sealed(i)] for i in range(6)]
    assert calls.limit_of_many({"type": "secrets", "n": 1, "sealed": rows}) == calls.SECRETS_LIMIT
    for other in ({"type": "secrets", "sealed": rows[:5]}, {"type": "tag", "sealed": rows}, {"type": "secrets"},
                  {"type": ["check"]}, {}, None, "check", [1]):
        assert calls.limit_of_many(other) is None


def test_a_message_whose_place_beside_it_went_away_is_carried_once_more(server, monkeypatch):
    from sqlalchemy.orm.exc import StaleDataError
    net, real, tries = server, gc.carry, []

    def carry(*a, **kw):
        out = real(*a, **kw)
        tries.append(1)
        if len(tries) == 1:
            raise StaleDataError("expected to update 1 row(s); 0 were matched")
        return out
    net.start("ada")
    net.join("bob")
    monkeypatch.setattr(gc, "carry", carry)
    assert net.say("ada", type="tag", n=2, tag=TAG) == {"n": 2, "status": "sent"} and len(tries) == 2
    assert net.rows(m.ChatGroupCall)[0].confirmed == 2


def test_the_pruner_clears_the_keys_that_nothing_else_did(server):
    net = server
    net.start("ada")
    net.join("bob")
    with _db(net.w) as db:                                               # as an older release leaves a place and a call
        db.query(m.ChatGroupCallParticipant).filter_by(user_id=net.ids["bob"]).update({"left_at": datetime.utcnow()})
        db.commit()
        gc.forget_leftovers(db, datetime.utcnow())
        db.commit()
    ada, bob = sorted(net.rows(m.ChatGroupCallParticipant), key=lambda p: p.user_id != net.ids["ada"])
    assert ada.key_name == kn("ada") and all(getattr(bob, f) is None for f in PLACE_FIELDS)
    assert net.rows(m.ChatGroupCall)[0].told_names
    with _db(net.w) as db:
        db.query(m.ChatGroupCall).filter_by(id=net.call_id).update({"state": "ended"})
        db.commit()
        gc.forget_leftovers(db, datetime.utcnow())
        db.commit()
    assert all(getattr(net.rows(m.ChatGroupCall)[0], f) is None for f in cl._CALL)


def test_the_key_of_a_call_between_two_goes_when_both_browsers_vanished(two, monkeypatch):
    two.start()
    two.answer()

    def kept(minutes):
        with _db(two.net.w) as db:
            gc.forget_leftovers(db, datetime.utcnow() + timedelta(minutes=minutes))
            db.commit()
            return db.query(m.ChatCall).one().callee_key is not None
    assert kept(9)
    with _db(two.net.w) as db:
        db.query(m.ChatCall).update({f: datetime.utcnow() - timedelta(hours=1)
                                     for f in ("created_at", "answered_at", "caller_seen_at", "callee_seen_at")})
        db.commit()
    monkeypatch.setattr(gc, "_STARTED", datetime.utcnow())
    assert kept(9)                                                       # the server is back: it heard nobody before
    monkeypatch.setattr(gc, "_STARTED", datetime.utcnow() - timedelta(minutes=11))
    assert not kept(0)


def test_while_the_server_could_hear_nobody_nobody_counts_as_silent(server, monkeypatch):
    net = server
    net.start("ada")
    for who in ("bob", "cy"):
        net.join(who)
    net.secret()
    net.wait(40)
    now = gc.datetime.utcnow()
    monkeypatch.setattr(gc, "_STARTED", now - timedelta(seconds=5))      # it started again just now
    net.alive("cy")
    assert net.changes() is None and net.list("cy")["next"] == kn("bob")
    monkeypatch.setattr(gc, "_STARTED", now - timedelta(seconds=300))
    net.alive("cy")
    assert net.changes()[1]["next"] == kn("cy")


@pytest.mark.parametrize("why", ["stopped", "marks"])
def test_nor_when_another_page_becomes_keeper_right_after(server, monkeypatch, why):
    """The next in line stays the next: that nobody heard from bob is the server's doing."""
    net = server
    net.start("ada")
    for who in ("bob", "cy", "dee"):
        net.join(who)
    net.secret()
    net.wait(40)
    monkeypatch.setattr(gc, "_STARTED", gc.datetime.utcnow() - timedelta(seconds=5))
    with _db(net.w) as db:                                               # bob is the only one who has not spoken yet
        places = db.query(m.ChatGroupCallParticipant)
        places.update({"tag_n": None, "tag": None})
        places.filter(m.ChatGroupCallParticipant.user_id != net.ids["bob"]).update({"seen_at": gc.datetime.utcnow()})
        db.commit()
    if why == "stopped":
        net.say("ada", type="stopped")
    else:
        net.say("ada", type="tag", n=4, tag=OTHER_TAG)
        with _db(net.w) as db:                                           # one page alone changes nobody for now
            db.query(m.ChatGroupCall).update({"lone_ask_at": gc.datetime.utcnow()})
            db.commit()
        for who in ("cy", "dee"):
            assert net.changes() is None
            net.say(who, type="tag", n=4, tag=TAG)
    assert net.changes()[1]["keeper"] == kn("bob")


def test_nor_is_the_keeper_when_a_page_asks_right_after(server, monkeypatch):
    net = server
    net.start("ada")
    for who in ("bob", "cy"):
        net.join(who)
    net.wait(10)
    monkeypatch.setattr(gc, "_STARTED", gc.datetime.utcnow() - timedelta(seconds=1))
    net.say("cy", type="no-secret", n=3)
    assert net.changes() is None
    monkeypatch.setattr(gc, "_STARTED", gc.datetime.utcnow() - timedelta(seconds=2))
    net.say("cy", type="no-secret", n=3)
    assert net.changes()[1]["keeper"] == kn("bob")


def test_a_page_whose_asks_changed_two_keepers_is_told_that_it_is_the_cause(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy", "dee"):
        net.join(who)
    net.secret("bob", "cy")
    with _db(net.w) as db:
        db.query(m.ChatGroupCallParticipant).filter_by(user_id=net.ids["dee"]).update({"asks_spent": cl.ASKS_EACH})
        db.commit()
    net.wait(4)
    net.say("dee", type="no-secret", n=4)
    assert sorted(net.frames("step"), key=lambda f: f[0]) == [
        (o, {"n": 4, "name": kn("dee"), "step": "cause"}, None)
        for o in ("ada", "bob", "cy", "dee")] and net.changes() is None
    assert net.list("ada")["out"] == [kn("dee")]


def test_a_page_out_of_step_is_shown_to_everyone_until_its_next_right_mark(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy", "dee"):
        net.join(who)
    net.secret("bob", "cy")
    net.say("dee", type="tag", n=4, tag=OTHER_TAG)
    steps = net.frames("step")
    assert sorted(s[0] for s in steps) == ["ada", "bob", "cy", "dee"]
    assert steps[0][1] == {"n": 5, "name": kn("dee"), "step": "out"}
    assert net.changes()[1]["keeper"] == kn("bob") and net.list("cy")["out"] == [kn("dee")]
    net.secret()
    assert net.list("cy")["out"] == []


def test_no_connection_between_browsers_in_a_call_through_the_media_server(server):
    server.start("ada")
    server.join("bob")
    with pytest.raises(HTTPException) as e:
        server.route(routes.group_call_signal, "bob", server.call_id, routes.GroupSignal(
            device=tab("bob"), to_user=str(server.ids["ada"]), to_device=tab("ada"),
            data={"type": "offer", "sdp": SDP, "gen": 1, "key": key("bob"), "half": HALF}), request=False)
    assert e.value.status_code == 409 and server.got == []


def test_nothing_of_the_keeper_goes_round_in_a_mesh(net):
    net.start("ada")
    net.join("bob")
    for message in GOOD[:5]:
        assert refused(net.say, "ada", **message) == (409, "This call goes between the browsers.")


# --------------------------------------------------------------------------- the mesh

def test_a_mesh_joins_with_full_keys_and_its_offers_carry_both(net):
    net.start("ada")
    out = net.join("bob")
    assert out["list"]["keys"] == {kn("ada"): key("ada"), kn("bob"): key("bob")}
    assert net.changes()[1]["keys"] == {kn("bob"): key("bob")}

    def signal(who, to, **data):
        return net.route(routes.group_call_signal, who, net.call_id, routes.GroupSignal(
            device=tab(who), to_user=str(net.ids[to]), to_device=tab(to), data=data), request=False)
    offer = {"type": "offer", "sdp": SDP, "gen": 1, "key": key("bob"), "half": HALF}
    signal("bob", "ada", **offer, more="dropped")
    [(_, raw)] = net.got
    assert raw["event"]["signal"] == offer
    signal("ada", "bob", type="answer", sdp=SDP, half=HALF)
    signal("ada", "bob", type="candidates", candidates=[{"candidate": ""}])
    for bad in ({"key": None}, {"half": None}, {"half": HALF[:-1]}, {"key": key("ada")}):
        assert refused(signal, "bob", "ada", **{**offer, **bad})[0] == 400
    assert refused(signal, "ada", "bob", type="answer", sdp=SDP)[0] == 400


def test_the_way_back_to_the_mesh_is_one_change_for_everyone_and_for_good(server):
    net = server
    net.start("ada")
    for who in ("bob", "cy"):
        net.join(who)
    names = [p[2] for p in net.list("ada")["people"]]
    with _db(net.w) as db:
        tell = routes._group_carried(db, gc.fall_back(db, net.call_id))
        db.commit()
        net.got.clear()
        tell()
    who, change = net.changes()
    assert who == ["ada", "bob", "cy"]
    assert change == {"n": 4, "path": "mesh", "joined": [], "left": [], "keeper": None, "next": None, "keys": {}}
    after = net.list("bob")
    assert [p[2] for p in after["people"]] == names and set(after["keys"]) == set(names)
    with _db(net.w) as db:
        assert gc.fall_back(db, net.call_id) is None
    net.join("dee")
    assert net.changes()[1]["path"] == "mesh"


def test_more_people_than_a_mesh_holds_wait_for_the_media_server(server, monkeypatch):
    server.start("ada")
    server.join("bob")
    server.join("cy")
    monkeypatch.setattr(gc, "MAX_PEOPLE", 2)
    with _db(server.w) as db:
        assert gc.fall_back(db, server.call_id) is None
        assert db.get(m.ChatGroupCall, server.call_id).path == "server"


@pytest.fixture
def small(net, monkeypatch):
    """A deployment with a media server that keeps calls of up to six between the browsers, and six in such a call."""
    net.answers, net.asked = [True], []
    monkeypatch.setattr(gc.media_server, "server", lambda settings=None: "there")
    monkeypatch.setattr(gc.media_server, "healthy_now", lambda at: net.asked.append(1) or net.answers[0])
    values = {gc.cs.CALL_SMALL_DIRECT: True}
    real = gc.cs.value
    monkeypatch.setattr(gc.cs, "value", lambda name, **kw: values[name] if name in values else real(name, **kw))
    net.values = values
    net.start("ada")
    for who in ("bob", "cy", "dee", "fay"):
        net.join(who)
    assert not net.asked, "nobody waits for the media server before it is needed"
    net.join("gus")
    return net


def _call(net):
    with _db(net.w) as db:
        c = db.get(m.ChatGroupCall, net.call_id)
        return c.path, c.room, c.fell_at


def test_the_seventh_person_moves_a_call_between_the_browsers_up_to_the_media_server(small):
    net = small
    assert _call(net) == ("mesh", None, None) and net.list("ada")["path"] == "mesh"
    out = net.join("hal")
    who, change = net.changes()
    assert (change["n"], change["path"], change["left"]) == (7, "server", [])
    assert [p[2] for p in change["joined"]] == [kn("hal")]
    assert set(who) >= {"ada", "bob", "cy", "dee", "fay", "gus"}
    # The first of the call makes the secret, the second stands by, and everyone is told both keys, the newcomer too.
    assert (change["keeper"], change["next"]) == (kn("ada"), kn("bob"))
    assert set(change["keys"]) == {kn("ada"), kn("bob")}
    assert out["list"]["path"] == "server" and set(out["list"]["keys"]) == {kn("ada"), kn("bob")}
    path, room, fell = _call(net)
    assert path == "server" and len(room) >= 20 and fell is None
    with _db(net.w) as db:
        there = gc.passage(db, _me(db, net.ids["hal"]), net.call_id, tab("hal"))
        assert (there.room, there.name) == (room, kn("hal"))
        assert gc.names_there(db, net.call_id) == dict.fromkeys(
            [kn(w) for w in ("ada", "bob", "cy", "dee", "fay", "gus", "hal")], True)
    # And it stays there when somebody leaves again.
    net.leave("hal")
    assert net.changes()[1]["path"] == "server" and _call(net)[0] == "server"


def test_a_start_where_that_call_goes_on_moves_it_up_too(small):
    net = small
    out = net.start("hal")
    assert out["list"]["path"] == "server" and _call(net)[0] == "server"


def test_with_the_media_server_gone_the_seventh_is_told_that_the_call_is_full(small):
    net = small
    net.answers[0] = False
    assert refused(net.join, "hal") == (409, gc.FULL_AT.format(6) + gc.AWAY_WHY)
    assert _call(net) == ("mesh", None, None)
    net.join("gus", again="b")                       # who is in it already comes back all the same
    net.answers[0] = True
    assert net.join("hal")["list"]["path"] == "server", "and once it answers, the next to try moves it"


@pytest.mark.parametrize("why", ["fell", "few", "none", "off"])
def test_what_does_not_move_up(small, monkeypatch, why):
    net = small
    if why == "fell":
        with _db(net.w) as db:                       # it had gone up, and that server went away
            db.get(m.ChatGroupCall, net.call_id).fell_at = datetime.utcnow()
            db.commit()
    elif why == "few":
        net.values[gc.cs.CALL_SERVER_PEOPLE] = 6
    elif why == "off":                               # direct only because that server was gone at its start
        net.values[gc.cs.CALL_SMALL_DIRECT] = False
    else:
        monkeypatch.setattr(gc.media_server, "server", lambda settings=None: None)
    said = gc.FULL_AT.format(6) + (gc.FELL_WHY if why == "fell" else "")
    assert refused(net.join, "hal") == (409, said) and _call(net)[:2] == ("mesh", None)
    with _db(net.w) as db:
        assert gc.most(db.get(m.ChatGroupCall, net.call_id)) == 6


def test_a_call_from_before_the_update_does_not_move_up(net, monkeypatch, before):
    real = gc.cs.value
    monkeypatch.setattr(gc.cs, "value", lambda name, **kw: name == gc.cs.CALL_SMALL_DIRECT or real(name, **kw))
    monkeypatch.setattr(gc.media_server, "server", lambda settings=None: "there")
    monkeypatch.setattr(gc.media_server, "healthy_now", lambda at: True)
    net.start("ada", media=None)
    for who in ("bob", "cy", "dee", "fay", "gus"):
        net.join(who, media=None)
    assert refused(net.join, "hal", media=None) == (409, gc.FULL_AT.format(6)) and _call(net) == (None, None, None)


def test_the_card_of_a_call_that_can_move_up_does_not_say_it_is_full(small):
    with _db(small.w) as db:
        assert gc.call_dict(db, db.get(m.ChatGroupCall, small.call_id))["max_people"] == 10


def test_a_call_that_fell_back_is_marked_so_for_good(server):
    server.start("ada")
    server.join("bob")
    with _db(server.w) as db:
        gc.fall_back(db, server.call_id)
        db.commit()
    assert _call(server)[0] == "mesh" and _call(server)[2] is not None


def test_a_full_call_through_the_media_server_blames_nothing_on_it(server, monkeypatch):
    """Somebody else moved the call up while this person's page was told that the media server does not answer."""
    real = gc.cs.value
    monkeypatch.setattr(gc.cs, "value", lambda name, **kw: 2 if name == gc.cs.CALL_SERVER_PEOPLE else real(name, **kw))
    monkeypatch.setattr(gc, "_server_answers", lambda *a: False)
    server.start("ada")
    server.join("bob")
    assert refused(server.join, "cy") == (409, gc.FULL_AT.format(2))


def test_an_earlier_release_beside_this_one_reads_and_writes_the_calls_without_the_new_column(net):
    """It names the columns it knows, and none of the others may be missed by the database."""
    from sqlalchemy import insert, select
    calls = m.ChatGroupCall.__table__
    known = [c for c in calls.columns if c.name != "fell_at"]
    with _db(net.w) as db:
        new = uuid.uuid4()
        db.execute(insert(calls).values({c: v for c, v in (
            (calls.c.id, new), (calls.c.conversation_id, uuid.UUID(str(net.cid))), (calls.c.kind, "audio"),
            (calls.c.state, "ended"), (calls.c.created_at, datetime.utcnow()))}))
        assert db.execute(select(*known).where(calls.c.id == new)).one().state == "ended"
        assert db.get(m.ChatGroupCall, new).fell_at is None


@pytest.mark.parametrize("direct, answers, path", [
    (False, True, "server"), (False, False, "mesh"), (True, True, "mesh")])
def test_which_way_a_new_call_goes(monkeypatch, direct, answers, path):
    monkeypatch.setattr(gc.media_server, "server", lambda settings=None: "there")
    monkeypatch.setattr(gc.media_server, "healthy_now", lambda at: answers)
    monkeypatch.setattr(gc.cs, "value", lambda name, **kw: {gc.cs.CALL_SMALL_DIRECT: direct}[name])
    assert gc._path_of_new_call() == path


def test_a_page_that_hears_nothing_moves_the_call_only_when_the_media_server_does_not_answer(server, monkeypatch):
    from app.api import media_passage_router as passages
    net, answers, followed = server, [True], []
    monkeypatch.setattr(passages.media_server, "server", lambda settings=None: "there")
    monkeypatch.setattr(passages.media_server, "healthy_now", lambda at: answers[0])
    monkeypatch.setattr(passages.WATCH, "changed", lambda call_id, room=None: followed.append(str(call_id)))
    net.start("ada")
    net.join("bob")
    followed.clear()

    def silent(who):
        return net.route(passages.nothing_heard, who, net.call_id, routes.CallDevice(device=tab(who)), request=False)
    assert silent("bob") == {"alive": True, "path": "server"} and net.got == []
    assert refused(silent, "cy")[0] in (404, 409)                                # not in the call
    answers[0] = False
    monkeypatch.setattr(gc, "MAX_PEOPLE", 1)                                     # more than the browsers hold: it waits
    assert silent("bob") == {"alive": False, "path": "server"} and net.got == []
    monkeypatch.setattr(gc, "MAX_PEOPLE", 6)
    assert silent("bob") == {"alive": False, "path": "mesh"}
    who, change = net.changes()
    assert who == ["ada", "bob"] and (change["path"], change["n"]) == ("mesh", 3)
    assert followed == [str(net.call_id)]                                        # and its room is closed when it can be
    assert silent("ada") == {"alive": False, "path": "mesh"} and net.got == []   # a moment later: said, not refused


def test_what_the_media_server_is_told_of_a_place(server):
    """A room and a name that say nothing, what the settings let it send, and only while the place is held."""
    net = server
    net.start("ada")
    net.join("bob")
    with _db(net.w) as db:
        me, call = _me(db, net.ids["bob"]), db.get(m.ChatGroupCall, net.call_id)
        place = gc.passage(db, me, str(net.call_id), tab("bob"))
        assert place.name == kn("bob") and place.room == call.room and str(net.call_id) not in place.room
        assert place.people == 2 * gc.most(call) and place.hears and "microphone" in place.sources
        assert gc.names_there(db, net.call_id) == {kn("ada"): True, kn("bob"): True}
        with pytest.raises(chat.ChatError, match="this window"):                 # another tab of the same person
            gc.passage(db, me, str(net.call_id), tab("cy"))
    net.leave("bob")
    with _db(net.w) as db:
        with pytest.raises(chat.ChatError):
            gc.passage(db, _me(db, net.ids["bob"]), str(net.call_id), tab("bob"))
        assert gc.names_there(db, net.call_id) == {kn("ada"): True}
    net.leave("ada")
    with _db(net.w) as db:
        room = gc.room_of(db, net.call_id)
        assert room and gc.names_there(db, net.call_id) is None and str(net.call_id) in gc.rooms_there(db)
        gc.room_closed(db, net.call_id, "another")
        assert gc.room_of(db, net.call_id) == room
        gc.room_closed(db, net.call_id, room)
        db.commit()
        assert gc.room_of(db, net.call_id) is None and gc.rooms_there(db) == []


# --------------------------------------------------------------------------- the check

def test_a_check_is_numbered_told_to_all_and_joined_by_a_second_press(net):
    net.start("ada")
    net.join("bob")
    net.join("cy")
    assert net.say("ada", type="check", kind="begin") == {"round": 1, "status": "sent"}
    assert sorted(net.frames("check")) == [(o, {"kind": "round", "round": 1, "from": kn("ada")}, None)
                                           for o in ("ada", "bob", "cy")]
    assert net.say("bob", type="check", kind="begin") == {"round": 1, "status": "sent"} and net.got == []
    net.say("bob", type="check", kind="promise", round=1, promise=value(64))
    assert sorted(net.frames("check")) == [(o, {"kind": "promise", "round": 1, "promise": value(64),
                                                "from": kn("bob")}, tab(o)) for o in ("ada", "cy")]
    assert refused(net.say, "bob", type="check", kind="value", round=2, value=value(43)) == (409, gc.CHECK_OVER)
    net.say("bob", type="check", kind="value", round=1, value=value(43))
    net.join("dee")                                                      # the list changed: that round is over
    assert refused(net.say, "cy", type="check", kind="value", round=1, value=value(43)) == (409, gc.CHECK_OVER)
    net.say("cy", type="check", kind="different", round=1, name=kn("bob"))       # what was seen still counts
    assert sorted(f[0] for f in net.frames("check")) == ["ada", "bob", "dee"]
    assert refused(net.say, "cy", type="check", kind="different", round=1, name=kn("cy"))[0] == 409
    assert refused(net.say, "cy", type="check", kind="different", round=1, name=kn("gus"))[0] == 409
    assert net.say("cy", type="check", kind="begin")["round"] == 2
    assert net.say("bob", type="check", kind="begin", after=1)["round"] == 2      # the one before is over there
    assert net.say("bob", type="check", kind="begin", after=2)["round"] == 3      # this one is


def test_nobody_uses_up_the_others_checks_not_even_by_joining_again(net):
    net.start("ada")
    net.join("bob")
    for i in range(1, cl.ROUNDS_EACH + 1):
        assert net.say("bob", type="check", kind="begin")["round"] == i
        net.wait(11)
        if i == 3:
            net.leave("bob")
            net.join("bob", again="2")
    assert refused(net.say, "bob", type="check", kind="begin") == (429, gc.ROUNDS_USED)
    assert net.say("ada", type="check", kind="begin")["round"] == 6


def test_a_call_of_more_than_six_is_not_checked(net, monkeypatch):
    monkeypatch.setattr(gc, "MAX_PEOPLE", 7)
    net.start("ada")
    for who in ("bob", "cy", "dee", "fay", "gus"):
        net.join(who)
    net.say("ada", type="check", kind="begin")
    net.join("hal")
    assert refused(net.say, "ada", type="check", kind="begin") == (409, gc.TOO_LARGE)


# --------------------------------------------------------------------------- nothing stays

def test_nothing_of_the_keys_stays_once_a_place_or_the_call_ends(server):
    net = server
    net.start("ada")
    net.join("bob")
    net.join("cy")
    net.secret("bob")
    net.say("cy", type="tag", n=3, tag=OTHER_TAG)
    net.say("cy", type="check", kind="begin")
    net.leave("cy")
    [cy] = [p for p in net.rows(m.ChatGroupCallParticipant) if p.user_id == net.ids["cy"]]
    assert {f: getattr(cy, f) for f in PLACE_FIELDS if getattr(cy, f) is not None} == {"rounds_begun": 1}
    net.leave("ada")
    net.leave("bob")
    [call] = net.rows(m.ChatGroupCall)
    assert call.state == "ended" and {f for f in cl._CALL if getattr(call, f) is not None} == set()
    for p in net.rows(m.ChatGroupCallParticipant):
        assert all(getattr(p, f) is None for f in PLACE_FIELDS)


def test_the_fields_that_are_cleared_are_all_the_fields_there_are():
    """A column added to either table for the keys must be cleared too, or be named here as one that stays."""
    before = {"id", "call_id", "user_id", "device", "joined_at", "inside_at", "seen_at", "sharing_at", "left_at"}
    assert {c.name for c in m.ChatGroupCallParticipant.__table__.columns} == before | set(PLACE_FIELDS)
    stay = {"id", "conversation_id", "started_by", "kind", "state", "created_at", "ended_at", "media", "number", "path",
            "round",
            # The media server's room: cleared once that server has closed it (group_calls.room_closed).
            "room",
            # That the call had to leave the media server: it does not go there again.
            "fell_at"}
    assert {c.name for c in m.ChatGroupCall.__table__.columns} == stay | set(cl._CALL)


def test_every_new_column_is_added_to_a_database_an_earlier_release_made():
    """The columns of the three tables that 0.40.0 did not make are each added by a statement of their own."""
    source = (ROOT / "app/api/api_server.py").read_text(encoding="utf-8")
    made = {"chat_calls": ("media", "callee_key", "round", "round_at"),
            "chat_group_calls": ("media", "number", "path", "round", "room", "fell_at") + cl._CALL,
            "chat_group_call_participants": PLACE_FIELDS}
    kinds = {"INTEGER": "INTEGER", "TEXT": "TEXT", "BOOLEAN": "BOOLEAN", "DATETIME": "TIMESTAMP"}
    for table, columns in made.items():
        for name in columns:
            column = m.Base.metadata.tables[table].columns[name]
            assert column.nullable and column.server_default is None
            kind = kinds.get(str(column.type), str(column.type))
            assert f'"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {kind}"' in source, (table, name)


# --------------------------------------------------------------------------- calls between two

class Pair:
    def __init__(self, w, net):
        self.w, self.net = w, net
        net.cid, _ = _direct(w, w.ada, w.bob)

    def start(self, media=V1):
        out = self.net.route(routes.start_call, "ada", self.net.cid,
                             routes.CallStart(kind="audio", device=tab("ada"), media=media))
        self.net.call_id = uuid.UUID(out["call"]["id"])
        return out["call"]

    def answer(self, media=V1, k=key("bob")):
        return self.net.route(routes.answer_call, "bob", self.net.call_id,
                              routes.CallDevice(device=tab("bob"), media=media, key=k), request=False)["call"]

    def signal(self, who, **data):
        return self.net.route(routes.call_signal, who, self.net.call_id,
                              routes.CallSignal(device=tab(who), data=data), request=False)

    def say(self, who, **data):
        return self.net.route(routes.call_keys_message, who, self.net.call_id,
                              routes.CallSignal(device=tab(who), data=data), request=False)

    def alive(self, who):
        return self.net.route(routes.call_alive, who, self.net.call_id, routes.CallDevice(device=tab(who)))["call"]

    def row(self):
        with _db(self.w) as db:
            return db.get(m.ChatCall, self.net.call_id)


@pytest.fixture
def two(net, monkeypatch):
    from app.core import push_notices as notices
    monkeypatch.setattr(routes, "_after", lambda *a: None)
    for name in ("after_ring", "after_answer", "after_call_end", "session_of"):
        monkeypatch.setattr(notices, name, lambda *a, **k: None, raising=False)
    monkeypatch.setattr(calls, "datetime", gc.datetime)
    return Pair(net.w, net)


def test_the_answer_brings_the_callers_page_the_key_and_a_lost_one_is_read_again(two):
    assert two.start()["media"] == V1
    assert refused(two.answer, k=None)[0] == 400
    two.answer()
    assert {f[0]: f[1] for f in two.net.frames("answered")} == {"ada": {"key": key("bob")}, "bob": None}
    assert two.alive("ada")["peer_key"] == key("bob") and two.alive("bob")["peer_key"] is None
    two.net.route(routes.end_call, "ada", two.net.call_id, routes.CallDevice(device=tab("ada")))
    assert two.row().state == "ended" and two.row().callee_key is None


@pytest.mark.parametrize("old, words", [("caller", ck.OLD_CALLER), ("callee", ck.OLD_PAGE)])
def test_an_answer_between_an_old_page_and_a_new_one_ends_the_call_and_both_are_told(two, before, old, words):
    two.start(**({"media": None} if old == "caller" else {}))
    before()
    assert refused(two.answer, **({"media": None, "k": None} if old == "callee" else {})) == (409, words)
    row = two.row()
    assert (row.state, row.outcome, row.callee_device, row.callee_key) == ("ended", "failed", None, None)
    assert {f[0]: f[1] for f in two.net.frames("ended")} == {"ada": {"old": old}, "bob": None}
    assert not two.net.frames("answered")
    assert two.start()["media"] == V1                                    # reloaded, and called again at once


def test_a_call_from_before_the_update_goes_on_as_it_was(two, before):
    assert "media" not in two.start(media=None)
    two.answer(media=None, k=None)
    before()
    assert two.alive("ada")["state"] == "active"
    two.signal("ada", type="offer", sdp=SDP)                             # no keys are asked for
    two.signal("bob", type="answer", sdp=SDP)
    assert refused(two.say, "ada", type="check", kind="begin")[0] == 409


def test_a_page_from_before_the_update_neither_starts_nor_answers_nor_rings_on(two, before):
    two.start(media=None)                                                # rung just before the update
    before()
    assert refused(two.answer, media=None, k=None) == (409, ck.OLD_PAGE)
    assert two.row().state == "ended"
    assert refused(two.start, media=None) == (409, ck.OLD_PAGE)


def test_an_offer_and_its_answer_carry_their_keys_or_are_refused(two):
    two.start()
    two.answer()
    offer = {"type": "offer", "sdp": SDP, "gen": 3, "key": key("ada"), "half": HALF}
    two.signal("ada", **offer)
    [(_, raw)] = two.net.got
    assert raw["event"]["signal"] == offer
    two.signal("bob", type="answer", sdp=SDP, half=HALF, key=key("bob"))
    assert two.net.got[0][1]["event"]["signal"] == {"type": "answer", "sdp": SDP, "half": HALF}
    two.signal("bob", type="restart")
    two.signal("ada", type="candidate", candidate={"candidate": ""}, gen=3)
    for bad in ({"key": None}, {"half": None}, {"key": key("ada") + "A"}, {"half": [HALF]}, {"gen": 0}):
        assert refused(two.signal, "ada", **{**offer, **bad})[0] == 400
    assert refused(two.signal, "bob", type="answer", sdp=SDP)[0] == 400


def test_a_browser_that_cannot_take_the_call_tells_the_caller_and_the_ring_goes_on(two):
    two.start()
    def can(who, yes):
        return two.net.route(routes.call_can_take, who, two.net.call_id,
                             routes.CallCanTake(device=tab(who), can=yes), request=False)
    can("bob", False)
    assert two.net.frames("can_take") == [("ada", {"can": False}, tab("ada"))]
    can("bob", True)
    assert two.net.frames("can_take") == [("ada", {"can": True}, tab("ada"))]
    assert refused(can, "ada", False)[0] == 403 and refused(can, "cy", False)[0] == 404
    assert two.row().state == "ringing"
    two.answer()
    two.net.frames("can_take")
    # Said too late: nobody is told, and the page did nothing wrong.
    assert can("bob", False) == {"status": "over"} and two.net.frames("can_take") == []
    assert refused(can, "cy", False)[0] == 404


def test_the_check_between_two_has_one_number_and_one_list_for_both(two):
    two.start()
    assert refused(two.say, "ada", type="check", kind="begin")[0] == 409           # not answered yet
    two.answer()
    assert two.say("ada", type="check", kind="begin")["round"] == 1
    said = two.net.frames("check")
    assert sorted((f[0], f[2]) for f in said) == [("ada", tab("ada")), ("bob", tab("bob"))]
    assert said[0][1] == said[1][1] == {"kind": "round", "round": 1, "people": [
        [str(two.net.ids["ada"]), "ada"], [str(two.net.ids["bob"]), "bob"]]}
    assert two.say("bob", type="check", kind="begin")["round"] == 1 and two.net.got == []
    two.say("bob", type="check", kind="promise", round=1, promise=value(64))
    assert two.net.frames("check") == [("ada", {"kind": "promise", "round": 1, "promise": value(64)}, tab("ada"))]
    assert refused(two.say, "bob", type="check", kind="value", round=2, value=value(43))[0] == 409
    assert refused(two.say, "bob", type="tag", n=1, tag=TAG)[0] == 400
    assert refused(two.say, "cy", type="check", kind="begin")[0] == 404
    assert two.say("bob", type="check", kind="begin", after=1)["round"] == 2
    assert two.say("ada", type="check", kind="begin", after=1)["round"] == 2
    for i in range(3, calls.MAX_ROUNDS + 1):
        two.net.wait(11)
        two.alive("ada"), two.alive("bob")
        assert two.say("ada", type="check", kind="begin")["round"] == i
    two.net.wait(11)
    assert refused(two.say, "ada", type="check", kind="begin")[0] == 429
