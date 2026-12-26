"""The waiting room of a call, offline on a real database (app/core/group_calls.py enter).

  * whoever waits outside is not on the numbered list: nobody's page gives them a key, the media server sends them
    nothing, and only the people in the call learn that they wait;
  * they are in once their own tab says that it is ready: one change, one row in the history, and the others are rung if
    they are the first;
  * a call nobody ever was in leaves nothing: no ring, no line, no missed call;
  * their place is kept, also in a full call, for a minute and no longer; one for a person; and after three that came to
    nothing the next is given a minute later;
  * the seventh person of a call between the browsers waits outside, and it moves up only when they come in;
  * a page that does not say that it waits, and a release that does not know of it, are in at once.

Two at once: tests/test_call_keys_pg.py. In real browsers: tests/test_ui_call_waiting_room.py.
"""
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_call_keys_server import (TAG, V1, _call, key, kn, net, refused, sealed, server, small)  # noqa: E402,F401
from test_chat_core import _db, _me, room  # noqa: E402,F401
from test_group_calls_core import _lines, _server_up_for_long, tab, team  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.api import chat_router as routes  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import group_calls as gc  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import push_notices  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def rung(monkeypatch):
    """The notices sent to people's devices: [(kind, whose act, to whom)]."""
    jobs = []
    monkeypatch.setattr(push_notices, "later", lambda job: jobs.append((job.kind, job.actor_id, set(job.recipients))))
    return jobs


def start(net, who, again="", device=None):
    out = net.route(routes.start_group_call, who, net.cid, routes.CallStart(
        kind="audio", device=device or tab(who), media=V1, key=key(who, again), waits=True))
    net.call_id = uuid.UUID(out["call"]["id"])
    return out


def wait(net, who, again="", device=None):
    return net.route(routes.join_group_call, who, net.call_id, routes.CallDevice(
        device=device or tab(who), media=V1, key=key(who, again), waits=True))


def enter(net, who, device=None):
    return net.route(routes.enter_group_call, who, net.call_id, routes.CallDevice(device=device or tab(who)))


def leave(net, who, device=None):
    return net.route(routes.leave_group_call, who, net.call_id, routes.CallDevice(device=device or tab(who)))


def told(net, event, field="waits"):
    """Who was told of ``event`` in the last request: {person: (whose, what)}."""
    out = {}
    for channel, raw in net.got:
        for n, uid in net.ids.items():
            frame = _frame(uid, channel, raw)
            if frame and frame.get("call_event") == event:
                out[n] = (_who(net, frame.get("actor_id")), frame.get(field))
    return out


def _frame(uid, channel, raw):
    from app.core import socket_frames
    got = socket_frames.frame_for(socket_frames.Viewer(str(uid), False, False), channel, raw)
    return got and got["event"]


def _who(net, uid):
    return next((n for n, i in net.ids.items() if str(i) == str(uid)), None)


def history(net):
    """The group calls' rows of the audit log: [(action, outcome, person)]."""
    with _db(net.w) as db:
        rows = db.query(m.AuditLog).filter(m.AuditLog.action.like("chat_group_call%")).order_by(
            m.AuditLog.timestamp, m.AuditLog.id).all()
        return [(r.action, (r.details or {}).get("outcome"), _who(net, r.user_id)) for r in rows]


def lines(net):
    with _db(net.w) as db:
        return db.query(m.ChatMessage).filter(m.ChatMessage.conversation_id == uuid.UUID(str(net.cid)),
                                              m.ChatMessage.kind != "text").count()


def names_there(net):
    with _db(net.w) as db:
        return gc.names_there(db, net.call_id)


def passage(net, who, device=None):
    with _db(net.w) as db:
        return gc.passage(db, _me(db, net.ids[who]), str(net.call_id), device or tab(who))


def card(net, who):
    return net.route(routes.current_group_call, who, net.cid, request=False)["call"]


# --------------------------------------------------------------------------- outside

def test_whoever_waits_outside_is_given_nothing_and_only_the_people_in_the_call_know(server):
    net = server
    net.start("ada")
    net.join("bob")
    before = net.list("ada")
    out = wait(net, "cy")
    assert net.changes() is None and out.get("list") is None and out["call"]["you_in"] is False
    assert out["call"]["you_wait"] is True and out["call"]["joining"] == [] and len(out["call"]["people"]) == 2
    assert all("device" not in p or p["device"] is None for p in out["call"]["people"])
    assert told(net, "waiting") == {"ada": ("cy", True), "bob": ("cy", True)}
    assert told(net, "joined", "count") == {}
    after = net.list("ada")
    assert (after["n"], after["people"]) == (before["n"], before["people"])
    # The media server: with a name of their own, to hear nobody.
    assert passage(net, "cy").hears is False and passage(net, "bob").hears is True
    assert names_there(net) == {kn("ada"): True, kn("bob"): True, kn("cy"): False}
    # Those inside read who comes; everybody else sees two people in a call.
    assert net.alive("ada")["joining"] == [str(net.ids["cy"])]
    seen = card(net, "dee")
    assert len(seen["people"]) == 2 and seen["joining"] == [] and seen["you_wait"] is False
    # No request of the call's insides is theirs, and no secret can be sent to them.
    assert refused(net.list, "cy")[0] == 409
    assert refused(net.say, "cy", type="no-secret", n=before["n"])[0] == 409
    net.got.clear()
    try:
        net.say("ada", type="secrets", n=before["n"], sealed=[[kn("cy"), sealed("cy")]])
    except routes.HTTPException:
        pass
    assert net.frames("secret") == []
    assert ("chat_group_call_joined", "joined", "cy") not in history(net)


def test_the_secret_does_not_wait_for_whoever_waits_outside(server):
    """They have no key on the list and get no secret, so everybody in the call holds it without them."""
    server.start("ada")
    server.join("bob")
    wait(server, "cy")
    server.say("ada", type="secrets", n=2, sealed=[[kn("bob"), sealed("bob")]])
    server.say("ada", type="tag", n=2, tag=TAG)
    server.say("bob", type="tag", n=2, tag=TAG)
    assert {f[0] for f in server.frames("held")} == {"ada", "bob"}


def test_once_their_tab_is_ready_they_are_in_as_one_change(server, rung):
    net = server
    net.start("ada")
    net.join("bob")
    wait(net, "cy")
    rung.clear()
    out = enter(net, "cy")
    who, change = net.changes()
    assert who == ["ada", "bob", "cy"] and [p[2] for p in change["joined"]] == [kn("cy")] and change["left"] == []
    assert change["n"] == 3 and out["list"]["n"] == 3 and out["call"]["you_in"] and not out["call"]["you_wait"]
    assert told(net, "joined", "count")["ada"] == ("cy", 3) and told(net, "started", "count") == {}
    assert passage(net, "cy").hears is True and names_there(net)[kn("cy")] is True
    assert history(net)[-1] == ("chat_group_call_joined", "joined", "cy")
    # The same again, its answer was lost: nothing changes, nobody is told, and the history has them once.
    again = enter(net, "cy")
    assert again["list"]["n"] == 3 and net.got == [] and len([h for h in history(net) if h[2] == "cy"]) == 1


@pytest.mark.parametrize("who, device", [("cy", "dee"), ("dee", None)])
def test_only_the_tab_that_waits_can_say_that_it_is_ready(server, who, device):
    net = server
    net.start("ada")
    wait(net, "cy")
    assert refused(enter, net, who, device=device and tab(device)) == (409, gc.WAIT_OVER)
    assert net.list("ada")["n"] == 1 and names_there(net)[kn("cy")] is False


def test_somebody_who_leaves_or_goes_to_another_call_while_outside_was_never_there(server):
    net = server
    net.start("ada")
    wait(net, "cy")
    leave(net, "cy")
    assert told(net, "waiting") == {"ada": ("cy", False)} and net.changes() is None and told(net, "left") == {}
    assert names_there(net) == {kn("ada"): True} and net.alive("ada")["joining"] == []
    assert [h for h in history(net) if h[2] == "cy"] == []
    assert refused(enter, net, "cy") == (409, gc.WAIT_OVER)


# --------------------------------------------------------------------------- the first person

def test_the_others_are_rung_when_the_first_person_is_in_and_not_before(server, rung):
    net = server
    out = start(net, "ada")
    assert out["call"]["you_wait"] and net.got == [] and history(net) == [] and card(net, "bob") is None
    assert [j for j in rung if j[0] == push_notices.GROUP_STARTED] == []
    net.wait(5)
    enter(net, "ada")
    everyone = {str(i) for i in net.ids.values()}
    assert set(told(net, "started", "count")) == set(net.ids) - {"ada"}
    [(_, actor, people)] = [j for j in rung if j[0] == push_notices.GROUP_STARTED]
    assert actor == str(net.ids["ada"]) and people >= everyone - {str(net.ids["ada"])}
    assert history(net) == [("chat_group_call_joined", "started", "ada")]
    assert len(card(net, "bob")["people"]) == 1


def test_who_comes_in_first_is_who_started_it(server, rung):
    """Two press at the same moment; the second is ready before the first."""
    net = server
    start(net, "ada")
    start(net, "bob")
    enter(net, "bob")
    [call] = net.rows(m.ChatGroupCall)
    assert call.started_by == net.ids["bob"] and [j[1] for j in rung if j[0] == push_notices.GROUP_STARTED] == [
        str(net.ids["bob"])]
    enter(net, "ada")
    assert told(net, "started", "count") == {}
    assert history(net) == [("chat_group_call_joined", "started", "bob"), ("chat_group_call_joined", "joined", "ada")]


def test_a_page_that_does_not_wait_is_the_first_of_a_call_somebody_waits_outside_of(server, rung):
    net = server
    start(net, "ada")
    net.join("bob")
    assert set(told(net, "started", "count")) == set(net.ids) - {"bob"}
    assert history(net) == [("chat_group_call_joined", "started", "bob")]


@pytest.mark.parametrize("how", ["leaves", "runs out", "pruner"])
def test_a_call_nobody_ever_was_in_leaves_nothing(server, rung, how):
    net = server
    before = lines(net)
    start(net, "ada")
    rung.clear()
    if how == "leaves":
        leave(net, "ada")
    else:
        net.wait(gc.ABANDONED_SECONDS + 1)
        with _db(net.w) as db:
            now = gc.datetime.utcnow()
            ended = gc.abandoned(db, now) if how == "pruner" else [gc.take_out(db, net.call_id, now)] and []
            db.commit()
        assert ended == []
    [call] = net.rows(m.ChatGroupCall)
    assert call.state == gc.ENDED and history(net) == [] and lines(net) == before and net.got == [] and rung == []


def test_the_missed_call_stays_missed_for_whoever_only_waited(server, rung):
    net = server
    before = lines(net)
    net.start("ada")
    wait(net, "cy")
    rung.clear()
    leave(net, "ada")
    assert told(net, "ended", "count").keys() == net.ids.keys(), "also whoever waits is told that it is over"
    [(_, _, missed)] = [j for j in rung if j[0] == push_notices.GROUP_MISSED]
    assert str(net.ids["cy"]) in missed and str(net.ids["ada"]) not in missed
    assert all(p.left_at is not None for p in net.rows(m.ChatGroupCallParticipant))
    assert refused(enter, net, "cy") == (409, gc.ENDED_TEXT) and lines(net) == before + 1
    with _db(net.w) as db:
        assert gc.live_place(db, net.ids["cy"]) is None


def test_the_ring_on_their_other_devices_stops_at_the_press(server, rung):
    net = server
    net.start("ada")
    rung.clear()
    wait(net, "cy")
    assert [(j[0], j[2]) for j in rung] == [(push_notices.ANSWERED, {str(net.ids["cy"])})]


# --------------------------------------------------------------------------- the place

def test_a_place_outside_is_kept_in_a_full_call_and_for_a_minute(server, monkeypatch):
    net = server
    real = gc.cs.value
    monkeypatch.setattr(gc.cs, "value", lambda name, **kw: 2 if name == gc.cs.CALL_SERVER_PEOPLE else real(name, **kw))
    net.start("ada")
    wait(net, "bob")
    assert refused(wait, net, "cy") == refused(net.join, "cy") == (409, gc.FULL_AT.format(2))
    net.wait(gc.WAIT_SECONDS - 1)
    net.alive("ada")
    net.route(routes.group_call_alive, "bob", net.call_id, routes.GroupAlive(device=tab("bob")))
    assert refused(wait, net, "cy")[0] == 409
    net.wait(1)                                    # however often its tab was heard from
    wait(net, "cy")
    assert refused(enter, net, "bob") == (409, gc.WAIT_OVER)
    enter(net, "cy")
    assert net.inside() == ["ada", "cy"]


def test_one_person_has_one_place_outside(server):
    net = server
    net.start("ada")
    wait(net, "cy")
    wait(net, "cy", again="2", device=tab("other"))
    assert names_there(net) == {kn("ada"): True, kn("cy", "2"): False}
    assert refused(enter, net, "cy") == (409, gc.WAIT_OVER)
    enter(net, "cy", device=tab("other"))


def ran_out(net, who, times):
    for _ in range(times):
        wait(net, who)
        net.wait(gc.WAIT_SECONDS)
        net.alive("ada")


def test_a_minute_counts_from_the_end_of_the_last_try_and_not_from_when_it_was_noticed(server):
    net = server
    net.start("ada")
    ran_out(net, "cy", 2)
    wait(net, "cy")
    net.wait(gc.WAIT_SECONDS + 50)                 # it ended 50 seconds ago, and nobody has looked since
    assert refused(wait, net, "cy") == (429, gc.RAN_OUT.format(3, 10))
    net.wait(10)
    wait(net, "cy")


def test_whoever_was_in_the_call_is_not_counted_as_run_out_however_often(server):
    net = server
    net.start("ada")
    for _ in range(3):
        wait(net, "cy")
        enter(net, "cy")
        for _ in range(5):
            net.wait(gc.WAIT_SECONDS // 4)
            net.alive("ada")
            net.alive("cy")
        leave(net, "cy")
    wait(net, "cy")


def test_the_line_in_the_chat_counts_who_was_in_the_call_and_not_who_waited(server):
    net = server
    net.start("ada")
    net.join("bob")
    wait(net, "cy")
    leave(net, "cy")
    wait(net, "dee")
    net.leave("ada")
    net.leave("bob")
    [line] = _lines(net.w, uuid.UUID(str(net.cid)))
    assert line["call"]["people"] == 2


def test_whoever_waits_is_given_the_relays_servers(server, monkeypatch):
    """The connection to the media server is made outside, and may need the relay."""
    relay = [{"urls": ["turn:relay.example"]}]
    monkeypatch.setattr(routes.calls, "ice_servers", lambda user, relay=False, _r=relay: _r)
    monkeypatch.setattr(routes.calls, "relay_seconds", lambda: 600)
    net = server
    net.start("ada")
    out = wait(net, "cy")
    assert (out["ice_servers"], out["ice_seconds"]) == (relay, 600)


def test_after_three_that_ran_out_the_next_try_comes_a_minute_later(server):
    net = server
    net.start("ada")
    ran_out(net, "cy", 3)
    assert refused(wait, net, "cy") == (429, gc.RAN_OUT.format(3, 60))
    wait(net, "dee")                               # it is theirs alone
    net.wait(20)
    net.alive("ada")
    assert refused(wait, net, "cy") == (429, gc.RAN_OUT.format(3, 40))
    assert history(net)[-1][:2] == ("chat_group_call_refused", None)
    net.wait(40)
    net.alive("ada")
    wait(net, "cy")
    enter(net, "cy")


@pytest.mark.parametrize("how", ["leave", "again", "in"])
def test_what_is_not_counted_as_run_out(server, how):
    """Leaving, trying again after the page showed an error, a reload; and coming in ends the count."""
    net = server
    net.start("ada")
    ran_out(net, "cy", 2)
    wait(net, "cy")
    net.wait(30)
    if how == "leave":
        leave(net, "cy")
    elif how == "in":
        enter(net, "cy")
        leave(net, "cy")
    net.wait(40 if how != "again" else 0)
    net.alive("ada")
    for _ in range(3):
        wait(net, "cy")


def test_somebody_who_waits_is_in_a_call_for_a_minute_at_most(server):
    net = server
    net.start("ada")
    wait(net, "cy")
    with _db(net.w) as db:
        at = gc.datetime.utcnow()
        assert gc.live_place(db, net.ids["cy"], at) is not None
        assert gc.live_place(db, net.ids["cy"], at + timedelta(seconds=gc.WAIT_SECONDS + 1)) is None


def test_another_window_waits_while_the_one_before_stays_in(server):
    net = server
    net.start("ada")
    net.join("bob")
    wait(net, "bob", again="2", device=tab("other"))
    assert net.changes() is None and passage(net, "bob").hears and not passage(net, "bob", tab("other")).hears
    assert net.alive("ada")["joining"] == [], "they are in already"
    out = enter(net, "bob", device=tab("other"))
    _, change = net.changes()
    assert change["left"] == [kn("bob")] and [p[2] for p in change["joined"]] == [kn("bob", "2")]
    assert out["call"]["you_in"] and told(net, "left", "device")["ada"] == ("bob", tab("bob"))
    assert history(net)[-1] == ("chat_group_call_joined", "moved", "bob")
    assert refused(passage_of, net, "bob")[0] == 409


def passage_of(net, who):
    try:
        return passage(net, who)
    except chat.ChatError as exc:
        raise routes.HTTPException(exc.status, exc.detail) from None


def test_a_reload_waits_with_a_new_key_in_the_same_tab(server):
    net = server
    net.start("ada")
    net.join("bob")
    wait(net, "bob", again="2")
    assert passage(net, "bob").name == kn("bob", "2") and passage(net, "bob").hears is False
    enter(net, "bob")
    assert net.changes()[1]["left"] == [kn("bob")] and names_there(net) == {kn("ada"): True, kn("bob", "2"): True}


# --------------------------------------------------------------------------- between the browsers

def test_between_the_browsers_and_with_an_older_page_one_is_in_at_the_press(net):
    start(net, "ada")
    assert net.list("ada")["path"] == "mesh" and card(net, "bob") is not None
    out = wait(net, "bob")
    assert out["call"]["you_in"] and not out["call"]["you_wait"] and out["list"]["n"] == 2
    assert enter(net, "bob")["list"]["n"] == 2 and net.got == []           # a page that says so all the same


def test_the_seventh_moves_the_call_only_when_they_come_in(small):
    net = small
    out = wait(net, "hal")
    assert out["call"]["you_wait"] and net.changes() is None and _call(net)[0] == "mesh"
    assert names_there(net) == {kn("hal"): False} and passage(net, "hal").people == 20
    with pytest.raises(chat.ChatError, match=gc.NOT_THROUGH_SERVER[:20]):
        passage(net, "ada")
    enter(net, "hal")
    _, change = net.changes()
    assert (change["n"], change["path"], change["left"]) == (7, "server", []) and _call(net)[0] == "server"
    assert set(names_there(net).values()) == {True} and len(names_there(net)) == 7


def test_nobody_connects_to_whoever_waits_outside_nor_they_to_anybody(small):
    net = small
    wait(net, "hal")
    for who, whom in (("hal", "ada"), ("ada", "hal")):
        code, why = refused(net.route, routes.group_call_signal, who, net.call_id, routes.GroupSignal(
            device=tab(who), to_user=str(net.ids[whom]), to_device=tab(whom),
            data={"type": "candidates", "candidates": [{"candidate": ""}]}), request=False)
        assert code == 409 and why in (gc.OTHER_WINDOW, gc.NOT_FROM_HERE), (who, why)
        assert net.got == []


def test_a_seventh_who_gives_up_moves_nobody_and_a_place_that_got_free_needs_no_server(small):
    net = small
    wait(net, "hal")
    leave(net, "hal")
    assert names_there(net) is None and _call(net)[0] == "mesh"            # the room is closed again
    wait(net, "hal")
    net.leave("gus")
    enter(net, "hal")
    assert net.changes()[1]["path"] == "mesh" and _call(net)[0] == "mesh" and names_there(net) is None


def test_a_media_server_that_ends_while_somebody_waits(small, monkeypatch):
    net = small
    wait(net, "hal")
    monkeypatch.setattr(gc.media_server, "server", lambda settings=None: None)
    assert names_there(net) is None
    with pytest.raises(chat.ChatError, match=gc.NOT_THROUGH_SERVER[:20]):
        passage(net, "hal")
    assert refused(enter, net, "hal")[0] == 409 and _call(net)[0] == "mesh"
    net.leave("gus")
    assert enter(net, "hal")["list"]["path"] == "mesh"


def test_the_first_person_outside_of_a_call_whose_media_server_ends(server, rung):
    net = server
    start(net, "ada")
    with _db(net.w) as db:
        assert gc.fall_back(db, net.call_id).change is None
        db.commit()
    [call] = net.rows(m.ChatGroupCall)
    assert call.path == "mesh" and not call.number
    rung.clear()
    out = enter(net, "ada")
    assert out["list"]["path"] == "mesh" and [j[0] for j in rung] == [push_notices.GROUP_STARTED]


# --------------------------------------------------------------------------- the column

def test_a_place_from_before_the_column_is_inside():
    """The step that adds it fills it in, and a new database gives it the same default."""
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] / "app/api/api_server.py").read_text(encoding="utf-8")
    assert ('"ALTER TABLE chat_group_call_participants ADD COLUMN IF NOT EXISTS inside_at TIMESTAMP"\n'
            '            " DEFAULT CURRENT_TIMESTAMP"') in source
    column = m.ChatGroupCallParticipant.__table__.c.inside_at
    assert column.nullable and str(column.server_default.arg) == "CURRENT_TIMESTAMP"


def test_only_what_is_written_on_purpose_is_outside(server):
    """A release that does not know the column names the others, and its places are inside; so is a place of ours that
    says nothing. A plain None would say nothing."""
    from sqlalchemy import insert
    net = server
    net.start("ada")
    p = m.ChatGroupCallParticipant.__table__
    now = datetime.utcnow()
    with _db(net.w) as db:
        for who, more in (("bob", {}), ("cy", {"inside_at": None})):
            values = {"id": uuid.uuid4(), "call_id": net.call_id, "user_id": net.ids[who], "device": tab(who),
                      "joined_at": now, "seen_at": now}
            if not more:
                db.execute(insert(p).values({p.c[k]: v for k, v in values.items()}))
            else:
                db.add(m.ChatGroupCallParticipant(**values))
        db.commit()
        places = {x.user_id: x.inside_at for x in gc._live_places(db, net.call_id)}
    assert all(places[net.ids[w]] is not None for w in ("ada", "bob", "cy"))
    wait(net, "dee")
    [dee] = [x for x in net.rows(m.ChatGroupCallParticipant) if x.user_id == net.ids["dee"]]
    assert dee.inside_at is None
