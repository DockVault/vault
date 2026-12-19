"""Handing a secure room over, in the web app's source and the routes (static/js/rooms.js, chat.js, compliance.js;
app/api/rooms_router.py).

  * the administrators' list of every room offers a hand-over to a person found on the server, never a take-over:
    the administrator does not join the room;
  * the line a hand-over writes in a room's General channel reads in the room and in a compliance case's chats, and
    so does the line an administrator who made themselves a room's admin wrote before the hand-over;
  * the hand-over's routes are the administration's, and no route of the take-over is left.
"""
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _read(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


def _function(source, name):
    """The body of ``function name(`` / ``async function name(`` in ``source``, or of the method ``name(...) {``, by
    its braces."""
    m = re.search(r"(?:async\s+)?function\s+" + re.escape(name) + r"\s*\(", source)
    if m:
        start = source.index("{", m.end())
    else:
        m = re.search(r"\n\s+" + re.escape(name) + r"\([^)]*\)\s*\{", source)
        assert m, name
        start = m.end() - 1
    depth = 0
    for i in range(start, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
    raise AssertionError(name)


def test_the_list_of_every_room_hands_a_room_over_to_a_person_found_on_the_server():
    src = _read("static", "js", "rooms.js")
    assert "take-over" not in src and "takeOver" not in src
    listing = _function(src, "showAdministration")
    assert "handOver(room)" in listing and "'Take over'" not in listing
    # Offered for an open room only: a closed one is read through a compliance case.
    assert "if (room.state === 'active') {" in listing
    hand = _function(src, "handOver")
    assert "pickHandOver(room)" in hand
    assert "post(`/admin/rooms/${enc(room.id)}/hand-over`, { user_id: person.id })" in hand
    # Confirmed before it is sent, and the page says the administrator does not join it.
    assert hand.index("showConfirm(") < hand.index("/hand-over`")
    assert "You do not join it" in hand and "compliance case" in hand
    pick = _function(src, "pickHandOver")
    assert "api(`/admin/rooms/${enc(room.id)}/hand-over?q=${encodeURIComponent(" in pick
    assert "type = 'radio'" in pick
    # Nothing of the room is shown of a person found, not whether they are in it.
    assert "in_room" not in pick and "in the room" not in pick
    # An answer to an older search, or one that comes after the dialog closed, is dropped.
    assert "if (mine !== asked) return;" in pick and "asked += 1" in pick
    # Whom the server left out, and why, is said whenever it left someone out or found nobody: the line the server
    # gives, under the people listed or under "Nobody found.", never a bare "Nobody found.".
    assert "const why = (answer.left_out || !people.length) && answer.why" in pick
    assert "el('p', 'text-secondary text-sm rooms-pick-why', answer.why)" in pick
    nobody = pick.index("'Nobody found.'")
    assert pick.index("if (why) list.appendChild(why);", nobody) < pick.index("return;", nobody)
    assert pick.count("if (why) list.appendChild(why);") == 2
    assert pick.rindex("if (why) list.appendChild(why);") > pick.index("people.forEach(")
    # When the server stopped reading before the end, the page says so (the line the server gives) in place of
    # "Nobody found.", and under the people it did list.
    assert "const narrow = answer.cut_short && answer.narrow" in pick
    assert "el('p', 'text-secondary text-sm rooms-pick-narrow', answer.narrow)" in pick
    assert "list.appendChild(narrow || el('p', 'text-secondary text-sm', 'Nobody found.'));" in pick
    assert pick.index("if (narrow) list.appendChild(narrow);") > pick.index("people.forEach(")


def test_the_lines_of_a_hand_over_and_of_a_take_over_both_read():
    chat = _function(_read("static", "js", "chat.js"), "systemLine")
    assert "room_handed_over: `${who}, an administrator of this vault, handed the room over to ${names}" in chat
    assert "room_taken_over: `${who}, an administrator of this vault, made themselves an admin of the room`" in chat
    compliance = _read("static", "js", "compliance.js")
    says = compliance[compliance.index("const CHAT_SAYS = {"):]
    says = says[:says.index("};")]
    assert "room_handed_over: (w, n) => w + ', an administrator, handed the room over to ' + n" in says
    assert "room_taken_over: (w) => w + ', an administrator, made themselves an admin of the room'" in says


def test_the_hand_over_routes_are_the_administrations_and_no_take_over_route_is_left():
    """What the routes say, not what each does (the core's and the route's tests hold that): the two hand-over routes
    exist and are served by the administration, and no route of the take-over is left among the rooms' or in the
    list of what each surface serves."""
    from app.api import rooms_router
    from app.core import surfaces
    paths = {(sorted(r.methods)[0], r.path) for r in rooms_router.router.routes}
    assert not [p for p in paths if "take-over" in p[1]]
    assert {("GET", "/admin/rooms/{room_id}/hand-over"), ("POST", "/admin/rooms/{room_id}/hand-over")} <= paths
    for key in ("GET /admin/rooms/{room_id}/hand-over", "POST /admin/rooms/{room_id}/hand-over"):
        assert surfaces.ROUTES[key] == surfaces.ADMIN
    assert not [k for k in surfaces.ROUTES if "take-over" in k]
