"""The switch "Email address" (people_see_email) where it is off: only administrators are shown an address, in a
vault's members, a secure room's people and every search, whatever a person or the discovery rules would allow
(app/core/contacts.py, emails_shown and address_matches). Offline, on a database, most of it through the whole app.

  * a vault's members and a room's people carry nobody's address but the viewer's own; a guest's stays with the room's
    admins and managers, who invited it;
  * the three searches (people to share with, to message, to add to a room) find somebody by an address only when all
    of it is typed, in any case, and never by its beginning; a name still finds by its beginning;
  * an administrator reads and searches as before; so does everybody while the switch is on;
  * a temporary credential an administrator made is no administrator here, since it is made to be handed to somebody
    else. While the switch is on it reads and searches as it always did.
"""
import json

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_contacts import _befriend, _policy, _raw, _req, town  # noqa: E402,F401
from test_host_accounts import _vault, world  # noqa: E402,F401
from test_person_card import _change, _member, _room, _root, square  # noqa: E402,F401
from test_profile_photos import _as, _json  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import contacts as C  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import person_card_settings as pcs  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402

pytestmark = pytest.mark.unit

ADA, BOB, CY, EVE = "ada@example.com", "bob@example.com", "cy@example.com", "eve@example.com"


@pytest.fixture
def off(square):
    square.show(email=False)
    return square


def _get(w, viewer, path, **kw):
    with _as(w, viewer, **kw):
        status, body = _json("GET", path.partition("?")[0], query=path.partition("?")[2].encode())
    assert status == 200, (path, status, body)
    return body


def _members(w, viewer, vault, *, temp=False):
    with w.factory() as db:
        user = db.get(m.User, viewer)
        user._is_temp_session = temp
        answer = run_coroutine(_raw(api.list_vault_permissions)(request=_req(), vault_id=vault, current_user=user,
                                                                db=db))
    return {row["username"]: row["email"] for row in json.loads(answer.body)}


def _people(w, viewer, room):
    return {p["username"]: p.get("email") for p in _get(w, viewer, f"/rooms/{room}/members")["members"]}


def test_a_vaults_members_are_listed_without_their_addresses(square):
    w = square
    vault = _vault(w, w.ada, "ada's")
    for who in (w.ada, w.bob, w.cy):
        _member(w, vault, who)
    _befriend(w, w.ada, w.bob)
    everybodys = {"ada": ADA, "bob": BOB, "cy": CY}
    assert _members(w, w.ada, vault) == everybodys, "while the switch is on, as before"
    w.show(email=False)
    assert _members(w, w.ada, vault) == {"ada": ADA, "bob": None, "cy": None}, "her own alone, and no contact's"
    root = _root(w)
    assert _members(w, root, vault) == everybodys, "an administrator reads them always"


def test_a_rooms_people_are_listed_without_their_addresses_but_a_guests_is_with_who_invited_it(off):
    w = off
    _befriend(w, w.ada, w.bob)
    room = _room(w, w.ada, w.bob, w.eve, roles=("admin", "manager", "member"), sides=(None, None, "acme.test"))
    assert _people(w, w.ada, room) == {"ada": ADA, "bob": None, "eve": EVE}
    assert _people(w, w.bob, room) == {"ada": None, "bob": BOB, "eve": EVE}
    w.show(email=True)
    assert _people(w, w.ada, room) == {"ada": ADA, "bob": BOB, "eve": EVE}


def _to_share_with(w, viewer, text, **kw):
    return [p["username"] for p in _get(w, viewer, f"/users/search?q={text}", **kw)]


def _to_message(w, viewer, text):
    return [p["username"] for p in _get(w, viewer, f"/chat/people?q={text}")["people"]]


def _to_message_among_everyone(w, viewer, text):
    w.saved["chat_reach"] = "everyone"
    return _to_message(w, viewer, text)


def _to_add_to_a_room(w, viewer, text):
    return [p["username"] for p in _get(w, viewer, f"/rooms/{w.its_room}/people?q={text}")["people"]]


@pytest.mark.parametrize("search", [_to_share_with, _to_message, _to_message_among_everyone, _to_add_to_a_room])
def test_a_search_finds_an_address_only_when_all_of_it_is_typed(square, search):
    w = square
    _vault(w, w.ada, "ada's")
    root = _root(w)
    _vault(w, root, "root's")
    w.its_room = _room(w, w.ada, root, roles=("admin", "admin"))
    _change(w, "users", {"id": w.bob}, email="somebody.else@example.com")
    whole, beginnings = "somebody.else@example.com", ["so", "somebody", "somebody.else@example.co"]
    for text in (whole, *beginnings):
        assert search(w, w.ada, text) == ["bob"], (text, "while the switch is on, as before")
    w.show(email=False)
    for text in beginnings:
        assert search(w, w.ada, text) == [], text
        assert search(w, root, text) == ["bob"], (text, "an administrator searches as before")
    assert search(w, w.ada, whole) == search(w, w.ada, whole.upper()) == ["bob"]
    assert search(w, w.ada, "somebody_else@example.com") == search(w, w.ada, "%@example.com") == []
    assert search(w, w.ada, "bo") == ["bob"], "a name is found by its beginning"


@pytest.mark.parametrize("discovery", ["prefix", "exact_username"])
def test_an_administrators_temporary_credential_reads_and_finds_as_anybody_does(square, discovery):
    """Whoever it was handed to sees no address and spells none out. With the switch on nothing is taken from it: it
    acts with its maker's power, as in every release before. Mutation: either rule asking whether the account acts as
    an administrator, whoever holds the session."""
    w = square
    _policy(w, directory_discovery=discovery)
    root = _root(w)
    vault = _vault(w, root, "root's")
    for who in (w.ada, w.bob):
        _member(w, vault, who)
    _change(w, "users", {"id": w.bob}, email="somebody.else@example.com")
    everybodys = {"ada": ADA, "bob": "somebody.else@example.com"}
    for temp in (False, True):
        assert _members(w, root, vault, temp=temp) == everybodys, (temp, "while the switch is on")
    w.show(email=False)
    assert _members(w, root, vault) == everybodys, "the administrator in person"
    assert _members(w, root, vault, temp=True) == {"ada": None, "bob": None}
    if discovery == "exact_username":
        return                                  # an address finds nobody there
    for text in ("so", "somebody.else@example.co"):
        assert _to_share_with(w, root, text) == ["bob"], text
        assert _to_share_with(w, root, text, temp=True) == [], text
    assert _to_share_with(w, root, "somebody.else@example.com", temp=True) == ["bob"]
    w.show(email=True)
    assert _to_share_with(w, root, "so", temp=True) == ["bob"]


def test_a_person_who_lets_only_contacts_find_them_is_not_found_by_a_whole_address_either(off):
    w = off
    _vault(w, w.ada, "ada's")
    _change(w, "users", {"id": w.bob}, findable_by="contacts")
    assert _to_share_with(w, w.ada, BOB) == _to_message(w, w.ada, BOB) == []
    assert _to_message_among_everyone(w, w.ada, BOB) == []
    _befriend(w, w.ada, w.bob)
    assert _to_share_with(w, w.ada, BOB) == _to_message_among_everyone(w, w.ada, BOB) == ["bob"]


def test_a_switch_that_cannot_be_read_counts_as_off(square, monkeypatch):
    def broken(key):
        raise RuntimeError("the settings cannot be read")
    assert C.addresses_shown() is True
    monkeypatch.setattr(reg, "resolve", broken)
    assert C.addresses_shown() is False
    with square.factory() as db:
        everybody = C.Policy(C.PREFIX, False, C.ANYONE, C.ANYONE)
        assert C.emails_shown(db, db.get(m.User, square.ada), [square.bob], everybody) == {str(square.ada)}


def test_the_settings_help_says_what_off_does():
    said = reg.spec_for(pcs.EMAIL).help
    assert ("Off: administrators see addresses, auditors those in the activity log, and other people none, "
            "and a search needs the whole address.") in said
    assert "stay as they are" not in said
