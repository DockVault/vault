"""Whoever hides from their contacts too (findable_by nobody, their own choice or the vault's default for whoever chose
nothing): nobody but administrators is shown their email address, or finds them by it (app/core/contacts.py,
emails_shown and contact_not_hidden; app/core/chat.py, search_people). Offline, through the whole app on a database;
over HTTP in tests/test_api_hidden_address.py.

  * a vault's members and a secure room's people: a contact who hid is listed without the address, whatever way people
    find each other here, and one who chose their contacts with it; the viewer's own is always there;
  * every search that matches an address: a contact who hid is found by it neither from its beginning, which would spell
    it out a letter at a time, nor whole, which would confirm it. Where the chat reaches everyone a name still finds
    them;
  * a list and the card with a person's details say the same of everybody;
  * a guest's address stays with the admins and managers of their room, and an administrator reads and finds everybody;
  * a temporary credential an administrator made is no administrator here: whoever it was handed to is nobody's contact.
"""
import itertools
import json
import uuid

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_addresses_off import (_get, _people, _to_add_to_a_room, _to_message,  # noqa: E402
                                _to_message_among_everyone, _to_share_with)
from test_contacts import _befriend, _policy, _raw, _req, town  # noqa: E402,F401
from test_host_accounts import _vault, world  # noqa: E402,F401
from test_person_card import _card, _change, _member, _room, _root, square  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ADA, BOB, CY, DEE, EVE = (f"{name}@example.com" for name in ("ada", "bob", "cy", "dee", "eve"))
WHOLE = "somebody.else@example.com"             # shares no letters with a name, so a match is by the address


def _chose(w, person, findable_by):
    _change(w, "users", {"id": person}, findable_by=findable_by)


def _members(w, viewer, vault, *, temp=False):
    """A vault's members with the address each row carries, by whose row it is (a row may carry no username)."""
    with w.factory() as db:
        user = db.get(m.User, viewer)
        user._is_temp_session = temp
        answer = run_coroutine(_raw(api.list_vault_permissions)(request=_req(), vault_id=vault, current_user=user,
                                                                db=db))
        return {db.get(m.User, uuid.UUID(row["user_id"])).username: row["email"] for row in json.loads(answer.body)}


@pytest.fixture
def circle(square):
    """ada owns a vault and a room; bob, cy and dee are in both, bob and cy her contacts, dee a stranger to her. ada
    chose nothing: the vault's default is hers."""
    w = square
    w.its_vault = _vault(w, w.ada, "ada's")
    for who in (w.ada, w.bob, w.cy, w.dee):
        _member(w, w.its_vault, who)
    w.its_room = _room(w, w.ada, w.bob, w.cy, w.dee, roles=("admin",))
    for who in (w.bob, w.cy):
        _befriend(w, w.ada, who)
    w.lists = lambda viewer: (_members(w, viewer, w.its_vault), _people(w, viewer, w.its_room))
    return w


MODES = [{}, {"directory_discovery": "exact_username"}, {"directory_discovery": "off"},
         {"share_with_contacts_only": True},
         {"directory_discovery": "exact_username", "share_with_contacts_only": True},
         {"directory_search_scope": "same_department"}]


@pytest.mark.parametrize("mode", MODES)
def test_a_contact_who_hid_is_listed_without_the_address(circle, mode):
    w = circle
    _policy(w, **mode)
    strangers = DEE if not mode else None       # shown to whom the search would find them for, as always
    everybodys = {"ada": ADA, "bob": BOB, "cy": CY, "dee": strangers}
    assert w.lists(w.ada) == (everybodys, everybodys), "nobody hid: her contacts' are shown, as always"
    _chose(w, w.bob, "nobody")
    _chose(w, w.cy, "contacts")
    hidden = {**everybodys, "bob": None}
    assert w.lists(w.ada) == (hidden, hidden)
    _chose(w, w.ada, "nobody")
    assert w.lists(w.ada) == (hidden, hidden), "her own she still sees"
    assert _members(w, _root(w), w.its_vault) == {"ada": ADA, "bob": BOB, "cy": CY, "dee": DEE}, "an administrator"


@pytest.mark.parametrize("mode", MODES)
def test_the_vaults_default_hides_whoever_chose_nothing(circle, mode):
    w = circle
    _policy(w, default_findable_by="nobody", **mode)
    _chose(w, w.cy, "contacts")
    said = {"ada": ADA, "bob": None, "cy": CY, "dee": None}
    assert w.lists(w.ada) == (said, said)


def _in_the_search_box(w, viewer, text):
    return [p["username"] for p in _get(w, viewer, f"/search?q={text}")["people"]]


def _in_the_search_box_among_everyone(w, viewer, text):
    w.saved["chat_reach"] = "everyone"
    return _in_the_search_box(w, viewer, text)


SEARCHES = [_to_share_with, _to_message, _to_message_among_everyone, _in_the_search_box,
            _in_the_search_box_among_everyone, _to_add_to_a_room]


@pytest.mark.parametrize("default", [False, True])
@pytest.mark.parametrize("search", SEARCHES)
def test_a_contact_who_hid_is_found_by_no_address(square, search, default):
    """Neither by its beginning nor by all of it, with the addresses shown or hidden by the vault's own switch."""
    w = square
    _vault(w, w.ada, "ada's")
    root = _root(w)
    _vault(w, root, "root's")
    w.its_room = _room(w, w.ada, root, roles=("admin", "admin"))
    _befriend(w, w.ada, w.bob)
    _change(w, "users", {"id": w.bob}, email=WHOLE)
    assert search(w, w.ada, "some") == search(w, w.ada, WHOLE) == ["bob"], "the control"
    if default:
        _policy(w, default_findable_by="nobody")
    else:
        _chose(w, w.bob, "nobody")
    for shown in (True, False):
        w.show(email=shown)
        for text in ("so", "some", WHOLE[:-1], WHOLE, WHOLE.upper()):
            assert search(w, w.ada, text) == [], (text, shown)
    w.show()
    _chose(w, w.bob, "contacts")
    assert search(w, w.ada, "some") == ["bob"], "one who chose their contacts is found by them"


def test_where_the_chat_reaches_everyone_a_name_still_finds_whoever_hid_and_an_administrator_finds_by_the_address(
        square):
    w = square
    root = _root(w)
    _befriend(w, w.ada, w.bob)
    _change(w, "users", {"id": w.bob}, email=WHOLE, findable_by="nobody")
    assert _to_message_among_everyone(w, w.ada, "bo") == ["bob"]
    assert _to_message_among_everyone(w, root, "some") == ["bob"]


@pytest.mark.parametrize("choice,contact,mode", itertools.product(
    (None, "anyone", "contacts", "nobody"), (False, True), MODES))
def test_the_list_and_the_card_say_the_same(square, choice, contact, mode):
    w = square
    _policy(w, **mode)
    vault = _vault(w, w.ada, "ada's")
    _member(w, vault, w.bob)
    _chose(w, w.bob, choice)
    if contact:
        _befriend(w, w.ada, w.bob)
    listed = _members(w, w.ada, vault)["bob"]
    status, card = _card(w, w.ada, w.bob)
    # Where ada could add a stranger by the account id alone and not find them, she is not shown who it is at all.
    assert status == 200 or (status, listed) == (404, None), (listed, card)
    assert card.get("email") == listed, (listed, card)
    if contact:
        assert (listed == BOB) == (choice != "nobody"), listed
    else:
        assert (listed == BOB) == (choice in (None, "anyone") and not mode), listed


def test_a_guests_address_stays_with_the_admins_and_managers_of_their_room(square):
    """They let that address in. Whatever the guest's account says about who may find it."""
    w = square
    room = _room(w, w.ada, w.bob, w.cy, w.eve, roles=("admin", "manager", "member", "manager"),
                 sides=(None, None, None, "example.com"))
    _befriend(w, w.ada, w.bob)
    for who in (w.bob, w.eve):
        _chose(w, who, "nobody")
    assert _people(w, w.ada, room) == {"ada": ADA, "bob": None, "cy": CY, "eve": EVE}
    assert _people(w, w.bob, room) == {"ada": ADA, "bob": BOB, "cy": CY, "eve": EVE}
    assert _people(w, w.cy, room) == {"ada": None, "bob": None, "cy": None, "eve": None}, "a member sees none"
    assert _people(w, w.eve, room) == {"ada": None, "bob": None, "cy": None, "eve": EVE}, "her own side's"


@pytest.mark.parametrize("mode", MODES)
def test_an_administrators_temporary_credential_reads_no_address_of_whoever_hid(square, mode):
    """Whoever it was handed to is no administrator, and nobody's contact: it reads the addresses of those who let
    anyone find them, however people find each other here."""
    w = square
    _policy(w, **mode)
    root = _root(w)
    vault = _vault(w, root, "root's")
    for who in (w.ada, w.bob, w.cy):
        _member(w, vault, who)
    for who in (w.bob, w.cy):
        _befriend(w, root, who)
    everybodys = {"ada": ADA, "bob": BOB, "cy": CY}
    assert _members(w, root, vault, temp=True) == everybodys, "nobody hid: as in every release before"
    _chose(w, w.bob, "nobody")
    _chose(w, w.cy, "contacts")
    assert _members(w, root, vault, temp=True) == {"ada": ADA, "bob": None, "cy": None}
    assert _members(w, root, vault) == everybodys, "the administrator in person"
