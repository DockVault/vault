"""What a search for people gives beside a name, offline, through the whole app on a database.

  * the photo's version, for whoever the search names to this caller, by the one function the chats use: nothing for a
    temporary credential, nothing while photos are turned off, nothing beside a name that is withheld;
  * the full name, only where the person's card (app/core/person_card.py) shows it to the same caller, and only to
    whoever finds the person by a search or has them as a contact;
  * nobody the search did not find before, and no address, department or number that it did not give;
  * both for every person of an answer at once: a list of fifty asks the database as often as a list of one.
"""
import json
import uuid

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_contacts import _befriend, _hold_the_windows, _own, _policy, _raw, _req, town  # noqa: E402,F401
from test_contacts_reach import cast, ids_as_text  # noqa: E402,F401
from test_host_accounts import _insert, _person, _vault, world  # noqa: E402,F401
from test_person_card import (CHOICES, FULL, PHONE, SWITCHES, VIEWERS, _card, _change, _department, _room,  # noqa: E402
                              _root, _share, settings, square)  # noqa: F401
from test_profile_photos import _as, _json, _photo, _send  # noqa: E402
from test_vault_members_shown_as_found import _by_id, _forget_grants, _grant, _list, members  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import chat, contacts, person_card, profile_photo_settings as ps, rooms  # noqa: E402
from app.core import deployment_profile as profile  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def open_doors(monkeypatch):
    """The groups of a deployment stand in nobody's way: here what an answer holds is the question."""
    from app.core import endpoint_permissions as ep
    monkeypatch.setattr(ep, "endpoint_permission_denial", lambda db, user, group, kwargs=None: None)


def _full_name(w, viewer, person):
    """The full name a search that found ``person`` gives ``viewer``, or None."""
    with w.factory() as db:
        row, = person_card.full_names(db, db.get(m.User, viewer), [{"id": str(person)}])
    return row.get("full_name")


# --------------------------------------------------------------------------- the full name

# Whether a search gives ``viewer`` bob's full name, for each choice of his own: only a contact, and whoever may find
# strangers by the start of a name. The others have it, where they have it, on the card.
BY_A_SEARCH = {
    "an administrator": set(CHOICES),
    "himself": {"anyone"},
    "a contact": {"anyone", "contacts"},
    "a member of his vault, where people are listed": {"anyone"},
    "a stranger, where people are listed": {"anyone"},
}


@pytest.mark.parametrize("scope", ["deployment", "same_department"])
@pytest.mark.parametrize("choice", CHOICES)
@pytest.mark.parametrize("kind", list(VIEWERS))
def test_a_search_gives_a_full_name_only_where_the_card_shows_it(square, kind, choice, scope):
    w = square
    make, mode, _by_choice, _counts = VIEWERS[kind]
    _policy(w, directory_discovery=mode, directory_search_scope=scope)
    _change(w, "users", {"id": w.bob}, findable_by=choice)
    viewer = make(w)
    given = choice in BY_A_SEARCH.get(kind, ())
    if scope == "same_department" and kind not in ("an administrator", "a contact"):
        given = False                           # they share no department with him
    if kind == "himself":
        given = None                            # no search finds the caller
    for switches in SWITCHES:
        w.show(*switches)
        on_the_card = _card(w, viewer, w.bob)[1].get("full_name")
        found = _full_name(w, viewer, w.bob)
        assert found in (None, on_the_card), (kind, choice, scope, switches)
        if given is not None:
            on = given and (switches[0] or kind == "an administrator")
            assert found == (FULL if on else None), (kind, choice, scope, switches)


def test_a_colleague_of_the_same_department_is_found_with_the_full_name(square):
    w = square
    _policy(w, directory_discovery="prefix", directory_search_scope="same_department")
    _change(w, "users", {"id": w.bob}, findable_by="anyone")
    assert _full_name(w, w.ada, w.bob) is None
    _department(w, w.ada, w.bob)
    assert _full_name(w, w.ada, w.bob) == FULL


def test_among_strangers_only_a_contact_is_found_with_the_full_name(square, monkeypatch):
    w = square
    monkeypatch.setattr(settings, "deployment_profile", profile.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    _policy(w, directory_discovery="prefix")
    _change(w, "users", {"id": w.bob}, findable_by="anyone")
    assert _full_name(w, w.ada, w.bob) is None
    _befriend(w, w.ada, w.bob)
    assert _full_name(w, w.ada, w.bob) == FULL


@pytest.mark.parametrize("why", ["a temporary credential", "switched off", "a temporary administrator's account"])
def test_no_full_name_where_there_is_no_card(square, why):
    w = square
    _policy(w, directory_discovery="prefix")
    _change(w, "users", {"id": w.bob}, findable_by="anyone")
    assert _full_name(w, w.ada, w.bob) == FULL
    if why == "switched off":
        _change(w, "users", {"id": w.bob}, is_active=False)
    elif why == "a temporary administrator's account":
        _change(w, "users", {"id": w.bob}, admin_run_id=uuid.uuid4().hex)
    with w.factory() as db:
        viewer = db.get(m.User, w.ada)
        viewer._is_temp_session = why == "a temporary credential"
        assert person_card.full_names(db, viewer, [{"id": str(w.bob)}]) == [{"id": str(w.bob)}]


@pytest.mark.parametrize("since", ["the one who looks is from outside now", "the contact is deactivated now"])
def test_whoever_was_a_contact_before_is_no_way_to_a_full_name(square, since):
    """The two are contacts still. Mutations: somebody from outside is asked for like a colleague, and a contact is
    asked for whatever became of the account: both caught."""
    w = square
    _policy(w, directory_discovery="prefix")
    _change(w, "users", {"id": w.bob}, findable_by="contacts")
    _befriend(w, w.ada, w.bob)
    assert _full_name(w, w.ada, w.bob) == FULL
    if since.startswith("the contact"):
        _change(w, "users", {"id": w.bob}, is_active=False)
    else:
        _change(w, "users", {"id": w.ada}, role=m.RoleEnum.EXTERNAL)
    assert _full_name(w, w.ada, w.bob) is None


# --------------------------------------------------------------------------- each search

def _people_of(answer):
    return answer if isinstance(answer, list) else answer["people"]


def test_each_search_gives_the_photo_and_the_full_name_with_the_name(square, open_doors):
    """The search of the share dialogs, of the chats and at the top, for ada: bob, with what his card and the chats
    show her; and cy, who has neither, as before. The mutation "every search asks for itself" is what the pins of
    tests/test_profile_photos.py and tests/test_person_details.py are for."""
    w = square
    _policy(w, directory_discovery="prefix")
    _vault(w, w.ada, "ada's")
    photo = _photo(w, w.bob)
    for path in ("/users/search", "/chat/people", "/search"):
        with _as(w, w.ada):
            status, answer = _json("GET", path, query=b"q=bo")
            assert status == 200, path
            person, = _people_of(answer)
            person.pop("contact", None)
            assert person == {"id": str(w.bob), "username": "bob", "photo": photo, "full_name": FULL}, path
            person, = _people_of(_json("GET", path, query=b"q=cy")[1])
            assert set(person) <= {"id", "username", "contact"}, path
        with _as(w, w.ada, temp=True):
            _status, _headers, out = _send("GET", path, query=b"q=bo")
            assert photo.encode() not in out and FULL.encode() not in out, path


def test_the_people_a_room_offers_come_with_the_photo_and_the_full_name(square, open_doors):
    w = square
    _policy(w, directory_discovery="prefix")
    room = _room(w, w.ada, roles=("admin",))
    photo = _photo(w, w.bob)
    with w.factory() as db:
        person, = rooms.people_to_add(db, db.get(m.User, w.ada), room, "bo")["people"]
    assert person == {"id": str(w.bob), "username": "bob", "photo": photo, "full_name": FULL}


def test_whom_a_room_may_be_handed_to_comes_with_the_photo_and_the_full_name(square, monkeypatch):
    """The address beside them as before. Who may be handed one at all is tests/test_rooms_core.py."""
    w = square
    monkeypatch.setattr(rooms, "_not_independent", lambda *a, **k: None)
    root, room, photo = _root(w), _room(w, w.cy, roles=("admin",)), _photo(w, w.bob)
    with w.factory() as db:
        person, = rooms.hand_over_people(db, db.get(m.User, root), room, "bo")["people"]
        assert person.pop("email") == db.get(m.User, w.bob).email
    assert person == {"id": str(w.bob), "username": "bob", "photo": photo, "full_name": FULL}


def test_the_administrators_directory_gives_the_photo_and_the_full_name(square):
    w = square
    root = _root(w)
    photo = _photo(w, w.bob)
    w.show(full=False)                          # what people see of each other is not what an administrator reads
    with _as(w, root):
        status, answer = _json("GET", "/api/user-management/users", query=b"search=bob&limit=10")
        assert status == 200, answer
        bob, = (u for u in answer if u["username"] == "bob")
        assert (bob["photo"], bob["full_name"]) == (photo, FULL)
        cy, = (u for u in _json("GET", "/api/user-management/users", query=b"search=cy&limit=10")[1])
        assert (cy["photo"], cy["full_name"]) == (None, None)
        group = _department(w, w.bob, w.cy)
        listed = {p["username"]: p["photo"] for p in _json("GET", f"/groups/{group}")[1]["members"]}
        assert listed == {"bob": photo, "cy": None}


def test_the_names_beside_the_activity_log_have_a_face_for_an_administrator_and_not_for_an_auditor(square):
    w = square
    root = _root(w)
    photo = _photo(w, w.bob)

    def ask(who):
        with w.factory() as db:
            # PostgreSQL's own order of bytes, which SQLite has under no name.
            db.connection().connection.create_collation("C", lambda a, b: (a > b) - (a < b))
            return _raw(api.activity_usernames)(q="bo", limit=10, current_user=db.get(m.User, who), db=db)["usernames"]

    assert ask(root) == [{"id": str(w.bob), "username": "bob", "account": True, "active": True, "photo": photo}]
    # Whoever reads the log without being an administrator is an auditor: the names, as before.
    assert ask(w.cy) == [{"username": "bob", "account": True, "active": True}]


def test_contacts_and_whoever_asks_to_be_one_have_a_face_and_whoever_was_asked_has_none(square):
    """A request sent says nothing about whoever it was sent to, their photo included."""
    w = square
    bob, cy, dee = (_photo(w, who, shade) for who, shade in ((w.bob, 10), (w.cy, 20), (w.dee, 30)))
    _befriend(w, w.ada, w.bob)
    from test_person_card import _request
    _request(w, w.cy, w.ada)
    _request(w, w.ada, w.dee)
    with w.factory() as db:
        me = db.get(m.User, w.ada)
        listed, = contacts.contacts_shown(db, me, contacts.active_contacts(db, w.ada).all())
        assert (listed["username"], listed["photo"]) == ("bob", bob)
        requests = contacts.requests_of(db, me)
        assert requests["incoming"][0]["from"] == {"id": str(w.cy), "username": "cy", "photo": cy}
        assert dee not in json.dumps(requests["outgoing"]) and requests["outgoing"], "asked, and nothing learnt"


# --------------------------------------------------------------------------- where a name is withheld

def test_a_member_whose_name_is_withheld_has_no_photo_either(members, monkeypatch):
    """Under exact_username max is not told who ben is: his row has no name, and no version of a photo, which the
    chats of somebody else might have shown beside one."""
    w = members
    monkeypatch.setattr(ps, "enabled", lambda: True)
    photos = {who: _photo(w, getattr(w, who), shade) for shade, who in enumerate(("ann", "ben", "olga"), 10)}
    _policy(w, directory_discovery="exact_username")
    body = _list(w, w.max)
    rows = _by_id(w, body)
    assert rows["ben"]["username"] is None and rows["ben"]["photo"] is None
    assert photos["ben"].encode() not in body
    assert (rows["ann"]["username"], rows["ann"]["photo"]) == ("ann", photos["ann"])
    assert photos["ann"].encode() not in _list(w, w.max, temp=True)
    monkeypatch.setattr(ps, "enabled", lambda: False)
    assert photos["ann"].encode() not in _list(w, w.max)


def test_whoever_let_a_member_in_has_a_photo_where_they_have_a_name(members, monkeypatch):
    w = members
    monkeypatch.setattr(ps, "enabled", lambda: True)
    photo = _photo(w, w.max)
    _forget_grants(w, w.cat)
    assert isinstance(_grant(w, w.max, w.cat), dict)
    seen = [row for row in json.loads(_list(w, w.root)) if row["added_by"]]
    assert {row["added_by_photo"] for row in seen if row["added_by"] == str(w.max)} == {photo}
    assert {row["added_by_photo"] for row in seen if row["added_by"] != str(w.max)} <= {None}


def test_whoever_took_a_share_has_a_photo_only_where_they_have_a_name(square, monkeypatch):
    w = square
    photo = _photo(w, w.bob)
    share = _share(w, w.ada, w.bob, addressed=(w.bob,))
    with w.factory() as db:
        rows = (db.query(m.ShareClaim, m.User.username).join(m.User, m.User.id == m.ShareClaim.user_id)
                .filter(m.ShareClaim.share_id == share).all())
        found = db.get(m.Share, share)
        me = db.get(m.User, w.ada)
        for shown in (True, False):
            monkeypatch.setattr(contacts, "names_shown",
                                lambda *a, **k: {str(w.bob)} if shown else set())  # noqa: B023
            claim, = api._claims_shown(db, me, found, rows)
            assert (claim["username"], claim["photo"]) == (("bob", photo) if shown else (None, None))


# --------------------------------------------------------------------------- no question per person

def _statements(w, ask):
    said = []

    def note(_conn, _cursor, statement, _values, _context, _many):
        said.append(" ".join(statement.split()))
    sa.event.listen(w.engine, "before_cursor_execute", note)
    try:
        answer = ask()
    finally:
        sa.event.remove(w.engine, "before_cursor_execute", note)
    return answer, said


@pytest.mark.parametrize("where", ["the share dialogs", "the chats", "a room", "the administrators"])
def test_a_list_of_many_people_asks_the_database_as_often_as_a_list_of_one(square, open_doors, where, monkeypatch):
    w = square
    _policy(w, directory_discovery="prefix")
    _vault(w, w.ada, "ada's")
    room = _room(w, w.ada, roles=("admin",))
    root = _root(w)

    def made(stem, number):
        for i in range(number):
            who = _person(w, f"{stem}{i:02}", email=f"{stem}{i:02}@example.com")
            _insert(w, "person_details", user_id=who, full_name=f"{stem.title()} {i:02}")
            _photo(w, who, i)
    made("one", 1)
    made("many", 20)

    def ask(text):
        if where == "a room":
            with w.factory() as db:
                return rooms.people_to_add(db, db.get(m.User, w.ada), room, text)["people"]
        path, query, who = {
            "the share dialogs": ("/users/search", f"q={text}", w.ada),
            "the chats": ("/chat/people", f"q={text}", w.ada),
            "the administrators": ("/api/user-management/users", f"search={text}&limit=50", root),
        }[where]
        with _as(w, who):
            return _people_of(_json("GET", path, query=query.encode())[1])
    _hold_the_windows(monkeypatch)
    ask("many")                                 # whatever is read once and kept
    one, first = _statements(w, lambda: ask("one"))
    many, second = _statements(w, lambda: ask("many"))
    assert len(one) == 1 and len(many) >= 8
    assert all(p["photo"] and p["full_name"] for p in one + many)
    assert len(first) == len(second), "a question more for each person"
    for table in ("person_photos", "person_details"):
        assert sum(f"FROM {table}" in s or f"JOIN {table}" in s for s in second) == 1, table


def test_a_name_that_looks_like_markup_is_answered_as_it_is(square, open_doors):
    """The page puts names in as text (tests/test_people_row.py): the server changes nothing in one."""
    w = square
    _policy(w, directory_discovery="prefix")
    _change(w, "person_details", {"user_id": w.bob}, full_name="<img src=x onerror=alert(1)>")
    with w.factory() as db:
        person, = chat.search_people(db, db.get(m.User, w.ada), "bo")
    assert person["full_name"] == "<img src=x onerror=alert(1)>"
    assert PHONE not in json.dumps(person)


__all__ = ["_own", "_req", "cast", "ids_as_text", "world"]
