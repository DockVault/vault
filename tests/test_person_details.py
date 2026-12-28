"""A person's full name and phone number (app/core/person_details.py), offline, through the whole app on a database.

  * what a full name and a phone number may be: no hidden or direction-changing character, one line, a length;
  * the person changes their own; an administrator anyone's, when making an account, inviting one and editing one; the
    audit log says which changed and never what they hold;
  * where a value came from decides whether a provider may renew it;
  * an administrator finds an account by its full name, never by its phone number;
  * no list carries them by accident, and nothing signs in, links or recovers with a phone number;
  * they go with the account, and an earlier release deletes them too.
"""
import ast
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_contacts import town  # noqa: E402,F401
from test_host_accounts import _insert, _person, _rows, world  # noqa: E402,F401
from test_profile_photos import _as, _audits, _send  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import person_details as pd  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"

NAME, PHONE = "Ada Lovelace", "+30 210 555 0142"


def _json(method, path, body=None, query=b""):
    status, _headers, out = _send(method, path, json.dumps(body).encode() if body is not None else b"",
                                  kind=b"application/json", query=query)
    return status, (json.loads(out) if out else None)


def _held(w, user_id):
    with w.factory() as db:
        return pd.one(db, user_id)


def _give(w, user_id, source=pd.PERSON, **values):
    with w.factory() as db:
        changed = pd.put(db, user_id, values, source)
        db.commit()
    return changed


def _provider(w, name="Acme"):
    return _insert(w, "sso_providers", kind="oidc", name=name, state="enabled")


def _renew(w, user_id, by, **values):
    """What a sign-in through the provider ``by`` brings."""
    with w.factory() as db:
        changed = pd.renew(db, user_id, values, by)
        db.commit()
    return changed


@pytest.fixture
def root(town, monkeypatch):
    """An administrator, whose step-ups are answered."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    return _person(town, "root", role=m.RoleEnum.ADMIN, email="root@example.com")


# --------------------------------------------------------------------------- what they may be

@pytest.mark.parametrize("given, kept", [
    ("Ada Lovelace", "Ada Lovelace"), ("  Ada   Lovelace ", "Ada Lovelace"), ("", None), ("   ", None), (None, None),
    ("O'Neil-Smith, Jr.", "O'Neil-Smith, Jr."), ("Νίκος Παπαδόπουλος", "Νίκος Παπαδόπουλος"), ("李 小龙", "李 小龙"),
    ("می\u200cخواهم", "می\u200cخواهم"), ("e\u0301", "é"), ("x" * 100, "x" * 100), ("Nguyễn Thị Ánh", "Nguyễn Thị Ánh"),
])
def test_a_full_name_is_kept_as_it_was_written(given, kept):
    assert pd.clean_name(given) == kept


@pytest.mark.parametrize("given", [
    "Ada\nLovelace", "Ada\tLovelace", "Ada\u202eecalevoL", "\u2066Ada", "Ada\u200f", "Ada\u061c", "Ada\u200b",
    "Ada\ufeff", "Ada\u2028", "Ada\u00a0L", "Ada\x00", "\ud800", "\ue000Ada", "x" * 101, "x" * 5000, "123", "...",
    "a" + "\u0301" * 6, 7, ["Ada"],
    # Letters by their kind, and drawn as nothing: alone they would be a name nobody can see.
    "\u3164", "\u115f", "\u1160", "\uffa0", "\u2800", "Ada\u3164",
])
def test_a_full_name_that_hides_something_is_refused_and_not_repeated(given):
    with pytest.raises(pd.Refused) as refused:
        pd.clean_name(given)
    assert str(refused.value) in (pd.NAME_REFUSED, pd.NAME_TOO_LONG)


@pytest.mark.parametrize("given, kept", [
    ("+30 210 555 0142", "+30 210 555 0142"), (" 2105550142 ", "2105550142"), ("142", "142"), ("+1  425", "+1 425"),
    ("", None), ("  ", None), (None, None), ("+123456789012345", "+123456789012345"),
    # The ways people write one, and the standard's own examples for a provider's.
    ("210-555-0142", "210 555 0142"), ("(210) 555.0142", "210 555 0142"), ("030/123 456", "030 123 456"),
    ("+1 (425) 555-1212", "+1 425 555 1212"), ("+56 (2) 687 2400", "+56 2 687 2400"), ("(+30) 210 555", "+30 210 555"),
    ("210\u00a0555\u20130142", "210 555 0142"), ("+1-2-3-4-5-6-7-8-9-0-1-2-3-4-5", "+1 2 3 4 5 6 7 8 9 0 1 2 3 4 5")])
def test_the_marks_written_between_a_numbers_digits_become_spaces(given, kept):
    assert pd.clean_phone(given) == kept


@pytest.mark.parametrize("given", [
    "12", "+", "+ ", "-", "()", "1-2", "1234567890123456", "1234-5678-9012-3456", "210+555", "++30210", "abc", "٣٤٥٦٧",
    "210\n555", "210\u202e555", "1" + " " * 200 + "23", "tel:+30210555", "210\t555", "+1 (604) 555-1234;ext=5678",
    2105550142, ["+1 425 555 1212"], {"n": 1}, True])
def test_a_phone_number_that_is_none_is_refused_without_being_repeated(given):
    with pytest.raises(pd.Refused) as refused:
        pd.clean_phone(given)
    assert str(refused.value) == pd.PHONE_REFUSED == (
        "A phone number has 3 to 15 digits, and can have spaces and a + in front.")


# --------------------------------------------------------------------------- one's own

def test_a_person_sets_and_removes_their_own_without_the_password(town):
    w = town
    with _as(w, w.ada):
        status, body = _json("PATCH", "/users/me", {"full_name": " Ada  Lovelace ", "phone": PHONE})
        assert status == 200, body
        assert (body["full_name"], body["phone"], body["full_name_from"], body["phone_from"]) == (
            NAME, PHONE, "person", "person")
        assert _json("GET", "/users/me")[1]["phone"] == PHONE
        # Absent leaves it alone; null and empty remove it.
        assert _json("PATCH", "/users/me", {"phone": None})[1]["full_name"] == NAME
        assert _held(w, w.ada) == (NAME, "person", None, "person")
        assert _json("PATCH", "/users/me", {"full_name": ""})[0] == 200
        assert _held(w, w.ada) == (None, "person", None, "person")
        # The same value again is no change.
        assert _json("PATCH", "/users/me", {"full_name": None})[0] == 400
    assert _held(w, w.bob) == pd.NONE


def test_the_audit_log_says_which_changed_and_never_the_value(town, root):
    w = town
    with _as(w, w.ada):
        assert _json("PATCH", "/users/me", {"full_name": NAME, "phone": PHONE})[0] == 200
    with _as(w, root):
        assert _json("PATCH", f"/users/{w.ada}", {"full_name": "Countess of Lovelace", "phone": "2105550199"})[0] == 200
        assert _json("PATCH", f"/users/{w.ada}", {"phone": None})[0] == 200
    rows = _audits(w, "self_account_update", "user_updated")
    text = json.dumps([r["details"] for r in rows], default=str)
    assert len(rows) == 3 and "phone" in text and "full_name" in text
    for value in (NAME, "Countess", PHONE, "2105550199", "555"):
        assert value not in text, value


@pytest.mark.parametrize("body", [{"phone": "+30 210 ext 5"}, {"full_name": "Ada\u202e"}, {"phone": "1" * 50}])
def test_a_refused_value_changes_nothing_and_is_not_repeated(town, body):
    w = town
    _give(w, w.ada, full_name=NAME, phone=PHONE)
    with _as(w, w.ada):
        status, answer = _json("PATCH", "/users/me", {**body, "sftp_enabled": False})
    assert status == 422
    given = next(iter(body.values()))
    assert given not in json.dumps(answer, ensure_ascii=False)
    assert _held(w, w.ada)[::2] == (NAME, PHONE)


def test_a_temporary_credential_reads_and_changes_neither(town, root):
    w = town
    for who in (w.ada, root):
        _give(w, who, full_name=NAME, phone=PHONE)
        with _as(w, who, temp=True):
            status, me = _json("GET", "/users/me")
            assert status == 200 and not set(me) & set(pd.Details._fields), "absent, not null"
            status, row = _json("GET", f"/users/{who}")
            assert status in (200, 403) and not set(row) & set(pd.Details._fields)
            assert _json("PATCH", "/users/me", {"phone": None})[0] == 403
            assert _json("PATCH", f"/users/{who}", {"phone": None})[0] == 403
        assert _held(w, who).phone == PHONE


# --------------------------------------------------------------------------- administrators

def test_an_administrator_changes_anyones_and_a_person_only_their_own(town, root):
    w = town
    with _as(w, root):
        status, body = _json("PATCH", f"/users/{w.bob}", {"full_name": "Bob Roe", "phone": "210 555"})
        assert status == 200 and (body["full_name"], body["phone_from"]) == ("Bob Roe", "administrator")
        rows = {r["username"]: r for r in _json("GET", "/users")[1]}
        assert (rows["bob"]["full_name"], rows["bob"]["phone"], rows["ada"]["phone"]) == ("Bob Roe", "210 555", None)
        # One's own by the id is the person's own word.
        assert _json("PATCH", f"/users/{root}", {"full_name": "Root"})[1]["full_name_from"] == "person"
    with _as(w, w.ada):
        assert _json("PATCH", f"/users/{w.bob}", {"phone": None})[0] == 403
        assert _json("GET", "/users")[0] == 403
    assert _held(w, w.bob).phone == "210 555"


def test_an_administrator_sets_them_when_making_an_account(town, root):
    w = town
    body = {"username": "newton", "email": "newton@example.com", "password": "Correct-Horse-9-Battery",
            "full_name": "Isaac Newton", "phone": "+44 20 555"}
    with _as(w, root):
        status, made = _json("POST", "/users", body)
        assert status == 200 and (made["full_name"], made["phone"]) == ("Isaac Newton", "+44 20 555"), made
        # A refused number makes no account.
        assert _json("POST", "/users", {**body, "username": "hooke", "email": "h@example.com", "phone": "x"})[0] == 422
    assert _held(w, uuid.UUID(made["id"])) == ("Isaac Newton", "administrator", "+44 20 555", "administrator")
    assert "hooke" not in {r["username"] for r in _rows(w, "users")}


def test_an_invitation_carries_them_to_the_account_and_never_to_who_holds_the_link(town, root):
    w = town
    with _as(w, root):
        status, made = _json("POST", "/invites", {"username": "newton", "email": "newton@example.com",
                                                  "full_name": "Isaac Newton", "phone": "+44 20 555"})
        assert status == 200, made
        assert [(r["full_name"], r["phone"]) for r in _json("GET", "/invites")[1]] == [("Isaac Newton", "+44 20 555")]
        # Sent again: the new one carries them, the one it replaced holds nothing.
        status, made = _json("POST", f"/invites/{made['id']}/resend")
        assert status == 200, made
    kept = {r["token_prefix"]: (r["full_name"], r["phone"]) for r in _rows(w, "account_invitations")}
    assert kept.pop(made["token_prefix"]) == ("Isaac Newton", "+44 20 555")
    assert list(kept.values()) == [(None, None)]
    status, shown = _json("GET", f"/invites/{made['token']}")
    assert status == 200 and "20 555" not in json.dumps(shown) and "Isaac" not in json.dumps(shown)
    status, done = _json("POST", f"/invites/{made['token']}/accept", {"password": "Correct-Horse-9-Battery"})
    assert status == 200, done
    newton = next(r["id"] for r in _rows(w, "users") if r["username"] == "newton")
    assert _held(w, newton) == ("Isaac Newton", "administrator", "+44 20 555", "administrator")
    assert {(r["full_name"], r["phone"]) for r in _rows(w, "account_invitations")} == {(None, None)}


def test_a_revoked_invitation_keeps_neither(town, root):
    w = town
    with _as(w, root):
        made = _json("POST", "/invites", {"username": "newton", "email": "n@example.com", "full_name": "Isaac Newton",
                                               "phone": "+44 20 555"})[1]
        assert _json("DELETE", f"/invites/{made['id']}")[0] == 200
    assert [(r["full_name"], r["phone"]) for r in _rows(w, "account_invitations")] == [(None, None)]


def test_an_invitation_revoked_with_its_administrator_keeps_neither(town, root):
    """Bob was an administrator and invited one. When he stops being one the vault revokes that invitation itself, and
    what he wrote about the person goes with it, as when somebody revokes it by hand."""
    w = town
    boss = _person(w, "boss", role=m.RoleEnum.ADMIN, email="boss@example.com")
    with _as(w, boss):
        status, made = _json("POST", "/invites", {"username": "newton", "email": "n@example.com", "role": "admin",
                                                  "full_name": "Isaac Newton", "phone": "+44 20 555"})
    assert status == 200, made
    with w.factory() as db:
        assert api._revoke_admin_invitations_of(db, db.get(m.User, boss), actor=db.get(m.User, root),
                                                because="demoted") == 1
        db.commit()
    (row,) = _rows(w, "account_invitations")
    assert row["revoked_at"] is not None and (row["full_name"], row["phone"]) == (None, None)


def test_the_users_list_is_searched_by_the_full_name_and_never_by_the_phone(town, root):
    w = town
    _give(w, w.bob, full_name="Robert 100% Roe", phone=PHONE)

    def found(text):
        with _as(w, root):
            return {r["username"] for r in _json("GET", "/users", query=b"search=" + text)[1]}
    assert found(b"rOBERT") == {"bob"} and found(b"100%25") == {"bob"}
    assert found(b"555") == set() and found(b"%2B30") == set() and found(b"0142") == set()


# --------------------------------------------------------------------------- where a value came from

def test_a_provider_fills_what_is_empty_and_renews_only_its_own(town):
    w = town
    acme = _provider(w)
    assert _renew(w, w.ada, acme, full_name="Ada L", phone="+1 425") == ["full_name", "phone"]
    assert _held(w, w.ada) == ("Ada L", "provider", "+1 425", "provider")
    assert _renew(w, w.ada, acme, full_name=NAME, phone="+1 425") == ["full_name"], "renewed at the next sign-in"
    assert _renew(w, w.ada, acme, full_name=None) == [], "nothing given"
    assert _held(w, w.ada).full_name == NAME, "removes nothing"
    # Typed here, by the person or an administrator: the provider's no longer.
    assert _give(w, w.ada, full_name="Countess") == ["full_name"]
    assert _give(w, w.ada, pd.ADMINISTRATOR, phone="142") == ["phone"]
    assert _renew(w, w.ada, acme, full_name="Ada L", phone="+1 425") == []
    assert _held(w, w.ada) == ("Countess", "person", "142", "administrator")
    assert _given_by(w) == (None, None)
    # Removed here: not filled again.
    assert _give(w, w.ada, full_name=None, phone="") == ["full_name", "phone"]
    assert _renew(w, w.ada, acme, full_name="Ada L", phone="+1 425") == []
    assert _held(w, w.ada)[::2] == (None, None)


def _given_by(w):
    """Which provider gave the full name and the phone number of the one account that has any."""
    (row,) = _rows(w, "person_details")
    return row["full_name_provider_id"], row["phone_provider_id"]


def test_two_providers_do_not_change_a_name_back_and_forth(town):
    """Ada signs in through both. Each renews what it gave itself, and fills only what nobody gave yet."""
    w = town
    acme, other = _provider(w), _provider(w, "Other")
    _renew(w, w.ada, acme, full_name="Ada L")
    assert _renew(w, w.ada, other, full_name="A. Lovelace", phone="+1 425") == ["phone"]
    assert _held(w, w.ada) == ("Ada L", "provider", "+1 425", "provider") and _given_by(w) == (acme, other)
    assert _renew(w, w.ada, acme, full_name=NAME, phone="142") == ["full_name"]
    assert _renew(w, w.ada, other, full_name="A. Lovelace", phone="+1 425 555") == ["phone"]
    assert _held(w, w.ada) == (NAME, "provider", "+1 425 555", "provider") and _given_by(w) == (acme, other)


def test_what_a_deleted_provider_gave_stays_and_the_next_may_take_it_over(town):
    w = town
    acme, other = _provider(w), _provider(w, "Other")
    _renew(w, w.ada, acme, full_name="Ada L")
    _renew(w, w.ada, other, phone="+1 425")
    with w.engine.begin() as c:
        t = w.md.tables["sso_providers"]
        c.execute(t.delete().where(t.c.id == acme))
    assert _held(w, w.ada) == ("Ada L", "provider", "+1 425", "provider"), "the value stays"
    assert _given_by(w) == (None, other)
    assert _renew(w, w.ada, other, full_name="A. Lovelace") == ["full_name"] and _given_by(w) == (other, other)
    assert _renew(w, w.ada, _provider(w, "Third"), full_name=NAME) == [], "and it is that one's now"


def test_the_next_provider_takes_a_value_over_also_by_giving_the_same(town):
    """The usual case: a provider is set up anew and says the same name as before. It had no owner then, and a third
    one could change it. Mutation: an equal value is never news."""
    w = town
    acme, other = _provider(w), _provider(w, "Other")
    _renew(w, w.ada, acme, full_name=NAME, phone="+1 425")
    with w.engine.begin() as c:
        t = w.md.tables["sso_providers"]
        c.execute(t.delete().where(t.c.id == acme))
    assert _renew(w, w.ada, other, full_name=NAME) == [], "nothing the person sees has changed"
    assert _given_by(w) == (other, None) and _held(w, w.ada) == (NAME, "provider", "+1 425", "provider")
    third = _provider(w, "Third")
    assert _renew(w, w.ada, third, full_name="A. Lovelace") == [] and _held(w, w.ada).full_name == NAME
    # What a person wrote here is nobody's to take over, though it is the same.
    _give(w, w.ada, phone="112")
    assert _renew(w, w.ada, third, phone="112") == [] and _given_by(w) == (other, None)
    assert _held(w, w.ada).phone_from == "person"


def test_saving_the_providers_own_value_leaves_it_the_providers(town):
    w = town
    _renew(w, w.ada, _provider(w), full_name=NAME)
    assert _give(w, w.ada, full_name=NAME) == [] and _held(w, w.ada).full_name_from == "provider"


def test_only_the_sources_that_may_write(town):
    w = town
    with w.factory() as db:
        for source in ("provider", "scim", None, ""):
            with pytest.raises(ValueError):
                pd.put(db, w.ada, {"full_name": NAME}, source)
    assert _give(w, uuid.uuid4(), full_name=NAME) == [], "nobody's account"
    assert _rows(w, "person_details") == []


# --------------------------------------------------------------------------- where they are kept and who reads them

def test_they_go_with_the_account_by_the_database_itself(town):
    w = town
    _give(w, w.dee, full_name="Dee", phone=PHONE)
    with w.engine.begin() as c:
        c.exec_driver_sql("DELETE FROM users WHERE username = 'dee'")          # as an earlier release deletes it
    assert _rows(w, "person_details") == []


def _names(tree):
    return {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)} | {
        n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def test_the_row_is_read_in_one_module_and_its_readers_are_these():
    """No list, notice, export or log carries the fields by accident: the table is read in one module, whose readers
    are a closed list, and no account's row has them."""
    assert not hasattr(m.User, "full_name") and not hasattr(m.User, "phone")
    tables, readers = set(), set()
    for path in sorted(APP.rglob("*.py")):
        name = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        if "PersonDetails" in text:
            tables.add(name)
        if "person_details" not in text or name == "app/core/person_details.py":
            continue
        for fn in ast.walk(ast.parse(text)):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                readers |= {(name, fn.name, node.func.attr) for node in ast.walk(fn) if isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "person_details"}
    assert tables == {"app/core/models.py", "app/core/person_details.py"}
    server = "app/api/api_server.py"
    assert {r for r in readers if r[2] in ("of", "one", "onto", "name_contains", "full_names")} == {
        (server, "list_users", "of"), (server, "_users_narrowed", "name_contains"), (server, "create_user", "onto"),
        (server, "get_current_user_info", "onto"), (server, "update_own_account", "onto"), (server, "_change", "onto"),
        (server, "confirm_email_change", "onto"), (server, "_with_details", "onto"),
        ("app/core/person_card.py", "card", "one"), ("app/core/person_card.py", "_fields", "one"),
        ("app/core/person_card.py", "full_names", "full_names")}


def test_a_rooms_people_are_named_by_their_username():
    from app.core import rooms
    import inspect
    assert '"name": user.username' in inspect.getsource(rooms.members)


def test_an_erased_name_takes_the_details_off_its_old_invitations(town, root):
    from app.core import person_erase
    w = town
    _insert(w, "account_invitations", id=uuid.uuid4(), username="gone", email="gone@example.com", role="user",
            token_prefix="p", token_hash="h", expires_at=datetime.utcnow() - timedelta(days=1), full_name="Gone Away",
            phone="142", username_refusals=0)
    store = person_erase.STORE_KEYS["account_invitations"]
    with w.factory() as db:
        store.erase(db, "gone", "erased-1", (), datetime.utcnow())
        db.commit()
    row = _rows(w, "account_invitations")[0]
    assert (row["username"], row["email"], row["full_name"], row["phone"]) == ("erased-1", None, None, None)
    assert person_erase.COVERAGE["person_details"] == person_erase.DELETED
