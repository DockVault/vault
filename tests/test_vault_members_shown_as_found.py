"""What a vault's access and member list tell about a person, offline on a real database.

  * Granting a vault's access answers the same whoever it names: the level and the id the caller sent, never the
    person's username.
  * A vault's member list shows a member's address only where the search finds that member: under
    directory_search_scope same_department a member outside the viewer's departments shows theirs to a contact only
    (and to an administrator acting as one), as one without an address shows none. The usernames are as before, and
    with the department scope off every answer is byte for byte what it was.
"""
import json
import re

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows  # noqa: E402
from test_contacts import _raw, town, world  # noqa: E402,F401
from test_contacts_reach import _grant, _member, _settings, _req, cast, ids_as_text  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


def _list(w, viewer, *, temp=False):
    """GET /vaults/{id}/permissions for ``viewer``: its body, as bytes."""
    with w.factory() as db:
        user = db.get(m.User, viewer)
        if temp:
            user._is_temp_session = True
        answer = run_coroutine(_raw(api.list_vault_permissions)(request=_req(), vault_id=w.V, current_user=user,
                                                                db=db))
    return answer.body


def _name(row):
    return row["username"]


def _emails(body):
    return {row["username"]: row["email"] for row in json.loads(body)}


def _plain(w, body):
    """The rows of ``body`` as the wire carries them, each id written as its person's name and each time as T, in name
    order (the database returns them in no set order), so they read the same in every run."""
    rows = re.findall(r"\{[^{}]*\}", body.decode())
    assert body.decode() == "[" + ", ".join(rows) + "]", "a member list is a list of flat rows"
    plain = []
    for text in rows:
        for name in ("olga", "max", "ann", "ben", "cat", "root", "dan"):
            text = text.replace(str(getattr(w, name)), name)
        plain.append(re.sub(r'"added_at": "[^"]*"', '"added_at": "T"', text))
    return sorted(plain, key=lambda row: json.loads(row)["username"])


@pytest.fixture
def members(cast):
    """The cast (tests/test_contacts_reach.py): olga owns the vault, max and root manage it, ann is max's contact,
    cat olga's, ben is in Sales. Here max is in Sales too, and ann, ben, cat and dan (no address, no department) are
    members."""
    w = cast
    w.dan = _person(w, "dan")
    _insert(w, "user_groups", user_id=w.max, group_id=w.dept)
    for who in (w.ann, w.ben, w.cat, w.dan):
        _member(w, w.V, who)
    return w


def _row(name, email, manage=False):
    level = "true" if manage else "false"
    address = f'"{email}"' if email else "null"
    return (f'{{"user_id": "{name}", "username": "{name}", "email": {address}, "read_permission": true, '
            f'"write_permission": {level}, "delete_permission": {level}, "manage_permission": {level}, '
            f'"added_at": "T", "added_by": null, "added_by_username": null, "has_encryption_key": null, '
            f'"pending_key_setup": false}}')


# Captured from 0.37.0 (the code before this change), max viewing, with the department scope off: nothing set (every
# address), and exact_username (his own and his contact ann's).
FROZEN_MAX = [_row("ann", "ann@example.com"), _row("ben", "ben@example.com"), _row("cat", "cat@example.com"),
              _row("dan", None), _row("max", "max@example.com", True), _row("root", "root@example.com", True)]
FROZEN_MAX_EXACT = [_row("ann", "ann@example.com"), _row("ben", None), _row("cat", None), _row("dan", None),
                    _row("max", "max@example.com", True), _row("root", None, True)]


def test_with_the_department_scope_off_the_member_list_is_byte_for_byte_as_it_was(members):
    """max's member list with nothing set, with the deployment scope named, and under exact_username: the rows 0.37.0
    answered, byte for byte."""
    w = members
    assert _plain(w, _list(w, w.max)) == FROZEN_MAX
    _settings(w, directory_search_scope="deployment")
    assert _plain(w, _list(w, w.max)) == FROZEN_MAX
    _settings(w, directory_discovery="exact_username")
    assert _plain(w, _list(w, w.max)) == FROZEN_MAX_EXACT


def test_under_the_department_scope_a_member_list_shows_an_address_only_where_the_search_finds_the_member(members):
    """directory_search_scope same_department; max is in Sales with ben. cat (olga's contact, in no department) and
    root (an administrator, in none) are outside max's departments and not his contacts: their rows show no address,
    as dan's, who has none, shows none: a hidden address and no address are one answer. ann, his contact, shows hers
    in no shared department. Only the addresses change: the usernames, levels and the rest are as they were.
    Mutation: the scope not passed to the member list (or not applied in it): cat's and root's addresses come back;
    caught."""
    w = members
    before = json.loads(_list(w, w.max))
    _settings(w, directory_search_scope="same_department")
    body = _list(w, w.max)
    rows = {row["username"]: row for row in json.loads(body)}
    own = ("user_id", "username", "added_at")
    assert {k: v for k, v in rows["cat"].items() if k not in own} == \
        {k: v for k, v in rows["dan"].items() if k not in own}, "a hidden address is told as none"
    assert _emails(body) == {"max": "max@example.com", "root": None, "ann": "ann@example.com",
                             "ben": "ben@example.com", "cat": None, "dan": None}
    expected = [{**row, "email": None} if row["username"] in ("root", "cat") else row for row in before]
    assert sorted(json.loads(body), key=_name) == sorted(expected, key=_name), "only the hidden addresses change"
    # olga, in no department: cat (her contact) only, and her own were she listed.
    assert _emails(_list(w, w.olga)) == {"max": None, "root": None, "ann": None, "ben": None,
                                         "cat": "cat@example.com", "dan": None}
    # An administrator acting as one sees every address; a temporary credential is nobody's contact.
    assert _emails(_list(w, w.root)) == {json.loads(row)["username"]: json.loads(row)["email"] for row in FROZEN_MAX}
    assert _emails(_list(w, w.max, temp=True)) == {"max": "max@example.com", "root": None, "ann": None,
                                                   "ben": "ben@example.com", "cat": None, "dan": None}
    # The control: the same department scope, and cat in Sales: her address is shown again.
    _insert(w, "user_groups", user_id=w.cat, group_id=w.dept)
    assert _emails(_list(w, w.max))["cat"] == "cat@example.com"


def _forget_grants(w, *who):
    t = w.md.tables["vault_members"]
    with w.engine.begin() as c:
        for user in who:
            c.execute(t.delete().where(t.c.vault_id == w.V, t.c.user_id == user))


@pytest.mark.parametrize("values", [{}, {"directory_search_scope": "same_department"},
                                    {"directory_discovery": "exact_username"}])
def test_granting_access_answers_alike_whoever_it_names(cast, values):
    """max grants read to ben (in Sales, which max joins here) and to cat (outside his departments, not his contact):
    the answers are the same, the id each was sent aside, and neither holds a username. Mutation: the username back
    in the answer's message; caught (the two answers differ, and each names its person)."""
    w = cast
    _insert(w, "user_groups", user_id=w.max, group_id=w.dept)
    _settings(w, **values)
    answers = {}
    for name in ("ben", "cat"):
        target = getattr(w, name)
        answer = _grant(w, w.max, target)
        assert isinstance(answer, dict), (name, answer)
        assert answer["user_id"] == str(target) and answer["level"] == "read"
        assert name not in json.dumps(answer), answer
        answers[name] = {k: v for k, v in answer.items() if k != "user_id"}
    assert answers["ben"] == answers["cat"] == {"message": "Permission 'read' granted.", "level": "read"}
    assert {str(r["user_id"]) for r in _rows(w, "vault_members", vault_id=w.V)} >= {str(w.ben), str(w.cat)}
    _forget_grants(w, w.ben, w.cat)
