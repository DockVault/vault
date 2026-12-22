"""An account id never turns into a name beside the member list either, offline on a real database.

A vault's member list does not name whom the viewer could add by account id and could not find
(tests/test_vault_members_shown_as_found.py). The same person is held back, by the same rule, where else the vault or
the viewer's own records would name them:

  * the viewer's own activity: the dashboard's recent events and GET /api/user-management/users/{me}/activity, for the
    rows that name somebody beside their account id, rows written before included. The rows keep the name, and an
    administrator acting as one reads it;
  * who gave a vault its storage, which its managers see; the vault's owner is always named, and the order of the list
    tells nothing of a name it leaves out;
  * who opened a share, for one it was sent to by their account id. Whoever came by the share's link is named, as
    before: no id was turned into a name there;
  * the notice a vault's owner gets when somebody else gives a person access: tests/test_access_notices.py.

With nothing set, every answer is what it was.
"""
import json
import uuid
from datetime import datetime

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _rows  # noqa: E402
from test_contacts import _call, _own, _raw, town, world  # noqa: E402,F401
from test_contacts_reach import _grant, _member, _push, _req, _settings, cast, ids_as_text  # noqa: E402,F401
from test_vault_members_shown_as_found import _js, _node  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.api import dashboard_api, user_management_api  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

GIB = 1024 ** 3
EXACT = {"directory_discovery": "exact_username"}
SALES = {"directory_search_scope": "same_department"}


# --------------------------------------------------------------------------- one's own activity

def _recent(w, viewer):
    """The dashboard's recent events for ``viewer``: (action, details), newest first."""
    with w.factory() as db:
        answer = run_coroutine(_raw(dashboard_api.get_recent_events)(request=_req(), limit=100,
                                                                     current_user=db.get(m.User, viewer), db=db))
    return [(e["action"], e["details"]) for e in json.loads(answer.body)]


def _activity(w, viewer, of=None):
    """GET /api/user-management/users/{of}/activity for ``viewer`` (their own when ``of`` is not given): (action,
    details as the text it answers)."""
    with w.factory() as db:
        answer = run_coroutine(_raw(user_management_api.get_user_activity)(
            user_id=of or viewer, request=_req(), action_filter=None, days=30, limit=100,
            current_user=db.get(m.User, viewer), db=db))
    return [(e["action"], e["details"]) for e in json.loads(answer.body)]


def _named(w, feed):
    """Who the ``feed``'s grants name: {the cast's name for the id: the username told}."""
    who = {str(getattr(w, name)): name for name in ("olga", "max", "ann", "ben", "cat", "root")}
    return {who[d["user_id"]]: d["username"] for action, d in feed if action == "vault_permission_granted"}


def _in_text(feed, *names):
    """Which of ``names`` the text of ``feed`` holds anywhere."""
    text = json.dumps(feed)
    return {name for name in names if f"'{name}'" in text or f'"{name}"' in text}


@pytest.mark.parametrize("values, found", [(EXACT, {"ann"}), (SALES, {"ann", "ben"})])
def test_giving_an_account_id_access_does_not_name_the_person_in_ones_own_activity(cast, values, found):
    """max, in Sales, gives cat, ben and ann access by their account ids. His own activity names ann, his contact, and
    under the department scope ben, whom his search finds; the others' rows keep the id and the level and say no name,
    as the member list. The rows in the log keep every name, and root, an administrator, reads them in both answers.
    With nothing set max reads his rows as they are written. Mutation: the rows answered as they are: caught."""
    w = cast
    _insert(w, "user_groups", user_id=w.max, group_id=w.dept)
    _settings(w, **values)
    for who in (w.cat, w.ben, w.ann):
        assert isinstance(_grant(w, w.max, who), dict)
    told = {name: (name if name in found else None) for name in ("cat", "ben", "ann")}
    recent = _recent(w, w.max)
    assert _named(w, recent) == told
    assert all(d["level"] == "read" for action, d in recent if action == "vault_permission_granted")
    assert _in_text(recent, "cat", "ben", "ann") == found
    own = _activity(w, w.max)
    assert [action for action, _d in own].count("vault_permission_granted") == 3
    assert _in_text(own, "cat", "ben", "ann") == found
    assert all(str(getattr(w, name)) in json.dumps(own) for name in told), "the ids stay"
    # The log keeps the names, for whoever administers the vault.
    kept = {r["details"]["username"] for r in _rows(w, "audit_logs") if r["action"] == "vault_permission_granted"}
    assert kept == {"cat", "ben", "ann"}
    everyone = {name: name for name in told}
    assert _named(w, _recent(w, w.root)) == everyone
    assert _in_text(_activity(w, w.root, of=w.max), "cat", "ben", "ann") == {"cat", "ben", "ann"}
    _settings(w)
    assert _named(w, _recent(w, w.max)) == everyone
    stored = {r["details"]["user_id"]: r["details"] for r in _rows(w, "audit_logs")
              if r["action"] == "vault_permission_granted"}
    assert {d["user_id"]: d for action, d in _recent(w, w.max) if action == "vault_permission_granted"} == stored


def _log(w, who, action, **details):
    """A row of ``who``'s in the log, as a release before this one wrote it."""
    return _insert(w, "audit_logs", user_id=who, username="max", action=action, status="success",
                   timestamp=datetime.utcnow(), details=details)


def test_rows_written_before_say_no_more_and_one_whose_account_is_gone_is_not_named(cast):
    """Rows as earlier releases wrote them, under exact_username: a person removed from a share (named beside
    target_user_id) and one given access whose account no longer exists: nobody can say any more whether max could
    find them, so neither is named. A row that names max himself, or his contact, and one that names no account id
    read as they were written. Mutations: only user_id asked about: the share's row names cat; caught. An account that
    is gone taken for one that may be named: caught."""
    w = cast
    gone = uuid.uuid4()
    _log(w, w.max, "permission_revoked", target_user_id=str(w.cat), target_username="cat", permission="share:1")
    _log(w, w.max, "vault_permission_granted", user_id=str(gone), username="gerd", level="read")
    _log(w, w.max, "vault_permission_changed", user_id=str(w.max), username="max", level="read")
    _log(w, w.max, "permission_revoked", target_user_id=str(w.ann), target_username="ann", permission="share:2")
    _log(w, w.max, "file_upload", file_name="cat")
    _settings(w, **EXACT)
    for feed in (_recent(w, w.max), _activity(w, w.max)):
        assert "gerd" not in json.dumps(feed)
        assert _in_text(feed, "cat", "ann", "max") == {"cat", "ann", "max"}, "the file is still called cat"
    rows = [d for _action, d in _recent(w, w.max)]
    assert {"target_user_id": str(w.cat), "target_username": None, "permission": "share:1"} in rows
    assert {"user_id": str(gone), "username": None, "level": "read"} in rows
    assert {"user_id": str(w.max), "username": "max", "level": "read"} in rows
    assert {"target_user_id": str(w.ann), "target_username": "ann", "permission": "share:2"} in rows
    assert {"file_name": "cat"} in rows
    _settings(w)
    assert "gerd" in json.dumps(_recent(w, w.max)), "with nothing set, as before"


# --------------------------------------------------------------------------- who gave a vault its storage

@pytest.fixture
def funded(cast):
    """The vault's 15 GiB: 1 of olga's (its owner), 2 of max's, and 4 each of ann's, ben's and cat's. ann, ben and cat
    are members who manage it, as max is."""
    w = cast
    _insert(w, "user_groups", user_id=w.max, group_id=w.dept)
    for who in (w.ann, w.ben, w.cat):
        _member(w, w.V, who, manage=True)
    for who, gib in ((w.olga, 1), (w.max, 2), (w.ann, 4), (w.ben, 4), (w.cat, 4)):
        _insert(w, "vault_storage_grants", vault_id=w.V, user_id=who, granted_bytes=gib * GIB,
                created_at=datetime.utcnow(), updated_at=datetime.utcnow())
    vaults = w.md.tables["vaults"]
    with w.engine.begin() as c:
        c.execute(vaults.update().where(vaults.c.id == w.V).values(size_limit=15 * GIB))
    return w


def _storage(w, viewer):
    with w.factory() as db:
        return api._vault_storage_payload(db, db.get(m.Vault, w.V), db.get(m.User, viewer))["contributors"]


@pytest.mark.parametrize("values, named", [
    (EXACT, {"olga", "max", "ann"}), (SALES, {"olga", "max", "ann", "ben"}),
    ({}, {"olga", "max", "ann", "ben", "cat"})])
def test_who_gave_a_vault_its_storage_is_named_as_the_member_list_names_them(funded, values, named):
    """max sees olga (the owner) and himself, ann his contact, and under the department scope ben; the others by their
    account id, with what each gave. root, an administrator, sees every name. Among those who gave as much, the
    named come first, by name, and the others by their id, so their place says nothing of their names. Mutations: every
    contributor named: caught. The owner left to the rule: caught. Sorted by the names left out: caught."""
    w = funded
    _settings(w, **values)
    who = {str(getattr(w, name)): name for name in ("olga", "max", "ann", "ben", "cat")}
    rows = _storage(w, w.max)
    assert {who[r["user_id"]]: r["username"] for r in rows} == {name: (name if name in named else None)
                                                               for name in who.values()}
    assert {who[r["user_id"]]: r["granted_bytes"] // GIB for r in rows} == {"olga": 1, "max": 2, "ann": 4, "ben": 4,
                                                                           "cat": 4}
    assert [r["user_id"] for r in rows if r["is_owner"]] == [str(w.olga)]
    assert [r["user_id"] for r in rows if r["is_you"]] == [str(w.max)]
    alike = [r for r in rows if r["granted_bytes"] == 4 * GIB]
    assert alike == rows[:3]
    assert [r["username"] for r in alike if r["username"]] == sorted(named & {"ann", "ben", "cat"})
    held = [r["user_id"] for r in alike if not r["username"]]
    assert held == sorted(held) and alike[len(alike) - len(held):] == [r for r in alike if not r["username"]]
    assert {r["username"] for r in _storage(w, w.root)} == set(who.values())
    if values == EXACT:
        # olga finds none of ann, ben and cat but cat, her contact, whose name comes after theirs and whose row before.
        assert [r["username"] for r in _storage(w, w.olga)] == ["cat", None, None, None, "olga"]


# --------------------------------------------------------------------------- who opened a share

def _claims(w, viewer, share_id):
    rows = _call(w, api.list_share_claims, viewer, share_id=uuid.UUID(share_id), page=None)
    return {r["user_id"]: r["username"] for r in rows}


def test_who_opened_a_share_is_not_named_when_it_was_sent_to_their_account_id(cast):
    """exact_username: max sends a share to cat and ann by their account ids, and both open it: his list of who did
    names ann, his contact, and cat by the id he already had. ben, who came by the link, is named: no id of max's was
    turned into a name. root, an administrator, sees every name, and so does max with nothing set. Mutations: every
    recipient named: caught. Whoever came by the link held back too: caught."""
    w = cast
    _settings(w, **EXACT)
    pushed = _push(w, w.max, w.cat, w.ann)
    assert isinstance(pushed, dict), pushed
    share = pushed.get("id") or pushed["share"]["id"]
    for who in (w.cat, w.ann, w.ben):
        _insert(w, "share_claims", share_id=uuid.UUID(share), user_id=who, claimed_at=datetime.utcnow(),
                download_count=0, preview_count=0, revoked=False)
    everyone = {str(w.cat): "cat", str(w.ann): "ann", str(w.ben): "ben"}
    assert _claims(w, w.max, share) == {**everyone, str(w.cat): None}
    assert _claims(w, w.root, share) == everyone
    # Taking cat's access back: the row is max's own, and does not name them either.
    _call(w, api.revoke_share_claim, w.max, share_id=uuid.UUID(share), user_id=w.cat, request=_req())
    taken = [d for action, d in _recent(w, w.max) if action == "permission_revoked"]
    assert [(d["target_user_id"], d["target_username"]) for d in taken] == [(str(w.cat), None)]
    _settings(w)
    assert _claims(w, w.max, share) == everyone


# --------------------------------------------------------------------------- the page

def test_the_page_shows_whoever_is_not_named_by_the_start_of_their_account_id():
    """A contributor to a vault's storage and a recipient of a share without a name read "Name not shown" with the
    first eight characters of their account id, as the member list shows them, and the question before a recipient is
    removed does not say "null". The named ones read as before. Mutation: the name used as it is: caught."""
    out = _node(_js("_el") + _js("unnamedPerson") + _js("renderShareClaims") + r"""
const id = '41d4870b-1111-2222-3333-444455556666';
const other = '52d4870b-1111-2222-3333-444455556666';
const wrap = document.createElement('div');
const asked = [];
globalThis.kickShareRecipient = (share, user, name) => asked.push([user, name]);
renderShareClaims('s', [{ user_id: id, username: null, download_count: 1, preview_count: 0 },
                        { user_id: other, username: 'ann', download_count: 0, preview_count: 0 }], wrap);
const rows = [...wrap.children].map((row) => row.textContent);
const small = unnamedPerson(id);
console.log(JSON.stringify({ rows, text: small.textContent, title: small.title }));
""")
    assert "Name not shown" in out["rows"][0] and "41d4870b" in out["rows"][0]
    assert "null" not in out["rows"][0] and "Unknown" not in out["rows"][0]
    assert "ann" in out["rows"][1] and "Name not shown" not in out["rows"][1]
    assert out["text"].startswith("Name not shown") and out["text"].endswith("41d4870b")
    assert out["title"] == ("Not named: you can't find this person in a search and they are not your contact. "
                            "Account id: 41d4870b-1111-2222-3333-444455556666")
    storage = _js("loadVaultStorageCard")
    assert "c.username ? People.card(_el('span', null, c.username), { id: c.user_id, username: c.username })" in storage
    assert ": unnamedPerson(c.user_id)" in storage
    kick = _js("kickShareRecipient")
    assert "'Remove ' + (username || 'this person') + ' from this share?" in kick
