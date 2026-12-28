"""What a vault's access and member list tell about a person, offline on a real database.

  * Granting a vault's access answers the same whoever it names: the level and the id the caller sent, never the
    person's username.
  * A vault's member list shows a member's address only where the search finds that member: under
    directory_search_scope same_department a member outside the viewer's departments shows theirs to a contact only
    (and to an administrator acting as one), as one without an address shows none.
  * Nor does it name a member whom the viewer could add by account id but could not find: under exact_username one
    who is not their contact, under same_department one outside their departments who is not their contact. Else
    granting an id and reading the list would turn the id into a name. Their row keeps the id, the level, and when and
    by whom they were added. Who added a row is named by the same rule, the vault's owner always. A member the viewer
    could not add by id (one who chose to be found by contacts only, a suspended one) is named as before.
  * With nothing set, with the deployment scope, under off and with share_with_contacts_only, every answer is byte for
    byte what it was.
  * The web app shows a member the list does not name as "Name not shown" with the start of their account id.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows  # noqa: E402
from test_contacts import _own, _raw, _search, town, world  # noqa: E402,F401
from test_contacts_reach import _grant, _member, _settings, _req, cast, ids_as_text  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("olga", "max", "ann", "ben", "cat", "root", "dan")


def _list(w, viewer, *, temp=False):
    """GET /vaults/{id}/permissions for ``viewer``: its body, as bytes."""
    with w.factory() as db:
        user = db.get(m.User, viewer)
        if temp:
            user._is_temp_session = True
        answer = run_coroutine(_raw(api.list_vault_permissions)(request=_req(), vault_id=w.V, current_user=user,
                                                                db=db))
    return answer.body


def _who(w, user_id):
    """The cast's name for an account id (as the row carries it), whatever the row says of the person."""
    return {str(getattr(w, name)): name for name in NAMES if hasattr(w, name)}[str(user_id)]


def _by_id(w, body):
    """The rows of ``body`` keyed by the cast's name for each row's account id."""
    return {_who(w, row["user_id"]): row for row in json.loads(body)}


def _emails(w, body):
    return {name: row["email"] for name, row in _by_id(w, body).items()}


def _usernames(w, body):
    return {name: row["username"] for name, row in _by_id(w, body).items()}


def _plain(w, body):
    """The rows of ``body`` as the wire carries them, each id written as its person's name and each time as T, in name
    order (the database returns them in no set order), so they read the same in every run."""
    rows = re.findall(r"\{[^{}]*\}", body.decode())
    assert body.decode() == "[" + ", ".join(rows) + "]", "a member list is a list of flat rows"
    plain = []
    for text in rows:
        for name in NAMES:
            text = text.replace(str(getattr(w, name)), name)
        plain.append(re.sub(r'"added_at": "[^"]*"', '"added_at": "T"', text))
    return sorted(plain, key=lambda row: json.loads(row)["user_id"])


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


def _row(name, email, manage=False, username=True):
    level = "true" if manage else "false"
    address = f'"{email}"' if email else "null"
    shown = f'"{name}"' if username else "null"
    return (f'{{"user_id": "{name}", "username": {shown}, "photo": null, "email": {address}, '
            f'"read_permission": true, "write_permission": {level}, "delete_permission": {level}, '
            f'"manage_permission": {level}, "added_at": "T", "added_by": null, "added_by_username": null, '
            f'"added_by_photo": null, "has_encryption_key": null, "pending_key_setup": false}}')


# Captured from 0.37.0 (the code before this change), max viewing: nothing set (every address), and exact_username,
# off and share_with_contacts_only (his own and his contact ann's; each the same bytes). Since 0.42.0 the version of a
# photo stands beside each name (tests/test_profile_photos.py): none here, for nobody here has one.
FROZEN_MAX = [_row("ann", "ann@example.com"), _row("ben", "ben@example.com"), _row("cat", "cat@example.com"),
              _row("dan", None), _row("max", "max@example.com", True), _row("root", "root@example.com", True)]
FROZEN_MAX_CONTACTS = [_row("ann", "ann@example.com"), _row("ben", None), _row("cat", None), _row("dan", None),
                       _row("max", "max@example.com", True), _row("root", None, True)]


def test_where_nobody_is_held_back_the_member_list_is_byte_for_byte_as_it_was(members):
    """max's member list with nothing set and with the deployment scope named (every address), and under off and with
    share_with_contacts_only, where only contacts may be reached: the rows 0.37.0 answered, byte for byte, the photos aside."""
    w = members
    assert _plain(w, _list(w, w.max)) == FROZEN_MAX
    _settings(w, directory_search_scope="deployment")
    assert _plain(w, _list(w, w.max)) == FROZEN_MAX
    for values in ({"directory_discovery": "off"}, {"share_with_contacts_only": True},
                   {"share_with_contacts_only": True, "directory_search_scope": "same_department"}):
        _settings(w, **values)
        assert _plain(w, _list(w, w.max)) == FROZEN_MAX_CONTACTS, values


def test_under_exact_username_a_member_list_names_only_whom_the_viewer_may_find_or_could_not_add(members):
    """exact_username: max finds nobody but by their exact username, so he could add ben, cat, dan and root by their
    ids without knowing their names: their rows are 0.37.0's with no username; ann, his contact, and he himself are
    named. Only the usernames change. Mutations: the usernames not held back (names_shown answering everyone's): ben,
    cat, dan and root named again; caught. The viewer's contacts left out of who is found: ann held back; caught."""
    w = members
    _settings(w, directory_discovery="exact_username")
    assert _plain(w, _list(w, w.max)) == [
        _row("ann", "ann@example.com"), _row("ben", None, username=False), _row("cat", None, username=False),
        _row("dan", None, username=False), _row("max", "max@example.com", True),
        _row("root", None, True, username=False)]
    # olga sees cat, her contact, named; an administrator acting as one sees every name; a temporary credential is
    # nobody's contact: max's credential names him only.
    assert _usernames(w, _list(w, w.olga)) == {"max": None, "root": None, "ann": None, "ben": None, "cat": "cat",
                                               "dan": None}
    assert _usernames(w, _list(w, w.root)) == {name: name for name in ("max", "root", "ann", "ben", "cat", "dan")}
    assert _usernames(w, _list(w, w.max, temp=True)) == {"max": "max", "root": None, "ann": None, "ben": None,
                                                         "cat": None, "dan": None}


def test_a_member_the_viewer_could_not_add_by_id_is_named_as_before(members):
    """exact_username, and ben chose to be found by his contacts only: max could not add ben by his id (the
    zero-knowledge vault, which neither is in, answers him "not found"), so ben's name tells max nothing an id would;
    cat, switched off, is out of anyone's reach the same way. Both are named, as they were. Under the department
    scope, cat, outside max's departments, letting only her contacts share with her is out of his reach too: named.
    Mutation: the reach left out (every member max cannot find held back): ben and cat held back; caught."""
    w = members
    _settings(w, directory_discovery="exact_username")
    _own(w, w.ben, findable_by="contacts")
    _own(w, w.cat, is_active=False)
    for who in (w.ben, w.cat):
        assert _grant(w, w.max, who, vault=w.Z) == (404, "User not found"), "out of max's reach"
    assert _usernames(w, _list(w, w.max)) == {"max": "max", "root": None, "ann": "ann", "ben": "ben", "cat": "cat",
                                              "dan": None}
    _own(w, w.ben, findable_by=None)
    _own(w, w.cat, is_active=True, reachable_by="contacts")
    _settings(w, directory_search_scope="same_department")
    assert _grant(w, w.max, w.cat, vault=w.Z) == (404, "User not found"), "out of max's reach"
    assert _usernames(w, _list(w, w.max)) == {"max": "max", "root": None, "ann": "ann", "ben": "ben", "cat": "cat",
                                              "dan": None}


def test_under_the_department_scope_a_member_list_shows_a_name_and_an_address_only_where_the_search_finds_them(
        members):
    """directory_search_scope same_department; max is in Sales with ben. cat (olga's contact, in no department), dan
    and root (an administrator, in none) are outside max's departments and not his contacts, and he could add each by
    their id: their rows show no username and no address, so cat's, who has one, and dan's, who has none, are one
    answer. ann, his contact, shows hers in no shared department. Only those usernames and addresses change.
    Mutations: the scope not passed to the member list (or not applied in it): cat's and root's addresses come back;
    caught. The department left out of who is found: ben held back; caught."""
    w = members
    before = json.loads(_list(w, w.max))
    _settings(w, directory_search_scope="same_department")
    body = _list(w, w.max)
    rows = _by_id(w, body)
    own = ("user_id", "added_at")
    assert {k: v for k, v in rows["cat"].items() if k not in own} == \
        {k: v for k, v in rows["dan"].items() if k not in own}, "a held-back person is told as one with no address"
    assert _emails(w, body) == {"max": "max@example.com", "root": None, "ann": "ann@example.com",
                                "ben": "ben@example.com", "cat": None, "dan": None}
    assert _usernames(w, body) == {"max": "max", "root": None, "ann": "ann", "ben": "ben", "cat": None, "dan": None}
    expected = [{**row, "email": None, "username": None} if row["username"] in ("root", "cat", "dan") else row
                for row in before]
    key = lambda row: _who(w, row["user_id"])  # noqa: E731
    assert sorted(json.loads(body), key=key) == sorted(expected, key=key), "only the held-back names and addresses"
    # olga, in no department: cat (her contact) only.
    assert _emails(w, _list(w, w.olga)) == {"max": None, "root": None, "ann": None, "ben": None,
                                            "cat": "cat@example.com", "dan": None}
    assert _usernames(w, _list(w, w.olga)) == {"max": None, "root": None, "ann": None, "ben": None, "cat": "cat",
                                               "dan": None}
    # An administrator acting as one sees every address and name; a temporary credential is nobody's contact.
    assert _plain(w, _list(w, w.root)) == FROZEN_MAX
    temp = _list(w, w.max, temp=True)
    assert _emails(w, temp) == {"max": "max@example.com", "root": None, "ann": None, "ben": "ben@example.com",
                                "cat": None, "dan": None}
    assert _usernames(w, temp) == {"max": "max", "root": None, "ann": None, "ben": "ben", "cat": None, "dan": None}
    # The control: the same department scope, and cat in Sales: her name and address are shown again.
    _insert(w, "user_groups", user_id=w.cat, group_id=w.dept)
    assert _by_id(w, _list(w, w.max))["cat"]["email"] == "cat@example.com"
    assert _by_id(w, _list(w, w.max))["cat"]["username"] == "cat"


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


@pytest.mark.parametrize("values", [{"directory_search_scope": "same_department"},
                                    {"directory_discovery": "exact_username"}])
def test_granting_an_id_and_reading_the_member_list_does_not_name_whom_the_search_keeps_hidden(cast, values):
    """max, in Sales, has the ids of cat and of dan (neither his contact, neither in Sales) and not their names: the
    search for "ca" or "da" finds neither. He grants both by id and reads the member list: their two rows are one
    answer, the id and time aside, made of what he sent and did (the id, the level, when, by him), with no name and
    no address. The control: ann, his contact, is named, and under the department scope ben, in Sales, whom his
    search finds. Mutation: the usernames not held back (as before this change): the two rows name cat and dan and
    differ; caught."""
    w = cast
    w.dan = _person(w, "dan", email="dan@example.com")
    _insert(w, "user_groups", user_id=w.max, group_id=w.dept)
    _settings(w, **values)
    for prefix in ("ca", "da"):
        assert _search(w, w.max, prefix) == [], prefix
    for who in (w.cat, w.dan, w.ann, w.ben):
        assert isinstance(_grant(w, w.max, who), dict)
    rows = _by_id(w, _list(w, w.max))
    for name in ("cat", "dan"):
        assert rows[name]["user_id"] == str(getattr(w, name))
        assert name not in json.dumps(rows[name]) and "example.com" not in json.dumps(rows[name]), rows[name]
    own = ("user_id", "added_at")
    assert {k: v for k, v in rows["cat"].items() if k not in own} == \
        {k: v for k, v in rows["dan"].items() if k not in own} == {
            "username": None, "photo": None, "email": None, "read_permission": True, "write_permission": False,
            "delete_permission": False, "manage_permission": False, "added_by": str(w.max),
            "added_by_username": "max", "added_by_photo": None, "has_encryption_key": None,
            "pending_key_setup": False}
    found = {"ann", "ben"} if "directory_search_scope" in values else {"ann"}
    assert {name for name in ("ann", "ben") if rows[name]["username"] == name} == found, "the control"
    _forget_grants(w, w.cat, w.dan, w.ann, w.ben)


def test_who_added_a_member_is_named_by_the_same_rule_and_the_owner_always(members):
    """exact_username. root (an administrator) adds ann, olga (the owner) adds ben, max adds cat. max sees himself and
    olga named as who added (whoever sees a vault sees its owner's name) and root not, as root's own row is not named.
    Mutations: who added a row named whatever the rule says: root named; caught. The owner left to the rule: olga
    held back; caught."""
    w = members
    _forget_grants(w, w.ann, w.ben, w.cat)
    _settings(w, directory_discovery="exact_username")
    for actor, who in ((w.root, w.ann), (w.olga, w.ben), (w.max, w.cat)):
        assert isinstance(_grant(w, actor, who), dict), (actor, who)
    rows = _by_id(w, _list(w, w.max))
    assert {name: (row["added_by"], row["added_by_username"]) for name, row in rows.items()
            if name in ("ann", "ben", "cat")} == {
        "ann": (str(w.root), None), "ben": (str(w.olga), "olga"), "cat": (str(w.max), "max")}
    assert rows["root"]["username"] is None
    # An administrator acting as one, and the deployment's defaults, name every one who added.
    assert {row["added_by_username"] for row in json.loads(_list(w, w.root)) if row["added_by"]} == \
        {"root", "olga", "max"}
    _settings(w)
    assert {row["added_by_username"] for row in json.loads(_list(w, w.max)) if row["added_by"]} == \
        {"root", "olga", "max"}


def _group_access(w, viewer):
    """GET /vaults/{id}/group-access for ``viewer``: each department's granter as (id, username), by department."""
    with w.factory() as db:
        rows = run_coroutine(_raw(api.list_vault_group_access)(vault_id=w.V, current_user=db.get(m.User, viewer),
                                                               db=db))
    return {row["name"]: (row["added_by"], row["added_by_username"]) for row in rows}


def test_who_granted_a_department_is_named_by_the_member_lists_rule_and_the_owner_always(members):
    """exact_username. root (an administrator, whom max could add by id but cannot find) granted Ops, olga (the
    owner) Legal, max himself Sales, ann (his contact) HR. The group-access view shows max the names the member list
    shows him: root's not, the others'; every row keeps its granter's id. Mutations: the granters named whatever the
    rule says: root named; caught. The owner left to the rule: olga held back; caught."""
    w = members
    for name, granter in (("Ops", w.root), ("Legal", w.olga), ("Sales", w.max), ("HR", w.ann)):
        group = w.dept if name == "Sales" else _insert(w, "groups", name=name)
        _insert(w, "vault_group_access", vault_id=w.V, group_id=group, permission="read", added_by=granter)
    _settings(w, directory_discovery="exact_username")
    assert _group_access(w, w.max) == {"Ops": (str(w.root), None), "Legal": (str(w.olga), "olga"),
                                       "Sales": (str(w.max), "max"), "HR": (str(w.ann), "ann")}
    # The member list agrees: it names neither root nor anyone else the view holds back.
    assert _usernames(w, _list(w, w.max))["root"] is None
    # An administrator acting as one, and the deployment's defaults, name every granter.
    everyone = {"Ops": (str(w.root), "root"), "Legal": (str(w.olga), "olga"), "Sales": (str(w.max), "max"),
                "HR": (str(w.ann), "ann")}
    assert _group_access(w, w.root) == everyone
    _settings(w)
    assert _group_access(w, w.max) == everyone


# --------------------------------------------------------------------------- the file list and file info

def _files(w, monkeypatch, markers=()):
    """A file in the vault for each (uploader, last modifier) of the cast's names; and the upload markers an SFTP write
    would publish, each by the member named, as Redis would hand them over."""
    import uuid as _uuid
    from app.core import security, upload_marker
    made = {}
    with w.factory() as db:
        for label, (up, mod) in {"by-ann": ("ann", None), "by-ben": ("ben", None), "by-olga-root": ("olga", "root"),
                                 "by-max": ("max", None), "by-cat": ("cat", None)}.items():
            f = m.File(id=_uuid.uuid4(), vault_id=w.V, original_name=label, size_bytes=1, storage_path=label,
                       uploaded_by=getattr(w, up), modified_by=getattr(w, mod) if mod else None)
            db.add(f)
            made[label] = f.id
        db.commit()
    rows = [{"member_id": str(getattr(w, who)), "enc_name": "marker-" + who, "web": False} for who in markers]
    monkeypatch.setattr(upload_marker, "list_folder", lambda vault_id, folder_id: list(rows))
    monkeypatch.setattr(security, "decrypt_upload_marker_name", lambda vault_id, folder_id, enc: enc)
    return made


def _listing(w, viewer):
    """GET /vaults/{id}/files for ``viewer``: each file's (modified_by_name, modified_by_id), by name, and each upload
    marker's uploading_by, by its name."""
    with w.factory() as db:
        out = run_coroutine(_raw(api.list_vault_files)(request=_req(), vault_id=w.V, folder_id=None,
                                                       current_user=db.get(m.User, viewer), db=db,
                                                       x_vault_password=None))
    items = json.loads(out.body)["items"]
    files = {i["name"]: (i["modified_by_name"], i["modified_by_id"]) for i in items if not i.get("in_progress")}
    marks = {i["name"]: i["uploading_by"] for i in items if i.get("in_progress")}
    return files, marks


def _info(w, viewer, file_id):
    with w.factory() as db:
        out = run_coroutine(_raw(api.get_file_info)(vault_id=w.V, file_id=file_id, request=_req(),
                                                    current_user=db.get(m.User, viewer), db=db, x_vault_password=None))
    return {k: out[k] for k in ("created_by", "created_by_id", "modified_by", "modified_by_id")}


def test_the_file_list_and_file_info_name_whom_the_member_list_names_and_keep_the_ids(members, monkeypatch):
    """exact_username: the file list's "last modified by", its upload markers' "by" and the file info's "created by"
    and "modified by" name only whom the member list names max (himself, ann his contact, olga the vault's owner);
    ben, cat and root, whom he could add by id and cannot find, keep their account id and no name. Mutations: the
    names not passed through the member list's rule: ben named in the list, the markers and the info; caught. The
    owner left to the rule: olga held back; caught."""
    w = members
    made = _files(w, monkeypatch, markers=("ann", "ben", "olga"))
    _settings(w, directory_discovery="exact_username")
    files, marks = _listing(w, w.max)
    assert files == {"by-ann": ("ann", str(w.ann)), "by-ben": (None, str(w.ben)), "by-olga-root": (None, str(w.root)),
                     "by-max": ("max", str(w.max)), "by-cat": (None, str(w.cat))}
    assert marks == {"marker-ann": "ann", "marker-ben": None, "marker-olga": "olga"}
    assert _info(w, w.max, made["by-olga-root"]) == {"created_by": "olga", "created_by_id": str(w.olga),
                                                     "modified_by": None, "modified_by_id": str(w.root)}
    assert _info(w, w.max, made["by-ben"])["created_by"] is None
    # The member list agrees.
    assert {name: _usernames(w, _list(w, w.max))[name] for name in ("ann", "ben", "cat", "root")} == {
        "ann": "ann", "ben": None, "cat": None, "root": None}
    # An administrator acting as one, and the deployment's defaults, see every name, as before.
    everyone = {"by-ann": ("ann", str(w.ann)), "by-ben": ("ben", str(w.ben)), "by-olga-root": ("root", str(w.root)),
                "by-max": ("max", str(w.max)), "by-cat": ("cat", str(w.cat))}
    assert _listing(w, w.root) == (everyone, {"marker-ann": "ann", "marker-ben": "ben", "marker-olga": "olga"})
    _settings(w)
    assert _listing(w, w.max)[0] == everyone
    assert _info(w, w.max, made["by-olga-root"])["modified_by"] == "root"


def test_under_the_department_scope_the_file_list_names_whom_the_search_finds(members, monkeypatch):
    """directory_search_scope same_department: max finds ben, who is in Sales with him; cat and root, outside it and not
    his contacts, show no name in the file list or the file info, as in the member list."""
    w = members
    made = _files(w, monkeypatch)
    _settings(w, directory_search_scope="same_department")
    files, _marks = _listing(w, w.max)
    assert {label: name for label, (name, _id) in files.items()} == {
        "by-ann": "ann", "by-ben": "ben", "by-olga-root": None, "by-max": "max", "by-cat": None}
    assert _info(w, w.max, made["by-cat"])["created_by"] is None
    assert _info(w, w.max, made["by-ben"])["created_by"] == "ben"
    assert {name: _usernames(w, _list(w, w.max))[name] for name in ("ben", "cat", "root")} == {
        "ben": "ben", "cat": None, "root": None}


# --------------------------------------------------------------------------- the web app's member list

APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _js(name: str) -> str:
    start = re.search(r"\n(async )?function " + re.escape(name) + r"\(", APP).start() + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = ("const dom = require('./tests/js/mini_dom.js');\ndom.install();\n"
            "const fs = require('fs');\nconst vm = require('vm');\n"
            "vm.runInThisContext(fs.readFileSync('static/js/people.js', 'utf8'), { filename: 'people.js' });\n"
            + _js("escapeHtml") + _js("notNamedTitle") + _js("vaultMemberPerson") + body)
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_web_app_shows_a_member_the_list_does_not_name_by_the_start_of_their_id():
    """A row with a username is the person's chip, as before; one without is "Name not shown" and the first eight
    characters of the account id, the whole id in the tooltip, as a chip coloured by the id. Mutation: the plain chip
    for both (as before this change): the row reads "Unknown" with no id; caught."""
    out = _node(r"""
const id = '41d4870b-1111-2222-3333-444455556666';
const named = vaultMemberPerson(id, 'cat');
const unnamed = vaultMemberPerson(id, null);
const small = vaultMemberPerson(id, '', null, { small: true });
const attr = (html, name) => { const m = html.match(new RegExp(name + '="([^"]*)"')); return m ? m[1] : null; };
const chip = People.chip({ id, username: attr(unnamed, 'data-person-name'),
                           display_name: attr(unnamed, 'data-person-display') });
console.log(JSON.stringify({
    named, named_plain: People.placeholder({ id, username: 'cat' }),
    text: unnamed.replace(/<[^>]*>/g, '').trim(), title: attr(unnamed, 'title'),
    chip: chip.textContent, chip_colour: chip.querySelector('.person-avatar').className,
    small: small.includes('data-person-small="1"'),
}));
""")
    assert out["named"] == out["named_plain"], "a named member is drawn as before"
    assert out["text"] == "41d4870b"
    assert out["title"] == ("Not named: you can&#039;t find this person in a search and they are not your contact. "
                            "Account id: 41d4870b-1111-2222-3333-444455556666")
    assert out["chip"] == "Name not shown" and "person-c" in out["chip_colour"]
    assert out["small"]


def test_the_member_list_draws_each_member_and_who_added_them_through_the_same_helper():
    body = _js("loadVaultPermissions")
    assert "${vaultMemberPerson(perm.user_id, perm.username, perm.photo)}${pendingBadge}" in body
    assert "vaultMemberPerson(perm.added_by, perm.added_by_username, perm.added_by_photo, { small: true })" in body
    assert "People.placeholder(" not in body
