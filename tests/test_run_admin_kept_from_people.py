"""On a personal deployment (DEPLOYMENT_PROFILE=personal) a temporary administrator is kept from the people's content
(app/core/run_admins.py, kept_from_people), offline on a real database: tests/test_run_admin_refusals.py's world, each
request sent through the application as the account it names.

Whoever runs such a deployment does not read the files of the people on it, so an account made for one run of its
administration may not become one of them (their password, a reset link, their address, their passkeys and second
factor), open their vaults to anyone, or read the words they wrote. Each step is refused with one sentence that says
who can, before anything is written. The same step from an administrator with an account of its own goes ahead, and so
does a temporary administrator's on a standard deployment, so each refusal is this rule's own."""
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _file, _insert, _person, _rows, _session, _vault, world  # noqa: E402,F401
from test_run_admin_link import linked  # noqa: E402,F401
from test_run_admin_refusals import _call, _refused_and_unchanged, _sign_in_requests, _state, team  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import run_admins  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def personal(team, monkeypatch):
    """The team (a standing administrator ``root``, a temporary one, an account of each kind the administration
    admits), on a personal deployment, with a person ``ann`` who holds a vault, an address and a session."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    team.standard = lambda: monkeypatch.setattr(settings, "deployment_profile", "standard")
    team.ann = _person(team.w, "ann", email="ann@example.com")
    team.vault_of_ann = _vault(team.w, team.ann, "Letters to my doctor")
    _session(team.w, team.ann)
    return team


# --------------------------------------------------------------------------- sign-in details

def test_nobodys_sign_in_details_are_changed_by_it(personal):
    """A person's password, a reset link (made, or sent by email), the second factor, the address (through each route)
    and its confirmation, and a passkey's removal: each refused with the sentence that names the person and the host,
    and nothing changed: no link, no change recorded, the sessions as they were. So for an account that may view or
    manage users and for an auditor; for an administrator with the sentence that says the host cannot either."""
    w = personal.w
    people = {"ann": personal.ann, **{k: personal.managers[k] for k in ("viewer", "manager", "auditor")}}
    for kind, uid in people.items():
        for method, path, body in _sign_in_requests(w, uid, sftp=False, confirm=kind != "auditor"):
            _refused_and_unchanged(personal, personal.temporary, method, path, body, uid, run_admins.NO_PERSONS_SIGN_IN)
        assert _rows(w, "password_reset_tokens", user_id=uid) == []
        assert _rows(w, "credential_changes", target_user_id=uid) == []
    boss = personal.managers["administrator"]
    for method, path, body in _sign_in_requests(w, boss, sftp=False):
        _refused_and_unchanged(personal, personal.temporary, method, path, body, boss,
                               run_admins.NO_SIGN_IN_DETAILS_HERE)


def test_the_sentence_names_who_can_and_is_true(personal, capsys):
    """The person, under Your account, and whoever runs the server, whose reset-password works for a person there. It
    is read on the Users page, so it names no command."""
    from test_host_accounts import _host, _named
    from app.core.host_operator import ACTIONS
    assert "under Your account" in run_admins.NO_PERSONS_SIGN_IN
    assert "whoever runs the server can help" in run_admins.NO_PERSONS_SIGN_IN
    assert not [action for action in ACTIONS if "-" in action and action in run_admins.NO_PERSONS_SIGN_IN]
    answer, code, _err = _host(capsys, "reset-password", *_named("ann"))
    assert code == 0 and answer["ok"] is True, answer


def test_an_administrator_of_its_own_and_a_standard_deployment_go_ahead(personal):
    """The same requests: an administrator with an account of its own makes them on the personal deployment, and a
    temporary administrator on a standard one, each the first change to that person."""
    w = personal.w

    def makes(actor):
        for body in ({"password": "Another-Passw0rd!77"}, {"email": f"n-{uuid.uuid4().hex[:6]}@example.com"}):
            who = _person(w, "p-" + uuid.uuid4().hex[:6], email=f"p-{uuid.uuid4().hex[:6]}@example.com")
            assert _call(w, actor, "PATCH", f"/users/{who}", body)[0] == 200
        for path in ("/users/{}/reset-link", "/users/{}/second-factor/reset"):
            who = _person(w, "p-" + uuid.uuid4().hex[:6], email=f"p-{uuid.uuid4().hex[:6]}@example.com")
            assert _call(w, actor, "POST", path.format(who))[0] == 200
    makes(personal.root)
    personal.standard()
    makes(personal.temporary)


def test_an_edit_that_keeps_the_address_still_saves(personal):
    """The Edit user dialog sends the address it read with every save: unchanged, it is no change of the sign-in
    details, so what is beside it is saved. So for one an earlier release stored with capitals (each route compares it
    folded), for a temporary administrator and one with an account of its own; another address is a change."""
    w = personal.w
    status, answer = _call(w, personal.temporary, "PATCH", f"/users/{personal.ann}",
                           {"email": "ann@example.com", "role": "user", "is_active": False})
    assert status == 200 and answer["is_active"] is False, answer
    dave = _person(w, "dave", email="Dave@Example.com")
    routes = ("PATCH", f"/users/{dave}"), ("PUT", f"/api/user-management/users/{dave}")
    for actor in (personal.temporary, personal.root):
        for method, path in routes:
            for on in (False, True):
                status, answer = _call(w, actor, method, path, {"email": "Dave@Example.com", "is_active": on})
                assert status == 200 and _rows(w, "users", id=dave)[0]["is_active"] is on, (path, answer)
    assert _rows(w, "users", id=dave)[0]["email"] == "Dave@Example.com"
    for uid in (personal.ann, dave):
        assert _rows(w, "credential_changes", target_user_id=uid) == []
    for method, path in routes:
        assert _call(w, personal.temporary, method, path, {"email": "dave2@example.com", "is_active": False}) == (
            403, {"detail": run_admins.NO_PERSONS_SIGN_IN})
    assert _rows(w, "users", id=dave)[0]["is_active"] is True


def _held(w, target, by, kind="reset_link"):
    now = datetime.utcnow()
    return _insert(w, "credential_changes", kind=kind, target_user_id=target, requested_by_id=by,
                   requested_by_name="root", requested_at=now, expires_at=now + timedelta(days=2), status="held")


def test_a_held_change_is_not_approved_by_it_and_may_be_denied(personal, monkeypatch):
    """A change to a person's sign-in details that waits for a second administrator: the temporary administrator's
    approval is refused with the same sentence, before the rule on who may approve is asked (an administrator of long
    standing passes that one), and the request keeps waiting. Denying it opens nothing, and stays open to it."""
    from app.core import credential_changes as cc
    w = personal.w
    monkeypatch.setattr(cc, "approval_refusal", lambda db, change, approver: None)
    change = _held(w, personal.ann, personal.root)
    before = _state(w, personal.ann)
    answer = _call(w, personal.temporary, "POST", f"/admin/credential-requests/{change}/approve")
    assert answer == (403, {"detail": run_admins.NO_PERSONS_SIGN_IN}), answer
    assert _state(w, personal.ann) == before and _rows(w, "credential_changes", id=change)[0]["status"] == "held"
    status, answer = _call(w, personal.temporary, "POST", f"/admin/credential-requests/{change}/deny")
    assert status == 200 and _rows(w, "credential_changes", id=change)[0]["status"] == "denied", answer


def test_the_users_page_is_told_why_and_only_for_the_accounts_it_may_not_change(personal):
    """GET /users and GET /users/{id} say why the viewer may not change an account's sign-in details, so the page
    offers no control for them: for everyone but itself, to a temporary administrator on a personal deployment. To an
    administrator with an account of its own, and on a standard deployment, nothing is said."""
    w = personal.w

    def said(viewer):
        status, rows = _call(w, viewer, "GET", "/users")
        assert status == 200, rows
        listed = {uuid.UUID(r["id"]): r["sign_in_details_refused"] for r in rows}
        for uid in (personal.ann, personal.root, personal.temporary):
            status, one = _call(w, viewer, "GET", f"/users/{uid}")
            assert status == 200 and one["sign_in_details_refused"] == listed[uid], one
        return listed
    listed = said(personal.temporary)
    assert listed.pop(personal.temporary) is None
    admins = {personal.root, personal.managers["administrator"], personal.managers["temporary"]}
    assert listed == {uid: run_admins.NO_SIGN_IN_DETAILS_HERE if uid in admins else run_admins.NO_PERSONS_SIGN_IN
                      for uid in listed} and personal.ann in listed
    assert set(said(personal.root).values()) == {None}
    personal.standard()
    assert set(said(personal.temporary).values()) == {None}


def test_what_opens_nothing_stays_open_to_it(personal):
    """Ending a person's sessions, locking and unlocking, switching off and on, and deleting the account of a person
    who has no main vault yet (an account that owns any other vault is deleted by nobody, so no file goes with one)."""
    w = personal.w
    bob = _person(w, "bob")
    for method, path, body in (("POST", "/users/{}/terminate-sessions", None),
                               ("PATCH", "/users/{}", {"is_locked": True}),
                               ("PATCH", "/users/{}", {"is_locked": False}),
                               ("PATCH", "/users/{}", {"is_active": False}),
                               ("PATCH", "/users/{}", {"is_active": True}), ("POST", "/users/{}/delete", None)):
        status, answer = _call(w, personal.temporary, method, path.format(bob), body)
        assert status == 200, (method, path, body, answer)
    assert _rows(w, "users", id=bob) == []
    assert _call(w, personal.temporary, "POST", f"/users/{personal.ann}/delete")[0] == 409


def _main_vault(w, user):
    vault = _vault(w, user, "My vault")
    _insert(w, "default_vaults", user_id=user, vault_id=vault, created_at=datetime.utcnow())
    return vault


@pytest.mark.parametrize("files", [1, 0], ids=["with a file in it", "empty"])
def test_it_deletes_nobody_who_has_a_main_vault(personal, files):
    """The main vault goes with its owner's account, files and all. So a temporary administrator deletes nobody who has
    one, with a file in it or empty alike (its answer tells no more of a person's vault): the sentence names switching
    the account off, which it may do, and the host's commands. The account, the vault, the file
    and its bytes stay, and the try is recorded with whose account it was and nothing of the vault. An administrator
    with an account of its own goes ahead, and so does a temporary one on a standard deployment."""
    from app.core import host_operator
    w = personal.w
    bob, cy = _person(w, "bob"), _person(w, "cy")
    vaults = {uid: _main_vault(w, uid) for uid in (bob, cy)}
    kept = [_rows(w, "files", id=_file(w, vaults[uid], 12, uploaded_by=uid))[0] for uid in (bob, cy) for _ in
            range(files)]
    refused = (403, {"detail": run_admins.NO_DELETING})
    assert _call(w, personal.temporary, "POST", f"/users/{bob}/delete") == refused
    assert _rows(w, "users", id=bob) and _rows(w, "vaults", id=vaults[bob]) and _rows(w, "default_vaults", user_id=bob)
    assert _rows(w, "files", vault_id=vaults[bob]) == kept[:files]
    assert all(Path(row["storage_path"]).exists() for row in kept)
    rows = _rows(w, "audit_logs", action=run_admins.REFUSED_ACTION)
    assert [(r["user_id"], str(r["resource_id"]), r["details"]) for r in rows] == [
        (personal.temporary, str(bob), {"kind": "account", "target_username": "bob"})]
    assert _call(w, personal.temporary, "PATCH", f"/users/{bob}", {"is_active": False})[0] == 200
    for command, option in (("suspend", None), ("delete-person", "--with-data")):
        assert command in run_admins.NO_DELETING and command in host_operator.ACTIONS
        assert option is None or option in run_admins.NO_DELETING
    assert _call(w, personal.root, "POST", f"/users/{bob}/delete")[0] == 200
    personal.standard()
    assert _call(w, personal.temporary, "POST", f"/users/{cy}/delete")[0] == 200
    assert not [row for row in _rows(w, "vaults") if row["id"] in vaults.values()]
    assert not any(Path(row["storage_path"]).exists() for row in kept)


def test_a_main_vault_made_while_it_deletes_the_account_is_read(personal, monkeypatch):
    """The person's first sign-in makes their main vault. One made just before the deletion takes its turn at the
    person's vaults is read under that turn, and the account stays."""
    from app.core import account_limits
    w = personal.w
    bob, real = _person(w, "bob"), account_limits.take_vault_turn

    def turn(db, user_id):
        if not _rows(w, "default_vaults", user_id=bob):
            _main_vault(w, bob)
        return real(db, user_id)
    monkeypatch.setattr(account_limits, "take_vault_turn", turn)
    assert _call(w, personal.temporary, "POST", f"/users/{bob}/delete") == (403, {"detail": run_admins.NO_DELETING})
    assert _rows(w, "users", id=bob) and _rows(w, "default_vaults", user_id=bob)


# --------------------------------------------------------------------------- vaults

def _group(w, name):
    return _insert(w, "groups", name=name, created_at=datetime.utcnow(), updated_at=datetime.utcnow())


def _access(w, vault):
    return (_rows(w, "vault_members", vault_id=vault), _rows(w, "vault_group_access", vault_id=vault))


def test_it_neither_sees_nor_changes_who_reaches_somebodys_vault(personal):
    """Who has access to a person's vault, a member added or removed, and a department given access or taken off it:
    each refused, the vault's access as it was. An administrator with an account of its own reads them, and so does a
    temporary one on a standard deployment."""
    w, vault = personal.w, personal.vault_of_ann
    bob, staff = _person(w, "bob"), _group(w, "Staff")
    _insert(w, "vault_members", vault_id=vault, user_id=bob, read_permission=True, write_permission=False,
            delete_permission=False, manage_permission=False, added_at=datetime.utcnow())
    _insert(w, "vault_group_access", vault_id=vault, group_id=staff, permission="read", added_at=datetime.utcnow())
    accomplice, before = _person(w, "carol"), _access(w, vault)
    reads = (("GET", f"/vaults/{vault}/permissions", None), ("GET", f"/vaults/{vault}/group-access", None))
    writes = (("POST", f"/vaults/{vault}/permissions", {"user_id": str(accomplice), "level": "read"}),
              ("DELETE", f"/vaults/{vault}/permissions/{bob}", None),
              ("POST", f"/vaults/{vault}/group-access", {"group_id": str(staff), "permission": "write"}),
              ("DELETE", f"/vaults/{vault}/group-access/{staff}", None))
    for method, path, body in reads + writes:
        status, answer = _call(w, personal.temporary, method, path, body)
        assert status == 403 and answer["detail"].startswith("Only the vault owner"), (method, path, answer)
    assert _access(w, vault) == before
    for method, path, _body in reads:
        assert _call(w, personal.root, method, path)[0] == 200
    personal.standard()
    for method, path, _body in reads:
        assert _call(w, personal.temporary, method, path)[0] == 200


def test_no_rule_that_admits_an_administrator_to_a_vault_admits_it(personal):
    """Each place that asks whether an account decides about a vault, a zero-knowledge vault's keys, how long somebody's
    link lasts, or a vault's deletion: yes for its owner and for an administrator with an account of its own, no for the
    temporary one, whose own vault stays its own; and yes for it on a standard deployment."""
    from app.api import ecc_router
    from app.core.authorization import PermissionDeniedError, PermissionService
    from app.services.vault_service import VaultService
    w = personal.w

    def says(uid, owner=personal.ann):
        with w.factory() as db:
            user = db.get(m.User, uid)
            vault = db.query(m.Vault).filter(m.Vault.owner_id == owner).first()
            return [api._is_vault_owner_or_admin(vault, user), api._can_manage_vault(db, vault, user),
                    ecc_router._is_owner_or_admin(vault, user), ecc_router._can_manage_vault(db, vault, user),
                    PermissionService(db).can_manage_vault(user, vault.id), api._may_extend(db, user, vault.owner_id)]
    assert says(personal.ann) == says(personal.root) == [True] * 6
    assert says(personal.temporary) == [False] * 6
    _vault(w, personal.temporary, "its own")
    assert says(personal.temporary, owner=personal.temporary) == [True] * 6
    with w.factory() as db:
        with pytest.raises(PermissionDeniedError):
            VaultService(db, PermissionService(db)).delete_vault_rows(personal.vault_of_ann,
                                                                      db.get(m.User, personal.temporary))
    assert len(_rows(w, "vaults", id=personal.vault_of_ann)) == 1
    personal.standard()
    assert says(personal.temporary) == [True] * 6


def test_a_member_who_only_reads_is_no_manager_of_the_keys_for_being_one(personal):
    """A credential's right to a zero-knowledge vault's keys: an administrator who is a member there and only reads
    counts as one who manages it, which a temporary one does not (read it may, being a member)."""
    from app.core import zk_temp_access
    w = personal.w
    vault = _vault(w, personal.ann, "Sealed", kind="zero_knowledge")

    def rights(uid):
        with w.factory() as db:
            user, sealed = db.get(m.User, uid), db.get(m.Vault, vault)
            return [zk_temp_access.zk_grant_has_key_authority(db, user, sealed, [cap])
                    for cap in ("vault.see_files", "vault.change_permissions")]
    for uid in (personal.root, personal.temporary):
        assert rights(uid) == [False, False], "no member"
        _insert(w, "vault_members", vault_id=vault, user_id=uid, read_permission=True, write_permission=False,
                delete_permission=False, manage_permission=False)
        _insert(w, "vault_member_keys", vault_id=vault, user_id=uid, encrypted_dek="d", ephemeral_public_key="e",
                key_version=1, is_active=True)
    assert rights(personal.root) == [True, True]
    assert rights(personal.temporary) == [True, False]
    personal.standard()
    assert rights(personal.temporary) == [True, True]


# Where the application asks "the person whose it is, or an administrator" with the administrator's power alone, so a
# temporary administrator on a personal deployment too, and why nothing of a person's content comes of it.
ITS_OWN_OR_ANY_ADMINISTRATORS = {
    "deactivate_temp_credential": "ends a sign-in",
    "deactivate_temp_credential_by_id": "ends a sign-in",
    "delete_temp_credential": "ends a sign-in",
    "delete_temp_credential_by_id": "ends a sign-in",
    "terminate_temp_credential_sessions": "ends a sign-in",
    "_device_for_account_or_404": "suspends or revokes a device: ends its sign-ins",
    "get_user": "one account's row, without what it is not shown",
    "get_user_detail": "one account's row, without what it is not shown",
    "get_user_storage": "how much an account holds",
    "get_user_plan": "how much an account may hold",
    "get_user_activity": "the audit log's rows of one account, without names",
    "list_user_temp_credentials": "how many sign-ins an account made, without the words written on them",
}


def _or_an_administrator(source: str):
    """The functions of ``source`` that ask "is this theirs, or do they act as an administrator" in one condition:
    acts_as_admin joined by "and" or "or" with a comparison of ids (an owner's, a creator's, a sender's, an
    uploader's: any of them)."""
    import ast
    tree = ast.parse(source)

    def calls_it(node):
        return any(isinstance(c, ast.Call) and str(getattr(c.func, "id", getattr(c.func, "attr", ""))).endswith(
            "acts_as_admin") for c in ast.walk(node))

    def compares_ids(node):
        return any(isinstance(c, ast.Compare) and any(
            str(getattr(side, "id", getattr(side, "attr", ""))).lower().endswith("id")
            for side in ast.walk(c) if isinstance(side, (ast.Name, ast.Attribute))) for c in ast.walk(node))

    def walk(node, function):
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else function
            if isinstance(child, ast.BoolOp) and calls_it(child) and compares_ids(child):
                yield name
            yield from walk(child, name)
    return set(walk(tree, "?"))


def test_no_check_of_somebody_elses_thing_asks_for_an_administrator_past_the_rule():
    """The places above ask run_admins.rules_others_vaults, never the administrator's power alone. A new one that
    compares whose something is (its owner, creator, sender or uploader) "or an administrator" with acts_as_admin is
    found here, until somebody says why it opens nothing (ITS_OWN_OR_ANY_ADMINISTRATORS)."""
    root = Path(api.__file__).resolve().parent.parent
    found = set()
    for path in sorted(root.rglob("*.py")):
        found |= _or_an_administrator(path.read_text(encoding="utf-8"))
    assert found == set(ITS_OWN_OR_ANY_ADMINISTRATORS)
    # The finder itself: each way of asking it, and none where no one's id is compared.
    for line in ("vault.owner_id == user.id or acts_as_admin(user)", "not acts_as_admin(me) and note.sender_id != me.id",
                 "str(f.uploaded_by_id) != str(me.id) and not power.acts_as_admin(me)"):
        assert _or_an_administrator(f"def here(user, me, f):\n    return {line}\n") == {"here"}, line
    assert _or_an_administrator("def here(me):\n    return acts_as_admin(me) and may(me)\n") == set()


def test_a_department_that_opens_a_vault_takes_nobody_from_it(personal, monkeypatch):
    """Adding a person to a department that has access to somebody's vault, or that a live share names: refused with the
    sentence, nobody added (the harmless one of the same request neither), and recorded with what it would have opened.
    A department that opens nothing takes people from it, and so does one that opens only what the person holds
    already; an administrator with an account of its own adds to each. (Past the refusal the route asks PostgreSQL's
    JSON for the shares too, which this database has not: the step after it answers here in its place.)"""
    from app.core import access_notices
    w = personal.w
    # The vault's owner gains nothing by joining, and the database lists her before the others (by id, and as she was
    # added): the answer for her must not be taken as the answer for everyone in the request, in either order.
    owner = uuid.UUID(int=1)
    with w.factory() as s:
        s.add(m.User(id=owner, username="abe", password_hash="x", role=m.RoleEnum.USER, is_active=True,
                     is_locked=False))
        s.commit()
    vault, bob, carol = _vault(w, owner, "Abe's"), _person(w, "bob"), _person(w, "carol")
    opening, shared, plain = _group(w, "Opening"), _group(w, "Shared"), _group(w, "Plain")
    _insert(w, "vault_group_access", vault_id=vault, group_id=opening, permission="read", added_at=datetime.utcnow())
    share = str(uuid.uuid4())
    past = (418, {"detail": "past the refusal"})

    def reach(*_a):
        raise api.HTTPException(status_code=past[0], detail=past[1]["detail"])
    monkeypatch.setattr(access_notices, "Reach", reach)
    monkeypatch.setattr(api, "_shares_opened_by_joining",
                        lambda db, user, gid: [share] if gid == shared and user.id == bob else [])
    for group in (opening, shared):
        for who in ([owner, carol, bob], [bob, carol, owner]):
            body = {"user_ids": [str(uid) for uid in who]}
            answer = _call(w, personal.temporary, "POST", f"/groups/{group}/members", body)
            assert answer == (403, {"detail": run_admins.NO_WAY_INTO_VAULTS}), answer
            assert _rows(w, "user_groups", group_id=group) == []
    rows = [r["details"] for r in _rows(w, "audit_logs", action="group_members_add_refused")]
    assert [(row["vault_ids"], row["share_ids"]) for row in rows] == [([str(vault)], [])] * 2 + [([], [share])] * 2
    for actor, group, who in ((personal.temporary, plain, bob), (personal.temporary, opening, owner),
                              (personal.root, opening, bob), (personal.root, shared, bob)):
        assert _call(w, actor, "POST", f"/groups/{group}/members", {"user_ids": [str(who)]}) == past
    personal.standard()
    assert _call(w, personal.temporary, "POST", f"/groups/{opening}/members", {"user_ids": [str(bob)]}) == past


# --------------------------------------------------------------------------- what people wrote

SECRET = "Results of my blood test"


def _links(w, owner, vault):
    now = datetime.utcnow()
    common = dict(owner_id=owner, token_len=22, secret_kind="none", use_count=0, view_count=0, revoked=False,
                  created_at=now, message=SECRET, expires_at=now + timedelta(days=1))
    _insert(w, "note_public_links", token_hash=uuid.uuid4().hex, title_snapshot=SECRET, body_snapshot=SECRET, **common)
    pub = {k: v for k, v in common.items() if k in w.md.tables["public_links"].c}
    _insert(w, "public_links", token_hash=uuid.uuid4().hex, vault_id=vault, target_type="file", **pub)
    rec = {k: v for k, v in common.items() if k in w.md.tables["receivers"].c}
    _insert(w, "receivers", token_hash=uuid.uuid4().hex, vault_id=vault, label=SECRET, kind="standard", paused=False,
            upload_count=0, reserved_bytes=0, **rec)


LISTS = {"/admin/note-links": ("links", {"title", "message"}), "/admin/public-links": ("links", {"message"}),
         "/admin/receivers": ("receivers", {"label", "message"})}


def test_the_lists_of_links_do_not_show_it_what_people_wrote(personal):
    """A note's title, an upload link's label and the message on any link are null for it, with words_shown false (so
    the page does not say there are none) and may_extend false; whose link it is, its state and its dates stay. No word
    of theirs is anywhere in the answer, whole or paged. Everyone else reads the lists as before."""
    w = personal.w
    _links(w, personal.ann, personal.vault_of_ann)
    for path, (key, words) in LISTS.items():
        status, whole = _call(w, personal.root, "GET", path)
        assert status == 200 and [whole[key][0][word] for word in words] == [SECRET] * len(words), whole
        assert not {"words_shown", "may_extend", "may_revoke"} & set(whole[key][0])
        for asked in (path, path + "?limit=5"):
            status, answer = _call(w, personal.temporary, "GET", asked)
            (row,) = answer[key]
            assert status == 200 and SECRET not in repr(answer), answer
            assert {word: row[word] for word in words} == dict.fromkeys(words)
            assert (row["words_shown"], row["may_extend"]) == (False, False)
            assert (row["owner"], row["status"]) == ("ann", "active")
            assert row.get("may_revoke") is (False if key == "receivers" else None)     # it pauses that one instead
            left = {k: v for k, v in row.items() if k not in words | {"words_shown", "may_extend", "may_revoke"}}
            assert left == {k: v for k, v in whole[key][0].items() if k not in words}
    personal.standard()
    for path, (key, words) in LISTS.items():
        assert SECRET in repr(_call(w, personal.temporary, "GET", path)[1])


def _upload_link(w, owner, *, holds, **more):
    """An upload link of ``owner``'s in a vault of its own, which holds a file kept 40 days or nothing."""
    vault = _vault(w, owner, "recv")
    now = datetime.utcnow()
    values = {"expires_at": now + timedelta(days=30), "revoked": False, "paused": False, "upload_count": 1, **more}
    link = _insert(w, "receivers", owner_id=owner, token_hash=uuid.uuid4().hex, token_len=22, secret_kind="none",
                   vault_id=vault, kind="standard", reserved_bytes=0, created_at=now, keep_days_applied=True, **values)
    if holds:
        file_id = _file(w, vault, 10)
        with w.engine.begin() as c:
            files = w.md.tables["files"]
            c.execute(files.update().where(files.c.id == file_id).values(expires_at=now + timedelta(days=40)))
    return link, vault


def _of_link(w, link, vault):
    """What a pause must leave: the vault's rows, its files' days and all of the link but its pause."""
    (row,) = _rows(w, "receivers", id=link)
    return ({k: v for k, v in row.items() if k != "paused"}, _rows(w, "vaults", id=vault),
            [(f["id"], f["expires_at"]) for f in _rows(w, "files", vault_id=vault)])


@pytest.mark.parametrize("holds", [True, False], ids=["a file", "nothing"])
def test_it_pauses_somebodys_upload_link_and_does_not_end_it(personal, monkeypatch, holds):
    """Ended, the link's files would be deleted 10 days from now and not on their day, and a vault that holds nothing
    would go at once with the link. Paused, it takes no uploads, and nothing else changes: its owner resumes it. An
    administrator with an account of its own, and a temporary one on a standard deployment, end it."""
    w = personal.w
    monkeypatch.setattr(api.receiver_policy, "keep_days_after_close", lambda *_a, **_k: 10)
    monkeypatch.setattr(api.emptied_link_vaults, "applies", lambda db: True)
    link, vault = _upload_link(w, personal.ann, holds=holds)
    before = _of_link(w, link, vault)
    answer = {"ok": True, "id": str(link), "revoked": False, "paused": True, "vault_deleted": False,
              "ended_now": False}
    for _twice in range(2):
        assert _call(w, personal.temporary, "POST", f"/admin/receivers/{link}/revoke") == (200, answer)
        assert _of_link(w, link, vault) == before
    assert _rows(w, "receivers", id=link)[0]["paused"] is True
    (told,) = _rows(w, "audit_logs", action="receiver_pause")
    assert (told["resource_id"], told["details"]) == (str(link), {"owner_id": str(personal.ann)})
    assert _rows(w, "audit_logs", action="receiver_admin_revoke") == []
    status, answer = _call(w, personal.ann, "POST", f"/receivers/{link}/pause", {"paused": False})
    assert (status, answer["paused"]) == (200, False)

    assert _call(w, personal.root, "POST", f"/admin/receivers/{link}/revoke")[1]["revoked"] is True
    if holds:
        assert _of_link(w, link, vault)[2] != before[2], "ended by another administrator, its files' day moves"
    else:
        assert _rows(w, "vaults", id=vault) == [], "ended by another administrator, its empty vault goes"
    personal.standard()
    link, _vault_of_it = _upload_link(w, personal.ann, holds=True)
    assert _call(w, personal.temporary, "POST", f"/admin/receivers/{link}/revoke")[1]["revoked"] is True


@pytest.mark.parametrize("ended", [{"revoked": True}, {"expires_at": datetime(2026, 1, 1)}, {"max_uploads": 1}],
                         ids=["revoked", "expired", "used up"])
def test_a_link_that_has_ended_is_left_as_it_is(personal, ended):
    w = personal.w
    link, vault = _upload_link(w, personal.ann, holds=False, **ended)
    before = _rows(w, "receivers", id=link)
    status, answer = _call(w, personal.temporary, "POST", f"/admin/receivers/{link}/revoke")
    assert (status, answer["paused"], answer["revoked"]) == (200, False, bool(ended.get("revoked")))
    assert _rows(w, "receivers", id=link) == before and _rows(w, "vaults", id=vault)
    assert _rows(w, "audit_logs", action="receiver_pause") == []
    assert _call(w, personal.temporary, "POST", f"/admin/receivers/{uuid.uuid4()}/revoke")[0] == 404


def test_the_list_of_temporary_credentials_does_not_show_it_their_notes(personal):
    """A personal deployment offers no temporary credentials, but those made before it became one are still listed: the
    note somebody wrote on one is null for it. An administrator with an account of its own reads it, and so does a
    temporary one on a standard deployment."""
    w, now = personal.w, datetime.utcnow()
    _insert(w, "temporary_credentials", user_id=personal.ann, temp_username="temp-ann", credential_hash="x",
            created_at=now, expires_at=now + timedelta(days=1), deactivate_at=now + timedelta(days=1), is_active=True,
            is_used=False, can_create_temp_credentials=False, vault_access_mode="selected", note=SECRET)

    def note(actor):
        status, (row,) = _call(w, actor, "GET", "/temp-creds/list")
        assert status == 200 and row["username"] == "ann", row
        return row["note"]
    assert note(personal.root) == SECRET
    assert note(personal.temporary) is None
    personal.standard()
    assert note(personal.temporary) == SECRET


def test_the_client_tasks_page_names_vaults_by_their_ids_to_it(personal, monkeypatch):
    """The overview, the answer of an action and the export: a vault's name is not in them for a temporary
    administrator on a personal deployment, its id is; the people are named, as on the Users page. An administrator
    with an account of its own sees the name."""
    from app.api import client_task_admin_router as router
    from app.core import client_tasks as ct
    w = personal.w
    task = ct.ClientTask(key="test.vault", version=1, trigger=ct.PRODUCT, mode=ct.BACKGROUND, scope=ct.SCOPE_VAULT,
                         needs=(), access_before_done=ct.OLD_WAY,
                         steps=(ct.TaskStep("move", ("GET /client-tasks/mine",)),),
                         audit=("client_task_completed",), derive_done=lambda db, user_id=None, vault_id=None: False,
                         modes=(ct.BLOCKING,), says="A change.")
    monkeypatch.setattr(ct, "CATALOG", (task,))
    monkeypatch.setattr(router, "_guarded", lambda db, user, request: None)
    monkeypatch.setattr(router, "limit_statements", lambda db: None)
    with w.factory() as db:
        row = m.ClientTaskProgress(task_key="test.vault", task_version=1, vault_id=personal.vault_of_ann)
        db.add(row)
        db.commit()
        unit = str(row.id)
    name, vid = "Letters to my doctor", str(personal.vault_of_ann)

    def answers(actor):
        mode = {"key": "test.vault", "version": 1, "unit_ids": [unit], "mode": "blocking"}
        out = [_call(w, actor, "GET", "/admin/client-tasks"), _call(w, actor, "POST", "/admin/client-tasks/mode", mode)]
        assert [status for status, _body in out] == [200, 200], out
        with pytest.raises(json.JSONDecodeError) as csv:        # the export is no JSON: its text is what was refused
            _call(w, actor, "GET", "/admin/client-tasks/export")
        assert csv.value.doc.startswith("task,version,"), csv.value.doc
        return [repr(out[0]), repr(out[1]), csv.value.doc]
    for answer in answers(personal.temporary):
        assert name not in answer and vid in answer, answer
    for answer in answers(personal.root):
        assert name in answer, answer
