"""The host command finds an account by its id, and leaves one that manages people or audits alone when asked to (python
-m app.core.host_operator, the actions on one account, --account-id and --not-a-manager; app/core/host_accounts.py).
Offline: each test runs the whole command on the throwaway database of tests/test_host_accounts.py.
tests/test_host_not_a_manager_pg.py holds the locks on a real PostgreSQL.
"""
import json
import uuid
from datetime import datetime

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import host_accounts, host_operator  # noqa: E402
from app.core import models as m  # noqa: E402
from test_host_accounts import _host, _insert, _invite, _named, _person, _rows, world  # noqa: E402,F401

pytestmark = pytest.mark.unit


def _update(w, table, where, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(*[t.c[k] == v for k, v in where.items()]).values(**values))


# --------------------------------------------------------------------------- an account by its id

def test_lookup_answers_the_accounts_id_and_whether_it_manages_people(world, capsys):
    ada, root = _person(world, "ada"), _person(world, "root", role=m.RoleEnum.ADMIN)
    helper, looker, auditor = (_person(world, who) for who in ("helper", "looker", "auditor"))
    _grant(world, helper, "USER_VIEW", "USER_MANAGE")
    _grant(world, looker, "USER_VIEW")
    _grant(world, ada, "DASHBOARD_VIEW")
    _auditor(world, auditor)
    for name, account, manager in (("ada", ada, False), ("root", root, True), ("helper", helper, True),
                                   ("looker", looker, True), ("auditor", auditor, True)):
        by_name = _host(capsys, "lookup", "--username", name)[0]["account"]
        assert (by_name["id"], by_name["manager"]) == (str(account), manager), name
        assert _host(capsys, "lookup", "--account-id", str(account))[0]["account"] == by_name


def _grant(w, user, *groups):
    """The permissions as the grant's route writes them: each with what it depends on (USER_MANAGE with USER_VIEW)."""
    for group in groups:
        _insert(w, "user_endpoint_permissions", user_id=user, endpoint_group=group, granted_at=datetime.utcnow())


def _auditor(w, user):
    """An auditor right proposed for ``user``, which counts from the proposal on."""
    return _insert(w, "auditor_grants", user_id=user, username_at_grant="who", status="proposed",
                   proposed_by_username="root", proposed_at=datetime.utcnow(), approved_by_operator=False)


# Every action on one account, with what it needs beside the account, and a word its answer holds when it is done.
ACTIONS_ON_ONE = [("lookup", []), ("limits", []), ("reset-password", []), ("reset-second-factor", []), ("unlock", []),
                  ("release-key-hold", []), ("clear-passkey-requirement", []), ("restore-passkey-requirement", []),
                  ("restore-sftp", []), ("suspend", []), ("reactivate", []), ("set-limits", ["--vaults", "2"]),
                  ("set-entitlements", ["--public-links", "off"]), ("delete-person", ["--with-data"])]


def test_every_action_on_one_account_is_covered_here():
    assert sorted(a for a, _more in ACTIONS_ON_ONE) == sorted(host_operator.ACCOUNT_ACTIONS)


@pytest.mark.parametrize("action, more", ACTIONS_ON_ONE, ids=[a for a, _more in ACTIONS_ON_ONE])
def test_an_action_on_one_account_takes_the_id_alone_or_with_the_name_of_that_account(world, capsys, action, more):
    """The username changed hands since the tool looked the account up: ada became ada-2, and somebody else is ada.
    The name with the first ada's id is refused by every action, with nothing written; the id alone finds the first
    ada under the new name, and the two together do when they name one account."""
    first = _person(world, "ada", email="ada@example.com")
    with world.factory() as db:
        db.get(m.User, first).username = "ada-2"
        db.commit()
    second = _person(world, "ada", email="second@example.com")
    before = {t: _rows(world, t) for t in ("users", "audit_logs", "active_sessions")}
    for argv in (["--username", "ada", "--account-id", str(first)],
                 [*_named("ada"), "--account-id", str(first)],
                 ["--username", "", "--account-id", str(first)]):
        answer, code, _err = _host(capsys, action, *argv, *more)
        assert code == 2 and "do not name one account" in answer["error"], (argv, answer)
    for bad, said in ((str(uuid.uuid4()), "There is no account with that id."),
                      ("", "That is not an account id"), ("ada", "That is not an account id")):
        answer, code, _err = _host(capsys, action, "--username", "ada", "--account-id", bad, *more)
        assert code == 2 and said in answer["error"], (bad, answer)
    assert before == {t: _rows(world, t) for t in before}, "refused, and something was written"

    for argv in (["--account-id", str(first)], ["--username", "ada-2", "--account-id", str(first)]):
        answer, code, _err = _host(capsys, action, *argv, *more)
        assert "do not name one account" not in answer.get("error", ""), answer
        if action == "delete-person":
            assert code == 0 and (answer["account"], answer["deleted"]) == ("ada-2", True), answer
            break
    left = {r["id"]: r for r in _rows(world, "users")}
    assert left[second] == next(r for r in before["users"] if r["id"] == second), "the other account was touched"
    assert (first in left) == (action != "delete-person")
    if action == "suspend":
        assert left[first]["is_active"] is False


def test_a_username_typed_again_beside_the_id_must_be_the_accounts(world, capsys):
    ada = _person(world, "ada")
    answer, code, _err = _host(capsys, "suspend", "--account-id", str(ada), "--confirm-username", "bob")
    assert code == 2 and answer["error"].startswith("The username typed again does not match")
    assert _rows(world, "users")[0]["is_active"] is True
    assert _host(capsys, "suspend", "--account-id", str(ada), "--confirm-username", "ada")[1] == 0


def test_a_lookup_names_an_account_or_an_invitation_and_not_both(world, capsys):
    ada = _person(world, "ada")
    made, _code, _err = _invite(capsys)
    for named in (["--username", "ada"], ["--account-id", str(ada)]):
        answer, code, _err = _host(capsys, "lookup", "--invitation", made["invitation"], *named)
        assert (answer, code) == ({"ok": False, "error": "Look up an account or an invitation, one at a time."}, 2)
    answer, code, _err = _host(capsys, "lookup")
    assert (answer, code) == ({"ok": False, "error": "Name the account with --username or --account-id."}, 2)


# --------------------------------------------------------------------------- not a manager

ACTIONS_THAT_ASK = [("suspend", []), ("delete-person", ["--with-data"]), ("set-limits", ["--vaults", "2"]),
                    ("set-entitlements", ["--public-links", "off"])]


@pytest.mark.parametrize("action, more", ACTIONS_THAT_ASK, ids=[a for a, _more in ACTIONS_THAT_ASK])
@pytest.mark.parametrize("why", ["administrator", "manages", "views", "auditor"])
def test_not_a_manager_leaves_an_account_that_manages_people_or_audits_alone(world, capsys, action, more, why):
    _person(world, "root", role=m.RoleEnum.ADMIN)
    bo = _person(world, "bo", role=m.RoleEnum.ADMIN if why == "administrator" else m.RoleEnum.USER)
    if why in ("manages", "views"):
        _grant(world, bo, *(("USER_VIEW", "USER_MANAGE") if why == "manages" else ("USER_VIEW",)))
    if why == "auditor":
        _auditor(world, bo)
    before = {t: _rows(world, t) for t in ("users", "audit_logs")}
    for named in (_named("bo"), ["--account-id", str(bo)]):
        answer, code, _err = _host(capsys, action, *named, *more, "--not-a-manager")
        assert (answer, code) == ({"ok": False, "manager": True, "error": host_accounts.A_MANAGER.format(name="bo")},
                                  2)
    assert before == {t: _rows(world, t) for t in before}


def test_not_a_manager_comes_before_every_other_answer(world, capsys, monkeypatch):
    """A manager who is suspended already is refused as a manager, not answered as unchanged; and the last
    administrator is refused as a manager, not as the last one. Deleting one asks for no legal hold, whose refusal
    would be answered, and recorded, in place of this one."""
    from app.core import hold_refusals
    monkeypatch.setattr(hold_refusals, "custodian_keeping",
                        lambda *_a: pytest.fail("a legal hold was asked for before the manager was refused"))
    bo = _person(world, "bo", role=m.RoleEnum.ADMIN)
    answer, code, _err = _host(capsys, "delete-person", "--with-data", *_named("bo"), "--not-a-manager")
    assert (code, answer.get("manager")) == (2, True), answer
    _update(world, "users", {"id": bo}, is_active=False)
    answer, code, _err = _host(capsys, "suspend", *_named("bo"), "--not-a-manager")
    assert (code, answer.get("manager")) == (2, True), answer
    assert _rows(world, "audit_logs") == []


@pytest.mark.parametrize("action, more", ACTIONS_THAT_ASK, ids=[a for a, _more in ACTIONS_THAT_ASK])
def test_not_a_manager_lets_an_ordinary_persons_change_through(world, capsys, action, more):
    ada = _person(world, "ada")
    answer, code, _err = _host(capsys, action, "--account-id", str(ada), *more, "--not-a-manager")
    assert code == 0 and answer["ok"] is True, answer
    row = next(iter(_rows(world, "users")), None)
    assert {"suspend": lambda: row["is_active"] is False, "delete-person": lambda: row is None,
            "set-limits": lambda: row["vault_limit"] == 2,
            "set-entitlements": lambda: row["public_links_entitled"] is False}[action]()


@pytest.mark.parametrize("action, more", ACTIONS_THAT_ASK, ids=[a for a, _more in ACTIONS_THAT_ASK])
def test_it_is_judged_again_under_the_accounts_lock(world, capsys, monkeypatch, action, more):
    """An account that was given the permission to manage people between the command's reading of it and its lock is
    refused all the same: the answer read under the lock counts. Stood in for here by a grant written as the lock is
    taken; tests/test_host_not_a_manager_pg.py does it with two connections. Mutation: the second asking taken out of
    one of the four actions: caught for that action."""
    from sqlalchemy.orm import Query
    ada = _person(world, "ada")
    locked = Query.with_for_update

    def grant_first(self, *a, **k):
        entity = self.column_descriptions[0].get("entity")
        if entity is m.User and not _rows(world, "user_endpoint_permissions"):
            _grant(world, ada, "USER_VIEW", "USER_MANAGE")
        return locked(self, *a, **k)
    monkeypatch.setattr(Query, "with_for_update", grant_first)
    answer, code, _err = _host(capsys, action, "--account-id", str(ada), *more, "--not-a-manager")
    assert (code, answer.get("manager")) == (2, True), answer
    (row,) = _rows(world, "users")
    assert (row["is_active"], row["vault_limit"], row["public_links_entitled"]) == (True, None, None)


@pytest.mark.parametrize("argv, said", [
    (["reset-password", *_named("ada"), "--not-a-manager"],
     "--not-a-manager goes with suspend, delete-person, set-limits or set-entitlements only. Nothing was done."),
    (["invite", "--account-id", "x"], "--account-id goes with lookup, limits, "),
    (["suspend", *_named("ada"), "--invitation", "x"], "--invitation goes with lookup or revoke-invite only."),
    (["lookup", "--username", "ada", "--email", "a@example.com"], "--email goes with invite or revoke-invite only."),
    (["lookup", "--username", "ada", "--token-stdin"], "--token-stdin goes with revoke-invite only."),
])
def test_an_option_that_does_not_go_with_the_action_is_refused(world, capsys, argv, said):
    _person(world, "ada")
    answer, code, _err = _host(capsys, *argv)
    assert code == 2 and answer["error"].startswith(said), answer


def test_the_answers_are_json_a_tool_reads_in_one_line(world, capsys):
    made, _code, _err = _invite(capsys)
    host_operator.run(["lookup", "--invitation", made["invitation"]])
    out = capsys.readouterr().out.strip().splitlines()
    assert json.loads(out[-1]) == {"ok": True, "invitation": {"state": "waiting"}, "account": None}
