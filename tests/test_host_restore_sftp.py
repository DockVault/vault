"""``restore-sftp`` (app/core/host_accounts.py): the server's operator turns on again what an administrator turned off
of an account's SFTP, for a person with nobody left to ask. Offline: each test runs the whole command on the throwaway
database of tests/test_host_accounts.py. What dockvault.py prints: tests/test_dockvault_accounts.py.

- What the person turned off themselves stays off, and theirs to turn on.
- The password's switch stays off for an account that has none, and the answer says what would change that.
- A temporary administrator, made without SFTP, is refused.
"""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as api  # noqa: E402
import sqlalchemy as sa  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import sftp_switches, sso_only  # noqa: E402
from test_host_accounts import HOST, _audit, _host, _named, _person, _rows, world  # noqa: E402,F401

pytestmark = pytest.mark.unit

ACCESS, PASSWORD = sftp_switches.ACCESS, sftp_switches.PASSWORD


def _off(w, uid, *switches, by_themselves=False):
    with w.factory() as db:
        for switch in switches:
            sftp_switches.turn(db.get(m.User, uid), switch, False, by_themselves=by_themselves)
        db.commit()


def _stand(w, uid):
    """{switch: (on, held off)} as the database holds them."""
    row = _rows(w, "users", id=uid)[0]
    return {switch: (row[switch], row[held]) for switch, held in sftp_switches.HELD.items()}


@pytest.mark.parametrize("role", list(m.RoleEnum), ids=lambda r: r.value)
@pytest.mark.parametrize("switches, title", [
    ((ACCESS,), "SFTP access was turned on for your account"),
    ((PASSWORD,), "SFTP password sign-in was turned on for your account"),
    ((ACCESS, PASSWORD), "SFTP access and SFTP password sign-in were turned on for your account")],
    ids=["access", "password", "both"])
def test_the_host_turns_on_what_an_administrator_turned_off(world, capsys, role, switches, title):
    """The only administrator could read whom to ask and had nobody. Mutations: the mark left, so that the person's
    next turning off is held at once; one switch alone; no record, or no notice: caught."""
    ann, bob = _person(world, "ann", role=role), _person(world, "bob")
    _off(world, ann, *switches)
    _off(world, bob, ACCESS, PASSWORD)
    answer, code, _err = _host(capsys, "restore-sftp", *_named("ann"))
    assert (answer, code) == ({"ok": True, "account": "ann", "turned_on": list(switches), "left_off": None}, 0)
    assert _stand(world, ann) == dict.fromkeys((ACCESS, PASSWORD), (True, False))
    assert _stand(world, bob) == dict.fromkeys((ACCESS, PASSWORD), (False, True)), "another account was touched"
    row, = _audit(world, "user_updated")
    changes = {}
    for switch in switches:
        changes.update({switch: {"old": False, "new": True}, sftp_switches.HELD[switch]: {"old": True, "new": False}})
    assert (row["username"], row["resource_id"], row["status"]) == (HOST, str(ann), "success")
    assert row["details"] == {"updated_username": "ann", "changes": changes, "by": "host operator"}
    assert world.told == [("ann", title, "the server's operator, on the host")]


def test_what_the_person_turned_off_stays_theirs(world, capsys):
    """Mutation: every switch that is off is turned on: caught."""
    ann = _person(world, "ann")
    _off(world, ann, PASSWORD, by_themselves=True)
    for held, turned_on in ((False, []), (True, [ACCESS])):
        if held:
            _off(world, ann, ACCESS)
        answer, code, _err = _host(capsys, "restore-sftp", *_named("ann"))
        assert (answer["turned_on"], answer["left_off"], code) == (turned_on, None, 0)
        assert _stand(world, ann) == {ACCESS: (True, False), PASSWORD: (False, False)}
        # Nothing to turn on writes no record and tells nobody.
        assert len(_audit(world, "user_updated")) == len(world.told) == len(turned_on)


@pytest.mark.parametrize("access", [False, True], ids=["password alone", "access too"])
def test_an_account_without_a_password_keeps_that_switch_off(world, capsys, access):
    """Its provider's people hold none, so the switch would let nobody in and say that it does. Mutation: turned on all
    the same: caught."""
    ann = _person(world, "ann")
    with world.factory() as db:
        sso_only.make_sso_only(db, db.get(m.User, ann))
        db.commit()
    if access:
        _off(world, ann, ACCESS)
    assert _stand(world, ann)[PASSWORD] == (False, True)
    answer, code, _err = _host(capsys, "restore-sftp", *_named("ann"))
    assert code == 0 and answer["turned_on"] == [ACCESS] * access
    assert answer["left_off"].startswith("SFTP password sign-in stays off: the account signs in only through its "
                                         "organisation's provider and has no password. Use an SSH key, or ")
    assert _stand(world, ann) == {ACCESS: (True, False), PASSWORD: (False, True)}
    assert len(_audit(world, "user_updated")) == len(world.told) == access


def test_a_temporary_administrator_is_not_given_sftp(world, capsys):
    """Made without it, and refused at that door by its name. Mutation: not asked about: caught."""
    ann = _person(world, "ann", role=m.RoleEnum.ADMIN)
    _off(world, ann, ACCESS)
    with world.factory() as db:
        db.get(m.User, ann).admin_run_id = "run-1"
        db.commit()
    answer, code, _err = _host(capsys, "restore-sftp", *_named("ann"))
    assert code == 2 and answer == {"ok": False, "error": (
        "ann is a temporary administrator, which is made without SFTP access. People sign in there with an account of "
        "their own. Nothing was changed.")}
    assert _stand(world, ann)[ACCESS] == (False, True)
    assert _audit(world, "user_updated") == [] == world.told


def test_the_switches_are_read_again_in_the_accounts_turn(world, capsys, monkeypatch):
    """An administrator turned the switch on while the command waited, and the person has turned it off since: theirs.
    Mutations: not read again, or read before the turn: caught."""
    ann = _person(world, "ann")
    _off(world, ann, ACCESS)

    def _turn(db, user_id):
        db.execute(sa.text("UPDATE users SET sftp_off_by_admin = 0"))
    monkeypatch.setattr(api, "_sessions_turn", _turn)
    answer, code, _err = _host(capsys, "restore-sftp", *_named("ann"))
    assert (answer["turned_on"], code) == ([], 0) and _stand(world, ann)[ACCESS] == (False, False)
    assert _audit(world, "user_updated") == [] == world.told


def test_whether_there_is_a_password_is_read_again_in_the_turn_as_well(world, capsys, monkeypatch):
    """The account was made its provider's alone while the command waited. Mutation: judged by what was read before:
    caught."""
    ann = _person(world, "ann")
    _off(world, ann, PASSWORD)
    monkeypatch.setattr(api, "_sessions_turn", lambda db, user_id: db.execute(sa.text("UPDATE users SET sso_only = 1")))
    answer, code, _err = _host(capsys, "restore-sftp", *_named("ann"))
    assert (answer["turned_on"], code) == ([], 0) and "signs in only through" in answer["left_off"]
    assert _stand(world, ann)[PASSWORD] == (False, True)


def test_the_person_is_told_where_their_sftp_stands(world, capsys, monkeypatch):
    """The notice opens the SFTP tab of Your account. Mutation: the first tab: caught."""
    told = []
    monkeypatch.setattr(api, "_notify_account_change", lambda db, user, **kw: told.append(kw))
    _off(world, _person(world, "ann"), ACCESS)
    _host(capsys, "restore-sftp", *_named("ann"))
    assert [(t["target"], t["change"]) for t in told] == [("#profile/sftp", (
        "The server's operator turned on SFTP access, which an administrator had turned off."))]
