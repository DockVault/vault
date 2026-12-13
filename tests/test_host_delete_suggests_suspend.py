"""The host's delete-person, refused because a case keeps the account, says what to do instead: ``instead``:
``suspend`` beside its sentence, when suspend would turn the account off (it is active, and not the last
administrator who can act), as the web app offers "Disable instead" under the same rule
(app/core/host_accounts.py, suspend_instead; app/api/api_server.py, _may_disable_instead). The sentence itself is as
before: the managing operator's tooling reads it."""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as S  # noqa: E402
from app.core import host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402
from test_a_deletion_an_open_case_holds import _case, _hold, _user, clock, db, world  # noqa: E402,F401

pytestmark = pytest.mark.unit


def _host_refused(w, target):
    with pytest.raises(host_accounts.Refused) as refused:
        host_accounts.delete_person(w.db, S, target)
    w.db.rollback()
    w.db.expire_all()
    assert w.db.get(m.User, target.id) is not None, "nothing was deleted"
    return refused.value.answer


def test_an_open_case_about_the_person_suggests_suspend_beside_the_same_sentence(world):
    cy = _user(world.db, "cy")
    _case(world, "C-2026-0051", "active", about=[(cy, "named")])
    expected = host_accounts.case_refusal(world.db, cy, [])
    world.db.rollback()
    assert _host_refused(world, cy) == {"ok": False, "error": expected, "instead": "suspend"}


def test_a_custodian_and_a_held_vault_suggest_suspend(world):
    cy = _user(world.db, "cy")
    case = _case(world, "C-2026-0052", "hold_only", about=[(cy, "custodian")])
    _hold(world, case, world.vault)
    answer = _host_refused(world, cy)
    assert answer["instead"] == "suspend" and "custodian" in answer["error"], answer
    # A hold on a vault the person owns, its case naming no custodian.
    held = _case(world, "C-2026-0053", "hold_only")
    _hold(world, held, world.vault)
    answer = _host_refused(world, world.olga)
    assert answer["instead"] == "suspend" and answer["error"].endswith(host_accounts.NOTHING_DELETED), answer


def test_a_hold_placed_while_the_deletion_ran_suggests_suspend(world, monkeypatch):
    """The checks passed, then the database refused to delete a vault (its trigger: a hold placed meanwhile): the
    refusal says nothing was deleted, and suspend can still be done."""
    from app.core import kept_tables
    from app.services.vault_service import VaultService

    class _Diag:
        message_hint = kept_tables.HOLD_HINT

    class _TriggerRefusal(Exception):
        orig = type("orig", (), {"diag": _Diag()})()

    def refused_by_the_trigger(self, owned, actor):
        raise _TriggerRefusal("a legal hold keeps this vault")

    monkeypatch.setattr(VaultService, "delete_vaults_rows_at_once", refused_by_the_trigger)
    answer = _host_refused(world, world.olga)
    assert answer["instead"] == "suspend" and answer["error"].endswith(host_accounts.NOTHING_DELETED), answer
    assert world.db.get(m.Vault, world.vault.id) is not None


def test_an_account_already_off_is_not_told_to_suspend(world):
    cy = _user(world.db, "cy", active=False)
    _case(world, "C-2026-0054", "active", about=[(cy, "named")])
    assert "instead" not in _host_refused(world, cy)


def test_the_last_administrator_who_can_act_is_not_told_to_suspend(world):
    ann = _user(world.db, "ann", m.RoleEnum.ADMIN)
    _case(world, "C-2026-0055", "active", about=[(ann, "named")])
    assert _host_refused(world, ann)["instead"] == "suspend"
    for other in (world.root, world.bea):
        other.is_active = False
    world.db.commit()
    assert "instead" not in _host_refused(world, ann)


def test_a_refusal_no_case_is_behind_suggests_nothing(world, monkeypatch):
    """The last administrator's own refusal is not a case keeping the account: nothing is suggested."""
    for other in (world.bea,):
        other.is_active = False
    world.db.commit()
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: None)
    answer = _host_refused(world, world.root)
    assert "instead" not in answer and "administrator" in answer["error"], answer


def test_the_hint_never_stands_in_the_way_of_the_refusal(world):
    class Broken:
        @property
        def is_active(self):
            raise RuntimeError("unreadable")
    assert host_accounts.suspend_instead(world.db, Broken()) == {}
