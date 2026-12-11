"""An administrator's deletion of a person an open compliance case holds is refused (409) with what the web app needs
to offer something else, and with nothing of the case for an administrator who may not read it (app/api/api_server.py
delete_user and _kept_by_a_case; app/core/host_accounts.py; app/core/hold_refusals.py).

An open case holds the person when a legal hold of theirs stands (they are its custodian) or an open case is about
them or a vault they own. The answer then says so beside its sentence: ``reason`` held_by_case, and ``held_by_case``
with ``may_disable`` (whether this administrator may disable the account instead, as PATCH /users/{id} would let
them) and, only for an administrator who may read every case that holds the person (app/core/cases.py, may_see: one
a case does not concern), ``cases``: each one's id and number. To one a case concerns (it names them, or covers a
vault they own) the sentence says that an open case holds the person, and the answer says nothing else of the case:
not its number, id or status, whom else it names, or which vaults it covers.

A case keeps the account of its auditor, and of a custodian a released hold keeps until its purge, beyond an open
case's hold, and so does a hold that keeps a vault the person owns: one an administrator placed on the vault alone
(POST /compliance/holds; its case, hold-only, is not open and names no custodian), or one released whose kept rows
wait for their purge. Those refusals carry the same keys, ``may_disable`` under the same rules and ``cases`` only for
a reader, and their sentences name the case (and the date of its purge) only to an administrator who may read it.
tests/test_users_page_disable_instead.py runs the Users page's side; tests/test_deleting_a_case_auditor.py and
tests/test_hold_refusals.py the sentences as a reader is told them.
"""
import inspect
import json
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as S  # noqa: E402
from app.core import hold_refusals as hr  # noqa: E402
from app.core import host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402
from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

NOW = datetime(2026, 11, 2, 10, 0)
DELETE_USER = inspect.unwrap(S.delete_user)
VAULT_NAME = "Quarterly accounts"
OTHER_VAULT_NAME = "Board minutes"


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    monkeypatch.setattr(hr, "_now", lambda: NOW)


def _user(db, name, role=m.RoleEnum.USER, *, active=True):
    u = m.User(username=name, email=f"{name}@example.test", password_hash="x", role=role, is_active=active,
               is_locked=False)
    db.add(u)
    db.commit()
    return u


def _vault(db, owner, name):
    v = m.Vault(id=uuid.uuid4(), name=name, owner_id=owner.id)
    db.add(v)
    db.commit()
    return v


@pytest.fixture
def world(db, monkeypatch):
    """root deletes; bea audits the cases; cy is the person they are about; olga owns a vault, root another."""
    monkeypatch.setattr(S, "get_client_ip", lambda request: "10.0.0.9")
    root, bea = _user(db, "root", m.RoleEnum.ADMIN), _user(db, "bea", m.RoleEnum.ADMIN)
    olga = _user(db, "olga")
    return SimpleNamespace(db=db, root=root, bea=bea, olga=olga, vault=_vault(db, olga, VAULT_NAME),
                           roots=_vault(db, root, OTHER_VAULT_NAME))


def _case(w, number, status, *, about=(), vaults=()):
    """An open case bea audits, naming ``about`` (people) and covering ``vaults``."""
    case = m.ComplianceCase(id=uuid.uuid4(), number=number, status=status, purpose="litigation_hold",
                            legal_basis="legal_obligation", justification_enc="sealed", owner_note_enc="sealed",
                            auditor_id=w.bea.id, auditor_username=w.bea.username, requested_at=NOW,
                            created_at=NOW, updated_at=NOW)
    w.db.add(case)
    w.db.flush()
    for person, why in about:
        w.db.add(m.ComplianceCasePerson(case_id=case.id, user_id=person.id, why=why))
    for vault in vaults:
        w.db.add(m.ComplianceCaseVault(case_id=case.id, vault_id=vault.id, vault_type_at_approval="standard",
                                       owner_id_at_approval=vault.owner_id))
    w.db.commit()
    return case


def _hold(w, case, vault, *, released=None, purge_after=None):
    w.db.add(m.LegalHoldVault(case_id=case.id, vault_id=vault.id, placed_by_username="bea", placed_at=NOW,
                              released_at=released, purge_after=purge_after))
    w.db.commit()


def _concerning_root(w, how):
    """What makes a case concern root: it names root, or covers a vault root owns."""
    if how == "named":
        return dict(about=[(w.root, "named")])
    return dict(vaults=[w.roots])


def _refused(w, target):
    with pytest.raises(HTTPException) as refused:
        run_coroutine(DELETE_USER(user_id=target.id, current_user=w.root, db=w.db, request=None))
    w.db.expire_all()
    assert w.db.get(m.User, target.id) is not None, "nothing was deleted"
    return refused.value


def _answer(exc) -> dict:
    """The answer as the server writes it (its handler of refusals)."""
    response = run_coroutine(S._http_exception_handler(None, exc))
    assert response.status_code == exc.status_code
    return json.loads(response.body)


def _nothing_of(answer: dict, case, *more, but=()):
    """Nothing of ``case`` in the answer, nor ``more``; ``but``: words the sentence says anyway (the person's name)."""
    text = json.dumps(answer)
    for word in (case.number, str(case.id), case.status, "bea", VAULT_NAME, OTHER_VAULT_NAME, "root", "olga",
                 "litigation") + more:
        if word not in but:
            assert word not in text, (word, text)


# --------------------------------------------------------------------------- an open case about the person

@pytest.mark.parametrize("status", ["pending", "active", "suspended"])
def test_a_reader_is_told_which_case_holds_the_person_and_may_disable_instead(world, status):
    cy = _user(world.db, "cy")
    case = _case(world, "C-2026-0041", status, about=[(cy, "named")], vaults=[world.vault])
    refused = _refused(world, cy)
    expected = host_accounts.IN_A_CASE.format(name="cy", case="compliance case C-2026-0041", status=status)
    assert refused.status_code == 409 and refused.detail == expected
    assert _answer(refused) == {"detail": expected, "reason": "held_by_case", "held_by_case": {
        "may_disable": True, "cases": [{"id": str(case.id), "number": "C-2026-0041"}]}}


@pytest.mark.parametrize("how", ["named", "owner"])
def test_an_administrator_the_case_concerns_is_told_an_open_case_holds_the_person_and_nothing_of_it(world, how):
    """Mutation: the case named to an administrator who may not read it (cases_named_for answering every case):
    caught."""
    cy = _user(world.db, "cy")
    concern = _concerning_root(world, how)
    case = _case(world, "C-2026-0042", "active", about=[(cy, "named")] + concern.get("about", []),
                 vaults=[world.vault] + concern.get("vaults", []))
    refused = _refused(world, cy)
    expected = ("cy or a vault cy owns is in an open compliance case: the account cannot be deleted while the case "
                "is open. Nothing was deleted.")
    assert refused.detail == expected == host_accounts.IN_AN_OPEN_CASE.format(name="cy")
    answer = _answer(refused)
    assert answer == {"detail": expected, "reason": "held_by_case", "held_by_case": {"may_disable": True}}
    _nothing_of(answer, case)


def _posted(w, path, monkeypatch):
    """``path`` posted to the server as root, through all of it (its routing, the route's own checks and the handler
    that writes the answer); the step-up and the rate limit pass (they are not what this is about). (status, the
    answer)."""
    from app.core.database import get_db
    from app.core.rate_limiter import rate_limiter
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 1, 0))
    monkeypatch.setitem(S.app.dependency_overrides, get_db, lambda: w.db)
    monkeypatch.setitem(S.app.dependency_overrides, S.require_interactive_admin, lambda: w.root)
    monkeypatch.setattr(S, "_enforce_step_up", lambda db, user, request, action: None)
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "path": path, "raw_path": path.encode(),
                 "query_string": b"", "root_path": "", "client": ("192.0.2.10", 40000),
                 "headers": [(b"host", b"vault.example.com"), (b"content-type", b"application/json")],
                 "server": ("testserver", 80), "scheme": "http"}

        async def receive():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def send(message):
            sent.append(message)
        await S.app(scope, receive, send)
    run_coroutine(drive(), timeout=60)
    start = next(msg for msg in sent if msg["type"] == "http.response.start")
    body = b"".join(msg.get("body", b"") for msg in sent if msg["type"] == "http.response.body")
    return start["status"], json.loads(body)


@pytest.mark.parametrize("kind", ["open_case", "auditor", "released_hold", "held_vault"])
@pytest.mark.parametrize("reader", [True, False], ids=["reader", "concerned"])
def test_the_server_answers_with_the_keys_as_its_handler_writes_them(world, monkeypatch, reader, kind):
    """The answer through the server itself, not only its handler called alone: the route's checks (its permission,
    its step-up) let the refusal through as it was raised; for an open case about the person, a case's auditor, a
    custodian a released hold keeps and the owner of a vault a hold-only case holds alike. Mutation: the extra keys
    dropped from the answer: caught."""
    cy = _user(world.db, "cy")
    concern = {} if reader else _concerning_root(world, "named")
    if kind == "open_case":
        case = _case(world, "C-2026-0053", "active", about=[(cy, "named")] + concern.get("about", []))
    elif kind == "auditor":
        case = _case(world, "C-2026-0053", "closed", about=concern.get("about", []))
    elif kind == "held_vault":
        case = _case(world, "C-2026-0053", "hold_only", about=[(world.olga, "owner")] + concern.get("about", []),
                     vaults=[world.vault])
        _hold(world, case, world.vault)
    else:
        case = _case(world, "C-2026-0053", "closed", about=[(cy, "custodian")] + concern.get("about", []))
        _released_and_waiting(world, case)
    target = {"auditor": world.bea, "held_vault": world.olga}.get(kind, cy)
    status, answer = _posted(world, f"/users/{target.id}/delete", monkeypatch)
    world.db.expire_all()
    assert world.db.get(m.User, target.id) is not None, "nothing was deleted"
    held = {"may_disable": True, **({"cases": [{"id": str(case.id), "number": "C-2026-0053"}]} if reader else {})}
    assert status == 409 and answer["reason"] == "held_by_case" and answer["held_by_case"] == held, answer
    assert set(answer) == {"detail", "reason", "held_by_case"}, answer
    if not reader:
        _nothing_of(answer, case, but={"auditor": ("bea",), "held_vault": ("olga",)}.get(kind, ()))


def test_a_pending_case_without_a_number_is_named_to_a_reader_as_one_waiting(world):
    cy = _user(world.db, "cy")
    case = _case(world, None, "pending", about=[(cy, "named")])
    refused = _refused(world, cy)
    assert refused.detail == host_accounts.IN_A_CASE.format(
        name="cy", case="a compliance case waiting for approval", status="pending")
    assert _answer(refused)["held_by_case"] == {"may_disable": True, "cases": [{"id": str(case.id), "number": None}]}


# --------------------------------------------------------------------------- a hold of the person's that stands

def test_a_reader_is_told_the_custodians_case(world):
    cy = _user(world.db, "cy")
    case = _case(world, "C-2026-0043", "hold_only", about=[(cy, "custodian")])
    _hold(world, case, world.vault)
    refused = _refused(world, cy)
    expected = ("This person is the custodian of case C-2026-0043, whose legal hold stands: the account cannot be "
                "deleted until the hold ends.")
    assert refused.detail == expected
    assert _answer(refused) == {"detail": expected, "reason": "held_by_case", "held_by_case": {
        "may_disable": True, "cases": [{"id": str(case.id), "number": "C-2026-0043"}]}}


@pytest.mark.parametrize("how", ["named", "owner"])
def test_an_administrator_the_hold_concerns_is_told_a_case_holds_the_custodian_and_nothing_of_it(world, how):
    cy = _user(world.db, "cy")
    concern = _concerning_root(world, how)
    case = _case(world, "C-2026-0044", "hold_only", about=[(cy, "custodian")] + concern.get("about", []),
                 vaults=concern.get("vaults", []))
    _hold(world, case, world.vault)
    refused = _refused(world, cy)
    expected = ("This person is the custodian of a case, whose legal hold stands: the account cannot be deleted "
                "until the hold ends.")
    assert refused.detail == expected
    answer = _answer(refused)
    assert answer == {"detail": expected, "reason": "held_by_case", "held_by_case": {"may_disable": True}}
    _nothing_of(answer, case)


def test_two_cases_hold_the_person_and_one_concerns_the_administrator_none_is_named(world):
    cy = _user(world.db, "cy")
    readable = _case(world, "C-2026-0045", "hold_only", about=[(cy, "custodian")])
    hidden = _case(world, "C-2026-0046", "hold_only", about=[(cy, "custodian"), (world.root, "named")])
    _hold(world, readable, world.vault)
    _hold(world, hidden, world.vault)
    answer = _answer(_refused(world, cy))
    assert answer["held_by_case"] == {"may_disable": True}
    _nothing_of(answer, readable)
    _nothing_of(answer, hidden)


# --------------------------------------------------------------------------- may the administrator disable instead

def test_an_account_already_disabled_is_not_offered_to_be_disabled(world):
    cy = _user(world.db, "cy", active=False)
    _case(world, "C-2026-0047", "active", about=[(cy, "named")])
    assert _answer(_refused(world, cy))["held_by_case"]["may_disable"] is False


def test_an_administrator_is_offered_to_be_disabled_unless_they_are_the_last_who_can_act(world, monkeypatch):
    ann = _user(world.db, "ann", m.RoleEnum.ADMIN)
    _case(world, "C-2026-0048", "active", about=[(ann, "named")])
    assert _answer(_refused(world, ann))["held_by_case"]["may_disable"] is True
    assert S._may_disable_instead(world.db, world.root, ann) is True
    for other in (world.root, world.bea):
        other.is_active = False
    world.db.commit()
    assert S._may_disable_instead(world.db, world.root, ann) is False, "the last administrator who can act"


def test_one_who_may_not_administer_the_account_is_not_offered_to_disable_it(world):
    cy = _user(world.db, "cy")
    helper = _user(world.db, "hal")
    assert S._may_disable_instead(world.db, helper, cy) is False
    assert S._may_disable_instead(world.db, world.root, world.root) is False, "never one's own account"


# --------------------------------------------------------------------------- a case's auditor, a released hold

@pytest.mark.parametrize("status", ["active", "closed"])
def test_a_case_auditors_account_is_offered_to_be_disabled_and_a_reader_is_told_the_case(world, status):
    """Mutation: the keys left out of the auditor's refusal (a plain 409, as before): caught."""
    case = _case(world, "C-2026-0054", status)
    refused = _refused(world, world.bea)
    expected = host_accounts.AN_AUDITOR.format(name="bea", case="compliance case C-2026-0054")
    assert refused.status_code == 409 and refused.detail == expected
    assert _answer(refused) == {"detail": expected, "reason": "held_by_case", "held_by_case": {
        "may_disable": True, "cases": [{"id": str(case.id), "number": "C-2026-0054"}]}}


def test_a_case_auditors_account_is_offered_to_be_disabled_with_nothing_of_the_case_to_one_it_concerns(world):
    case = _case(world, "C-2026-0049", "closed", about=[(world.root, "named")])
    refused = _refused(world, world.bea)
    assert refused.status_code == 409
    assert refused.detail == ("bea is the auditor of a compliance case: an auditor's account is kept with the "
                              "records of its cases. Nothing was deleted.")
    answer = _answer(refused)
    assert answer == {"detail": refused.detail, "reason": "held_by_case", "held_by_case": {"may_disable": True}}
    _nothing_of(answer, case, but=("bea",))


def test_a_case_auditors_account_already_disabled_is_not_offered_to_be_disabled(world):
    """The same rules as for a person an open case holds (_may_disable_instead)."""
    _case(world, "C-2026-0055", "closed")
    world.bea.is_active = False
    world.db.commit()
    assert _answer(_refused(world, world.bea))["held_by_case"]["may_disable"] is False


def _released_and_waiting(w, case):
    """``case``'s hold on olga's vault, released yesterday; what it kept there waits for its purge in nine days."""
    _hold(w, case, w.vault, released=NOW - timedelta(days=1), purge_after=NOW + timedelta(days=9))
    w.db.add(m.HeldFile(id=uuid.uuid4(), vault_id=w.vault.id, storage_path=f"{w.vault.id}/x",
                        size_bytes=1, kept_reason="deleted", kept_at=NOW, purge_after=NOW + timedelta(days=9)))
    w.db.commit()


def test_a_custodian_a_released_hold_keeps_until_its_purge_is_offered_to_be_disabled_and_a_reader_told_the_case(
        world):
    """Mutation: the keys left out of a released hold's refusal (a plain 409, as before): caught."""
    cy = _user(world.db, "cy")
    case = _case(world, "C-2026-0050", "closed", about=[(cy, "custodian")])
    _released_and_waiting(world, case)
    refused = _refused(world, cy)
    assert refused.detail.startswith("This person is the custodian of case C-2026-0050, whose legal hold kept")
    assert refused.detail.endswith("the account cannot be deleted until they are purged after 2026-11-11.")
    assert _answer(refused) == {"detail": refused.detail, "reason": "held_by_case", "held_by_case": {
        "may_disable": True, "cases": [{"id": str(case.id), "number": "C-2026-0050"}]}}


@pytest.mark.parametrize("how", ["named", "owner"])
def test_a_custodian_a_released_hold_keeps_is_refused_without_the_case_to_an_administrator_it_concerns(world, how):
    """The same refusal to an administrator the case concerns: neither the case nor the date of its purge is named,
    and the account may be disabled instead. Mutations: the waiting cases named whoever asks
    (hold_refusals.account_text, ``waiting`` taken whatever ``named`` is), or the date said whoever asks: caught."""
    cy = _user(world.db, "cy")
    concern = _concerning_root(world, how)
    case = _case(world, "C-2026-0052", "closed", about=[(cy, "custodian")] + concern.get("about", []),
                 vaults=concern.get("vaults", []))
    _released_and_waiting(world, case)
    refused = _refused(world, cy)
    assert refused.status_code == 409
    assert refused.detail == ("This person is the custodian of a case, whose legal hold kept files, folders or names "
                              "that wait for their purge: the account cannot be deleted until they are purged.")
    answer = _answer(refused)
    assert answer == {"detail": refused.detail, "reason": "held_by_case", "held_by_case": {"may_disable": True}}
    _nothing_of(answer, case, "2026-11-11", "purged after")


def test_the_host_command_says_what_it_said(world):
    """delete-person's sentence is the host's, whoever the case concerns."""
    cy = _user(world.db, "cy")
    _case(world, "C-2026-0051", "active", about=[(cy, "named"), (world.root, "named")])
    assert host_accounts.case_refusal(world.db, cy, []) == host_accounts.IN_A_CASE.format(
        name="cy", case="compliance case C-2026-0051", status="active")


# --------------------------------------------------------------------------- a hold on a vault the person owns

TEXT = dict(purpose="litigation_hold", legal_basis="legal_obligation",
            justification="Preserve the records named in the claim served on 2026-10-30.",
            owner_note="Files deleted from your vaults are kept for a legal matter.")


@pytest.fixture
def placing(monkeypatch):
    """A hold-only case as POST /compliance/holds places it (legal_holds.place_hold_only): ``placing(w, placer,
    vaults)``, committed, nothing told after the commit and every SFTP server of this version."""
    from app.core import legal_holds, sftp_versions
    monkeypatch.setattr(legal_holds, "deliver", lambda notices: None)
    monkeypatch.setattr(sftp_versions, "sftp_same_version",
                        lambda db_, **_k: sftp_versions.VersionCheck(True, sftp_versions.SAME, ("0.34.0",)))

    def place(w, placer, vaults):
        case = legal_holds.place_hold_only(w.db, placer, [v.id for v in vaults], now=NOW, **TEXT)
        w.db.commit()
        return case
    return place


def _blocked(w):
    return w.db.query(m.AuditLog).filter(m.AuditLog.action == hr.ACTION).all()


def test_a_hold_placed_on_the_persons_vault_refuses_their_deletion_as_an_open_case_does(world, placing):
    """bea places a hold on olga's vault alone: its case is not open and names no custodian, so neither of the
    checks before asks for it, and the deletion used to answer only that she owns a vault. It answers as an open
    case's refusal does now, names the case to root (whom it does not concern), and is recorded under it, with the
    vault that is held (olga's first vault, in their order, is not). Mutations: the check taken out (the plain "owns
    a vault" 409), or only the first of her vaults asked: caught."""
    from app.core import case_rules
    world.db.add(m.Vault(id=uuid.UUID(int=1), name="Unheld", owner_id=world.olga.id))
    world.db.commit()
    case = placing(world, world.bea, [world.vault])
    assert case.status == "hold_only" and case.status not in case_rules.OPEN
    assert hr.custodian_keeping(world.db, world.olga.id) is None
    assert host_accounts.case_in_the_way(world.db, world.olga.id, [uuid.UUID(int=1), world.vault.id]) is None
    refused = _refused(world, world.olga)
    expected = (f"A vault olga owns is under a legal hold until case {case.number} ends: neither the vault nor the "
                "account can be deleted while it is.")
    assert refused.status_code == 409 and refused.detail == expected
    assert _answer(refused) == {"detail": expected, "reason": "held_by_case", "held_by_case": {
        "may_disable": True, "cases": [{"id": str(case.id), "number": case.number}]}}
    (row,) = _blocked(world)
    assert row.case_id == case.id and row.user_id == world.root.id and row.status == "failure"
    assert (row.resource_type, row.resource_id) == ("user", str(world.olga.id))
    assert row.details["kind"] == "account" and row.details["vault_id"] == str(world.vault.id)
    assert row.details["target_user_id"] == str(world.olga.id) and row.details["case_number"] == case.number
    assert world.db.get(m.Vault, world.vault.id) is not None


def test_a_hold_placed_on_the_persons_vault_is_not_named_to_an_administrator_it_concerns(world, placing):
    """The same hold covering root's vault too: root is told that a case keeps the vault and the account, and nothing
    of the case. Mutation: the case named whoever asks (``named`` taken as True): caught."""
    case = placing(world, world.bea, [world.vault, world.roots])
    refused = _refused(world, world.olga)
    expected = ("A vault olga owns is under a legal hold until a case ends: neither the vault nor the account can be "
                "deleted while it is.")
    assert refused.status_code == 409 and refused.detail == expected
    answer = _answer(refused)
    assert answer == {"detail": expected, "reason": "held_by_case", "held_by_case": {"may_disable": True}}
    _nothing_of(answer, case, but=("olga",))


def test_the_owner_of_a_held_vault_already_disabled_is_not_offered_to_be_disabled(world, placing):
    """may_disable under the same rules (_may_disable_instead)."""
    placing(world, world.bea, [world.vault])
    world.olga.is_active = False
    world.db.commit()
    assert _answer(_refused(world, world.olga))["held_by_case"]["may_disable"] is False


@pytest.mark.parametrize("reader", [True, False], ids=["reader", "concerned"])
def test_a_released_hold_that_keeps_the_persons_vault_until_its_purge_refuses_their_deletion(world, reader):
    """A closed case whose released hold kept files of olga's vault, waiting for their purge: the vault cannot be
    deleted until then, nor the account. The date of the purge only to a reader, as the case."""
    concern = {} if reader else _concerning_root(world, "named")
    case = _case(world, "C-2026-0061", "closed", about=[(world.olga, "owner")] + concern.get("about", []),
                 vaults=[world.vault])
    _released_and_waiting(world, case)
    refused = _refused(world, world.olga)
    if reader:
        expected = ("A vault olga owns keeps files, folders or names a legal hold of case C-2026-0061 kept, until "
                    "they are purged after 2026-11-11: neither the vault nor the account can be deleted until then.")
        held = {"may_disable": True, "cases": [{"id": str(case.id), "number": "C-2026-0061"}]}
    else:
        expected = ("A vault olga owns keeps files, folders or names a legal hold of a case kept, until they are "
                    "purged: neither the vault nor the account can be deleted until then.")
        held = {"may_disable": True}
    assert refused.status_code == 409 and refused.detail == expected
    answer = _answer(refused)
    assert answer == {"detail": expected, "reason": "held_by_case", "held_by_case": held}
    if not reader:
        _nothing_of(answer, case, "2026-11-11", "purged after", but=("olga",))


def test_an_open_case_that_holds_the_persons_vault_is_said_as_an_open_case(world):
    """An open case about the vault answers first, in its own sentence, as before; nothing is recorded under it."""
    case = _case(world, "C-2026-0062", "active", about=[(world.olga, "owner")], vaults=[world.vault])
    _hold(world, case, world.vault)
    refused = _refused(world, world.olga)
    assert refused.detail == host_accounts.IN_A_CASE.format(name="olga", case="compliance case C-2026-0062",
                                                            status="active")
    assert _blocked(world) == []


def test_a_vault_a_released_hold_keeps_no_more_leaves_only_that_the_person_owns_it(world):
    """The control: a hold released, its purge time come and nothing kept, keeps the vault no more; the deletion
    answers that she owns a vault, as before, with no case and nothing to offer."""
    case = _case(world, "C-2026-0063", "closed", about=[(world.olga, "owner")], vaults=[world.vault])
    _hold(world, case, world.vault, released=NOW - timedelta(days=2), purge_after=NOW - timedelta(days=1))
    refused = _refused(world, world.olga)
    assert _answer(refused) == {"detail": "User owns 1 vault(s); reassign or delete them before deleting the user."}
    assert _blocked(world) == []
