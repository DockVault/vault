"""The host's delete-person, refused because a legal hold keeps vaults the person owns, says what an administrator reads
in the web app: which vault, every case that keeps something of it, and until when (app/core/host_accounts.py
delete_person; app/core/hold_refusals.py owned_vaults_text).

It answered with the first vault a hold keeps, as "this vault" and nothing that says which. Now each vault held is in
the answer, by its name (a zero-knowledge vault's label) or, without one, by its id, and the refusal is recorded under
every case for every vault it keeps; also when the hold came while the deletion ran and the database refused it. A
script reads what it read: ``ok``, ``error`` and ``instead``, and the exit status.

The last test runs the deletion against holds written meanwhile, on a real PostgreSQL in a throwaway container (docker).
"""
import secrets
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_a_deletion_an_open_case_holds import (  # noqa: E402,F401
    NOW, VAULT_NAME, _blocked, _case, _hold, _released_and_waiting, _vault, clock, db, world)
from test_deleting_an_account_as_its_main_vault_is_made_pg import _Gate, _Side  # noqa: E402
from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.api import ecc_router  # noqa: E402
from app.core import hold_refusals as hr  # noqa: E402
from app.core import host_accounts, kept_tables  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

ENDS = "neither the vault nor the account can be deleted while it is."


def _refused(w, target):
    with pytest.raises(host_accounts.Refused) as refused:
        host_accounts.delete_person(w.db, api, target)
    w.db.rollback()
    w.db.expire_all()
    assert w.db.get(m.User, target.id) is not None, "nothing was deleted"
    assert refused.value.why == host_accounts.HELD
    return refused.value.answer


def _recorded(w):
    return sorted((str(r.case_id), r.resource_type, r.resource_id, r.details["kind"], r.details["case_number"],
                   r.username) for r in _blocked(w))


def _row(case, vault):
    return (str(case.id), "vault", str(vault.id), "vault", case.number, host_accounts.HOST.username)


def _nameless(w):
    """A zero-knowledge vault of olga's without a label: its name is sealed in the browser."""
    vault = m.Vault(id=uuid.uuid4(), name=None, type="zero_knowledge", owner_id=w.olga.id)
    w.db.add(vault)
    w.db.commit()
    return vault


def test_a_name_sealed_at_rest_is_read(world):
    """A standard vault's name is sealed in the database, and its plain column empty. Mutation: the name read as a
    column (it read "without a name"): caught."""
    from app.core.security import encrypt_object_field
    vault = m.Vault(id=uuid.uuid4(), name=None, type="standard", owner_id=world.olga.id)
    vault.enc_name = encrypt_object_field(vault.id, vault.id, "Sealed plans", "name")
    world.db.add(vault)
    world.db.commit()
    _hold(world, _case(world, "C-2026-0076", "hold_only"), vault)
    world.db.expire_all()
    assert _refused(world, world.olga)["error"].startswith(
        'A vault olga owns ("Sealed plans") is under a legal hold until case C-2026-0076 ends: ')


def test_the_vault_is_named_with_every_case_that_keeps_it(world):
    """Mutation: the vault not named (vault_text, as before): caught."""
    one, two = _case(world, "C-2026-0071", "hold_only"), _case(world, "C-2026-0072", "hold_only")
    _hold(world, one, world.vault)
    _hold(world, two, world.vault)
    assert _refused(world, world.olga) == {"ok": False, "instead": "suspend", "error": (
        f'A vault olga owns ("{VAULT_NAME}") is under a legal hold until cases C-2026-0071 and C-2026-0072 end: {ENDS}'
        f"{host_accounts.NOTHING_DELETED}")}
    assert _recorded(world) == sorted([_row(one, world.vault), _row(two, world.vault)])


def test_every_vault_held_is_named_with_its_cases_and_until_when_and_recorded_under_each(world):
    """Three of olga's four vaults are held: one by a hold that stands, one by what a released hold kept, one that has
    no name. Mutation: the first vault held alone in the answer, or in the records, as before: caught."""
    stands, released = _case(world, "C-2026-0073", "hold_only"), _case(world, "C-2026-0074", "closed")
    nameless, free, papers = _nameless(world), _vault(world.db, world.olga, "Holiday photos"), world.vault
    contracts = _vault(world.db, world.olga, "Contracts")
    _released_and_waiting(world, released)
    _hold(world, stands, contracts)
    _hold(world, stands, nameless)
    answer = _refused(world, world.olga)
    said = {
        papers: f'A vault olga owns ("{VAULT_NAME}") keeps files, folders or names a legal hold of case C-2026-0074 '
                f"kept, until they are purged after {NOW + timedelta(days=9):%Y-%m-%d}: neither the vault nor the "
                "account can be deleted until then.",
        contracts: f'A vault olga owns ("Contracts") is under a legal hold until case C-2026-0073 ends: {ENDS}',
        nameless: f"A vault olga owns (without a name, its id is {nameless.id}) is under a legal hold until case "
                  f"C-2026-0073 ends: {ENDS}"}
    in_order = " ".join(said[v] for v in sorted(said, key=lambda v: v.id))
    assert answer == {"ok": False, "error": in_order + " Nothing was deleted.", "instead": "suspend"}
    assert free.name not in answer["error"]
    assert _recorded(world) == sorted([_row(released, papers), _row(stands, contracts), _row(stands, nameless)])


def test_a_refusal_that_is_not_recorded_again_names_the_same(world):
    """record_refusals false (a caller that tries on every pass): the same answer, no row."""
    _hold(world, _case(world, "C-2026-0075", "hold_only"), world.vault)
    with pytest.raises(host_accounts.Refused) as refused:
        host_accounts.delete_person(world.db, api, world.olga, record_refusals=False)
    assert f'("{VAULT_NAME}")' in str(refused.value) and "C-2026-0075" in str(refused.value)
    assert _blocked(world) == []


def test_messages_under_a_hold_are_said_with_their_cases_beside_the_holds_on_the_vault():
    """What keeps one vault, all of it: a hold on it, and messages of another case that point at its files. An
    administrator reads the second case beside the web app's sentence (``cases``, _kept_by_a_case), the operator in it.
    Messages of the case that holds the vault anyway are not said twice. Mutation: the first reason alone: caught."""
    stands, pointing = (uuid.uuid4(), "C-2026-0076"), (uuid.uuid4(), "C-2026-0077")
    released, vault_id = (uuid.uuid4(), "C-2026-0078"), uuid.uuid4()

    def said(**keeping):
        return hr.owned_vaults_text([(vault_id, "Contracts", hr.Keeping(**keeping))], "olga")
    held = f'A vault olga owns ("Contracts") is under a legal hold until case C-2026-0076 ends: {ENDS}'
    messages = ('Messages under a legal hold of case C-2026-0077 point at files in a vault olga owns ("Contracts"): '
                "neither the vault nor the account can be deleted while the hold keeps them.")
    kept = ('A vault olga owns ("Contracts") keeps files, folders or names a legal hold of case C-2026-0078 kept, '
            f"until they are purged after {NOW:%Y-%m-%d}: neither the vault nor the account can be deleted until then.")
    assert said(standing=[stands], by_messages=[stands, pointing], messages_point=True) == f"{held} {messages}"
    assert said(standing=[stands], by_messages=[stands], messages_point=True) == held
    assert said(waiting=[released], purge_after=NOW, by_messages=[pointing],
                messages_point=True) == f"{messages} {kept}"
    assert said(waiting=[released], purge_after=NOW) == kept


def test_the_web_apps_sentence_stays_as_it_was():
    """An administrator's sentence gives the first reason alone and names neither the vault nor the messages' case."""
    stands, pointing = (uuid.uuid4(), "C-2026-0079"), (uuid.uuid4(), "C-2026-0080")
    both = hr.Keeping(standing=[stands], by_messages=[pointing], messages_point=True)
    assert hr.owned_vault_text(both, "olga") == (
        f"A vault olga owns is under a legal hold until case C-2026-0079 ends: {ENDS}")
    waits = hr.Keeping(waiting=[stands], by_messages=[pointing], messages_point=True)
    assert hr.owned_vault_text(waits, "olga") == (
        "Messages under a legal hold point at files in a vault olga owns: neither the vault nor the account can be "
        "deleted while the hold keeps them.")


# --------------------------------------------------------------------------- a hold placed while the deletion ran

@pytest.fixture
def olga(pg_url, tmp_path, monkeypatch):  # noqa: F811
    """olga with three vaults (one a zero-knowledge vault without a label), root who audits two cases, and the triggers
    that keep what a hold keeps, as the start installs them."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path / "storage"))
    tag, engine = secrets.token_hex(3), create_engine(pg_url)
    now = "now() AT TIME ZONE 'utc'"
    with engine.begin() as c:
        kept_tables.install(c)
        root, who = _person(c, "root-" + tag, "ADMIN"), _person(c, "olga-" + tag)
        vaults = sorted(uuid.uuid4() for _ in range(3))
        for vault_id, name in zip(vaults, ("Contracts", None, "Holiday photos")):
            c.execute(m.Vault.__table__.insert().values(
                id=vault_id, name=name, type="standard" if name else "zero_knowledge", owner_id=who))
        cases = [uuid.uuid4(), uuid.uuid4()]
        numbers = [f"C-2026-{secrets.randbelow(10 ** 6) + 10 ** 6}" for _ in cases]
        for case_id, number in zip(cases, numbers):
            c.execute(text("INSERT INTO compliance_cases (id, number, status, purpose, legal_basis, special_category, "
                           "criminal_offence, justification_enc, owner_note_enc, auditor_id, auditor_username, "
                           "hold_requested, approved_by_operator, can_export, password_override, total_access_days, "
                           f"version, requested_at, created_at, updated_at) VALUES (:id, :n, 'hold_only', "
                           "'litigation_hold', 'legal_obligation', false, false, 'x', 'x', :a, 'root', false, false, "
                           f"false, false, 0, 1, {now}, {now}, {now})"), {"id": case_id, "n": number, "a": root})
    yield SimpleNamespace(url=pg_url, engine=engine, id=who, name="olga-" + tag, vaults=vaults,
                          cases=list(zip(cases, numbers)))
    engine.dispose()


@pytest.mark.docker
def test_holds_written_while_the_deletion_ran_are_named_and_recorded_as_those_before_it(olga, monkeypatch):
    """The deletion's checks found no hold; two of the vaults are held before it deletes them (written by a step that
    does not wait for its turn), and the database refuses. The answer names both, each with its case, and each refusal
    is recorded under its case. Mutation: the first vault held alone, or the hold said without its case (as when it
    cannot be read): caught."""
    gate, rotations = _Gate(), ecc_router.record_rotations_owed_by
    monkeypatch.setattr(ecc_router, "record_rotations_owed_by", lambda db_, uid: (gate(), rotations(db_, uid))[1])

    def deletion(db_):
        try:
            return host_accounts.delete_person(db_, api, db_.get(m.User, olga.id))
        except host_accounts.Refused as refused:
            return refused.why, refused.answer
    deleting = _Side(olga.url, deletion)
    deleting.start()
    assert gate.reached.wait(60), deleting.outcome              # the checks made, nothing deleted
    try:
        with olga.engine.begin() as c:
            for (case_id, _number), vault_id in zip(olga.cases, olga.vaults):
                c.execute(text("INSERT INTO legal_hold_vaults (case_id, vault_id, placed_by_username, placed_at) "
                               "VALUES (:c, :v, 'root', now() AT TIME ZONE 'utc')"), {"c": case_id, "v": vault_id})
    finally:
        gate.open.set()
        deleting.join(60)
    (one, first), (two, second) = olga.cases
    contracts, nameless, _free = olga.vaults
    assert deleting.outcome == ("ok", (host_accounts.HELD, {"ok": False, "instead": "suspend", "error": (
        f'A vault {olga.name} owns ("Contracts") is under a legal hold until case {first} ends: {ENDS} '
        f"A vault {olga.name} owns (without a name, its id is {nameless}) is under a legal hold until case {second} "
        f"ends: {ENDS} Nothing was deleted.")})), deleting.outcome
    with olga.engine.connect() as c:
        rows = c.execute(text("SELECT case_id, resource_id, username FROM audit_logs WHERE action = "
                              "'hold_blocked_delete' AND case_id IN (:a, :b)"), {"a": one, "b": two}).all()
        left = c.execute(text("SELECT count(*) FROM vaults WHERE owner_id = :o"), {"o": olga.id}).scalar()
    host = host_accounts.HOST.username
    assert sorted(map(tuple, rows)) == sorted([(one, str(contracts), host), (two, str(nameless), host)])
    assert left == 3
