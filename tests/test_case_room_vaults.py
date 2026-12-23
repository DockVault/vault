"""Compliance cases and legal holds over a secure room's vault (app/core/cases.py, legal_holds.py, owner_access.py).

Such a vault has no owner, and every step that protects or tells a vault's owner would pass it by: a room's admin
could approve a case about their own room, and nobody would be told that one opened it. The room's admins stand where
an owner stands (case_eligibility.owners_of): the case concerns them, they may neither investigate, approve, place nor
confirm a hold, they are told of each step, they see it on "Access to my vaults", and they may object.
"""
from types import SimpleNamespace

import pytest

from test_cases import (TEXT, _approve, _ask, _refused, _user, _vaults, db, people, settings, told)  # noqa: F401

from app.core import case_eligibility
from app.core import case_export
from app.core import case_rules as rules
from app.core import cases
from app.core import independence as ind
from app.core import legal_holds as holds
from app.core import models as m
from app.core import owner_access as oa
from app.core import owner_notices as on

pytestmark = pytest.mark.unit


@pytest.fixture
def room(db, people):  # noqa: F811
    """A room olga and bob (an administrator) are admins of; otto is in it, and runs nothing."""
    import uuid
    r = m.Room(id=uuid.uuid4(), enc_name="sealed", state="active")
    db.add(r)
    db.flush()
    for who, role in ((people.olga, "admin"), (people.bob, "admin"), (people.otto, "member")):
        db.add(m.RoomMember(room_id=r.id, user_id=who.id, room_role=role))
    v = m.Vault(id=uuid.uuid4(), name="Deal", owner_id=None, room_id=r.id, type="standard", file_count=1,
                total_size_bytes=10)
    db.add(v)
    db.commit()
    return SimpleNamespace(id=r.id, vault=v)


def _told(db, kind):  # noqa: F811
    return sorted(str(o.user_id) for o in db.query(m.ComplianceNoticeOutbox).filter_by(kind=kind))


def _admins(people):  # noqa: F811
    return sorted((str(people.olga.id), str(people.bob.id)))


def test_a_rooms_admin_neither_investigates_nor_approves_a_case_about_its_vault(db, people, room):  # noqa: F811
    db.query(m.RoomMember).filter_by(room_id=room.id, user_id=people.otto.id).delete()
    db.add(m.RoomMember(room_id=room.id, user_id=people.uma.id, room_role="admin"))
    db.commit()
    assert _refused(cases.request_case, db, people.uma, scope=_vaults(room.vault), **TEXT).reason == \
        rules.AUDITOR_CONCERNED
    db.rollback()
    db.query(m.RoomMember).filter_by(room_id=room.id, user_id=people.uma.id).update({"room_role": "member"})
    db.commit()
    case = _ask(db, people.uma, _vaults(room.vault))
    assert {str(p) for p in case_eligibility.concerned(db, case)} == set(_admins(people))
    assert _refused(cases.approve, db, case, approver=people.bob).reason == ind.CONCERNED
    db.rollback()
    # Made an admin of the room after the case was asked for: concerned at once.
    db.add(m.RoomMember(room_id=room.id, user_id=people.carl.id, room_role="admin"))
    db.commit()
    assert not cases.may_see(db, case, people.carl)
    assert _refused(cases.approve, db, case, approver=people.carl).reason == ind.CONCERNED


def test_who_ran_the_room_at_the_approval_stays_concerned(db, people, room):  # noqa: F811
    """An admin made after the request is recorded by the approval; leaving the room does not free them to decide."""
    case = _ask(db, people.uma, _vaults(room.vault))
    db.add(m.RoomMember(room_id=room.id, user_id=people.ada.id, room_role="admin"))
    db.commit()
    _approve(db, case, people.carl)
    db.query(m.RoomMember).filter_by(room_id=room.id, user_id=people.ada.id).delete()
    db.commit()
    assert cases.concerns(db, case, people.ada) and not cases.concerns(db, case, people.carl)


def test_a_rooms_admins_are_told_of_each_step_and_see_the_case(db, people, room, monkeypatch):  # noqa: F811
    case = _approve(db, _ask(db, people.uma, _vaults(room.vault, people.v3), hold=True, can_export=False), people.carl)
    assert _told(db, on.ACTIVATION) == sorted([*_admins(people), str(people.otto.id)])
    note = db.query(m.Notification).filter_by(user_id=people.olga.id).one()
    assert "1 vault of a secure room you run" not in note.title and "your vaults" not in note.title
    assert note.title == "An investigation can open 1 vault of your secure rooms"
    # otto owns v3 and is only in the room: told of his own vault alone, in the words for an owner.
    mine = db.query(m.Notification).filter_by(user_id=people.otto.id).one()
    assert mine.title == "An investigation can open 1 of your vaults"
    assert {str(p.user_id) for p in db.query(m.ComplianceCasePerson).filter_by(case_id=case.id)} == {
        *_admins(people), str(people.otto.id)}

    shown = oa.page(db, people.olga)["cases"]
    assert [[v["vault_id"] for v in c["vaults"]] for c in shown] == [[str(room.vault.id)]]
    assert shown[0]["vaults"][0]["room"] is True and shown[0]["vaults"][0]["hold"] is True
    assert [v["vault_id"] for c in oa.page(db, people.otto)["cases"] for v in c["vaults"]] == [str(people.v3.id)]
    assert cases.objection_refusal(db, case, people.olga) is None
    assert cases.owns_a_vault_in(db, case, people.olga) and cases.owns_a_vault_in(db, case, people.otto)
    view = cases.case_view(db, case, people.uma)
    assert {v["vault_id"]: v["room"] for v in view["vaults"]} == {str(room.vault.id): True, str(people.v3.id): False}

    cases.close(db, case, by=people.carl, reason="Done")
    db.commit()
    assert _told(db, on.CLOSED) == sorted([*_admins(people), str(people.otto.id)])
    # Out of the room: no longer theirs to see.
    db.query(m.RoomMember).filter_by(room_id=room.id, user_id=people.olga.id).delete()
    db.commit()
    assert oa.page(db, people.olga)["cases"] == []


def test_who_came_to_run_the_room_later_sees_the_case_without_its_number(db, people, room):  # noqa: F811
    case = _approve(db, _ask(db, people.uma, _vaults(room.vault), hold=True, can_export=False), people.carl)
    db.query(m.RoomMember).filter_by(room_id=room.id, user_id=people.otto.id).update({"room_role": "admin"})
    db.commit()
    (told,), (later,) = oa.page(db, people.olga)["cases"], oa.page(db, people.otto)["cases"]
    assert case.number and told["number"] == case.number
    assert later["number"] is None and case.number not in repr(oa.page(db, people.otto))
    assert {k: v for k, v in later.items() if k != "number"} == {k: v for k, v in told.items() if k != "number"}
    assert later["approved_by"] == "carl" and later["approved_at"], "that it was opened, when and by whom"
    # A step taken while they run the room is told to them, with the number.
    cases.close(db, case, by=people.carl, reason="Done")
    db.commit()
    assert oa.page(db, people.otto)["cases"][0]["number"] == case.number


def test_who_was_told_of_a_case_through_a_vault_of_their_own_reads_its_number_in_the_room_too(db, people, room):  # noqa: F811
    case = _approve(db, _ask(db, people.uma, _vaults(room.vault, people.v3)), people.carl)
    # otto was told of the vault of his own in it: he knows the case, also once he runs the room.
    db.query(m.RoomMember).filter_by(room_id=room.id, user_id=people.otto.id).update({"room_role": "admin"})
    db.commit()
    (seen,) = oa.page(db, people.otto)["cases"]
    assert seen["number"] == case.number
    assert {v["vault_id"] for v in seen["vaults"]} == {str(room.vault.id), str(people.v3.id)}


def test_the_names_of_a_rooms_files_are_shown_to_the_admin_who_could_read_them(db, people, room, monkeypatch):  # noqa: F811
    import uuid
    from app.core import rooms
    f = m.File(id=uuid.uuid4(), vault_id=room.vault.id, name="term sheet.pdf", size_bytes=1, storage_path="x")
    db.add(f)
    db.commit()
    facts = oa._vault_facts(db, room.vault.id)
    monkeypatch.setattr(rooms, "vault_powers", lambda db_, user, vault: {"read": user.id == people.olga.id})
    assert oa._file_name(db, f.id, facts, unlocked=False, owner_id=people.olga.id) == ("term sheet.pdf", None)
    # The room itself refuses (a closed second-factor rule, somebody only in it): the name stays hidden.
    assert oa._file_name(db, f.id, facts, unlocked=False, owner_id=people.bob.id) == (None, oa.NAME_HIDDEN_NOT_OWNER)
    monkeypatch.setattr(rooms, "vault_powers", lambda *a: None)
    assert oa._file_name(db, f.id, facts, unlocked=False, owner_id=people.olga.id)[0] is None


def test_a_hold_on_a_rooms_vault_is_placed_by_someone_else_and_its_admins_are_told(db, people, room):  # noqa: F811
    why = dict(purpose="internal_investigation", legal_basis="legal_obligation", justification=TEXT["justification"],
               owner_note="A hold.")
    with pytest.raises(holds.HoldRefused) as refused:
        holds.place_hold_only(db, people.bob, [room.vault.id], **why)
    assert refused.value.reason == holds.PLACER_CONCERNED
    db.rollback()
    case = holds.place_hold_only(db, people.carl, [room.vault.id], **why)
    db.commit()
    assert _told(db, "hold_placed") == _admins(people)
    assert {str(p.user_id) for p in db.query(m.ComplianceCasePerson).filter_by(case_id=case.id)} == set(_admins(people))
    assert holds.confirm_refusal(db, case, people.bob) is not None       # an admin of the room
    assert holds.confirm_refusal(db, case, people.ada) is None
    holds.confirm(db, case, by=people.ada)
    db.commit()
    assert _told(db, "hold_confirmed") == _admins(people)


def test_an_export_of_a_rooms_files_is_told_to_its_admins(db, people, room):  # noqa: F811
    assert case_export.owners_counted(db, [(room.vault, 2), (people.v3, 1)]) == {
        str(people.olga.id): {"files": 2, "vaults": 1, "rooms": 1},
        str(people.bob.id): {"files": 2, "vaults": 1, "rooms": 1},
        str(people.otto.id): {"files": 1, "vaults": 1}}


def test_a_reveal_of_names_from_a_rooms_vault_is_told_to_its_admins(db, people, room, monkeypatch):  # noqa: F811
    from test_name_reveal import _event, _reveal
    row = _event(db, room.vault, by=people.otto, names={"file_name": "term sheet.pdf"})
    assert _reveal(db, people.uma, row)["names"] == {"file_name": "term sheet.pdf"}
    assert _told(db, on.REVEAL) == _admins(people)
    note = db.query(m.Notification).filter_by(user_id=people.olga.id).one()
    assert "a vault of your secure rooms" in note.body and "you own" not in note.body
    assert [r["vault_id"] for r in oa.page(db, people.olga)["reveals"]] == [str(room.vault.id)]
    assert oa.page(db, people.otto)["reveals"] == []
