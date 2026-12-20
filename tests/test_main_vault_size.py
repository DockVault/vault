"""The size of a person's main vault where it sets its size aside from their storage (app/core/default_vault.py,
reserved_size), and where it does not (account_limits.unreserved: wherever the storage limit counts what is stored).

Made at all of what the person had left (min(10 GB, what is left)), the main vault the system makes at a first
sign-in took a 10 GB budget whole, or the last 5 GB of 50, and their next vault or upload link was refused with
"0.00 GB", nothing saying where it went. It is now made at half of what is left, at most 10 GB and at least 256 MB
(none below that, as before); where stored bytes count it sets nothing aside, as under the personal profile; and the
budget's refusal names the main vault when it holds most of what the person set aside. Offline, on the real routes
and a real database (tests/test_account_limits_enforcement.py's people), on the standard profile.

Turning storage_counts_stored_bytes off makes every grant count again, those written while it was on among them: a
main vault at the whole storage limit and the totals of upload links, which the budget never asked, added up past the
limit, and every new vault and link was refused. Reading the main vault now gives back what the person's vaults set
aside past their limit (default_vault.fit_storage): an ended link's vault is set to what it holds, and a main vault
still at the size of the storage limit to half of what is left, never below what it holds.
"""
import uuid
from datetime import datetime, timedelta

import pytest

from test_account_limits_enforcement import (  # noqa: F401
    GIB, MIB, _count_stored, _create_link, _create_sized, _insert, _own, _raw, _receiver_tag, _request, _rows,
    _settings, _vault, al, api, m, people, world)

from app.api import default_vault_router as dr
from app.core import default_vault, settings_store

pytestmark = pytest.mark.unit


def _main(w, user_id):
    """GET /vaults/default, the real route: the main vault, made when missing."""
    with w.factory() as db:
        return _raw(dr.get_default_vault)(request=_request(), current_user=db.get(m.User, user_id), db=db)


def _size(w, answer):
    return _rows(w, "vaults", id=uuid.UUID(answer["vault_id"]))[0]["size_limit"]


def _allocated(w, user_id):
    with w.factory() as db:
        return al.allocated(db, user_id)


def _used(w, user_id, granted):
    """A vault of the person's own, ``granted`` bytes of their storage set aside for it."""
    vault = _vault(w, user_id, "Mine")
    _insert(w, "vault_storage_grants", vault_id=vault, user_id=user_id, granted_bytes=granted)
    return vault


@pytest.mark.parametrize("storage, used, made", [
    (GIB, 0, GIB // 2),
    (2 * GIB, 0, GIB),
    (50 * GIB, 45 * GIB, 5 * GIB // 2),
    (16 * GIB, 0, 8 * GIB),
], ids=["1GB", "2GB", "50GB-45-used", "16GB"])
def test_the_main_vault_takes_half_of_what_is_left_and_a_link_still_fits_beside_it(people, monkeypatch, storage,
                                                                                    used, made):
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    tag = _receiver_tag(people.w)
    _own(people.w, people.mia, storage_quota_bytes=storage)
    if used:
        _used(people.w, people.mia, used)
    main = _main(people.w, people.mia)
    assert main["available"] is True, main
    assert _size(people.w, main) == made
    assert _allocated(people.w, people.mia) == used + made
    assert _create_link(people.w, people.mia, tag)["token"]


def test_at_most_10_gb(people):
    """The cap a vault made with no size has: 10 GB of a 100 GB budget, not half of it. Unchanged by halving (made at
    all of what was left, it was 10 GB too); it fails where the cap is dropped."""
    _own(people.w, people.mia, storage_quota_bytes=100 * GIB)
    main = _main(people.w, people.mia)
    assert main["available"] is True and _size(people.w, main) == 10 * GIB


def test_at_least_256_mb_and_none_below_it(people):
    _own(people.w, people.mia, storage_quota_bytes=400 * MIB)
    main = _main(people.w, people.mia)
    assert main["available"] is True and _size(people.w, main) == default_vault.FLOOR_BYTES == 256 * MIB
    _own(people.w, people.owen, storage_quota_bytes=200 * MIB)
    none = _main(people.w, people.owen)
    assert none == {"available": False, "reason": default_vault.NO_STORAGE,
                    "detail": default_vault.REASONS[default_vault.NO_STORAGE]}
    assert not _rows(people.w, "default_vaults", user_id=people.owen)


def test_never_above_the_deployments_largest_vault_and_none_where_it_is_below_256_mb(people):
    _settings(people.w, max_vault_size=1)
    _own(people.w, people.mia, storage_quota_bytes=10 * GIB)
    main = _main(people.w, people.mia)
    assert main["available"] is True and _size(people.w, main) == GIB
    _settings(people.w, max_vault_size=0.2)
    _own(people.w, people.owen, storage_quota_bytes=10 * GIB)
    none = _main(people.w, people.owen)
    assert none["available"] is False and none["reason"] == default_vault.NO_STORAGE, none


def test_where_stored_bytes_count_the_main_vault_sets_nothing_aside(people, monkeypatch):
    """With storage_counts_stored_bytes on, on the standard profile: the main vault's size is the storage limit, what
    the person allocated stays 0, a vault of most of the storage is still made beside it, and an upload link's vault
    sets nothing aside either."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True, storage_counts_stored_bytes=True)
    tag = _receiver_tag(people.w)
    _own(people.w, people.mia, storage_quota_bytes=2 * GIB)
    main = _main(people.w, people.mia)
    assert main["available"] is True and _size(people.w, main) == 2 * GIB
    assert _allocated(people.w, people.mia) == 0
    assert _create_link(people.w, people.mia, tag)["token"]
    assert _allocated(people.w, people.mia) == 0
    _create_sized(people.w, people.mia, 1.5)
    assert _allocated(people.w, people.mia) == int(1.5 * GIB)


def test_the_budgets_refusal_names_the_main_vault_when_it_holds_most_of_it(people):
    _own(people.w, people.mia, storage_quota_bytes=2 * GIB)
    assert _main(people.w, people.mia)["available"] is True
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, 1.5)
    assert refused.value.status_code == 400
    assert refused.value.detail == (
        "Requested vault size (1.50 GB) exceeds the maximum size available to your account for this vault (1.00 GB)."
        " Your main vault holds 1.00 GB of the 1.00 GB your vaults set aside: make it smaller in its settings to make"
        " room.")


def test_the_refusal_does_not_name_a_main_vault_that_holds_less_than_half(people):
    _own(people.w, people.mia, storage_quota_bytes=10 * GIB)
    _used(people.w, people.mia, 6 * GIB)
    main = _main(people.w, people.mia)
    assert _size(people.w, main) == 2 * GIB
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, 3)
    assert refused.value.status_code == 400 and "main vault" not in refused.value.detail, refused.value.detail


# --------------------------------------------------------------------------- storage_counts_stored_bytes turned off

def _update(w, table, row_id, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == row_id).values(**values))


def _grant(w, vault_id, user_id):
    return _rows(w, "vault_storage_grants", vault_id=vault_id, user_id=user_id)[0]["granted_bytes"]


def _vault_size(w, vault_id):
    return _rows(w, "vaults", id=vault_id)[0]["size_limit"]


def _made_while_counted(people, monkeypatch, links=1):
    """With storage_counts_stored_bytes on, on the standard profile: mia's main vault, at her whole 2 GB, and
    ``links`` upload links of hers, their totals (1 MB each) set aside from nothing. Then the switch is turned off,
    and every grant counts: 2 GB and the links' totals, past her 2 GB. Returns the main vault's id and the links' rows
    as the create answered them."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True, storage_counts_stored_bytes=True)
    tag = _receiver_tag(people.w)
    _own(people.w, people.mia, storage_quota_bytes=2 * GIB)
    main = _main(people.w, people.mia)
    assert main["available"] is True and _size(people.w, main) == 2 * GIB
    made = [_create_link(people.w, people.mia, tag) for _ in range(links)]
    _settings(people.w, public_receivers_enabled=True)
    assert _allocated(people.w, people.mia) == 2 * GIB + links * MIB
    return uuid.UUID(main["vault_id"]), made


def test_turned_off_a_main_vault_and_a_link_made_while_it_was_on_leave_room_for_a_new_vault(people, monkeypatch):
    """Past her limit once the switch is off, mia's new vault was refused, whatever she stored. Her main vault read,
    it is half of what is left beside the link (the link's whole total, live), and a vault of half a gigabyte fits.
    Mutation: nothing given back where the main vault is read: the new vault is refused, caught."""
    main, (link,) = _made_while_counted(people, monkeypatch)
    with pytest.raises(api.HTTPException):
        _create_sized(people.w, people.mia, 0.5)
    assert _main(people.w, people.mia)["vault_id"] == str(main)
    assert _vault_size(people.w, main) == (2 * GIB - MIB) // 2
    assert _vault_size(people.w, uuid.UUID(link["vault_id"])) == MIB
    assert _allocated(people.w, people.mia) <= 2 * GIB
    assert _create_sized(people.w, people.mia, 0.5)


def test_the_main_vault_keeps_what_it_holds_and_a_vault_fits_in_what_the_stored_bytes_leave(people, monkeypatch):
    """1.8 GB stored in the main vault: it is set to that, not below, and a vault fits in the rest. Mutation: the main
    vault set below what it holds, caught."""
    main, _links = _made_while_counted(people, monkeypatch)
    held = 1800 * MIB
    _update(people.w, "vaults", main, total_size_bytes=held)
    _main(people.w, people.mia)
    assert _vault_size(people.w, main) == _grant(people.w, main, people.mia) == held
    with pytest.raises(api.HTTPException):
        _create_sized(people.w, people.mia, 0.25)
    assert _create_sized(people.w, people.mia, 0.2)


def test_an_ended_links_vault_is_set_to_what_it_holds_and_its_open_uploads_and_a_live_one_keeps_its_total(
        people, monkeypatch):
    """The first link revoked, 1000 bytes in its vault and an upload of 500 still open into it: its vault is set to
    1500. The second, live, keeps its 1 MB. Mutations: the ended link's vault left at its total, or set below its open
    upload, caught."""
    main, (ended, live) = _made_while_counted(people, monkeypatch, links=2)
    ended_vault, live_vault = uuid.UUID(ended["vault_id"]), uuid.UUID(live["vault_id"])
    _update(people.w, "receivers", uuid.UUID(ended["id"]), revoked=True)
    _update(people.w, "vaults", ended_vault, total_size_bytes=1000)
    _insert(people.w, "chunked_upload_sessions", vault_id=ended_vault, user_id=people.mia, total_size=500,
            total_chunks=1, status="active", expires_at=datetime.utcnow() + timedelta(hours=1))
    _main(people.w, people.mia)
    assert _vault_size(people.w, ended_vault) == _grant(people.w, ended_vault, people.mia) == 1500
    assert _vault_size(people.w, live_vault) == _grant(people.w, live_vault, people.mia) == MIB
    assert _vault_size(people.w, main) == (2 * GIB - MIB - 1500) // 2


def test_each_vault_the_fit_makes_smaller_is_recorded_under_the_person_as_made_automatically(people, monkeypatch):
    """The ended link's vault and the main vault, made smaller: one audit row each, recorded under the person, naming
    the vault, its owner, its size and the owner's grant before and after, and why (its name is kept or not as the
    recording level for names says, which its own tests pin). The live link's vault, left as it is, has none.
    Mutation: the rows written by no one, caught."""
    main, (ended, live) = _made_while_counted(people, monkeypatch, links=2)
    ended_vault = uuid.UUID(ended["vault_id"])
    _update(people.w, "receivers", uuid.UUID(ended["id"]), revoked=True)
    _main(people.w, people.mia)
    rows = {r["resource_id"]: r for r in _rows(people.w, "audit_logs", action=default_vault.FITTED_ACTION)}
    assert set(rows) == {str(ended_vault), str(main)}
    assert all(r["status"] == "success" and r["resource_type"] == "vault" for r in rows.values())
    assert [r["user_id"] for r in rows.values()] == [people.mia, people.mia]
    link_row, main_row = rows[str(ended_vault)]["details"], rows[str(main)]["details"]
    assert link_row["owner_id"] == str(people.mia) and link_row["reason"] == default_vault.FITTED_REASON
    assert (link_row["old"], link_row["new"], link_row["previous_bytes"], link_row["granted_bytes"]) == (MIB, 1, MIB, 1)
    assert (main_row["old"], main_row["previous_bytes"]) == (2 * GIB, 2 * GIB)
    assert main_row["new"] == main_row["granted_bytes"] == _vault_size(people.w, main) == (2 * GIB - MIB - 1) // 2


def test_the_fits_row_is_the_persons_whose_read_set_it_off_and_an_erase_of_their_name_clears_its_address(
        people, monkeypatch):
    """The row carries the address and browser of the request that read the main vault, so it is recorded under that
    person, by their id and username: an erase of their name (once their account is gone) finds it, by the same
    match the pruner uses, and clears the address. Mutation: the row written by no one (no username, the address
    still on it, which no erase could find), caught."""
    import json
    from app.core import net_utils, person_erase
    from app.core.audit_chain_erase import erased_values
    _main_vault, (ended,) = _made_while_counted(people, monkeypatch)
    _update(people.w, "receivers", uuid.UUID(ended["id"]), revoked=True)
    address = _request().client.host
    token = net_utils._CLIENT_IP.set(address)
    try:
        _main(people.w, people.mia)
    finally:
        net_utils._CLIENT_IP.reset(token)
    name = _rows(people.w, "users", id=people.mia)[0]["username"]
    rows = _rows(people.w, "audit_logs", action=default_vault.FITTED_ACTION)
    assert len(rows) == 2
    for row in rows:
        assert row["user_id"] == people.mia and row["username"] == name and row["ip_address"] == address
        assert row["details"]["reason"] == default_vault.FITTED_REASON
        assert person_erase.row_matches(row, name, None)
        stored = {k: json.dumps(v) if k in ("details", "recorded") and v is not None else v for k, v in row.items()}
        erased = erased_values(stored, name, "erased-0123abcd", frozenset())
        assert erased["username"] == "erased-0123abcd" and erased["ip_address"] is None
        assert erased["user_agent"] is None


def test_a_switch_turned_on_while_the_fit_waits_for_its_turn_fits_nothing(people, monkeypatch):
    """The switch turned on again while the fit waits for mia's turn at her vaults: asked again in the turn, under the
    settings as they are then, nothing is fitted. She is past her limit through a vault of her own alone (3 GB of her
    2 GB), so the count without her main vault and links would still send the fit on. Mutation: the switch not asked
    again in the turn: the ended link's vault set to one byte, caught."""
    _main_vault, (ended,) = _made_while_counted(people, monkeypatch)
    _update(people.w, "receivers", uuid.UUID(ended["id"]), revoked=True)
    _used(people.w, people.mia, 3 * GIB)
    turn = al.take_vault_turn

    def turned_on_meanwhile(db, user_id):
        _settings(people.w, public_receivers_enabled=True, storage_counts_stored_bytes=True)
        settings_store.forget(db)
        return turn(db, user_id)
    monkeypatch.setattr(al, "take_vault_turn", turned_on_meanwhile)
    _main(people.w, people.mia)
    ended_vault = uuid.UUID(ended["vault_id"])
    assert _vault_size(people.w, ended_vault) == _grant(people.w, ended_vault, people.mia) == MIB
    assert _rows(people.w, "audit_logs", action=default_vault.FITTED_ACTION) == []


def test_an_ended_links_empty_vault_keeps_one_byte_never_no_size_limit(people, monkeypatch):
    """Nothing in the ended link's vault: one byte, as a size of 0 would be read as no size limit at all."""
    _main_vault, (ended,) = _made_while_counted(people, monkeypatch)
    _update(people.w, "receivers", uuid.UUID(ended["id"]), revoked=True)
    _main(people.w, people.mia)
    assert _vault_size(people.w, uuid.UUID(ended["vault_id"])) == 1


def test_within_the_limit_a_main_vault_its_owner_made_the_whole_limit_stays(people):
    """With the switch off throughout: mia's main vault, made at half, set by her to her whole 2 GB, nothing else.
    She is within her limit: read again, it stays at 2 GB. Mutation: a main vault at the limit set back whatever the
    person allocated, caught."""
    _own(people.w, people.mia, storage_quota_bytes=2 * GIB)
    main = uuid.UUID(_main(people.w, people.mia)["vault_id"])
    assert _vault_size(people.w, main) == GIB
    grant = _rows(people.w, "vault_storage_grants", vault_id=main, user_id=people.mia)[0]
    _update(people.w, "vault_storage_grants", grant["id"], granted_bytes=2 * GIB)
    _update(people.w, "vaults", main, size_limit=2 * GIB)
    _main(people.w, people.mia)
    assert _vault_size(people.w, main) == 2 * GIB


def test_past_a_lowered_limit_a_main_vault_of_its_owners_size_stays(people):
    """Mia's main vault and a vault of her own, then her limit lowered below them by an administrator: past it, but her
    main vault (1 GB) is not at the size of her limit (1.5 GB), so it is hers and stays. Mutation: any main vault set
    back past the limit, caught."""
    _own(people.w, people.mia, storage_quota_bytes=2 * GIB)
    main = uuid.UUID(_main(people.w, people.mia)["vault_id"])
    _used(people.w, people.mia, GIB)
    _own(people.w, people.mia, storage_quota_bytes=1536 * MIB)
    _main(people.w, people.mia)
    assert _vault_size(people.w, main) == GIB

