"""The size of a person's main vault where it sets its size aside from their storage (app/core/default_vault.py,
reserved_size), and where it does not (account_limits.unreserved: wherever the storage limit counts what is stored).

Made at all of what the person had left (min(10 GB, what is left)), the main vault the system makes at a first
sign-in took a 10 GB budget whole, or the last 5 GB of 50, and their next vault or upload link was refused with
"0.00 GB", nothing saying where it went. It is now made at half of what is left, at most 10 GB and at least 256 MB
(none below that, as before); where stored bytes count it sets nothing aside, as under the personal profile; and the
budget's refusal names the main vault when it holds most of what the person set aside. Offline, on the real routes
and a real database (tests/test_account_limits_enforcement.py's people), on the standard profile.
"""
import uuid

import pytest

from test_account_limits_enforcement import (  # noqa: F401
    GIB, MIB, _count_stored, _create_link, _create_sized, _insert, _own, _raw, _receiver_tag, _request, _rows,
    _settings, _vault, al, api, m, people, world)

from app.api import default_vault_router as dr
from app.core import default_vault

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
    (100 * GIB, 0, 10 * GIB),
], ids=["1GB", "2GB", "50GB-45-used", "100GB"])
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
