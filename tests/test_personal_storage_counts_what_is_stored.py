"""Under the personal profile a person's main vault and their upload links' vaults set nothing aside from their
storage (app/core/account_limits.py, unreserved): what the vaults store counts toward it, as it arrives.

Before, the main vault made at a first sign-in took the whole 1 GB (min(10 GB, what is left)), and an upload link,
whose vault was sized from what was left, was then refused with "0.00 GB". Offline, on the real routes and a real
database (tests/test_account_limits_enforcement.py's people). The standard profile is pinned unchanged here too.
"""
import uuid

import pytest

from test_account_limits_enforcement import (  # noqa: F401
    GIB, KIB, MIB, _create_link, _insert, _own, _personal_links, _raw, _receiver_tag, _refused, _request, _rows,
    _settings, _sized, _store, al, api, m, people, run_coroutine, world)

from app.api import default_vault_router as dr
from app.core import host_accounts, storage_quota

pytestmark = pytest.mark.unit


def _main(w, user_id):
    """GET /vaults/default, the real route: the main vault, made when missing."""
    with w.factory() as db:
        return _raw(dr.get_default_vault)(request=_request(), current_user=db.get(m.User, user_id), db=db)


def _vault_row(w, vault_id):
    return _rows(w, "vaults", id=uuid.UUID(str(vault_id)))[0]


def _allocated(w, user_id):
    with w.factory() as db:
        return al.use(db, db.get(m.User, user_id))["storage_bytes"]


def test_the_main_vault_is_the_whole_storage_and_a_link_is_still_made_beside_it(people, monkeypatch):
    """The main vault's size is the storage limit (1 GiB), and it sets nothing aside: a link is made beside it, then
    a second, and what the person allocated stays 0."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    main = _main(people.w, people.mia)
    assert main["available"] is True, main
    assert _vault_row(people.w, main["vault_id"])["size_limit"] == GIB
    for _ in range(2):
        assert _create_link(people.w, people.mia, tag)["token"]
    assert len(_rows(people.w, "receivers")) == 2
    assert _allocated(people.w, people.mia) == 0


def test_a_link_made_first_leaves_the_whole_storage_for_the_main_vault(people, monkeypatch):
    tag = _personal_links(people.w, monkeypatch, people.mia)
    assert _create_link(people.w, people.mia, tag)["token"]
    main = _main(people.w, people.mia)
    assert main["available"] is True and _vault_row(people.w, main["vault_id"])["size_limit"] == GIB, main


def test_what_the_vaults_store_is_what_counts_and_the_link_is_held_to_what_is_left(people, monkeypatch):
    """With the main vault holding all but 100 bytes of the 1 GiB, the link's vault takes no more than those: the
    storage limit bounds what all the person's vaults store, the link's included."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    main = _main(people.w, people.mia)
    _create_link(people.w, people.mia, tag)
    _sized(people.w, uuid.UUID(main["vault_id"]), stored=GIB - 100)
    link_vault = _rows(people.w, "receivers")[0]["vault_id"]
    _store(people.w, link_vault, people.mia, 100)
    refused = _refused(people.w, link_vault, people.mia, 1)
    assert refused.kind == "account", refused


def test_what_the_person_gives_other_peoples_vaults_still_counts(people, monkeypatch):
    _personal_links(people.w, monkeypatch, people.mia)
    _main(people.w, people.mia)
    _insert(people.w, "vault_storage_grants", vault_id=people.vault, user_id=people.mia, granted_bytes=GIB // 4)
    assert _allocated(people.w, people.mia) == GIB // 4


def test_a_link_above_the_storage_limit_is_refused_and_makes_nothing(people, monkeypatch):
    """A link's vault is never above the storage limit: one whose total is above it is refused (400), in the owner's
    terms, and nothing is made."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _own(people.w, people.mia, storage_quota_bytes=MIB // 2)
    with pytest.raises(api.HTTPException) as refused:
        _create_link(people.w, people.mia, tag)
    assert refused.value.status_code == 400, refused.value.detail
    assert refused.value.detail == ("An upload link cannot take more than your storage "
                                    f"({storage_quota.format_gb(MIB // 2)}). Choose a smaller total size.")
    assert _rows(people.w, "vaults", owner_id=people.mia) == [] and _rows(people.w, "receivers") == []


def test_a_change_of_the_storage_limit_from_the_host_moves_the_main_vault_with_it(people, monkeypatch):
    _personal_links(people.w, monkeypatch, people.mia)
    main = _main(people.w, people.mia)
    with people.w.factory() as db:
        host_accounts.set_limits(db, db.get(m.User, people.mia), storage_gb="2")
    assert _vault_row(people.w, main["vault_id"])["size_limit"] == storage_quota.gb_to_bytes(2)
    grants = _rows(people.w, "vault_storage_grants", vault_id=uuid.UUID(main["vault_id"]))
    assert [(g["user_id"], g["granted_bytes"]) for g in grants] == [(people.mia, storage_quota.gb_to_bytes(2))]
    with people.w.factory() as db:
        host_accounts.set_limits(db, db.get(m.User, people.mia), storage_gb="default")
    assert _vault_row(people.w, main["vault_id"])["size_limit"] == GIB
    assert _allocated(people.w, people.mia) == 0


def _shrink(w, vault_id, user_id, size):
    """The main vault set to ``size`` straight in the database, as its owner sets it on a release before it was a main
    vault (0.39.1, where it is an ordinary vault): its owner's grant and its size."""
    grants, vaults = w.md.tables["vault_storage_grants"], w.md.tables["vaults"]
    with w.engine.begin() as c:
        c.execute(grants.update().where(grants.c.vault_id == vault_id, grants.c.user_id == user_id)
                  .values(granted_bytes=size))
        c.execute(vaults.update().where(vaults.c.id == vault_id).values(size_limit=size))


def test_a_main_vault_resized_on_an_earlier_release_follows_the_storage_limit_again_once_read(people, monkeypatch):
    """Resized to 100 MB on 0.39.1 (which the going-back text asks for), the main vault is set to the storage limit
    again when it is read (GET /vaults/default), not left at 100 MB with every upload past it refused."""
    _personal_links(people.w, monkeypatch, people.mia)
    vid = uuid.UUID(_main(people.w, people.mia)["vault_id"])
    _shrink(people.w, vid, people.mia, 100 * MIB)
    assert _main(people.w, people.mia)["available"] is True
    assert _vault_row(people.w, vid)["size_limit"] == GIB
    grants = _rows(people.w, "vault_storage_grants", vault_id=vid)
    assert [(g["user_id"], g["granted_bytes"]) for g in grants] == [(people.mia, GIB)]
    assert _allocated(people.w, people.mia) == 0


def test_a_main_vault_follows_a_change_of_the_profiles_own_storage_limit_once_read(people, monkeypatch):
    """The profile's storage limit moves (a person with no limit of their own has it): no column of theirs changes,
    and the main vault is set to the new limit when it is read."""
    from app.core import deployment_profile as P
    _personal_links(people.w, monkeypatch, people.mia)
    vid = uuid.UUID(_main(people.w, people.mia)["vault_id"])
    assert _vault_row(people.w, vid)["size_limit"] == GIB
    monkeypatch.setitem(P.STORED, "default_user_quota", 2)
    _main(people.w, people.mia)
    assert _vault_row(people.w, vid)["size_limit"] == storage_quota.gb_to_bytes(2)


@pytest.mark.parametrize("route", ["settings", "storage"])
def test_the_owner_does_not_set_the_main_vaults_size_by_hand(people, monkeypatch, route):
    _personal_links(people.w, monkeypatch, people.mia)
    main = _main(people.w, people.mia)
    vid = uuid.UUID(main["vault_id"])
    with people.w.factory() as db, pytest.raises(api.HTTPException) as refused:
        user = db.get(m.User, people.mia)
        if route == "settings":
            run_coroutine(_raw(api.update_vault_settings)(vault_id=vid, settings_update={"size_limit": GIB // 2},
                                                          request=_request(), current_user=user, db=db))
        else:
            run_coroutine(_raw(api.set_vault_storage)(vault_id=vid,
                                                      payload=api.VaultStorageUpdate(granted_bytes=GIB // 2),
                                                      request=_request(), current_user=user, db=db))
    assert refused.value.status_code == 400 and "follows it" in refused.value.detail, refused.value.detail
    assert _vault_row(people.w, vid)["size_limit"] == GIB


def test_on_the_standard_profile_the_main_vault_and_a_links_vault_set_their_size_aside(people, monkeypatch):
    """Where stored bytes are not the bound: the main vault takes half of what is left of the budget (at most 10 GB,
    tests/test_main_vault_size.py), and a link's total is allocated from what is left after it."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    tag = _receiver_tag(people.w)
    _own(people.w, people.mia, storage_quota_bytes=2 * GIB)
    main = _main(people.w, people.mia)
    assert _vault_row(people.w, main["vault_id"])["size_limit"] == GIB
    assert _allocated(people.w, people.mia) == GIB
    assert _create_link(people.w, people.mia, tag)["token"]
    assert _allocated(people.w, people.mia) == GIB + MIB
    _own(people.w, people.mia, storage_quota_bytes=GIB + MIB)
    with pytest.raises(api.HTTPException) as refused:
        _create_link(people.w, people.mia, tag)
    assert refused.value.status_code == 400 and "exceeds the maximum size" in refused.value.detail
