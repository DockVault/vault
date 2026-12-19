"""The cap on a person's active upload links is asked again in their turn, as the link's vault is written (POST
/receivers; api_server._create_in_turn, link_cap).

The early answer counts the person's live links before their turn. Two creates at once both passed it while one place
was left, and both were made: where a link's vault sets nothing aside (the personal profile), nothing else stopped the
second. Under the turn the second counts the first's row, written in the same transaction as its vault, and is
refused. Offline here: another link of the person's is written between the early answer and the turn. Two processes
at once on a real PostgreSQL: tests/test_upload_link_cap_pg.py.

The cap itself is read again in the turn: an administrator who lowers it between the early answer and the turn has
the create judged against the lowered cap.
"""
import pytest

from test_account_limits_enforcement import (  # noqa: F401
    _create_link, _insert, _receiver_tag, _rows, _settings, _vault, al, api, people, world)

pytestmark = pytest.mark.unit


def test_a_link_made_meanwhile_counts_toward_the_cap_in_the_turn(people, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True, public_receiver_user_cap=1)
    tag = _receiver_tag(people.w)
    elsewhere = _vault(people.w, people.mia, "Made meanwhile")
    real = al.recheck_vault_count

    def _made_meanwhile(*a, **k):
        _insert(people.w, "receivers", owner_id=people.mia, vault_id=elsewhere, kind="standard",
                token_hash=api._receiver_token_hash("Mw" + "y" * 30), token_len=32, secret_kind="none")
        return real(*a, **k)
    monkeypatch.setattr(al, "recheck_vault_count", _made_meanwhile)
    grants = len(_rows(people.w, "vault_storage_grants"))
    with pytest.raises(api.HTTPException) as refused:
        _create_link(people.w, people.mia, tag)
    assert refused.value.status_code == 409, refused.value.detail
    assert refused.value.detail == "You have reached your limit of 1 active upload links. Revoke one first."
    assert [r["id"] for r in _rows(people.w, "vaults", owner_id=people.mia)] == [elsewhere], "no second link's vault"
    assert len(_rows(people.w, "receivers")) == 1 and len(_rows(people.w, "vault_storage_grants")) == grants


def test_under_the_cap_the_link_is_made(people, monkeypatch):  # noqa: F811
    """The recount refuses only past the cap: one place left, one link made."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True, public_receiver_user_cap=2)
    tag = _receiver_tag(people.w)
    assert _create_link(people.w, people.mia, tag)["token"]
    assert _create_link(people.w, people.mia, tag)["token"]
    with pytest.raises(api.HTTPException) as refused:
        _create_link(people.w, people.mia, tag)
    assert refused.value.status_code == 409 and "limit of 2 active upload links" in refused.value.detail
    assert len(_rows(people.w, "receivers")) == 2


def test_a_cap_lowered_meanwhile_is_the_one_asked_in_the_turn(people, monkeypatch):  # noqa: F811
    """Two places at the early answer, one link live; the cap lowered to 1 before the turn: refused, at 1.
    Mutation: the cap the early answer read asked in the turn: the link is made, caught."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True, public_receiver_user_cap=2)
    tag = _receiver_tag(people.w)
    assert _create_link(people.w, people.mia, tag)["token"]
    real = al.recheck_vault_count

    def _lowered_meanwhile(*a, **k):
        _settings(people.w, public_receivers_enabled=True, public_receiver_user_cap=1)
        return real(*a, **k)
    monkeypatch.setattr(al, "recheck_vault_count", _lowered_meanwhile)
    with pytest.raises(api.HTTPException) as refused:
        _create_link(people.w, people.mia, tag)
    assert refused.value.status_code == 409, refused.value.detail
    assert refused.value.detail == "You have reached your limit of 1 active upload links. Revoke one first."
    assert len(_rows(people.w, "receivers")) == 1
