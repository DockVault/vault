"""An upload link's vault and the link's own row are written in one transaction (POST /receivers).

Were they two commits, a process stopped between them (or a token taken by another link in between) would leave a
vault with no link: in the owner's list, counted against their vaults and their storage, on every retry. Offline, on
the real route and a real database (tests/test_account_limits_enforcement.py's people).
"""
import sqlalchemy as sa
from sqlalchemy.orm import Session

from test_account_limits_enforcement import (  # noqa: F401
    _create_link, _insert, _receiver_tag, _rows, _settings, _vault, al, api, people, world)

import pytest

pytestmark = pytest.mark.unit


def test_every_commit_of_a_links_create_holds_its_vault_and_its_row_together(people, monkeypatch):
    """At every commit while a link is made, each drop vault the owner holds has its link's row: none is committed
    alone. Measured from a second connection, after each commit of the route's session."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    tag = _receiver_tag(people.w)
    seen = []

    def _after(session):
        vaults, links = people.w.md.tables["vaults"], people.w.md.tables["receivers"]
        with people.w.engine.connect() as c:
            drops = {r.id for r in c.execute(sa.select(vaults.c.id).where(vaults.c.owner_id == people.mia))}
            wrapped = {r.vault_id for r in c.execute(sa.select(links.c.vault_id))}
        seen.append(drops - wrapped)

    sa.event.listen(Session, "after_commit", _after)
    try:
        made = _create_link(people.w, people.mia, tag)
    finally:
        sa.event.remove(Session, "after_commit", _after)
    assert made["token"]
    assert seen and all(not alone for alone in seen), seen
    assert len(_rows(people.w, "receivers")) == 1 and len(_rows(people.w, "vaults", owner_id=people.mia)) == 1


def test_a_token_taken_between_its_check_and_its_insert_leaves_no_vault(people, monkeypatch):
    """The token is checked free, then another link takes it before this one's row is written (here: as the
    owner's count is asked again, in the vault's transaction): the create is refused (409, try again) and leaves
    nothing, no vault and no grant."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    tag = _receiver_tag(people.w)
    token = "Tk" + "x" * 30
    monkeypatch.setattr(api, "_notelink_gen_token", lambda n: token)
    elsewhere = _vault(people.w, people.ada, "Elsewhere")
    real = al.recheck_vault_count

    def _taken_meanwhile(*a, **k):
        _insert(people.w, "receivers", owner_id=people.ada, vault_id=elsewhere, kind="standard",
                token_hash=api._receiver_token_hash(token), token_len=len(token), secret_kind="none")
        return real(*a, **k)
    monkeypatch.setattr(al, "recheck_vault_count", _taken_meanwhile)
    grants = len(_rows(people.w, "vault_storage_grants"))
    with pytest.raises(api.HTTPException) as refused:
        _create_link(people.w, people.mia, tag)
    assert refused.value.status_code == 409 and "try again" in refused.value.detail, refused.value.detail
    assert _rows(people.w, "vaults", owner_id=people.mia) == []
    assert len(_rows(people.w, "receivers")) == 1 and len(_rows(people.w, "vault_storage_grants")) == grants
