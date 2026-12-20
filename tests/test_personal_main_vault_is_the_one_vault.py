"""Under the personal profile the main vault is the person's one vault (app/core/default_vault.py, adopt).

A person who already owns exactly one vault has it taken as their main vault when it is theirs alone to take
(Standard, no password of its own, shared with nobody, not an upload link's). Before, they got no main vault at all
(the one vault the count allowed was theirs already), and files sent to them in a chat failed. A vault that cannot be
taken leaves them without one, with a reason the sender is told in general words; so does a person past their count.
A folder named Shared at the root of the vault taken stays the person's own. Offline, on the real routes and a real
database (tests/test_account_limits_enforcement.py's people); tests/test_personal_main_vault_adopted_pg.py runs two
needs at once on PostgreSQL.
"""
import re
import uuid
from pathlib import Path

import pytest

from test_account_limits_enforcement import (  # noqa: F401
    GIB, _create_link, _create_sized, _member, _own, _personal, _personal_links, _raw, _request, _rows, al, api, m,
    people, world)

from app.api import default_vault_router as dr
from app.core import default_vault
from app.core.authorization import PermissionService
from app.services import vault_service as vs

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent


def _main(w, user_id):
    with w.factory() as db:
        return _raw(dr.get_default_vault)(request=_request(), current_user=db.get(m.User, user_id), db=db)


def _set(w, table, row_id, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == row_id).values(**values))


def _marked(w, vault_id):
    return [r["folder_id"] for r in _rows(w, "system_folders", vault_id=uuid.UUID(str(vault_id)))]


def _folder_names(w, vault_id):
    """The root folders of the vault by name (names are sealed at rest: read through the service)."""
    with w.factory() as db:
        folders = db.query(m.Folder).filter(m.Folder.vault_id == uuid.UUID(str(vault_id)),
                                            m.Folder.parent_folder_id.is_(None)).all()
        return {f.name: f.id for f in folders}


def test_ones_only_vault_is_taken_as_the_main_vault_and_counts_as_the_one(people, monkeypatch):
    _personal(monkeypatch)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    main = _main(people.w, people.mia)
    assert main["available"] is True and main["vault_id"] == str(own.id), main
    assert _marked(people.w, own.id) == [uuid.UUID(main["shared_folder_id"])]
    assert "Shared" in _folder_names(people.w, own.id)
    # Its size is the storage limit, set aside from nothing; it is the one vault the count allows.
    assert _rows(people.w, "vaults", id=uuid.UUID(str(own.id)))[0]["size_limit"] == GIB
    with people.w.factory() as db:
        use = al.use(db, db.get(m.User, people.mia))
    assert (use["vaults"], use["storage_bytes"]) == (1, 0), use
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, 0.1, "A second")
    assert refused.value.status_code == 409 and "1 vault(s)" in refused.value.detail
    assert _main(people.w, people.mia) == main


@pytest.mark.parametrize("via", ["the person's page", "a chat"])
def test_a_vault_taken_is_recorded_once_in_the_commit_that_takes_it(people, monkeypatch, via):
    """The person's own row, saying whose step took it: their page, or a file someone sent them in a chat, when they
    did nothing themselves. Asked again, nothing more is recorded; no main vault is recorded as made."""
    _personal(monkeypatch)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    for _ in range(2):
        with people.w.factory() as db:
            user = db.get(m.User, people.mia)
            if via == "a chat":
                assert default_vault.ensure(db, user, via="chat").vault_id == uuid.UUID(str(own.id))
            else:
                assert default_vault.answer(db, user, ip_address="192.0.2.10")["available"] is True
    rows = [(r["user_id"], r["resource_id"], r["details"], r["ip_address"])
            for r in _rows(people.w, "audit_logs", action="default_vault_taken")]
    assert rows == [(people.mia, str(own.id), {"via": "chat"} if via == "a chat" else {},
                     None if via == "a chat" else "192.0.2.10")], rows
    assert _rows(people.w, "audit_logs", action="default_vault_created") == []


def test_a_vault_that_cannot_be_taken_is_not_recorded_as_taken(people, monkeypatch):
    _personal(monkeypatch)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    _member(people.w, uuid.UUID(str(own.id)), people.owen)
    assert _main(people.w, people.mia)["available"] is False
    assert _rows(people.w, "audit_logs", action="default_vault_taken") == []


def test_a_new_main_vault_counts_as_the_one_and_stops_a_second(people, monkeypatch):
    _personal(monkeypatch)
    main = _main(people.w, people.mia)
    assert main["available"] is True
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, 0.1, "Another")
    assert refused.value.status_code == 409
    assert [r["id"] for r in _rows(people.w, "vaults", owner_id=people.mia)] == [uuid.UUID(main["vault_id"])]


def test_a_folder_named_shared_already_there_stays_the_persons_own(people, monkeypatch):
    """The vault taken has a folder Shared of the person's own at its root: it is left as it is, theirs to rename and
    delete, and the fixed folder is "Shared (2)"."""
    _personal(monkeypatch)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    with people.w.factory() as db:
        user, vault = db.get(m.User, people.mia), db.get(m.Vault, uuid.UUID(str(own.id)))
        theirs = vs.VaultService(db, PermissionService(db)).add_root_folder(vault, "Shared", user).id
        db.commit()
    main = _main(people.w, people.mia)
    names = _folder_names(people.w, own.id)
    assert names["Shared"] == theirs and names["Shared (2)"] == uuid.UUID(main["shared_folder_id"]), names
    with people.w.factory() as db:
        assert default_vault.refusal_for_folder(db, theirs) is None
        assert default_vault.refusal_for_folder(db, names["Shared (2)"]) is not None


@pytest.mark.parametrize("why", ["a password", "a member", "zero-knowledge"])
def test_a_vault_that_is_not_the_persons_alone_is_not_taken(people, monkeypatch, why):
    """With the count at one, there is no main vault and the reason says why; given a second vault by the host, a
    new main vault is made beside it."""
    _personal(monkeypatch)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    vid = uuid.UUID(str(own.id))
    if why == "a password":
        _set(people.w, "vaults", vid, password_hash="$argon2id$v=19$m=65536,t=3,p=4$x$y")
    elif why == "a member":
        _member(people.w, vid, people.owen)
    else:
        _set(people.w, "vaults", vid, type="zero_knowledge")
    got = _main(people.w, people.mia)
    assert got == {"available": False, "reason": default_vault.NOT_ADOPTABLE,
                   "detail": default_vault.REASONS[default_vault.NOT_ADOPTABLE]}, got
    assert _rows(people.w, "default_vaults") == [] and _marked(people.w, vid) == []
    _own(people.w, people.mia, vault_limit=2)
    got = _main(people.w, people.mia)
    assert got["available"] is True and got["vault_id"] != str(vid), got


def _temp_credential(w, user_id, *, vault_id=None, scope=True, mode="selected", hours=1, active=True):
    """A temporary credential of ``user_id``'s, written as the mint writes one: ``scope`` False for one made before
    scopes (unrestricted); ``vault_id``: a vault it names; ``hours`` until it ends (negative: ended)."""
    from datetime import datetime, timedelta
    import sqlalchemy as sa
    t = w.md.tables["temporary_credentials"]
    cid = uuid.uuid4()
    ends = datetime.utcnow() + timedelta(hours=hours)
    values = dict(id=cid, user_id=user_id, temp_username="t-" + cid.hex[:12], credential_hash="x", expires_at=ends,
                  deactivate_at=ends, is_active=active, can_create_temp_credentials=False, vault_access_mode=mode,
                  scope={"actions": ["file.download"]} if scope else sa.null())
    with w.engine.begin() as c:
        c.execute(t.insert().values(**values))
        if vault_id is not None:
            c.execute(w.md.tables["temp_credential_vault_access"].insert().values(
                id=uuid.uuid4(), temp_credential_id=cid, vault_id=vault_id, vault_caps=["file.download"]))
    return cid


@pytest.mark.parametrize("which", ["names it", "all of the owner's vaults", "made before scopes"])
def test_a_vault_a_live_temporary_credential_reaches_is_not_taken(people, monkeypatch, which):
    """A temporary credential that reaches the vault, neither ended nor revoked: the vault is not taken (no member
    stands for it). None is made under the personal profile; this holds should the question be asked elsewhere."""
    _personal(monkeypatch)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    vid = uuid.UUID(str(own.id))
    if which == "names it":
        _temp_credential(people.w, people.owen, vault_id=vid)
    elif which == "all of the owner's vaults":
        _temp_credential(people.w, people.mia, mode="all")
    else:
        _temp_credential(people.w, people.mia, scope=False)
    got = _main(people.w, people.mia)
    assert got == {"available": False, "reason": default_vault.NOT_ADOPTABLE,
                   "detail": default_vault.REASONS[default_vault.NOT_ADOPTABLE]}, got
    assert _rows(people.w, "default_vaults") == []


@pytest.mark.parametrize("how", ["ended", "revoked", "another vault"])
def test_a_temporary_credential_that_does_not_reach_it_leaves_the_vault_to_be_taken(people, monkeypatch, how):
    _personal(monkeypatch)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    vid = uuid.UUID(str(own.id))
    if how == "ended":
        _temp_credential(people.w, people.mia, vault_id=vid, mode="all", hours=-1)
    elif how == "revoked":
        _temp_credential(people.w, people.mia, vault_id=vid, mode="all", active=False)
    else:
        _temp_credential(people.w, people.mia, vault_id=people.vault)
    got = _main(people.w, people.mia)
    assert got["available"] is True and got["vault_id"] == str(vid), got


def test_several_vaults_past_the_count_leave_no_main_vault(people, monkeypatch):
    _personal(monkeypatch)
    _own(people.w, people.mia, vault_limit=2)
    _create_sized(people.w, people.mia, 0.1, "One")
    _create_sized(people.w, people.mia, 0.1, "Two")
    got = _main(people.w, people.mia)
    assert got["available"] is False and got["reason"] == default_vault.VAULT_LIMIT, got
    _own(people.w, people.mia, vault_limit=3)
    assert _main(people.w, people.mia)["available"] is True
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 3


def test_an_upload_links_vault_is_never_taken(people, monkeypatch):
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _create_link(people.w, people.mia, tag)
    link_vault = _rows(people.w, "receivers")[0]["vault_id"]
    main = _main(people.w, people.mia)
    assert main["available"] is True and main["vault_id"] != str(link_vault)


def test_on_the_standard_profile_ones_own_vault_is_left_alone_and_a_main_vault_made_beside_it(people):
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    main = _main(people.w, people.mia)
    assert main["available"] is True and main["vault_id"] != str(own.id)
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 2


def test_the_sender_is_told_in_words_every_reason_a_recipient_has_no_main_vault():
    """Every reason the server gives for a file not delivered for want of a main vault has its words in the web app
    (static/js/chat.js REASONS); a code without them showed the general "could not be delivered"."""
    text = (ROOT / "static" / "js" / "chat.js").read_text(encoding="utf-8")
    block = re.search(r"const REASONS = \{(.*?)\n    \};", text, re.S).group(1)
    keys = set(re.findall(r"^\s+(\w+):", block, re.M))
    for reason in default_vault.REASONS:
        assert reason in keys, reason
