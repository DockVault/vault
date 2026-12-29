"""Where each person's limit is enforced, offline on a real database (app/core/account_limits.py).

The vault count, at every create of a vault the person will own: POST /vaults and an upload link's drop vault (POST
/receivers), first as an early answer and again in the insert's transaction under the owner's turn. The file size
and the storage limit, the vault OWNER's whoever sends the bytes (the owner, a member with write access, an upload
link's sender, SFTP and the desktop app's sync, which is SFTP): asked early where a route can (the multipart stream,
a resumable upload's start and its finish, an upload link's start, an SFTP open and its persist, a copy, a move, a
folder copy), and asked again under the owner's turn as each file's row is written (VaultService._claim_room), the
one place every one of them reaches. Lowering a limit below what the person uses keeps everything, readable, and
refuses only what is new, with a sentence that says which limit and how much is used.

Each test runs the real code against a throwaway SQLite database with every table (tests/test_host_accounts.py's
world): the real vault service stores and reads real encrypted files; a route is called with its door's decorators
taken off. The multipart route, the finish of a resumable upload and an upload link's finish are driven to their
shared chokepoints rather than end to end (their transfer slots and streaming bodies are other tests' subject): the
order of their calls is pinned from the source. tests/test_account_limits_pg.py runs two creates at once on
PostgreSQL.
"""
import ast
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, _vault, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import account_limits as al  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
API = ROOT / "app" / "api" / "api_server.py"
SFTP = ROOT / "app" / "sftp" / "sftp_server.py"
KIB, MIB, GIB = 1024, 1024 ** 2, 1024 ** 3


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


def _request():
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.8"), url=SimpleNamespace(path="/"),
                           method="POST")


def _own(w, user_id, **values):
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == user_id).values(**values))


def _settings(w, **values):
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.key == "global"))
        c.execute(t.insert().values(key="global", value=values))


def _count_stored(w, on=True):
    """Turn on (or off) the switch that makes the storage limit bound what the owner's vaults store
    (storage_counts_stored_bytes); off by default, and then nothing counts stored bytes, as before."""
    _settings(w, storage_counts_stored_bytes=on)


def _member(w, vault_id, user_id, write=True):
    t = w.md.tables["vault_members"]
    with w.engine.begin() as c:
        c.execute(t.insert().values(vault_id=vault_id, user_id=user_id, read_permission=True, write_permission=write,
                                    delete_permission=False, manage_permission=False))


def _sized(w, vault_id, *, limit=None, stored=None):
    t = w.md.tables["vaults"]
    values = {}
    if limit is not None:
        values["size_limit"] = limit
    if stored is not None:
        values["total_size_bytes"] = stored
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == vault_id).values(**values))


def _store(w, vault_id, user_id, size, name=None):
    """A file of ``size`` bytes stored into the vault by ``user_id`` through the real streaming upload and finish."""
    with w.factory() as db:
        user = db.get(m.User, user_id)
        svc = vs.VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(vault_id, name or f"f-{uuid.uuid4().hex[:6]}.bin", user,
                                              folder_id=None, mime_type="application/octet-stream")
        with ctx:
            ctx.write_chunk(b"x" * size)
        new = svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum())
        return new.id


def _refused(w, vault_id, user_id, size):
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _store(w, vault_id, user_id, size)
    return refused.value


def _blobs(w):
    return sorted(p.name for p in w.storage.rglob("*") if p.is_file())


def _read(w, file_id, user_id):
    with w.factory() as db:
        user = db.get(m.User, user_id)
        svc = vs.VaultService(db, PermissionService(db))
        reader = svc.open_download_stream(file_id, user, allow_share=False)
        try:
            return b"".join(reader.chunks())
        finally:
            reader.close()


def _function(tree, name, kind=(ast.FunctionDef, ast.AsyncFunctionDef)):
    found = [n for n in ast.walk(tree) if isinstance(n, kind) and n.name == name]
    assert len(found) == 1, f"{name} found {len(found)} times"
    return found[0]


def _lines(node, text):
    return sorted(n.lineno for n in ast.walk(node) if isinstance(n, ast.Call) and text in ast.unparse(n))


@pytest.fixture
def people(world, monkeypatch):
    """ada (an administrator), owen (a vault owner), mia (a member of owen's vault, with write access) and owen's
    vault of 1 GiB."""
    import sqlalchemy as sa
    from app.core import endpoint_permissions

    @sa.event.listens_for(world.engine, "connect")
    def _greatest(connection, _record):
        # PostgreSQL's GREATEST, which a file's delete sends (VaultService._adjust_vault_totals); SQLite has none.
        connection.create_function("greatest", -1, lambda *values: max(values))
    world.engine.dispose()
    monkeypatch.setattr(settings, "max_file_size_mb", 100)
    ada = _person(world, "ada", role=m.RoleEnum.ADMIN)
    owen, mia = _person(world, "owen"), _person(world, "mia")
    with world.factory() as db:
        for uid in (ada, owen, mia):
            u = db.get(m.User, uid)
            endpoint_permissions.grant_default_permissions_for_role(str(u.id), u.role, db)
    vault = _vault(world, owen, "Owen's")
    _sized(world, vault, limit=GIB)
    _insert(world, "vault_storage_grants", vault_id=vault, user_id=owen, granted_bytes=GIB)
    _member(world, vault, mia)
    return SimpleNamespace(w=world, ada=ada, owen=owen, mia=mia, vault=vault)


# --------------------------------------------------------------------------- the vault count

def _create(w, user_id, name="A vault"):
    with w.factory() as db:
        user = db.get(m.User, user_id)
        return run_coroutine(_raw(api.create_vault)(vault_create=api.VaultCreate(name=name, size_limit_gb=0.001),
                                                    request=_request(), current_user=user, db=db))


def _creates(w, user_id, n):
    return [_create(w, user_id, f"V{i}") for i in range(n)]


def _refused_create(w, user_id):
    with pytest.raises(api.HTTPException) as refused:
        _create(w, user_id, "One too many")
    assert refused.value.status_code == 409
    return refused.value.detail


def _personal(monkeypatch):
    from app.core import deployment_profile as P
    monkeypatch.setattr(settings, "deployment_profile", P.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")


def _create_sized(w, user_id, size_gb, name="Mine"):
    """POST /vaults with ``size_gb`` (None: no size named, as the API and a blank dialog send), the real route."""
    with w.factory() as db:
        user = db.get(m.User, user_id)
        return run_coroutine(_raw(api.create_vault)(vault_create=api.VaultCreate(name=name, size_limit_gb=size_gb),
                                                    request=_request(), current_user=user, db=db))


@pytest.mark.parametrize("size_gb", [None, 1])
def test_under_the_personal_profile_ones_vault_takes_the_whole_1_gib_and_a_second_is_refused_by_the_count(
        people, monkeypatch, size_gb):
    """One vault and 1 GB in total: a vault made without a size takes exactly 1 GiB, the person's whole budget (no
    smaller default share that would strand the rest), as one named 1 GB does; a second is refused by the count,
    before any size. What was saved before (50 GB, 50 vaults) is not what holds."""
    _personal(monkeypatch)
    _settings(people.w, default_user_quota=50, max_vaults_per_user=50)
    made = _create_sized(people.w, people.mia, size_gb)
    with people.w.factory() as db:
        assert db.get(m.Vault, uuid.UUID(str(made.id))).size_limit == GIB == 1_073_741_824
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, None, "A second")
    assert refused.value.status_code == 409
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 1


def test_under_the_personal_profile_a_vault_named_larger_than_1_gb_is_refused(people, monkeypatch):
    _personal(monkeypatch)
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, 1.5)
    assert refused.value.status_code in (400, 413) and not _rows(people.w, "vaults", owner_id=people.mia)


def test_a_budget_under_the_floor_refuses_a_vault_made_without_a_size_rather_than_make_a_tiny_one(people,
                                                                                                    monkeypatch):
    """Under the profile's 1 GB it is reached once an upload link's drop vault holds some of it (a drop vault is not
    counted as the one vault there), and held so a later change of the floor cannot slip in: with 0.5 GiB left, a
    vault made without a size is refused (the default does not fit), not made silently at 0.5 GiB; one named 0.5 GB
    is made."""
    _personal(monkeypatch)
    _own(people.w, people.mia, storage_quota_bytes=GIB // 2)
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, None)
    assert refused.value.status_code in (400, 413) and not _rows(people.w, "vaults", owner_id=people.mia)
    made = _create_sized(people.w, people.mia, 0.5)
    with people.w.factory() as db:
        assert db.get(m.Vault, uuid.UUID(str(made.id))).size_limit == GIB // 2


def test_the_deployments_vault_count_holds_with_the_words_it_always_had(people):
    _settings(people.w, max_vaults_per_user=2)
    _creates(people.w, people.mia, 2)
    assert _refused_create(people.w, people.mia) == (
        "You have reached the maximum of 2 vault(s) per account. Delete a vault or ask an administrator to raise the "
        "limit.")
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 2


def test_a_persons_own_vault_count_holds_above_or_below_the_deployments(people):
    _settings(people.w, max_vaults_per_user=2)
    _own(people.w, people.mia, vault_limit=1)
    _create(people.w, people.mia)
    assert _refused_create(people.w, people.mia) == ("You have reached your limit of 1 vault(s): you own 1. Delete a "
                                                     "vault to make another.")
    _own(people.w, people.mia, vault_limit=3)                     # above the deployment's 2
    _creates(people.w, people.mia, 2)
    assert "your limit of 3 vault(s): you own 3" in _refused_create(people.w, people.mia)
    _own(people.w, people.mia, vault_limit=-1)                    # no limit
    _creates(people.w, people.mia, 2)
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 5


def test_an_administrator_keeps_the_exemption_from_the_vault_count(people):
    _settings(people.w, max_vaults_per_user=1)
    _own(people.w, people.ada, vault_limit=1)
    _creates(people.w, people.ada, 3)
    assert len(_rows(people.w, "vaults", owner_id=people.ada)) == 3


def test_the_count_is_asked_again_in_the_inserts_transaction(people, monkeypatch):
    """The early answer let through (two creates at once both pass it): the count asked under the owner's turn, just
    before the vault is added, refuses it, and no vault is made. tests/test_account_limits_pg.py runs the two at once
    on PostgreSQL."""
    _own(people.w, people.mia, vault_limit=1)
    _create(people.w, people.mia)
    monkeypatch.setattr(api, "_enforce_vault_count", lambda db, owner: None)
    assert _refused_create(people.w, people.mia).startswith("You have reached your limit of 1 vault(s)")
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 1


def test_a_vault_count_lowered_below_use_keeps_every_vault_and_refuses_the_next(people):
    _creates(people.w, people.mia, 3)
    _own(people.w, people.mia, vault_limit=1)
    assert "you own 3" in _refused_create(people.w, people.mia)
    owned = _rows(people.w, "vaults", owner_id=people.mia)
    assert len(owned) == 3 and all(v["is_active"] for v in owned)


def _receiver_tag(w):
    return _insert(w, "receiver_tags", name="Drop", is_active=True, auto_enroll_new_users=True,
                   allowed_user_ids=[], allowed_department_ids=[], blocked_user_ids=[], min_token_len=10,
                   require_secret="none", min_pin_len=4, password_min_len=8, password_require_alnum=False,
                   kind_floor="standard", max_total_bytes_cap=MIB, max_file_bytes_cap=MIB)


def _create_link(w, user_id, tag):
    with w.factory() as db:
        user = db.get(m.User, user_id)
        return run_coroutine(_raw(api.create_receiver)(
            payload=api.ReceiverCreate(tag_id=tag, max_total_bytes=MIB), request=_request(), current_user=user,
            db=db))


def test_an_upload_links_drop_vault_counts_and_is_refused_at_the_vault_count(people, monkeypatch):
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    tag = _receiver_tag(people.w)
    _own(people.w, people.mia, vault_limit=2)
    _create(people.w, people.mia)
    made = _create_link(people.w, people.mia, tag)
    assert made["token"]
    with pytest.raises(api.HTTPException) as refused:
        _create_link(people.w, people.mia, tag)
    assert refused.value.status_code == 409 and "your limit of 2 vault(s): you own 2" in refused.value.detail
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 2 and len(_rows(people.w, "receivers")) == 1
    with pytest.raises(api.HTTPException) as refused:
        _create(people.w, people.mia)
    assert refused.value.status_code == 409, "an ordinary vault is refused too"


def _personal_links(w, monkeypatch, user_id):
    """The personal profile with upload links on, and ``user_id`` given public links (off there unless given)."""
    _personal(monkeypatch)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(w, public_receivers_enabled=True)
    _own(w, user_id, public_links_entitled=True)
    return _receiver_tag(w)


def test_under_the_personal_profile_an_upload_links_drop_vault_does_not_count_toward_the_vault_count(people,
                                                                                                    monkeypatch):
    """One vault, of half the 1 GB: upload links are made beside it, each with its drop vault, and a second ordinary
    vault is still refused by the count (409). What the person uses counts the one vault, and what the links
    received; their vaults set nothing aside (account_limits.unreserved)."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _create_sized(people.w, people.mia, 0.5)
    for _ in range(2):
        assert _create_link(people.w, people.mia, tag)["token"]
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 3 and len(_rows(people.w, "receivers")) == 2
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, 0.1, "A second")
    assert refused.value.status_code == 409 and "1 vault(s)" in refused.value.detail, refused.value.detail
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 3
    received = _rows(people.w, "receivers")[0]["vault_id"]
    with people.w.engine.begin() as c:
        c.execute(people.w.md.tables["vaults"].update().where(people.w.md.tables["vaults"].c.id == received)
                  .values(total_size_bytes=123 * KIB))
    with people.w.factory() as db:
        use = al.use(db, db.get(m.User, people.mia))
    assert (use["vaults"], use["storage_bytes"], use["stored_bytes"]) == (1, GIB // 2, 123 * KIB), use


def test_under_the_personal_profile_a_link_made_first_leaves_the_one_vault_to_make(people, monkeypatch):
    """An upload link first: the person's one vault is still theirs to make, and a second is refused by the
    count."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    assert _create_link(people.w, people.mia, tag)["token"]
    made = _create_sized(people.w, people.mia, 0.5)
    with people.w.factory() as db:
        assert db.get(m.Vault, uuid.UUID(str(made.id))).size_limit == GIB // 2
    with pytest.raises(api.HTTPException) as refused:
        _create_sized(people.w, people.mia, 0.1, "A second")
    assert refused.value.status_code == 409
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 2


def test_under_the_personal_profile_a_vault_that_took_the_whole_1_gib_still_leaves_room_for_a_link(people,
                                                                                                  monkeypatch):
    """A link's vault sets nothing aside from the person's storage (account_limits.unreserved): after a vault made
    without a size, which takes the whole 1 GiB, a link is still made. What it receives counts as it arrives."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _create_sized(people.w, people.mia, None)
    assert _create_link(people.w, people.mia, tag)["token"]
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 2 and len(_rows(people.w, "receivers")) == 1


# The count's sentence under the personal profile (one vault, the deployment's default), for a link as for a vault.
ONE_VAULT_REACHED = ("You have reached the maximum of 1 vault(s) per account. Delete a vault or ask whoever runs this "
                     "vault to raise the limit.")


def _revoke(w, user_id, receiver_id):
    """POST /receivers/{id}/revoke, the real route: the link stops; its vault stays while it holds anything (under the
    personal profile an ended link's vault that holds nothing goes with the link: app/core/emptied_link_vaults.py)."""
    with w.factory() as db:
        user = db.get(m.User, user_id)
        return run_coroutine(_raw(api.revoke_receiver)(receiver_id=uuid.UUID(str(receiver_id)), request=_request(),
                                                       current_user=user, db=db))


def _end_link(w, user_id, made, how):
    """End the link ``made`` (its create's answer): ``revoked`` through its route, ``expired`` or ``used up`` in its
    row, as time and its senders would; or ``paused``, which leaves it live."""
    from datetime import datetime, timedelta
    if how == "revoked":
        _revoke(w, user_id, made["id"])
        return
    values = {"expired": {"expires_at": datetime.utcnow() - timedelta(minutes=1)},
              "used up": {"max_uploads": 1, "upload_count": 1}, "paused": {"paused": True}}[how]
    with w.factory() as db:
        row = db.get(m.Receiver, uuid.UUID(str(made["id"])))
        for key, value in values.items():
            setattr(row, key, value)
        db.commit()


def _refused_link(w, user_id, tag):
    with pytest.raises(api.HTTPException) as refused:
        _create_link(w, user_id, tag)
    return refused.value.status_code, refused.value.detail


def _counted(w, user_id):
    """The vaults ``user_id`` owns as the vault count counts them (what the host command's limits answers)."""
    with w.factory() as db:
        return al.use(db, db.get(m.User, user_id))["vaults"]


def _holding(w, user_id, made):
    """A file stored into the vault of the link ``made`` (its create's answer), so that its vault stays once the link
    ends; returns the vault's id."""
    with w.factory() as db:
        vault_id = db.get(m.Receiver, uuid.UUID(str(made["id"]))).vault_id
    _store(w, vault_id, user_id, KIB)
    return vault_id


@pytest.mark.parametrize("how", ["revoked", "expired", "used up"])
def test_under_the_personal_profile_an_ended_links_vault_is_not_counted_and_the_next_link_is_made(people,
                                                                                                 monkeypatch, how):
    """With her one vault, mia makes an upload link, which receives a file. The link ends (revoked, expired or used
    up), and its vault stays with what it received, not counted, as while the link was live: she owns one vault
    counted, her next link is made, and a second ordinary vault is refused with the count's sentence alone, which asks
    her to delete a vault the Vaults page lists."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _create_sized(people.w, people.mia, 0.5)
    made = _create_link(people.w, people.mia, tag)
    kept = _holding(people.w, people.mia, made)
    assert _counted(people.w, people.mia) == 1
    _end_link(people.w, people.mia, made, how)
    assert _counted(people.w, people.mia) == 1 and _rows(people.w, "vaults", id=kept)
    assert _create_link(people.w, people.mia, tag)["token"]
    with pytest.raises(api.HTTPException) as second:
        _create_sized(people.w, people.mia, 0.1, "A second")
    assert (second.value.status_code, second.value.detail) == (409, ONE_VAULT_REACHED)
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 3 and len(_rows(people.w, "receivers")) == 2


def test_under_the_personal_profile_a_paused_links_vault_is_still_not_counted(people, monkeypatch):
    """A paused link is live (it keeps its vault and its size, as the cap on active links counts it): its vault does
    not count, the next link is made, and a second ordinary vault is still refused, with the count's sentence."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _create_sized(people.w, people.mia, 0.5)
    _end_link(people.w, people.mia, _create_link(people.w, people.mia, tag), "paused")
    assert _counted(people.w, people.mia) == 1
    assert _create_link(people.w, people.mia, tag)["token"]
    with pytest.raises(api.HTTPException) as second:
        _create_sized(people.w, people.mia, 0.1, "A second")
    assert (second.value.status_code, second.value.detail) == (409, ONE_VAULT_REACHED)
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 3


@pytest.mark.parametrize("vaults_first", [1, 0])
def test_under_the_personal_profile_making_and_revoking_links_leaves_no_vault_of_them(people, monkeypatch,
                                                                                     vaults_first):
    """Make a link, revoke it, make another: each revoked link's vault held nothing, so it went with the link as the
    link was revoked (app/core/emptied_link_vaults.py). Three rounds leave no vault or link of them, the count counts
    her own vaults only (one, or none), and a fourth link is made."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    if vaults_first:
        _create_sized(people.w, people.mia, 0.5)
    for _ in range(3):
        assert _revoke(people.w, people.mia, _create_link(people.w, people.mia, tag)["id"])["vault_deleted"] is True
    with people.w.factory() as db:
        assert api._receiver_active_count(db, people.mia) == 0
    assert _counted(people.w, people.mia) == vaults_first
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == vaults_first and _rows(people.w, "receivers") == []
    assert _create_link(people.w, people.mia, tag)["token"]


def test_under_the_personal_profile_a_links_count_is_asked_again_in_the_owners_turn(people, monkeypatch):
    """The early answer let through (two creates at once both pass it): the count asked again under the owner's turn,
    just before the drop vault is added, refuses a person past their vault count (409), here one whose own count was
    lowered below the two vaults she owns, and no vault or link is made. tests/test_account_limits_pg.py runs two
    creates of ordinary vaults at once on PostgreSQL under the standard profile; no PostgreSQL run covers a link's
    create under the personal profile."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _own(people.w, people.mia, vault_limit=2)
    _create_sized(people.w, people.mia, 0.4)
    _create_sized(people.w, people.mia, 0.4, "Another")
    _own(people.w, people.mia, vault_limit=1)
    monkeypatch.setattr(api, "_enforce_vault_count", lambda *a, **k: None)
    assert _refused_link(people.w, people.mia, tag) == (
        409, "You have reached your limit of 1 vault(s): you own 2. Delete a vault to make another.")
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 2 and _rows(people.w, "receivers") == []


def _vaults_listed(w, user_id):
    """GET /vaults as mia's page reads it: each vault's id and is_receiver (the web app's Vaults page leaves out a
    vault marked is_receiver; Upload links opens it)."""
    import json
    with w.factory() as db:
        listed = run_coroutine(_raw(api.list_vaults)(request=_request(), current_user=db.get(m.User, user_id), db=db))
    body = getattr(listed, "body", None)
    items = json.loads(body) if body else listed
    items = items.get("vaults", items) if isinstance(items, dict) else items
    return {str(v["id"]): bool(v.get("is_receiver")) for v in items}


def test_under_the_personal_profile_the_vaults_counted_are_the_ones_the_vaults_page_lists(people, monkeypatch):
    """mia has her one vault, a live upload link and one that has ended with a file in its vault. GET /vaults marks
    both links' vaults is_receiver (the Vaults page leaves them out; Upload links opens them), and the count counts
    exactly her vaults it does not mark: "Delete a vault" in a refusal points at a vault she sees there."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    mine = str(_create_sized(people.w, people.mia, 0.5).id)
    _create_link(people.w, people.mia, tag)
    ended = _create_link(people.w, people.mia, tag)
    _holding(people.w, people.mia, ended)
    _end_link(people.w, people.mia, ended, "expired")
    owned = {str(v["id"]) for v in _rows(people.w, "vaults", owner_id=people.mia)}
    links = {str(r["vault_id"]) for r in _rows(people.w, "receivers")}
    listed = {k: v for k, v in _vaults_listed(people.w, people.mia).items() if k in owned}
    assert listed == {mine: False, **{v: True for v in links}} and len(links) == 2
    assert _counted(people.w, people.mia) == 1


def test_under_the_personal_profile_ones_own_vault_count_counts_no_links_vault_either(people, monkeypatch):
    """With a vault count of her own (1) and her one vault, mia's links are made while one of them is paused and one
    has ended with a file in its vault, and again once the paused one is used up; a second ordinary vault is refused
    with her own count's sentence, which counts her one vault."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _own(people.w, people.mia, vault_limit=1)
    _create_sized(people.w, people.mia, 0.5)
    paused = _create_link(people.w, people.mia, tag)
    _end_link(people.w, people.mia, paused, "paused")
    ended = _create_link(people.w, people.mia, tag)
    _holding(people.w, people.mia, ended)
    _end_link(people.w, people.mia, ended, "revoked")
    assert _create_link(people.w, people.mia, tag)["token"]
    _end_link(people.w, people.mia, paused, "used up")
    assert _create_link(people.w, people.mia, tag)["token"]
    own = "You have reached your limit of 1 vault(s): you own 1. Delete a vault to make another."
    with pytest.raises(api.HTTPException) as second:
        _create_sized(people.w, people.mia, 0.1, "A second")
    assert (second.value.status_code, second.value.detail) == (409, own)
    assert _counted(people.w, people.mia) == 1


def test_the_vault_counts_words_are_the_ones_they_always_were(monkeypatch):
    """The two sentences of the count, as they always were, and none for a temporary credential: no clause about the
    vaults of upload links, which the count never counts where the Vaults page leaves them out. Under the personal
    profile the first names whoever runs the vault, who sets the limits there, and no administrator."""
    assert al.vaults_refusal(1, 1, own_value=False) == ONE_VAULT_REACHED.replace("whoever runs this vault",
                                                                                 "an administrator")
    assert al.vaults_refusal(2, 3, own_value=True) == ("You have reached your limit of 2 vault(s): you own 3. Delete a "
                                                       "vault to make another.")
    temporary = SimpleNamespace(id=uuid.uuid4(), _is_temp_session=True)
    assert al.vaults_refusal(1, 2, own_value=False, actor=temporary) == al.NO_MORE_VAULTS_HERE
    _personal(monkeypatch)
    assert al.vaults_refusal(1, 1, own_value=False) == ONE_VAULT_REACHED


@pytest.mark.parametrize("personal", [True, False])
def test_the_receiver_policy_says_whether_a_links_vault_counts(people, monkeypatch, personal):
    """GET /receiver-policy says drop_vaults_counted, the server's rule: false under the personal profile (no link's
    vault counts there, live or ended), true on the standard one, with link types to make and with none (an account
    that does not include public links)."""
    if personal:
        _personal_links(people.w, monkeypatch, people.mia)
    else:
        _settings(people.w, public_receivers_enabled=True)
        _receiver_tag(people.w)

    def asked():
        with people.w.factory() as db:
            return run_coroutine(_raw(api.get_receiver_policy)(current_user=db.get(m.User, people.mia), db=db))
    got = asked()
    assert got["tags"] and got["reason"] is None and got["drop_vaults_counted"] is (not personal), got
    _own(people.w, people.mia, public_links_entitled=False)
    got = asked()
    assert got["tags"] == [] and got["reason"] == al.PUBLIC_LINKS_REASON, got
    assert got["drop_vaults_counted"] is (not personal), got


def test_under_the_personal_profile_live_links_take_no_storage_until_they_receive(people, monkeypatch):
    """The storage bounds what links' vaults store, not their size: beside a vault of the 1 GiB less 1 MiB, two links
    of 1 MiB are made, and the vault's own size stays what the person allocated."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _create_sized(people.w, people.mia, (GIB - MIB) / GIB, "Nearly all of it")
    for _ in range(2):
        assert _create_link(people.w, people.mia, tag)["token"]
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 3 and len(_rows(people.w, "receivers")) == 2
    with people.w.factory() as db:
        assert al.use(db, db.get(m.User, people.mia))["storage_bytes"] == GIB - MIB


def test_the_readme_and_the_env_example_say_no_links_vault_counts_and_an_emptied_ended_one_goes():
    """What the README's --vaults and .env.example's DEPLOYMENT_PROFILE say of an upload link's vault under the
    personal profile: beside the vaults counted, live or ended (--vaults takes any number), and deleted with the link
    once the link has ended and nothing is left in it. --vaults 0 stops links only for a person who owns a vault
    counted: taking public links away stops them all."""
    def words(text):
        return " ".join(line.lstrip("# ").strip() for line in text.splitlines())
    readme = words((ROOT / "README.md").read_text(encoding="utf-8"))
    example = words((ROOT / ".env.example").read_text(encoding="utf-8"))
    assert ("under `DEPLOYMENT_PROFILE=personal` their main vault, where files sent to them in a chat land, is one "
            "of them") in readme
    assert ("there the vault of an upload link is not counted among them, live or ended, so it exists beside the "
            "vaults counted") in readme
    assert ("once the link is revoked, expires or is used up and nothing is left in its vault, the vault is deleted "
            "with the link") in readme
    assert ("there `--vaults 0` stops ordinary vaults, and upload links for a person who owns any vault counted, "
            "their main vault among them: to stop every link, take public links away with "
            "`set-entitlements`)") in readme
    assert ("the vault of an upload link not counted as one of their vaults, live or ended, so it exists beside their "
            "one vault (nothing is set aside from the 1 GB for it or for their main vault: the files they receive "
            "count toward it), and deleted with the link once the link is revoked, expires or is used up and nothing "
            "is left in it") in example
    for said in (readme, example):
        assert "counts again once the link" not in said and "counted again once the link" not in said
    assert "every one but the drop vaults of their upload links" in " ".join(al.owned_vaults.__doc__.split())


@pytest.mark.parametrize("how", [None, "revoked", "expired"])
def test_under_the_default_profile_a_links_vault_counts_live_or_ended(people, monkeypatch, how):
    """The default profile is unchanged: an upload link's vault counts as any vault its owner owns, whether its link
    is live or ended, and a link is refused at the vault count, not only past it."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    tag = _receiver_tag(people.w)
    _own(people.w, people.mia, vault_limit=2)
    _create(people.w, people.mia)
    made = _create_link(people.w, people.mia, tag)
    if how:
        _end_link(people.w, people.mia, made, how)
    assert _counted(people.w, people.mia) == 2
    assert _refused_link(people.w, people.mia, tag) == (
        409, "You have reached your limit of 2 vault(s): you own 2. Delete a vault to make another.")
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 2 and len(_rows(people.w, "receivers")) == 1


def test_both_creates_pass_the_recheck_into_the_service():
    tree = ast.parse(API.read_text(encoding="utf-8"))
    for route in ("create_vault", "create_receiver"):
        node = _function(tree, route)
        # Called by the route, or handed to the thread that hashes the new vault's password.
        (call,) = [n for n in ast.walk(node) if isinstance(n, ast.Call) and any(
            ast.unparse(named).endswith("vault_service.create_vault") for named in (n.func, *n.args))]
        # A vault's create passes its type too: a zero-knowledge one is asked the creator's extra again in the turn.
        # An upload link's drop vault says whether it counts (under the personal profile not, live or ended, and the
        # link is refused only to a person past the count, early and in the turn).
        # Under the personal profile a link's vault sets nothing aside (reserves False), and its row is written with
        # the vault; the owner's live links are counted again in the turn against the cap on them (link_cap).
        size = ("requested_size, vault_type" if route == "create_vault" else
                "int(total_bytes), counted=counted, reserves=reserves, with_vault=_link_row, link_cap=cap")
        assert f"**_create_in_turn(db, current_user, {size})" in ast.unparse(call), route
        asked = "_enforce_vault_count(db, current_user" + (")" if route == "create_vault" else ", past=not counted)")
        early = _lines(node, asked)
        assert early and early[0] < call.lineno, route
        # The grant is written in the insert's transaction (with_vault), never after the service committed.
        assert not [n for n in ast.walk(node) if isinstance(n, ast.Call) and ast.unparse(n.func) == "_write_vault_grant"
                    and n.lineno > call.lineno], route
    source = (ROOT / "app" / "services" / "vault_service.py").read_text(encoding="utf-8")
    service = _function(ast.parse(source), "create_vault")
    rechecked, added = _lines(service, "recheck()"), _lines(service, "self.db.add(vault)")
    granted, committed = _lines(service, "with_vault(vault)"), _lines(service, "self.db.commit()")
    assert rechecked and added and granted and rechecked[0] < added[0] < granted[0] < committed[0]


@pytest.mark.parametrize("route", ["vault", "link", "personal link"])
def test_every_create_takes_the_owners_turn_asks_the_budget_under_it_and_writes_the_grant_before_its_commit(
        people, monkeypatch, route):
    """With no vault count for mia (her own: none), a create still takes her turn, asks the allocation budget again
    under it, and its commit carries the vault's grant: a second create meanwhile waits for the turn and then counts
    the first's grant (tests/test_account_limits_pg.py runs the two at once). So does an upload link's under the
    personal profile, where its drop vault is not counted, live or ended: there the count is asked early and
    again under the turn, and lets mia, at her one vault and not past it, make the link; no budget is asked, as the
    link's vault sets nothing aside there (account_limits.unreserved), and its grant is not counted as allocated."""
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    if route == "personal link":
        tag = _personal_links(people.w, monkeypatch, people.mia)
        _create_sized(people.w, people.mia, 0.5)                   # her one vault: at the count, not past it
    else:
        _own(people.w, people.mia, vault_limit=-1)
    if route == "link":
        monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
        _settings(people.w, public_receivers_enabled=True)
        tag = _receiver_tag(people.w)
    events = []
    monkeypatch.setattr(al, "take_vault_turn", lambda db, owner_id: events.append(("turn", owner_id)))
    counted = al.owned_vaults
    monkeypatch.setattr(al, "owned_vaults", lambda db, owner_id: events.append(("count", owner_id))
                        or counted(db, owner_id))
    real = api._enforce_vault_size

    def budget(db, owner, size, *a, **k):
        events.append(("budget", size))
        return real(db, owner, size, *a, **k)
    monkeypatch.setattr(api, "_enforce_vault_size", budget)

    def committing(session):
        if events and events[-1][0] != "commit":
            events.append(("commit", session.query(m.VaultStorageGrant).filter(
                m.VaultStorageGrant.user_id == people.mia).count()))
    event.listen(Session, "before_commit", committing)
    try:
        if route == "vault":
            _create(people.w, people.mia)
        else:
            _create_link(people.w, people.mia, tag)
    finally:
        event.remove(Session, "before_commit", committing)
    size = int(0.001 * GIB) if route == "vault" else MIB
    if route == "personal link":
        assert events[:4] == [("count", people.mia), ("turn", people.mia), ("count", people.mia),
                              ("commit", 2)], events
        assert len(_rows(people.w, "receivers")) == 1
        return
    assert events[:4] == [("budget", size), ("turn", people.mia), ("budget", size), ("commit", 1)], events


def test_the_budget_is_asked_again_in_the_owners_turn_and_a_second_create_past_it_makes_nothing(people,
                                                                                               monkeypatch):
    """The early answer let a second vault through (two creates at once both pass it, each seeing the other's grant
    not yet written): the budget asked under the owner's turn refuses it, and no vault or grant is made."""
    _own(people.w, people.mia, storage_quota_bytes=2 * GIB, vault_limit=-1)
    with people.w.factory() as db:
        run_coroutine(_raw(api.create_vault)(vault_create=api.VaultCreate(name="All of it"), request=_request(),
                                             current_user=db.get(m.User, people.mia), db=db))
    (grant,) = _rows(people.w, "vault_storage_grants", user_id=people.mia)
    assert grant["granted_bytes"] == 2 * GIB, "a size-less create takes what is left, up to the default"
    real, calls = api._enforce_vault_size, []

    def early_lets_it_through(db, owner, size, *a, **k):
        calls.append(size)
        if len(calls) > 1:                                   # the one under the turn
            return real(db, owner, size, *a, **k)
    monkeypatch.setattr(api, "_enforce_vault_size", early_lets_it_through)
    with pytest.raises(api.HTTPException) as refused:              # 2 GB, as a size-less one saw it before the first
        with people.w.factory() as db:
            run_coroutine(_raw(api.create_vault)(vault_create=api.VaultCreate(name="Again", size_limit_gb=2),
                                                 request=_request(), current_user=db.get(m.User, people.mia), db=db))
    assert calls == [2 * GIB, 2 * GIB], "asked early, then again in the turn"
    assert refused.value.status_code == 400 and "exceeds the maximum size available" in refused.value.detail
    assert len(_rows(people.w, "vaults", owner_id=people.mia)) == 1
    assert len(_rows(people.w, "vault_storage_grants", user_id=people.mia)) == 1


def test_with_every_setting_locked_the_defaults_saved_still_hold_and_an_administrator_changes_them(people,
                                                                                                   monkeypatch):
    """SETTINGS_LOCKED_KEYS=* does not cover the defaults each person gets: the values saved (1 MB a file, 5 vaults,
    10 GB) hold where they are enforced, and an administrator's save changes them."""
    monkeypatch.setattr(settings, "settings_locked_keys", "*")
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, max_file_size=1, max_vaults_per_user=5, default_user_quota=10)
    _store(people.w, people.vault, people.owen, MIB)
    assert _refused(people.w, people.vault, people.owen, MIB + 1).kind == "file_size"
    _creates(people.w, people.mia, 5)
    assert "maximum of 5 vault(s) per account" in _refused_create(people.w, people.mia)
    with people.w.factory() as db:
        with pytest.raises(api.HTTPException) as refused:           # owen gave 1 GiB of his 10 GB already
            run_coroutine(_raw(api.create_vault)(vault_create=api.VaultCreate(name="Big", size_limit_gb=9.5),
                                                 request=_request(), current_user=db.get(m.User, people.owen),
                                                 db=db))
        assert refused.value.status_code == 400
    with people.w.factory() as db:
        run_coroutine(api.update_settings(payload={"max_vaults_per_user": 6, "max_file_size": 2}, request=_request(),
                                          current_user=db.get(m.User, people.ada), db=db))
    _create(people.w, people.mia, "The sixth")
    _store(people.w, people.vault, people.owen, 2 * MIB)


# --------------------------------------------------------------------------- the file size, as each file is written

def test_the_owners_file_size_holds_under_at_and_over(people):
    _own(people.w, people.owen, file_size_limit_bytes=64 * KIB)
    _store(people.w, people.vault, people.owen, 64 * KIB - 1)
    _store(people.w, people.vault, people.owen, 64 * KIB)
    before = _blobs(people.w)
    refused = _refused(people.w, people.vault, people.owen, 64 * KIB + 1)
    assert (refused.kind, refused.cap, refused.used) == ("file_size", 64 * KIB, 64 * KIB + 1)
    assert str(refused) == "This file (64 KB) is larger than your limit of 64 KB per file."
    assert _blobs(people.w) == before, "the refused file is removed"
    assert len(_rows(people.w, "files", vault_id=people.vault)) == 2


def test_the_owners_file_size_applies_to_a_members_bytes_and_the_members_own_does_not(people):
    _own(people.w, people.owen, file_size_limit_bytes=8 * KIB)
    _own(people.w, people.mia, file_size_limit_bytes=90 * MIB)
    refused = _refused(people.w, people.vault, people.mia, 9 * KIB)
    # A member is told no number of the owner's.
    assert (refused.kind, refused.cap, str(refused)) == ("file_size", 8 * KIB, al.FILE_TOO_LARGE_FOR_VAULT)
    assert al.FILE_TOO_LARGE_FOR_VAULT == "This file is larger than this vault takes."
    _own(people.w, people.owen, file_size_limit_bytes=None)          # the deployment's MAX_FILE_SIZE_MB (100 MB here)
    _own(people.w, people.mia, file_size_limit_bytes=KIB)            # the member's own is not the vault's
    _store(people.w, people.vault, people.mia, 9 * KIB)


def test_the_deployments_file_size_holds_as_each_file_is_written(people):
    _settings(people.w, max_file_size=1)                              # 1 MB, below the 100 MB ceiling
    _store(people.w, people.vault, people.owen, MIB)
    assert _refused(people.w, people.vault, people.owen, MIB + 1).kind == "file_size"


def test_an_administrator_is_held_to_the_file_size(people):
    vault = _vault(people.w, people.ada, "Ada's")
    _sized(people.w, vault, limit=GIB)
    _own(people.w, people.ada, file_size_limit_bytes=4 * KIB)
    assert _refused(people.w, vault, people.ada, 5 * KIB).kind == "file_size"


# --------------------------------------------------------------------------- the stored bytes, as each file is written

def test_a_storage_limit_lowered_below_what_is_allocated_keeps_every_file_readable_and_refuses_new_bytes(people):
    _count_stored(people.w)
    first = _store(people.w, people.vault, people.owen, 6 * KIB)
    _own(people.w, people.owen, storage_quota_bytes=10 * KIB)        # below the 1 GiB the vault was given
    _store(people.w, people.vault, people.owen, 4 * KIB)               # exactly at the limit
    refused = _refused(people.w, people.vault, people.owen, 1)
    assert (refused.kind, refused.used, refused.cap) == ("account", 10 * KIB, 10 * KIB)
    assert str(refused) == ("Your storage limit leaves room for 10 KB in your vaults, and they store 10 KB already, so "
                            "this file (1 B) does not fit. Everything stored stays as it is; delete files to make "
                            "room.")
    assert _read(people.w, first, people.owen) == b"x" * (6 * KIB), "what is stored stays readable"
    # A member's bytes count against the owner's limit, and the member is told nothing of the owner's numbers.
    refused = _refused(people.w, people.vault, people.mia, 1)
    assert str(refused) == ("The owner of this vault has used the storage their limit allows, so nothing more can be "
                            "added to it. Everything stored stays as it is.")


def test_the_storage_others_gave_the_owners_vaults_is_room_too(people):
    _count_stored(people.w)
    _own(people.w, people.owen, storage_quota_bytes=4 * KIB)
    _store(people.w, people.vault, people.owen, 4 * KIB)
    assert _refused(people.w, people.vault, people.owen, KIB).kind == "account"
    _insert(people.w, "vault_storage_grants", vault_id=people.vault, user_id=people.mia, granted_bytes=2 * KIB)
    _store(people.w, people.vault, people.mia, 2 * KIB)
    assert _refused(people.w, people.vault, people.mia, 1).kind == "account"


def test_every_vault_the_owner_owns_counts_and_another_owners_does_not(people):
    _count_stored(people.w)
    other = _vault(people.w, people.owen, "Owen's second")
    _sized(people.w, other, limit=GIB)
    _own(people.w, people.owen, storage_quota_bytes=8 * KIB)
    _store(people.w, other, people.owen, 6 * KIB)
    assert _refused(people.w, people.vault, people.owen, 3 * KIB).kind == "account"
    mias = _vault(people.w, people.mia, "Mia's")
    _sized(people.w, mias, limit=GIB)
    _member(people.w, mias, people.owen)
    _store(people.w, mias, people.owen, 3 * KIB)                     # mia's vault: mia's limit, not owen's


def test_a_deployment_that_sets_nothing_stores_as_before(people):
    # 50 GB by default: within what the vault was given, the vault's size limit is what bounds it, as before.
    _sized(people.w, people.vault, limit=20 * KIB)
    _store(people.w, people.vault, people.owen, 20 * KIB)
    assert _refused(people.w, people.vault, people.owen, 1).kind == "vault"


@pytest.mark.parametrize("saved", [None, False])
def test_with_stored_bytes_not_counted_a_person_over_their_limit_stores_as_before_everywhere(people, monkeypatch,
                                                                                            saved):
    """The switch off (never saved, or saved off): the storage limit bounds what is allocated only, as it always did.
    owen's vaults store 6 KB and his limit is 1 KB, far below it (a lowered default, a demoted administrator): every
    place that would count the stored bytes with the switch on lets more in, and no owner's turn is taken."""
    from app.sftp import sftp_server as sftp
    if saved is not None:
        _count_stored(people.w, on=saved)
    _store(people.w, people.vault, people.owen, 6 * KIB)
    _own(people.w, people.owen, storage_quota_bytes=KIB)
    # The finish, for the owner and for a member (the web upload, a resumable finish, an upload link, SFTP).
    _store(people.w, people.vault, people.owen, 2 * KIB)
    _store(people.w, people.vault, people.mia, 2 * KIB)
    with people.w.factory() as db:
        vault, owen, mia = db.get(m.Vault, people.vault), db.get(m.User, people.owen), db.get(m.User, people.mia)
        # The routes' early answer (the multipart stream, a resumable start and finish, an upload link's start).
        for who in (owen, mia, None):
            api._refuse_over_owner_storage(db, vault, 5 * KIB, who, anonymous_detail="unused")
        # SFTP's persist, early and under the turn; and the turn itself is not taken.
        svc = vs.VaultService(db, PermissionService(db))
        assert sftp._owner_limit_refusal(db, vault, mia, 5 * KIB, svc, persisting=False) is None
        taken = []
        monkeypatch.setattr(al, "take_stored_turn", lambda db, owner_id: taken.append(owner_id))
        svc.take_storage_turn(owner_of=vault)
        assert sftp._owner_limit_refusal(db, vault, mia, 5 * KIB, svc, persisting=True) is None
        assert taken == []
        db.rollback()
    # A copy, a move and a folder copy into owen's vault.
    mias = _vault(people.w, people.mia, "Mia's")
    _sized(people.w, mias, limit=GIB)
    one, two = _store(people.w, mias, people.mia, 3 * KIB), _store(people.w, mias, people.mia, 3 * KIB)
    _copy(people.w, "copy", people.mia, one, people.vault)
    _copy(people.w, "move", people.mia, two, people.vault)
    folder = _insert(people.w, "folders", vault_id=people.vault, name="Top", parent_folder_id=None)
    with people.w.factory() as db:
        user = db.get(m.User, people.owen)
        svc = vs.VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(people.vault, "in.bin", user, folder_id=folder,
                                              mime_type="application/octet-stream")
        with ctx:
            ctx.write_chunk(b"z" * KIB)
        svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum())
    into = _insert(people.w, "folders", vault_id=people.vault, name="Into", parent_folder_id=None)
    with people.w.factory() as db:
        vs.VaultService(db, PermissionService(db)).copy_folder(folder, db.get(m.User, people.owen), people.vault,
                                                               into)
    assert len(_rows(people.w, "files", vault_id=people.vault)) == 7
    # What the vaults store is reported either way, and said not to be counted.
    with people.w.factory() as db:
        answer = al.answer(db, db.get(m.User, people.owen))
    assert answer["stored_bytes_counted"] is False and answer["use"]["stored_bytes"] > answer["limits"]["storage_bytes"]


def test_an_administrator_owners_vaults_are_exempt_from_the_stored_bytes_where_they_sign_in(people, monkeypatch):
    _count_stored(people.w)
    vault = _vault(people.w, people.ada, "Ada's")
    _sized(people.w, vault, limit=GIB)
    _own(people.w, people.ada, storage_quota_bytes=KIB)
    _store(people.w, vault, people.ada, 4 * KIB)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")      # signs in as a person there
    assert _refused(people.w, vault, people.ada, KIB).kind == "account"


def test_a_file_too_large_for_the_storage_and_the_file_size_is_refused_for_the_file_size_first(people):
    _count_stored(people.w)
    _own(people.w, people.owen, storage_quota_bytes=KIB, file_size_limit_bytes=KIB)
    assert _refused(people.w, people.vault, people.owen, 2 * KIB).kind == "file_size"


# --------------------------------------------------------------------------- copy, move and folder copy

def _copy(w, kind, user_id, file_id, dest_vault, folder_id=None):
    with w.factory() as db:
        user = db.get(m.User, user_id)
        svc = vs.VaultService(db, PermissionService(db))
        if kind == "copy":
            return svc.copy_file(file_id, user, dest_vault)
        if kind == "move":
            return svc.move_file(file_id, user, dest_vault)
        return svc.copy_folder(folder_id, user, dest_vault)


@pytest.mark.parametrize("kind", ["copy", "move"])
def test_a_copy_or_a_move_into_the_owners_vault_is_held_to_the_owners_limits(people, kind):
    _count_stored(people.w)
    mias = _vault(people.w, people.mia, "Mia's")
    _sized(people.w, mias, limit=GIB)
    big = _store(people.w, mias, people.mia, 12 * KIB)
    _own(people.w, people.owen, file_size_limit_bytes=8 * KIB)
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _copy(people.w, kind, people.mia, big, people.vault)
    assert refused.value.kind == "file_size" and str(refused.value) == al.FILE_TOO_LARGE_FOR_VAULT
    assert _rows(people.w, "files", vault_id=people.vault) == [] and len(_rows(people.w, "files", vault_id=mias)) == 1
    _own(people.w, people.owen, file_size_limit_bytes=None, storage_quota_bytes=10 * KIB)
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _copy(people.w, kind, people.mia, big, people.vault)
    assert refused.value.kind == "account"
    _own(people.w, people.owen, storage_quota_bytes=None)
    _copy(people.w, kind, people.mia, big, people.vault)
    assert len(_rows(people.w, "files", vault_id=people.vault)) == 1


def test_a_move_between_two_vaults_of_one_owner_counts_its_bytes_once_early_and_at_the_finish(people, monkeypatch):
    """owen's vaults store 6 KB of his 8 KB. Moving that 6 KB file into his other vault leaves them storing 6 KB: it
    fits, early and at the finish. A copy (12 KB) does not, nor a move of 3 KB in from another owner's vault (9 KB)."""
    _count_stored(people.w)
    other = _vault(people.w, people.owen, "Owen's second")
    _sized(people.w, other, limit=GIB)
    six = _store(people.w, other, people.owen, 6 * KIB)
    _own(people.w, people.owen, storage_quota_bytes=8 * KIB)
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _copy(people.w, "copy", people.owen, six, people.vault)
    assert refused.value.kind == "account"
    _copy(people.w, "move", people.owen, six, people.vault)
    (moved,) = [f["id"] for f in _rows(people.w, "files", vault_id=people.vault)]
    assert _rows(people.w, "files", vault_id=other) == []
    mias = _vault(people.w, people.mia, "Mia's")
    _sized(people.w, mias, limit=GIB)
    three = _store(people.w, mias, people.mia, 3 * KIB)
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _copy(people.w, "move", people.mia, three, people.vault)
    assert refused.value.kind == "account", "another owner's bytes arrive without leaving owen's vaults"
    # The finish by itself, the early answer taken away: the move back is credited, a copy is refused.
    monkeypatch.setattr(vs.VaultService, "_refuse_over_the_owners_limits", lambda self, *a, **k: None)
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _copy(people.w, "copy", people.owen, moved, other)
    assert refused.value.kind == "account"
    _copy(people.w, "move", people.owen, moved, other)
    assert len(_rows(people.w, "files", vault_id=other)) == 1 and _rows(people.w, "files", vault_id=people.vault) == []


def test_a_folder_copy_is_measured_against_the_owners_limits_before_its_first_folder(people):
    _count_stored(people.w)
    folder = _insert(people.w, "folders", vault_id=people.vault, name="Top", parent_folder_id=None)
    with people.w.factory() as db:
        user = db.get(m.User, people.owen)
        svc = vs.VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(people.vault, "in.bin", user, folder_id=folder,
                                              mime_type="application/octet-stream")
        with ctx:
            ctx.write_chunk(b"y" * (5 * KIB))
        svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum())
    _own(people.w, people.owen, file_size_limit_bytes=4 * KIB)
    folders_before = len(_rows(people.w, "folders", vault_id=people.vault))
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _copy(people.w, "folder", people.owen, None, people.vault, folder_id=folder)
    assert refused.value.kind == "file_size"
    assert len(_rows(people.w, "folders", vault_id=people.vault)) == folders_before, "no folder was made"
    _own(people.w, people.owen, file_size_limit_bytes=None, storage_quota_bytes=6 * KIB)
    with pytest.raises(vs.StorageLimitExceeded) as refused:
        _copy(people.w, "folder", people.owen, None, people.vault, folder_id=folder)
    assert refused.value.kind == "account" and len(_rows(people.w, "folders", vault_id=people.vault)) == folders_before


# --------------------------------------------------------------------------- the early answers of the routes

def test_the_routes_early_file_size_is_the_owners(people):
    with people.w.factory() as db:
        vault = db.get(m.Vault, people.vault)
        owen, mia = db.get(m.User, people.owen), db.get(m.User, people.mia)
        assert api._owner_file_size(db, vault, 5 * MIB) == (5 * MIB, owen), "no value of the owner's: the deployment's"
        assert api._file_size_detail(6 * MIB, 5 * MIB, owen, owen, "the deployment's words") == "the deployment's words"
        # Anyone else is told no number, in the same words whether or not the owner has a file size of their own.
        assert api._file_size_detail(6 * MIB, 5 * MIB, owen, mia, "the deployment's words") == (
            al.FILE_TOO_LARGE_FOR_VAULT)
    _own(people.w, people.owen, file_size_limit_bytes=40 * MIB)
    with people.w.factory() as db:
        vault = db.get(m.Vault, people.vault)
        owen, mia = db.get(m.User, people.owen), db.get(m.User, people.mia)
        cap, owner = api._owner_file_size(db, vault, 5 * MIB)
        assert cap == 40 * MIB, "above the deployment's, under the ceiling"
        assert api._file_size_detail(41 * MIB, cap, owner, mia, "x") == al.FILE_TOO_LARGE_FOR_VAULT
        assert api._file_size_detail(41 * MIB, cap, owner, None, "x") == al.FILE_TOO_LARGE_FOR_VAULT
        assert api._file_size_detail(41 * MIB, cap, owner, owen, "x") == (
            "This file (41 MB) is larger than your limit of 40 MB per file.")
    _own(people.w, people.owen, file_size_limit_bytes=900 * MIB)
    with people.w.factory() as db:
        assert api._owner_file_size(db, db.get(m.Vault, people.vault), 5 * MIB)[0] == 100 * MIB, (
            "never past MAX_FILE_SIZE_MB")
    # A vault with no owner to read (a stand-in) keeps the deployment's.
    assert api._owner_file_size(None, SimpleNamespace(id=uuid.uuid4()), 7) == (7, None)


def test_the_routes_early_storage_answer_is_the_owners_and_says_nothing_to_a_links_sender(people):
    _count_stored(people.w)
    _store(people.w, people.vault, people.owen, 3 * KIB)
    _own(people.w, people.owen, storage_quota_bytes=4 * KIB)
    with people.w.factory() as db:
        vault, owen, mia = db.get(m.Vault, people.vault), db.get(m.User, people.owen), db.get(m.User, people.mia)
        api._refuse_over_owner_storage(db, vault, KIB, owen)              # at the limit
        for who, said in ((owen, "Your storage limit leaves room for 4.00 KB in your vaults, and they store 3.00 KB"),
                          (mia, "The owner of this vault has used the storage their limit allows")):
            with pytest.raises(api.HTTPException) as refused:
                api._refuse_over_owner_storage(db, vault, KIB + 1, who)
            assert refused.value.status_code == 413 and refused.value.detail.startswith(said)
        with pytest.raises(api.HTTPException) as refused:
            api._refuse_over_owner_storage(db, vault, KIB + 1, None, anonymous_detail="The link is full.")
        assert refused.value.detail == "The link is full."


@pytest.mark.parametrize("saved", [None, False])
def test_with_stored_bytes_not_counted_the_early_storage_answer_sends_no_statement(people, saved):
    """Off, the routes' early storage answer costs nothing: the switch is read from the settings the route loaded
    already (_upload_policy), and nothing else is asked. On, it reads the owner and sums their vaults."""
    from sqlalchemy import event
    if saved is not None:
        _count_stored(people.w, on=saved)
    _own(people.w, people.owen, storage_quota_bytes=KIB)

    def asked(db, vault, owner):
        """The statements the early answer sends, and whether it refused."""
        sent, refused = [], False

        def record(conn, cursor, statement, *a):
            sent.append(statement)
        event.listen(people.w.engine, "before_cursor_execute", record)
        try:
            api._refuse_over_owner_storage(db, vault, 5 * KIB, owner)
        except api.HTTPException:
            refused = True
        finally:
            event.remove(people.w.engine, "before_cursor_execute", record)
        return sent, refused
    with people.w.factory() as db:
        vault, owen = db.get(m.Vault, people.vault), db.get(m.User, people.owen)
        api._upload_policy(db)                                  # what each route reads first
        assert asked(db, vault, owen) == ([], False)
    _count_stored(people.w)
    with people.w.factory() as db:
        vault, owen = db.get(m.Vault, people.vault), db.get(m.User, people.owen)
        api._upload_policy(db)
        sent, refused = asked(db, vault, owen)
        assert sent and refused, "counted: the owner is read and their vaults summed"


class _Part:
    """One file of a multipart body, as the route reads it (starlette's UploadFile: filename, content_type, read)."""

    def __init__(self, name, size):
        self.filename, self.content_type, self._left = name, "application/octet-stream", size

    async def read(self, n=-1):
        take = self._left if n is None or n < 0 else min(n, self._left)
        self._left -= take
        return b"x" * take


def _multipart(w, monkeypatch, user_id, vault_id, size, name="big.bin"):
    """``size`` bytes sent to POST /vaults/{id}/files by ``user_id``: the real route, its stream and its finish on the
    real database; only what is not this test's subject is stood in for (the progress record, the live events, the
    transfer slot's second look at the token)."""
    from app.services import activity_monitor

    class _Tracker:
        def start_operation(self, **k):
            pass

        def is_cancelled(self, operation_id):
            return False

        def complete_operation(self, *a, **k):
            pass
    monkeypatch.setattr(activity_monitor, "ProgressTracker", _Tracker)
    monkeypatch.setattr(api, "broadcast_event", lambda *a, **k: None)
    monkeypatch.setattr(api, "_admitted_again",
                        lambda db, token, vid, *a, **k: (db.get(m.User, user_id), db.get(m.Vault, vid)))
    request = SimpleNamespace(headers={"authorization": "Bearer t"}, client=SimpleNamespace(host="192.0.2.8"),
                              url=SimpleNamespace(path="/"), method="POST")
    with w.factory() as db:
        return run_coroutine(_raw(api.upload_file)(vault_id=vault_id, files=[_Part(name, size)], request=request,
                                                   folder_id=None, current_user=db.get(m.User, user_id), db=db,
                                                   x_vault_password=None))


def _resumable_start(w, user_id, vault_id, size, name="big.bin"):
    """POST /vaults/{id}/uploads for a file of ``size`` bytes, the real route on the real database."""
    chunks = max(1, -(-size // (4 * MIB)))
    body = api.ChunkedUploadInit(file_name=name, total_size=size, total_chunks=chunks, chunk_size=4 * MIB)
    with w.factory() as db:
        return run_coroutine(_raw(api.init_chunked_upload)(vault_id=vault_id, body=body, request=_request(),
                                                           current_user=db.get(m.User, user_id), db=db,
                                                           x_vault_password=None))


@pytest.mark.parametrize("door", ["multipart", "resumable"])
def test_the_routes_early_file_size_is_the_owners_raised_or_lowered(people, monkeypatch, door):
    """The deployment's file size is 5 MB. owen's own 12 MB lets a 6 MB file through the route's early check, to a
    member as to owen; his own 2 MB refuses a 3 MB one there, in the owner's words, with nothing stored or opened."""
    _settings(people.w, max_file_size=5)
    six, three = 6 * MIB, 3 * MIB

    def send(user_id, size):
        name = f"f-{uuid.uuid4().hex[:6]}.bin"
        if door == "multipart":
            return _multipart(people.w, monkeypatch, user_id, people.vault, size, name)
        return _resumable_start(people.w, user_id, people.vault, size, name)
    with pytest.raises(api.HTTPException) as refused:
        send(people.owen, six)
    assert refused.value.status_code == 413 and "5MB" in refused.value.detail, "the deployment's, in its words"
    _own(people.w, people.owen, file_size_limit_bytes=12 * MIB)
    for who in (people.owen, people.mia):
        send(who, six)
    if door == "multipart":
        assert sorted(f["size_bytes"] for f in _rows(people.w, "files", vault_id=people.vault)) == [six, six]
    else:
        assert [s["total_size"] for s in _rows(people.w, "chunked_upload_sessions", vault_id=people.vault)] == [six,
                                                                                                                six]
    _own(people.w, people.owen, file_size_limit_bytes=2 * MIB)
    before = (len(_rows(people.w, "files")), len(_rows(people.w, "chunked_upload_sessions")))
    for who, said in ((people.owen, "This file (3.00 MB) is larger than your limit of 2.00 MB per file."),
                      (people.mia, al.FILE_TOO_LARGE_FOR_VAULT)):
        with pytest.raises(api.HTTPException) as refused:
            send(who, three)
        assert (refused.value.status_code, refused.value.detail) == (413, said)
    assert (len(_rows(people.w, "files")), len(_rows(people.w, "chunked_upload_sessions"))) == before


def test_under_the_personal_profile_exactly_1_gib_fits_an_empty_1_gib_vault_and_one_byte_more_does_not(people,
                                                                                                        monkeypatch):
    """The personal profile's defaults (1 GB in total, no file size of its own): at the start of an upload, a file of
    exactly 1 GiB (the vault reads GB as GiB) opens a session into owen's empty vault of 1 GiB, and one byte more is
    refused there; in a vault made larger, one byte over 1 GiB is refused by owen's own 1 GB. Offline: only the
    checks run, no 1 GiB is sent (the free space of this machine's disk is not the subject)."""
    from app.core import deployment_profile as P
    monkeypatch.setattr(settings, "deployment_profile", P.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setattr(settings, "max_file_size_mb", 10240)
    monkeypatch.setattr(api, "_enforce_free_space", lambda size: None)
    _settings(people.w, default_user_quota=50, max_file_size=100)    # saved before: the profile's values win
    assert GIB == 1_073_741_824
    opened = _resumable_start(people.w, people.owen, people.vault, GIB, "exactly.bin")
    assert opened and [s["total_size"] for s in _rows(people.w, "chunked_upload_sessions",
                                                      vault_id=people.vault)] == [GIB]
    with pytest.raises(api.HTTPException) as refused:
        _resumable_start(people.w, people.owen, people.vault, GIB + 1, "over.bin")
    assert (refused.value.status_code, refused.value.detail) == (413, "File would exceed the vault size limit")
    _sized(people.w, people.vault, limit=2 * GIB)
    with pytest.raises(api.HTTPException) as refused:
        _resumable_start(people.w, people.owen, people.vault, GIB + 1, "over-own.bin")
    assert refused.value.status_code == 413 and "limit" in refused.value.detail
    assert refused.value.detail != "File would exceed the vault size limit", "owen's own storage, not the vault's"


def test_a_file_size_raised_above_the_deployments_holds_at_the_finish_and_at_an_sftp_open(people):
    """The deployment's file size is 1 MB and owen's own is 3 MB: a member's 2 MB file is stored into his vault and a
    file over 3 MB is not; an SFTP open into it takes 3 MB."""
    from app.sftp import sftp_server as sftp
    _settings(people.w, max_file_size=1)
    _own(people.w, people.owen, file_size_limit_bytes=3 * MIB)
    _store(people.w, people.vault, people.mia, 2 * MIB)
    assert _refused(people.w, people.vault, people.mia, 3 * MIB + 1).kind == "file_size"
    with people.w.factory() as db:
        vault, mia = db.get(m.Vault, people.vault), db.get(m.User, people.mia)
        assert sftp._owner_file_size(db, vault, mia, {"max_file_size": 1})[0] == 3 * MIB


def test_a_refusal_at_the_finish_is_answered_in_the_senders_terms():
    words = "This upload would exceed the link's space."
    storage = vs.StorageLimitExceeded("Your storage limit leaves room ...", kind="account", used=5, cap=4)
    size = vs.StorageLimitExceeded("This file (9 MB) is larger than your limit ...", kind="file_size",
                                   used=9 * MIB, cap=8 * MIB)
    assert api._no_room(storage, "vault words").detail == "Your storage limit leaves room ..."
    assert api._no_room(storage, words, anonymous=True).detail == words
    assert api._no_room(size, "vault words").detail.startswith("This file (9 MB)")
    # An upload link's sender: no number of the owner's.
    assert api._no_room(size, words, anonymous=True).detail == al.FILE_TOO_LARGE_FOR_VAULT
    assert {api._no_room(r, "w").status_code for r in (storage, size)} == {413}


def test_an_upload_links_sender_is_told_the_links_own_maximum_and_never_the_owners_file_size(people, monkeypatch):
    """The start of an upload through a link: over the maximum the link's maker set for its senders, that maximum and
    nothing else; over the file size of the drop vault's owner (their own, under the link's), no number at all."""
    from app.core import rate_limiter as R
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.10")
    _settings(people.w, public_receivers_enabled=True)

    def link(max_file_bytes):
        """A link with ``max_file_bytes`` for its senders (None: no maximum of its own), under a tag that allows it."""
        tag = _insert(people.w, "receiver_tags", name=f"Up to {max_file_bytes}", is_active=True,
                      auto_enroll_new_users=True, allowed_user_ids=[], allowed_department_ids=[], blocked_user_ids=[],
                      min_token_len=10, require_secret="none", min_pin_len=4, password_min_len=8,
                      password_require_alnum=False, kind_floor="standard", max_total_bytes_cap=16 * MIB,
                      max_file_bytes_cap=max_file_bytes)
        with people.w.factory() as db:
            return run_coroutine(_raw(api.create_receiver)(
                payload=api.ReceiverCreate(tag_id=tag, max_total_bytes=16 * MIB, max_file_bytes=max_file_bytes),
                request=_request(), current_user=db.get(m.User, people.owen), db=db))["token"]

    def opened(token, size):
        chunks = -(-size // api._MAX_UPLOAD_CHUNK_BYTES)
        with people.w.factory() as db:
            try:
                run_coroutine(api.open_receiver_upload_session(
                    token, api.ReceiverUploadOpen(filename="a.txt", total_size=size, total_chunks=chunks), None, db))
                return 200
            except api.HTTPException as exc:
                return exc.status_code, exc.detail
    capped, uncapped = link(2 * MIB), link(None)
    _own(people.w, people.owen, file_size_limit_bytes=5 * MIB)
    assert opened(capped, 3 * MIB) == (413, "File exceeds the maximum size of 2 MB.")
    assert opened(capped, 2 * MIB) == 200
    _own(people.w, people.owen, file_size_limit_bytes=MIB)
    assert opened(capped, 3 * MIB) == (413, "File exceeds the maximum size of 2 MB."), "the link's, not the owner's"
    for token in (capped, uncapped):
        assert opened(token, MIB + 1) == (413, al.FILE_TOO_LARGE_FOR_VAULT), "under the link's: no number"
    assert opened(uncapped, MIB) == 200


def _calls_in_order(route, *texts, inner=None):
    node = _function(ast.parse(API.read_text(encoding="utf-8")), route)
    if inner is not None:
        node = _function(node, inner)
    found = []
    for text in texts:
        lines = _lines(node, text)
        assert lines, f"{route}: no call with {text!r}"
        found.append(lines[0])
    return found


def test_the_multipart_stream_holds_each_file_to_the_owners_file_size_and_storage():
    policy, owner, stream_check, stored, finish = _calls_in_order(
        "upload_file", "_upload_policy(db)", "_owner_file_size(db, vault, _max_upload_bytes)",
        "_file_size_detail(", "_refuse_over_owner_storage(db, vault, final_size, current_user)",
        "finalize_streaming_upload")
    assert policy < owner < stream_check < stored < finish
    node = _function(ast.parse(API.read_text(encoding="utf-8")), "upload_file")
    guard = [n for n in ast.walk(node) if isinstance(n, ast.If) and "_max_upload_bytes" in ast.unparse(n.test)]
    assert [ast.unparse(g.test) for g in guard] == ["bytes_uploaded + len(chunk) > _max_upload_bytes"]


def test_a_resumable_uploads_start_and_finish_ask_the_owners_limits():
    owner, size_words, stored, session = _calls_in_order(
        "init_chunked_upload", "_owner_file_size(db, vault, _max_file_bytes)", "_file_size_detail(",
        "_refuse_over_owner_storage(db, vault, body.total_size, current_user)", "ChunkedUploadSession(")
    assert owner < size_words < stored < session
    owner, stored, assembled = _calls_in_order(
        "_complete_chunked_upload", "_owner_file_size(db, vault, _upload_policy(db)[1])",
        "_refuse_over_owner_storage(db, vault, session.total_size, current_user)",
        "run_to_end_on_session(db, _assemble)")
    assert owner < stored < assembled


def test_an_upload_links_start_asks_the_owners_limits_and_its_finish_answers_as_a_stranger():
    owner, stored, session = _calls_in_order(
        "_receiver_open_session", "_owner_file_size(db, vault, _deploy_max_file)",
        "_refuse_over_owner_storage(db, vault, size, None, anonymous_detail=", "ChunkedUploadSession(")
    assert owner < stored < session
    node = _function(_function(ast.parse(API.read_text(encoding="utf-8")), "_receiver_finish"), "_record")
    assert all("anonymous=True" in ast.unparse(n) for n in ast.walk(node)
               if isinstance(n, ast.Call) and ast.unparse(n.func) == "_no_room")


# --------------------------------------------------------------------------- SFTP (and the desktop app's sync)

def test_an_sftp_open_takes_the_owners_file_size_and_says_whose_it_is(people):
    from app.sftp import sftp_server as sftp
    with people.w.factory() as db:
        vault, owen, mia = db.get(m.Vault, people.vault), db.get(m.User, people.owen), db.get(m.User, people.mia)
        assert sftp._owner_file_size(db, vault, owen, {"max_file_size": 3}) == (3 * MIB, None), "the deployment's"
        # A member is told no number of the owner's, in the same words whether or not the owner has their own.
        assert sftp._owner_file_size(db, vault, mia, {"max_file_size": 3}) == (
            3 * MIB, "file is larger than this vault takes")
    _own(people.w, people.owen, file_size_limit_bytes=2 * MIB)
    with people.w.factory() as db:
        vault, owen, mia = db.get(m.Vault, people.vault), db.get(m.User, people.owen), db.get(m.User, people.mia)
        assert sftp._owner_file_size(db, vault, mia, {}) == (2 * MIB, "file is larger than this vault takes")
        assert sftp._owner_file_size(db, vault, owen, {})[1] == "file exceeds your limit of 2.00 MB per file"
    tree = ast.parse(SFTP.read_text(encoding="utf-8"))
    opened = _function(tree, "_open_write")
    assert _lines(opened, "_owner_file_size(db, vault, user, _sblob)")


@pytest.mark.parametrize("persisting", [False, True])
def test_an_sftp_persist_is_held_to_the_owners_file_size_and_storage(people, persisting):
    _count_stored(people.w)
    from app.sftp import sftp_server as sftp
    _store(people.w, people.vault, people.owen, 3 * KIB)
    _own(people.w, people.owen, storage_quota_bytes=4 * KIB, file_size_limit_bytes=2 * KIB)

    def refusal(user_id, size):
        with people.w.factory() as db:
            svc = vs.VaultService(db, PermissionService(db))
            vault, user = db.get(m.Vault, people.vault), db.get(m.User, user_id)
            if persisting:
                svc.take_storage_turn(owner_of=vault)
            return sftp._owner_limit_refusal(db, vault, user, size, svc, persisting=persisting)
    assert refusal(people.mia, KIB) is None
    assert refusal(people.mia, 2 * KIB + 1) == al.FILE_TOO_LARGE_FOR_VAULT
    _own(people.w, people.owen, file_size_limit_bytes=None)
    assert refusal(people.owen, KIB) is None                           # at the limit
    assert refusal(people.owen, KIB + 1).startswith("Your storage limit leaves room for 4.00 KB")
    tree = ast.parse(SFTP.read_text(encoding="utf-8"))
    persist = _function(tree, "_authorize_upload_persist")
    turn, row, asked = (_lines(persist, "take_storage_turn(owner_of=vault)")[0],
                        _lines(persist, "with_for_update(key_share=True)")[0],
                        _lines(persist, "_owner_limit_refusal(db, vault, user, size, vault_service")[0])
    assert turn < row < asked


# --------------------------------------------------------------------------- the owner's turn

def test_the_owners_turn_is_taken_with_the_deployments_before_the_vaults_row(people, monkeypatch):
    """On PostgreSQL the finish takes, in order: the deployment's turn (when it has a storage limit), the owner's turn
    (when the owner has a storage limit), then the vault's row. Recorded here from the statements sent."""
    _count_stored(people.w)
    sent = []
    from app.core import account_limits
    monkeypatch.setattr(account_limits, "_on_postgres", lambda db: True)
    real = account_limits.take_stored_turn

    def turn(db, owner_id):
        sent.append(("owner", str(owner_id)))
    monkeypatch.setattr(account_limits, "take_stored_turn", turn)
    _own(people.w, people.owen, storage_quota_bytes=GIB)
    with people.w.factory() as db:
        svc = vs.VaultService(db, PermissionService(db))
        vault = db.get(m.Vault, people.vault)
        svc.take_storage_turn(owner_of=vault)
        svc.take_storage_turn(owner_of=vault)                          # asked again: decided once
        assert sent == [("owner", str(people.owen))]
        db.rollback()
        svc.take_storage_turn(owner_of=vault)                          # a new transaction takes it again
        assert len(sent) == 2
    _own(people.w, people.owen, storage_quota_bytes=-1)
    sent.clear()
    with people.w.factory() as db:
        vs.VaultService(db, PermissionService(db)).take_storage_turn(owner_of=db.get(m.Vault, people.vault))
    assert sent == [], "no storage limit: no turn"
    _own(people.w, people.owen, storage_quota_bytes=GIB)
    _count_stored(people.w, on=False)
    with people.w.factory() as db:
        vs.VaultService(db, PermissionService(db)).take_storage_turn(owner_of=db.get(m.Vault, people.vault))
    assert sent == [], "stored bytes not counted: no turn, as before"
    assert real is not turn
    # In the finish itself: the turns (the deployment's, then the owner's), then the vault's row, then the sums.
    claim = _function(ast.parse((ROOT / "app" / "services" / "vault_service.py").read_text(encoding="utf-8")),
                      "_claim_room")
    turn = _lines(claim, "self.take_storage_turn(owner_of=vault_obj)")[0]
    row = _lines(claim, "with_for_update(key_share=True)")[0]
    sums = _lines(claim, "account_limits.owned_room(self.db, owner.id)")[0]
    assert turn < row < sums


@pytest.mark.parametrize("how", ["resize", "fund"])
def test_a_resize_or_a_funding_takes_the_actors_turn_before_the_vaults_row_and_asks_the_budget_under_it(
        people, monkeypatch, how):
    """A resize (PATCH /vaults/{id}/settings' size) and a funding (PUT /vaults/{id}/storage) take the actor's turn at
    what they allocate first, then the vault's row, then ask the budget and write the grant: two of them at once, to
    two vaults, cannot together spend past the budget (tests/test_account_limits_pg.py)."""
    events = []
    monkeypatch.setattr(al, "take_vault_turn", lambda db, owner_id: events.append(("turn", owner_id)))
    real_row, real_budget = api._lock_vault_for_allocation, api._enforce_grant
    monkeypatch.setattr(api, "_lock_vault_for_allocation",
                        lambda db, vault: (events.append(("row", vault.id)), real_row(db, vault))[1])
    monkeypatch.setattr(api, "_enforce_grant", lambda *a, **k: (events.append(("budget",)), real_budget(*a, **k))[1])
    with people.w.factory() as db:
        owen = db.get(m.User, people.owen)
        if how == "resize":
            api._apply_vault_total(db, db.get(m.Vault, people.vault), owen, 2 * GIB)
            db.commit()
        else:
            run_coroutine(_raw(api.set_vault_storage)(vault_id=people.vault,
                                                      payload=api.VaultStorageUpdate(granted_bytes=2 * GIB),
                                                      request=_request(), current_user=owen, db=db))
    assert events == [("turn", people.owen), ("row", people.vault), ("budget",)]
    assert [g["granted_bytes"] for g in _rows(people.w, "vault_storage_grants", vault_id=people.vault)] == [2 * GIB]


def test_the_owners_turn_is_an_advisory_lock_of_its_own_class_keyed_by_the_owner():
    executed = []
    db = SimpleNamespace(get_bind=lambda: SimpleNamespace(dialect=SimpleNamespace(name="postgresql")),
                         execute=lambda statement, params: executed.append((str(statement), params)))
    owner = uuid.uuid4()
    al.take_stored_turn(db, owner)
    al.take_vault_turn(db, owner)
    al.take_open_uploads_turn(db, owner)
    assert executed == [("SELECT pg_advisory_xact_lock(:c, hashtext(:k))", {"c": lock, "k": str(owner)})
                        for lock in (al.STORED_LOCK, al.VAULTS_LOCK, al.OPEN_UPLOADS_LOCK)]


def _opened(vault_id, user_id, n):
    now = datetime.utcnow()
    return [m.ChunkedUploadSession(id=uuid.uuid4(), vault_id=vault_id, user_id=user_id, total_size=1, total_chunks=1,
                                   chunks_received=0, bytes_received=0, created_at=now, last_chunk_at=now,
                                   expires_at=now + timedelta(hours=1), status="active") for _ in range(n)]


def test_uploads_started_at_once_count_each_other_in_the_persons_turn(people, monkeypatch):
    """24 are open, and one more is written by another request while this one waits for the turn. Mutations: no turn;
    the turn taken after the count."""
    with people.w.factory() as db:
        db.add_all(_opened(people.vault, people.owen, 24))
        db.commit()
    taken = []

    def turn(db, whose):
        taken.append(whose)
        with people.w.factory() as other:
            other.add_all(_opened(people.vault, people.owen, 1))
            other.commit()
    monkeypatch.setattr(al, "take_open_uploads_turn", turn)
    with pytest.raises(api.HTTPException) as refused:
        _resumable_start(people.w, people.owen, people.vault, 5)
    assert refused.value.status_code == 429 and taken == [people.owen]


def test_uploads_started_at_once_through_a_link_count_each_other_in_the_links_turn(people, monkeypatch):
    """The same for an upload link's 25, and what the refused one had reserved goes back. Mutations: no turn; not
    counted again in it; the refusal answered as a fault of the server; the space not given back."""
    link = uuid.uuid4()
    with people.w.factory() as db:
        db.add(m.Receiver(id=link, owner_id=people.owen, vault_id=people.vault, token_hash="t" * 64, token_len=43))
        db.commit()
    taken, back = [], []

    def turn(db, whose):
        taken.append(whose)
        with people.w.factory() as other:
            opened = _opened(people.vault, people.owen, api._RECV_MAX_OPEN_SESSIONS)
            other.add_all(opened)
            other.flush()
            other.add_all(m.ReceiverUploadSession(session_id=s.id, receiver_id=link) for s in opened)
            other.commit()
    monkeypatch.setattr(al, "take_open_uploads_turn", turn)
    monkeypatch.setattr(api, "_receiver_reserve_bytes", lambda *a: True)
    monkeypatch.setattr(api, "_receiver_release_bytes", lambda db, link, size: back.append((link, size)))
    with people.w.factory() as db:
        admitted = api._AdmittedReceiver(db.get(m.Receiver, link), db.get(m.Vault, people.vault),
                                         db.get(m.User, people.owen), None, "192.0.2.8", lambda *a, **k: None)
        with pytest.raises(api.HTTPException) as refused:
            api._receiver_open_session(admitted, db, "one.bin", 5, 1)
    assert refused.value.status_code == 429 and taken == [link] and back == [(link, 5)]
