"""A temporary credential acts as its owner but reads none of the owner's numbers.

GET /account/storage refuses it (403), as GET /account/plan does; GET /users/me and the sign-in's answer leave the
owner's limits and extras out of the account; GET /vaults/{id}/storage gives it the vault's own size only; a vault's
create refused for the vault count, the allocation or the zero-knowledge extra, and a public link refused, are said in
words with no number and nothing of what the owner's account includes; GET /zk-enabled says whether this session may
make one, never the owner's entitlement (the fields are absent, not null, which would read as "the deployment's
default"); and a file over the owner's file size, or more than the owner's storage limit leaves room for, is refused
to it in the words a member is told, on the web and over SFTP (account_limits.told_as_owner). The owner, signed in as
themself, is answered in their own terms as before. These run on a throwaway SQLite database.
"""
import inspect
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import account_limits  # noqa: E402
from app.core.models import (DefaultVault, Group, PersonDetails, RoleEnum, SystemSetting, User, Vault,  # noqa: E402
                             VaultStorageGrant, user_groups)

pytestmark = pytest.mark.unit

MB = 1024 ** 2


@pytest.fixture
def db():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'numbers.db'}")
        User.__table__.create(engine)
        Group.__table__.create(engine)
        PersonDetails.__table__.create(engine)
        user_groups.create(engine)
        SystemSetting.__table__.create(engine)
        # What a refused create reads to say whether the main vault holds most of the owner's budget.
        for table in (Vault.__table__, VaultStorageGrant.__table__, DefaultVault.__table__):
            table.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def _person(db, name="ada", **limits):
    user = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=RoleEnum.USER,
                is_active=True, storage_quota_bytes=limits.get("storage"), vault_limit=limits.get("vaults"),
                file_size_limit_bytes=limits.get("file_size"), zero_knowledge_entitled=limits.get("zk"),
                public_links_entitled=limits.get("links"))
    db.add(user)
    db.commit()
    return user


def _as_temporary(user):
    user._is_temp_session = True
    return user


def test_the_owner_alone_is_told_in_their_own_terms():
    owner = SimpleNamespace(id=uuid.uuid4())
    temp = SimpleNamespace(id=owner.id, _is_temp_session=True)
    member = SimpleNamespace(id=uuid.uuid4())
    assert account_limits.told_as_owner(owner, owner) is True
    assert account_limits.told_as_owner(temp, owner) is False, "a temporary credential is told what a member is"
    assert account_limits.told_as_owner(member, owner) is False
    assert account_limits.told_as_owner(None, owner) is False and account_limits.told_as_owner(owner, None) is False


def test_storage_is_refused_to_a_temporary_credential():
    temp = SimpleNamespace(id=uuid.uuid4(), _is_temp_session=True)
    with pytest.raises(HTTPException) as refused:
        run_coroutine(api.account_storage(exclude_vault_id=None, current_user=temp, db=None))
    assert refused.value.status_code == 403
    assert refused.value.detail == "A temporary credential cannot read its owner's storage."


def test_the_account_answer_leaves_the_owners_numbers_out_for_a_temporary_credential(db):
    ada = _person(db, storage=5 * 1024 ** 3, vaults=2, file_size=50 * MB, zk=True, links=False)
    own = run_coroutine(api.get_current_user_info(current_user=ada, db=db))
    assert (own.storage_quota_bytes, own.vault_limit, own.file_size_limit_bytes, own.zero_knowledge_entitled,
            own.public_links_entitled) == (5 * 1024 ** 3, 2, 50 * MB, True, False), "the owner reads their own"
    answer = run_coroutine(api.get_current_user_info(current_user=_as_temporary(ada), db=db))
    body = json.loads(answer.body)
    assert body["username"] == "ada" and body["id"] == str(ada.id), "the rest of the answer is as it was"
    assert not set(api.OWNER_NUMBERS) & set(body), "absent, not null"
    assert set(api.OWNER_NUMBERS) == {"storage_quota_bytes", "vault_limit", "file_size_limit_bytes",
                                      "zero_knowledge_entitled", "public_links_entitled"}


def test_the_owners_address_is_left_out_for_a_temporary_credential(db, monkeypatch):
    """The credential may be somebody else's. Mutations: the address left in the account's answer, or in the
    permissions' the web app asks for at its start: caught."""
    from app.core import endpoint_permissions
    ada = _person(db)
    monkeypatch.setattr(endpoint_permissions, "granted_groups", lambda user_id, db: ["VAULT_VIEW"])
    own = run_coroutine(api.get_current_user_info(current_user=ada, db=db))
    assert own.email == "ada@example.com"
    assert run_coroutine(api.get_user_permissions(ada.id, current_user=ada, db=db)).email == "ada@example.com"
    _as_temporary(ada)
    body = json.loads(run_coroutine(api.get_current_user_info(current_user=ada, db=db)).body)
    assert set(api.OWNER_ADDRESS) == {"email", "email_confirmed", "email_waits"}
    assert not set(api.OWNER_ADDRESS) & set(body)
    held = run_coroutine(api.get_user_permissions(ada.id, current_user=ada, db=db))
    assert held.email is None and held.granted_groups == ["VAULT_VIEW"], "what the page draws its buttons from stays"


def test_the_owners_ssh_keys_are_refused_to_a_temporary_credential(db):
    """Mutation: the list answered as before: caught."""
    ada = _person(db)
    assert api._ssh_key_target_user(ada.id, ada, db).id == ada.id, "the owner lists their own"
    _as_temporary(ada)
    for write, said in ((False, "A temporary credential cannot read its owner's SSH keys."),
                        (True, "A temporary credential cannot manage SSH keys; use an interactive session.")):
        with pytest.raises(HTTPException) as refused:
            api._ssh_key_target_user(ada.id, ada, db, write=write)
        assert (refused.value.status_code, refused.value.detail) == (403, said)


def test_a_temporary_credentials_sign_in_answer_leaves_them_out_too(db):
    ada = _person(db, storage=5 * 1024 ** 3, vaults=2, file_size=50 * MB, zk=True, links=False)
    from starlette.requests import Request
    script = Request({"type": "http", "method": "POST", "path": "/auth/login", "headers": [], "query_string": b"",
                      "scheme": "http", "server": ("vault", 80)})   # no X-DV-Client: the token in the body
    body = json.loads(api._login_answer(script, "t", ada, is_temporary=True).body)
    assert body["access_token"] == "t" and body["is_temporary"] is True and body["user"]["username"] == "ada"
    assert not set(api.OWNER_NUMBERS | api.OWNER_ADDRESS) & set(body["user"])
    own = json.loads(api._login_answer(script, "t", ada).body)
    assert own["access_token"] == "t" and own["user"]["vault_limit"] == 2, "the owner's own sign-in answers as before"
    # A sign-in does not read the full name and the phone number: absent, since null would say there are none.
    assert set(api.OWNER_DETAILS) == {"full_name", "full_name_from", "phone", "phone_from"}
    assert not set(api.OWNER_DETAILS) & (set(own["user"]) | set(body["user"]))
    assert "_login_answer(request, outcome.access_token, user, is_temporary=outcome.is_temporary" in inspect.getsource(
        api.login)


def test_a_file_over_the_owners_size_is_refused_in_a_members_words(db):
    ada = _person(db, file_size=10 * MB)
    words = "the deployment's words"
    assert api._file_size_detail(20 * MB, 10 * MB, ada, ada, words) == \
        account_limits.file_size_refusal(20 * MB, 10 * MB, own=True)
    temp = SimpleNamespace(id=ada.id, _is_temp_session=True)
    assert api._file_size_detail(20 * MB, 10 * MB, ada, temp, words) == account_limits.FILE_TOO_LARGE_FOR_VAULT
    assert "10 MB" not in api._file_size_detail(20 * MB, 10 * MB, ada, temp, words)


def test_over_sftp_too(db):
    from app.sftp import sftp_server
    ada = _person(db, file_size=10 * MB)
    vault = SimpleNamespace(owner_id=ada.id)
    own = sftp_server._owner_file_size(db, vault, ada, {})
    temp = sftp_server._owner_file_size(db, vault, SimpleNamespace(id=ada.id, _is_temp_session=True), {})
    assert own == (10 * MB, "file exceeds your limit of 10 MB per file")
    assert temp == (10 * MB, "file is larger than this vault takes")


def test_a_copy_or_move_and_an_upload_finish_tell_a_temporary_credential_no_number(db, monkeypatch):
    from app.services.vault_service import StorageLimitExceeded, VaultService
    ada = _person(db, file_size=10 * MB)
    service = VaultService.__new__(VaultService)
    service.db = db
    vault = SimpleNamespace(owner_id=ada.id)
    said = {}
    for who, actor in (("owner", ada), ("temporary", SimpleNamespace(id=ada.id, _is_temp_session=True))):
        with pytest.raises(StorageLimitExceeded) as refused:
            service._refuse_over_the_owners_limits(vault, 20 * MB, 20 * MB, actor)
        said[who] = str(refused.value)
    assert said["owner"] == account_limits.file_size_refusal(20 * MB, 10 * MB, own=True)
    assert said["temporary"] == account_limits.FILE_TOO_LARGE_FOR_VAULT
    import app.services.vault_service as vs
    finish = inspect.getsource(vs.VaultService._claim_room)
    assert "and not file_info.get('uploaded_by_temporary'))" in finish
    assert "'uploaded_by_temporary': bool(getattr(user, '_is_temp_session', False))," in inspect.getsource(vs)


def test_the_storage_refusal_names_no_number_to_a_temporary_credential():
    source = inspect.getsource(api._refuse_over_owner_storage)
    assert "own=account_limits.told_as_owner(current_user, owner)" in source
    from app.sftp import sftp_server
    assert "own = account_limits.told_as_owner(user, owner)" in inspect.getsource(sftp_server._owner_limit_refusal)
    temp_words = account_limits.storage_refusal(10, 20, 30, own=False)
    assert not any(ch.isdigit() for ch in temp_words)


APP = (Path(__file__).resolve().parent.parent / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _js_function(name: str) -> str:
    start = APP.index(f"function {name}(")
    start = APP.rindex("\n", 0, start) + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def test_the_page_copes_when_the_storage_is_refused_to_it():
    """The create-vault dialog's size note reads GET /account/storage: refused (a temporary credential), the note
    keeps its own words and the size field keeps no stale bound, and nothing throws."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = r"""
const note = { textContent: 'The most this vault may hold.' };
const input = { max: '5', removeAttribute(k) { delete this[k]; } };
global.document = { getElementById: (id) => (id === 'size-note' ? note : null) };
const asked = [];
async function apiRequest(path) { asked.push(path); throw Object.assign(new Error('refused'), { status: 403 }); }
function formatBytes(n) { return n + ' B'; }
function _bytesToGb(bytes) { return bytes / (1024 ** 3); }
""" + "".join(_js_function(n) for n in ("fetchAccountStorage", "renderVaultSizeAvailability")) + r"""
renderVaultSizeAvailability('size-note', input, null, 'The most this vault may hold.').then(() => {
    console.log(JSON.stringify({ note: note.textContent, max: input.max === undefined ? null : input.max, asked }));
}, (e) => { console.error(e); process.exit(1); });
"""
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {
        "note": "The most this vault may hold.", "max": None, "asked": ["/account/storage"]}


# --------------------------------------------------------------------------- the rest of the owner's numbers

def _temp_of(user):
    return SimpleNamespace(id=user.id, role=user.role, _is_temp_session=True, vault_limit=user.vault_limit,
                           storage_quota_bytes=user.storage_quota_bytes, username=user.username)


def _storage_as_it_stands(monkeypatch, ada):
    """The vault's ledger and the owner's account, as _vault_storage_payload reads them: 3 GiB granted by the owner of
    a 5 GiB quota."""
    monkeypatch.setattr(api, "_vault_storage_state", lambda db, vault: {"total": 3 * 1024 ** 3,
                                                                         "by_user": {ada.id: 3 * 1024 ** 3}})
    monkeypatch.setattr(api, "_settings_blob", lambda db: {})
    monkeypatch.setattr(api, "_account_quota_bytes", lambda db, user: 5 * 1024 ** 3)
    monkeypatch.setattr(api, "_account_allocated_bytes", lambda db, uid, exclude_vault_id=None: 0)
    monkeypatch.setattr(api, "_can_manage_vault", lambda db, vault, user: False)
    monkeypatch.setattr(api, "_is_budget_exempt", lambda user: False)


def test_a_vaults_storage_gives_a_temporary_credential_the_vaults_own_size_only(db, monkeypatch):
    ada = _person(db, storage=5 * 1024 ** 3)
    _storage_as_it_stands(monkeypatch, ada)
    vault = SimpleNamespace(id=uuid.uuid4(), owner_id=ada.id, size_limit=3 * 1024 ** 3, total_size_bytes=1024)
    answer = api._vault_storage_payload(db, vault, _temp_of(ada))
    assert answer == {"vault_id": str(vault.id), "size_limit": 3 * 1024 ** 3, "used_bytes": 1024,
                      "can_contribute": False}


def test_a_create_refused_for_the_count_says_no_number_to_a_temporary_credential(db, monkeypatch):
    ada = _person(db, vaults=2)
    monkeypatch.setattr(account_limits, "owned_vaults", lambda db, owner_id: 2)
    said = {}
    for who, actor in (("owner", ada), ("temporary", _temp_of(ada))):
        with pytest.raises(HTTPException) as refused:
            api._enforce_vault_count(db, actor)
        said[who] = (refused.value.status_code, refused.value.detail)
    assert said["owner"] == (409, "You have reached your limit of 2 vault(s): you own 2. Delete a vault to make "
                                  "another.")
    assert said["temporary"] == (409, "No more vaults can be made.")
    refusal = account_limits.vaults_refusal(2, 2, own_value=True, actor=_temp_of(ada))
    assert refusal == account_limits.NO_MORE_VAULTS_HERE
    # The create's own recount, under the owner's turn, says it the same way.
    monkeypatch.setattr(account_limits, "take_vault_turn", lambda db, owner_id: None)
    limits = account_limits.Limits(storage_bytes=None, vaults=2, file_size_bytes=0, exempt=False)
    assert account_limits.recheck_vault_count(db, _temp_of(ada), limits) == account_limits.NO_MORE_VAULTS_HERE
    assert account_limits.recheck_vault_count(db, ada, limits) == said["owner"][1]


def test_a_create_refused_for_the_allocation_says_no_number_to_a_temporary_credential(db, monkeypatch):
    ada = _person(db)
    monkeypatch.setattr(api, "_max_allowed_vault_size_bytes", lambda db, owner, exclude=None: 1024 ** 3)
    said = {}
    for who, actor in (("owner", ada), ("temporary", _temp_of(ada))):
        with pytest.raises(HTTPException) as refused:
            api._enforce_vault_size(db, actor, 2 * 1024 ** 3)
        said[who] = refused.value.detail
    assert "1.00 GB" in said["owner"]
    assert said["temporary"] == "A vault that large cannot be made."


def test_a_sizeless_create_is_never_sized_to_what_the_owner_has_left_for_a_temporary_credential(db, monkeypatch):
    """A create that names no size: the owner gets the default bounded by what is left (3 GiB here, under the 10 GiB
    default); a temporary credential gets the default or the neutral refusal, never a vault of what is left. A size
    it names, that fits, still works."""
    ada = _person(db)
    left = {"bytes": 3 * 1024 ** 3}
    monkeypatch.setattr(api, "_max_allowed_vault_size_bytes", lambda db, owner, exclude=None: left["bytes"])
    assert api._size_for_create(db, ada, None) == 3 * 1024 ** 3, "the owner keeps the bound"
    temp = _temp_of(ada)
    with pytest.raises(HTTPException) as refused:
        api._size_for_create(db, temp, None)
    assert (refused.value.status_code, refused.value.detail) == (400, "A vault that large cannot be made.")
    assert api._size_for_create(db, temp, 2) == 2 * 1024 ** 3, "a size it names, that fits, is made"
    left["bytes"] = 50 * 1024 ** 3
    assert api._size_for_create(db, temp, None) == api.DEFAULT_VAULT_SIZE_BYTES, "the default, when it fits"
    assert api._size_for_create(db, ada, None) == api.DEFAULT_VAULT_SIZE_BYTES


def test_a_zero_knowledge_create_and_a_public_link_say_nothing_of_the_owners_extras(db, monkeypatch):
    ada = _person(db)
    monkeypatch.setattr(api, "_allowed_vault_types", lambda: {"standard", "zero_knowledge"})
    monkeypatch.setattr(api, "_zk_enabled", lambda db: True)
    monkeypatch.setattr(api, "_zk_entitled", lambda db, user: False)
    monkeypatch.setattr(api, "_publishes_links", lambda db, user, blob=None: False)
    said = {}
    for who, actor in (("owner", ada), ("temporary", _temp_of(ada))):
        with pytest.raises(HTTPException) as zk:
            api._resolve_vault_type_for_create(actor, "zero_knowledge", db)
        with pytest.raises(HTTPException) as link:
            api._refuse_without_public_links(db, actor)
        said[who] = (zk.value.detail, link.value.detail)
    assert said["owner"] == (account_limits.ZERO_KNOWLEDGE_NOT_INCLUDED, account_limits.PUBLIC_LINKS_NOT_INCLUDED)
    assert said["temporary"] == ("Zero-knowledge vaults cannot be made in this session. Choose the Standard type.",
                                 "Public links cannot be made or changed in this session.")

    # The create's own recheck, in its transaction, and moving a link's expiry, say it the same way.
    monkeypatch.setattr(account_limits, "recheck_vault_count", lambda db, owner, limits, past=False: None)
    monkeypatch.setattr(account_limits, "recheck_entitled", lambda db, owner, extra: False)
    monkeypatch.setattr(api, "_vault_count_limits", lambda db, owner: None)
    tag = SimpleNamespace(is_active=True)
    for who, actor in (("owner", ada), ("temporary", _temp_of(ada))):
        with pytest.raises(HTTPException) as zk:
            api._create_in_turn(db, actor, MB, "zero_knowledge")["recheck"]()
        with pytest.raises(HTTPException) as extend:
            api._link_type_for_extension(db, tag, "public link", ada.id, True, caller=actor)
        said[who] = (zk.value.detail, extend.value.detail)
    assert said["owner"][0] == account_limits.ZERO_KNOWLEDGE_NOT_INCLUDED
    assert said["owner"][1] != account_limits.PUBLIC_LINKS_NOT_HERE
    assert said["temporary"] == (account_limits.ZERO_KNOWLEDGE_NOT_HERE, account_limits.PUBLIC_LINKS_NOT_HERE)


def test_zk_enabled_tells_a_temporary_credential_whether_it_may_never_the_owners_extra(db, monkeypatch):
    ada = _person(db)
    monkeypatch.setattr(api, "_allowed_vault_types", lambda: {"standard", "zero_knowledge"})
    monkeypatch.setattr(api, "_zk_enabled", lambda db: True)
    monkeypatch.setattr(api, "_zk_entitled", lambda db, user: False)
    monkeypatch.setattr(api, "_user_must_use_zk", lambda db, user: False)
    monkeypatch.setattr(api, "_zk_vault_count", lambda db: 0)
    monkeypatch.setattr(api, "_zk_idle_lock_minutes", lambda db: 0)
    monkeypatch.setattr(api, "_resolved_download_sink", lambda request, db, user: {})
    monkeypatch.setattr(api, "_notes_encryption", lambda db, user: {})
    said = {who: run_coroutine(api.get_zk_enabled(SimpleNamespace(), actor, db))
            for who, actor in (("owner", ada), ("temporary", _temp_of(ada)))}
    assert said["owner"]["entitled"] is False and said["owner"]["zero_knowledge_enabled"] is False
    assert "entitled" not in said["temporary"], "the owner's extra is not the temporary credential's to read"
    assert said["temporary"]["zero_knowledge_enabled"] is False, "it is told whether this session may make one"


class _OneVault:
    """VaultService for update_vault_settings: hands back the one vault, as the vault's owner would get it."""
    vault = None

    def __init__(self, db, permission_service):
        pass

    def get_vault(self, vault_id, user, password, require_password=False, receipt=None):
        return _OneVault.vault


def test_a_temporary_credential_changes_no_vaults_size_through_its_settings(db, monkeypatch):
    ada = _person(db)
    asked = []

    def apply_total(db, vault, user, size):
        asked.append(user)
        raise HTTPException(status_code=400, detail="Only 2.00 GB of your 5.00 GB storage is left.")

    monkeypatch.setattr(api, "VaultService", _OneVault)
    monkeypatch.setattr(api, "PermissionService", lambda db: None)
    monkeypatch.setattr(api, "AuditLogger", lambda db: None)
    monkeypatch.setattr(api, "_receiver_for_vault", lambda db, vault_id: None)
    monkeypatch.setattr(api, "_apply_vault_total", apply_total)
    _OneVault.vault = SimpleNamespace(id=uuid.uuid4(), owner_id=ada.id, total_size_bytes=0, size_limit=MB)
    # The body itself: the route's permission and capability checks are other tests' business.
    update = inspect.unwrap(api.update_vault_settings)
    said = {}
    for who, actor in (("owner", ada), ("temporary", _temp_of(ada))):
        with pytest.raises(HTTPException) as refused:
            run_coroutine(update(_OneVault.vault.id, {"size_limit": 9 * 1024 ** 3}, SimpleNamespace(), actor, db))
        said[who] = (refused.value.status_code, refused.value.detail)
    assert said["owner"] == (400, "Only 2.00 GB of your 5.00 GB storage is left."), "the owner is told their terms"
    assert said["temporary"] == (403, "A temporary credential cannot change storage allocation; use an interactive "
                                      "session.")
    assert asked == [ada], "the allocation is never asked on a temporary credential's behalf"


def test_the_owner_still_reads_the_vaults_storage_in_full(db, monkeypatch):
    ada = _person(db, storage=5 * 1024 ** 3)
    vault = SimpleNamespace(id=uuid.uuid4(), owner_id=ada.id, size_limit=3 * 1024 ** 3, total_size_bytes=1024)
    _storage_as_it_stands(monkeypatch, ada)
    answer = api._vault_storage_payload(db, vault, ada)
    assert answer["my_grant_bytes"] == 3 * 1024 ** 3 and answer["account_quota_bytes"] == 5 * 1024 ** 3


def test_a_link_policy_says_a_temporary_session_cannot_make_links_and_nothing_of_the_owners_extra():
    assert api._link_policy_reason(True, False, True, "off") == "A temporary session cannot make links."
    assert api._link_policy_reason(True, False, False, "off") == account_limits.PUBLIC_LINKS_REASON
    temp = SimpleNamespace(id=uuid.uuid4(), _is_temp_session=True)
    own = SimpleNamespace(id=uuid.uuid4())
    assert "entitled" not in api._without_owners_extra({"entitled": False, "reason": "x"}, temp)
    assert api._without_owners_extra({"entitled": False, "reason": "x"}, own) == {"entitled": False, "reason": "x"}
    for route in (api.get_note_link_policy, api.get_public_link_policy, api.get_receiver_policy):
        source = inspect.getsource(route)
        assert source.count("_without_owners_extra(") == 2, route.__name__


@pytest.mark.parametrize("route", ["get_note_link_policy", "get_public_link_policy", "get_receiver_policy"])
def test_each_link_policy_tells_a_temporary_credential_nothing_of_the_owners_extra(db, monkeypatch, route):
    ada = _person(db)
    monkeypatch.setattr(api, "_global_settings_blob", lambda db: {})
    monkeypatch.setattr(api, "_publishes_links", lambda db, user, blob=None: False)
    monkeypatch.setattr(api.note_link_policy, "public_note_links_enabled", lambda blob: True)
    monkeypatch.setattr(api.note_link_policy, "public_file_links_enabled", lambda blob: True)
    monkeypatch.setattr(api.receiver_policy, "public_receivers_enabled", lambda blob: True)
    for count in ("_publiclink_active_count", "_receiver_active_count"):
        monkeypatch.setattr(api, count, lambda db, owner_id: 1)
    asked = inspect.unwrap(getattr(api, route))
    said = {who: run_coroutine(asked(current_user=actor, db=db))
            for who, actor in (("owner", ada), ("temporary", _temp_of(ada)))}
    assert said["owner"]["entitled"] is False and said["owner"]["reason"] == account_limits.PUBLIC_LINKS_PAUSED
    assert "entitled" not in said["temporary"], "the owner's extra is not the temporary credential's to read"
    assert said["temporary"]["reason"] == "A temporary session cannot make links."
    assert said["temporary"]["tags"] == []
