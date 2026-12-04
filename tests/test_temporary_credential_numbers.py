"""A temporary credential acts as its owner but reads none of the owner's numbers.

GET /account/storage refuses it (403), as GET /account/plan does; GET /users/me and the sign-in's answer leave the
owner's limits and extras out of the account (the fields are absent, not null, which would read as "the deployment's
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
from app.core.models import Group, RoleEnum, SystemSetting, User, user_groups  # noqa: E402

pytestmark = pytest.mark.unit

MB = 1024 ** 2


@pytest.fixture
def db():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'numbers.db'}")
        User.__table__.create(engine)
        Group.__table__.create(engine)
        user_groups.create(engine)
        SystemSetting.__table__.create(engine)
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
    own = run_coroutine(api.get_current_user_info(current_user=ada))
    assert (own.storage_quota_bytes, own.vault_limit, own.file_size_limit_bytes, own.zero_knowledge_entitled,
            own.public_links_entitled) == (5 * 1024 ** 3, 2, 50 * MB, True, False), "the owner reads their own"
    answer = run_coroutine(api.get_current_user_info(current_user=_as_temporary(ada)))
    body = json.loads(answer.body)
    assert body["username"] == "ada" and body["id"] == str(ada.id), "the rest of the answer is as it was"
    assert not set(api.OWNER_NUMBERS) & set(body), "absent, not null"
    assert set(api.OWNER_NUMBERS) == {"storage_quota_bytes", "vault_limit", "file_size_limit_bytes",
                                      "zero_knowledge_entitled", "public_links_entitled"}


def test_a_temporary_credentials_sign_in_answer_leaves_them_out_too(db):
    ada = _person(db, storage=5 * 1024 ** 3, vaults=2, file_size=50 * MB, zk=True, links=False)
    answer = api.LoginResponse(access_token="t", user=api.UserResponse.model_validate(ada), is_temporary=True,
                               is_scoped_temp=False)
    body = json.loads(api._sign_in_answer(answer, temporary=True).body)
    assert body["access_token"] == "t" and body["is_temporary"] is True and body["user"]["username"] == "ada"
    assert not set(api.OWNER_NUMBERS) & set(body["user"])
    own = api._sign_in_answer(answer, temporary=False)
    assert own is answer and own.user.vault_limit == 2, "the owner's own sign-in answers as before"
    assert "return _sign_in_answer(answer, temporary=outcome.is_temporary)" in inspect.getsource(api.login)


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
