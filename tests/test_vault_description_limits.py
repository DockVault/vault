"""How long a vault's name and description may be, the same when it is made and when it is edited, offline.

Making a vault took a description of any length, while editing one refused more than 1,000 characters: a vault made
with a longer one could then not even be renamed, since the page sends both. The name and the description a
zero-knowledge vault carries sealed in the browser had no limit on either path, where a file's sealed name has one.

- a standard vault's description: at most 1,000 characters on both paths, refused with the same sentence, and nothing
  is made or changed; one that is no text is a 400, not a server error;
- a zero-knowledge vault's sealed name and description: at most 8,192 characters each on both paths, as a file's;
- what is stored already stays: a longer description from before is read, kept through a rename, and can be sealed
  again under a newer key or for the first time; it cannot grow;
- the page's two fields take 1,000 characters, which sealed stay under the server's limit.

The two routes run for real (their door's decorators taken off) on a throwaway SQLite database.
"""
import re
import uuid
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_account_limits_enforcement import _raw, _request, people  # noqa: E402,F401
from test_host_accounts import _insert, _rows, _vault, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
LONG = "d" * 1001
SEALED_MAX = 8192


@pytest.fixture(autouse=True)
def _made_without_a_key_proof(monkeypatch):
    # A zero-knowledge vault made without a key proof goes ahead: the proof is its own rule (tests/test_zk_key_proof_*).
    from app.core.config import settings
    monkeypatch.setattr(settings, "zk_key_proof_enforce", False)


def _sealed(length, prefix="zk2:"):
    return prefix + "A" * (length - len(prefix))


def _seal_size(text):
    """How long the browser's seal of ``text`` is: the marker and, in base64, a 12-byte nonce, the text and a
    16-byte tag."""
    return 4 + 4 * -(-(len(text.encode("utf-8")) + 28) // 3)


def _answer(call):
    try:
        return call(), None
    except api.HTTPException as e:
        return None, (e.status_code, e.detail)


def _make(people, **fields):
    fields.setdefault("size_limit_gb", 0.001)
    with people.w.factory() as db:
        user = db.get(m.User, people.owen)
        made, refused = _answer(lambda: run_coroutine(_raw(api.create_vault)(
            vault_create=api.VaultCreate(**fields), request=_request(), current_user=user, db=db)))
        return (made.id if made is not None else None), refused


def _make_zk(people, **fields):
    if not _rows(people.w, "user_keypairs", user_id=people.owen):
        _insert(people.w, "user_keypairs", user_id=people.owen, public_key="pem", fingerprint="f" * 64)
    return _make(people, id=uuid.uuid4(), type="zero_knowledge", wrapped_dek="w", ephemeral_public_key="e", **fields)


def _edit(people, vault_id, **fields):
    with people.w.factory() as db:
        user = db.get(m.User, people.owen)
        return _answer(lambda: run_coroutine(_raw(api.update_vault_info)(
            vault_id=vault_id, vault_update=fields, request=_request(), current_user=user, db=db)))


def _row(people, vault_id):
    return _rows(people.w, "vaults", id=vault_id)[0]


def _read(people, vault_id):
    with people.w.factory() as db:
        vault = db.get(m.Vault, vault_id)
        return vault.name, vault.description


def _set(people, vault_id, **values):
    t = people.w.md.tables["vaults"]
    with people.w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == vault_id).values(**values))


# --------------------------------------------------------------------------- a standard vault

def test_a_description_over_the_limit_is_refused_when_a_vault_is_made_as_when_it_is_edited(people):
    before = len(_rows(people.w, "vaults"))
    made, refused = _make(people, name="Reports", description=LONG)
    assert made is None and refused == (400, "Vault description too long (max 1000 characters)")
    assert len(_rows(people.w, "vaults")) == before, "nothing was made"
    made, refused = _make(people, name="Reports", description="d" * 1000)
    assert refused is None and _read(people, made) == ("Reports", "d" * 1000)
    changed, refused_edit = _edit(people, made, name="Other", description=LONG)
    assert changed is None and refused_edit == (400, "Vault description too long (max 1000 characters)")
    assert _read(people, made) == ("Reports", "d" * 1000), "a refused edit changes nothing, the name included"


def test_a_vault_with_a_longer_description_from_before_is_read_and_can_be_renamed(people):
    made, _ = _make(people, name="Old", description="short")
    with people.w.factory() as db:
        from app.services.vault_service import _seal_vault_description
        _seal_vault_description(db.get(m.Vault, made), "y" * 5000)
        db.commit()
    assert _read(people, made) == ("Old", "y" * 5000)
    changed, refused = _edit(people, made, name="New", description="y" * 5000)
    assert refused is None and changed["name"] == "New"
    assert _read(people, made) == ("New", "y" * 5000)
    assert _edit(people, made, description="y" * 5001)[1][0] == 400, "it cannot grow"
    assert _edit(people, made, description="z" * 5000)[1][0] == 400, "nor become another long one"
    assert _edit(people, made, description="y" * 1000)[1] is None


@pytest.mark.parametrize("value", [7, ["x"], {"a": 1}, True])
def test_a_description_that_is_no_text_is_refused_as_such(people, value):
    assert _edit(people, people.vault, description=value)[1] == (400, "Vault description must be text")


@pytest.mark.parametrize("value", [None, ""])
def test_a_description_can_still_be_left_out_and_cleared(people, value):
    made, refused = _make(people, name="Bare", description=value)
    assert refused is None and not _read(people, made)[1]
    assert _edit(people, made, description="text")[1] is None
    assert _edit(people, made, description=value)[1] is None and _read(people, made)[1] is None


# --------------------------------------------------------------------------- a zero-knowledge vault

@pytest.mark.parametrize("prefix", ["zk1:", "zk2:"])
def test_a_sealed_name_and_description_have_a_limit_when_the_vault_is_made(people, prefix):
    before = len(_rows(people.w, "vaults"))
    long = _sealed(SEALED_MAX + 1, prefix)
    assert _make_zk(people, enc_name=long)[1] == (400, "Vault name too long")
    assert _make_zk(people, enc_name=_sealed(60), enc_description=long)[1] == (400, "Vault description too long")
    assert len(_rows(people.w, "vaults")) == before, "nothing was made"
    whole = _sealed(SEALED_MAX, prefix)
    made, refused = _make_zk(people, enc_name=whole, enc_description=whole)
    assert refused is None
    row = _row(people, made)
    assert (row["enc_name"], row["enc_description"]) == (whole, whole)


def test_a_sealed_name_and_description_have_the_same_limit_when_the_vault_is_edited(people):
    made, _ = _make_zk(people, enc_name=_sealed(60), enc_description=_sealed(80))
    long = _sealed(SEALED_MAX + 1)
    assert _edit(people, made, enc_name=long)[1] == (400, "Vault name too long")
    assert _edit(people, made, enc_name=_sealed(61), enc_description=long)[1] == (400, "Vault description too long")
    row = _row(people, made)
    assert (len(row["enc_name"]), len(row["enc_description"])) == (60, 80), "a refused edit changes nothing"
    assert _edit(people, made, enc_name=_sealed(SEALED_MAX), enc_description=_sealed(SEALED_MAX))[1] is None


def test_what_was_not_sealed_in_the_browser_is_still_refused_on_both_paths(people):
    assert _make_zk(people, enc_name="plain")[1] == (
        400, "A zero-knowledge vault name must be sealed in the browser.")
    assert _make_zk(people, enc_name=_sealed(60), enc_description="plain")[1] == (
        400, "A zero-knowledge vault description must be sealed in the browser.")
    made, _ = _make_zk(people, enc_name=_sealed(60))
    for value in ("plain", "", 7, ["zk2:x"]):
        assert _edit(people, made, enc_name=value)[1] == (
            400, "A zero-knowledge vault name must be sealed in the browser.")
        assert _edit(people, made, enc_name=_sealed(60), enc_description=value)[1] == (
            400, "A zero-knowledge vault description must be sealed in the browser.")


def test_a_longer_sealed_description_from_before_can_be_sealed_again_under_a_newer_key_and_cannot_grow(people):
    """The page sends the name and the description together, so refusing it would also refuse the rename, and keep
    the old key in use for good."""
    made, _ = _make_zk(people, enc_name=_sealed(60), enc_description=_sealed(80))
    _set(people, made, enc_description=_sealed(20000, "zk1:"), dek_version=2)
    changed, refused = _edit(people, made, enc_name=_sealed(64), enc_description=_sealed(20000), name_key_version=2)
    assert refused is None
    row = _row(people, made)
    assert (row["enc_description"], row["name_key_version"]) == (_sealed(20000), 2)
    assert _edit(people, made, enc_name=_sealed(64), enc_description=_sealed(20001))[1][0] == 400
    assert _edit(people, made, enc_name=_sealed(64), enc_description=_sealed(9000))[1] is None
    assert _edit(people, made, enc_name=_sealed(64), enc_description=_sealed(9001))[1][0] == 400


@pytest.mark.parametrize("text", ["d" * 60000, "\u20ac" * 20000, "\U0001f512" * 9000])
def test_a_name_and_description_the_server_still_holds_readable_can_be_sealed_whatever_their_length(people, text):
    """A zero-knowledge vault from before names were sealed: the page seals both on the next unlock, and the server
    drops what it could read."""
    vault = _vault(people.w, people.owen, "Old name", kind="zero_knowledge")
    _set(people, vault, description=text)
    whole = _sealed(_seal_size(text))
    assert len(whole) > SEALED_MAX
    changed, refused = _edit(people, vault, enc_name=_sealed(_seal_size("Old name")), enc_description=whole)
    assert refused is None
    row = _row(people, vault)
    assert (row["name"], row["description"], row["enc_description"]) == (None, None, whole)


# --------------------------------------------------------------------------- the page

def test_the_pages_fields_take_what_the_server_takes():
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    for field in ("vault-desc", "edit-vault-description"):
        tag = re.search(r'<textarea id="%s"[^>]*>' % field, page).group(0)
        assert f'maxlength="{api.VAULT_DESCRIPTION_MAX}"' in tag, field
    # maxlength counts UTF-16 units; the longest text one can hold in UTF-8 is three bytes a unit.
    assert _seal_size("\u20ac" * api.VAULT_DESCRIPTION_MAX) <= api.ZK_VAULT_SEALED_MAX == SEALED_MAX
