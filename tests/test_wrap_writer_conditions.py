"""The version-3 wrap writer (app/core/crypto_policy.py, WRAP_V3_WRITER) is not turned on before four things are
built. This file asks the application itself, offline, whether each is:

1. the "verified" account statement, and with it a person's kept rows going once they have opened their row to
   their new key. Missing while the statement is answered as by a server without the route, or while a statement
   the server takes leaves the person's kept row of that epoch in place;
2. a loss read under the locks of a giving up that costs less than the whole read. Missing while the giving up asks
   app/services/key_loss.py lost_vaults, the whole read, under its locks;
3. a giving up that keeps a person's row of an epoch unless the person's own active key row of that epoch holds the
   version-2 form. Missing while a row is deleted because somebody else's key row of the epoch holds it: a person
   who holds an epoch only in the new form, beside a colleague who holds it in the old one, would lose it unnamed;
4. no route that waits for a vault's row on the event loop. Missing while a coroutine function of app/ asks for a
   vault's row FOR UPDATE in its own body: while it waits for the row a giving up holds, every request of its worker
   waits with it (tests/test_giving_up_beside_writers_pg.py measures how long).

Each check reads what the build does, not a flag written beside the writer: the day one of them is built, its check
finds it, and the writer may be on only when none is missing.
"""
import ast
import base64
import hashlib
import re
import uuid
from datetime import datetime
from pathlib import Path

import pytest

import _key_loss_worlds as kw
from test_hybrid_key_retire import a_person, body, loss, retire  # noqa: F401  (fixtures and helpers)
from test_hybrid_key_routes import ENVELOPE, SEEDS, _sha, owner, world  # noqa: F401
from test_hybrid_key_wait import state, still  # noqa: F401

from app.core import crypto_policy  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import signed_bodies  # noqa: E402

pytestmark = pytest.mark.unit

VERIFIED = "the verified statement, with kept rows going once their person opened their row to the new key"
CHEAPER = "a loss read under the giving up's locks cheaper than the whole read"
OWN_FORM = "a giving up that keeps a person's row unless their own key row of the epoch holds the version-2 form"
LOOP = "no route that waits for a vault's row on the event loop"
APP = Path(__file__).resolve().parent.parent / "app"


def _verified_and_unlock_missing(w, owner) -> bool:
    """Whether the "verified" statement, and kept rows going with it, are missing from this build.

    A person holds a kept row of a vault's epoch 1, sealed to a key they gave up, and a row of the same epoch sealed to
    their key in use; they say they opened that row. Missing if the statement is answered as by a server without the
    route, or if, taken, it leaves the kept row."""
    who, _public = owner(ENVELOPE)
    vault, given_up, in_use = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with w.factory() as db:
        db.add(m.Vault(id=vault, name="v", owner_id=who, type="zero_knowledge", key_wrapping_mode="direct"))
        for component, status in ((given_up, "retired"), (in_use, "active")):
            db.add(m.UserKeyComponent(id=component, user_id=who, key_suite_id=0x0102,
                                      generation=1 if status == "retired" else 2, public_key=component.hex,
                                      fingerprint=component.hex * 3, status=status, created_at=datetime.utcnow(),
                                      retired_at=datetime.utcnow() if status == "retired" else None))
        db.flush()
        kept, opened = uuid.uuid4(), uuid.uuid4()
        for row, component, kept_at in ((kept, given_up, datetime.utcnow()), (opened, in_use, None)):
            db.add(m.KeyWrap(id=row, kind="direct", subject_type="vault", subject_id=vault, vault_id=vault,
                             recipient_type="user", recipient_id=who, recipient_user_component_id=component, epoch=1,
                             wrap_suite_id=0x0204, blob="AAAA", kept_at=kept_at))
        db.commit()
    said = {"statement": "verified", "vault_id": str(vault),
            "rows": [{"row_id": str(opened), "epoch": 1, "wrap_sha256": _sha_of_blob("AAAA")}]}
    status, _h, answer = state(w, who, signed_bodies.compact(said))
    if (status, answer) == (404, {"detail": "Not Found"}):
        return True
    with w.factory() as db:
        return db.get(m.KeyWrap, kept) is not None


def _sha_of_blob(blob: str) -> str:
    return hashlib.sha256(base64.b64decode(blob)).hexdigest()


def _whole_loss_read_under_the_locks(w, owner, loss) -> bool:  # noqa: F811
    """Whether a giving up asks the whole loss read (key_loss.lost_vaults) under its locks."""
    who, public, in_use, pending = a_person(w, owner)
    sent = body(replaces=_sha(SEEDS), keeps=[pending], retires=[in_use], gives_up=in_use, lost=[])
    status, _h, answer = retire(w, who, public, sent)
    assert status == 200, answer
    return "under the locks" in loss.order


def _kept_by_somebody_elses_old_form(w, owner) -> bool:  # noqa: F811
    """Whether a giving up deletes a person's row of an epoch they hold only in the new form, because a colleague's
    key row of that epoch, one who may not manage the vault, holds the version-2 form."""
    who, public, in_use, pending = a_person(w, owner)
    with w.factory() as db:
        vault = kw.vault(db, who)
        kw.key_row(db, vault, who, 1, version_2=False)
        colleague, _key = kw.person(db)
        kw.member(db, vault, colleague)
        kw.key_row(db, vault, colleague, 1, version_2=True)
        row = kw.wrap(db, vault, who, in_use, 1)
        db.commit()
    sent = body(replaces=_sha(SEEDS), keeps=[pending], retires=[in_use], gives_up=in_use, lost=[])
    status, _h, answer = retire(w, who, public, sent)
    assert status == 200, answer
    with w.factory() as db:
        return db.get(m.KeyWrap, row) is None


def vault_rows_waited_for_on_the_loop(root: Path = APP) -> list:
    """The coroutine functions of the application that ask for a vault's row FOR UPDATE in their own body, as
    (file, function): each runs on the event loop, so while it waits for the row every request of its worker waits."""
    found = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))

        def walk(node, coroutine):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.Lambda)):
                    walk(child, None)
                elif isinstance(child, ast.AsyncFunctionDef):
                    walk(child, child.name)
                else:
                    if (coroutine and isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
                            and child.func.attr == "with_for_update"
                            and re.search(r"\bVault\b", ast.unparse(child.func.value))):
                        found.append((path.relative_to(root).as_posix(), coroutine))
                    walk(child, coroutine)
        walk(tree, None)
    return found


def test_the_loop_check_finds_a_vault_row_taken_in_a_coroutine_and_nothing_else(tmp_path):
    """The check of the fourth condition finds a vault's row asked for in a coroutine's own body, and not one asked
    for in a plain function, in a function nested in a coroutine, or another table's row in a coroutine."""
    (tmp_path / "routes.py").write_text(
        "async def rename(db, vault_id):\n"
        "    return db.query(Vault).filter(Vault.id == vault_id).with_for_update().first()\n"
        "def in_a_thread(db, vault_id):\n"
        "    return db.query(Vault).filter(Vault.id == vault_id).with_for_update().first()\n"
        "async def handed_to_a_thread(db, vault_id):\n"
        "    def work():\n"
        "        return db.query(Vault.id).filter(Vault.id == vault_id).with_for_update().first()\n"
        "    return await run_in_threadpool(work)\n"
        "async def members(db, vault_id):\n"
        "    return db.query(VaultMember).filter(VaultMember.vault_id == vault_id).with_for_update().all()\n",
        encoding="utf-8")
    assert vault_rows_waited_for_on_the_loop(tmp_path) == [("routes.py", "rename")]


def _missing(w, owner, loss) -> list:  # noqa: F811
    missing = []
    if _verified_and_unlock_missing(w, owner):
        missing.append(VERIFIED)
    if _whole_loss_read_under_the_locks(w, owner, loss):
        missing.append(CHEAPER)
    if _kept_by_somebody_elses_old_form(w, owner):
        missing.append(OWN_FORM)
    if vault_rows_waited_for_on_the_loop():
        missing.append(LOOP)
    return missing


def test_the_writer_is_not_on_while_any_condition_is_missing(world, owner, still, loss):  # noqa: F811
    missing = _missing(world, owner, loss)
    assert not (crypto_policy.WRAP_V3_WRITER and missing), (
        "WRAP_V3_WRITER is on, but this build still lacks: " + "; ".join(missing))


def test_this_build_has_none_of_them(world, owner, still, loss):  # noqa: F811
    """What the checks above find in this build: all four missing. The day one is built, this says so, and the
    lines beside WRAP_V3_WRITER and this test are brought up to date with it."""
    assert _missing(world, owner, loss) == [VERIFIED, CHEAPER, OWN_FORM, LOOP]
