"""The version-3 wrap writer (app/core/crypto_policy.py, WRAP_V3_WRITER) is not turned on before six things are
built. This file asks the application itself, offline, whether each is:

1. the "verified" account statement, and with it a person's kept rows going once they have opened their row to
   their new key. Missing while the statement is answered as by a server without the route, or while a statement
   the server takes leaves the person's kept row of that epoch in place;
2. a loss read under the locks of a giving up that costs less than the whole read. Missing while the giving up asks
   app/services/key_loss.py lost_vaults, the whole read, under its locks;
3. a giving up that keeps a person's row of an epoch, or of a generation, unless the person's own active key row of it
   holds the version-2 form. Missing while a row is deleted because somebody else's key row holds it, in a direct
   vault or in a hierarchical one: a person who holds it only in the new form, beside a colleague who holds it in
   the old one, would lose it unnamed;
4. no route that waits for a vault's row on the event loop. Missing while a coroutine function of app/ asks for a
   vault's row FOR UPDATE in its own body: while it waits for the row a giving up holds, every request of its worker
   waits with it (tests/test_giving_up_beside_writers_pg.py measures how long);
5. a kept row going with its generation's replacement, with its epoch at a retirement of old epochs, and when its
   person's key rows are switched off (a removal among them). In this release a kept row goes only with its vault or
   its person's account: missing while every statement of app/ that deletes key_wraps rows leaves the kept ones.
   The day one such statement is written this check no longer finds the condition missing, and whoever writes it
   brings this check up to the three endings, each asked of the build as the others are;
6. a store of a team data-key wrap that takes it only sealed to the hybrid key of its epoch's own team generation.
   Else a member who was removed could open a new epoch with the team key they still have. Missing while no
   statement of app/ writes a key_wraps row at all. The day one is written this check no longer finds the condition
   missing, and whoever writes it brings this check up to it: a rotation of the team key whose wrap names the
   component of the generation before is refused by the build, and nothing of it is stored.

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
ENDINGS = ("a kept row going with its generation's replacement, with its epoch at a retirement of old epochs, and "
           "when its person's key rows are switched off")
OWN_GENERATION = "a team data-key wrap stored only when it is sealed to its epoch's own team key"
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
    """Whether a giving up deletes a person's row of an epoch, or of a generation, they hold only in the new form,
    because a colleague's key row of it, one who may not manage the vault, holds the version-2 form: in a direct
    vault, or in a hierarchical one. Missing if either row goes."""
    return any([_gone_beside_a_colleagues_old_form(w, owner, team) for team in (False, True)])


def _gone_beside_a_colleagues_old_form(w, owner, team: bool) -> bool:  # noqa: F811
    """The world of the check above, in a direct vault (a direct row of epoch 1) or in a hierarchical one (a team
    private-key row of generation 1, whose one epoch has its version-2 team wrap): whether the person's row goes."""
    who, public, in_use, pending = a_person(w, owner)
    kind = "teampriv" if team else "direct"
    with w.factory() as db:
        vault = kw.vault(db, who, team=team,
                         team_key={"1": {"team_key_version": 1, "wrapped_dek": "w"}} if team else None)
        kw.key_row(db, vault, who, 1, kind=kind, version_2=False)
        colleague, _key = kw.person(db)
        kw.member(db, vault, colleague)
        kw.key_row(db, vault, colleague, 1, kind=kind, version_2=True)
        row = kw.wrap(db, vault, who, in_use, 1, kind=kind)
        db.commit()
    sent = body(replaces=_sha(SEEDS), keeps=[pending], retires=[in_use], gives_up=in_use, lost=[])
    status, _h, answer = retire(w, who, public, sent)
    assert status == 200, answer
    with w.factory() as db:
        return db.get(m.KeyWrap, row) is None


def key_wraps_deletions_that_take_kept_rows(root: Path = APP) -> list:
    """The statements of the application that delete key_wraps rows without asking that they are not kept, as
    (file, line): an ORM delete of KeyWrap (``delete(KeyWrap)``, ``query(KeyWrap ...).delete()``) without
    ``kept_at.is_(None)`` in the statement, or SQL that deletes from key_wraps without ``kept_at IS NULL``."""
    found = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.stmt) or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                                     ast.ClassDef, ast.If, ast.For, ast.While,
                                                                     ast.With, ast.Try)):
                continue
            said = ast.unparse(node)
            orm = re.search(r"\bdelete\(\s*(m\.)?KeyWrap\b", said) or (
                re.search(r"query\(\s*(m\.)?KeyWrap\b", said) and ".delete(" in said)
            sql = re.search(r"DELETE\s+FROM\s+key_wraps\b", said, re.I)
            if (orm and "kept_at.is_(None)" not in said) or (sql and not re.search(r"kept_at\s+IS\s+NULL", said, re.I)):
                found.append((path.relative_to(root).as_posix(), node.lineno))
    return found


def test_the_endings_check_finds_a_deletion_that_takes_kept_rows_and_nothing_else(tmp_path):
    """The check of the fifth condition finds a deletion of key_wraps rows that can take a kept one, by the ORM or by
    SQL, and not one that asks that the row is not kept, nor a deletion from another table."""
    (tmp_path / "rows.py").write_text(
        "def keeps(db, sealed):\n"
        "    db.execute(delete(KeyWrap).where(sealed, KeyWrap.kept_at.is_(None)))\n"
        "def takes(db, vault_id):\n"
        "    db.execute(delete(KeyWrap).where(KeyWrap.vault_id == vault_id))\n"
        "def takes_too(db, vault_id):\n"
        "    db.query(m.KeyWrap).filter(m.KeyWrap.vault_id == vault_id).delete()\n"
        "def by_sql(c):\n"
        "    c.execute(text('DELETE FROM key_wraps WHERE epoch < :e'))\n"
        "def by_sql_keeping(c):\n"
        "    c.execute(text('DELETE FROM key_wraps WHERE epoch < :e AND kept_at IS NULL'))\n"
        "def other(db):\n"
        "    db.execute(delete(KeyWrapReport))\n",
        encoding="utf-8")
    assert key_wraps_deletions_that_take_kept_rows(tmp_path) == [("rows.py", 4), ("rows.py", 6), ("rows.py", 8)]


def key_wraps_writes(root: Path = APP) -> list:
    """The places of the application that make a key_wraps row, as (file, line): ``KeyWrap(...)``, an insert of it, or
    SQL that inserts into the table."""
    found = []
    for path in sorted(root.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call):
                called = ast.unparse(node.func)
                made = re.search(r"(^|\.)KeyWrap$", called) or (
                    re.search(r"(^|\.)insert$", called) and any(re.search(r"\bKeyWrap\b", ast.unparse(a))
                                                                for a in node.args))
            else:
                made = (isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and re.search(r"INSERT\s+INTO\s+key_wraps\b", node.value, re.I))
            if made:
                found.append((path.relative_to(root).as_posix(), node.lineno))
    return sorted(found)


def test_the_check_of_writes_finds_each_way_to_make_a_row_and_nothing_else(tmp_path):
    (tmp_path / "rows.py").write_text(
        "def a(db):\n"
        "    db.add(m.KeyWrap(kind='team'))\n"
        "def b(db):\n"
        "    db.execute(insert(KeyWrap).values(kind='team'))\n"
        "def c(db):\n"
        "    db.execute(text('INSERT INTO key_wraps (kind) VALUES (:k)'))\n"
        "def none(db):\n"
        "    db.add(KeyWrapReport(state='open'))\n"
        "    db.query(KeyWrap).filter(KeyWrap.kind == 'team').all()\n"
        "class KeyWrap(Base):\n"
        "    pass\n", encoding="utf-8")
    assert key_wraps_writes(tmp_path) == [("rows.py", 2), ("rows.py", 4), ("rows.py", 6)]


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
    if not key_wraps_deletions_that_take_kept_rows():
        missing.append(ENDINGS)
    if not key_wraps_writes():
        missing.append(OWN_GENERATION)
    return missing


def test_the_writer_is_not_on_while_any_condition_is_missing(world, owner, still, loss):  # noqa: F811
    missing = _missing(world, owner, loss)
    assert not (crypto_policy.WRAP_V3_WRITER and missing), (
        "WRAP_V3_WRITER is on, but this build still lacks: " + "; ".join(missing))


def test_this_build_has_none_of_them(world, owner, still, loss):  # noqa: F811
    """What the checks above find in this build: all six missing. The day one is built, this says so, and the
    lines beside WRAP_V3_WRITER and this test are brought up to date with it."""
    assert _missing(world, owner, loss) == [VERIFIED, CHEAPER, OWN_FORM, LOOP, ENDINGS, OWN_GENERATION]
