"""A person's change of their own groups of vaults while a vault, or the account, is deleted at the same moment, on a
real PostgreSQL in a throwaway container (docker; app/core/vault_groups.py).

A deletion holds the row of the vault, or of the account, and waits for the person's words that go with it. A change
that held one of those words and then asked for the vault or the account waited for the deletion in its turn, and the
database ended one of the two: the person's change or the deletion was answered with an error. Held at the worst
moment, each side in a thread and a connection of its own:

  * a vault moved to another group, the word written and not yet committed, as the vault is deleted, and as the account
    is: the deletion waits for the change, and both go through;
  * a first word for one's own vault, as the server's operator deletes the vault and then the account in one
    transaction: the change waits for the vault holding nothing, and is answered that there is no such vault;
  * a group of two vaults renamed, or deleted, while both vaults are deleted in one transaction: the change waits for
    neither word;
  * a first word for a vault, by somebody with a word left on one they can no longer open, while both vaults are
    deleted in one transaction: the change waits for the first with the other's word not in hand.

And what the person's turn is for: two new groups at once never make 51, and the settings are read again after it.

tests/test_vault_groups.py covers the rest offline.
"""
import re
import secrets
import threading
import time
import uuid

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from app.core import models as m  # noqa: E402
from app.core import vault_groups  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services.vault_service import VaultService  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

# A statement that changes the table of the words.
A_WORD_CHANGED = re.compile(r"\s*(INSERT INTO|UPDATE|DELETE FROM)\s+personal_vault_groups\b", re.I)


class _Side(threading.Thread):
    """``step`` with a session of its own, held once right after its first statement that ``hold`` matches, until
    ``go``. ``outcome`` is what it returned, or what it raised."""

    def __init__(self, url, step, hold=None):
        super().__init__(daemon=True)
        self.url, self.step, self.hold, self.outcome = url, step, hold, None
        self.held, self.go = threading.Event(), threading.Event()

    def _after(self, conn, cursor, statement, *_):
        if self.hold is not None and self.hold.match(statement) and not self.held.is_set():
            self.held.set()
            assert self.go.wait(60), "never let go"

    def run(self):
        engine = create_engine(self.url)
        event.listen(engine, "after_cursor_execute", self._after)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        try:
            self.outcome = ("ok", self.step(db))
        except vault_groups.Refused as no:
            self.outcome = ("refused", no.status, str(no))
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", type(failed).__name__, getattr(getattr(failed, "orig", None), "pgcode", None))
        finally:
            db.rollback()
            db.close()
            engine.dispose()

    def ended(self):
        self.go.set()
        self.join(60)
        assert not self.is_alive(), "still running"
        return self.outcome


@pytest.fixture
def two(pg_url):  # noqa: F811
    """Ann, who owns two vaults and reads Bob's, all three in her group "Finance"."""
    made = type("Two", (), {})()
    made.url, made.engine = pg_url, create_engine(pg_url)
    tag = secrets.token_hex(3)
    with made.engine.begin() as c:
        made.ann, made.bob = _person(c, "ann-" + tag), _person(c, "bob-" + tag)
        made.one, made.two, made.bobs = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        for vault, owner in ((made.one, made.ann), (made.two, made.ann), (made.bobs, made.bob)):
            c.execute(m.Vault.__table__.insert().values(id=vault, name=str(vault), owner_id=owner))
        c.execute(m.vault_members.insert().values(user_id=made.ann, vault_id=made.bobs, read_permission=True))
        for vault in (made.one, made.two, made.bobs):
            c.execute(m.personal_vault_groups.insert().values(user_id=made.ann, vault_id=vault, name="Finance"))
    yield made
    made.engine.dispose()


def _words(two) -> dict:
    kept = m.personal_vault_groups
    with two.engine.connect() as c:
        return dict(c.execute(kept.select().with_only_columns(kept.c.vault_id, kept.c.name)
                              .where(kept.c.user_id == two.ann)).fetchall())


def _put(two, vault, word):
    return lambda db: vault_groups.put(db, db.get(m.User, two.ann), vault, word)


def _delete_the_vault(two, vault):
    return lambda db: VaultService(db, PermissionService(db)).delete_vault_rows(vault, db.get(m.User, two.ann))


def _in_turn(*statements):
    def step(db):
        for table, row in statements:
            db.execute(text(f"DELETE FROM {table} WHERE id = :id"), {"id": row})
        db.commit()
    return step


def _waits(two, side) -> bool:
    """Whether a connection comes to wait for a lock while ``side`` runs."""
    end = time.monotonic() + 20
    while time.monotonic() < end and side.is_alive():
        with two.engine.connect() as c:
            if c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                              "AND datname = current_database()")).scalar():
                return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize("gone", ["the vault", "the account"])
def test_a_vault_moved_to_another_group_as_it_or_the_account_is_deleted(two, gone):
    """Mutation: the word deleted and written again, rather than changed in place: the database ends one side."""
    vault, deletion = ((two.one, _delete_the_vault(two, two.one)) if gone == "the vault"
                       else (two.bobs, _in_turn(("vaults", two.one), ("vaults", two.two), ("users", two.ann))))
    move = _Side(two.url, _put(two, vault, "Travel"), hold=A_WORD_CHANGED)
    move.start()
    assert move.held.wait(30), move.outcome
    away = _Side(two.url, deletion)
    away.start()
    try:
        assert _waits(two, away), ("the deletion did not wait for the word", away.outcome)
    finally:
        moved = move.ended()
    assert (moved, away.ended()) == (("ok", "Travel"), ("ok", None))
    assert _words(two) == ({two.two: "Finance", two.bobs: "Finance"} if gone == "the vault" else {})


def test_a_vaults_first_word_as_the_vault_and_then_the_account_are_deleted(two):
    """Mutation: the word written without the vault's row asked for first: the database asks for the account's before
    the vault's, and ends one side."""
    with two.engine.begin() as c:
        c.execute(m.personal_vault_groups.delete().where(m.personal_vault_groups.c.vault_id == two.one))
    erase = _Side(two.url, _in_turn(("vaults", two.one), ("vaults", two.two), ("users", two.ann)),
                  hold=re.compile("DELETE FROM vaults"))
    erase.start()
    assert erase.held.wait(30), erase.outcome
    first = _Side(two.url, _put(two, two.one, "Travel"))
    first.start()
    try:
        assert _waits(two, first), ("the change did not wait for the vault", first.outcome)
    finally:
        erased = erase.ended()
    assert (erased, first.ended()) == (("ok", None), ("refused", 404, "Vault not found"))
    assert _words(two) == {}


@pytest.mark.parametrize("change", ["renamed", "deleted"])
def test_a_group_changed_as_two_of_its_vaults_are_deleted_together(two, change):
    """Mutation: the words of the group changed without passing over those somebody else holds: the change waits for
    the second vault's word with the first one's in hand, and the database ends one side."""
    away = _Side(two.url, _in_turn(("vaults", two.two), ("vaults", two.one)), hold=re.compile("DELETE FROM vaults"))
    away.start()
    assert away.held.wait(30), away.outcome

    def step(db):
        ann = db.get(m.User, two.ann)
        return (vault_groups.rename(db, ann, "Finance", "Travel") if change == "renamed"
                else vault_groups.remove(db, ann, "Finance"))
    group = _Side(two.url, step)
    group.start()
    group.join(20)
    waited = group.is_alive()
    assert (away.ended(), group.ended()) == (("ok", None), ("ok", "Travel" if change == "renamed" else 2))
    assert not waited, "the change waited for a word that was going"
    assert _words(two) == ({two.bobs: "Travel"} if change == "renamed" else {})


def _another_vault(two, **given):
    with two.engine.begin() as c:
        vault = uuid.uuid4()
        c.execute(m.Vault.__table__.insert().values(id=vault, name=str(vault), **{"owner_id": two.ann, **given}))
        return vault


def test_a_first_word_as_its_vault_and_one_with_a_word_left_over_are_deleted_together(two):
    """Ann may no longer open Bob's vault, so her word for it goes with her next change. Mutation: that word deleted
    before the new one is written: the change waits for its vault with the leftover word in hand, which the deletion
    asks for next, and the database ends one side."""
    fresh = _another_vault(two)
    with two.engine.begin() as c:
        c.execute(m.vault_members.delete().where(m.vault_members.c.user_id == two.ann))
    first = re.compile("DELETE FROM vaults")
    away = _Side(two.url, _in_turn(("vaults", fresh), ("vaults", two.bobs)), hold=first)
    away.start()
    assert away.held.wait(30), away.outcome
    change = _Side(two.url, _put(two, fresh, "Travel"))
    change.start()
    try:
        assert _waits(two, change), ("the change did not wait for its vault", change.outcome)
    finally:
        deleted = away.ended()
    assert (deleted, change.ended()) == (("ok", None), ("refused", 404, "Vault not found"))
    assert _words(two) == {two.one: "Finance", two.two: "Finance"}


def test_two_new_groups_at_once_never_make_one_more_than_there_can_be(two):
    """49 groups, and two more asked for at the same moment. Mutation: no turn: each counts 49 and both are made."""
    with two.engine.begin() as c:
        c.execute(m.personal_vault_groups.delete())
    kept = [_another_vault(two) for _ in range(vault_groups.MAX_GROUPS - 1)]
    with two.engine.begin() as c:
        for i, vault in enumerate(kept):
            c.execute(m.personal_vault_groups.insert().values(user_id=two.ann, vault_id=vault, name=f"Group {i}"))
    one = _Side(two.url, _put(two, two.one, "The last"), hold=A_WORD_CHANGED)
    one.start()
    assert one.held.wait(30), one.outcome
    other = _Side(two.url, _put(two, two.two, "One too many"))
    other.start()
    other.join(2)
    said = one.ended(), other.ended()
    assert said[0] == ("ok", "The last") and said[1][:2] == ("refused", 409), said
    assert len(set(_words(two).values())) == vault_groups.MAX_GROUPS


def test_the_settings_are_read_again_once_the_turn_has_come(two):
    """Somebody saves the settings while a change waits for the person's turn: what the change reads of them afterwards
    is what was saved. Mutation: what the transaction read before its wait is kept."""
    from app.core import settings_store

    def save(value):
        with sessionmaker(bind=two.engine)() as db:
            settings_store.write(db, settings_store.GLOBAL, {"a_test": value})
            db.commit()

    def step(db):
        read = [settings_store.global_settings(db).get("a_test")]
        save("after")
        vault_groups._take_turn(db, two.ann)
        return [*read, settings_store.global_settings(db).get("a_test")]
    save("before")
    side = _Side(two.url, step)
    side.start()
    assert side.ended() == ("ok", ["before", "after"])
