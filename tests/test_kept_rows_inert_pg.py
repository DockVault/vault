"""A kept row (a direct or team private-key row sealed to a key its person gave up, app/services/kept_rows.py) does
nothing in this release, through the whole application on a real PostgreSQL in a throwaway container (docker):

- it is no way to open anything: the vault list, a member's holding of the current key, the loss read and who else
  is counted as able to open an epoch there, and the question that holds a vault's version-2 forms where they are,
  answer as they do without it;
- it is served nowhere as if it were usable: only kept-rows-own names it, to its own person, as kept;
- it stands in the way of nothing: its person leaving the vault or being removed, the vault's or the account's
  deletion, a second giving up, the start's schema statements run again; the kept rows of a vault or an account
  that goes go with it.

The writer of version-3 wraps is off in this release, so no kept row is made here but by a giving up of rows written
straight into the database, as these tests write them. tests/test_wrap_writer_conditions.py holds what must be
built before that changes.
"""
import base64
import hashlib

import pytest
from sqlalchemy import text

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _app_on_postgres as app_pg  # noqa: E402
import _key_loss_worlds as kw  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.core import after_commit, database, deadlock_retry, deployment_profile, pq_retire_marker  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import hybrid_keys, key_loss, signed_bodies  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

# The kept row's bytes, told apart from every other value in an answer.
KEPT_BLOB = base64.b64encode(b"the bytes of a kept row, sealed to a key given up").decode()
SEEDS = '{"v":2,"envelope":"the bytes that hold the seeds"}'
# What a page of this release says it reads (X-DV-Crypto).
READS = (("X-DV-Crypto", "0x0204 0x0213 0x0223 0x0232 0x0242 0x0503"),)


@pytest.fixture(scope="module")
def pg_url():
    with app_pg.postgres("kept") as url:
        yield url


@pytest.fixture
def app(pg_url, monkeypatch):
    """The application on the module's database, emptied of the people and vaults an earlier test made."""
    from sqlalchemy import create_engine
    emptying = create_engine(pg_url)
    try:
        with emptying.begin() as c:
            c.execute(text("TRUNCATE users, vaults CASCADE"))
    finally:
        emptying.dispose()
    engine = app_pg.serve(monkeypatch, pg_url)
    monkeypatch.setattr(deployment_profile, "is_personal", lambda settings=None: False)
    try:
        yield database._require_session_factory()
    finally:
        engine.dispose()


def _world(factory):
    """An owner and their direct zero-knowledge vault at epoch 1; a member who may manage it, holds epoch 1 in version
    2, and gave up a key, to which a row of epoch 1 is sealed and kept; an administrator. The kept row is not written
    yet (``_keep``)."""
    with factory() as db:
        owner, _c = kw.person(db)
        vault = kw.vault(db, owner)
        kw.key_row(db, vault, owner, 1, version_2=True)
        member, _none = kw.person(db, component=None)
        given_up = kw.key(db, member, 1, "retired")
        in_use = kw.key(db, member, 2, "active")
        db.add(m.UserKeyPair(user_id=member, public_key="classical", encrypted_private_key=SEEDS, fingerprint="f" * 64))
        kw.member(db, vault, member, manages=True)
        kw.key_row(db, vault, member, 1, version_2=True)
        admin, _c = kw.person(db, role=m.RoleEnum.ADMIN)
        db.commit()
    return dict(owner=owner, vault=vault, member=member, given_up=given_up, in_use=in_use, admin=admin)


def _keep(factory, vault, who, component, epoch=1):
    with factory() as db:
        row = kw.wrap(db, vault, who, component, epoch, kept=True, blob=KEPT_BLOB)
        db.commit()
    return row


def _rows(factory, **where):
    with factory() as db:
        return {(r.id, r.kept_at) for r in db.query(m.KeyWrap).filter_by(**where)}


def _ask(requests):
    """Each (method, path, as_who) through the application, one after another: [(status, answer)]."""
    async def all_of_them():
        return [(await app_pg.request(method, path, None, who, headers=READS))[::2] for method, path, who in requests]
    return run_coroutine(all_of_them(), timeout=120)


def _reads(w):
    """The reads a member and the owner make of the vault and their keys."""
    v, me, owner = w["vault"], w["member"], w["owner"]
    return [("GET", "/vaults", me), ("GET", f"/ecc/vaults/{v}/keys", me), ("GET", f"/ecc/vaults/{v}/index-key", me),
            ("GET", f"/ecc/vaults/{v}/member-keys", owner), ("GET", "/ecc/keys/hybrid", me),
            ("GET", f"/ecc/users/{me}/key-components", owner), ("GET", "/vaults", owner),
            ("GET", f"/ecc/vaults/{v}/keys", owner)]


def _without_times(answer):
    """An answer with the moments a read itself records (a vault's last opening) left out."""
    if isinstance(answer, dict):
        return {k: _without_times(v) for k, v in answer.items() if k not in ("last_accessed", "last_opened_at")}
    if isinstance(answer, list):
        return [_without_times(v) for v in answer]
    return answer


# ------------------------------------------------------------------------------------- no way to open anything

def test_a_kept_row_changes_no_read_of_the_vault_or_the_keys_and_is_served_by_none_of_them(app):
    w = _world(app)
    before = _ask(_reads(w))
    assert all(status == 200 for status, _a in before), before
    row = _keep(app, w["vault"], w["member"], w["given_up"])
    after = _ask(_reads(w))
    assert [(s, _without_times(a)) for s, a in after] == [(s, _without_times(a)) for s, a in before]
    for _status, answer in after:
        assert KEPT_BLOB not in repr(answer) and str(row) not in repr(answer)


def test_a_kept_row_lets_nobody_into_a_vault_they_cannot_open(app):
    """Somebody whose only tie to a vault is a kept row of it: the vault is not in their list, and its keys are not
    theirs to read, as without the row."""
    w = _world(app)
    with app() as db:
        stranger, _none = kw.person(db, component=None)
        theirs = kw.key(db, stranger, 1, "retired")
        db.commit()
    asked = [("GET", "/vaults", stranger), ("GET", f"/ecc/vaults/{w['vault']}/keys", stranger),
             ("GET", f"/ecc/vaults/{w['vault']}/member-keys", stranger)]
    before = _ask(asked)
    _keep(app, w["vault"], stranger, theirs)
    after = _ask(asked)
    assert after == before
    assert str(w["vault"]) not in repr(after[0][1]) and before[1][0] != 200


def test_only_its_own_person_reads_a_kept_row_and_reads_it_as_kept(app):
    w = _world(app)
    row = _keep(app, w["vault"], w["member"], w["given_up"])
    (mine_status, mine), (theirs_status, theirs) = _ask([
        ("GET", "/ecc/keys/kept-rows", w["member"]), ("GET", "/ecc/keys/kept-rows", w["owner"])])
    assert mine_status == 200 and theirs_status == 200
    assert [r["row_id"] for r in mine["rows"]] == [str(row)] and mine["rows"][0]["kept_at"]
    assert theirs["rows"] == [] and KEPT_BLOB not in repr(theirs)


def _a_loss(db, *, kept):
    """A person whose epoch 1 of a direct vault only their key in use opens, and a manager of it who holds epoch 1
    and said they opened their row of it, sealed to their key in use: kept or not."""
    me, _mine = kw.person(db)
    vault = kw.vault(db, me)
    kw.key_row(db, vault, me, 1)
    manager, theirs = kw.person(db)
    kw.member(db, vault, manager, manages=True)
    kw.key_row(db, vault, manager, 1)
    kw.wrap(db, vault, manager, theirs, 1, opened_by=manager, kept=kept)
    db.commit()
    return me, vault


def test_a_kept_row_counts_nobody_as_able_to_open_an_epoch_in_the_loss_read(app):
    """Another manager's row they opened saves the epoch from the loss; the same row kept saves nothing, as if it were
    not there. And a person's own kept row, sealed to a key they gave up before, is no way for them to open it."""
    with app() as db:
        me, vault = _a_loss(db, kept=False)
        assert key_loss.lost_vaults(db, me) == []
        db.rollback()
        me, vault = _a_loss(db, kept=True)
        assert key_loss.lost_vaults(db, me) == [{"vault_id": str(vault), "epochs": [1]}]
        db.rollback()
        mine, _c = kw.person(db, component=None)
        old = kw.key(db, mine, 1, "retired")
        kw.key(db, mine, 2, "active")
        own = kw.vault(db, mine)
        kw.key_row(db, own, mine, 1)
        kw.wrap(db, own, mine, old, 1, opened_by=mine, kept=True)
        db.commit()
        assert key_loss.lost_vaults(db, mine) == [{"vault_id": str(own), "epochs": [1]}]
        db.rollback()


def test_a_kept_row_changes_nothing_of_what_holds_a_vaults_version_2_forms(app):
    """Whether a vault keeps data only post-quantum wraps open, which holds its version-2 forms where they are: the
    same with a kept row as without."""
    w = _world(app)
    with app() as db:
        before = (pq_retire_marker.holds(db), pq_retire_marker.holds_among(db, [w["vault"]]))
    _keep(app, w["vault"], w["member"], w["given_up"])
    with app() as db:
        assert (pq_retire_marker.holds(db), pq_retire_marker.holds_among(db, [w["vault"]])) == before


# -------------------------------------------------------------------------------- in the way of nothing

def _twins(app):
    """Two worlds alike but for a kept row in the first."""
    kept, plain = _world(app), _world(app)
    kept["row"] = _keep(app, kept["vault"], kept["member"], kept["given_up"])
    return kept, plain


def test_a_member_with_a_kept_row_is_removed_as_one_without(app):
    """The owner removes the member, a manager of the vault: answered as for a member with no kept row. (No route
    lets a member of a zero-knowledge vault leave it by themselves: a manager is refused removing their own row as
    any manager is, with or without a kept row.)"""
    kept, plain = _twins(app)
    removed = _ask([("DELETE", f"/vaults/{w['vault']}/permissions/{w['member']}", w["owner"]) for w in (kept, plain)])
    assert removed[0] == removed[1] and removed[0][0] == 200, removed
    kept, plain = _twins(app)
    leaving = _ask([("DELETE", f"/vaults/{w['vault']}/permissions/{w['member']}", w["member"]) for w in (kept, plain)])
    assert leaving[0] == leaving[1], leaving


def test_a_vault_with_a_kept_row_is_deleted_and_its_kept_rows_go_with_it(app):
    kept, plain = _twins(app)
    deleted = _ask([("POST", f"/vaults/{w['vault']}/delete", w["owner"]) for w in (kept, plain)])
    assert deleted[0][0] == deleted[1][0] == 200, deleted
    assert _rows(app, vault_id=kept["vault"]) == set()


def test_an_account_with_a_kept_row_is_deleted_and_its_kept_rows_go_with_it(app):
    kept, plain = _twins(app)
    deleted = _ask([("POST", f"/users/{w['member']}/delete", w["admin"]) for w in (kept, plain)])
    assert deleted[0][0] == deleted[1][0] == 200, deleted
    assert _rows(app, recipient_id=kept["member"]) == set()


def test_a_second_giving_up_leaves_the_kept_rows_of_the_first_as_they_are(app, monkeypatch):
    """The member gives up their key in use too: it goes, with the rows sealed to it, and the row kept from the first
    giving up stays as it was."""
    monkeypatch.setattr(hybrid_keys, "check_identity", lambda *a: None)
    monkeypatch.setitem(after_commit._HANDLERS, hybrid_keys.RETIRE_AUDIT, lambda items: None)
    w, _plain = _twins(app)
    before = _rows(app, recipient_id=w["member"])
    with app() as db:
        lost = key_loss.lost_vaults(db, w["member"])
        db.rollback()
        raw = signed_bodies.compact({"encrypted_private_key": '{"v":2,"envelope":"next"}',
                                     "replaces": hashlib.sha256(SEEDS.encode()).hexdigest(), "keeps": [],
                                     "retires": [str(w["in_use"])], "lost_vaults": lost,
                                     "gives_up": str(w["in_use"])})
        answer = deadlock_retry.run(db, lambda: hybrid_keys.retire_envelope(
            db, w["member"], "member", signed_bodies.value_of(raw), raw, {}, b"m", app_pg.NOW))
    assert answer["retired"] == [str(w["in_use"])]
    assert _rows(app, recipient_id=w["member"]) == before


def test_the_starts_schema_statements_run_again_over_kept_rows_and_leave_them(app):
    w, _plain = _twins(app)
    before = _rows(app, vault_id=w["vault"])
    with database._require_engine().begin() as c:
        for statement in api.PQ_KEY_WRAPS_DDL:
            c.execute(text(statement))
    assert _rows(app, vault_id=w["vault"]) == before and len(before) == 1
