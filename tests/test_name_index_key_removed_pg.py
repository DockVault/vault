"""A vault's name-index key is handed to nobody who was removed, through the whole application on a real PostgreSQL in a
throwaway container (docker).

- Every way a person's vault keys are switched off switches their copy of the name-index key off in the same
  transaction: removed as a member, key revoked, removed with a new key, account turned off.
- The read hands a copy only to the owner or a member who holds a key that is switched on. So a copy an earlier
  release left on is not handed out either, and nothing has to be changed at the start for it.
- A removal beside the read is seen whole or not at all, on whichever side of the read it commits.
- Whoever is added again gets a working copy, from another person than the first time, and never the old one back.
"""
import threading

import pytest
from sqlalchemy import event, text

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _app_on_postgres as app_pg  # noqa: E402
import _key_loss_worlds as kw  # noqa: E402
from app.core import database, deployment_profile  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.key_wrap_algorithms import NAME_INDEX_ALGO  # noqa: E402
from app.services import name_index_keys, zk_key_proof  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture(scope="module")
def pg_url():
    with app_pg.postgres("nameindex") as url:
        yield url


@pytest.fixture
def w(pg_url, monkeypatch):
    """An owner's direct zero-knowledge vault at epoch 1, with a member and a second manager who hold its key, and a
    copy of the name-index key for each of the three; an administrator."""
    from sqlalchemy import create_engine
    emptying = create_engine(pg_url)
    with emptying.begin() as c:
        c.execute(text("TRUNCATE users, vaults CASCADE"))
    emptying.dispose()
    engine = app_pg.serve(monkeypatch, pg_url)
    monkeypatch.setattr(deployment_profile, "is_personal", lambda settings=None: False)
    monkeypatch.setattr(zk_key_proof, "enforcement_enabled", lambda: False)
    factory = database._require_session_factory()
    with factory() as db:
        world = {name: kw.person(db)[0] for name in ("owner", "member", "manager")}
        world["admin"] = kw.person(db, role=m.RoleEnum.ADMIN)[0]
        world["vault"] = kw.vault(db, world["owner"])
        for name in ("owner", "member", "manager"):
            who = world[name]
            db.add(m.UserKeyPair(user_id=who, public_key="classical", encrypted_private_key="x",
                                 fingerprint=who.hex * 2))
            kw.key_row(db, world["vault"], who, 1, version_2=True)
            if name != "owner":
                kw.member(db, world["vault"], who, manages=name == "manager")
            db.add(m.VaultMemberIndexKey(vault_id=world["vault"], user_id=who, encrypted_index_key="first " + name,
                                         ephemeral_public_key="p", wrapping_algorithm=NAME_INDEX_ALGO,
                                         granted_by=world["owner"]))
        db.commit()
    world["db"] = factory
    try:
        yield world
    finally:
        engine.dispose()


def ask(who, method, path, body=None):
    status, _headers, answer, _took = run_coroutine(app_pg.request(method, path, body, who), timeout=60)
    return status, answer


def read(w, name="member"):
    """What the person is handed: the copy, None where the answer names none, or the refusal's status."""
    status, answer = ask(w[name], "GET", f"/ecc/vaults/{w['vault']}/index-key")
    return answer["index_key"] if status == 200 else status


def copies(w, name="member"):
    with w["db"]() as db:
        return [(r.is_active, r.encrypted_index_key, r.granted_by, r.revoked_by)
                for r in db.query(m.VaultMemberIndexKey).filter_by(vault_id=w["vault"], user_id=w[name])]


def ok(answered):
    assert answered[0] == 200, answered
    return answered[1]


def removed(w):
    ok(ask(w["owner"], "DELETE", f"/vaults/{w['vault']}/permissions/{w['member']}"))


def key_revoked(w):
    ok(ask(w["owner"], "DELETE", f"/ecc/vaults/{w['vault']}/members/{w['member']}"))


def removed_with_a_new_key(w):
    ok(ask(w["owner"], "POST", f"/ecc/vaults/{w['vault']}/rekey", {
        "from_version": 1, "to_version": 2, "revoke_user_id": str(w["member"]),
        "member_keys": [{"user_id": str(w[n]), "wrapped_dek": "w2", "ephemeral_public_key": "p2"}
                        for n in ("owner", "manager")]}))


def account_turned_off(w):
    ok(ask(w["admin"], "PATCH", f"/users/{w['member']}", {"is_active": False}))


WAYS = {"removed": (removed, "owner", 403), "key revoked": (key_revoked, "owner", None),
        "removed with a new key": (removed_with_a_new_key, "owner", None),
        "account turned off": (account_turned_off, "admin", None)}


@pytest.mark.parametrize("way", WAYS)
def test_their_copy_goes_off_with_their_keys_and_the_others_keep_theirs(w, way):
    end, by, answer = WAYS[way]
    assert read(w) == "first member"
    end(w)
    assert copies(w) == [(False, "first member", w["owner"], w[by])]
    assert read(w) == answer                    # still a member: "you hold none"; no member any more: refused
    assert (read(w, "owner"), read(w, "manager")) == ("first owner", "first manager")


@pytest.mark.parametrize("way", WAYS)
def test_keys_and_copy_go_off_together_or_not_at_all(w, way):
    """The removal fails as it commits: neither is off."""
    def fails(session):
        off = session.query(m.VaultMemberIndexKey).filter_by(user_id=w["member"], is_active=False).count()
        if off:
            raise RuntimeError("the commit fails")
    from sqlalchemy.orm import Session
    event.listen(Session, "before_commit", fails)
    try:
        with pytest.raises(BaseException):  # noqa: B017 -- a 500, or the error itself where the route lets it through
            WAYS[way][0](w)
    finally:
        event.remove(Session, "before_commit", fails)
    assert copies(w)[0][0] is True
    with w["db"]() as db:
        assert db.query(m.VaultMemberKey).filter_by(user_id=w["member"], is_active=True).count() == 1
    assert read(w) == "first member"


@pytest.mark.parametrize("left", ["no member any more", "a member whose keys are off", "keys on, no member"])
def test_a_copy_an_earlier_release_left_on_is_not_handed_out(w, left):
    with w["db"]() as db:
        if left != "a member whose keys are off":
            db.execute(m.vault_members.delete().where(m.vault_members.c.user_id == w["member"]))
        if left != "keys on, no member":
            db.query(m.VaultMemberKey).filter_by(user_id=w["member"]).update({"is_active": False})
        db.commit()
    assert copies(w)[0][0] is True
    assert read(w) == (None if left == "a member whose keys are off" else 403)
    assert read(w, "owner") == "first owner"


def in_a_thread(work):
    """``work`` on another thread, to its end: another worker of the vault, beside the request that runs now."""
    out = []

    def run():
        try:
            out.append(work())
        except BaseException as error:  # noqa: BLE001 -- handed to the test
            out.append(error)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(30)
    assert out, "it waits for the request beside it"
    if isinstance(out[0], BaseException):
        raise out[0]
    return out[0]


@pytest.mark.parametrize("way", ["removed", "key revoked", "removed with a new key"])
def test_a_removal_that_commits_while_the_read_runs_is_seen(w, monkeypatch, way):
    """The read has found the person a member; the removal then runs whole; the read goes on and hands out nothing."""
    whole, ran = name_index_keys.own, []

    def after_the_removal(db, vault_id, user_id):
        if not ran:
            ran.append(True)
            in_a_thread(lambda: WAYS[way][0](w))
        return whole(db, vault_id, user_id)
    monkeypatch.setattr(name_index_keys, "own", after_the_removal)
    assert read(w) is None
    assert ran


def test_an_older_releases_removal_that_commits_while_the_read_runs_is_seen(w, monkeypatch):
    """As above, by a release that leaves the copy on (both run side by side while a vault is updated)."""
    whole, ran = name_index_keys.own, []

    def older():
        with w["db"]() as db:
            db.execute(m.vault_members.delete().where(m.vault_members.c.user_id == w["member"]))
            db.commit()

    def after_the_removal(db, vault_id, user_id):
        ran.append(in_a_thread(older))
        return whole(db, vault_id, user_id)
    monkeypatch.setattr(name_index_keys, "own", after_the_removal)
    assert read(w) is None
    assert ran


def test_a_read_beside_an_unfinished_removal_does_not_wait_and_is_answered_as_before_it(w):
    """The removal has written everything and not committed: the read is answered at once with what still stands."""
    from sqlalchemy.orm import Session
    seen = []

    def beside(session):
        if not seen and session.query(m.VaultMemberIndexKey).filter_by(is_active=False).count():
            seen.append(in_a_thread(lambda: read(w)))
    event.listen(Session, "before_commit", beside)
    try:
        removed(w)
    finally:
        event.remove(Session, "before_commit", beside)
    assert seen == ["first member"]
    assert read(w) == 403


def add_again(w, by):
    vault = f"/ecc/vaults/{w['vault']}/members"
    ok(ask(w[by], "POST", vault, {"user_id": str(w["member"]), "wrapped_dek": "again", "ephemeral_public_key": "p"}))
    ok(ask(w[by], "POST", f"/vaults/{w['vault']}/permissions", {"user_id": str(w["member"]), "level": "write"}))


def hand_out(w, by, copy):
    return ask(w[by], "PUT", f"/ecc/vaults/{w['vault']}/index-key", {"wraps": [
        {"user_id": str(w["member"]), "encrypted_index_key": copy, "ephemeral_public_key": "p"}]})


@pytest.mark.parametrize("way", ["removed", "key revoked"])
def test_a_member_added_again_by_somebody_else_gets_a_new_copy_and_never_the_old_one(w, way):
    WAYS[way][0](w)
    add_again(w, "manager")
    ok_keys = ok(ask(w["member"], "GET", f"/ecc/vaults/{w['vault']}/keys"))
    assert (ok_keys["has_access"], ok_keys["wrapped_dek"]) == (True, "again")
    assert read(w) is None                      # as for anyone newly added: names are matched the older way
    assert ok(hand_out(w, "manager", "second")) == {"status": "ok", "wraps": 1, "index_key_version": 1}
    assert read(w) == "second"
    assert copies(w) == [(True, "second", w["manager"], None)]
    assert hand_out(w, "manager", "third")[0] == 409        # one that is on is still never replaced
    assert read(w) == "second"
    removed(w)                                              # and it can end again
    assert (read(w), copies(w)[0][0]) == (403, False)


def test_a_copy_handed_to_somebody_removed_meanwhile_is_not_given_to_them(w):
    """The manager's page still lists the member who was just removed."""
    removed(w)
    ok(hand_out(w, "manager", "late"))
    assert read(w) == 403
