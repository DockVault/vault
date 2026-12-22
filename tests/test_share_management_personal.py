"""Who is told what when they may not manage a share (app/api/api_server.py _load_manageable_share): the list of its
recipients, revoking it, and removing one recipient, beside extending it (extend_share).

On a personal deployment an administrator acts as a person at the web address, where shares are managed, so nobody
but a share's creator manages it there. Anyone else, an administrator included, is answered 404, as for a share that
is not there, in the words a missing share gets; extending the same share answers them 404 too. Before, the three
routes answered 403 "Only the share's creator or an admin can manage it." while refusing the administrator. Elsewhere
nothing changes: 403 with that sentence for a person who is neither, and the list for an administrator.

A temporary administrator on a personal deployment is answered the same way although its power applies where it signs
in: a share names who holds somebody's files, and is not its to end (app/core/run_admins.py rules_others_vaults).

Extending a share answers anyone but its maker and an administrator who acts as one 404, on every deployment, in the
same words: "Share not found.", as for a share that is not there. Before, it said "Not found.".
"""
import inspect
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as S  # noqa: E402
from app.core import models as m  # noqa: E402
from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

NOT_THERE = "Share not found."
NEITHER = "Only the share's creator or an admin can manage it."


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def _user(db, name, role=m.RoleEnum.USER):
    u = m.User(username=name, email=f"{name}@example.test", password_hash="x", role=role, is_active=True,
               is_locked=False)
    db.add(u)
    db.commit()
    return u


@pytest.fixture
def world(db):
    olga, root, pia = _user(db, "olga"), _user(db, "root", m.RoleEnum.ADMIN), _user(db, "pia")
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=olga.id, type="standard", file_count=0, total_size_bytes=0)
    tag = m.ShareTag(name="Normal")
    db.add_all([vault, tag])
    db.commit()
    share = m.Share(creator_id=olga.id, vault_id=vault.id, tag_id=tag.id, target_type="vault",
                    claim_audience="anyone_internal", audience_user_ids=[], audience_department_ids=[],
                    expires_at=datetime.utcnow() + timedelta(days=3), created_at=datetime.utcnow(),
                    view_only=False, status="active")
    db.add(share)
    db.commit()
    db.add(m.ShareClaim(share_id=share.id, user_id=pia.id))
    db.commit()
    return {"db": db, "olga": olga, "root": root, "pia": pia, "share": share}


def _deployment(monkeypatch, *, personal, admin_power):
    """A personal deployment or a standard one; ``admin_power``: whether administrator power applies to an
    administrator here (on a personal deployment's web address it never does)."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "deployment_profile", "personal" if personal else "standard")
    from app.core import admin_power as power
    for module in (S, power):       # these routes ask it through app/core/run_admins.py rules_others_vaults
        monkeypatch.setattr(module, "acts_as_admin", lambda account: admin_power and S.holds_admin_role(account))


def _refusal(call):
    with pytest.raises(HTTPException) as refused:
        run_coroutine(call())
    return refused.value.status_code, refused.value.detail


def _manage(w, who, share_id):
    """What each of the three managing routes answers ``who`` for ``share_id``: (status, detail), or "ok"."""
    db, me = w["db"], w[who]
    calls = {
        "claims": lambda: inspect.unwrap(S.list_share_claims)(share_id=share_id, current_user=me, db=db, page=None),
        "revoke": lambda: inspect.unwrap(S.revoke_share)(share_id=share_id, request=None, current_user=me, db=db),
        "kick": lambda: inspect.unwrap(S.revoke_share_claim)(share_id=share_id, user_id=w["pia"].id, request=None,
                                                             current_user=me, db=db),
    }
    out = {}
    for name, call in calls.items():
        try:
            run_coroutine(call())
            out[name] = "ok"
        except HTTPException as refused:
            out[name] = (refused.status_code, refused.detail)
        db.rollback()
    return out


def _extend(w, who, share_id):
    body = S.ExtendExpiryBody(expires_at=(datetime.utcnow() + timedelta(days=5)).isoformat())
    return _refusal(lambda: inspect.unwrap(S.extend_share)(share_id=share_id, body=body, request=None,
                                                           current_user=w[who], db=w["db"]))


@pytest.mark.parametrize("who", ["root", "pia"])
def test_on_a_personal_deployment_anyone_but_the_creator_is_answered_as_for_a_share_that_is_not_there(
        world, monkeypatch, who):
    """Mutation: the personal deployment's answer taken out (403 with the sentence, an administrator included):
    caught, for the administrator and for another person alike."""
    _deployment(monkeypatch, personal=True, admin_power=False)
    share_id = world["share"].id
    said = _manage(world, who, share_id)
    assert said == {"claims": (404, NOT_THERE), "revoke": (404, NOT_THERE), "kick": (404, NOT_THERE)}, said
    # The same words as a share that is not there, so the answer tells nothing of whether it is.
    assert _manage(world, who, uuid.uuid4()) == said
    # Extending the same share answers them 404 as well, as it always did, and now in the same words.
    assert _extend(world, who, share_id) == (404, NOT_THERE)
    assert _extend(world, who, uuid.uuid4()) == (404, NOT_THERE)
    # Nothing was changed.
    world["db"].expire_all()
    assert world["share"].status == "active"
    assert world["db"].query(m.ShareClaim).filter(m.ShareClaim.revoked.is_(True)).count() == 0


def test_a_temporary_administrator_is_answered_so_too_where_its_power_applies(world, monkeypatch):
    """With administrator power applying, as at the administration on demand: an administrator with an account of its
    own sees who holds the share, and a temporary one is answered 404 by all three routes and by the extension. On a
    standard deployment the temporary one manages it too. Mutation: acts_as_admin alone back in
    _load_manageable_share: caught."""
    _deployment(monkeypatch, personal=True, admin_power=True)
    db, share_id = world["db"], world["share"].id
    world["temporary"] = _user(db, "run-admin-0123456789abcdef0123", m.RoleEnum.ADMIN)
    world["temporary"].admin_run_id = "0123456789abcdef0123456789abcdef"
    db.commit()
    said = _manage(world, "temporary", share_id)
    assert said == {"claims": (404, NOT_THERE), "revoke": (404, NOT_THERE), "kick": (404, NOT_THERE)}, said
    assert _extend(world, "temporary", share_id) == (404, NOT_THERE)
    db.expire_all()
    assert world["share"].status == "active"
    assert db.query(m.ShareClaim).filter(m.ShareClaim.revoked.is_(True)).count() == 0

    def holders(who):
        listed = run_coroutine(inspect.unwrap(S.list_share_claims)(share_id=share_id, current_user=world[who], db=db,
                                                                   page=None))
        return [c["user_id"] for c in listed]
    assert holders("root") == [str(world["pia"].id)]
    _deployment(monkeypatch, personal=False, admin_power=True)
    assert holders("temporary") == [str(world["pia"].id)]


def test_on_a_personal_deployment_the_creator_still_manages_their_share(world, monkeypatch):
    _deployment(monkeypatch, personal=True, admin_power=False)
    listed = run_coroutine(inspect.unwrap(S.list_share_claims)(share_id=world["share"].id,
                                                               current_user=world["olga"], db=world["db"], page=None))
    assert [c["user_id"] for c in listed] == [str(world["pia"].id)]


def test_elsewhere_a_person_who_is_neither_is_refused_403_and_an_administrator_manages_as_before(world, monkeypatch):
    """The control: a standard deployment keeps its answers."""
    _deployment(monkeypatch, personal=False, admin_power=True)
    share_id = world["share"].id
    said = _manage(world, "pia", share_id)
    assert said == {"claims": (403, NEITHER), "revoke": (403, NEITHER), "kick": (403, NEITHER)}, said
    listed = run_coroutine(inspect.unwrap(S.list_share_claims)(share_id=share_id, current_user=world["root"],
                                                               db=world["db"], page=None))
    assert [c["user_id"] for c in listed] == [str(world["pia"].id)]


def test_extending_a_share_refuses_anyone_else_in_the_words_a_missing_share_gets_on_every_deployment(world,
                                                                                                     monkeypatch):
    """On a standard deployment a person who is neither its maker nor an administrator is answered 404 by the
    extension (the managing routes answer them 403 there), and an administrator is answered 404 for a share that is
    not there: each in the same words as the managing routes give a share that is not there. Mutation: the old
    "Not found." back: caught."""
    _deployment(monkeypatch, personal=False, admin_power=True)
    assert _extend(world, "pia", world["share"].id) == (404, NOT_THERE)
    assert _extend(world, "root", uuid.uuid4()) == (404, NOT_THERE)
    assert _manage(world, "root", uuid.uuid4()) == {"claims": (404, NOT_THERE), "revoke": (404, NOT_THERE),
                                                    "kick": (404, NOT_THERE)}
    world["db"].expire_all()
    assert world["share"].expires_at < datetime.utcnow() + timedelta(days=4), "nothing was extended"
