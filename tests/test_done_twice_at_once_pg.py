"""The same request sent twice at the same moment, on a real PostgreSQL in a throwaway container (docker): what ends or
deletes a thing does it once, says so once and records it once. Each looked for the thing, then waited for its row
beside the other (app/core/lock_wait.py), and both went on: two answers that said done and two rows in the audit log
for one deed. Each reads the row again under its lock now (app/core/one_at_a_time.py as_it_stands). Mutation: that
taken out of a route, or ``populate_existing`` out of it, and the route's case here fails."""
import os
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from pydantic import BaseModel, ConfigDict
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from test_two_at_once_pg import _at_once, _bare, _person, _request, engine, person, sessions  # noqa: F401
from app.api import (
    api_server as api, chat_router, ecc_router, email_studio_router, push_router, recording_notice_router, rooms_router,
    sso_providers_router, user_management_api,
)
from app.core import (
    chat, contacts, kept_chats, kept_tables, models as m, one_at_a_time, owner_access, push_notices, rooms,
    second_factor, tripwire_expected, vault_access,
)
from app.core.config import settings

pytestmark = [pytest.mark.unit, pytest.mark.docker]
_RECORDS = api._audit_change                    # what the sessions of the other file leave out

SOON = datetime.utcnow() + timedelta(days=2)


def _vault(db, owner):
    db.add(m.Vault(id=(vault := uuid.uuid4()), name="v", owner_id=owner))
    db.flush()
    return vault


def _folder(db, me):
    db.add(m.Folder(id=(folder := uuid.uuid4()), vault_id=_vault(db, me), name="f"))
    return folder


def _public_link(db, me):
    db.add(m.PublicLink(id=(link := uuid.uuid4()), owner_id=me, token_hash=os.urandom(32).hex(), token_len=20,
                        vault_id=_vault(db, me), target_type="file", expires_at=SOON))
    return link


def _note_link(db, me):
    db.add(m.NoteLink(id=(link := uuid.uuid4()), owner_id=me, token=os.urandom(16).hex(), token_len=20,
                      expires_at=SOON))
    return link


def _share(db, me, **more):
    db.add(m.ShareTag(id=(tag := uuid.uuid4()), name=str(tag), auto_enroll_new_users=True))
    db.flush()
    db.add(m.Share(id=(share := uuid.uuid4()), creator_id=me, vault_id=_vault(db, me), tag_id=tag, target_type="vault",
                   claim_audience="anyone_internal", **{"expires_at": SOON, **more}))
    return share


def _claimed(db, me):
    share = _share(db, me)
    db.flush()
    db.add(m.ShareClaim(id=(claim := uuid.uuid4()), share_id=share, user_id=me))
    return claim


def _receiver(db, me):
    db.add(m.Receiver(id=(link := uuid.uuid4()), owner_id=me, vault_id=_vault(db, me), token_len=20,
                      token_hash=os.urandom(32).hex()))
    return link


def _credential(db, me):
    db.add(m.TemporaryCredential(id=(one := uuid.uuid4()), user_id=me, temp_username=str(one), credential_hash="x",
                                 expires_at=SOON, deactivate_at=SOON))
    return one


def _one(kind, **more):
    def make(db, me):
        whose = {c: me for c in ("owner_id", "user_id") if hasattr(kind, c)}
        db.add(kind(id=(one := uuid.uuid4()), **whose, **more))
        return one
    return make


def _named(kind, **more):
    return lambda db, me: _one(kind, name=str(uuid.uuid4()), **more)(db, me)


# route, what it needs, its table, how it is asked, what the second is told, what is recorded once
CASES = {
    "a saved search": (api.delete_saved_search, _named(m.ActivitySavedSearch), m.ActivitySavedSearch, "search_id", 404,
                       None),
    "a note": (api.delete_note, _one(m.Note, title="t"), m.Note, "note_id", 404, "note_deleted"),
    "a notification": (api.dismiss_notification, _one(m.Notification, type="t", title="t"), m.Notification,
                       "notification_id", 404, None),
    "an SSH key": (api.delete_ssh_key, _named(m.UserSSHKey, public_key="k", fingerprint="SHA256:x"), m.UserSSHKey,
                   "key_id", 404, "ssh_key_remove"),
    "a note link deleted": (api.delete_note_link, _note_link, m.NoteLink, "link_id", 404, "note_link_delete"),
    "a note link revoked": (api.revoke_note_link, _note_link, m.NoteLink, "link_id", "done", "note_link_revoke"),
    "a note link revoked by an administrator": (api.admin_revoke_note_link, _note_link, m.NoteLink, "link_id", "done",
                                                "note_link_admin_revoke"),
    "a public link deleted": (api.delete_public_link, _public_link, m.PublicLink, "link_id", 404, "public_link_delete"),
    "a public link revoked": (api.revoke_public_link, _public_link, m.PublicLink, "link_id", "done",
                              "public_link_revoke"),
    "a public link revoked by an administrator": (api.admin_revoke_public_link, _public_link, m.PublicLink, "link_id",
                                                  "done", "public_link_admin_revoke"),
    "an invitation": (api.revoke_invite, _one(m.AccountInvitation, username="somebody", token_prefix="x",
                                              token_hash="x", expires_at=SOON),
                      m.AccountInvitation, "invite_id", "done", "account_invitation_revoked"),
    "a share": (api.revoke_share, _share, m.Share, "share_id", "done", "share_revoked"),
    "an upload link paused": (api.pause_receiver, _receiver, m.Receiver, "receiver_id", "done", "receiver_pause"),
    "an email's image": (email_studio_router.delete_resource, _one(m.EmailResource, content_type="image/png",
                                                                   data=b"x"), m.EmailResource, "resource_id", 404,
                         "email_resource_deleted"),
    "an email's template": (email_studio_router.delete_template, _named(m.EmailTemplate), m.EmailTemplate,
                            "template_id", 404, "email_template_deleted"),
    "a device": (api.delete_device_endpoint, _one(m.Device, secret_hash="x"), m.Device, "device_id", 404, None),
    "a temporary credential by its id": (user_management_api.delete_temp_credential_by_id, _credential,
                                         m.TemporaryCredential, "temp_cred_id", 404, "TEMP_CREDENTIAL_DELETED"),
    "a temporary credential": (api.delete_temp_credential, _credential, m.TemporaryCredential, "temp_username", 404,
                               "TEMP_CREDENTIAL_DELETED"),
}


def _asked(route, me, **more):
    """A request for ``route`` by ``me``, for _at_once: with what its signature names of what a request brings."""
    import inspect
    route = _bare(route)
    takes = inspect.signature(route).parameters

    async def ask(db):
        who = db.get(m.User, me)
        brought = {"request": _request(), "db": db, "current_user": who, "admin": who}
        said = route(**{k: v for k, v in brought.items() if k in takes}, **more)
        if inspect.isawaitable(said):
            await said
        return "done"
    return ask


def _recorded(sessions, action):                                                              # noqa: F811
    with sessions() as db:
        return db.query(m.AuditLog).filter_by(action=action).count()


@pytest.mark.parametrize("what", CASES)
def test_it_is_done_once_and_recorded_once(sessions, engine, monkeypatch, what):              # noqa: F811
    monkeypatch.setattr(api, "_audit_change", _RECORDS)
    route, make, kind, named, second, action = CASES[what]
    me = _person(sessions, m.RoleEnum.ADMIN)
    with sessions() as db:
        one = make(db, me)
        db.commit()
    before = _recorded(sessions, action)
    more = {"user_id": me} if kind is m.UserSSHKey else {}
    ask = _asked(route, me, **{named: str(one) if named in ("search_id", "temp_username") else one}, **more)
    said = _at_once(sessions, engine, f"SELECT 1 FROM {kind.__tablename__} WHERE id = '{one}'", ask, ask)
    assert sorted(map(str, said)) == sorted(["done", str(second)])
    assert _recorded(sessions, action) - before == (action is not None)


def test_a_folder(sessions, engine, person, tmp_path, monkeypatch):                          # noqa: F811
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    monkeypatch.setattr(vault_access, "_due", lambda *a: False)
    monkeypatch.setattr(api, "_admitted_again", lambda db, *a: (db.get(m.User, person), None))
    monkeypatch.setattr(api, "_bearer_credentials", lambda request: SimpleNamespace(credentials="x"))
    with sessions() as db:
        kept_tables.install(db)
        kept_chats.install(db)
        folder = _folder(db, person)
        db.commit()
        vault = db.get(m.Folder, folder).vault_id
    before = _recorded(sessions, "folder_delete")
    ask = _asked(api.delete_folder, person, vault_id=vault, folder_id=folder, x_vault_password=None)
    said = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'", ask, ask)
    assert sorted(map(str, said)) == ["404", "done"]
    assert _recorded(sessions, "folder_delete") - before == 1


def test_an_expiry_moved_later(sessions, engine, person):                                    # noqa: F811
    with sessions() as db:
        link = _note_link(db, person)
        db.commit()

    async def extend(db):
        item = db.get(m.NoteLink, link)
        api._extend_expiry(db, _request(), db.get(m.User, person), item=item, kind="note link", id_key="link_id",
                           owner_id=person, ceiling=None,
                           body=api.ExtendExpiryBody(expires_at=(SOON + timedelta(days=1)).isoformat() + "Z"))
        return "moved"
    said = _at_once(sessions, engine, f"SELECT 1 FROM note_public_links WHERE id = '{link}'", extend, extend)
    assert sorted(map(str, said)) == ["400", "moved"]


def test_somebody_taken_off_a_share(sessions, engine, person):                               # noqa: F811
    with sessions() as db:
        claim = _claimed(db, person)
        db.commit()
        share = db.get(m.ShareClaim, claim).share_id
    before = _recorded(sessions, "permission_revoked")
    ask = _asked(api.revoke_share_claim, person, share_id=share, user_id=person)
    assert _at_once(sessions, engine, f"SELECT 1 FROM share_claims WHERE id = '{claim}'", ask, ask) == ["done", "done"]
    assert _recorded(sessions, "permission_revoked") - before == 1


def test_a_share_that_ran_out_is_marked_once(sessions, engine, person):                      # noqa: F811
    with sessions() as db:
        share = _share(db, person, expires_at=datetime.utcnow() - timedelta(hours=1))
        db.commit()
    before = _recorded(sessions, "share_expired")

    async def claim(db):
        return api._claim_resolved_share(db, db.get(m.Share, share), db.get(m.User, person), _request())
    held = f"SELECT 1 FROM shares WHERE id = '{share}'"
    assert _at_once(sessions, engine, held, claim, claim) == [410, 410]
    assert _recorded(sessions, "share_expired") - before == 1


@pytest.mark.parametrize("what", ["claimed", "extended"])
def test_a_share_revoked_meanwhile_is_not(sessions, engine, person, what):                   # noqa: F811
    with sessions() as db:
        share = _share(db, person)
        db.commit()

    async def ask(db):
        item, me = db.get(m.Share, share), db.get(m.User, person)
        if what == "claimed":
            return api._claim_resolved_share(db, item, me, _request())
        later = api.ExtendExpiryBody(expires_at=(SOON + timedelta(days=1)).isoformat() + "Z")
        return api._extend_expiry(db, _request(), me, item=item, kind="share", id_key="share_id", owner_id=person,
                                  ceiling=None, body=later)
    revoke = text(f"UPDATE shares SET status = 'revoked' WHERE id = '{share}'")
    held = f"SELECT 1 FROM shares WHERE id = '{share}'"
    said = _at_once(sessions, engine, held, ask, then=lambda on: on.execute(revoke))
    assert said == [410 if what == "claimed" else 400]


def test_a_share_for_one_person_claimed_twice_at_once_is_theirs(sessions, engine, person):    # noqa: F811
    """The second was told that the share was full: of itself. Somebody else still is."""
    with sessions() as db:
        share = _share(db, person, max_recipients=1)
        db.commit()
    other = _person(sessions)

    def claim(who):
        async def ask(db):
            return api._claim_resolved_share(db, db.get(m.Share, share), db.get(m.User, who), _request())["share_id"]
        return ask
    held = f"SELECT 1 FROM shares WHERE id = '{share}'"
    before = _recorded(sessions, "share_claimed")
    assert _at_once(sessions, engine, held, claim(person), claim(person)) == [str(share)] * 2
    assert _recorded(sessions, "share_claimed") - before == 1
    assert _at_once(sessions, engine, held, claim(other)) == [409]


def test_key_versions_of_a_vault_deleted_meanwhile(sessions, engine, person, monkeypatch):   # noqa: F811
    monkeypatch.setattr(ecc_router, "_ecc_rate_limit", lambda *a: None)
    with sessions() as db:
        vault = _vault(db, person)
        db.commit()
    ask = _asked(ecc_router.retire_dek_versions, person, vault_id=str(vault))
    gone = text(f"DELETE FROM vaults WHERE id = '{vault}'")
    held = f"SELECT 1 FROM vaults WHERE id = '{vault}'"
    assert _at_once(sessions, engine, held, ask, then=lambda on: on.execute(gone)) == [404]


def test_no_key_comes_after_the_last_question_before_an_accounts_deletion(sessions, engine, person):  # noqa: F811
    """The question holds the account's row, so a vault's key for it waits, and finds nobody once the row went. Without
    the lock the key came, went with the account, and the vault did not know that it owes a new one."""
    with sessions() as db:
        vault = _vault(db, _person(sessions))
        db.commit()
    with sessions() as db, sessions() as gives:
        ecc_router.no_key_came_meanwhile(db, person)
        gives.execute(text("SET LOCAL lock_timeout = '300ms'"))
        gives.add(m.VaultMemberKey(vault_id=vault, user_id=person, encrypted_dek="x", ephemeral_public_key="x"))
        with pytest.raises(OperationalError) as waits:
            gives.flush()
        assert waits.value.orig.pgcode == "55P03"


@pytest.mark.parametrize("how", ["accepted", "asked back"])
def test_a_contact_request_answered_as_its_sender_is_deleted(sessions, engine, person, how):  # noqa: F811
    """An acceptance had the request and waited for the account; the deletion had the account and waited for the
    request: the database ended one of the two, a 500. The acceptance waits first, and finds nobody. Asking back
    waits with nothing in its hands."""
    sender = _person(sessions)
    with sessions() as db:
        assert contacts.deliver(db, sender, person).outcome == contacts.DELIVERED
        request = db.query(m.ContactRequest.id).filter_by(from_user_id=sender).scalar()

    async def answer(db):
        if how == "accepted":
            return contacts.accept(db, person, request)
        return contacts.deliver(db, person, sender).outcome
    gone = text(f"DELETE FROM users WHERE id = '{sender}'")
    held = f"SELECT 1 FROM users WHERE id = '{sender}'"
    said = _at_once(sessions, engine, held, answer, then=lambda on: on.execute(gone))
    assert said == [None if how == "accepted" else contacts.ALREADY_ASKED]
    with sessions() as db:
        assert db.query(m.Contact).filter((m.Contact.user_a_id == person) | (m.Contact.user_b_id == person)).all() == []


@pytest.mark.parametrize("read", ["an attribute", "an answer's model"])
def test_a_record_refused_because_its_account_is_gone_leaves_the_request_busy(sessions, read):  # noqa: F811
    """The route goes on without its record, and the next thing it reads finds the session refused: answered as what
    was deleted meanwhile is, not as an error of the server."""
    from sqlalchemy.exc import PendingRollbackError
    who, now = _person(sessions), _person(sessions)
    with sessions() as db:
        other = db.get(m.User, now)
        db.query(m.User).filter_by(id=who).delete(synchronize_session=False)
        db.commit()                                                     # and what was read is read again
        db.add(m.AuditLog(action="x", status="success", user_id=who))
        with pytest.raises(IntegrityError):
            db.commit()
        with pytest.raises((PendingRollbackError, api.ValidationError)) as raised:
            other.username if read == "an attribute" else _Name.model_validate(other)
        assert api._what_another_did_meanwhile(raised.value) == api.GONE_MEANWHILE


def test_a_deletion_refused_because_something_names_the_row_is_an_error_of_the_server(sessions):   # noqa: F811
    """The database's same error the other way round: nothing went, and "busy, try again" would never come true.
    Mutation: the deletion not told apart in _was_refused_as_gone."""
    from sqlalchemy.exc import PendingRollbackError
    who = _person(sessions)
    with sessions() as db:
        share = _share(db, who)
        db.commit()
        tag = db.get(m.Share, share).tag_id
        me = db.get(m.User, who)
        db.expire(me)
        db.delete(db.get(m.ShareTag, tag))
        with pytest.raises(IntegrityError):
            db.commit()
        with pytest.raises(PendingRollbackError) as raised:
            me.username
        assert "ForeignKeyViolation" in str(raised.value)
        assert api._what_another_did_meanwhile(raised.value) is None


class _Name(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    username: str


def test_the_last_two_administrators_with_a_second_factor_reset_their_own(sessions, engine, monkeypatch):  # noqa: F811
    """Each counted the other, and none was left. Mutation: the turn taken out of the route."""
    monkeypatch.setattr(api, "_global_settings_blob", lambda db: {"mfa_mode": "required"})
    with sessions() as db:
        db.query(m.SecondFactorEnrollment).delete()
        db.commit()
    both = [_person(sessions, m.RoleEnum.ADMIN) for _ in range(2)]
    with sessions() as db:
        db.add_all(m.SecondFactorEnrollment(id=uuid.uuid4(), user_id=who, method="totp", status="active",
                                            confirmed_at=datetime.utcnow()) for who in both)
        db.commit()
    said = _at_once(sessions, engine, "SELECT 1 FROM second_factor_enrollments",
                    *[_asked(api.admin_reset_second_factor, who, user_id=who) for who in both])
    assert sorted(map(str, said)) == ["400", "done"]
    with sessions() as db:
        assert db.query(m.SecondFactorEnrollment).count() == 1


def test_a_link_to_a_note_deleted_meanwhile_is_recorded(sessions, engine, person, monkeypatch):  # noqa: F811
    with sessions() as db:
        note, tag = _one(m.Note, title="t")(db, person), uuid.uuid4()
        db.add(m.NoteLinkTag(id=tag, name=str(tag), is_active=True, auto_enroll_new_users=True, require_secret="none",
                             allowed_targets=["note"], min_token_len=6))
        db.commit()
    before = _recorded(sessions, "note_link_create")
    ask = _asked(api.create_note_link, person, payload=api.NoteLinkCreate(note_id=note, tag_id=tag, ttl_hours=24))
    gone = text(f"DELETE FROM notes WHERE id = '{note}'")
    held = f"SELECT 1 FROM users WHERE id = '{person}'"
    assert _at_once(sessions, engine, held, ask, then=lambda on: on.execute(gone)) == ["done"]
    assert _recorded(sessions, "note_link_create") - before == 1


def test_a_key_for_somebody_else_is_added_once(sessions, engine, person, monkeypatch):       # noqa: F811
    """The second was held as a second change of the account, for another administrator to approve."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_parse_ssh_public_key", lambda key: ("ssh-ed25519", key, "SHA256:" + key))
    me, _approver = (_person(sessions, m.RoleEnum.ADMIN) for _ in range(2))
    ask = _asked(api.add_ssh_key, me, user_id=person, body=api.SSHKeyCreate(name="k", public_key="ssh-ed25519 AAAA"))
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", ask, ask)
    assert sorted(map(str, said)) == ["409", "done"]
    with sessions() as db:
        assert db.query(m.UserSSHKey).filter_by(user_id=person).count() == 1
        assert db.query(m.CredentialChange).filter_by(target_user_id=person, status="held").count() == 0


def test_nobody_is_invited_who_was_deleted_meanwhile(sessions, engine, person, monkeypatch):  # noqa: F811
    """What the database refused was read as an invitation that another request had made: "invited"."""
    monkeypatch.setattr(ecc_router, "_ecc_rate_limit", lambda *a: None)
    monkeypatch.setattr(ecc_router.contacts, "reachable_account", lambda db, me, user_id, *a, **k: True)
    target = _person(sessions)
    with sessions() as db:
        vault = _vault(db, person)
        db.commit()

    async def invite(db):
        with pytest.raises(IntegrityError):                              # answered as busy by the application
            await _bare(ecc_router.invite_to_vault)(str(vault), ecc_router.ZKInviteRequest(user_id=target),
                                                     db.get(m.User, person), db)
        return "not invited"
    gone = text(f"DELETE FROM users WHERE id = '{target}'")
    held = f"SELECT 1 FROM users WHERE id = '{target}'"
    assert _at_once(sessions, engine, held, invite, then=lambda on: on.execute(gone)) == ["not invited"]


def test_a_persons_own_choice(sessions, engine, person, monkeypatch):                        # noqa: F811
    monkeypatch.setattr(api, "_privacy_refusal", lambda user: None)
    monkeypatch.setattr(api, "_privacy_answer", lambda db, user: {})
    before = _recorded(sessions, "privacy_changed")
    ask = _asked(api.update_account_privacy, person, payload=api.PrivacyUpdate(findable_by="nobody"))
    assert _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", ask, ask) == ["done", "done"]
    assert _recorded(sessions, "privacy_changed") - before == 1


def test_an_authenticator_app_is_set_up_once(sessions, engine, person, monkeypatch):         # noqa: F811
    told = []
    monkeypatch.setattr(api, "_factor_before_another_from_a_session", lambda *a: None)
    monkeypatch.setattr(api, "_session_still_stands_in_the_turn", lambda db, user, request: None)
    monkeypatch.setattr(api, "_sf_recovery_remaining", lambda db, user_id: 10)
    monkeypatch.setattr(api, "_passkey_notice", lambda *a, **k: told.append(1))
    monkeypatch.setattr(api, "_revoke_sessions", lambda *a, **k: 0)
    with sessions() as db:
        db.add(m.SecondFactorEnrollment(id=uuid.uuid4(), user_id=person, method="totp", status="unconfirmed",
                                        confirmed_at=datetime.utcnow()))
        db.commit()

    async def ask(db):
        await _bare(api.acknowledge_recovery_codes)(_request(), (db.get(m.User, person), None), db)
        return "done"
    before = _recorded(sessions, "second_factor_enrolled")
    held = f"SELECT 1 FROM second_factor_enrollments WHERE user_id = '{person}'"
    assert sorted(map(str, _at_once(sessions, engine, held, ask, ask))) == ["409", "done"]
    assert _recorded(sessions, "second_factor_enrolled") - before == 1 and told == [1]


@pytest.fixture
def group(sessions, monkeypatch):                                                            # noqa: F811
    monkeypatch.setattr(chat, "_gate", lambda *a: None)
    owner, other = _person(sessions), _person(sessions)
    with sessions() as db:
        kept_chats.install(db)
        db.add(m.ChatConversation(id=(one := uuid.uuid4()), kind=chat.GROUP))
        db.flush()
        db.add_all(m.ChatMember(conversation_id=one, user_id=who, place=place)
                   for who, place in ((owner, "owner"), (other, "member")))
        db.commit()
    return one, owner, other


def _said_in_a_chat(ask):
    async def one(db):
        try:
            return ask(db)
        except chat.ChatError as refused:
            return refused.status
    return one


def test_a_group_is_left_once(sessions, engine, group):                                      # noqa: F811
    one, owner, other = group
    ask = _said_in_a_chat(lambda db: chat.leave(db, db.get(m.User, owner), one) or "left")
    said = _at_once(sessions, engine, f"SELECT 1 FROM chat_conversations WHERE id = '{one}'", ask, ask)
    assert sorted(map(str, said)) == ["404", "left"]
    with sessions() as db:
        assert db.query(m.ChatMessage).filter_by(conversation_id=one).count() == 1           # one line that says so
        assert [r.user_id for r in db.query(m.ChatMember).filter_by(conversation_id=one)] == [other]


def test_a_message_is_written_once(sessions, engine, group):                                 # noqa: F811
    one, owner, _other = group
    ask = _said_in_a_chat(lambda db: chat.post(db, db.get(m.User, owner), one, "hello", client_id="a" * 12).made)
    said = _at_once(sessions, engine, f"SELECT 1 FROM chat_conversations WHERE id = '{one}'", ask, ask)
    assert sorted(said) == [False, True]


def test_a_message_is_deleted_for_everyone_once(sessions, engine, group):                    # noqa: F811
    one, owner, _other = group
    with sessions() as db:
        message = chat.post(db, db.get(m.User, owner), one, "hello", client_id="b" * 12).message.id
        db.commit()
    ask = _said_in_a_chat(lambda db: chat.delete(db, db.get(m.User, owner), message, "everyone") and "deleted")
    said = _at_once(sessions, engine, f"SELECT 1 FROM chat_messages WHERE id = '{message}'", ask, ask)
    assert sorted(map(str, said)) == ["409", "deleted"]


@pytest.mark.parametrize("kind", ["note_public_links", "public_links", "receivers"])
def test_a_copy_of_a_links_address_is_stored_once(sessions, engine, person, monkeypatch, kind):  # noqa: F811
    monkeypatch.setattr(api, "_valid_link_token_copy", lambda blob: True)
    with sessions() as db:
        link = {"note_public_links": _note_link, "public_links": _public_link, "receivers": _receiver}[kind](db, person)
        db.commit()
        address = db.get(m.Receiver, link).token_hash if kind == "receivers" else None

    def store(blob):
        async def one(db):
            if kind == "receivers":
                return api._store_receiver_token_copy(db, db.get(m.Receiver, link),
                                                      SimpleNamespace(token_enc=blob, token_hash=address))
            model = m.NoteLink if kind == "note_public_links" else m.PublicLink
            return api._store_link_token_copy(db, db.get(model, link), blob)
        return one
    said = _at_once(sessions, engine, f"SELECT 1 FROM {kind} WHERE id = '{link}'", store("first"), store("second"))
    assert sorted(map(str, said)) == ["409", "{'stored': True}"]
    with sessions() as db:
        kept = db.execute(text(f"SELECT token_enc FROM {kind} WHERE id = '{link}'")).scalar()
        assert kept == ("first" if said[1] == 409 else "second")


def test_the_choice_about_notices_is_kept_by_both(sessions, engine, person, monkeypatch):    # noqa: F811
    """Neither found a row to change, and each made one: the second changes the first's."""
    monkeypatch.setattr(push_router, "_refused", lambda user: None)
    monkeypatch.setattr(push_router, "_charge", lambda *a: None)
    monkeypatch.setattr(push_notices, "state", lambda *a: {})

    def ask(hide):
        async def one(db):
            return push_router.push_settings_put(push_router.SettingsIn(hide_names=hide), db.get(m.User, person),
                                                 db) == {}
        return one
    assert _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", ask(True), ask(False)) == [True] * 2


def test_whether_others_see_one_online_is_changed_once(sessions, engine, person, monkeypatch):  # noqa: F811
    monkeypatch.setattr(chat_router, "_ready", lambda user: None)
    monkeypatch.setattr(chat_router, "_charge", lambda user, limit: None)
    before = _recorded(sessions, "privacy_changed")
    ask = _asked(chat_router.update_my_chat, person, body=chat_router.MyChat(show_online=False))
    assert _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", ask, ask) == ["done", "done"]
    assert _recorded(sessions, "privacy_changed") - before == 1


def test_the_notice_of_the_recording_levels_is_read_once(sessions, engine, person, monkeypatch):  # noqa: F811
    monkeypatch.setattr(recording_notice_router.ap, "read_latest", lambda db: SimpleNamespace(version=5))
    before = _recorded(sessions, "privacy_notice_seen")
    ask = _asked(recording_notice_router.recording_seen, person, body=recording_notice_router.Seen(version=5))
    assert _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", ask, ask) == ["done", "done"]
    assert _recorded(sessions, "privacy_notice_seen") - before == 1


def test_the_notices_of_compliance_access_are_read_once(sessions, engine, person):            # noqa: F811
    with sessions() as db:
        db.add_all(m.ComplianceNoticeOutbox(user_id=person, kind="reveal", dedup_key=str(uuid.uuid4())) for _ in "ab")
        db.commit()

    async def ask(db):
        count = owner_access.mark_seen(db, db.get(m.User, person))
        db.commit()
        return count
    said = _at_once(sessions, engine, f"SELECT 1 FROM compliance_notice_outbox WHERE user_id = '{person}'", ask, ask)
    assert sorted(said) == [0, 2]


def _passkey(sessions, whose, **more):                                                       # noqa: F811
    with sessions() as db:
        db.add(m.WebAuthnCredential(id=(key := uuid.uuid4()), user_id=whose, credential_id=key.bytes,
                                    public_key_cose=b"k", cose_alg=-7, **more))
        db.commit()
    return key


def test_somebody_elses_passkey_is_removed_once(sessions, engine, person):                   # noqa: F811
    """The second found the key while it stood, and asked another administrator to approve that it be removed."""
    mine, _another = _person(sessions, m.RoleEnum.ADMIN), _person(sessions, m.RoleEnum.ADMIN)
    key = _passkey(sessions, person)
    ask = _asked(api.admin_remove_passkey, mine, user_id=person, passkey_id=key)
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", ask, ask)
    assert sorted(map(str, said)) == ["404", "done"]
    with sessions() as db:
        changes = db.query(m.CredentialChange).filter_by(target_user_id=person).all()
        assert [c.status for c in changes] == ["made"]


def test_a_passkey_is_confirmed_once(sessions, engine, person, monkeypatch):                 # noqa: F811
    key = _passkey(sessions, person, provisional_until=SOON)
    monkeypatch.setattr(api, "_passkey_vouchers", lambda *a: True)
    monkeypatch.setattr(api, "_sf_requirement_for", lambda *a: ({"must_enroll": False}, True))
    monkeypatch.setattr(api, "_current_session_hash", lambda request: None)
    monkeypatch.setattr(api, "_authenticator_app_older_than", lambda *a: True)
    monkeypatch.setattr(second_factor, "consume_step_up_receipt_detail", lambda *a, **k: "totp")
    before = _recorded(sessions, "passkey_confirmed")
    ask = _asked(api.confirm_my_passkey, person, passkey_id=key)
    held = f"SELECT 1 FROM webauthn_credentials WHERE id = '{key}'"
    assert _at_once(sessions, engine, held, ask, ask) == ["done", "done"]
    assert _recorded(sessions, "passkey_confirmed") - before == 1


def test_of_two_reset_links_made_at_once_one_is_left(sessions, engine, person, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "_reset_pepper", lambda: "p" * 64)

    async def ask(db):
        return bool(api._mint_reset_link(db, db.get(m.User, person), "", created_by_id=person))
    assert _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", ask, ask) == [True, True]
    with sessions() as db:
        assert db.query(m.PasswordResetToken).filter_by(user_id=person, consumed_at=None).count() == 1


def test_an_expected_detection_is_removed_once(sessions, engine):                            # noqa: F811
    me, before = _person(sessions, m.RoleEnum.ADMIN), _recorded(sessions, tripwire_expected.REMOVED)
    with sessions() as db:
        db.add(m.TripwireExpected(id=(entry := uuid.uuid4()), detector="d", match={}, reason="r", created_by=me,
                                  expires_at=SOON))
        db.commit()

    async def ask(db):
        done = tripwire_expected.remove(db, entry, actor=db.get(m.User, me))
        db.commit()
        return done
    said = _at_once(sessions, engine, f"SELECT 1 FROM tripwire_expected WHERE id = '{entry}'", ask, ask)
    assert sorted(said) == [False, True] and _recorded(sessions, tripwire_expected.REMOVED) - before == 1


@pytest.mark.parametrize("was, asked", [("enabled", "disabled"), ("disabled", "enabled")])
def test_a_sign_in_provider_is_turned_on_or_off_once(sessions, engine, monkeypatch, was, asked):  # noqa: F811
    told = []
    monkeypatch.setattr(sso_providers_router, "_step_up", lambda *a: None)
    monkeypatch.setattr(sso_providers_router, "_refuse_locked", lambda: None)
    monkeypatch.setattr(sso_providers_router.providers, "enable_refusal", lambda db, row: None)
    monkeypatch.setattr(sso_providers_router, "_tell_administrators", lambda *a: told.append(a))
    me, before = _person(sessions, m.RoleEnum.ADMIN), _recorded(sessions, "sso_provider_updated")
    with sessions() as db:
        db.add(m.SsoProvider(id=(one := uuid.uuid4()), name=str(one), kind="oidc", state=was))
        db.commit()

    async def ask(db):
        return sso_providers_router.set_provider_state(
            str(one), sso_providers_router.ProviderState(state=asked), _request(), db.get(m.User, me), db)["changed"]
    said = _at_once(sessions, engine, f"SELECT 1 FROM sso_providers WHERE id = '{one}'", ask, ask)
    assert sorted(said) == [False, True] and len(told) == 1
    assert _recorded(sessions, "sso_provider_updated") - before == 1


def test_a_channel_is_marked_internal_once(sessions, engine, person, monkeypatch):           # noqa: F811
    """Both say so, and the record says of the second that the channel was that already."""
    monkeypatch.setattr(rooms, "refusal", lambda user, **k: None)
    monkeypatch.setattr(rooms, "creation_refusal", lambda db, me: None)
    monkeypatch.setattr(rooms_router, "_charge", lambda user, limit: None)
    monkeypatch.setattr(rooms_router, "_nudge_channel", lambda *a: None)
    with sessions() as db:
        kept_chats.install(db)
        me = db.get(m.User, person)
        room = rooms.create(db, me, "A room").id
        channel = rooms.create_channel(db, me, room, "A channel").id
    ask = _asked(rooms_router.change_channel, person, room_id=str(room), channel_id=str(channel),
                 body=rooms_router.ChannelChange(internal_only=True))
    held = f"SELECT 1 FROM chat_conversations WHERE id = '{channel}'"
    assert _at_once(sessions, engine, held, ask, ask) == ["done", "done"]
    with sessions() as db:
        rows = db.query(m.AuditLog).filter_by(action="room_channel_changed", resource_id=str(room)).all()
        assert sorted(row.details["was_internal_only"] for row in rows) == [False, True]


def test_as_it_stands_reads_the_row_again_and_locks_it(sessions, engine, person):            # noqa: F811
    with sessions() as db, sessions() as other:
        mine = db.get(m.User, person)
        other.query(m.User).filter_by(id=person).update({"is_locked": True})
        other.commit()
        assert not mine.is_locked and one_at_a_time.as_it_stands(db, mine) is mine and mine.is_locked
        assert other.query(m.User.id).filter_by(id=person).with_for_update(skip_locked=True, key_share=True).all() == []
        db.rollback()
        other.query(m.User).filter_by(id=person).delete()
        other.commit()
        assert one_at_a_time.as_it_stands(db, mine, to_delete=True) is None
