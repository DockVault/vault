"""What was added to an account while somebody else may have known its password, and goes on signing in without it.

A promotion takes such a password back (api_server._take_back_password_at_promotion). A passkey, an authenticator app,
an SSH key, a temporary credential, a device or a provider's sign-in that came to the account in that time stays, and
may be of whoever knew the password: the administrator who promotes is told of each (:func:`found`), and they go with
the password unless that administrator keeps them (api_server._take_what_was_added). The time is
password_origin.known_since. Reads only.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, NamedTuple, Optional, Tuple

AUTHENTICATOR, RECOVERY_CODES, PASSKEY = "authenticator", "recovery_codes", "passkey"
SSH_KEY, TEMPORARY_CREDENTIAL, DEVICE, PROVIDER = "ssh_key", "temporary_credential", "device", "provider"
SECOND_FACTORS = (AUTHENTICATOR, RECOVERY_CODES, PASSKEY)
NAMES = {AUTHENTICATOR: "authenticator app", RECOVERY_CODES: "recovery codes", PASSKEY: "passkey",
         SSH_KEY: "SSH key", TEMPORARY_CREDENTIAL: "temporary credential", DEVICE: "device",
         PROVIDER: "sign-in through"}


class Added(NamedTuple):
    kind: str
    id: object
    name: str
    at: Optional[datetime]
    provider: object = None         # whose sign-in it is, of a PROVIDER's

    def in_words(self) -> str:
        """For a sentence: what it is, its name, and the day it was added."""
        from app.api.api_server import _cc_date
        named = f'{NAMES[self.kind]} "{self.name}"' if self.name else NAMES[self.kind]
        return f"{named} ({_cc_date(self.at)})" if self.at else named


def found(db, user, since: Optional[datetime] = None) -> List[Added]:
    """What came to the account of ``user`` from ``since`` on and is still there; without it all there is, what bears
    no date with it."""
    from sqlalchemy import func
    from app.core import temp_cred_slot
    from app.core.models import (AuditLog, Device, ExternalIdentity, SecondFactorEnrollment, SecondFactorRecoveryCode,
                                 SsoProvider, TemporaryCredential, UserSSHKey, WebAuthnCredential)

    def of(model, *more):
        return db.query(model).filter(model.user_id == user.id, *more)

    def then(column):
        return () if since is None else (column >= since,)
    app_since = func.coalesce(SecondFactorEnrollment.confirmed_at, SecondFactorEnrollment.created_at)
    apps = [Added(AUTHENTICATOR, e.id, "", e.confirmed_at or e.created_at) for e in
            of(SecondFactorEnrollment, SecondFactorEnrollment.status == "active", *then(app_since))]
    codes = of(SecondFactorRecoveryCode, *then(SecondFactorRecoveryCode.created_at)).order_by(
        SecondFactorRecoveryCode.created_at).first() if not apps else None       # else they come with the app
    keys = of(WebAuthnCredential, WebAuthnCredential.retired_at.is_(None), *then(WebAuthnCredential.created_at))
    ssh = of(UserSSHKey, *then(UserSSHKey.created_at))
    temporary = of(TemporaryCredential, TemporaryCredential.device_id.is_(None),
                   *then(TemporaryCredential.created_at),
                   *temp_cred_slot.outstanding_conditions(TemporaryCredential, datetime.utcnow()))
    # A device restored in that time has a secret that was shown then, as a new one's is.
    restored = {row.resource_id for row in db.query(AuditLog.resource_id).filter(
        AuditLog.action == "device_restore", AuditLog.user_id == user.id, AuditLog.timestamp >= since)} if since else ()
    devices = [d for d in of(Device, Device.is_active.is_(True))
               if since is None or (d.created_at is not None and d.created_at >= since) or str(d.id) in restored]
    linked = (db.query(ExternalIdentity, SsoProvider)
              .join(SsoProvider, SsoProvider.id == ExternalIdentity.provider_id)
              .filter(ExternalIdentity.user_id == user.id, *then(ExternalIdentity.linked_at)))
    return (apps + ([Added(RECOVERY_CODES, codes.id, "", codes.created_at)] if codes else [])
            + [Added(PASSKEY, k.id, k.label or "", k.created_at)
               for k in keys.order_by(WebAuthnCredential.created_at)]
            + [Added(SSH_KEY, k.id, k.name or "", k.created_at) for k in ssh.order_by(UserSSHKey.created_at)]
            + [Added(TEMPORARY_CREDENTIAL, c.id, c.temp_username or "", c.created_at)
               for c in temporary.order_by(TemporaryCredential.created_at)]
            + [Added(DEVICE, d.id, d.label or "", d.created_at) for d in devices]
            + [Added(PROVIDER, i.id, (p.label or p.name or "") + (f": {i.email_at_link}" if i.email_at_link else ""),
                     i.linked_at, p.id) for i, p in linked])


def the_rest(db, user, added) -> List[Tuple[Added, bool]]:
    """What signs in to the account of ``user`` beside ``added`` (:func:`found`): it came before that time, or there
    is no such time. It stays at a promotion, and whoever promotes is told of it. With each, whether it came in such a
    time that is over (:func:`of_the_time_before`)."""
    def same(one):
        return one.kind, None if one.kind == RECOVERY_CODES else one.id      # one set of codes at a time
    named, then = {same(one) for one in added}, {same(one) for one in of_the_time_before(db, user)}
    return [(one, same(one) in then) for one in found(db, user) if same(one) not in named]


def of_the_time_before(db, user) -> List[Added]:
    """What came to the account while somebody else may have known its password and is still there, once that time is
    over (password_origin.known_since says None): until 14 days after the person's first password of their own."""
    from datetime import timedelta
    from app.core import password_origin
    since = getattr(user, "password_known_since", None)
    ended = getattr(user, "password_set_by_other_ended_at", None)
    if since is None or ended is None or password_origin.known_since(user) is not None:
        return []
    until = ended + timedelta(days=password_origin.ENDED_WINDOW_DAYS)
    return [one for one in found(db, user, since) if one.at is None or one.at <= until]


def hold(db, user) -> None:
    """The rows a removal writes, locked before the account's sessions end, in the order the ends of a device and of a
    credential take them (app/services/sign_in.py, the order of the locks): the account's, its devices', its temporary
    credentials'. With the account's turn held, in the promotion's transaction."""
    from app.core import temp_cred_slot
    from app.core.models import Device, TemporaryCredential, User
    db.query(User.id).filter(User.id == user.id).with_for_update(key_share=True).first()
    db.query(Device.id).filter(Device.user_id == user.id, Device.is_active.is_(True)).order_by(
        Device.id).with_for_update().all()
    theirs = db.query(TemporaryCredential.id).filter(TemporaryCredential.user_id == user.id,
                                                     TemporaryCredential.is_active.is_(True))
    temp_cred_slot.before_their_sessions(db, TemporaryCredential, [i for (i,) in theirs])


def said(items, at_most: int = 12) -> str:
    """``items`` as one list in a sentence, no longer than a notice can be."""
    words = [item.in_words() for item in items[:at_most]]
    if len(items) > at_most:
        words.append(f"{len(items) - at_most} more")
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1] if words else ""
