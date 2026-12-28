"""Copies of encrypted notes, sent from one person to another (docs/design/vault-note-encryption-v1.md, section 4.4).

The sender's browser makes the copy: a note of its own, its text sealed as the recipient's and its key wrapped for the
recipient's encryption key. The server opens neither. What it can check is the form, and that both people's keys are
the ones their accounts have; a wrap for another key would leave the recipient a note that never opens.

A copy stands under "Sent to me" until its recipient adds it to their notes, which seals it anew as their own. Until
then its key is wrapped as a copy's (note_encryption.is_copy), and whoever opens it needs the sender's public key too:
they take it from people() by the id of the person they show as the sender, never from beside the copy.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
from typing import Dict, List, Optional, Sequence

PEOPLE_AT_ONCE = 50
LIMIT, WINDOW = 60, 60          # requests, seconds: as the search whose answer they go with


def _keys(db, ids) -> dict:
    """The key pair of each of ``ids`` who has one, with the public half as a wrap has it."""
    from app.core.models import UserKeyPair
    from app.services import zk_key_proof
    found = {}
    for pair in db.query(UserKeyPair).filter(UserKeyPair.user_id.in_(ids)) if ids else ():
        with contextlib.suppress(zk_key_proof.MalformedProof):          # no key anybody can use is none
            found[pair.user_id] = (pair, zk_key_proof.public_point(pair.public_key))
    return found


def _name_of(point: bytes) -> str:
    return hashlib.sha384(point).hexdigest()


def key_of(db, user_id) -> Optional[str]:
    """How a note names the encryption key of this account (the SHA-384 of its public half), or None without one."""
    found = _keys(db, [user_id]).get(user_id)
    return found and _name_of(found[1])


def people(db, me, ids: Sequence, *, scope: Optional[str] = None) -> List[Dict]:
    """What ``me``'s browser needs to know of each of ``ids``, in one look at that person: ``may``, whether ``me`` may
    send them a note, and of those, and of whoever sent ``me`` an encrypted note that still waits under "Sent to me",
    the name and the public encryption key, null for somebody without one. Of anybody else nothing, for every reason
    alike. Whether a key was set up soon after an administrator changed the account (as the share dialog shows it) is
    said of the people ``me`` may send to and could choose there: their contacts, and those the deployment's ``scope``
    of the people search (directory_search_scope) has for them. Nobody from outside chooses anybody."""
    from app.core import contacts
    from app.core.models import Note, User
    ids = list(dict.fromkeys(ids))
    policy = contacts.policy(db)
    may = contacts.may_reach(db, me, ids, policy, standing=True) - {str(me.id)}
    shown = set() if contacts.may_use(me) else contacts.may_reach(
        db, me, may, policy, standing=True, scope=scope, exempt=contacts.contact_exists(me.id, User.id))
    sent = {str(row[0]) for row in db.query(Note.sent_from_user_id).filter(
        Note.owner_id == me.id, Note.sealed_at.isnot(None), Note.adopted.is_(False),
        Note.sent_from_user_id.in_(ids)).distinct()}
    known = [one for one in ids if str(one) in may or str(one) in sent]
    names = {row.id: row.username for row in db.query(User.id, User.username).filter(User.id.in_(known))} \
        if known else {}
    keys = _keys(db, known)
    found = []
    for one in ids:
        pair, point = keys.get(one, (None, None))
        found.append({"id": str(one), "may": str(one) in may, "name": names.get(one),
                      "public_key": base64.b64encode(point).decode("ascii") if point else None,
                      "key_sha384": _name_of(point) if point else None,
                      "registered_after_admin_change":
                          pair.registered_after_admin_change if point and str(one) in shown else None})
    return found
