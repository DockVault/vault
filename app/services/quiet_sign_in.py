"""A sign-in through an identity provider that the browser makes by itself.

Somebody opens the vault after their last session has run out, in a browser whose last sign-in came through an identity
provider. The page asks that provider, with nothing pressed, whether it still knows the person (``prompt=none``: the
provider shows nothing, it lets the person in or says that it cannot). A no is the ordinary sign-in page, without a
word. Off as shipped; an administrator turns it on for one provider (``sso_quiet_sign_in``, app/core/sso_policy.py).

What the page needs for it is a note (:func:`write`): which provider, which linked identity and account, which sign-in
it was, how many times the account's sessions had been ended as a whole, and when. The page asks for it once it is
signed in (``GET /auth/sso/quiet``, where ``GET /auth/session`` says that there is one), keeps it, and hands it in with a
quiet start (``POST /auth/sso/{provider}/quiet``). The page holds it itself, and not in a cookie no script reads, so that
a press on "Sign out" takes it away at once, whether or not the vault can be reached. It is no secret and opens nothing:
whoever has a copy can ask the provider about that person in a browser the provider knows them in, and learns the
person's address there (the start names it to the provider). It is signed, so that nobody can name an account of their
choice.

The sign-out ends the note at the vault too (:func:`over`), and so does the next sign-in that comes of it: a browser that
is stopped in the seconds after a press may come back with what it held before. That is kept in the cache alone, for as
long as a note is good. A cache that was emptied (an update, a restart of the host) has lost it, so a note from before
that is good for nothing, and the person presses once.

A quiet sign-in lets in the person of the note and nobody else (:func:`person_of`, asked at the start and again of
the provider's answer, before anything is written about anybody). It makes no account, links nothing and accepts no
invitation. It is not for an account that reaches other people's vaults by its standing (an administrator, an auditor:
app/core/privileged_accounts.py), nor for a temporary credential, nor for the administration on demand.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import time
import uuid
from dataclasses import dataclass
from typing import Optional, Tuple

from app.core import sso_state

log = logging.getLogger(__name__)

# The note's life, from the last sign-in through the provider. The provider's own sign-in decides before that.
NOTE_SECONDS = 30 * 24 * 3600
# Quiet starts are counted apart from the pressed ones (START_LIMIT, app/api/sso_router.py): a company opens its vault
# from one address in the morning, and none of that may use up the presses. One browser's own are few.
WINDOW_SECONDS = 300
LIMIT_FOR_AN_ADDRESS = 600
LIMIT_FOR_A_NOTE = 10

# The one answer to a start the note is good for nothing at, whatever the cause.
NOT_OFFERED = "not_by_itself"
NOT_OFFERED_WORDS = "This browser cannot be signed in automatically. Sign in as you usually do."

_LABEL = b"dockvault quiet sign-in note v1"
_MOST = 1024


@dataclass(frozen=True)
class Note:
    provider_id: str
    identity_id: str
    user_id: str
    sign_in: str           # the sign-in it was written for, as the session's token names it (sign_in_id)
    ended: int             # users.sessions_ended as it was: any end of all the account's sessions since makes it void
    at: int

    def for_the_state(self) -> dict:
        """What the sign-in's state keeps of it, for the callback (:func:`of_the_state`)."""
        return {"provider_id": self.provider_id, "identity_id": self.identity_id, "user_id": self.user_id,
                "sign_in": self.sign_in, "ended": self.ended, "at": self.at}


def _key() -> bytes:
    from app.core.config import settings
    secret = (getattr(settings, "encryption_key", "") or "").strip().encode("utf-8")
    if not secret:
        raise ValueError("no ENCRYPTION_KEY")
    return hmac.new(secret, _LABEL, hashlib.sha256).digest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _from_b64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def _checked(held) -> Optional[Note]:
    if not isinstance(held, dict):
        return None
    try:
        ids = [str(uuid.UUID(held[name])) for name in ("provider_id", "identity_id", "user_id")]
        sign_in, ended, at = held["sign_in"], held["ended"], held["at"]
    except (KeyError, ValueError, TypeError, AttributeError):
        return None
    if any(isinstance(n, bool) or not isinstance(n, int) for n in (ended, at)):
        return None
    if not isinstance(sign_in, str) or not 0 < len(sign_in) <= 64:
        return None
    return Note(*ids, sign_in=sign_in, ended=ended, at=at)


def write(identity, user, sign_in_id: str, *, now: Optional[float] = None) -> str:
    """The note of the finished sign-in ``sign_in_id`` of ``user`` through ``identity``, for the page to keep."""
    from app.services import sign_in
    note = Note(provider_id=str(identity.provider_id), identity_id=str(identity.id), user_id=str(user.id),
                sign_in=sign_in_id, ended=sign_in.as_read(user), at=int(time.time() if now is None else now))
    body = json.dumps(note.for_the_state(), separators=(",", ":")).encode("utf-8")
    return _b64(body) + "." + _b64(hmac.new(_key(), body, hashlib.sha256).digest())


def read(text, provider_id, *, now: Optional[float] = None) -> Optional[Note]:
    """The note a page handed in for a start at ``provider_id``, or None: not signed by this vault, for another
    provider, or older than :data:`NOTE_SECONDS`."""
    if not isinstance(text, str) or len(text) > _MOST or text.count(".") != 1:
        return None
    try:
        body, seal = (_from_b64(part) for part in text.split("."))
        if not hmac.compare_digest(seal, hmac.new(_key(), body, hashlib.sha256).digest()):
            return None
        note = _checked(json.loads(body))
    except (binascii.Error, ValueError, UnicodeError):
        return None
    now = time.time() if now is None else now
    if note is None or note.provider_id != str(provider_id) or not -300 <= now - note.at <= NOTE_SECONDS:
        return None
    return note


def of_the_state(login) -> Optional[Note]:
    """The note a quiet sign-in was started with, from its state."""
    extras = getattr(login, "extras", None)
    return _checked(extras.get("quiet")) if isinstance(extras, dict) else None


def of_the_code(handover) -> Optional[Note]:
    """The same, from the one-time code the sign-in came back with (app/core/sign_in_codes.py)."""
    return _checked(handover.quiet)


def over(sign_in_id) -> None:
    """The person signed out of ``sign_in_id``, or its note has brought them back in: from now on the note is good for
    nothing, whoever still holds it. Best effort: without the cache the page's own forgetting stands alone."""
    if not isinstance(sign_in_id, str) or not sign_in_id:
        return
    try:
        sso_state.end_quiet(sign_in_id, NOTE_SECONDS + 600)
    except sso_state.Unavailable:
        log.warning("the cache could not be told that a browser is not to sign its last person in by itself")


def signed_out(payload) -> None:
    """:func:`over` for the session a sign-out names (its token's claims), where a provider's sign-in made it."""
    if isinstance(payload, dict) and payload.get("idp"):
        over(payload.get("sign_in_id"))


def offered(db, row, user) -> bool:
    """Whether ``user`` may be signed in by itself through ``row`` at all: the provider is on, with its switch, and
    the account is an ordinary one that can sign in."""
    from app.core import privileged_accounts
    from app.services import sso_sign_in as sso
    if row is None or sso.usable_for(row, sso_state.QUIET) is not None:
        return False
    if not sso.policy_of(row)["sso_quiet_sign_in"]:
        return False
    return sso.account_usable(user) and privileged_accounts.kind(db, user) is None


def person_of(db, row, note: Optional[Note]) -> Optional[Tuple[object, object]]:
    """``(identity, account)`` of ``note`` as they stand now, or None when the note is good for nothing any more: the
    link is gone, all the account's sessions were ended since, a quiet sign-in is not offered to it, or the person signed
    out. Raises ``sso_state.Unavailable`` where the last of these cannot be told."""
    from app.core.models import ExternalIdentity, User
    from app.services import sign_in
    if note is None or row is None or note.provider_id != str(row.id):
        return None
    identity = db.query(ExternalIdentity).filter(ExternalIdentity.id == uuid.UUID(note.identity_id)).first()
    if identity is None or str(identity.provider_id) != note.provider_id or str(identity.user_id) != note.user_id:
        return None
    user = db.query(User).filter(User.id == uuid.UUID(note.user_id)).first()
    if user is None or sign_in.as_read(user) != note.ended or not offered(db, row, user):
        return None
    if sso_state.quiet_is_over(note.sign_in, note.at):
        return None
    return identity, user


def answers_for(db, row, login, answer) -> bool:
    """Whether the provider's verified ``answer`` is the person the quiet sign-in ``login`` was started for. Asked
    before the callback judges or writes anything: a colleague who is signed in at the provider in this browser is
    nobody this sign-in is about, and nothing is written about them."""
    from app.services import sso_sign_in as sso
    try:
        found = person_of(db, row, of_the_state(login))
    except sso_state.Unavailable:
        return False
    if found is None:
        return False
    known = sso.known_identity(db, row, answer)
    return known is not None and str(known.id) == str(found[0].id)
