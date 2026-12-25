"""The offer of a passkey right after a sign-in with a password: who gets it, when it comes again, and its ticket.

"Sign in with one touch next time": a quiet card on the page (static/js/passkey-offer.js). A passkey made from it is
one its owner may use and is never asked for after the password (its row says so: asked_after_password), so the
password goes on working by itself. The routes are in app/api/passkey_offer_router.py.

**The ticket.** Registering a first passkey asks for the password (_passkey_first_proof), and straight after a sign-in
that is the same question twice. So the page asks once whether there is an offer, and the answer carries a ticket that
stands in for that proof at POST /users/me/passkeys/register/options:

- given only within MOST_SECONDS_SINCE_SIGN_IN of a sign-in in which the password was typed, once for each sign-in: a
  session somebody gets hold of later gives none;
- bound to that session and its account, spent by its first use, right or wrong, and good for nothing else;
- gone after TICKET_SECONDS, and AFTER_SHOWN_SECONDS after the page says the card is on the screen. The card may wait
  behind the welcome tour, and whoever sits down at a page left open finds a card whose ticket has ended.

**Who.** Only an account that owes nothing after its password. One that owes a code or a passkey guards its factors with
it: whoever got one password and one code out of its owner would otherwise be handed, with the same code, a passkey
that lasts. Such a person adds a passkey under Your account, where the factor is asked for.

Kept in Redis alone, behind the shared outage guard: without it nothing is offered, and nobody is told.

**When again.** A card that was on the screen counts as "Not now", pressed or not, so whoever pays it no heed is left in
peace too: it comes again after AGAIN_AFTER_DAYS days, TIMES times in all. "Don't ask again" is for good. Both are kept
with the account's preferences (``passkey_offer``: ``later-<times>-<day>`` or ``never``), so they hold on every device of
the person's. A passkey made from it takes "later" away: their other devices are offered one too.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from datetime import date
from typing import Mapping, Optional

from app.core import webauthn_challenges, webauthn_settings

PREFERENCE = "passkey_offer"
LATER, NEVER = "later", "never"
SHAPE = re.compile(r"never|later-[1-9]-\d{4}-\d{2}-\d{2}")
AGAIN_AFTER_DAYS = 30
TIMES = 3

MOST_SECONDS_SINCE_SIGN_IN = 60
TICKET_SECONDS = 30 * 60
AFTER_SHOWN_SECONDS = 10 * 60
ASKED_PREFIX = "passkey_offer:asked:"
TICKET_PREFIX = "passkey_offer:ticket:"
_TICKET_SHAPE = re.compile(r"[0-9a-f]{64}")


# --------------------------------------------------------------------------- when again

def after_not_now(kept: Optional[str], today: date) -> str:
    """What is kept when the card was on the screen ``today``, or "Not now" was pressed, over what was ``kept``. Before
    it may come again it is the same card, however long it stood there, and "Don't ask again" stays."""
    if kept == NEVER:
        return NEVER
    times, day = _times_and_day(kept)
    if day is not None and (today - day).days < AGAIN_AFTER_DAYS:
        return kept
    return f"{LATER}-{min(times + 1, TIMES)}-{today.isoformat()}"


def due(kept: Optional[str], today: date) -> bool:
    """Whether what the person answered so far leaves room for the card ``today``."""
    if kept == NEVER:
        return False
    times, day = _times_and_day(kept)
    return day is None or (times < TIMES and (today - day).days >= AGAIN_AFTER_DAYS)


def _times_and_day(kept: Optional[str]) -> tuple:
    if not isinstance(kept, str) or not SHAPE.fullmatch(kept) or kept == NEVER:
        return 0, None
    _word, times, day = kept.split("-", 2)
    try:
        return int(times), date.fromisoformat(day)
    except ValueError:
        return 0, None


# --------------------------------------------------------------------------- who

def for_account(db, user) -> bool:
    """Whether ``user`` is one whose passkey, taken from the offer, would be the whole of the next sign-in: the role
    lets a passkey in alone, no rule asks for every key of the account after the password, and the account signs in
    with a password of its own, which is enough by itself. And whether a passkey can be made here at all."""
    from app.core.active_factors import active_factors
    from app.services import sign_in, sso_freshness
    return (webauthn_settings.enabled() and webauthn_settings.offers() and webauthn_settings.passkeys_can_be_made()
            and webauthn_settings.role_name(user) in webauthn_settings.sign_in_roles()
            and not getattr(user, "_is_temp_session", False)
            and sign_in.has_a_password_it_can_type(user)
            and not webauthn_settings.every_key_is_asked_for(db, user)
            # ...nor would, the day a requirement that was lifted for this account applies again.
            and not webauthn_settings.role_is_named(user)
            and sso_freshness.held_to_a_provider(db, user) is None
            and not active_factors(db, user.id).owed_after_password)


def fresh_from_the_password(claims: Mapping, now: Optional[float] = None) -> bool:
    """Whether a session's token says that its sign-in ended just now and that the password was typed at it. A token
    that names no proofs (an older release's) says nothing about either."""
    from app.services import sign_in
    signed_in_at = claims.get("auth_time")
    if not claims.get("sign_in_id") or not claims.get("amr") or not isinstance(signed_in_at, (int, float)):
        return False
    age = (time.time() if now is None else now) - signed_in_at
    return -1 <= age < MOST_SECONDS_SINCE_SIGN_IN and sign_in.PASSWORD in sign_in.proofs_of(claims)


# --------------------------------------------------------------------------- the ticket

def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def first_ask(sign_in_id) -> bool:
    """Whether this is the first time the page of the sign-in ``sign_in_id`` asks. Raises
    webauthn_challenges.Unavailable while the store cannot be reached."""
    return bool(_store("passkey_offer.first_ask", lambda r: r.set(
        ASKED_PREFIX + _hash(str(sign_in_id)), "1", ex=2 * MOST_SECONDS_SINCE_SIGN_IN, nx=True)))


def give(user_id, session_hash: str) -> str:
    """A ticket for this account's session."""
    ticket = secrets.token_hex(32)
    record = json.dumps({"user": str(user_id), "session": session_hash})
    if not _store("passkey_offer.give",
                  lambda r: r.set(TICKET_PREFIX + _hash(ticket), record, ex=TICKET_SECONDS, nx=True)):
        raise webauthn_challenges.Unavailable("the ticket could not be written")
    return ticket


# The releases that know passkeys and ask for every one of them after the password.
ASK_FOR_EVERY_PASSKEY = ((0, 36, 0), (0, 42, 0))


def going_back_says(db, target) -> Optional[str]:
    """For the host, before it goes back to ``target``: how many people that release would ask for a passkey this one
    does not ask for, and what helps them. None where it would ask nobody. Nothing stops for it: the older release reads
    the data, and one touch signs each of them in."""
    from app.core import data_requirements, webauthn_settings
    version = data_requirements._parse(target)
    if version is None or not ASK_FOR_EVERY_PASSKEY[0] <= version < ASK_FOR_EVERY_PASSKEY[1]:
        return None
    people = sum(webauthn_settings.password_alone_beside_a_passkey(db).values())
    if not people:
        return None
    return (f"{'1 person has' if people == 1 else f'{people} people have'} a passkey that is not asked for after the "
            f"password. {target} asks for it, and whoever does not have it at hand cannot sign in there with the password. "
            "Have them remove it under Your account before you go back. After you go back, one touch on the device that "
            "holds it still signs them in, and they can remove it there. The README says more: Going back below 0.42.0.")


def shown(ticket) -> None:
    """The card is on the screen: the ticket has AFTER_SHOWN_SECONDS left at most. Only ever shortens it."""
    if not _well_formed(ticket):
        return
    key = TICKET_PREFIX + _hash(ticket)

    def shorten(r):
        if r.ttl(key) > AFTER_SHOWN_SECONDS:
            r.expire(key, AFTER_SHOWN_SECONDS)
    _store("passkey_offer.shown", shorten)


def spend(ticket, *, user_id, session_hash: Optional[str]) -> bool:
    """Whether the ticket was given to this session of this account; either way it is gone. Raises
    webauthn_challenges.Unavailable while the store cannot be reached."""
    if not _well_formed(ticket) or not session_hash:
        return False
    raw = _store("passkey_offer.spend", lambda r: r.getdel(TICKET_PREFIX + _hash(ticket)))
    try:
        record = json.loads(raw) if raw else None
    except ValueError:
        return False
    return isinstance(record, dict) and record.get("user") == str(user_id) and record.get("session") == session_hash


def _well_formed(ticket) -> bool:
    return isinstance(ticket, str) and bool(_TICKET_SHAPE.fullmatch(ticket))


def _store(function: str, op):
    """One call to the store of the passkey ceremonies, which a ticket begins one of."""
    return webauthn_challenges.run(function, op)
