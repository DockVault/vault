"""The login state of a single sign-on that is under way, and the cap on abandoned ones.

A start writes one record under ``sso:state:<state>`` (``state`` is 32 random bytes, base64url) for ten minutes:
the provider, the purpose, the nonce and the PKCE verifier the callback must present to the provider, what the
tab or app must later prove (the verifier's hash, or a PKCE challenge), the account and session a ``link``,
``test`` or ``step_up`` purpose belongs to, where to return, when and from where it started. The callback reads it
with ``GETDEL``: one use, whatever follows.

Offices share one egress address, so the abuse cap counts **abandoned** starts, not starts: each start is filed
under its source address (``sso:started:<source>``, a sorted set by time); a callback removes its entry; what is
left older than a state's life and younger than an hour is abandoned, and above 200 of those a start is refused.
Without the store every step fails closed; nothing falls back to the database.
"""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import asdict, dataclass, field
from typing import List, Optional

from app.core import account_targets

STATE_TTL_SECONDS = 600
ABANDONED_WINDOW_SECONDS = 3600
ABANDONED_LIMIT = 200
KEY_PREFIX = "sso:state:"
STARTED_PREFIX = "sso:started:"
# A finished link or test, waiting for the tab and session that started it to claim it (one use, a minute).
HANDOVER_PREFIX = "sso:handover:"
HANDOVER_TTL_SECONDS = 60
# A provider re-authentication the step-up route may spend once, within two minutes, for one action of one session.
REAUTH_PREFIX = "sso:reauth:"
REAUTH_TTL_SECONDS = 120
# A back-channel logout token's id, kept for the token's remaining life so it is honoured once.
LOGOUT_JTI_PREFIX = "sso:logout_jti:"

SIGN_IN = "sign_in"
LINK = "link"
TEST = "test"
STEP_UP = "step_up"
APP = "app"
# A sign-in the browser makes by itself (app/services/quiet_sign_in.py). A purpose of its own, so a release that does
# not know it reads such a state as unknown, and never as a sign-in for whoever the provider names.
QUIET = "quiet"
PURPOSES = (SIGN_IN, LINK, TEST, STEP_UP, APP, QUIET)

# Where the web app may be sent back to after a sign-in: its own views, never an address.
RETURN_TO = ("#vaults", "#shared", "#notes", *account_targets.ALL, "#activity", "#temp-creds", "#users")
DEFAULT_RETURN_TO = "#vaults"
_MAX_STATE_LENGTH = 64


class Unavailable(Exception):
    """The state store cannot be reached: the sign-in is unavailable, never guessed."""


class TooManyAbandoned(Exception):
    """This address has left too many sign-ins unfinished in the last hour."""


class _Guarded:
    """The vault's own client behind the shared outage guard (app/core/redis_guard.py): while Redis is known to be
    down a call fails at once, without touching the socket, and a failure is remembered for the calls that follow.
    These stores have no fallback and fail closed, and the provider's callback reaches them before any limiter:
    without the guard every request would hold the server for a socket timeout for as long as the outage lasts."""

    def __init__(self, client):
        self._client = client

    def __getattr__(self, name):
        call = getattr(self._client, name)

        def guarded(*args, **kwargs):
            from app.core import redis_guard
            return redis_guard.required("sso_state." + name, lambda: call(*args, **kwargs))
        return guarded


def _redis(redis):
    """The client a call uses: the one handed in, as it is; else the vault's own, behind the outage guard."""
    if redis is not None:
        return redis
    from app.core.database import redis_client
    return _Guarded(redis_client)


def _b64(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def return_to_or_default(value) -> str:
    """One of the app's own views, else the default: a return address is never an arbitrary string."""
    return value if isinstance(value, str) and value in RETURN_TO else DEFAULT_RETURN_TO


@dataclass
class LoginState:
    state: str
    provider_id: str
    purpose: str
    nonce: str
    code_verifier: str
    return_to: str = DEFAULT_RETURN_TO
    verifier_hash: Optional[str] = None          # the web app's tab verifier, hashed
    code_challenge: Optional[str] = None         # the desktop app's PKCE challenge
    browser_hash: Optional[str] = None           # a web sign-in: the browser that started it (sign_in_browser.py)
    user_id: Optional[str] = None                # link, test, step_up: the signed-in account
    session_hash: Optional[str] = None           # link, test, step_up: the session that started it
    step_up_action: Optional[str] = None
    client_ip: Optional[str] = None
    source: Optional[str] = None                 # the address's source key, for the abandoned count
    started_at: int = field(default_factory=lambda: int(time.time()))
    # When the vault began this sign-in, to the fraction of a second (:func:`began_at`): the moment a sign-in
    # through the provider counts from when the provider's logouts are judged.
    asked_at: Optional[float] = None
    extras: dict = field(default_factory=dict)   # small, purpose-specific additions (an invitation token)

    @classmethod
    def from_payload(cls, data) -> Optional["LoginState"]:
        if not isinstance(data, dict):
            return None
        known = {f for f in cls.__dataclass_fields__}  # noqa: C416
        try:
            record = cls(**{k: v for k, v in data.items() if k in known})
        except TypeError:
            return None
        for name in ("state", "provider_id", "purpose", "nonce", "code_verifier", "return_to"):
            if not isinstance(getattr(record, name), str) or not getattr(record, name):
                return None
        if record.purpose not in PURPOSES:
            return None
        for name in ("verifier_hash", "code_challenge", "browser_hash", "user_id", "session_hash", "step_up_action",
                     "client_ip", "source"):
            value = getattr(record, name)
            if value is not None and not isinstance(value, str):
                return None
        if not isinstance(record.extras, dict):
            return None
        if record.asked_at is not None and (isinstance(record.asked_at, bool)
                                            or not isinstance(record.asked_at, (int, float))):
            return None
        if record.return_to not in RETURN_TO:
            return None
        if record.verifier_hash is None and record.code_challenge is None and record.purpose in (SIGN_IN, APP, QUIET):
            return None
        return record


def _key(state: str) -> str:
    return KEY_PREFIX + state


def begin(*, provider_id: str, purpose: str, source: str, client_ip: Optional[str] = None,
          verifier_hash: Optional[str] = None, code_challenge: Optional[str] = None, return_to=None,
          user_id: Optional[str] = None, session_hash: Optional[str] = None, step_up_action: Optional[str] = None,
          extras: Optional[dict] = None, browser_hash: Optional[str] = None, redis=None,
          now: Optional[float] = None) -> LoginState:
    """Make and store the state of a new sign-in; the nonce and PKCE verifier are made here too. Raises
    :class:`TooManyAbandoned` above the cap for this source, :class:`Unavailable` without the store."""
    if purpose not in PURPOSES:
        raise ValueError(f"not a sign-in purpose: {purpose!r}")
    if purpose in (SIGN_IN, APP, QUIET) and not (verifier_hash or code_challenge):
        raise ValueError("a sign-in needs the tab's verifier hash or an app's PKCE challenge")
    now = time.time() if now is None else now
    r = _redis(redis)
    started_key = STARTED_PREFIX + source
    try:
        r.zremrangebyscore(started_key, "-inf", now - ABANDONED_WINDOW_SECONDS)
        abandoned = r.zcount(started_key, now - ABANDONED_WINDOW_SECONDS, now - STATE_TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    if int(abandoned or 0) >= ABANDONED_LIMIT:
        raise TooManyAbandoned("too many unfinished sign-ins from this address")
    record = LoginState(
        state=_b64(secrets.token_bytes(32)), provider_id=str(provider_id), purpose=purpose,
        nonce=_b64(secrets.token_bytes(32)), code_verifier=_b64(secrets.token_bytes(48)),
        return_to=return_to_or_default(return_to), verifier_hash=verifier_hash, code_challenge=code_challenge,
        user_id=str(user_id) if user_id is not None else None, session_hash=session_hash,
        step_up_action=step_up_action, client_ip=client_ip, source=source, started_at=int(now),
        asked_at=float(now), extras=dict(extras or {}), browser_hash=browser_hash)
    try:
        # The memory of the providers' logouts is whole from this moment at the latest (logout_memory_reaches).
        r.set(LOGGED_OUT_REACH_KEY, repr(float(now)), nx=True)
        written = r.set(_key(record.state), json.dumps(asdict(record), separators=(",", ":")),
                             ex=STATE_TTL_SECONDS, nx=True)
        if written:
            r.zadd(started_key, {record.state: now})
            r.expire(started_key, ABANDONED_WINDOW_SECONDS + STATE_TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    if not written:
        raise Unavailable("the sign-in state could not be written")
    return record


def began_at(login) -> float:
    """When the vault began the sign-in ``login`` stands for (seconds since the epoch). Every code the provider
    hands back for this state was issued after it, however long the provider or the browser took: a logout the
    vault takes after this moment is a logout made while the sign-in was under way. A state written without the
    exact moment gives its whole second, which is not later."""
    asked = getattr(login, "asked_at", None)
    if isinstance(asked, (int, float)) and not isinstance(asked, bool):
        return float(asked)
    return float(login.started_at)


def take(state, *, redis=None) -> Optional[LoginState]:
    """Spend the state ``state`` and return it, or None for an unknown, spent, expired or malformed one. The
    start's entry in its source's abandoned count is removed: this sign-in was not abandoned."""
    if not isinstance(state, str) or not state or len(state) > _MAX_STATE_LENGTH:
        return None
    if not all(ch.isalnum() or ch in "-_" for ch in state):
        return None
    r = _redis(redis)
    try:
        raw = r.getdel(_key(state))
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    if not raw:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        record = LoginState.from_payload(json.loads(raw))
    except ValueError:
        return None
    if record is None or record.state != state:
        return None
    if record.source:
        try:
            r.zrem(STARTED_PREFIX + record.source, state)
        except Exception:  # noqa: BLE001 -- the count is advisory; the sign-in goes on
            pass
    return record


def store_handover(record: dict, *, redis=None) -> str:
    """Keep what a finished link or test found, under a fresh one-time code, for a minute: the account and
    session that started it, the tab verifier's hash, and what the provider said. Returns the code."""
    import hashlib
    code = _b64(secrets.token_bytes(32))
    key = HANDOVER_PREFIX + hashlib.sha256(code.encode("ascii")).hexdigest()
    try:
        written = _redis(redis).set(key, json.dumps(record, separators=(",", ":")), ex=HANDOVER_TTL_SECONDS, nx=True)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    if not written:
        raise Unavailable("the handover could not be written")
    return code


_HANDOVER_TEXT = ("purpose", "provider_id", "user_id", "session_hash", "verifier_hash", "subject", "issuer")
_HANDOVER_OPTIONAL = ("tenant_id", "email", "display_name")


def take_handover(code, *, redis=None) -> Optional[dict]:
    """Spend a handover code and return its record, or None for an unknown, spent, expired or malformed one."""
    import hashlib
    if not isinstance(code, str) or not code or len(code) > 128 or not all(ch.isalnum() or ch in "-_" for ch in code):
        return None
    try:
        raw = _redis(redis).getdel(HANDOVER_PREFIX + hashlib.sha256(code.encode("ascii")).hexdigest())
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    if not raw:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        record = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(record, dict) or record.get("purpose") not in (LINK, TEST, STEP_UP):
        return None
    action = record.get("step_up_action")
    if record["purpose"] == STEP_UP and (not isinstance(action, str) or not action):
        return None                                  # a re-authentication is staged for one named action
    if action is not None and not isinstance(action, str):
        return None
    for name in _HANDOVER_TEXT:
        if not isinstance(record.get(name), str) or not record.get(name):
            return None
    for name in _HANDOVER_OPTIONAL:
        if record.get(name) is not None and not isinstance(record.get(name), str):
            return None
    if not isinstance(record.get("summary", {}), dict) or not isinstance(record.get("email_verified", False), bool):
        return None
    return record


def abandoned_count(source: str, *, redis=None, now: Optional[float] = None) -> int:
    """How many starts from ``source`` in the last hour were left unfinished past a state's life."""
    now = time.time() if now is None else now
    try:
        return int(_redis(redis).zcount(STARTED_PREFIX + source, now - ABANDONED_WINDOW_SECONDS,
                                        now - STATE_TTL_SECONDS) or 0)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc


# --------------------------------------------------------------------------- staged re-authentications, logout ids

def _reauth_key(session_hash: str, action: str) -> str:
    import hashlib
    return REAUTH_PREFIX + hashlib.sha256(f"{session_hash}:{action}".encode("utf-8")).hexdigest()


def stage_reauth(session_hash: str, action: str, provider_id, subject, *, redis=None) -> None:
    """Note that this session re-authenticated at the provider ``provider_id`` as ``subject`` for ``action``: spent
    by :func:`take_reauth` once, within :data:`REAUTH_TTL_SECONDS`. Raises :class:`Unavailable` without the store."""
    import json
    try:
        _redis(redis).set(_reauth_key(session_hash, action), json.dumps([str(provider_id), str(subject or "")]),
                          ex=REAUTH_TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable(str(exc)) from exc


def take_reauth(session_hash: str, action: str, *, redis=None) -> Optional[tuple]:
    """Spend the staged re-authentication of this session for ``action``: (the provider it was made at, the
    subject it was made as), once, then None. Whoever spends it asks whether that identity may still confirm the
    account. A stage of another shape (one written before stages named theirs) is spent and is none."""
    import json
    try:
        staged = _redis(redis).getdel(_reauth_key(session_hash, action))
    except Exception as exc:  # noqa: BLE001
        raise Unavailable(str(exc)) from exc
    if staged is None:
        return None
    try:
        provider_id, subject = json.loads(staged.decode("utf-8") if isinstance(staged, bytes) else staged)
    except (TypeError, ValueError):
        return None
    return (provider_id, subject) if isinstance(provider_id, str) and isinstance(subject, str) else None


def seen_logout_jti(jti: str, ttl_seconds: int, *, scope: str, redis=None) -> bool:
    """Record a back-channel logout token's id for ``ttl_seconds`` under ``scope`` (the provider row's id: two
    providers may issue the same id) and say whether it was already recorded (a replayed token). Without the store,
    :class:`Unavailable`: the caller answers that the logout failed, so the provider may try again, instead of
    calling the token invalid."""
    import hashlib
    key = LOGOUT_JTI_PREFIX + hashlib.sha256(f"{scope}:{jti}".encode("utf-8")).hexdigest()
    try:
        fresh = _redis(redis).set(key, "1", nx=True, ex=max(1, int(ttl_seconds)))
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    return not bool(fresh)


def forget_logout_jti(jti, *, scope: str, redis=None) -> None:
    """Forget a back-channel logout token's id recorded by :func:`seen_logout_jti`: the logout it carried could not
    be applied, so the provider's retry of the same token must be honoured. Best effort."""
    import hashlib
    if not isinstance(jti, str) or not jti:
        return
    key = LOGOUT_JTI_PREFIX + hashlib.sha256(f"{scope}:{jti}".encode("utf-8")).hexdigest()
    try:
        _redis(redis).delete(key)
    except Exception:  # noqa: BLE001 -- the token then stays spent; the provider's retry is answered as a replay
        pass


LOGGED_OUT_PREFIX = "sso:logged-out:"
# Longer than the longest wait between a logout and the next step of a sign-in that is judged against it: from
# the sign-in's start at the vault (:func:`began_at`) through the state's ten minutes and the handover code's
# one to the end of one held step's five (960 seconds). A sign-in as a whole can last longer (one held step may
# follow another), and that is covered: each step is judged where it is written, so a note needs to outlive
# only the wait up to the next of them.
LOGGED_OUT_TTL_SECONDS = 1200


def _logged_out_key(kind: str, value: str, scope: str) -> str:
    import hashlib
    return LOGGED_OUT_PREFIX + hashlib.sha256(f"{scope}:{kind}:{value}".encode("utf-8")).hexdigest()


def note_logged_out(*, scope: str, sid=None, sub=None, at: Optional[float] = None, redis=None) -> None:
    """Remember when the provider ``scope`` logged out what its token named (its session ``sid``, or the person
    ``sub``), for as long as a sign-in under way that was begun before that moment could still be
    finished. Raises :class:`Unavailable` without the store: the logout is then answered as failed, and the
    provider's retry notes it."""
    moment = repr(float(time.time() if at is None else at))
    try:
        r = _redis(redis)
        r.set(LOGGED_OUT_REACH_KEY, moment, nx=True)      # the memory is whole from its first note at the latest
        for kind, value in (("sid", sid), ("sub", sub)):
            if isinstance(value, str) and value:
                r.set(_logged_out_key(kind, value, scope), moment, ex=LOGGED_OUT_TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc


# From when the store's memory of the providers' logouts is whole. The notes are kept in the store's memory only:
# a store that was emptied (its container made anew by an update or a restart of the host) has lost every note,
# and nothing in it says that there ever were any. So the memory says how far back it reaches: this mark is
# written once, with no end, by whatever touches the memory first (a sign-in that begins, a logout that is
# noted, a reader that finds it missing), and it goes with the notes when the store is emptied. A sign-in begun
# before the mark is one the memory does not cover: a logout the vault took meanwhile may be among what was lost.
LOGGED_OUT_REACH_KEY = "sso:logged-out-since"


def logout_memory_reaches(*, redis=None, now: Optional[float] = None) -> float:
    """From when the memory of the providers' logouts is whole (seconds since the epoch): the mark, written
    here as this moment when it is missing. A mark that cannot be read counts as written now. Raises
    :class:`Unavailable` without the store."""
    moment = float(time.time() if now is None else now)
    try:
        r = _redis(redis)
        r.set(LOGGED_OUT_REACH_KEY, repr(moment), nx=True)
        raw = r.get(LOGGED_OUT_REACH_KEY)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    try:
        return float(raw.decode("ascii") if isinstance(raw, bytes) else raw)
    except (TypeError, ValueError, UnicodeDecodeError, AttributeError):
        return moment


def logged_out_since(*, scope: str, sid=None, sub=None, redis=None) -> Optional[float]:
    """When the provider ``scope`` last logged out its session ``sid`` or the person ``sub``
    (:func:`note_logged_out`), or None when it logged out neither in the time such a note is kept. A note that
    cannot be read counts as a logout made now. Raises :class:`Unavailable` without the store."""
    latest = None
    try:
        for kind, value in (("sid", sid), ("sub", sub)):
            if not isinstance(value, str) or not value:
                continue
            raw = _redis(redis).get(_logged_out_key(kind, value, scope))
            if raw is None:
                continue
            try:
                moment = float(raw.decode("ascii") if isinstance(raw, bytes) else raw)
            except (TypeError, ValueError, UnicodeDecodeError):
                moment = time.time()
            latest = moment if latest is None else max(latest, moment)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    return latest


# The sign-ins after which the browser signs nobody in by itself any more, though it may still hold the note of them
# (app/services/quiet_sign_in.py): signed out by a press, or followed by the next sign-in. The page forgets its note at
# the press; a browser stopped in the seconds after it may not have written that down.
QUIET_OVER_PREFIX = "sso:quiet-over:"


def _quiet_over_key(sign_in_id: str) -> str:
    import hashlib
    return QUIET_OVER_PREFIX + hashlib.sha256(sign_in_id.encode("utf-8")).hexdigest()


def end_quiet(sign_in_id: str, ttl_seconds: int, *, redis=None) -> None:
    """Remember for ``ttl_seconds`` that the note of ``sign_in_id`` is over. Raises :class:`Unavailable` without the
    store."""
    try:
        _redis(redis).set(_quiet_over_key(sign_in_id), "1", ex=int(ttl_seconds))
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc


def quiet_is_over(sign_in_id: str, written_at: int, *, redis=None) -> bool:
    """Whether the note of ``sign_in_id``, written at ``written_at`` (in whole seconds), is over: said so
    (:func:`end_quiet`), or written before the store's memory reaches back (:func:`logout_memory_reaches`), when it
    may have been said and lost. Raises :class:`Unavailable` without the store."""
    try:
        if _redis(redis).get(_quiet_over_key(sign_in_id)) is not None:
            return True
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    return written_at < int(logout_memory_reaches(redis=redis))


LOGOUT_HINT_PREFIX = "sso:logout-hint:"


def stage_logout_hint(pending_id: str, hint_enc: str, ttl_seconds: int, *, redis=None) -> None:
    """Keep a pending sign-in's provider logout hint (the ID token, already encrypted) for the step that
    completes it, for the pending login's life. Raises :class:`Unavailable` without the store."""
    import hashlib
    key = LOGOUT_HINT_PREFIX + hashlib.sha256(str(pending_id).encode("utf-8")).hexdigest()
    try:
        _redis(redis).set(key, hint_enc, ex=max(1, int(ttl_seconds)))
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc


def read_logout_hint(pending_id: str, *, redis=None) -> Optional[str]:
    """The staged hint for a pending login, still encrypted, or None. Read, not spent: a wrong password at the
    step that follows leaves it for the retry; it goes with the pending login's life."""
    import hashlib
    key = LOGOUT_HINT_PREFIX + hashlib.sha256(str(pending_id).encode("utf-8")).hexdigest()
    try:
        raw = _redis(redis).get(key)
    except Exception as exc:  # noqa: BLE001
        raise Unavailable("the sign-in state store cannot be reached") from exc
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    return raw if isinstance(raw, str) and raw else None
