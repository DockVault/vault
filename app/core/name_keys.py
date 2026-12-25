"""Keyed stand-ins for what a count is kept under: a name typed at sign-in, and the place an account is used from.

The keys of the counts of failed sign-ins only have to tell one name from another, so they carry an HMAC-SHA256
of the name, not the name. A name typed at sign-in can be anything, a password typed into the name box included,
and anyone who can read the cache (it has no password by default) could otherwise list every one of them.
Keyed, the stand-ins cannot be reversed or confirmed by hashing guesses without the deployment's secret.

The key is LOG_TOKEN_PEPPER when it is set, else JWT_SECRET_KEY, each with a label of its own so the
same secret never produces the same value for two purposes. Changing either starts the counts afresh,
which is harmless: they last minutes, or a day at most.
"""
import hashlib
import hmac

_LABEL = "|sign-in-name-key"
_PLACE_LABEL = "|second-factor-place-key"


def _key(label: str) -> bytes:
    from app.core.config import settings
    secret = (getattr(settings, "log_token_pepper", "") or "").strip()
    if not secret:
        secret = (getattr(settings, "jwt_secret_key", "") or "").strip()
    return (secret + label).encode("utf-8")


def _stand_in(label: str, text: str) -> str:
    return hmac.new(_key(label), text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:32]


def name_key(identifier) -> str:
    """The stand-in for ``identifier`` in a cache key: 32 hex characters (128 bits) of its keyed
    HMAC-SHA256. The same name always gives the same stand-in on one deployment."""
    return _stand_in(_LABEL, "" if identifier is None else str(identifier))


def place_key(account_id, place) -> str:
    """The stand-in for one place (a throttle subject) of one account, in the key of a count kept for the two
    together: 32 hex characters. It gives back neither, and one place has another stand-in for each account, so the
    keys of two accounts do not tell that they were used from one place."""
    return _stand_in(_PLACE_LABEL, f"{account_id}|{place}")
