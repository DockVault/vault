"""Whether a person still has to set up their encryption key, for the marks and the line the web app shows then.

Everything about a zero-knowledge vault starts with the person's own key pair, made in their browser. The web app
says so to the people who can use such vaults and have no key, and to nobody else. The answer is one of:

  * ``set``: the account has its key;
  * ``missing``: it has none, and the person can use zero-knowledge vaults here;
  * ``not_offered``: they cannot, whether they have a key or not: the plan, the administrators' switch, the allowed
    vault types or the account's own extras leave them out, or the account makes no vaults of its own (someone from
    outside, a temporary administrator, a person whose administrator took vault creation away).

A temporary credential gets no answer at all: the key is its owner's to make, never its own.
"""
from typing import Optional

from app.core import account_limits

SET = "set"
MISSING = "missing"
NOT_OFFERED = "not_offered"


def state(db, user, offered: bool) -> Optional[str]:
    """The answer for ``user``. ``offered``: whether zero-knowledge vaults may be made here by this account, as the
    create check reads it (the plan, the switch, the allowed types and the account's own extras)."""
    if account_limits.temporary(user):
        return None
    if not offered:
        return NOT_OFFERED
    from app.core import default_vault
    from app.core.models import UserKeyPair
    if db.query(UserKeyPair.id).filter(UserKeyPair.user_id == user.id).first() is not None:
        return SET
    # The people who get a main vault of their own are the ones who make vaults: internal, and allowed to.
    return MISSING if default_vault.may_have_one(db, user) else NOT_OFFERED
