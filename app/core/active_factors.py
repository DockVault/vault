"""The second factors an account holds, read once for every gate that asks.

``code_method`` is the authenticator enrollment the account has (``totp``; ``email`` if that method ever lands),
``passkeys`` how many usable passkeys it holds, and ``asked_passkeys`` how many of those a sign-in with the
password asks for as well. A passkey taken from the vault's offer after a sign-in is not one of them: it may be
used, and the password goes on working without it.

So "has this person a second factor" is two questions, and there is no name for both at once:

* ``can_be_shown``: does the person hold anything they could show now? For a step that wants proof from whoever
  can give it: every usable key counts.
* ``owed_after_password``: must somebody who typed the password show more? For a sign-in, and for whatever an
  account without a second factor does with its password alone.

tests/test_two_questions_about_a_factor.py holds the list of every place that asks, with the question each means.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ActiveFactors:
    code_method: Optional[str] = None
    passkeys: int = 0
    asked_passkeys: Optional[int] = None        # None: every one of them

    @property
    def code(self) -> bool:
        """An authenticator enrollment (a code the account can type)."""
        return self.code_method is not None

    @property
    def can_be_shown(self) -> bool:
        """The account holds something it could show now: a code, or any passkey it can use."""
        return self.code or self.passkeys > 0

    @property
    def passkey_owed(self) -> bool:
        """The account holds a passkey that is asked for after the password."""
        return (self.passkeys if self.asked_passkeys is None else self.asked_passkeys) > 0

    @property
    def owed_after_password(self) -> bool:
        """Somebody who typed the password must show more: a code, or a passkey that is asked for."""
        return self.code or self.passkey_owed


def active_factors(db, user_id) -> ActiveFactors:
    """What ``user_id`` can present as a second factor right now."""
    from app.core.models import SecondFactorEnrollment
    enrollment = db.query(SecondFactorEnrollment).filter(
        SecondFactorEnrollment.user_id == user_id, SecondFactorEnrollment.status == "active").first()
    held = _passkey_count(db, user_id)
    asked = _asked_passkey_count(db, user_id) if held else 0
    return ActiveFactors(code_method=enrollment.method if enrollment is not None else None, passkeys=held,
                         asked_passkeys=None if asked == held else asked)


def _passkey_count(db, user_id) -> int:
    """How many usable passkeys the account holds: registered, not retired by an administrator's reset, and of
    an algorithm that can still be used (app/core/webauthn_settings.py usable_passkeys). A provisional one
    (registered soon after an administrator changed the account's sign-in details) counts here, as a factor for
    signing in; the compliance step-ups ask about it separately. With passkeys turned off none counts (the rows
    stay: reversible). A key of an algorithm an administrator removed is refused at every use once its 30 days are
    over: it is no factor the account can give, and an account left with only such keys is one with no passkey
    (asked for it at the second step, it could never answer)."""
    from app.core import webauthn_settings
    return webauthn_settings.usable_passkeys(db, user_id)


def _asked_passkey_count(db, user_id) -> int:
    """How many of those a sign-in with the password asks for (webauthn_settings.asked_after_the_password)."""
    from app.core import webauthn_settings
    return webauthn_settings.usable_passkeys(db, user_id, asked_for=True)
