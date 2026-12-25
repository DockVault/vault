"""The shapes of answers a route gives beside its ``response_model``, for the OpenAPI document and the types the
@dockvault/api package is made with (docs/design/shared-packages.md).

A route that returns a ``JSONResponse`` answers what it likes, and the document would still name its ``response_model``
only. Such a route names its other answers under ``responses``. Nothing here is used to make or check an answer:
tests/test_shared_packages.py holds the shapes to what the routes send.
"""
from typing import List, Literal, Optional

from pydantic import BaseModel


class SignInStep(BaseModel):
    """A sign-in that was right so far and needs another step: no session yet. ``pre_auth_token`` is the bearer token
    of that step."""
    access_token: None
    second_factor_required: Literal[True]
    # second_factor: one of ``methods`` goes to POST /auth/second-factor/verify. password: the account's password goes
    # to POST /auth/login.
    stage: Literal["second_factor", "password"]
    # The account must set a second factor up first, with one of ``enrollment_methods``.
    enrollment_required: bool
    methods: List[str]
    enrollment_methods: List[str]
    pre_auth_token: str
    username: str = ""                       # with stage password only
    set_up_again: str = ""                   # why an account that has passkeys sets a factor up
    passkey_signs_in: bool = False           # it sets one up only after the password: its passkey goes straight in
    passkey_required: bool = False           # where the sign-in asks for one


class SecondFactorAccepted(BaseModel):
    """The second step of a sign-in, done."""
    access_token: str
    token_type: Literal["bearer"]
    recovery_code_used: bool
    recovery_codes_remaining: int


class ChangeRequest(BaseModel):
    """A change to somebody's sign-in details that waits for another administrator."""
    id: str
    kind: str
    label: str
    status: str
    target_user_id: str
    target_username: Optional[str]
    summary: Optional[str]
    requested_by: str
    requested_by_id: Optional[str]
    requested_at: Optional[str]
    expires_at: Optional[str]
    is_mine: bool
    can_approve: bool
    cannot_approve: Optional[str]


class EarlierChange(BaseModel):
    by: str
    at: Optional[str]


class HeldChange(BaseModel):
    """202: the change was not made. It waits for another administrator."""
    held: Literal[True]
    request: ChangeRequest
    previous: EarlierChange
    message: str


class HeldChanges(BaseModel):
    """What a 202 to an update of an account adds to the account: the rest was saved, these wait."""
    held_changes: List[HeldChange]
    message: str
