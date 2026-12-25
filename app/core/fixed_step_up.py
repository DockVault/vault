"""Step-ups an administrator cannot switch off: one helper, with a policy per action.

The admin's step-up matrix decides what most actions ask for, and every action but signing in and managing
your own second factor ships asking for nothing. An action listed in
second_factor_actions.FIXED_STEP_UP_ACTIONS instead has a policy fixed in code
(second_factor_policy.FIXED_POLICIES), and nothing in the matrix weakens it:

    compliance        the password and a TOTP or recovery code; never an email code; refused outright for an
                      account with no active TOTP enrollment;
    password_always   the password every time, plus any second factor the account has enrolled, email codes
                      included; an account without one gives the password alone.
    password_where_possible
                      as password_always, but an account that has no password it could type and no provider
                      that can confirm it afresh is asked for its second factor alone; one that has no second
                      factor either is refused, and told who can help (NOTHING_TO_CONFIRM_WITH).
    person            what a person does for their own account: as password_where_possible, or a passkey alone, one
                      that could sign the account in alone.

A route guards such an action by calling the function guard() returns, inside its body, before it changes
anything: guard() is not a decorator, so it serves a plain-``def`` route as well as an ``async`` one. The
person earns a receipt at POST /auth/second-factor/step-up, which asks for exactly what the policy
demands, and sends it back in X-Second-Factor. The receipt is bound to the action and to the session that
earned it, and is used once. The refusal is the usual 403 (``second_factor_required``, with the reason and
the methods to offer), so the web app's step-up prompt and retry work unchanged. A temporary credential is
refused outright.

guard() records the action. The boot contract refuses to start while a fixed action is guarded by no
route, or a guarded one is not in FIXED_STEP_UP_ACTIONS.
"""
from fastapi import HTTPException

from app.core import second_factor_actions as acts
from app.core import second_factor_policy as pol

# Every fixed action a route guards, filled by guard() as the route modules are imported.
GUARDED: set = set()


# What an account hears that has nothing to confirm a password_where_possible or a person action with: no password it
# could type, no provider that can confirm it afresh, no second factor. What these actions make goes on signing in after the
# session, so a session alone is not enough. It is not told to add a passkey or an authenticator itself: from a
# session both ask for a proof this account lacks, and must (whoever took a session over would add a factor of their
# own, and pass with it). At a sign-in that asks for a second factor its provider's sign-in is the proof, and an
# administrator can require one (app/services/sign_in.py, provider_proves_an_enrollment). In words the person can
# forward.
NOTHING_TO_CONFIRM_WITH = (
    "Your account has nothing to confirm this with: it has no password and no second factor, and your organisation's "
    "sign-in cannot confirm you here. Ask an administrator to require a second factor of this vault's own (Settings, "
    "Security, Two-factor authentication). You then set one up at your next sign-in, and this works.")
# One Activity row for such a refusal, per account and action in this many seconds: a page or a script that tries
# again and again writes no more.
REFUSAL_ROW_SECONDS = 3600


def _record_nothing_to_confirm_with(db, user, action) -> None:
    """Best-effort: the refusal stands whatever becomes of its row, and there is none while nothing can count."""
    from app.api.api_server import _audit_change
    from app.core.rate_limiter import rate_limiter
    try:
        first, _, _ = rate_limiter.check_rate_limit(identifier=f"{user.id}:{action}", limit=1,
                                                    window=REFUSAL_ROW_SECONDS, prefix="step_up_not_possible",
                                                    fail_open=False)
    except Exception:  # noqa: BLE001
        return
    if first:
        _audit_change(db, user, "step_up_not_possible", "user", user.id,
                      details={"step_up": action, "reason": "nothing_to_confirm_with"}, status="failure")


def must_enroll_refusal(db, user, action) -> HTTPException:
    """The 403 for an account that cannot meet ``action``'s step-up until it holds a second factor. For an account
    that has nothing to confirm a password_where_possible or a person action with, it says who can help and is
    recorded."""
    detail = {"second_factor_required": True, "action": action, "reason": "enroll_required", "methods": []}
    if acts.fixed_policy(action) in (pol.POLICY_PASSWORD_WHERE_POSSIBLE, pol.POLICY_PERSON):
        detail["message"] = NOTHING_TO_CONFIRM_WITH
        _record_nothing_to_confirm_with(db, user, action)
    return HTTPException(status_code=403, detail=detail)


def requirement(db, user, action):
    """(requirement, has_active_enrollment) for ``user`` and the fixed ``action``: what its policy demands of
    the enrollment the account has now. The matrix is never read."""
    from app.core.active_factors import active_factors
    policy = acts.fixed_policy(action)
    if policy is None:
        raise LookupError(f"{action} is not a fixed step-up")
    factors = active_factors(db, user.id)
    return _requirement(db, user, action, policy, factors), factors.can_be_shown


def as_a_person(db, user, action, factors) -> dict:
    """What the person policy asks of ``user`` for ``action``, which need not be a fixed one: managing their own
    second factor asks this of an account that owes no factor after its password and can show a passkey it took
    from the offer (api_server._sf_requirement_for)."""
    return _requirement(db, user, action, pol.POLICY_PERSON, factors)


def _requirement(db, user, action, policy, factors) -> dict:
    possible, alone = True, False
    if policy in (pol.POLICY_PASSWORD_WHERE_POSSIBLE, pol.POLICY_PERSON):
        from app.services import sso_sign_in
        possible = sso_sign_in.password_part_possible(db, user, action)
    if policy == pol.POLICY_PERSON and possible and factors.passkeys > 0:
        from app.api.api_server import _a_passkey_confirms_alone
        alone = _a_passkey_confirms_alone(db, user)
    # The compliance steps take a passkey from whoever can show one, with the password, every time. The others ask of
    # an account what it owes after its password: a passkey the person took from the offer leaves them as they were.
    # Where there is no password to ask for, whatever can be shown is all there is.
    shown = policy == pol.POLICY_COMPLIANCE or not possible
    return pol.resolve_fixed_requirement(policy, active_method=factors.code_method,
                                         has_passkey=factors.passkeys > 0 if shown else factors.passkey_owed,
                                         password_possible=possible, passkey_alone=alone)


def enforce(db, user, request, action) -> None:
    """Raise the step-up 403 unless ``request`` carries a receipt this session earned for ``action`` under
    its fixed policy. Refuses a temporary credential, and an account the policy needs to enroll first."""
    from app.api.api_server import _current_session_hash, _sf_step_up_methods
    from app.core import second_factor as sf
    if getattr(user, "_is_temp_session", False):
        raise HTTPException(status_code=403, detail="A temporary credential cannot do this.")
    req, has_active = requirement(db, user, action)
    if req["must_enroll"]:
        raise must_enroll_refusal(db, user, action)
    if not (req["password"] or req["otp"]):
        return
    receipt = request.headers.get("X-Second-Factor")
    if not (receipt and sf.consume_step_up_receipt(db, user=user, action=action, receipt=receipt,
                                                   session_hash=_current_session_hash(request))):
        raise HTTPException(status_code=403, detail={
            "second_factor_required": True, "action": action, "reason": "step_up_required",
            "methods": _sf_step_up_methods(db, user, req, has_active, action=action)})


def guard(action):
    """The check a route calls, as ``check(db, user, request)``, for the fixed ``action``. Call it once, at
    the route module's import, so the boot contract sees the action guarded."""
    if acts.fixed_policy(action) is None:
        raise LookupError(f"{action} is not a fixed step-up")
    GUARDED.add(action)

    def check(db, user, request) -> None:
        enforce(db, user, request, action)

    check.action = action
    return check


def compliance_step_up(action):
    """The check a compliance route calls inside its body, as ``check(db, user, request)``: guard() for an action
    whose policy is the compliance one (the password and a TOTP or recovery code; never an email code; an
    account with no TOTP enrollment is refused). Raises LookupError for any other action, so a compliance route
    cannot be guarded by a weaker policy by mistake. Call it once, at the route module's import."""
    if acts.fixed_policy(action) != pol.POLICY_COMPLIANCE:
        raise LookupError(f"{action} is not a compliance step-up")
    return guard(action)


# What each policy asks for, in the words the step-up matrix shows beside the action (read-only).
REQUIRES = {
    pol.POLICY_COMPLIANCE: "Always: your password and an authenticator or recovery code (never an email code)",
    pol.POLICY_PASSWORD_ALWAYS: "Always: your password, and your second factor when you have one",
    pol.POLICY_FACTOR_WHEN_ENROLLED: "Your second factor, when you have one",
    pol.POLICY_PASSWORD_WHERE_POSSIBLE: ("Always: your password, or a sign-in at your organisation for an account "
                                         "without one, and your second factor when you have one. An account with none "
                                         "of these is refused"),
    pol.POLICY_PERSON: ("Always: a passkey that can sign you in alone; or your password, or a sign-in at your "
                        "organisation for an account without one, and your second factor when you have one. An account "
                        "with none of these is refused"),
}


def describe() -> list:
    """The fixed step-ups as the matrix lists them, read-only: key, name, policy and what it asks for."""
    return [{"key": key, "name": name, "policy": policy, "requires": REQUIRES.get(policy, ""), "fixed": True}
            for key, (name, policy) in acts.FIXED_STEP_UP_ACTIONS.items()]


def contract_problems() -> list:
    """What breaks the rule that every fixed action is guarded by a route, and only those are."""
    listed = set(acts.FIXED_STEP_UP_ACTIONS)
    problems = []
    for key, (_name, policy) in sorted(acts.FIXED_STEP_UP_ACTIONS.items()):
        if policy not in pol.FIXED_POLICIES:
            problems.append(f"{key} has an unknown policy {policy!r}")
    if listed - GUARDED:
        problems.append(f"fixed step-ups no route guards: {sorted(listed - GUARDED)}")
    if GUARDED - listed:
        problems.append(f"guarded as fixed step-ups but not listed: {sorted(GUARDED - listed)}")
    return problems
