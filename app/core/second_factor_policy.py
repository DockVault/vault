"""Pure second-factor policy resolution: the admin policy (settings blob) + the per-user effective state
+ what a given action requires of a given user. DB-derived facts (has_active_enrollment, the user's
group ids, save-time admin-email/SMTP facts) are passed in, like account_policy / sharing_policy.

Owner's model (a deliberate divergence from the design spec's single `require_otp`): each action carries
TWO independent admin toggles, `require_otp` and `require_password`. `require_password` on = re-enter the
account password (a re-auth, applies to everyone, independent of MFA). `require_otp` on = present the OTP
second factor; if the user has no enrollment they are BLOCKED with "enroll to continue" (progressive
enrollment) rather than the spec's silent no-op. `admin.*` management actions are NEVER a no-op: an
enrolled admin satisfies them with OTP, an un-enrolled admin re-authenticates with the account password.
"""
import re
from typing import Optional

# An account's id as the vault writes it, and as the list of people is compared with it.
_AN_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")

_MODES = ("optional", "required")
# Selectable second-factor methods. `email` is DEFERRED: the code path exists (check_second_factor +
# the lockout guards below) but issuance/enrollment is not wired yet, so an email code can never be
# delivered — offering it would let an admin pick a factor no one can satisfy (a lockout footgun). Keep
# it out of the selectable set until email issuance ships; then add "email" back here and the guards
# below arm automatically.
_METHODS = ("totp",)
_SFTP = ("allow", "temp_credential_only")

DEFAULTS = {
    "mfa_mode": "optional",
    "mfa_required_group_ids": [],
    "mfa_required_user_ids": [],
    "mfa_allowed_methods": ["totp"],
    "mfa_email_code_ttl_minutes": 5,
    "mfa_sftp_policy": "allow",
}


class SecondFactorPolicyError(ValueError):
    """A settings save that would be an invalid or lockout-inducing MFA policy."""


def effective_policy(blob: Optional[dict]) -> dict:
    """The MFA policy with defaults filled in, leniently (a corrupt/hand-edited value degrades to its
    default rather than raising — validation happens at save time, not on every read)."""
    blob = blob or {}
    out = dict(DEFAULTS)
    if blob.get("mfa_mode") in _MODES:
        out["mfa_mode"] = blob["mfa_mode"]
    if isinstance(blob.get("mfa_required_group_ids"), list):
        out["mfa_required_group_ids"] = [str(x) for x in blob["mfa_required_group_ids"]]
    if isinstance(blob.get("mfa_required_user_ids"), list):
        out["mfa_required_user_ids"] = [str(x) for x in blob["mfa_required_user_ids"]]
    methods = blob.get("mfa_allowed_methods")
    if isinstance(methods, list):
        cleaned = [m for m in methods if m in _METHODS]
        if cleaned:
            out["mfa_allowed_methods"] = cleaned
    ttl = blob.get("mfa_email_code_ttl_minutes")
    if isinstance(ttl, int) and 1 <= ttl <= 60:
        out["mfa_email_code_ttl_minutes"] = ttl
    if blob.get("mfa_sftp_policy") in _SFTP:
        out["mfa_sftp_policy"] = blob["mfa_sftp_policy"]
    return out


def effective_second_factor(*, mode, required_group_ids, required_user_ids,
                            user_group_ids, user_id, has_active_enrollment, reset_by_admin=False) -> dict:
    """The user's effective second-factor state — computed, never stored. `required` if the mode is
    `required` OR the user is in a required department OR the user is on the per-user required list
    OR an administrator reset the user's factor and it has not been set up again (`reset_by_admin`);
    `state` is setup / pending / not_setup; `in_effect` gates whether login demands a factor and the
    matrix rows bite for this user."""
    required, source = (mode == "required"), None
    if required:
        source = "global"
    if not required and reset_by_admin:
        required, source = True, "reset"
    if not required and user_id is not None and str(user_id) in {str(x) for x in (required_user_ids or [])}:
        required, source = True, "user"
    if not required and (set(str(g) for g in (user_group_ids or []))
                         & set(str(g) for g in (required_group_ids or []))):
        required, source = True, "department"
    state = "setup" if has_active_enrollment else ("pending" if required else "not_setup")
    return {"required": required, "source": source, "state": state,
            "in_effect": bool(required or has_active_enrollment)}


def resolve_action_requirement(*, require_otp, require_password, has_active_enrollment,
                               is_admin_action=False) -> dict:
    """What a step-up action demands of a specific user. Returns {password, otp, must_enroll}.

    Owner's model (B): admin management actions carry NO special "never a no-op" rule — they are gated
    exactly like any other action, only by the toggles an admin chooses to set. You cannot force an admin
    to own an OTP device, so nothing here forces one; the account-minting chain is protected only once an
    admin opts in (turns require_otp/require_password on for the admin rows). `is_admin_action` is accepted
    for call-site symmetry but no longer changes the result.

    - `require_password` on -> always re-enter the account password (a re-auth, MFA-independent).
    - `require_otp` on -> present OTP if enrolled; if NOT enrolled, `must_enroll` (the action blocks with
      "enroll to continue" — an admin who turns require_otp on for an action requires everyone, themselves
      included, to enroll before doing it).
    `login` is NOT resolved here — its factor is presented in the login flow."""
    need_password = bool(require_password)
    need_otp = False
    must_enroll = False
    if require_otp:
        if has_active_enrollment:
            need_otp = True
        else:
            must_enroll = True
    return {"password": need_password, "otp": need_otp, "must_enroll": must_enroll}


# The policies of the step-ups whose requirement is fixed in code (second_factor_actions.FIXED_STEP_UP_ACTIONS).
# Nothing an administrator sets in the matrix changes them.
#   compliance        -- the account password AND a TOTP code, one of its recovery codes, or a user-verified passkey
#                        that is not provisional. An email code never counts (an administrator can change the
#                        address, and so where the code goes), and an account with neither a TOTP enrollment nor a
#                        passkey is refused outright: it must enroll first.
#   password_always   -- the account password, every time, plus whatever second factor the account has
#                        enrolled (an email code included). An account with none gives the password alone, so an
#                        installation whose only administrator has no second factor can still act.
#   factor_when_enrolled -- the account's second factor when it has one enrolled; nothing when it has none.
#   password_where_possible -- as password_always for every account that can meet the password part: with a
#                        password it can type, or, for an account that has none, with a fresh sign-in at a provider
#                        that can confirm it now. An account that can do neither (it signs in only through a
#                        provider that cannot confirm it afresh) gives its second factor alone, and is refused
#                        when it has none: for what an ordinary person makes that goes on signing in after the
#                        session. A step that asked nothing would guard nothing, and one that asked for a password
#                        nobody at the account can type would not say what to do about it.
#   person            -- for what a person does for their own account: a passkey alone, one that could sign the account
#                        in alone (it verifies the person and is not provisional), or else what
#                        password_where_possible asks. The same touch would open a new session, so it proves no less
#                        than the password does. Never for an administrator's step nor a compliance one, and an
#                        administrator's passkey signs nobody in alone, so theirs is asked for with the password.
POLICY_COMPLIANCE = "compliance"
POLICY_PASSWORD_ALWAYS = "password_always"
POLICY_FACTOR_WHEN_ENROLLED = "factor_when_enrolled"
POLICY_PASSWORD_WHERE_POSSIBLE = "password_where_possible"
POLICY_PERSON = "person"
FIXED_POLICIES = (POLICY_COMPLIANCE, POLICY_PASSWORD_ALWAYS, POLICY_FACTOR_WHEN_ENROLLED,
                  POLICY_PASSWORD_WHERE_POSSIBLE, POLICY_PERSON)


def resolve_fixed_requirement(policy: str, *, active_method: Optional[str], has_passkey: bool = False,
                              password_possible: bool = True, passkey_alone: bool = False) -> dict:
    """What a fixed step-up policy demands of an account whose active enrollment uses ``active_method``
    ('totp', 'email', or None when it has none) and that holds a passkey or not. Returns {password, otp,
    must_enroll} like resolve_action_requirement; the caller lists and checks the methods of the factors it
    has, so an account the compliance policy accepts offers TOTP and its recovery codes, or a passkey (the
    step-up route holds a passkey to the compliance rules: user-verified, not provisional, approved for the
    auditor's grant). ``password_possible`` is read by the password_where_possible and person policies: whether the
    account can meet the password part at all (app/services/sso_sign_in.py, password_part_possible).
    ``passkey_alone`` is read by the person policy: the account holds a passkey that could sign it in alone. The
    answer then says so (``passkey_alone``) beside the password it asks for: such a passkey meets both parts."""
    if policy in (POLICY_PASSWORD_WHERE_POSSIBLE, POLICY_PERSON):
        factor = active_method is not None or has_passkey
        # Neither part: refused, never let through unasked (app/core/fixed_step_up.py, NOTHING_TO_CONFIRM_WITH).
        out = {"password": bool(password_possible), "otp": factor, "must_enroll": not (password_possible or factor)}
        if policy == POLICY_PERSON and password_possible and passkey_alone:
            out["passkey_alone"] = True
        return out
    if policy == POLICY_COMPLIANCE:
        strong = active_method == "totp" or has_passkey
        return {"password": True, "otp": strong, "must_enroll": not strong}
    if policy == POLICY_PASSWORD_ALWAYS:
        return {"password": True, "otp": active_method is not None or has_passkey, "must_enroll": False}
    if policy == POLICY_FACTOR_WHEN_ENROLLED:
        return {"password": False, "otp": active_method is not None or has_passkey, "must_enroll": False}
    raise ValueError(f"unknown step-up policy {policy!r}")


def validate_policy(blob: dict, *, active_admins_without_email: int, smtp_configured: bool) -> dict:
    """Shape/bounds + lockout guards for a proposed MFA policy. DB-derived facts are passed in (the
    number of active admins with no email, whether SMTP is configured). Returns the normalized policy or
    raises SecondFactorPolicyError. Group-id list membership is validated by the caller (the DB-bound
    _validate_group_id_list), matching the account-policy pattern."""
    if not isinstance(blob, dict):
        raise SecondFactorPolicyError("MFA policy must be an object.")
    out = effective_policy(blob)   # fills defaults + drops obviously-bad values leniently first
    # Then reject the values that must be an outright error rather than silently defaulted.
    if "mfa_mode" in blob and blob["mfa_mode"] not in _MODES:
        raise SecondFactorPolicyError("mfa_mode must be 'optional' or 'required'.")
    if "mfa_allowed_methods" in blob:
        methods = blob["mfa_allowed_methods"]
        if not isinstance(methods, list) or not methods or any(m not in _METHODS for m in methods):
            raise SecondFactorPolicyError("mfa_allowed_methods must be a non-empty subset of ['totp'].")
    people = blob.get("mfa_required_user_ids", [])
    if not isinstance(people, list) or not all(isinstance(p, str) and _AN_ID.fullmatch(p) for p in people):
        # Never read as an empty list: that would end the requirement for everybody on it.
        raise SecondFactorPolicyError("mfa_required_user_ids must be a list of accounts' ids.")
    if "mfa_email_code_ttl_minutes" in blob:
        ttl = blob["mfa_email_code_ttl_minutes"]
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= 60):
            raise SecondFactorPolicyError("mfa_email_code_ttl_minutes must be an integer 1..60.")
    if "mfa_sftp_policy" in blob and blob["mfa_sftp_policy"] not in _SFTP:
        raise SecondFactorPolicyError("mfa_sftp_policy must be 'allow' or 'temp_credential_only'.")
    # Lockout guards: an email-only policy needs SMTP and needs every active admin to have an email,
    # else the admins can never receive their own code (the login_identifier='email' reasoning).
    if out["mfa_allowed_methods"] == ["email"]:
        if not smtp_configured:
            raise SecondFactorPolicyError("An email-only second factor needs SMTP configured first.")
        if active_admins_without_email > 0:
            raise SecondFactorPolicyError(
                "An email-only second factor is refused while an active admin has no email address.")
    return out
