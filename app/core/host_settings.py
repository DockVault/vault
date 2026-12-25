"""People's sign-in rules, read and set from the host: ``settings show`` and ``settings set`` of the host command
(app/core/host_operator.py).

An administrator changes them in Settings. On a personal deployment the administration is run by an account made for one
run, which changes none of them (app/core/run_admins.py, refuse_settings), and there may be no other administrator: so
the server's operator changes them here. The list is closed (KEYS, and STEP_UP): the password rules, how long a sign-in
lasts, the second-factor rule with its SFTP part, which steps ask for a second factor or the password again, the name
people sign in with, whether an account needs an address, and whether passkeys are offered. Everything else stays with
the web.

A change is checked, stored and recorded by the code Settings itself uses (api_server.check_step_up_rules,
_validate_settings_payload and store_settings), so what is refused there is refused here in the same words, a setting
the deployment locked included. It is one transaction: everything asked is changed, or nothing. It is recorded under
``operator@host``.
"""
import json
import math
import re

from app.core.host_accounts import BY, HOST, Refused
from app.core.host_mail import NOTHING_CHANGED, json_object
from app.core.mail_relay import is_text

PASSWORD_RULES = ("password_min_length", "require_uppercase", "require_lowercase", "require_numbers",
                  "require_special")
SESSION_TIME = ("session_timeout", "session_renewal_max_hours")
SECOND_FACTOR = ("mfa_mode", "mfa_required_group_ids", "mfa_required_user_ids", "mfa_allowed_methods",
                 "mfa_email_code_ttl_minutes", "mfa_sftp_policy")
ACCOUNTS = ("login_identifier", "email_requirement")
# The managed settings among them (app/core/settings_registry.py): rows of their own, and a change of one is recorded as
# Settings records it (setting_changes).
MANAGED = ("passkey_offer",)
KEYS = (*PASSWORD_RULES, *SESSION_TIME, *SECOND_FACTOR, *ACCOUNTS, *MANAGED)
# Which steps ask for a second factor, or for the password again: ``{action: {"require_otp": bool,
# "require_password": bool}}``. Kept in rows of its own (models.SecondFactorAction).
STEP_UP = "step_up_actions"
TOGGLES = ("require_otp", "require_password")

ALL = ", ".join((*KEYS, STEP_UP))
NO_INPUT = (f"settings set reads one JSON object from standard input, with any of {ALL} (settings show answers each as "
            f"it is now). {NOTHING_CHANGED}")
NOT_TEXT = f"What was sent holds something that is not text. {NOTHING_CHANGED}"
NOT_RULES = (f"{STEP_UP} holds, by the action's name, an object with require_otp and require_password, each true or "
             f"false. {NOTHING_CHANGED}")


def in_force(db, api) -> dict:
    """Each of them as it is in force now, saved or not. What ``settings set`` takes, in the same shape."""
    from app.core import setting_changes, settings_registry, settings_store
    from app.core.account_policy import effective_account_policy
    from app.core.password_policy import password_policy_view
    from app.core.second_factor_policy import effective_policy
    stored = settings_store.fresh_global_settings(db)
    password = password_policy_view(stored)
    timeout, renewal = api._session_limits(stored)
    account = effective_account_policy(stored)
    out = {"password_min_length": password["min_length"], **{k: password[k] for k in PASSWORD_RULES[1:]},
           "session_timeout": int(timeout.total_seconds() // 60),
           "session_renewal_max_hours": math.ceil(renewal.total_seconds() / 3600),
           **effective_policy(stored), **{k: account[k] for k in ACCOUNTS},
           **{k: setting_changes.in_force(db, settings_registry.spec_for(k))[2] for k in MANAGED}}
    return {**{key: out[key] for key in KEYS}, STEP_UP: api.step_up_rules_in_force(db)}


def show(db, api) -> dict:
    """``settings show``. Changes nothing."""
    return {"settings": in_force(db, api)}


def _named(keys) -> str:
    """Names that were sent and are none of these, as an answer may say them: few, and only what reads as a name."""
    names = [key for key in keys if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", key)]
    said = ", ".join(names[:5]) or "a name that does not read as a setting's"
    return said if len(keys) <= min(len(names), 5) or not names else f"{said} and {len(keys) - len(names[:5])} more"


def _rules(given) -> list:
    """The step-up rules sent, as Settings sends them: one entry an action, with its key."""
    from app.core.second_factor_actions import ACTION_KEYS
    if not isinstance(given, dict):
        raise Refused(NOT_RULES)
    unknown = sorted(set(given) - set(ACTION_KEYS))
    if unknown:
        raise Refused(f"{STEP_UP} has no action {_named(unknown)}. Its actions are {', '.join(ACTION_KEYS)}. "
                      f"{NOTHING_CHANGED}")
    for rule in given.values():
        if not isinstance(rule, dict) or not rule or set(rule) - set(TOGGLES) \
                or any(not isinstance(value, bool) for value in rule.values()):
            raise Refused(NOT_RULES)
    return [{"key": key, **rule} for key, rule in given.items()]


def _refused(exc) -> Refused:
    said = str(exc.detail).strip()
    return Refused(said if said.endswith(NOTHING_CHANGED) else f"{said.rstrip('.')}. {NOTHING_CHANGED}")


def set_from(db, api, text) -> dict:
    """``settings set``: what the JSON object ``text`` names is changed, everything else stays as it is. A value that
    is in force already is left as it is saved, so that what ``show`` answered can be sent back with one value changed.
    Answers what ``show`` answers, with ``changed``: the names of what is not as it was."""
    from fastapi import HTTPException
    from app.core import one_at_a_time, setting_changes, settings_registry, settings_store
    from app.services.audit_logger import AuditLogger
    given = json_object(text, NO_INPUT)
    unknown = sorted(set(given) - set(KEYS) - {STEP_UP})
    if unknown:
        raise Refused(f"settings set does not change {_named(unknown)}. It changes {ALL}. {NOTHING_CHANGED}")
    if not given:
        raise Refused(NO_INPUT)
    said = json.dumps(given, ensure_ascii=False)
    if not is_text(said) or "\\u0000" in said:
        raise Refused(NOT_TEXT)         # no database takes it: said here, not as a failure of the command
    rules = _rules(given.pop(STEP_UP)) if STEP_UP in given else []
    managed = {key: given.pop(key) for key in MANAGED if key in given}
    one_at_a_time.before_a_settings_save(db)
    # The settings this merges into, locked until it commits: nothing it is checked against changes meanwhile.
    existing = settings_store.fresh_global_settings(db, lock=True)
    before = in_force(db, api)
    try:
        api.check_step_up_rules(rules)
        api._validate_settings_payload(given, db)
        asked = [rule for rule in rules
                 if any(before[STEP_UP][rule["key"]][name] != rule[name] for name in TOGGLES if name in rule)]
        if asked:
            keys = api.write_step_up_rules(db, asked)
            db.add(AuditLogger(db).build_row(action="second_factor_actions_bulk_updated", status="success", user=HOST,
                                             details={"keys": keys, "by": BY}))
        for key, value in managed.items():
            why = settings_registry.check_value(settings_registry.spec_for(key), value)
            if why:
                raise settings_registry.SettingRefused(why)
            if value != before[key]:
                setting_changes.request(db, key, value, actor=HOST)
        payload = {key: value for key, value in given.items() if value != before[key]}
        if payload:
            api.store_settings(db, payload, existing, user=HOST, by=BY)
        else:
            db.commit()
    except HTTPException as exc:
        db.rollback()
        raise _refused(exc)
    except settings_registry.SettingRefused as exc:
        db.rollback()
        raise Refused(f"{str(exc).rstrip('.')}. {NOTHING_CHANGED}")
    after = in_force(db, api)
    return {"settings": after, "changed": [key for key in after if after[key] != before[key]]}
