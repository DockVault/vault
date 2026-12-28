"""What users are told about what this vault records: the public notice, its stores list, the banner shown after
a change, and the notification sent to every user.

The notice (GET /privacy/recording, and the page /recording that shows it) says, in plain words and with no
sign-in: what the audit log records of each kind of personal data (the levels in force, app/core/audit_privacy.py),
how long records are kept, who can see them, the legal basis and the contact the operator states, and every other
place this vault keeps personal data with how long each keeps it (STORES). It shows the levels in force only;
the versions before need sign-in. Its compliance section says, as configured now, what compliance access lets an
auditor do, what a case can and cannot open, that owners are told, and how long its records are kept
(compliance_notice).

Each new version of the levels notifies every user (once per user and version) and shows a banner after sign-in
until the user says they have read it. That records reading it, not consent: the levels are the operator's
decision.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from app.core import addresses
from app.core import audit_privacy as ap

# --------------------------------------------------------------------------- the stores

@dataclass(frozen=True)
class Store:
    key: str                  # the table, or a name for a store that is not one
    what: str                 # what personal data it holds
    kept: Callable[[], str]   # how long it keeps it, in plain words, as configured now
    table: Optional[str] = None
    follows_levels: bool = False


# An archived day's blocks are rewritten once the whole day is past the cutoff, not once an hour
# (app/core/audit_rewrite.py cutoff).
ARCHIVED_DAY_LATER = "in a day the archive holds, once the whole day is past them: up to a day later"


def _days(n: int) -> str:
    return "for ever" if not n else (f"{n} day" if n == 1 else f"{n} days")


def _audit_kept() -> str:
    from app.core import audit_retention
    numbers = audit_retention.current()
    text = (f"Kept {_days(numbers.max_days)}" if numbers.max_days else "Kept for ever, unless an administrator sets a "
            "maximum")
    if numbers.max_days:
        text += f"; administration and security events at least {_days(numbers.admin_min_days)}"
    if numbers.max_mb:
        text += f"; the oldest events go first once the log passes {numbers.max_mb} MB"
    days = _full_address_days()
    if days:
        text += (f"; an address recorded in full is shortened to the network it is in after {_days(days)} "
                 f"({ARCHIVED_DAY_LATER})")
    return text + "."


def _full_address_days() -> int:
    """How many days an address in an audit row stays in full (0: as long as the row), as configured now."""
    from app.core import audit_rewrite, settings_registry
    value = settings_registry.resolve(audit_rewrite.FULL_DAYS_KEY)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _security_record_kept() -> str:
    from app.core import security_records, settings_registry
    return f"Kept {_days(settings_registry.resolve(security_records.WINDOW_KEY))}, whatever the recording levels say."


def _alerts_kept() -> str:
    from app.core import security_records, settings_registry
    removed = "Names and addresses" if addresses.keeps_addresses() else "Names"
    return (f"{removed} are removed after {_days(settings_registry.resolve(security_records.WINDOW_KEY))}; "
            f"resolved alerts are deleted after "
            f"{_days(settings_registry.resolve(security_records.ALERT_RETENTION_KEY))}.")


def _compliance_kept() -> str:
    from app.core import compliance_settings as cs
    return (f"The records of auditor rights, cases and legal holds for ever; their events at least "
            f"{_days(cs.current(cs.RECORD_MIN_DAYS))} after a case closes, whatever the activity log's own retention "
            f"says; notices to owners outside a case as long; what a legal hold keeps, until "
            f"{_days(cs.current(cs.HOLD_PURGE_DELAY_DAYS))} after it is released.")


def _sessions_kept() -> str:
    from app.core.session_retention import SESSION_DATA_RETENTION_DAYS
    return f"For the session's life, then {_days(SESSION_DATA_RETENTION_DAYS)}."


def _notifications_kept() -> str:
    from app.core import working_records
    return working_records.notifications_kept()


def _log_access_file_kept() -> str:
    from app.core import settings_registry, working_records
    return f"Up to {settings_registry.resolve(working_records.SINK_KEY)} MB; the oldest lines go first."


STORES = (
    Store("audit_logs", "Every event: who acted (the username), what happened, when and its outcome, with the "
          "personal data the recording levels keep: names, a name typed at a failed sign-in, email addresses, the "
          "address and the browser description.", _audit_kept, table="audit_logs", follows_levels=True),
    Store("security_records", "Each failed sign-in in full: the name exactly as typed (which can be a password typed "
          "into the wrong box), the address and how it came in, for blocking and investigating attacks.",
          _security_record_kept, table="security_records"),
    Store("security_alerts", "Security alerts, with the name and the address that raised them.", _alerts_kept,
          table="security_alerts"),
    Store("active_sessions", "Each sign-in session: its address and browser, so you can see where you are signed in.",
          _sessions_kept, table="active_sessions"),
    Store("pending_logins", "A sign-in waiting for its second factor: its address.",
          lambda: "Minutes: until the sign-in finishes or expires, then with the sessions.", table="pending_logins"),
    Store("webauthn_credentials", "Your passkeys: each key's public part and the name you gave it, when it was "
          "made and last used, and a hash of the session that made it.",
          lambda: "Until you remove it; a passkey an administrator's reset retired, 30 days.",
          table="webauthn_credentials"),
    Store("external_identities", "Your link to an identity provider: who the provider says you are (its identifier "
          "for you), the email address and name it sent when the link was made, and when you last signed in through "
          "it, when it last refused you, and which sign-in deadline you were last told about.", lambda: "Until you or an administrator unlink it, or your account is deleted.",
          table="external_identities"),
    Store("sso_sessions", "For a session signed in through an identity provider: the provider's session identifier "
          "and its identifier for you, when the provider signed you in, and, when the provider sign-out option is "
          "on, the provider's token for that sign-in, encrypted.",
          _sessions_kept, table="sso_sessions"),
    Store("sso_providers", "The identity providers administrators configured, who configured each, and the summary "
          "of its last test sign-in (the tester's username, and the account a sign-in of the tester's identity "
          "would link or create).",
          lambda: "Until an administrator removes the provider.", table="sso_providers"),
    Store("sso_admin_requests", "A sign-in that found you in a provider group mapped to the administrator role: the "
          "request waiting for another administrator, and who decided it.",
          lambda: "7 days unless decided; a decided one with the audit log.", table="sso_admin_requests"),
    Store("sign_in_lockouts", "The address of failed sign-ins counted towards a lock.",
          lambda: "Until the lock ends: a day at most.", table="sign_in_lockouts"),
    Store("sign_in_phantoms", "While the cache is down, the address of failed sign-ins for a name that is no "
          "account, counted as an account's are (the name only as a keyed stand-in).",
          lambda: "A day after the last failure or the lock's end (30 days for a lock with no end).",
          table="sign_in_phantoms"),
    Store("rate_limit_records", "The address or account counted by the request limits when the cache is down.",
          lambda: "An hour.", table="rate_limit_records"),
    Store("receiver_upload_sessions", "The address of someone uploading through an upload link.",
          lambda: "For the upload's life, then with the upload's own records.", table="receiver_upload_sessions"),
    Store("activity_saved_searches", "Searches administrators saved on the Activity page: the account, address or "
          "text they search for. A name typed at a failed sign-in is kept as the recording levels keep it.",
          lambda: "Until the administrator deletes the search, or their account is deleted.",
          table="activity_saved_searches"),
    Store("compliance", "Compliance access: who holds the auditor right; each investigation (a case) and legal hold, "
          "who asked for it and who approved it, its sealed reasons, the vaults it covers, the owners told and the "
          "files opened; names revealed with their sealed reasons; files a legal hold keeps after they are deleted.",
          _compliance_kept),
    Store("notifications", "Your notifications, including one telling you of a sign-in or a change to your account "
          "from an address.", _notifications_kept, table="notifications"),
    Store("cache", "Counts of requests and failed sign-ins by address and by account, in the cache.",
          lambda: "Minutes, or a day at most."),
    Store("container_output", "The server's output, which shows each request's address and route.",
          lambda: "As long as the operator's log rotation keeps it."),
    Store("log_access_file", "A copy of the server's output kept for log access.",
          _log_access_file_kept),
    Store("backups", "Backups of the database and its settings, made by the operator.",
          lambda: "As long as the operator keeps them."),
)

# In a vault that keeps no addresses (KEEP_NO_ADDRESSES, app/core/addresses.py), what these stores hold instead.
_PLACE = "a random code for the place, made with a key that is only in the server's memory and new every day"
WITHOUT_ADDRESSES = {
    "audit_logs": "Every event: who acted (the username), what happened, when and its outcome, with the personal data "
                  "the recording levels keep: names, a name typed at a failed sign-in, email addresses and the browser "
                  "description.",
    "security_records": "Each failed sign-in in full, but for where it came from: the name exactly as typed (which can "
                        "be a password typed into the wrong box), for blocking and investigating attacks.",
    "security_alerts": "Security alerts, with the name that raised them.",
    "active_sessions": "Each sign-in session and its browser, so you can see where you are signed in.",
    "pending_logins": "A sign-in waiting for its second factor.",
    "sign_in_lockouts": f"Failed sign-ins counted towards a lock, by {_PLACE}.",
    "sign_in_phantoms": "While the cache is down, failed sign-ins for a name that is no account, counted as an "
                        f"account's are (the name only as a keyed stand-in), by {_PLACE}.",
    "rate_limit_records": f"What the request limits count when the cache is down: an account, or {_PLACE}.",
    "receiver_upload_sessions": "An upload through an upload link, without a word of who sends it.",
    "sso_sessions": "For a session signed in through an identity provider: the provider's session identifier and its "
                    "identifier for you, when the provider signed you in, and, when the provider sign-out option is "
                    "on, the provider's token for that sign-in, encrypted, unless it names an address.",
    "activity_saved_searches": "Searches administrators saved on the Activity page: the account or text they search "
                               "for. A name typed at a failed sign-in is kept as the recording levels keep it.",
    "notifications": "Your notifications, including one telling you of a sign-in or a change to your account.",
    "cache": f"Counts of requests and failed sign-ins by account and by {_PLACE}, in the cache.",
    "container_output": "The server's output, which shows each request's route.",
}
NO_ADDRESSES = ("This vault keeps no addresses: it does not write down where a sign-in or a request comes from. To "
                "stop somebody who guesses passwords it counts by " + _PLACE + ". Once that key is gone, 25 hours "
                "after it was made at the latest, nobody can turn the code back into an address.")

# Tables with an address or a name column that are not a store of personal data, and why.
NOT_STORES = {
    "audit_privacy_policies": "its ip and user_agent columns hold recording levels, not addresses",
    "vault_key_proofs": "its source column says how a key check was set up (create, rotate, bootstrap, owner reset)",
}

_PERSONAL_COLUMN = r"(^|_)(ip|ip_address|client_ip|address|source|identifier|user_agent)$"


def unlisted_stores(metadata) -> list:
    """Tables with a column that holds an address, an identifier counted by address, or a browser description,
    that neither STORES lists nor NOT_STORES explains. A store the notice does not list is a store users are
    not told about."""
    import re
    listed = {s.table for s in STORES if s.table} | set(NOT_STORES)
    out = []
    for name, table in sorted(metadata.tables.items()):
        if name not in listed and any(re.search(_PERSONAL_COLUMN, c.name) for c in table.columns):
            out.append(name)
    return out


WHO_CAN_SEE = (
    "Administrators see every event on the Activity page, with the personal data recorded at these levels. Vault, "
    "file and folder names only for vaults they can read themselves.",
    "You see your own sessions, notifications and the events of your account where the app shows them.",
    "The operator who runs this vault can read the database and its backups.",
)
FINGERPRINT_CAVEAT = ("A fingerprint hides a name from someone who reads the database without the server's "
                      "configuration file; anyone who holds that file (it is in the operator's backups) can test "
                      "guesses, and finds a short or common name quickly. Any administrator can also test a guess "
                      "of a name typed at a failed sign-in, by searching the Activity page for it.")
LEVEL_WORDS = {
    ap.NONE: "Not recorded",
    ap.FINGERPRINT: "Recorded as a fingerprint (a keyed code, not the value)",
    ap.SHORTENED: ("Shortened: only the network it is in is kept (the first three parts of an IPv4 address, the "
                   "first three groups of an IPv6 address)"),
    ap.FULL: "Recorded in full",
}
# Who else can see it, while compliance access is on.
AUDITORS_CAN_SEE = ("Auditors (accounts two administrators gave the auditor right) see the activity log as administrators "
                    "do, with vault, file and folder names only for vaults they can read themselves; in an "
                    "investigation an independent administrator approved, the files of the vaults it covers, and "
                    "their names.")
COMPLIANCE_OFF = ("Compliance access is turned off on this server: nobody can open another person's vault through an "
                  "investigation, and no auditor reads the activity log.")
PASSWORD_WORDS = {
    "refuse": "A case never opens a vault with a password.",
    "with_password": "A vault with a password opens in a case only with its password, which the auditor must give.",
    "override": ("On this server, an approved case may open a vault with a password without its password; its owner "
                 "is told so when the case begins."),
}


def compliance_notice() -> dict:
    """What compliance access lets anyone do here, as configured now, in plain words: whether it is on, what a case
    opens and what it never opens, that owners are told, exports, reveals, holds, and how long it is all kept."""
    from app.core import compliance_settings as cs
    if cs.current(cs.ACCESS) == cs.DISABLED:
        return {"enabled": False, "lines": [COMPLIANCE_OFF]}
    exports = cs.current(cs.EXPORT) == cs.ALLOWED
    return {"enabled": True, "lines": [
        "An auditor is an account two administrators gave the auditor right: one proposes it, a second one, "
        f"independent of them and of the account, approves it. It lasts {_days(cs.current(cs.AUDITOR_GRANT_DAYS))} at "
        "most, and ends or is suspended when the account's sign-in details change.",
        "In an investigation (a case) that an administrator independent of the auditor approves, the auditor can open "
        f"the files of the vaults it covers, for {_days(cs.current(cs.MAX_ACCESS_DAYS))} at most at a time"
        + (" and export copies of them." if exports else "; exports are turned off on this server.")
        + " Each vault's owner is told at once in the app (and by email when this server sends email and the owner "
        "has an address), and sees every file opened as it happens. "
        "People named in a case can neither approve it nor see it.",
        "A case never opens a zero-knowledge vault: the server cannot. " + PASSWORD_WORDS.get(
            cs.current(cs.PASSWORD_VAULTS), PASSWORD_WORDS["with_password"]),
        "An auditor can reveal a name an event recorded in full, outside a case, giving a reason; the vault's owner "
        "is told, and sees each reveal on Access to my vaults. Never for a vault that has a password now, or a "
        "zero-knowledge one.",
        "A legal hold keeps what is deleted from a vault until it is released; its owner is told, and the people "
        "using the vault see the deletion as done.",
        "When anyone but a vault's owner gives another person access to it, or more access than they had, the owner "
        "is told in the app, with who that person is and where their account came from; by email too when the one "
        "who gave it could not open that vault themselves, this server sends email and the owner has an address.",
        f"The records of compliance access are kept at least {_days(cs.current(cs.RECORD_MIN_DAYS))} after a case "
        "closes, whatever the activity log's own retention says.",
    ]}


NOTICE_KEYS = ("recording_notice_legal_basis", "recording_notice_contact")
NOTICE_MAX_LENGTH = 1000


# --------------------------------------------------------------------------- the public notice

def _stated(db) -> dict:
    from app.core import settings_store
    value = settings_store.global_settings(db)
    out = {}
    for key in NOTICE_KEYS:
        text = value.get(key)
        out[key] = text.strip()[:NOTICE_MAX_LENGTH] if isinstance(text, str) and text.strip() else None
    return out


def _contact_fallback(db) -> Optional[str]:
    """The brand's contact address, or its support address, where the operator set one. The address each has from the
    start is the maker's of this software, who can answer no question about this vault: with no other, none is
    stated, and the notice names the vault's administrators. Written out by the operator, in the environment or on
    the Branding page, that same address is their choice (a vault its maker hosts), and is stated."""
    try:
        from app.config.branding import get_branding
        from app.config.effective import _field_default, get_effective_branding, load_brand_overrides
        cfg = get_effective_branding(db)
        in_the_environment, on_the_page = get_branding().model_fields_set, load_brand_overrides(db)
        for name in ("contact_email", "support_email"):
            address = getattr(cfg, name)
            if address and (address != _field_default(name) or name in in_the_environment
                            or str(on_the_page.get(name) or "").strip().lower() == address):
                return address
        return None
    except Exception:  # noqa: BLE001 -- the notice says none was stated
        return None


def _level_words(key: str, level: str) -> str:
    words = LEVEL_WORDS[level]
    if key == ap.IP and level == ap.FULL:
        try:
            days = _full_address_days()
        except Exception:  # noqa: BLE001 -- the level alone
            days = 0
        if days:
            words += f", then shortened to the network it is in after {_days(days)} ({ARCHIVED_DAY_LATER})"
    return words


def build_notice(db) -> dict:
    """The public notice, as configured now. Never names a person, an address or a past version."""
    policy = ap.current()
    levels = ap.effective(policy.levels)
    stated = _stated(db)
    try:
        compliance = compliance_notice()
    except Exception:  # noqa: BLE001 -- a setting that cannot be read: the section says to ask the operator
        compliance = {"enabled": None, "lines": ["Ask the operator whether compliance access is on."]}
    stores = []
    kept_addresses = addresses.keeps_addresses()
    for store in STORES:
        try:
            kept = store.kept()
        except Exception:  # noqa: BLE001 -- a store whose lifetime cannot be read is still listed
            kept = "See the operator."
        what = store.what if kept_addresses else WITHOUT_ADDRESSES.get(store.key, store.what)
        stores.append({"key": store.key, "what": what, "kept": kept, "follows_levels": store.follows_levels})
    return {
        "version": policy.version,
        "levels": [{"key": key, "label": ap.LABELS[key], "level": levels[key], "words": _level_words(key, levels[key])}
                   for key in ap.POLICY_KEYS],
        "always": "Every event is recorded: who acted (an account's username), what happened, when and its outcome. "
                  "Passwords, codes and link tokens are never recorded.",
        "fingerprints": FINGERPRINT_CAVEAT if any(levels[k] == ap.FINGERPRINT for k in ap.POLICY_KEYS) else None,
        "who_can_see": list(WHO_CAN_SEE) + ([AUDITORS_CAN_SEE] if compliance["enabled"] else []),
        **({} if kept_addresses else {"addresses": NO_ADDRESSES}),
        "compliance": compliance,
        "legal_basis": stated["recording_notice_legal_basis"],
        "contact": stated["recording_notice_contact"] or _contact_fallback(db),
        "stores": stores,
        "changes": "Each change of the levels applies to events recorded from then on, and every user is told.",
    }


def notice(db) -> dict:
    """build_notice, for each request, kept nowhere: what people are told never trails what is recorded. The levels
    come from this process's copy of the policy, the one its recording follows (app/core/audit_privacy.py); the
    other settings from the settings registry's copy in memory; the legal basis and contact through the settings
    store (app/core/settings_store.py), whose stamp makes a save in any process seen by the next request. So a
    request asks the database for the stamp, for the row only after a save, and for the branding row when no
    contact is stated; the general request limit applies to the route like any other."""
    return build_notice(db)


# --------------------------------------------------------------------------- the banner and the notification

SEEN_ACTION = "privacy_notice_seen"
NOTIFICATION_TYPE = "recording_levels_changed"
NOTIFICATION_TARGET = "#recording"


def banner(user, version: int, *, known: int = 1) -> dict:
    """What the page shows a signed-in user: whether the levels changed since they last read the notice, or since
    their account was made (``known``, the version in force then: an account made later was never told
    otherwise, so nothing changed for it). Version 1 is what the vault recorded before the levels existed, so it
    is never a change."""
    seen = max(getattr(user, "privacy_seen_version", None) or 1, known or 1)
    return {"version": version, "seen": seen, "show": version > seen,
            "text": "What this vault records has changed. See what is recorded and how long it is kept."}


def announce(version: int, *, session_factory=None, nudge: Optional[Callable[[str], None]] = None,
             nudge_many: Optional[Callable[[list], None]] = None) -> int:
    """Notify every active account of version ``version``, once each (dedup ``privacy:v<n>``): one notification
    each, written for all of them together (app/core/notification_rows.py), an account already told of this
    version skipped. Never raises. ``nudge(user_id)`` tells a signed-in user's page at once; ``nudge_many(ids)``
    tells all of them in one go. Returns how many were notified."""
    from app.core import notification_rows
    factory = session_factory or ap._default_session_factory
    notified = []
    try:
        db = factory()
    except Exception:  # noqa: BLE001
        return 0
    try:
        notified = notification_rows.write(
            db, None, active_only=True, ntype=NOTIFICATION_TYPE, title="What this vault records has changed",
            body=f"The recording levels are now version {version}. See what is recorded and how long it is kept.",
            target=NOTIFICATION_TARGET, dedup_prefix=f"privacy:v{version}")
        db.commit()
    except Exception:  # noqa: BLE001 -- the banner still shows at the next sign-in
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return 0
    finally:
        db.close()
    if nudge_many is not None and notified:
        try:
            nudge_many([str(uid) for uid in notified])
        except Exception:  # noqa: BLE001
            pass
    if nudge is not None:
        for uid in notified:
            try:
                nudge(str(uid))
            except Exception:  # noqa: BLE001
                pass
    return len(notified)
