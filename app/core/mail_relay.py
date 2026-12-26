"""Where the stored mail relay password may go: one rule for every route that saves or tests a mail relay.

The SMTP password an administrator saves, with a sending profile (app/api/email_studio_router.py) or with the
older SMTP settings of the general settings (PUT /settings), is write-only: no page and no route returns it. A
request that keeps the stored password may therefore not change where it is sent:

    a request that changes the relay's server, port or username, or turns its certificate check off, and keeps
    a stored password, must carry the password itself. Without it the request is refused (REENTER_PASSWORD) and
    nothing is saved or sent.

A request that changes none of these keeps the stored password, as before. A relay with no stored password has
none to send, and one whose server is emptied sends nothing, so neither is asked. A request that replaces the
password, or removes it, keeps nothing that could be sent elsewhere.

Saving or testing a relay is also under the fixed step-up STEP_UP_ACTION (app/core/fixed_step_up.py): the
administrator's own password every time, and their second factor when they have one, whatever the step-up
matrix says. The routes record each refusal under REFUSED_ACTION, and each change they accept with the changes
this module names, so the audit log shows where a relay was pointed and by whom.

A save checks the rule twice: before its step-up, so a refused request spends none, and again after it, on the
stored relay it writes, locked until the save commits. Another save may have stored a password meanwhile; the
second check keeps it from being paired with this save's server. A save of the general settings may send some
SMTP settings and not others (a password alone, say), and is merged into what is stored: one that would change
them, on SMTP settings another save changed after it was checked and confirmed, is refused instead
(CHANGED_MEANWHILE, 409), so a password sent alone never lands on a server set meanwhile. A sending profile's save
always names its server, port and username. A test send sends what it read, as it read it, and needs no second
check.
"""
import re
from datetime import datetime, timedelta
from typing import Mapping, NamedTuple, Optional, Union

STEP_UP_ACTION = "admin.mail_relay.write"

# The refusal a route answers (400), as the page shows it beside the password field.
REASON = "smtp_password_required"
REENTER_PASSWORD = ("Re-enter the SMTP password to use a different server, port or username, "
                    "or to stop checking the server's certificate.")

# A save of the general settings that would change their SMTP settings, which another save changed after this one
# was checked and confirmed (409).
CHANGED_REASON = "smtp_settings_changed"
CHANGED_MEANWHILE = ("The mail server settings were changed while this save was being confirmed. "
                     "Load the settings again and save.")

# The audit row of a refused request.
REFUSED_ACTION = "mail_relay_change_refused"

# The notice to every administrator that the mail settings were changed, and how long one stands for what the same
# person changes after it.
NOTICE_TYPE = "mail_settings_change"
NOTICE_WINDOW = timedelta(minutes=10)

DEFAULT_PORT = 587

# What the rule compares, under the names the stored settings and the audit rows use.
SERVER = "smtp_server"
PORT = "smtp_port"
USERNAME = "smtp_username"
INSECURE_TLS = "smtp_allow_insecure_tls"
PASSWORD = "smtp_password"
FIELDS = (SERVER, PORT, USERNAME, INSECURE_TLS)

_OFF = ("", "false", "0", "no", "off")


class Relay(NamedTuple):
    """Where a relay sends its password: compared field by field, never displayed."""
    server: str
    port: Union[int, str]
    username: str
    insecure_tls: bool


def _port(value) -> Union[int, str]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return DEFAULT_PORT
    if isinstance(value, bool):
        return str(value)
    try:
        return int(str(value).strip())
    except ValueError:
        # Not a port: kept as written, so it differs from every port and counts as a change.
        return str(value).strip()


def _flag(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in _OFF
    return bool(value)


def relay(server=None, port=None, username=None, insecure_tls=False) -> Relay:
    """The relay these values describe. A server's case and surrounding spaces, a username's surrounding spaces
    and a missing port (the default, 587) make no difference."""
    return Relay(server=str(server or "").strip().lower(), port=_port(port),
                 username=str(username or "").strip(), insecure_tls=_flag(insecure_tls))


def of(values: Mapping) -> Relay:
    """The relay a mapping under the settings' names (smtp_server, smtp_port, ...) describes."""
    values = values or {}
    return relay(values.get(SERVER), values.get(PORT), values.get(USERNAME), values.get(INSECURE_TLS))


def of_profile(profile) -> Relay:
    """The relay a stored sending profile describes."""
    return relay(profile.smtp_server, profile.smtp_port, profile.smtp_username,
                 bool(getattr(profile, "smtp_allow_insecure_tls", False)))


def changes(before: Relay, after: Relay) -> dict:
    """{field: {"old": ..., "new": ...}} for what moves where the password goes: the server, the port or the
    username, and the certificate check when it is turned off. Turning the check back on moves nothing."""
    out = {}
    for field, old, new in ((SERVER, before.server, after.server), (PORT, before.port, after.port),
                            (USERNAME, before.username, after.username)):
        if old != new:
            out[field] = {"old": old, "new": new}
    if after.insecure_tls and not before.insecure_tls:
        out[INSECURE_TLS] = {"old": False, "new": True}
    return out


def keeps_profile_password(password) -> bool:
    """Whether a sending profile's save or test send keeps the profile's stored password: it carries none, or an
    empty one, as the form sends a password field left blank. The rule, the save and the test send each ask this,
    so they never disagree on whether a request carries a password. (A save of the general settings that sends an
    empty password removes the stored one instead.)"""
    return not password


def refused(before: Relay, after: Relay, *, password_stored: bool, password_kept: bool) -> dict:
    """The changes that refuse the request: changes(before, after) when the relay holds a stored password and the
    request keeps it (it neither carries a password nor removes the stored one) and the relay still has a server
    to send it to; otherwise none."""
    if not (password_stored and password_kept) or not after.server:
        return {}
    return changes(before, after)


# The end of an address in a network of its own, which nobody outside it can write to: vault@files.local.
_OF_A_NETWORK = re.compile(r"([@.])(local|localhost|test|home\.arpa)\Z", re.IGNORECASE)


def is_text(value) -> bool:
    """Whether ``value`` is text that can be stored: no number or list, and no character that cannot be written."""
    if not isinstance(value, str) or "\0" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def is_an_address(value) -> bool:
    """Whether ``value`` is one email address and nothing beside it, by the rules an invitation's address is read with
    (email_validator). An address in a network of its own is one here too: the vault's mail may go through a server of
    that network."""
    import email_validator
    if not isinstance(value, str) or not is_text(value):
        return False
    try:
        email_validator.validate_email(_OF_A_NETWORK.sub(r"\1network", value), check_deliverability=False,
                                       globally_deliverable=False)
    except email_validator.EmailNotValidError:
        return False
    return True


def _whole(value) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    try:
        return int(value)
    except ValueError:
        return None


def port_number(value) -> Optional[int]:
    """The port ``value`` names, a number or its digits as text; None when it names none."""
    port = _whole(value)
    return port if port is not None and 1 <= port <= 65535 else None


# What each mail setting must be, in the words of the refusal, and whether a value is that.
TEXT, SWITCH = "text", "true or false"
NUMBER, PORT_NUMBER = "a whole number", "a whole number from 1 to 65535"
_IS = {TEXT: is_text, SWITCH: lambda value: isinstance(value, bool), NUMBER: lambda value: _whole(value) is not None,
       # Left empty, it is the default one.
       PORT_NUMBER: lambda value: (isinstance(value, str) and not value.strip()) or port_number(value) is not None}
# The earlier mail settings among the general ones, and what a sending profile's save or test send carries. (A
# profile's port outside the range is refused by its model, as a text that is too long is.)
SETTINGS_KINDS = {SERVER: TEXT, PORT: PORT_NUMBER, USERNAME: TEXT, PASSWORD: TEXT, "from_email": TEXT,
                  "from_name": TEXT, INSECURE_TLS: SWITCH}
PROFILE_KINDS = {**SETTINGS_KINDS, PORT: NUMBER, "name": TEXT, "description": TEXT, "to_addr": TEXT,
                 "is_default": SWITCH}


def wrong_kind(given, kinds: Mapping, stored: Optional[Mapping] = None) -> Optional[str]:
    """What a request is told (400) whose mail settings hold a value of the wrong kind: the first such field and what
    it must be. None when there is none. A field left out, or given as None (nothing), is of every kind. One sent back
    as it is ``stored`` is no change, whatever an earlier release stored; the password is never sent back so."""
    for field, kind in kinds.items():
        value = given.get(field) if isinstance(given, Mapping) else None
        if value is None or _IS[kind](value):
            continue
        held = (stored or {}).get(field) if field != PASSWORD else None
        if type(value) is not type(held) or value != held:
            return f"{field} must be {kind}"
    return None


# What a sending profile's own fields take (app/api/email_studio_router.py: ProfileIn), which the earlier mail settings
# take as well: the longest text of each, and no line break or other control character, with which every message would
# be refused as it is built.
LONGEST = {SERVER: 255, USERNAME: 255, "from_email": 255, "from_name": 120}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DIGITS = re.compile(r"\s*|[0-9]+")


def is_a_sender(value) -> bool:
    """Whether ``value`` is a From address a message can be sent from (email_send.sender_address, which takes a name
    before it too), and the address in it is one by the rules of an invitation's (is_an_address). A sending profile's
    is judged by it as well."""
    from app.core import email_send
    try:
        read = email_send.sender_address({"from_email": value})
    except ValueError:                             # every message sent with it would be refused
        return False
    return (value or "").strip() == value and is_an_address(read.addr_spec)


def past_the_limits(stored: Mapping, given) -> Optional[str]:
    """What a save of the general settings is told (400) that would change an earlier mail setting to a value a sending
    profile does not take, or None. A value sent back as it is ``stored`` is no change, whatever it is: a whole-page
    save sends every field back, and an earlier release stored anything. Asked after wrong_kind."""
    stored = stored or {}
    changed = {field: given[field] for field in (*LONGEST, PORT)
               if isinstance(given, Mapping) and given.get(field) and given[field] != stored.get(field)}
    port = changed.pop(PORT, None)
    if isinstance(port, str) and not _DIGITS.fullmatch(port):
        return f"{PORT} must be {PORT_NUMBER}"
    for field, value in changed.items():
        if len(value) > LONGEST[field]:
            return f"{field} must be at most {LONGEST[field]} characters"
        if _CONTROL.search(value):
            return f"{field} must hold no line break and no other control character"
        if field == "from_email" and value.strip() and not is_a_sender(value):
            return f"{field} must be an email address"
    return None


def settings_change(stored: Mapping, payload) -> bool:
    """Whether a save of the general settings changes the mail relay they hold: a relay field whose value differs
    from the stored one, or any password at all. A whole-page save sends every field back as it is stored, which
    changes nothing; a password sent counts whatever it is, so the answer never says whether it matched."""
    if not isinstance(payload, Mapping):
        return False
    stored = stored or {}
    if PASSWORD in payload and (payload.get(PASSWORD) or stored.get(PASSWORD)):
        return True
    if not any(field in payload for field in FIELDS):
        return False
    after = of({**stored, **payload})
    before = of(stored)
    return before != after


def settings_relay(values: Mapping) -> tuple:
    """The SMTP settings held with the general settings, as a save of them must find them still when it merges:
    the relay and the stored password. Compared, never shown."""
    values = values or {}
    return of(values), values.get(PASSWORD) or ""


def sends_otherwise(stored: Mapping, payload) -> bool:
    """Whether a save of the general settings changes how the vault's emails go out: the relay (settings_change), the
    certificate check turned on again, or the address or name they come from."""
    stored = stored or {}
    return settings_change(stored, payload) or any(
        field in payload and (payload.get(field) or None) != (stored.get(field) or None)
        for field in (INSECURE_TLS, "from_email", "from_name"))


def tell_administrators(by) -> None:
    """Tell every active administrator, in the app, that ``by`` (an account, or host_accounts.HOST) changed the mail
    settings: whoever chooses the server the vault's emails go through can read the links for resetting a password.
    Called after the commit; never raises. One notice for what the same person changes within ten minutes, which names
    no single change and says so; another person's change is told by itself, and so is a further one to an
    administrator who dismissed the notice."""
    try:
        from app.api import api_server as api
        from app.core.database import get_db_context
        from app.core.models import Notification
        now = datetime.utcnow()
        whose = f"mail-settings:{by.id or 'host'}"
        with get_db_context() as db:
            admins = [str(a.id) for a in api._active_admins(db)]
            told = {str(user_id) for user_id, in db.query(Notification.user_id).filter(
                Notification.type == NOTICE_TYPE, Notification.dedup_key.like(f"{whose}:%"),
                Notification.created_at > now - NOTICE_WINDOW)}
        api._notify_users(
            [a for a in admins if a not in told], NOTICE_TYPE, title="The mail settings were changed",
            body=("How this vault sends its emails was changed, the links for resetting a password among them. "
                  f"By: {api._actor_text(by.username)}. If you did not expect this, look at Settings, Email, now. "
                  "What they change in the next ten minutes brings no other notice; the audit log lists each change."),
            # Two saves at the same moment: the second finds the key taken.
            target="#settings/email", dedup_prefix=f"{whose}:{int(now.timestamp() // NOTICE_WINDOW.total_seconds())}")
    except Exception as exc:  # noqa: BLE001
        print(f"⚠ mail settings notice skipped: {type(exc).__name__}")
