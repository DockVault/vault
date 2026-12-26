"""The vault's mail server and the self-service password reset, read and set from the host.

``mail-server set``, ``show``, ``clear`` and ``test``, and ``password-reset on``, ``off`` and ``status`` of the host
command (app/core/host_operator.py). An administrator has the same settings on the web (Settings, Email and Accounts).
On a personal deployment without an administrator of its own they are set here and nowhere else: the administration
there is run by an account made for one run, which may read no person's files, and whoever chooses the server the
vault's mail goes through reads the reset links it sends (app/core/run_admins.py, refuse_settings).

What is set here is what the web shows and uses: the default sending profile (models.EmailProfile), and
``password_reset_enabled`` among the general settings. Each change is recorded in the same transaction, under
``operator@host``, with the words an administrator's has. The password is read from standard input, stored encrypted,
and never shown again, here or on the web.
"""
import ipaddress
import json
import threading

from sqlalchemy.exc import IntegrityError

from app.core import mail_relay
from app.core.host_accounts import BY, HOST, Refused

NOTHING_CHANGED = "Nothing was changed."
NOT_UTF8 = f"Standard input is not text in UTF-8. {NOTHING_CHANGED}"

# What set reads: one JSON object, no longer than this, with these names and no other.
INPUT_BYTES = 64 * 1024
TEXTS = {"host": 255, "username": 255, "password": 4096, "from_address": 255, "from_name": 120}
NAMES = ("host", "port", "security", "username", "password", "from_address", "from_name",
         "allow_unverified_certificate")
NO_INPUT = ("mail-server set reads one JSON object from standard input, with host and from_address, and as needed "
            "port, security (starttls or tls), username, password, from_name and allow_unverified_certificate. "
            f"{NOTHING_CHANGED}")

# The vault speaks TLS from the first byte on this port, and STARTTLS on every other (app/core/email_send.py).
TLS_PORT = 465
SECURITY = ("starttls", "tls")

# The mail settings of the time before sending profiles, still among the general settings: used while no profile is
# the default one, and copied into one at a start that finds none (email_send.seed_default_profile).
EARLIER = (*mail_relay.FIELDS, mail_relay.PASSWORD, "from_email", "from_name")

NOT_AN_ADDRESS = "--to must be one email address. Nothing was sent."

# How long test waits for the mail server before it answers that there was none.
TEST_SECONDS = 20.0
RESET = "password_reset_enabled"


def _text(given, name):
    value = given.get(name)
    if value is None:
        return ""
    if not mail_relay.is_text(value):
        raise Refused(f"{name} is text. {NOTHING_CHANGED}")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise Refused(f"{name} holds a line break or another control character. {NOTHING_CHANGED}")
    if len(value) > TEXTS[name]:
        raise Refused(f"{name} is longer than {TEXTS[name]} characters. {NOTHING_CHANGED}")
    return value if name == "password" else value.strip()


def _address(value, name) -> str:
    """``value`` when it is one address, as the web's sending profiles ask it; refused otherwise."""
    if not mail_relay.is_an_address(value):
        raise Refused(f"{name} must be one email address. {NOTHING_CHANGED}")
    return value


def _sender(address, name) -> str:
    """The From address a message is sent from with ``name``, refused in the words of the sending
    (email_send.sender_address) where it could never be one; and an address alone, as the name has a place of its
    own."""
    from app.core import email_send
    try:
        email_send.sender_address({"from_email": address, "from_name": name})
    except ValueError as exc:
        said = str(exc)
        raise Refused(f"{said[:1].upper()}{said[1:]}. {NOTHING_CHANGED}") from None
    return _address(address, "from_address")


def _is_a_host(value) -> bool:
    if any(c.isspace() or c in "/@[]" for c in value):
        return False
    if ":" not in value:
        return True
    try:
        return ipaddress.ip_address(value).version == 6
    except ValueError:
        return False


def json_object(text, no_input) -> dict:
    """The JSON object ``text`` holds, as read from standard input; refused when it holds none, with ``no_input`` when
    there is nothing at all. Never with the reader's own words: they quote what was read."""
    if not (text or "").strip():
        raise Refused(no_input)
    if len(text) > INPUT_BYTES:
        raise Refused(f"That is more than {INPUT_BYTES} characters. {NOTHING_CHANGED}")
    if not mail_relay.is_text(text):
        raise Refused(NOT_UTF8)
    try:
        given = json.loads(text)
    except (ValueError, RecursionError):
        given = None
    if not isinstance(given, dict):
        raise Refused(f"Standard input does not hold a JSON object. {NOTHING_CHANGED}")
    return given


def read_settings(text) -> dict:
    """The mail server ``text`` describes, checked, under the names a sending profile stores it. A name this release
    does not know is refused, never left out: a password under a misspelled name would be missed at the first email."""
    given = json_object(text, NO_INPUT)
    unknown = sorted(set(given) - set(NAMES))
    if unknown:
        raise Refused(f"mail-server set reads {', '.join(NAMES)}, and nothing else. {NOTHING_CHANGED}")
    texts = {name: _text(given, name) for name in TEXTS}
    if not texts["host"]:
        raise Refused(f"Name the mail server with host. {NOTHING_CHANGED}")
    if not _is_a_host(texts["host"]):
        raise Refused(f"host is a name or an IP address alone, with no port and no https://. {NOTHING_CHANGED}")
    security = given.get("security")
    if security is not None and security not in SECURITY:
        raise Refused(f"security is starttls or tls. {NOTHING_CHANGED}")
    port = given.get("port")
    if port is None:
        port = TLS_PORT if security == "tls" else mail_relay.DEFAULT_PORT
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise Refused(f"port is a whole number from 1 to 65535. {NOTHING_CHANGED}")
    if security is not None and (security == "tls") != (port == TLS_PORT):
        raise Refused(f"The vault speaks TLS from the start on port {TLS_PORT} and STARTTLS on every other port: "
                      f"security {security} does not go with port {port}. {NOTHING_CHANGED}")
    insecure = given.get("allow_unverified_certificate", False)
    if not isinstance(insecure, bool):
        raise Refused(f"allow_unverified_certificate is true or false. {NOTHING_CHANGED}")
    if bool(texts["username"]) != bool(texts["password"]):
        raise Refused("username and password go together: give both, or neither for a server that asks for none. A "
                      f"password set before is not kept. {NOTHING_CHANGED}")
    return {"smtp_server": texts["host"], "smtp_port": port, "smtp_username": texts["username"] or None,
            "smtp_password": texts["password"], "smtp_allow_insecure_tls": insecure,
            "from_email": _sender(texts["from_address"], texts["from_name"]), "from_name": texts["from_name"] or None}


def _shown(stored, *, password, problem=None) -> dict:
    """What a mail server is told as: everything but its password. ``problem``: why the stored password cannot be
    used, when it cannot."""
    port = mail_relay.of(stored).port
    out = {"host": stored.get("smtp_server") or None, "port": port,
           "security": "tls" if port == TLS_PORT else "starttls", "username": stored.get("smtp_username") or None,
           "has_password": bool(password), "from_address": stored.get("from_email") or None,
           "from_name": stored.get("from_name") or None,
           "allow_unverified_certificate": bool(stored.get("smtp_allow_insecure_tls"))}
    return {**out, "problem": problem} if problem else out


def _profile(profile) -> dict:
    from app.core import email_send
    opened = email_send.opened_relay_password(profile.smtp_password, str(profile.id))
    return _shown({name: getattr(profile, name) for name in (
        "smtp_server", "smtp_port", "smtp_username", "from_email", "from_name", "smtp_allow_insecure_tls")},
        password=profile.smtp_password, problem=opened.get(email_send.PASSWORD_REFUSED))


def _public_address():
    from app.core import email_actions
    return email_actions.public_base_url() or None


def show(db) -> dict:
    """``mail_server``: what the vault's mail goes through (None while nothing is set); ``others``: every other
    sending profile, with the messages that go through it instead (``sends``: their keys); ``public_address``: the
    address the links in a message are built on (None: no link is sent at all). Changes nothing."""
    from app.core import email_send, settings_store
    from app.core.models import EmailAction, EmailProfile, EmailTemplate
    default = email_send.default_profile(db)
    main = None
    if default is not None:
        main = _profile(default) if (default.smtp_server or "").strip() else None
    else:
        stored = settings_store.fresh_global_settings(db)
        if str(stored.get(mail_relay.SERVER) or "").strip():
            opened = email_send.opened_relay_password(stored.get(mail_relay.PASSWORD), settings_store.GLOBAL)
            main = _shown(stored, password=stored.get(mail_relay.PASSWORD),
                          problem=opened.get(email_send.PASSWORD_REFUSED))
    others = []
    for profile in db.query(EmailProfile).order_by(EmailProfile.created_at, EmailProfile.id).all():
        if default is not None and profile.id == default.id:
            continue
        sends = [key for key, in db.query(EmailAction.key).join(
            EmailTemplate, EmailTemplate.id == EmailAction.template_id).filter(
                EmailTemplate.profile_id == profile.id).order_by(EmailAction.key)]
        others.append({"name": profile.name, **_profile(profile), "sends": sends})
    return {"mail_server": main, "others": others, "public_address": _public_address()}


def _remove_the_earlier(db) -> tuple:
    """Take the mail settings of the time before there were sending profiles out of the general settings, their
    password among them, with a row of its own; the caller commits. ``(which were set, the settings as they were)``."""
    from app.core import settings_store
    from app.services.audit_logger import AuditLogger
    stored = settings_store.fresh_global_settings(db, lock=True)
    earlier = sorted(name for name in EARLIER if stored.get(name) not in (None, ""))
    if earlier:
        settings_store.write(db, settings_store.GLOBAL, {k: v for k, v in stored.items() if k not in EARLIER})
        db.add(AuditLogger(db).build_row(action="settings_updated", status="success", user=HOST,
                                         details={"keys": earlier, "by": BY}))
    return earlier, stored


def set_server(db, text) -> dict:
    """``mail-server set``: the vault's mail goes through the server ``text`` describes from now on. The default
    sending profile is written whole (nothing of the one before is kept, its password least of all), or made when
    there is none, and the mail settings of the time before there were profiles go, so no earlier password stays.
    Answers what show answers."""
    from app.core import email_send
    from app.core.models import EmailProfile
    from app.core.security import encrypt_secret
    from app.services.audit_logger import AuditLogger
    given = read_settings(text)
    profile = (db.query(EmailProfile).filter(EmailProfile.is_default.is_(True)).with_for_update()
               .populate_existing().order_by(EmailProfile.created_at, EmailProfile.id).first())
    before = mail_relay.of({})
    had = False
    action = "email_profile_updated"
    if profile is None:
        action = "email_profile_created"
        profile = EmailProfile(name="Mail server", description="Set by the server's operator.", is_default=True)
        db.add(profile)
    else:
        before, had = mail_relay.of_profile(profile), bool(profile.smtp_password)
    changes = mail_relay.changes(before, mail_relay.of(given))
    if given["smtp_password"] or had:
        changes[mail_relay.PASSWORD] = {"old": "(set)" if had else None,
                                        "new": "(set)" if given["smtp_password"] else None}
    for name, value in given.items():
        setattr(profile, name, (encrypt_secret(value) or None) if name == mail_relay.PASSWORD else value)
    try:
        db.flush()
        db.add(AuditLogger(db).build_row(
            action=action, status="success", user=HOST,
            details={"profile_id": str(profile.id), "name": profile.name, "changes": changes, "by": BY}))
        _remove_the_earlier(db)
        db.commit()
    except IntegrityError:
        # An administrator made another profile the default one meanwhile: only one may be (its unique index).
        db.rollback()
        raise Refused("Another mail server was set at the same moment. Nothing was changed: try again.", busy=True)
    mail_relay.tell_administrators(HOST)
    return show(db)


def clear(db) -> dict:
    """``mail-server clear``: the vault sends no mail until a server is set again. Every sending profile is removed,
    and the mail settings of the time before there were profiles with them, so a start brings none back. Answers how
    many profiles went, and whether the self-service password reset is still on, which sends nothing then."""
    from app.core.models import EmailProfile, EmailTemplate
    from app.services.audit_logger import AuditLogger
    logger = AuditLogger(db)
    # Locked in the order a save on the web takes them (app/api/email_studio_router.py): the default first, then the
    # others, oldest first. By age alone, this and a save that makes an older one the default each held a profile the
    # other waited for, and the database ended one of the two.
    profiles = (db.query(EmailProfile).with_for_update()
                .order_by(EmailProfile.is_default.desc(), EmailProfile.created_at, EmailProfile.id).all())
    for profile in profiles:
        db.query(EmailTemplate).filter(EmailTemplate.profile_id == profile.id).update(
            {"profile_id": None}, synchronize_session=False)
        db.add(logger.build_row(action="email_profile_deleted", status="success", user=HOST,
                                details={"profile_id": str(profile.id), "name": profile.name, "by": BY}))
        db.delete(profile)
    earlier, stored = _remove_the_earlier(db)
    db.commit()
    if profiles or earlier:
        mail_relay.tell_administrators(HOST)
    return {"cleared": bool(profiles or earlier), "profiles": len(profiles),
            "password_reset_on": bool(stored.get(RESET))}


def send_test(db, to, *, seconds=TEST_SECONDS) -> dict:
    """``mail-server test``: one short message to ``to`` through the vault's mail server, as it is set. Refused with
    the reason when it could not be sent, or when the server did not answer within ``seconds``."""
    from app.core import email_send
    from app.services.audit_logger import AuditLogger
    to = (to or "").strip()
    if not mail_relay.is_an_address(to) or len(to) > TEXTS["from_address"]:
        raise Refused(NOT_AN_ADDRESS)
    cfg = email_send.resolve_default_config(db)
    if cfg is None:
        raise Refused("No mail server is set: set one with mail-server set. Nothing was sent.")
    db.commit()                         # nothing of the database is held while the mail server is spoken to
    ended = []

    def send():
        try:
            email_send.smtp_send(cfg, email_send.build_message(
                cfg, to_addr=to, subject="DockVault test email",
                text_body=("This is a test email from your vault, sent by the server's operator.\n"
                           "If you received it, outbound email delivery is working.")))
            ended.append(None)
        except email_send.EmailSendError as refused:
            ended.append(refused.message)
        except Exception as exc:  # noqa: BLE001 -- said without its words, which may hold what was sent
            email_send.log_send_failure("test send failed", exc)
            ended.append("The email could not be prepared or sent.")
    # By this name the command knows the thread and does not wait for it once it has answered (host_operator.py): a
    # server that takes the connection and says nothing would hold it for as long as the vault's mail waits for one.
    sending = threading.Thread(target=send, name="mail-test", daemon=True)
    sending.start()
    sending.join(max(0.0, seconds))
    if not ended:
        raise Refused(f"The mail server at {cfg['smtp_server']}:{cfg['smtp_port']} did not answer in time, so it is "
                      "not known whether the message left. Check the address and the port.")
    if ended[0] is not None:
        raise Refused(ended[0])
    AuditLogger(db).log_action(action="email_profile_test_sent", status="success", user=HOST,
                               details={"to": to, "by": BY})
    return {"sent": True, "to": to}


def _mail_server_now(db) -> tuple:
    """``(whether a mail server is set, why its stored password cannot be used or None)``."""
    from app.core import email_send
    cfg = email_send.resolve_default_config(db)
    return cfg is not None, (cfg or {}).get(email_send.PASSWORD_REFUSED)


def reset_state(db, api) -> dict:
    """``password-reset status``: ``on``, and ``works``: whether a person who asks is sent a link now. That takes a
    mail server (``mail_server``) whose stored password opens (``problem`` says why it does not, when it does not), an
    address to build the link on (``public_address``: the first of ALLOWED_HOSTS) and the key the links are stored
    under. ``link_minutes``: how long a link stands. Changes nothing."""
    from app.core.password_reset import pepper_ok
    on, minutes = api._password_reset_policy(db)
    (server, problem), address = _mail_server_now(db), _public_address()
    state = {"on": on, "works": bool(on and server and not problem and address and pepper_ok(api._reset_pepper())),
             "mail_server": server, "public_address": address, "link_minutes": minutes}
    return {**state, "problem": problem} if problem else state


def set_reset(db, api, on: bool) -> dict:
    """``password-reset on`` and ``off``: whether a person may ask the sign-in page for a reset link by email. Turned on
    only once a mail server is set, and its password opens. Answers what status answers, with ``changed``."""
    from app.core import settings_store
    from app.services.audit_logger import AuditLogger
    server, problem = _mail_server_now(db)
    if on and not server:
        raise Refused("No mail server is set, so no reset link could be sent: set one first with mail-server set. "
                      f"{NOTHING_CHANGED}")
    if on and problem:
        raise Refused(f"{problem} No reset link could be sent: set the mail server again with mail-server set, and "
                      f"give its password. {NOTHING_CHANGED}")
    stored = settings_store.fresh_global_settings(db, lock=True)
    changed = bool(stored.get(RESET)) != on
    if changed:
        settings_store.write(db, settings_store.GLOBAL, {**stored, RESET: on})
        db.add(AuditLogger(db).build_row(
            action="settings_updated", status="success", user=HOST,
            details={"keys": [RESET], "changes": {RESET: {"old": bool(stored.get(RESET)), "new": on}}, "by": BY}))
    db.commit()
    return {**reset_state(db, api), "changed": changed}
