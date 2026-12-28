"""Shared SMTP sending + sending-profile resolution.

Used by the Email Studio (profile test-sends and, later, template sends) AND by the vault's own
system mail (email-change verification). Centralizing the connect / STARTTLS-strip-defense /
login / send sequence keeps the two paths from drifting apart.

Failures are raised as a categorized :class:`EmailSendError` (never a bare SMTP exception and never
the password); callers map the category to an HTTP status. The module depends only on the standard
library + SQLAlchemy models, so it stays importable without FastAPI.
"""

from __future__ import annotations

import smtplib
import ssl
import unicodedata
from email.errors import NonASCIILocalPartDefect
from email.headerregistry import Address, HeaderRegistry
from email.message import EmailMessage
from typing import Iterable, Optional

from sqlalchemy.orm import Session

# The single global settings blob that held the SMTP config before sending profiles existed. System
# mail falls back to it when no default profile is configured, so an already-running deployment keeps
# sending during and after the switch to profiles.


class EmailSendError(Exception):
    """A send failure classified as 'config' (400-worthy), or 'auth', 'certificate' or 'transport'
    (502-worthy)."""

    def __init__(self, category: str, message: str):
        super().__init__(message)
        self.category = category
        self.message = message


def _one_line(value, limit: int = 200) -> str:
    """``value`` as one printable line of at most ``limit`` characters."""
    return "".join(ch if ch.isprintable() else " " for ch in str(value or "")).strip()[:limit]


def log_send_failure(what: str, exc: BaseException) -> None:
    """Say, for the operator, that sending mail failed at ``what``: the error's class, and the mail server's reply
    code or the system's error number when there is one; never the error's text. A mail server's reply names what it
    refused, a recipient's address among them, and a message is not ours to vouch for (app/core/safe_log.py)."""
    code = getattr(exc, "smtp_code", None)
    number = getattr(exc, "errno", None)
    said = (f" (reply {code})" if isinstance(code, int) else f" (errno {number})" if isinstance(number, int) else "")
    print(f"[email] {what}: {type(exc).__name__}{said}")


def certificate_not_verified(exc: "ssl.SSLCertVerificationError", host: str, port) -> EmailSendError:
    """The error for a mail server whose certificate the vault could not verify, logged like the other
    send failures. It has its own category and says what happened, with OpenSSL's reason, rather than
    blaming the server address or the From address: an installation whose mail server presents a
    certificate from an authority the vault no longer trusts must be able to tell. It is raised during
    the TLS handshake, before the vault has sent the server a password or a message."""
    reason = _one_line(getattr(exc, "verify_message", None) or getattr(exc, "reason", None)
                       or "no reason given").rstrip(".")
    where = f"{_one_line(host)}:{port}"
    print(f"[email] send refused: the certificate of the mail server at {where} could not be "
          f"verified: {reason} (verify code {getattr(exc, 'verify_code', None)})")
    return EmailSendError(
        "certificate",
        f"The mail server's certificate could not be verified: {reason}. No password or message was "
        f"sent to {where}. Check that the server address is the name on its certificate and that the "
        "certificate comes from an authority the vault trusts.")


# Where a send configuration says why its stored password was not opened. A stored mail relay password this build
# cannot open (sealed by a newer release, under a key this server does not hold, or changed) is never sent as the
# password and never used as if it were the password itself: the configuration carries the reason instead, and a
# send through it is refused as a configuration error before anything is connected.
PASSWORD_REFUSED = "smtp_password_refused"
_PASSWORD_UNSUPPORTED = ("The stored SMTP password was saved by a newer release of DockVault, or under a key this "
                         "server does not hold. Update DockVault, or enter the password again.")
_PASSWORD_INVALID = "The stored SMTP password cannot be opened. Enter the password again."
# A failed self-test is for the operator to see: the server log names, at start, the provider that failed.
_PASSWORD_UNAVAILABLE = ("The stored SMTP password cannot be opened: the encryption it was saved with is not "
                         "available on this server (see the server log). Enter the password again.")


def seal_relay_password(password: str) -> str:
    """A mail relay password as it is stored, in a sending profile or with the earlier mail settings: sealed under the
    deployment key, or empty for none. Every path that stores one goes through it or, for a sending profile's save,
    through encrypt_secret itself (app/api/email_studio_router.py)."""
    from app.core.security import encrypt_secret
    return encrypt_secret(password)


def _stored_readable(stored) -> bool:
    """Whether a stored mail relay password is the password itself, as an earlier release left it on two paths. A value
    sealed by this server is not, nor is one that only looks sealed because it was sealed under another key: sealing
    that one again would make it look like a password that opens."""
    from app.core.security import is_fernet_token, is_sealed_secret
    return isinstance(stored, str) and bool(stored) and not is_sealed_secret(stored) and not is_fernet_token(stored)


def seal_stored_relay_passwords(db: Session) -> int:
    """Seal every mail relay password the database still holds as readable text; how many there were. Run at the start,
    and nothing to do from the second one on. Up to 0.40.0 a password saved with the earlier mail settings
    (PUT /settings), and the one imported from them into the first sending profile, were stored as typed. Every release
    since 0.13.0 opens the sealed form, so going back needs nothing. Each row is read again under its lock, so a
    password saved meanwhile is never overwritten."""
    from app.core import settings_store
    from app.core.models import EmailProfile
    sealed = 0
    if _stored_readable(settings_store.global_settings(db).get("smtp_password")):
        cfg = settings_store.fresh_global_settings(db, lock=True)
        if _stored_readable(cfg.get("smtp_password")):
            cfg["smtp_password"] = seal_relay_password(cfg["smtp_password"])
            settings_store.write(db, settings_store.GLOBAL, cfg)
            sealed += 1
        db.commit()
    readable = [row_id for row_id, stored in db.query(EmailProfile.id, EmailProfile.smtp_password)
                if _stored_readable(stored)]
    for row_id in readable:
        p = (db.query(EmailProfile).filter(EmailProfile.id == row_id)
             .populate_existing().with_for_update().first())
        if p is not None and _stored_readable(p.smtp_password):
            p.smtp_password = seal_relay_password(p.smtp_password)
            sealed += 1
        db.commit()
    return sealed


def opened_relay_password(stored, row: str) -> dict:
    """The send configuration's password fields for a mail relay password stored in ``row`` (a profile's id, or
    the earlier mail settings' row, settings_store.GLOBAL): ``{"smtp_password": <opened>}``,
    or an empty password with the reason it was not opened under PASSWORD_REFUSED. decrypt_secret returns a
    legacy plaintext value unchanged, and so a value sealed under another key, which is not a password: that one is
    refused here, never sent to the mail server as if it were. So is a stored value that is not text. A value whose
    encryption this server cannot run (its provider failed its self-test) is not opened either: never used as the
    password, and never an unhandled error."""
    from app.core.crypto_providers import ProviderError
    from app.core.security import (SealedSecretRefused, SealedSecretUnsupported, SecretPurpose,
                                   decrypt_secret, is_fernet_token)
    if stored and not isinstance(stored, str):
        return {"smtp_password": "", PASSWORD_REFUSED: _PASSWORD_INVALID}
    try:
        opened = decrypt_secret(stored or "", SecretPurpose.MAIL_RELAY_PASSWORD, row=row)
        if opened and opened == stored and is_fernet_token(stored):
            return {"smtp_password": "", PASSWORD_REFUSED: _PASSWORD_INVALID}
        return {"smtp_password": opened}
    except SealedSecretUnsupported:
        return {"smtp_password": "", PASSWORD_REFUSED: _PASSWORD_UNSUPPORTED}
    except SealedSecretRefused:
        return {"smtp_password": "", PASSWORD_REFUSED: _PASSWORD_INVALID}
    except ProviderError:
        return {"smtp_password": "", PASSWORD_REFUSED: _PASSWORD_UNAVAILABLE}


def _refuse_unopened_password(cfg: dict) -> None:
    refused = cfg.get(PASSWORD_REFUSED)
    if refused:
        raise EmailSendError("config", refused)


def _profile_to_cfg(p) -> dict:
    # DECRYPT the at-rest password so system mail (and any resolve_default_config caller) authenticates
    # with the real secret, not the stored Fernet token. Also carry the per-profile insecure-TLS opt-out.
    return {
        "smtp_server": p.smtp_server or "",
        "smtp_port": p.smtp_port or 587,
        "smtp_username": p.smtp_username or "",
        **opened_relay_password(p.smtp_password, str(p.id)),
        "from_email": p.from_email or "",
        "from_name": p.from_name or "",
        "smtp_allow_insecure_tls": bool(getattr(p, "smtp_allow_insecure_tls", False)),
    }


def _legacy_cfg(db: Session) -> dict:
    """The earlier mail settings, read as text and a port whatever is stored: up to 0.40.0 a save took a number or a
    list there, and every reader of the settings failed on it."""
    from app.core import mail_relay, settings_store
    cfg = settings_store.global_settings(db)
    return {
        "smtp_server": str(cfg.get("smtp_server") or ""),
        "smtp_port": mail_relay.port_number(cfg.get("smtp_port")) or mail_relay.DEFAULT_PORT,
        "smtp_username": str(cfg.get("smtp_username") or ""),
        **opened_relay_password(cfg.get("smtp_password"), settings_store.GLOBAL),
        "from_email": str(cfg.get("from_email") or ""),
        "from_name": str(cfg.get("from_name") or ""),
    }


def default_profile(db: Session):
    """The single default EmailProfile, or None. Deterministic order in case an old row ever slipped
    past the partial-unique-index backstop."""
    from app.core.models import EmailProfile
    return (db.query(EmailProfile)
            .filter(EmailProfile.is_default.is_(True))
            .order_by(EmailProfile.created_at, EmailProfile.id)
            .first())


def resolve_default_config(db: Session) -> Optional[dict]:
    """The config the vault's own system mail sends through: the default profile if there is one,
    otherwise the legacy global SMTP config. None when neither has both a server and a From address."""
    p = default_profile(db)
    cfg = _profile_to_cfg(p) if p else _legacy_cfg(db)
    if (cfg.get("smtp_server") or "").strip() and (cfg.get("from_email") or "").strip():
        return cfg
    return None


def smtp_configured(db: Session) -> bool:
    """True when system mail can send: resolve_default_config finds a config, and its stored password (if it has one)
    opens on this server. One that does not is never used, so every send would be refused."""
    cfg = resolve_default_config(db)
    return cfg is not None and not cfg.get(PASSWORD_REFUSED)


def seed_default_profile(db: Session) -> bool:
    """One-time import: if NO profiles exist yet and the legacy global SMTP config has a server + From
    address, copy it into a default EmailProfile so system mail and the new UI start from the config
    the deployment already had. The password is opened and sealed again for its new place, never stored as
    readable text. Idempotent — a no-op once any profile exists. Returns True if seeded."""
    from app.core.models import EmailProfile
    if db.query(EmailProfile.id).first() is not None:
        return False
    legacy = _legacy_cfg(db)
    if not ((legacy.get("smtp_server") or "").strip() and (legacy.get("from_email") or "").strip()):
        return False
    if legacy.get(PASSWORD_REFUSED):
        # A password this build cannot open is not imported: the earlier settings keep it, and system mail
        # through them is refused with the reason until it is entered again.
        return False
    try:
        port = int(legacy.get("smtp_port") or 587)
    except (TypeError, ValueError):
        port = 587
    db.add(EmailProfile(
        name="Default",
        description="Imported from the previous Email settings.",
        smtp_server=legacy["smtp_server"].strip(),
        smtp_port=port,
        smtp_username=(legacy.get("smtp_username") or "").strip() or None,
        smtp_password=seal_relay_password(legacy.get("smtp_password") or "") or None,
        from_email=legacy["from_email"].strip(),
        from_name=(legacy.get("from_name") or "").strip() or None,
        is_default=True,
    ))
    db.commit()
    return True


def sender_address(cfg: dict) -> Address:
    """The sender of a message sent with ``cfg``, for its From header. The name is quoted where it must be: a comma, a
    bracket or an @ written as it stands would end the name and begin another address, and the message would be refused
    by the mail server or go out from that one. Raises ValueError for a From address that is not one address, and for
    a name that holds a line break or another control character."""
    name = (cfg.get("from_name") or "").strip()
    if any(unicodedata.category(c) in ("Cc", "Zl", "Zp") for c in name):
        raise ValueError("the sender's name holds a control character")
    name.encode("utf-8")        # half a character pair (UnicodeError, a ValueError too) could never be sent
    # Read as a From header is, so that an address stored in brackets, or with its name before it, stays usable.
    read = HeaderRegistry()("From", (cfg.get("from_email") or "").strip())
    if len(read.addresses) != 1 or not all(isinstance(d, NonASCIILocalPartDefect) for d in read.defects):
        raise ValueError("the sender's address is not one address")
    sender = read.addresses[0]
    return Address(name or sender.display_name, sender.username, sender.domain)


def build_message(cfg: dict, *, to_addr: str, subject: str, text_body: str,
                  html_body: Optional[str] = None, inline_images=None) -> EmailMessage:
    """Build an EmailMessage (rejects header injection via EmailMessage). Raises EmailSendError
    ('config') on a malformed From/subject/address. ``inline_images`` is an iterable of objects with
    ``.cid``, ``.content_type`` and ``.data`` attributes, embedded as multipart/related parts."""
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = sender_address(cfg)
        msg["To"] = to_addr
        msg.set_content(text_body or "")
        if html_body is not None:
            msg.add_alternative(html_body, subtype="html")
            if inline_images:
                html_part = msg.get_payload()[-1]
                for img in inline_images:
                    maintype, _, subtype = (img.content_type or "image/png").partition("/")
                    html_part.add_related(img.data, maintype=maintype or "image",
                                          subtype=subtype or "png", cid=f"<{img.cid}>")
        return msg
    except (ValueError, UnicodeError) as e:
        # Log the class server-side; return a generic message (never the exception class/detail).
        log_send_failure("message build failed", e)
        raise EmailSendError(
            "config", "The email could not be built — check the From name and address.")


def _smtp_tls_context(cfg: dict) -> "ssl.SSLContext":
    """The SSL context for the SMTP connection. Verifies the server certificate by default
    (check_hostname + CERT_REQUIRED). When the profile opts into insecure TLS
    (``smtp_allow_insecure_tls`` — e.g. an internal relay with a self-signed cert) the connection is
    still encrypted but the certificate is NOT verified."""
    ctx = ssl.create_default_context()
    if cfg.get("smtp_allow_insecure_tls"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def smtp_check(cfg: dict) -> None:
    """Connect and sign in to the mail server as smtp_send does, and send nothing: raises the EmailSendError a send
    would, and says nothing of any recipient."""
    smtp_send(cfg, None)


def smtp_send(cfg: dict, msg: Optional[EmailMessage]) -> None:
    """Send ``msg`` (None: nothing, smtp_check) using ``cfg`` (server/port/username/password). Connect over SSL (465)
    or STARTTLS,
    NEVER send credentials over an unencrypted connection (STARTTLS-strip defense), and translate
    every failure into an EmailSendError — never leaking the password."""
    host = (cfg.get("smtp_server") or "").strip()
    from_email = (cfg.get("from_email") or "").strip()
    if not host or not from_email:
        raise EmailSendError("config", "SMTP is not configured")
    _refuse_unopened_password(cfg)
    try:
        port = int(cfg.get("smtp_port") or 587)
    except (TypeError, ValueError):
        port = 587
    username = (cfg.get("smtp_username") or "").strip()
    password = cfg.get("smtp_password") or ""
    try:
        # Verify the server's TLS certificate on BOTH implicit-TLS (465) and STARTTLS (default), so an
        # active on-path attacker can't present a forged cert and capture the SMTP credentials / mail.
        # smtplib's default context does NOT verify; a profile may opt out via smtp_allow_insecure_tls.
        tls_ctx = _smtp_tls_context(cfg)
        server = (smtplib.SMTP_SSL(host, port, timeout=15, context=tls_ctx)
                  if port == 465 else smtplib.SMTP(host, port, timeout=15))
        with server:
            server.ehlo()
            encrypted = port == 465
            if port != 465 and server.has_extn("starttls"):
                server.starttls(context=tls_ctx)
                server.ehlo()
                encrypted = True
            if username and not encrypted:
                raise EmailSendError(
                    "transport",
                    "The SMTP server does not offer STARTTLS; refusing to send credentials over an unencrypted connection.")
            if username:
                server.login(username, password)
            if msg is not None:
                server.send_message(msg)
    except EmailSendError:
        raise
    except smtplib.SMTPAuthenticationError:
        raise EmailSendError("auth", "SMTP authentication failed — check the username and password.")
    except ssl.SSLCertVerificationError as e:
        # Before the ValueError branch below: this error is also a ValueError.
        raise certificate_not_verified(e, host, port)
    except (ValueError, UnicodeError) as e:
        log_send_failure("send config invalid", e)
        raise EmailSendError(
            "config", "The SMTP configuration is invalid — check the server address and the From name/address.")
    except (smtplib.SMTPException, OSError) as e:
        # Log the class server-side; return ONE generic message for every transport outcome so the
        # response cannot be used to distinguish a closed port / filtered host / non-SMTP service
        # (an internal-network probe oracle).
        log_send_failure("send failed", e)
        raise EmailSendError(
            "transport",
            f"Could not reach the SMTP server at {host}:{port}. Check the address, port, and TLS "
            "settings. If the vault runs in a container, 'localhost' is the container itself — use the "
            "mail server's hostname (e.g. host.docker.internal or the service name).")


def smtp_send_batch(cfg: dict, messages: Iterable[EmailMessage]) -> list:
    """Send several messages over ONE connection. Returns a list of
    ``{"ok": bool, "error": str|None}`` aligned with ``messages``. Each is taken when the one before it is gone, and
    let go of before the next: where ``messages`` makes them as they are asked for, only one is there at a time.

    A connect/login/STARTTLS-strip failure raises EmailSendError (the whole batch cannot start). Once
    connected, a per-message failure marks only that message failed (with a GENERIC 'delivery failed'
    — never a leaked detail) and the loop continues, so one bad recipient doesn't sink the rest."""
    host = (cfg.get("smtp_server") or "").strip()
    from_email = (cfg.get("from_email") or "").strip()
    if not host or not from_email:
        raise EmailSendError("config", "SMTP is not configured")
    _refuse_unopened_password(cfg)
    try:
        port = int(cfg.get("smtp_port") or 587)
    except (TypeError, ValueError):
        port = 587
    username = (cfg.get("smtp_username") or "").strip()
    password = cfg.get("smtp_password") or ""
    results = []
    try:
        # Verify the server's TLS certificate on both implicit-TLS (465) and STARTTLS (see smtp_send);
        # a profile may opt out via smtp_allow_insecure_tls.
        tls_ctx = _smtp_tls_context(cfg)
        server = (smtplib.SMTP_SSL(host, port, timeout=30, context=tls_ctx)
                  if port == 465 else smtplib.SMTP(host, port, timeout=30))
        with server:
            server.ehlo()
            encrypted = port == 465
            if port != 465 and server.has_extn("starttls"):
                server.starttls(context=tls_ctx)
                server.ehlo()
                encrypted = True
            if username and not encrypted:
                raise EmailSendError(
                    "transport",
                    "The SMTP server does not offer STARTTLS; refusing to send credentials over an unencrypted connection.")
            if username:
                server.login(username, password)
            for msg in messages:
                try:
                    server.send_message(msg)
                    results.append({"ok": True, "error": None})
                except (smtplib.SMTPException, OSError, ValueError, UnicodeError) as e:
                    log_send_failure("per-recipient send failed", e)
                    results.append({"ok": False, "error": "delivery failed"})
                msg = None
    except EmailSendError:
        raise
    except smtplib.SMTPAuthenticationError:
        raise EmailSendError("auth", "SMTP authentication failed — check the username and password.")
    except ssl.SSLCertVerificationError as e:
        # Before the ValueError branch below: this error is also a ValueError.
        raise certificate_not_verified(e, host, port)
    except (ValueError, UnicodeError) as e:
        log_send_failure("batch config invalid", e)
        raise EmailSendError(
            "config", "The SMTP configuration is invalid — check the server address and the From name/address.")
    except (smtplib.SMTPException, OSError) as e:
        log_send_failure("batch connect failed", e)
        raise EmailSendError(
            "transport",
            f"Could not reach the SMTP server at {host}:{port}. Check the address, port, and TLS "
            "settings. If the vault runs in a container, 'localhost' is the container itself — use the "
            "mail server's hostname (e.g. host.docker.internal or the service name).")
    return results
