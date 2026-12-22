"""A media server for group calls that somebody else runs, or that runs on another computer: entered on the settings
page (Settings, Chats and rooms) as one entry, its address, API key and secret, when the deployment's own settings name
none (app/core/media_server.py).

The entry is a row of the settings store. The secret is sealed there, is never shown again, and belongs to its address:
another address asks for the secret again, so a saved one is never sent elsewhere. The address is a public name,
reached over TLS; a name inside the own network only the deployment can give (CALL_MEDIA_URL).

Whoever asks which media server there is gets what this process last read (``held``); ``refresh`` reads it again, when
the vault starts, after a change here, and every few seconds beside the calls (app/api/media_passage_router.py), for a
change made through another process.
"""
from __future__ import annotations

import logging
import threading
import urllib.parse
from typing import Optional, Tuple

log = logging.getLogger("dockvault.calls")

KEY = "call_media_server"
MAX_URL, MAX_KEY, MAX_SECRET = 300, 200, 500

_HELD = {"server": None}
_READING = threading.Lock()


class Refused(ValueError):
    """An entry that is not taken, in words for the page."""


def place(url, *, private: bool = False) -> Tuple[str, int]:
    """(name, port) of an address such as wss://media.example.com, or Refused."""
    from app.services.oidc_client import endpoint_problem
    url = str(url or "").strip()
    if len(url) > MAX_URL or any(c.isspace() for c in url):
        raise Refused("Enter the address as wss://media.example.com.")
    for spoken, meant in (("wss://", "https://"), ("https://", "https://")):
        if url.lower().startswith(spoken):
            url = meant + url[len(spoken):]
            break
    else:
        raise Refused("The address must begin with wss://. Signalling is only sent encrypted.")
    if endpoint_problem(url, private_network=private) is not None:
        raise Refused("The address must be a public name, such as wss://media.example.com: no number, no name of the "
                      "own network and no user name in it. One inside the own network is set in .env (CALL_MEDIA_URL).")
    parts = urllib.parse.urlsplit(url)
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise Refused("Enter the address without anything after the name and the port.")
    return parts.hostname.lower(), parts.port or 443


def address_of(host: str, port: int) -> str:
    return f"wss://{host}" + ("" if port == 443 else f":{port}")


def saved(db) -> Optional[dict]:
    """The entry as it is stored ({"host", "port", "key", "secret_enc"}), or None."""
    from app.core.models import SystemSetting
    row = db.query(SystemSetting).filter(SystemSetting.key == KEY).first()
    value = row.value if row is not None else None
    return dict(value) if isinstance(value, dict) and value.get("host") else None


def checked(db, url, key, secret) -> Tuple[dict, dict]:
    """(what to store, what changes) for an entry, or Refused; writes nothing. ``secret`` None keeps the one there is,
    for the same address and key. What changes is for the audit log: never the secret."""
    from app.core import media_server
    from app.core.security import encrypt_secret
    host, port = place(url)
    key = str(key or "").strip()
    if not key or len(key) > MAX_KEY or not key.isprintable():
        raise Refused("Enter the API key of the media server.")
    before = saved(db) or {}
    if secret is None or not str(secret).strip():
        if (before.get("host"), before.get("port"), before.get("key")) != (host, port, key):
            raise Refused("Enter the secret too. A saved secret stays with the address and key it was entered for.")
        sealed = before["secret_enc"]
    else:
        secret = str(secret).strip()
        if not media_server.SECRET_LENGTH <= len(secret) <= MAX_SECRET:
            raise Refused(f"The secret must have at least {media_server.SECRET_LENGTH} characters.")
        sealed = encrypt_secret(secret)
    changed = {"media_server": address_of(host, port),
               "media_server_before": address_of(before["host"], before["port"]) if before else None,
               "secret_changed": sealed != before.get("secret_enc")}
    return {"host": host, "port": port, "key": key, "secret_enc": sealed}, changed


def save(db, url, key, secret) -> dict:
    """Store an entry in ``db``'s transaction (never commits). Answers what changed."""
    from app.core import settings_store
    value, changed = checked(db, url, key, secret)
    settings_store.write(db, KEY, value)
    return changed


def forget(db) -> Optional[str]:
    """Delete the entry in ``db``'s transaction. Answers its address, or None when there was none."""
    from app.core import settings_store
    before = saved(db)
    if before is None:
        return None
    settings_store.remove(db, KEY)
    return address_of(before["host"], before["port"])


def _opened(entry: Optional[dict]):
    from app.core import media_server
    from app.core.security import SecretPurpose, decrypt_secret_strict
    if entry is None:
        return None
    secret = decrypt_secret_strict(entry["secret_enc"], SecretPurpose.CALL_MEDIA_SECRET, row=KEY)
    return media_server.Server(entry["host"], int(entry["port"]), entry["key"], secret, True, False)


def held():
    """The media server entered on the settings page, as this process last read it, or None."""
    return _HELD["server"]


def refresh() -> None:
    """Read the entry again. What cannot be read now stays as it was. Blocking (SQL)."""
    from app.core.database import SessionLocal
    with _READING:
        try:
            db = SessionLocal()
            try:
                entry = saved(db)
            finally:
                db.close()
        except Exception as exc:  # noqa: BLE001 -- the database is away: asked again in a moment
            log.warning("calls: which media server there is could not be read (%s)", type(exc).__name__)
            return
        try:
            _HELD["server"] = _opened(entry)
        except Exception as exc:  # noqa: BLE001 -- a secret this server's key does not open
            log.warning("calls: the media server's secret cannot be opened, enter it again (%s)", type(exc).__name__)
            _HELD["server"] = None
