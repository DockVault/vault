"""The mail server's password is stored sealed on every path, and "configured" means that it opens.

Up to 0.40.0 two paths stored it as typed: a save of the earlier mail settings (PUT /settings), and the one-time import
of those settings into the first sending profile. Whoever got a copy of the database then had the mail account.

- Both paths seal it, as a sending profile's save always did, and the start seals what an earlier release left.
- A value sealed under another key is never sealed again, and never sent to the mail server as if it were the password.
- The vault says that it can send mail only when the stored password opens. A password that stopped opening does not
  turn off "a code before an email address changes", whose default follows whether a mail server is set up.
- A password that is not text is refused before anybody is asked for a confirmation.
- What is written is what 0.40.0 and every release since 0.13.0 opens (a Fernet token under the deployment key), so
  going back needs nothing.
"""
import smtplib
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import email_send, security, settings_store  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.models import AuditLog, EmailProfile, RoleEnum, SystemSetting, User  # noqa: E402

pytestmark = pytest.mark.unit

PASSWORD = "typed-relay-password-é1"
OTHER = "typed-relay-password-2"
RELAY = {"smtp_server": "mail.example.test", "smtp_port": 587, "smtp_username": "relay-user",
         "from_email": "vault@example.test"}
FOREIGN = Fernet(Fernet.generate_key()).encrypt(b"sealed under another key").decode("ascii")
LATER = "dvss1:k7:" + "A" * 40          # the format of a later release, under a key this server does not hold


@pytest.fixture
def db():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'relay.db'}")
        copies = sa.MetaData()
        for model in (User, AuditLog, SystemSetting, EmailProfile):
            table = model.__table__.to_metadata(copies)
            table.indexes.clear()     # the one-default index is partial on PostgreSQL only
            for column in table.columns:
                if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                    column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
        copies.create_all(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


@pytest.fixture
def admin(db):
    user = User(username="ada", email="ada@example.test", password_hash="x", role=RoleEnum.ADMIN,
                is_active=True, is_locked=False)
    db.add(user)
    db.commit()
    return user


@pytest.fixture
def step_ups(monkeypatch):
    """The confirmations a save asked for, by name; each is answered."""
    asked = []
    monkeypatch.setattr(api, "_enforce_step_up", lambda db, user, request, action: asked.append(action))
    monkeypatch.setattr(api, "_refuse_if_must_enroll", lambda *a, **k: None)
    monkeypatch.setattr(api, "_mail_relay_step_up", lambda db, user, request: asked.append("mail relay"))
    return asked


def _settings(db, **values):
    db.add(SystemSetting(key="global", value={**RELAY, **values}, version=1))
    db.commit()


def _raw(db):
    db.expire_all()
    return db.get(SystemSetting, "global").value


def _save(db, admin, payload):
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.10"))
    return run_coroutine(api.update_settings(payload=payload, request=request, current_user=admin, db=db))


def _profile(db, stored, **values):
    p = EmailProfile(name="Relay", **{**RELAY, "is_default": True, "smtp_password": stored, **values})
    db.add(p)
    db.commit()
    return p.id


def _opens_to(stored):
    """What a reader that knows only Fernet and the deployment key makes of ``stored``: 0.40.0 and each release back
    to 0.13.0 opens it so."""
    return Fernet(settings.encryption_key.encode()).decrypt(stored.encode("ascii")).decode("utf-8")


# --------------------------------------------------------------------------- the two paths

def test_a_save_of_the_earlier_mail_settings_stores_the_password_sealed(db, admin, step_ups):
    _save(db, admin, {**RELAY, "smtp_password": PASSWORD})
    stored = _raw(db)["smtp_password"]
    assert PASSWORD not in stored and _opens_to(stored) == PASSWORD
    assert email_send._legacy_cfg(db)["smtp_password"] == PASSWORD
    # A later save of something else keeps the sealed value as it is; one that empties the password removes it.
    _save(db, admin, {"app_name": "Changed"})
    assert _raw(db)["smtp_password"] == stored
    _save(db, admin, {"smtp_password": ""})
    assert _raw(db)["smtp_password"] == ""
    for row in db.query(AuditLog).all():
        assert PASSWORD not in str(row.details) and stored not in str(row.details)


def test_the_import_into_the_first_sending_profile_stores_the_password_sealed(db):
    _settings(db, smtp_password=PASSWORD)
    assert email_send.seed_default_profile(db) is True
    p = db.query(EmailProfile).one()
    assert PASSWORD not in p.smtp_password and _opens_to(p.smtp_password) == PASSWORD
    assert email_send.resolve_default_config(db)["smtp_password"] == PASSWORD


def test_the_import_of_settings_without_a_password_stores_none(db):
    _settings(db)
    assert email_send.seed_default_profile(db) is True
    assert db.query(EmailProfile).one().smtp_password is None


# --------------------------------------------------------------------------- what an earlier release left

def test_the_start_seals_what_is_stored_as_typed_and_only_that(db):
    _settings(db, smtp_password=PASSWORD)
    typed = _profile(db, OTHER)
    ours = security.encrypt_secret("sealed already")
    kept = {_profile(db, value, is_default=False): value for value in (ours, FOREIGN, LATER, None, "")}
    assert email_send.seal_stored_relay_passwords(db) == 2
    db.expire_all()
    stored = _raw(db)["smtp_password"]
    assert _opens_to(stored) == PASSWORD and _opens_to(db.get(EmailProfile, typed).smtp_password) == OTHER
    assert {k: db.get(EmailProfile, k).smtp_password for k in kept} == kept
    # Written through the settings store: the other processes see the change.
    assert db.get(SystemSetting, "global").version == 2
    # Nothing to do from the second start on, and nothing written.
    assert email_send.seal_stored_relay_passwords(db) == 0
    assert _raw(db)["smtp_password"] == stored and db.get(SystemSetting, "global").version == 2


@pytest.mark.parametrize("stored", [FOREIGN, LATER, 12345, ["a", "b"], "", None])
def test_the_start_leaves_a_settings_password_that_is_not_readable_text(db, stored):
    _settings(db, smtp_password=stored)
    assert email_send.seal_stored_relay_passwords(db) == 0
    assert _raw(db)["smtp_password"] == stored


@pytest.mark.parametrize("where", ["settings", "profile"])
def test_a_password_saved_while_the_start_seals_is_not_overwritten(db, monkeypatch, where):
    """What the start seals is read again under the row's lock, not taken from the look that found it."""
    if where == "settings":
        _settings(db, smtp_password=PASSWORD)
    else:
        profile = _profile(db, PASSWORD)
    fresh = security.encrypt_secret(OTHER)
    readable, saved = email_send._stored_readable, []

    def found_and_then_replaced(value):
        answer = readable(value)
        if value == PASSWORD and not saved:
            saved.append(value)
            other = sessionmaker(bind=db.get_bind(), autocommit=False, autoflush=False)()
            if where == "settings":
                settings_store.write(other, "global", {**RELAY, "smtp_password": fresh})
            else:
                other.get(EmailProfile, profile).smtp_password = fresh
            other.commit()
            other.close()
        return answer

    monkeypatch.setattr(email_send, "_stored_readable", found_and_then_replaced)
    assert email_send.seal_stored_relay_passwords(db) == 0 and saved == [PASSWORD]
    db.expire_all()
    assert (_raw(db)["smtp_password"] if where == "settings" else db.get(EmailProfile, profile).smtp_password) == fresh


def test_the_start_seals_before_it_imports():
    source = Path(api.__file__).read_text(encoding="utf-8")
    start = source.split("async def lifespan(app: FastAPI):", 1)[1]
    assert start.index("_seal_stored_mail_passwords()") < start.index("_seed_default_email_profile()")


# --------------------------------------------------------------------------- "configured"

@pytest.mark.parametrize("where", ["settings", "profile"])
@pytest.mark.parametrize("stored,opens", [(PASSWORD, True), ("sealed", True), (None, True), ("", True),
                                          (FOREIGN, False), (LATER, False)])
def test_the_vault_says_it_can_send_mail_only_when_the_password_opens(db, where, stored, opens):
    stored = security.encrypt_secret(PASSWORD) if stored == "sealed" else stored
    if where == "settings":
        _settings(db, smtp_password=stored)
    else:
        _profile(db, stored)
    assert api._smtp_configured(db) is opens
    # A mail server is set up either way: the rule whose default follows that stays on.
    assert api._email_change_requires_verification(db) is True


def test_a_stored_number_is_no_password_and_no_error(db):
    _settings(db, smtp_password=12345)
    assert email_send.smtp_configured(db) is False
    cfg = email_send.resolve_default_config(db)
    assert cfg["smtp_password"] == "" and "Enter the password again" in cfg[email_send.PASSWORD_REFUSED]


def test_nothing_is_configured_without_a_mail_server(db):
    assert api._smtp_configured(db) is False and api._email_change_requires_verification(db) is False


def test_a_value_sealed_under_another_key_is_never_sent_as_the_password(db, monkeypatch):
    def no_connection(*args, **kwargs):
        raise AssertionError("connected with a password that did not open")

    monkeypatch.setattr(smtplib, "SMTP", no_connection)
    _profile(db, FOREIGN)
    cfg = email_send.resolve_default_config(db)
    msg = email_send.build_message(cfg, to_addr="a@example.test", subject="s", text_body="b")
    with pytest.raises(email_send.EmailSendError) as refused:
        email_send.smtp_send(cfg, msg)
    assert refused.value.category == "config" and FOREIGN not in refused.value.message


def test_what_is_taken_for_a_sealed_value_has_the_whole_shape_of_one():
    assert security.is_fernet_token(FOREIGN) and security.is_fernet_token(security.encrypt_secret("x"))
    for typed in ("", "gAAAAA", "gAAAAABhunter2", FOREIGN[:-4], FOREIGN + "AAAA", FOREIGN[:-1] + "!", "x" + FOREIGN,
                  "pässword", None, 5, LATER):
        assert not security.is_fernet_token(typed), typed


# --------------------------------------------------------------------------- not text

@pytest.mark.parametrize("password", [12345, 1.5, True, False, 0, ["a"], {"a": 1}, [], "\ud800"])
def test_a_password_that_is_not_text_is_refused_before_a_confirmation(db, admin, step_ups, password):
    _settings(db, smtp_password=security.encrypt_secret(PASSWORD))
    before = dict(_raw(db))
    with pytest.raises(HTTPException) as refused:
        _save(db, admin, {"smtp_password": password})
    assert refused.value.status_code == 400 and refused.value.detail == "smtp_password must be text"
    assert step_ups == [] and _raw(db) == before


def test_no_password_in_the_save_is_not_refused(db, admin, step_ups):
    _settings(db, smtp_password=security.encrypt_secret(PASSWORD))
    _save(db, admin, {"smtp_password": None})
    assert not _raw(db)["smtp_password"] and step_ups == ["mail relay"]
