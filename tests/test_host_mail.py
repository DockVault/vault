"""The vault's mail server and the self-service password reset set from the host, offline on a real database
(python -m app.core.host_operator mail-server set|show|clear|test, password-reset on|off|status; app/core/host_mail.py).

Each test runs the whole command, as an operator's tooling does, and reads the answer from the last line of standard
output. What it set is then asked of the code that sends the vault's mail (app/core/email_send.py, email_actions.py).
"""
import io
import json
import threading
import uuid

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import HOST, _host, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import database, email_actions, email_send, host_mail, host_operator, one_at_a_time  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_store  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

SECRET = "relay-Passw0rd-7431"
SERVER = {"host": "smtp.example.com", "port": 2525, "security": "starttls", "username": "vault",
          "password": SECRET, "from_address": "vault@example.com", "from_name": "Our vault"}
SHOWN = {"host": "smtp.example.com", "port": 2525, "security": "starttls", "username": "vault", "has_password": True,
         "from_address": "vault@example.com", "from_name": "Our vault", "allow_unverified_certificate": False}


@pytest.fixture
def vault(world, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "allowed_hosts", "vault.example.com")
    monkeypatch.setattr(api, "_reset_pepper", lambda: "p" * 48)
    # One default profile at most, as on PostgreSQL: SQLite would take the index without its condition.
    index, = [i for i in world.md.tables["email_profiles"].indexes if i.unique]
    with world.engine.begin() as c:
        c.execute(sa.text(f"DROP INDEX {index.name}"))
        c.execute(sa.text(f"CREATE UNIQUE INDEX {index.name} ON email_profiles (is_default) WHERE is_default = 1"))
    return world


def _set(monkeypatch, capsys, given):
    monkeypatch.setattr("sys.stdin", io.StringIO(given if isinstance(given, str) else json.dumps(given)))
    return _host(capsys, "mail-server", "set")


def _rows(w, action):
    with w.factory() as s:
        return [(r.username, r.status, r.details) for r in
                s.query(m.AuditLog).filter(m.AuditLog.action == action).order_by(m.AuditLog.timestamp)]


def _sends_through(w):
    with w.factory() as s:
        return email_send.resolve_default_config(s)


def _profile(w, name, *, default=False, message=None):
    """A sending profile as the web makes one, and the message (its key) that goes through it, when given."""
    with w.factory() as s:
        profile = m.EmailProfile(id=uuid.uuid4(), name=name, smtp_server=f"{name}.example.net", smtp_port=587,
                                 from_email=f"{name}@example.net", is_default=default, smtp_allow_insecure_tls=False)
        s.add(profile)
        s.flush()
        if message is not None:
            template = m.EmailTemplate(id=uuid.uuid4(), name="Changed", subject="Reset", body_html="<p>x</p>",
                                       profile_id=profile.id)
            s.add(template)
            s.flush()
            action = s.get(m.EmailAction, message)
            if action is None:
                action = m.EmailAction(key=message, name=message, description="", category="system", enabled=True)
                s.add(action)
            action.template_id = template.id
        s.commit()
        return profile.id


# --------------------------------------------------------------------------- set and show
def test_the_vaults_mail_goes_through_the_server_that_was_set(vault, capsys, monkeypatch):
    assert _host(capsys, "mail-server", "show")[:2] == (
        {"ok": True, "mail_server": None, "others": [], "public_address": "https://vault.example.com"}, 0)
    assert _sends_through(vault) is None
    answer, code, err = _set(monkeypatch, capsys, SERVER)
    assert (answer, code) == ({"ok": True, "mail_server": SHOWN, "others": [],
                               "public_address": "https://vault.example.com"}, 0)
    assert _host(capsys, "mail-server", "show")[0] == answer
    assert _sends_through(vault) == {
        "smtp_server": "smtp.example.com", "smtp_port": 2525, "smtp_username": "vault", "smtp_password": SECRET,
        "from_email": "vault@example.com", "from_name": "Our vault", "smtp_allow_insecure_tls": False}
    # The password: stored encrypted, and in no answer, no line of standard error and no audit row.
    with vault.factory() as s:
        stored, = s.query(m.EmailProfile).all()
        assert stored.is_default is True and stored.smtp_password and SECRET not in stored.smtp_password
    (who, status, details), = _rows(vault, "email_profile_created")
    assert (who, status, details["by"], details["profile_id"]) == (HOST, "success", "host operator", str(stored.id))
    assert details["changes"]["smtp_server"] == {"old": "", "new": "smtp.example.com"}
    assert details["changes"]["smtp_password"] == {"old": None, "new": "(set)"}
    assert SECRET not in json.dumps(answer) + err + json.dumps(details)


def test_a_new_server_replaces_the_old_one_whole(vault, capsys, monkeypatch):
    """The stored password never goes to a server it was not given for: nothing of the one before is kept."""
    _set(monkeypatch, capsys, {**SERVER, "allow_unverified_certificate": True})
    answer, code, _err = _set(monkeypatch, capsys, {"host": "relay.example.org", "from_address": "v@example.org"})
    assert code == 0 and answer["mail_server"] == {
        "host": "relay.example.org", "port": 587, "security": "starttls", "username": None, "has_password": False,
        "from_address": "v@example.org", "from_name": None, "allow_unverified_certificate": False}
    sends = _sends_through(vault)
    assert (sends["smtp_password"], sends["smtp_username"], sends["smtp_allow_insecure_tls"]) == ("", "", False)
    with vault.factory() as s:
        assert s.query(m.EmailProfile).count() == 1, "the default profile is written again, not a second one made"
    (_who, _status, details), = _rows(vault, "email_profile_updated")
    assert details["changes"] == {
        "smtp_server": {"old": "smtp.example.com", "new": "relay.example.org"},
        "smtp_port": {"old": 2525, "new": 587}, "smtp_username": {"old": "vault", "new": ""},
        "smtp_password": {"old": "(set)", "new": None}}


def test_a_server_set_at_the_same_moment_is_not_overwritten(vault, capsys, monkeypatch):
    """Another change makes a default profile after this one found none: one of the two stands, the other says so."""
    changes = host_mail.mail_relay.changes
    monkeypatch.setattr(host_mail.mail_relay, "changes", lambda before, after: (
        _profile(vault, "first", default=True), changes(before, after))[1])
    answer, code, _err = _set(monkeypatch, capsys, SERVER)
    assert (answer, code) == ({"ok": False, "busy": True, "error": (
        "Another mail server was set at the same moment. Nothing was changed: try again.")}, 2)
    assert _sends_through(vault)["smtp_server"] == "first.example.net" and not _rows(vault, "email_profile_created")


def test_on_a_personal_deployment_the_operator_sets_both(vault, capsys, monkeypatch):
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    assert _set(monkeypatch, capsys, SERVER)[0]["mail_server"] == SHOWN
    state, code = _reset(_host(capsys, "password-reset", "on"))
    assert code == 0 and state["works"] is True


@pytest.mark.parametrize("given, port, security", [
    ({}, 587, "starttls"), ({"security": "tls"}, 465, "tls"), ({"port": 465}, 465, "tls"),
    ({"port": 465, "security": "tls"}, 465, "tls"), ({"security": "starttls"}, 587, "starttls"),
    ({"port": 25}, 25, "starttls")])
def test_the_port_and_the_security_go_together_as_the_vault_speaks_them(vault, capsys, monkeypatch, given, port,
                                                                        security):
    answer, code, _err = _set(monkeypatch, capsys, {"host": "::1", "from_address": "v@example.org", **given})
    assert code == 0 and (answer["mail_server"]["port"], answer["mail_server"]["security"]) == (port, security)


@pytest.mark.parametrize("given, said", [
    ("", "mail-server set reads one JSON object from standard input"),
    (" \n", "mail-server set reads one JSON object from standard input"),
    ("host=smtp.example.com " + SECRET, "Standard input does not hold a JSON object."),
    (json.dumps([SECRET]), "Standard input does not hold a JSON object."),
    (json.dumps({"host": "x" * host_mail.INPUT_BYTES}), f"That is more than {host_mail.INPUT_BYTES} characters."),
    ({**SERVER, "pasword": SECRET}, "allow_unverified_certificate, and nothing else."),
    ({**SERVER, "host": ""}, "Name the mail server with host."),
    ({**SERVER, "host": "smtp.example.com:587"}, "with no port and no https://."),
    ({**SERVER, "host": "https://smtp.example.com"}, "with no port and no https://."),
    ({**SERVER, "host": 7}, "host is text."),
    ({**SERVER, "host": "smtp.example.com\ud800"}, "host is text."),
    ({**SERVER, "username": ["vault"]}, "username is text."),
    ({**SERVER, "password": SECRET + "\ud800"}, "password is text."),
    ({**SERVER, "from_address": {"a": 1}}, "from_address is text."),
    ({**SERVER, "from_name": True}, "from_name is text."),
    ("[" * host_mail.INPUT_BYTES, "Standard input does not hold a JSON object."),
    ({**SERVER, "port": 0}, "port is a whole number from 1 to 65535."),
    ({**SERVER, "port": True}, "port is a whole number from 1 to 65535."),
    ({**SERVER, "port": "587"}, "port is a whole number from 1 to 65535."),
    ({**SERVER, "port": 587.5}, "port is a whole number from 1 to 65535."),
    ({**SERVER, "port": [587]}, "port is a whole number from 1 to 65535."),
    ({**SERVER, "security": ["tls"]}, "security is starttls or tls."),
    ({**SERVER, "security": True}, "security is starttls or tls."),
    ({**SERVER, "allow_unverified_certificate": 1}, "allow_unverified_certificate is true or false."),
    ({**SERVER, "security": "none"}, "security is starttls or tls."),
    ({**SERVER, "port": 587, "security": "tls"}, "security tls does not go with port 587."),
    ({**SERVER, "port": 465, "security": "starttls"}, "security starttls does not go with port 465."),
    ({**SERVER, "password": ""}, "username and password go together"),
    ({**SERVER, "username": None}, "username and password go together"),
    ({**SERVER, "password": SECRET + "\n"}, "password holds a line break"),
    ({**SERVER, "from_name": "Vault\r\nBcc: eve@example.net"}, "from_name holds a line break"),
    ({**SERVER, "from_name": "x" * 121}, "from_name is longer than 120 characters."),
    ({**SERVER, "from_address": ""}, "from_address must be an email address."),
    ({**SERVER, "from_address": "vault @example.com"}, "from_address must be an email address."),
    ({**SERVER, "allow_unverified_certificate": "no"}, "allow_unverified_certificate is true or false."),
])
def test_what_does_not_read_is_refused_and_changes_nothing(vault, capsys, monkeypatch, given, said):
    _set(monkeypatch, capsys, {"host": "relay.example.org", "from_address": "v@example.org"})
    before = _sends_through(vault)
    answer, code, err = _set(monkeypatch, capsys, given)
    assert code == 2 and answer["ok"] is False and said in answer["error"], answer
    assert answer["error"].endswith("Nothing was changed.")
    assert SECRET not in answer["error"] + err, "what was read is never said back"
    assert _sends_through(vault) == before and not _rows(vault, "email_profile_updated")


def test_show_tells_of_every_other_way_the_mail_goes_out(vault, capsys, monkeypatch):
    """A profile that is not the default one, and the messages bound to it: a reset link may go through a server that
    mail_server does not name."""
    _set(monkeypatch, capsys, SERVER)
    _profile(vault, "second", message="password_reset")
    _profile(vault, "idle")
    answer, code, _err = _host(capsys, "mail-server", "show")
    assert code == 0 and answer["mail_server"] == SHOWN
    assert [(o["name"], o["host"], o["sends"]) for o in answer["others"]] == [
        ("second", "second.example.net", ["password_reset"]), ("idle", "idle.example.net", [])]
    # And setting the server again leaves them, and says so.
    assert _set(monkeypatch, capsys, SERVER)[0]["others"] == answer["others"]


def test_show_reads_the_settings_from_before_there_were_profiles(vault, capsys):
    with vault.factory() as s:
        settings_store.write(s, settings_store.GLOBAL, {
            "smtp_server": "old.example.com", "smtp_port": "465", "smtp_username": "old", "smtp_password": "plain-old",
            "from_email": "old@example.com"})
        s.commit()
    answer, code, err = _host(capsys, "mail-server", "show")
    assert code == 0 and answer["mail_server"] == {
        "host": "old.example.com", "port": 465, "security": "tls", "username": "old", "has_password": True,
        "from_address": "old@example.com", "from_name": None, "allow_unverified_certificate": False}
    assert "plain-old" not in json.dumps(answer) + err


def test_show_reads_a_server_an_earlier_release_stored_as_a_number(vault, capsys):
    """Mutation: the server read as it is stored: caught."""
    with vault.factory() as s:
        settings_store.write(s, settings_store.GLOBAL, {"smtp_server": 7, "from_email": "old@example.com"})
        s.commit()
    answer, code, _err = _host(capsys, "mail-server", "show")
    assert code == 0 and answer["ok"] is True and answer["mail_server"]["host"] == 7


def test_a_password_that_does_not_open_is_told(vault, capsys, monkeypatch):
    _set(monkeypatch, capsys, SERVER)
    monkeypatch.setattr(email_send, "opened_relay_password", lambda stored, row: {
        "smtp_password": "", email_send.PASSWORD_REFUSED: "The stored SMTP password cannot be opened."})
    shown = _host(capsys, "mail-server", "show")[0]["mail_server"]
    assert shown["has_password"] is True and shown["problem"] == "The stored SMTP password cannot be opened."


# --------------------------------------------------------------------------- clear
def test_clear_leaves_no_server_a_start_could_bring_back(vault, capsys, monkeypatch):
    with vault.factory() as s:
        settings_store.write(s, settings_store.GLOBAL, {
            "smtp_server": "old.example.com", "smtp_password": "plain-old", "from_email": "old@example.com",
            "note_max_chars": 500})
        s.commit()
    _set(monkeypatch, capsys, SERVER)
    _profile(vault, "second", message="password_reset")
    answer, code, _err = _host(capsys, "mail-server", "clear")
    assert (answer, code) == ({"ok": True, "cleared": True, "profiles": 2, "password_reset_on": False}, 0)
    assert _sends_through(vault) is None
    with vault.factory() as s:
        assert email_send.seed_default_profile(s) is False, "the next start finds no earlier settings to copy"
        assert email_actions.sending_config(s, "password_reset") is None
        assert settings_store.global_settings(s) == {"note_max_chars": 500}
    assert sorted(d["name"] for _who, _status, d in _rows(vault, "email_profile_deleted")) == ["Mail server", "second"]
    (who, _status, details), = _rows(vault, "settings_updated")
    assert (who, details["keys"]) == (HOST, ["from_email", "smtp_password", "smtp_server"])
    again = _host(capsys, "mail-server", "clear")
    assert again[:2] == ({"ok": True, "cleared": False, "profiles": 0, "password_reset_on": False}, 0)
    assert len(_rows(vault, "settings_updated")) == 1


# --------------------------------------------------------------------------- test
def test_a_test_goes_through_the_server_that_is_set(vault, capsys, monkeypatch):
    sent = []
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: sent.append((cfg["smtp_server"], msg["To"])))
    answer, code, _err = _host(capsys, "mail-server", "test", "--to", "ada@example.com")
    assert code == 2 and answer["error"] == ("No mail server is set: set one with mail-server set. Nothing was sent.")
    _set(monkeypatch, capsys, SERVER)
    answer, code, _err = _host(capsys, "mail-server", "test", "--to", " ada@example.com ")
    assert (answer, code) == ({"ok": True, "sent": True, "to": "ada@example.com"}, 0)
    assert sent == [("smtp.example.com", "ada@example.com")]
    (who, _status, details), = _rows(vault, "email_profile_test_sent")
    assert (who, details["to"], details["by"]) == (HOST, "ada@example.com", "host operator")


def test_a_test_that_fails_says_why(vault, capsys, monkeypatch):
    _set(monkeypatch, capsys, SERVER)

    def refused(cfg, msg):
        raise email_send.EmailSendError("auth", "SMTP authentication failed.")
    monkeypatch.setattr(email_send, "smtp_send", refused)
    assert _host(capsys, "mail-server", "test", "--to", "ada@example.com")[:2] == (
        {"ok": False, "error": "SMTP authentication failed."}, 2)

    def broken(cfg, msg):
        raise RuntimeError(SECRET)
    monkeypatch.setattr(email_send, "smtp_send", broken)
    answer, code, err = _host(capsys, "mail-server", "test", "--to", "ada@example.com")
    assert (code, answer["error"]) == (2, "The email could not be prepared or sent.") and SECRET not in err
    for address in ("ada", "ada@example.com\nBcc: eve@example.net", "@", ""):
        answer, code, _err = _host(capsys, "mail-server", "test", "--to", address)
        assert code == 2 and "--to must be an email address" in answer["error"]
    assert not _rows(vault, "email_profile_test_sent")


def test_a_server_that_does_not_answer_is_told_before_the_callers_alarm(vault, capsys, monkeypatch):
    _set(monkeypatch, capsys, SERVER)
    waits, never = [], threading.Event()
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: never.wait(20))
    monkeypatch.setattr(host_operator, "_alarm_left", lambda: 2)
    join = threading.Thread.join
    monkeypatch.setattr(threading.Thread, "join", lambda self, timeout=None: (
        waits.append(timeout) if self.name == "mail-test" else None, join(self, 0.05))[1])
    try:
        answer, code, _err = _host(capsys, "mail-server", "test", "--to", "ada@example.com")
    finally:
        never.set()
    assert waits == [2 - host_operator.ALARM_MARGIN_SECONDS]
    assert code == 2 and answer["error"].startswith(
        "The mail server at smtp.example.com:2525 did not answer in time, so it is not known whether the message left.")


# --------------------------------------------------------------------------- the self-service password reset
def _reset(vault_answer):
    answer, code, _err = vault_answer
    return answer["password_reset"], code


def test_the_password_reset_needs_a_mail_server(vault, capsys, monkeypatch):
    off = {"on": False, "works": False, "mail_server": False, "public_address": "https://vault.example.com",
           "link_minutes": 5}
    assert _reset(_host(capsys, "password-reset", "status")) == (off, 0)
    answer, code, _err = _host(capsys, "password-reset", "on")
    assert (answer, code) == ({"ok": False, "error": (
        "No mail server is set, so no reset link could be sent: set one first with mail-server set. Nothing was "
        "changed.")}, 2)
    _set(monkeypatch, capsys, SERVER)
    on = {**off, "on": True, "works": True, "mail_server": True}
    assert _reset(_host(capsys, "password-reset", "on")) == ({**on, "changed": True}, 0)
    assert _reset(_host(capsys, "password-reset", "on")) == ({**on, "changed": False}, 0)
    assert _reset(_host(capsys, "password-reset", "status")) == (on, 0)
    with vault.factory() as s:
        assert api._password_reset_policy(s)[0] is True
    (who, _status, details), = _rows(vault, "settings_updated")
    assert (who, details["keys"], details["changes"]) == (
        HOST, ["password_reset_enabled"], {"password_reset_enabled": {"old": False, "new": True}})
    # Without a server again it is still on, and says that it sends nothing.
    assert _host(capsys, "mail-server", "clear")[0]["password_reset_on"] is True
    assert _reset(_host(capsys, "password-reset", "status")) == ({**on, "works": False, "mail_server": False}, 0)
    assert _reset(_host(capsys, "password-reset", "off")) == ({**off, "changed": True}, 0)


def test_the_password_reset_works_only_with_an_address_for_its_links(vault, capsys, monkeypatch):
    monkeypatch.setattr(settings, "allowed_hosts", "*")
    _set(monkeypatch, capsys, SERVER)
    state, code = _reset(_host(capsys, "password-reset", "on"))
    assert code == 0 and (state["on"], state["works"], state["public_address"]) == (True, False, None)


# --------------------------------------------------------------------------- the command line
@pytest.mark.parametrize("argv, said", [
    (["mail-server"], host_operator.MAIL_SERVER_WHAT),
    (["password-reset"], host_operator.PASSWORD_RESET_WHAT),
    (["mail-server", "on"], "on goes with password-reset only. Nothing was done."),
    (["mail-server", "status"], "status goes with admin-surface or password-reset only. Nothing was done."),
    (["password-reset", "set"], "set goes with mail-server only. Nothing was done."),
    (["lookup", "status", "--username", "ada"], "status goes with admin-surface or password-reset only."),
    (["mail-server", "test"], "Name the address the test goes to with --to. Nothing was sent."),
    (["mail-server", "show", "--to", "ada@example.com"], "--to goes with mail-server test only. Nothing was done."),
    (["password-reset", "on", "--to", "ada@example.com"], "--to goes with mail-server only. Nothing was done."),
])
def test_words_that_do_not_go_together_are_refused(vault, capsys, argv, said):
    answer, code, _err = _host(capsys, *argv)
    assert code == 2 and said in answer["error"] and answer["ok"] is False


def test_the_words_that_change_something_wait_for_the_vaults_start(vault, capsys, monkeypatch):
    monkeypatch.setattr(one_at_a_time, "ready_for", lambda version, engine=None: False)
    waiting = ({"ok": False, "starting": True, "error": host_operator.STILL_STARTING}, 2)
    assert _set(monkeypatch, capsys, SERVER)[:2] == waiting
    for argv in (["mail-server", "clear"], ["mail-server", "test", "--to", "ada@example.com"],
                 ["password-reset", "on"], ["password-reset", "off"]):
        assert _host(capsys, *argv)[:2] == waiting, argv
    assert _host(capsys, "mail-server", "show")[1] == _host(capsys, "password-reset", "status")[1] == 0
    with database.get_db_context() as s:
        assert s.query(m.EmailProfile).count() == 0
