"""A mail setting of the wrong kind is refused with the field's name, and none ends in a server error.

A save of the general settings took anything for the earlier mail settings. A number as the server's name was stored,
and from then on every look at whether the vault can send mail failed where no sending profile was set up, the
settings page among them. A sending profile's save and test send took true as port 1 and "yes" as a switch turned on.

- Each field of the wrong kind is refused (400), naming the field and what it must be, before anybody is asked for a
  confirmation; nothing is stored and nothing is sent. What is of its kind goes on to the confirmation.
- Each earlier mail setting has the limits of a sending profile's: its length, no control character, a From address a
  message can be sent from, a port in digits. Only a changed one is judged.
- What an earlier release stored is read as text and a port, so the vault says what it can, and is no change when it is
  sent back. Settings no sending profile can be made of leave the messages to be made all the same.
- The host's mail-server set: tests/test_host_mail.py.
"""
import typing

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _rows, world  # noqa: E402,F401
from test_run_admin_kept_from_people import personal  # noqa: E402,F401
from test_run_admin_link import linked  # noqa: E402,F401
from test_run_admin_refusals import _call, team  # noqa: E402,F401
from test_run_admin_settings import STEP_UP, settings  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import email_studio_router as studio  # noqa: E402
from app.core import email_send, mail_relay, settings_store  # noqa: E402

pytestmark = pytest.mark.unit

TEXT, PORT, SWITCH = "text", "a whole number from 1 to 65535", "true or false"
NOT_TEXT = [7, 1.5, True, False, ["a"], {"a": 1}, [], "a\ud800", "a\0b"]
NOT_A_NUMBER = [True, False, 25.5, "abc", ["25"], {}, "9" * 5000]
NOT_A_PORT = [*NOT_A_NUMBER, 0, -1, 65536, 10 ** 400, "0", "70000"]
NOT_A_SWITCH = ["yes", "true", "", 1, 0, [], {}]
SETTINGS = {"smtp_server": (TEXT, NOT_TEXT), "smtp_username": (TEXT, NOT_TEXT), "smtp_password": (TEXT, NOT_TEXT),
            "from_email": (TEXT, NOT_TEXT), "from_name": (TEXT, NOT_TEXT), "smtp_port": (PORT, NOT_A_PORT),
            "smtp_allow_insecure_tls": (SWITCH, NOT_A_SWITCH)}
PROFILE = {"name": "Mine", "smtp_server": "mail.example.com", "from_email": "vault@example.com"}


@pytest.mark.parametrize("field", SETTINGS)
def test_the_general_settings_take_no_mail_setting_of_the_wrong_kind(settings, field):
    """Mutations: a field's check left out; the range of a port not looked at: caught."""
    kind, wrong = SETTINGS[field]
    before = settings.stored()
    for value in wrong:
        answer = _call(settings.w, settings.root, "PUT", "/settings", {"app_name": "After", field: value})
        assert answer == (400, {"detail": f"{field} must be {kind}"}), value
    assert settings.stored() == before


def test_what_is_of_its_kind_goes_on_to_the_confirmation(settings):
    """A port may be its digits as text, or left empty (the default one); None is nothing, whatever the field."""
    for body in ({"smtp_port": "2525"}, {"smtp_port": 65535}, {"smtp_port": ""}, {"smtp_server": ""},
                 {"smtp_username": "Müller"}, {"from_name": 'Müller, the "Vault"'}, {"smtp_allow_insecure_tls": False},
                 {field: None for field in SETTINGS}, {}):
        assert _call(settings.w, settings.root, "PUT", "/settings", {"app_name": "After", **body}) == STEP_UP, body


PAST = [
    *((field, "x" * (longest + 1), f"at most {longest} characters") for field, longest in mail_relay.LONGEST.items()),
    ("from_email", "a" * 250 + "@example.com", "at most 255 characters"),
    *((field, text, "no line break and no other control character") for field in mail_relay.LONGEST
      for text in ("a@example.com\r\nBcc: b@example.com", "a@example.com\n", "\x07a@example.com", "a\x7f")),
    *(("from_email", text, "an email address")
      for text in ("abc", "abc@", "@example.com", "a@example.com, b@example.com", " a@example.com", "a@example.com ",
                   # A message could be built with these two, and no invitation would be sent to one.
                   "vault@-example.com", "vault@[192.0.2.1]")),
    *(("smtp_port", text, PORT) for text in (" 25 ", "2_5", "+25", "\u0662\u0665", "25\n")),
]


@pytest.mark.parametrize("field, value, limit", PAST, ids=lambda x: repr(x)[:40])
def test_the_general_settings_take_what_a_sending_profile_takes(settings, field, value, limit):
    """They were stored, and every message was refused as it was built until somebody corrected them. Mutations: a
    length, the control characters, the From address or the port's digits not looked at: caught."""
    before = settings.stored()
    status, answer = _call(settings.w, settings.root, "PUT", "/settings", {"app_name": "After", field: value})
    assert status == 400 and answer["detail"].startswith(f"{field} must ") and limit in answer["detail"], answer
    assert settings.stored() == before
    if field != "smtp_port":                      # a profile takes a port as a number, or as its model reads one
        assert _call(settings.w, settings.root, "POST", "/email/profiles", {**PROFILE, field: value})[0] in (400, 422)


def test_what_a_sending_profile_takes_the_general_settings_take(settings):
    longest = {"smtp_server": "m" * 255, "smtp_username": "u" * 255, "from_name": "n" * 120,
               "from_email": "n" * 235 + " <vault@example.com>"}
    for body in (longest, {"from_email": "The vault <vault@example.com>"}, {"from_email": "vault@files.local"},
                 {"smtp_port": "0025"}, {"smtp_port": "   "}, dict.fromkeys(longest, "")):
        assert _call(settings.w, settings.root, "PUT", "/settings", body) == STEP_UP, body
        if set(body) <= set(longest) and all(body.values()):
            assert _call(settings.w, settings.root, "POST", "/email/profiles", {**PROFILE, **body}) == STEP_UP, body


def test_the_limits_are_the_sending_profiles(settings):
    """Mutation: a limit changed in one place alone: caught."""
    fields = studio.ProfileIn.model_fields
    assert mail_relay.LONGEST == {name: next(x.max_length for x in fields[name].metadata if hasattr(x, "max_length"))
                                  for name in mail_relay.LONGEST}


def test_a_value_sent_back_as_it_is_stored_is_no_change(settings):
    """A whole-page save sends every field back, and an earlier release stored anything. Mutation: judged all the same,
    so no such save could change another setting until the mail settings were put right: caught."""
    w, old = settings.w, {"smtp_server": "m" * 300, "from_email": "abc@", "from_name": "Two\r\nlines",
                          "smtp_username": "\x07", "smtp_port": " 25 "}
    with w.factory() as db:
        settings_store.write(db, settings_store.GLOBAL, old)
        db.commit()
    assert _call(w, settings.root, "PUT", "/settings", {"app_name": "After", **old}) == STEP_UP
    for field, value in old.items():
        status, answer = _call(w, settings.root, "PUT", "/settings", {**old, field: value + "\n"})
        assert status == 400 and answer["detail"].startswith(f"{field} must "), answer


def test_a_value_of_the_wrong_kind_sent_back_as_it_is_stored_is_no_change_either(settings):
    """Mutations: refused all the same; true taken for the 1 that is stored; a password sent back so, which no page
    does: caught."""
    w = settings.w
    old = {"smtp_server": 7, "from_name": ["a"], "smtp_username": 12345, "smtp_port": 70000,
           "smtp_allow_insecure_tls": "yes", "smtp_password": 5}
    with w.factory() as db:
        settings_store.write(db, settings_store.GLOBAL, old)
        db.commit()
        kept = {field: value for field, value in old.items() if field != "smtp_password"}
        api._validate_settings_payload({"app_name": "After", **kept}, db)
    assert _call(w, settings.root, "PUT", "/settings", {"app_name": "After", **kept}) == STEP_UP
    for field, value in (("smtp_server", 8), ("smtp_server", 7.0), ("from_name", ["b"]), ("smtp_port", 70001),
                         ("smtp_allow_insecure_tls", "no"), ("smtp_password", 5)):
        answer = _call(w, settings.root, "PUT", "/settings", {**kept, field: value})
        assert answer == (400, {"detail": f"{field} must be {SETTINGS[field][0]}"}), value


def test_settings_no_profile_can_be_made_of_leave_the_messages_to_be_made(settings, monkeypatch, capsys):
    """A From name longer than a profile takes, from an earlier release, ended the whole step on every start, and the
    vault had no messages to send. Mutations: one attempt for all three; the driver's words, which hold the values, in
    the line: caught."""
    from contextlib import contextmanager
    w = settings.w

    @contextmanager
    def of_its_own():
        with w.factory() as db:
            yield db

    def too_long(db):
        raise ValueError("value too long: from_name='Somebody'")
    with w.factory() as db:
        for model in (studio.EmailAction, studio.EmailTemplate):
            db.query(model).delete()
        db.commit()
    monkeypatch.setattr("app.core.database.get_db_context", of_its_own)
    monkeypatch.setattr(email_send, "seed_default_profile", too_long)
    api._seed_default_email_profile()
    assert _rows(w, "email_actions") and _rows(w, "email_templates")
    said = capsys.readouterr().out
    assert "Seeding the default email sending profile(s) was skipped: ValueError" in said and "Somebody" not in said


def _ways(t):
    """(method, path, what else the body holds) of each request that carries a sending profile's fields."""
    return [("POST", "/email/profiles", PROFILE), ("PUT", f"/email/profiles/{t.profile}", PROFILE),
            ("POST", "/email/profiles/test", {**PROFILE, "to_addr": "root@example.com"}),
            ("POST", "/email/profiles/test", {"profile_id": str(t.profile), "to_addr": "root@example.com"})]


def test_a_sending_profile_takes_no_field_of_the_wrong_kind(settings):
    """Every field of the two models, so that one added later is looked at here. Mutations: a field left out of the
    list; the check left out of either model (true is then port 1, and "yes" a switch turned on): caught."""
    before = settings.stored()
    wrong = {str: (TEXT, NOT_TEXT), int: ("a whole number", NOT_A_NUMBER), bool: (SWITCH, NOT_A_SWITCH)}
    asked = set()
    for method, path, body in _ways(settings):
        model = studio.ProfileTestIn if path.endswith("/test") else studio.ProfileIn
        for field, info in model.model_fields.items():
            if field == "profile_id":       # an id, never the mail server's
                continue
            of = info.annotation
            (python_type,) = (of,) if isinstance(of, type) else [a for a in typing.get_args(of) if a is not type(None)]
            kind, values = wrong[python_type]
            for value in values:
                answer = _call(settings.w, settings.root, method, path, {**body, field: value})
                assert answer == (400, {"detail": f"{field} must be {kind}"}), (method, path, value)
            asked.add(field)
        assert _call(settings.w, settings.root, method, path, body) == STEP_UP, "the body itself is taken"
        assert _call(settings.w, settings.root, method, path, {**body, "smtp_port": 70000})[0] == 422
    assert asked == set(mail_relay.PROFILE_KINDS)
    assert settings.stored() == before


@pytest.mark.parametrize("stored, server, port, user", [
    ({"smtp_server": 7, "from_email": "a@example.com"}, "7", 587, ""),
    ({"smtp_server": "mail.example.com", "from_email": ["a"]}, "mail.example.com", 587, ""),
    ({"smtp_server": "mail.example.com", "from_email": "a@example.com", "from_name": 5, "smtp_username": 12345,
      "smtp_port": 70000}, "mail.example.com", 587, "12345"),
    ({"smtp_server": "mail.example.com", "from_email": "a@example.com", "smtp_port": True}, "mail.example.com", 587,
     ""),
    ({"smtp_server": "mail.example.com", "from_email": "a@example.com", "smtp_port": "2525"}, "mail.example.com",
     2525, "")])
def test_what_an_earlier_release_stored_is_read_without_an_error(settings, stored, server, port, user):
    """The settings page, the vault's own mail, a test send and the start's import each read it. Mutations: any field
    read as it is stored; the port taken outside its range: caught."""
    w = settings.w
    with w.factory() as db:
        db.query(studio.EmailTemplate).update({"profile_id": None})
        db.query(studio.EmailProfile).delete()
        settings_store.write(db, settings_store.GLOBAL, stored)
        db.commit()
    status, page = _call(w, settings.root, "GET", "/settings")
    assert (status, page["smtp_configured"]) == (200, True)
    assert _call(w, settings.root, "POST", "/settings/test-email") == STEP_UP
    with w.factory() as db:
        cfg = email_send.resolve_default_config(db)
        assert (cfg["smtp_server"], cfg["smtp_port"], cfg["smtp_username"]) == (server, port, user)
        assert all(isinstance(cfg[name], str) for name in ("from_email", "from_name"))
        assert email_send.seed_default_profile(db) is True
    (profile,) = _rows(w, "email_profiles")
    assert (profile["smtp_server"], profile["smtp_port"], profile["smtp_username"]) == (server, port, user or None)
