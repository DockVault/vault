"""A mail setting of the wrong kind is refused with the field's name, and none ends in a server error.

A save of the general settings took anything for the earlier mail settings. A number as the server's name was stored,
and from then on every look at whether the vault can send mail failed where no sending profile was set up, the
settings page among them. A sending profile's save and test send took true as port 1 and "yes" as a switch turned on.

- Each field of the wrong kind is refused (400), naming the field and what it must be, before anybody is asked for a
  confirmation; nothing is stored and nothing is sent. What is of its kind goes on to the confirmation.
- What an earlier release stored is read as text and a port, so the vault says what it can.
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
                 {"smtp_username": "Müller"}, {"from_name": "Two\r\nlines"}, {"smtp_allow_insecure_tls": False},
                 {field: None for field in SETTINGS}, {}):
        assert _call(settings.w, settings.root, "PUT", "/settings", {"app_name": "After", **body}) == STEP_UP, body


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
