"""Every administrator is told, in the app, when the vault's mail settings are changed, offline on a real database.

Whoever chooses the server the vault's emails go through can read the links for resetting a password, so no change of it
passes unseen by the other administrators (app/core/mail_relay.py: tell_administrators): a sending profile made, changed
or deleted, the earlier mail settings among the general ones, the profile an email's template goes through, and the mail
server set or cleared on the host. What one person changes within ten minutes brings one notice.
"""
import uuid
from datetime import datetime, timedelta

import pytest
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _person, world  # noqa: E402,F401
from test_host_mail import SERVER, _set, vault  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import email_studio_router as studio  # noqa: E402
from app.core import mail_relay, settings_store  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def people(vault, monkeypatch):  # noqa: F811
    """Two administrators, one who was deactivated and somebody else, on a vault whose steps up are answered."""
    monkeypatch.setattr(api, "_fire_offloop", lambda *a, **k: None)
    monkeypatch.setattr(studio, "_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_mail_relay_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_refuse_if_must_enroll", lambda *a, **k: None)
    vault.ada = _person(vault, "ada", role=m.RoleEnum.ADMIN, email="ada@example.test")
    vault.bob = _person(vault, "bob", role=m.RoleEnum.ADMIN)
    _person(vault, "gone", role=m.RoleEnum.ADMIN, active=False)
    _person(vault, "carol")
    return vault


def _request():
    return Request({"type": "http", "method": "POST", "path": "/", "headers": [], "client": ("127.0.0.1", 50000),
                    "query_string": b""})


def _as(w, who, call, *args):
    """What the route answers ``who``: its own session, as a request has."""
    with w.factory() as s:
        return run_coroutine(call(*args, _request(), s.get(m.User, who), s))


def _body(**over):
    return studio.ProfileIn(**{"name": "Relay", "smtp_server": "mail.example.test", "smtp_port": 587,
                               "smtp_username": "relay-user", "from_email": "vault@example.test",
                               "is_default": True, **over})


def _made(w, **over):
    """A sending profile that stands since before anything of this test."""
    with w.factory() as s:
        profile = m.EmailProfile(**{"name": "Relay", "smtp_server": "mail.example.test", "smtp_port": 587,
                                    "smtp_username": "relay-user", "from_email": "vault@example.test",
                                    "is_default": True, "smtp_allow_insecure_tls": False, **over})
        s.add(profile)
        s.commit()
        return profile.id


def _save(w, who, payload):
    with w.factory() as s:
        return run_coroutine(api.update_settings(payload, _request(), s.get(m.User, who), s))


def _stored(w, **values):
    with w.factory() as s:
        settings_store.write(s, api._SETTINGS_KEY, {**settings_store.fresh_global_settings(s), **values})
        s.commit()


def _told(w):
    with w.factory() as s:
        names = {u.id: u.username for u in s.query(m.User)}
        return sorted((names[n.user_id], n.body.partition("By: ")[2].partition(". If")[0]) for n in
                      s.query(m.Notification).filter(m.Notification.type == mail_relay.NOTICE_TYPE))


def _minutes_later(monkeypatch, minutes):
    """The next change is made ``minutes`` minutes from now."""
    class Clock(datetime):
        @classmethod
        def utcnow(cls):
            return datetime.utcnow() + timedelta(minutes=minutes)
    monkeypatch.setattr(mail_relay, "datetime", Clock)


BY_ADA = [("ada", "ada"), ("bob", "ada")]


# --------------------------------------------------------------------------- each way to change them

def test_a_profile_made_is_told_to_every_active_administrator_and_nobody_else(people):
    _as(people, people.ada, studio.create_profile, _body())
    assert _told(people) == BY_ADA
    with people.factory() as s:
        notice = s.query(m.Notification).filter_by(user_id=people.bob).one()
        assert notice.title == "The mail settings were changed" and notice.target == "#settings/email"
        assert "the links for resetting a password" in notice.body
        assert "in the next ten minutes brings no other notice" in notice.body


@pytest.mark.parametrize("change", [
    {"smtp_server": "other.example.test", "smtp_password": "given-again-1"}, {"smtp_port": 2525},
    {"smtp_username": "someone"}, {"smtp_password": "another-one-2"}, {"smtp_allow_insecure_tls": True},
    {"from_email": "else@example.test"}, {"from_name": "Else"}, {"is_default": False}],
    ids=lambda change: "+".join(change))
def test_a_profile_changed_is_told(people, change):
    _as(people, people.ada, studio.update_profile, _made(people), _body(**change))
    assert _told(people) == BY_ADA


@pytest.mark.parametrize("change", [{}, {"name": "Another name"}, {"description": "Ours"}, {"smtp_password": ""}],
                         ids=["nothing", "name", "description", "password left blank"])
def test_a_save_that_sends_nothing_otherwise_is_not_told(people, change):
    _as(people, people.ada, studio.update_profile, _made(people), _body(**change))
    assert _told(people) == []


def test_a_profile_deleted_is_told(people):
    _as(people, people.ada, studio.delete_profile, _made(people))
    assert _told(people) == BY_ADA


@pytest.mark.parametrize("change", [
    {"smtp_server": "other.example.test", "smtp_password": "given-again-1"}, {"smtp_password": "another-one-2"},
    {"smtp_allow_insecure_tls": False}, {"from_email": "else@example.test"}, {"from_name": "Else"}],
    ids=lambda change: "+".join(change))
def test_the_earlier_mail_settings_changed_are_told(people, change):
    _stored(people, smtp_server="mail.example.test", smtp_port=587, smtp_username="relay-user",
            smtp_allow_insecure_tls=True, from_email="vault@example.test", from_name="Vault")
    _save(people, people.ada, change)
    assert _told(people) == BY_ADA


def test_a_save_of_other_settings_is_not_told(people):
    held = {"smtp_server": "mail.example.test", "smtp_port": 587, "smtp_username": "relay-user",
            "from_email": "vault@example.test", "from_name": ""}
    _stored(people, **held)
    _save(people, people.ada, {**held, "session_timeout": 20})
    assert _told(people) == []


def _template(w, profile, key=None):
    with w.factory() as s:
        template = m.EmailTemplate(id=uuid.uuid4(), name="Ours", subject="Reset", profile_id=profile,
                                   body_html="<p>{{action.link}}</p>")
        s.add(template)
        s.flush()
        action = s.get(m.EmailAction, "password_reset")
        if action is None:
            action = m.EmailAction(key="password_reset", name="Password reset", description="", category="system",
                                   enabled=True)
            s.add(action)
        if key:
            action.template_id = template.id
        s.commit()
        return template.id


def test_the_reset_email_sent_through_another_profile_is_told(people):
    ours, other = _made(people), _made(people, name="Other", smtp_server="other.example.test", is_default=False)
    bound, unbound = _template(people, ours, "password_reset"), _template(people, ours)

    def _save_template(profile, subject="Reset"):
        _as(people, people.ada, studio.update_template, bound,
            studio.TemplateIn(name="Ours", subject=subject, body_html="<p>{{action.link}}</p>", profile_id=profile))
    _save_template(ours, "Your new password")
    _as(people, people.ada, studio.update_action, "password_reset", studio.ActionUpdateIn(template_id=unbound))
    assert _told(people) == []                      # other words, through the same server
    _save_template(other)
    assert _told(people) == BY_ADA


def test_the_reset_email_given_a_template_of_another_profile_is_told(people):
    ours, other = _made(people), _made(people, name="Other", smtp_server="other.example.test", is_default=False)
    _template(people, ours, "password_reset")
    _as(people, people.ada, studio.update_action, "password_reset",
        studio.ActionUpdateIn(template_id=_template(people, other)))
    assert _told(people) == BY_ADA


def test_the_mail_server_set_and_cleared_on_the_host_is_told(people, capsys, monkeypatch):
    by_the_host = [("ada", "the server's operator, on the host"), ("bob", "the server's operator, on the host")]
    assert _set(monkeypatch, capsys, SERVER)[1] == 0
    assert _told(people) == by_the_host
    _minutes_later(monkeypatch, 11)
    assert _host(capsys, "mail-server", "clear")[1] == 0
    assert _told(people) == sorted(by_the_host * 2)
    _minutes_later(monkeypatch, 33)
    assert _host(capsys, "mail-server", "clear")[1] == 0         # there was nothing left to clear
    assert _host(capsys, "mail-server", "show")[1] == 0
    assert len(_told(people)) == 4


# --------------------------------------------------------------------------- one notice for ten minutes

def test_what_one_person_changes_within_ten_minutes_brings_one_notice(people, monkeypatch):
    profile = _made(people)
    for port in (2525, 2526):
        _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=port))
    _minutes_later(monkeypatch, 9)
    _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2527))
    assert _told(people) == BY_ADA
    _minutes_later(monkeypatch, 11)
    _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2528))
    assert _told(people) == sorted(BY_ADA * 2)


def test_two_changes_on_both_sides_of_a_full_ten_minutes_bring_one_notice(people, monkeypatch):
    """The ten minutes run from the first change, not by the clock on the wall."""
    at = [datetime(2026, 3, 4, 12, 9, 50)]

    class Clock(datetime):
        @classmethod
        def utcnow(cls):
            return at[0]
    monkeypatch.setattr(mail_relay, "datetime", Clock)
    profile = _made(people)
    _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2525))
    with people.factory() as s:
        s.query(m.Notification).update({"created_at": at[0]})
        s.commit()
    at[0] = datetime(2026, 3, 4, 12, 10, 10)
    _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2526))
    assert _told(people) == BY_ADA


def test_another_persons_change_is_told_by_itself(people):
    profile = _made(people)
    _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2525))
    _as(people, people.bob, studio.update_profile, profile, _body(smtp_port=2526))
    assert _told(people) == [("ada", "ada"), ("ada", "bob"), ("bob", "ada"), ("bob", "bob")]


def test_a_dismissed_notice_does_not_hide_the_next_change(people):
    profile = _made(people)
    _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2525))
    with people.factory() as s:
        s.query(m.Notification).filter_by(user_id=people.bob).delete()
        s.commit()
    _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2526))
    assert _told(people) == BY_ADA


# --------------------------------------------------------------------------- and it stops nothing

def test_a_notice_that_fails_undoes_no_change(people, monkeypatch):
    def _fail(*a, **k):
        raise RuntimeError("the notices cannot be written")
    monkeypatch.setattr(api, "_notify_users", _fail)
    profile = _made(people)
    answer = _as(people, people.ada, studio.update_profile, profile, _body(smtp_port=2525))
    assert answer["smtp_port"] == 2525
    with people.factory() as s:
        assert s.get(m.EmailProfile, profile).smtp_port == 2525
    assert _told(people) == []


def test_a_change_that_is_refused_is_not_told(people):
    """The stored password goes to no other server: the save is refused, so nothing was changed."""
    from app.core.security import encrypt_secret
    profile = _made(people, smtp_password=encrypt_secret("the-relay-password-2"))
    with pytest.raises(Exception) as refused:
        _as(people, people.ada, studio.update_profile, profile, _body(smtp_server="other.example.test"))
    assert refused.value.status_code in (400, 409)
    assert _told(people) == []


def test_the_page_opens_the_notice_on_the_email_settings():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    assert "'#settings/email': () => _openSettingsTab('email')," in (root / "static/js/app.js").read_text("utf-8")
    assert 'data-tab="email"' in (root / "static/index.html").read_text("utf-8")
