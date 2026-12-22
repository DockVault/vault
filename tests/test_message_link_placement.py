"""The one-time link and code of an automated email stand in the message on their own, never inside another address
(app/core/email_sanitize.py secret_misplaced).

A reset link written into an address of somebody else's server reaches that server when the person clicks it, and
whoever runs it signs in as them. So a save and a binding refuse such a message, on every deployment and for every
administrator, and one stored before that is not sent: the built-in wording is.
"""
import json
import uuid

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_run_admin_link import linked  # noqa: E402,F401
from test_run_admin_refusals import _call, team  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.core import email_actions, email_sanitize, email_send  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

LINK, CODE = "{{action.link}}", "{{action.code}}"
REAL = "https://vault.example.com/reset#one-time-7431"
EVIL = "evil.example"

ON_ITS_OWN = [
    f'<a href="{LINK}">Choose a new password</a>', '<a href=" {{ action.link }} ">Choose</a>',
    f"Open {LINK}", f"<p>{LINK}</p><p>{CODE}</p>", f"Your code is {CODE}.", f"Code:{CODE}, valid for an hour",
    f"({CODE})", f'"{CODE}"', f"<h1>{CODE}</h1>", f"<b>Code:</b>{CODE}<br>https://vault.example.com",
    f"{{{{vault.url}}}} &nbsp;{CODE}", f"コードは{CODE}です。", f"Κωδικός: {CODE}",
    f"<table><tr><td>Code</td><td>{CODE}</td></tr></table>", f"{CODE}!", f"<p>{LINK}</p><p>https://{EVIL}/</p>",
    '<a href="https://example.com">Our site</a> {{action.expires}}', "action.link", "",
]
IN_ANOTHER_ADDRESS = [
    f'<a href="https://{EVIL}/?t={LINK}">Choose</a>', f'<a href="https://{EVIL}/{CODE}">Choose</a>',
    f'<a href="{LINK}@{EVIL}">Choose</a>', f'<a href="{LINK} {CODE}">Choose</a>',
    f'<a href="mailto:eve@{EVIL}?body={LINK}">Write</a>', f'<a href="//{EVIL}/{{{{ action.code }}}}">Choose</a>',
    f'<a href="&#123;&#123;action.link}}}}.{EVIL}">Choose</a>', f'<a href="{LINK}" title="{CODE}">Choose</a>',
    f'<img data-resource-id="{uuid.UUID(int=1)}" alt="{LINK}">',
    f"https://{EVIL}/?t={LINK}", f"https://{EVIL}/?t=<b>{LINK}</b>", f"https://{EVIL}/<span></span>{CODE}",
    f"{EVIL}/{CODE}", f"{CODE}.{EVIL}", f"<b>{CODE}</b>.{EVIL}", f"eve+{CODE}@{EVIL}", f"{CODE}@{EVIL}",
    f"https://{EVIL}/?t=&#8203;{LINK}", f"https://{EVIL}/?t=&amp;{CODE}", f"https://{EVIL}?{CODE}",
    f"{LINK}{CODE}", f"{{{{vault.url}}}}/{CODE}", f"{{{{user.username}}}}{LINK}", f"{CODE}-abc.{EVIL}",
    f"{EVIL}\\{CODE}", f"{EVIL}%2f{CODE}", f"evil。example／{CODE}",
    f"<table><tr><td>https://{EVIL}/?t=</td><td>{CODE}</td></tr></table>", f"{CODE}).{EVIL}",
]


@pytest.mark.parametrize("body", ON_ITS_OWN)
def test_a_link_or_a_code_on_its_own_may_stand(body):
    assert email_sanitize.secret_misplaced("Reset your password", body) is False


@pytest.mark.parametrize("body", IN_ANOTHER_ADDRESS)
def test_a_link_or_a_code_inside_another_address_is_found(body):
    assert email_sanitize.secret_misplaced("Reset your password", body) is True


@pytest.mark.parametrize("subject, misplaced", [
    (f"Your code: {CODE}", False), (f"{CODE} is your code", False), (f"https://{EVIL}/?t={LINK}", True),
    (f"{CODE}.{EVIL}", True), (f"https://{EVIL}/?t=\x0b{LINK}", True)])
def test_the_subject_is_asked_too(subject, misplaced):
    assert email_sanitize.secret_misplaced(subject, "<p>Hello</p>") is misplaced


def test_every_built_in_message_passes():
    for spec in [*email_actions.SPEC_BY_KEY.values()]:
        assert not email_sanitize.secret_misplaced(spec["default_subject"], spec["default_body_html"]), spec["key"]
    for given in email_actions.default_template_payloads():
        assert not email_sanitize.secret_misplaced(given["subject"], given["body_html"]), given["key"]
    assert any(LINK in spec["default_body_html"] for spec in email_actions.SPEC_BY_KEY.values())


# --------------------------------------------------------------------------- saved, bound and sent
BAD = f'<p>Hello</p><p><a href="https://{EVIL}/?t={LINK}">Choose a new password</a></p>'
GOOD = f'<p>Hello</p><p><a href="{LINK}">Choose a new password</a></p>'


def _template(w, body, *, subject="Reset"):
    with w.factory() as s:
        row = m.EmailTemplate(id=uuid.uuid4(), name="Ours", subject=subject, body_html=body)
        s.add(row)
        s.commit()
        return row.id


def _action(w, template=None):
    with w.factory() as s:
        s.add(m.EmailAction(key="password_reset", name="Password reset", description="", category="system",
                            enabled=True, template_id=template))
        s.commit()


def _audited(w, action):
    with w.factory() as s:
        return [r.details for r in s.query(m.AuditLog).filter(m.AuditLog.action == action)
                .order_by(m.AuditLog.timestamp)]


def test_an_administrator_saves_and_binds_no_such_message(team):  # noqa: F811
    w = team.w
    refused = (400, {"detail": email_sanitize.SECRET_MISPLACED})
    given = {"name": "Ours", "subject": "Reset", "body_html": BAD}
    assert _call(w, team.root, "POST", "/email/templates", given) == refused
    assert _call(w, team.root, "POST", "/email/templates",
                 {**given, "subject": f"https://{EVIL}/{LINK}", "body_html": GOOD}) == refused
    template = _template(w, GOOD)
    assert _call(w, team.root, "PUT", f"/email/templates/{template}", given) == refused
    with w.factory() as s:
        assert [t.body_html for t in s.query(m.EmailTemplate).all()] == [GOOD]
    # One stored before a save refused it is not bound to a message either.
    stored = _template(w, BAD)
    _action(w, template)
    assert _call(w, team.root, "PUT", "/email/actions/password_reset", {"template_id": str(stored)}) == refused
    with w.factory() as s:
        assert s.get(m.EmailAction, "password_reset").template_id == template
    status, saved = _call(w, team.root, "PUT", f"/email/templates/{stored}", {**given, "body_html": GOOD})
    assert status == 200 and LINK in saved["body_html"]
    assert _call(w, team.root, "PUT", "/email/actions/password_reset", {"template_id": str(stored)})[0] == 200


@pytest.mark.parametrize("subject, body", [("Reset", BAD), (f"https://{EVIL}/?t={LINK}", GOOD)])
def test_a_message_stored_before_goes_out_in_the_built_in_wording(team, monkeypatch, subject, body):  # noqa: F811
    w = team.w
    sent = []
    monkeypatch.setattr(email_send, "resolve_default_config", lambda db: {
        "smtp_server": "smtp.example.com", "from_email": "vault@example.com", "from_name": "", "smtp_password": ""})
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: sent.append(msg))
    _action(w, _template(w, body, subject=subject))
    with w.factory() as s:
        assert email_actions.send_action_email(
            s, "password_reset", recipient={"email": "ann@example.com", "username": "ann"},
            action_context={"link": REAL}) is True
    message, = sent
    whole = str(message["Subject"]) + "".join(
        part.get_content() for part in message.walk() if part.get_content_maintype() == "text")
    assert EVIL not in whole and f'href="{REAL}"' in whole
    assert "Reset" in str(message["Subject"]) or "reset" in str(message["Subject"])


def test_a_message_of_ones_own_still_goes_out_as_written(team, monkeypatch):  # noqa: F811
    w, sent = team.w, []
    monkeypatch.setattr(email_send, "resolve_default_config", lambda db: {
        "smtp_server": "smtp.example.com", "from_email": "vault@example.com", "from_name": "", "smtp_password": ""})
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: sent.append(msg))
    _action(w, _template(w, GOOD, subject="Our own words"))
    with w.factory() as s:
        email_actions.send_action_email(s, "password_reset", recipient={"email": "ann@example.com"},
                                        action_context={"link": REAL})
    assert str(sent[0]["Subject"]) == "Our own words"


# --------------------------------------------------------------------------- what the audit log says of a change
def test_the_audit_row_names_the_fields_that_changed_and_not_what_they_say(team):  # noqa: F811
    w = team.w
    template = _template(w, email_sanitize.sanitize_email_html(GOOD))
    _action(w)
    same = {"name": "Ours", "subject": "Reset", "body_html": GOOD}
    words = "A-sentence-of-theirs"
    for given in (same, {**same, "body_html": GOOD + f"<p>{words}</p>"},
                  {**same, "subject": words, "description": words, "name": "Theirs"}):
        status, answer = _call(w, team.root, "PUT", f"/email/templates/{template}", given)
        assert status == 200, answer
    rows = _audited(w, "email_template_updated")
    assert [row["fields"] for row in rows] == [[], ["body_html"], ["name", "description", "subject", "body_html"]]
    assert words not in json.dumps(rows)
    path = "/email/actions/password_reset"
    for given in ({"template_id": str(template)}, {"template_id": str(template)}, {"template_id": None}):
        assert _call(w, team.root, "PUT", path, given)[0] == 200
    assert [row["fields"] for row in _audited(w, "email_action_updated")] == [["template_id"], [], ["template_id"]]
