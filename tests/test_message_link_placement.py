"""The one-time link and code of an automated email stand in the message on their own, never inside another address
(app/core/email_sanitize.py secret_misplaced).

A reset link written into an address of somebody else's server reaches that server when the person clicks it, and
whoever runs it signs in as them. So a save and a binding refuse such a message, on every deployment and for every
administrator, and one stored before that is not sent: the built-in wording is, and the Email page's list says so.
"""
import json
import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path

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
    # What a page sets apart, though the text part of the message joins it.
    f"<table><tr><td>{CODE}</td><td>{{{{action.expires}}}}</td></tr></table>",
    f"<table><tr><td>{{{{vault.name}}}}</td><td>{CODE}</td></tr></table>",
    f"<table><tr><th>Hello.</th><td>{CODE}</td><td>(valid for an hour)</td></tr></table>",
    f"<table><caption>Your code.</caption><tr><td>{CODE}</td></tr></table>",
    f"<table><tr><td>Hello {{{{user.display_name}}}},</td><td>{LINK}</td></tr></table>",
    f"<blockquote>Hello, {{{{user.username}}}}!</blockquote>{LINK}", f"<pre>{CODE}</pre>{{{{vault.name}}}}",
    f"<table><tr><td>{LINK}</td></tr></table>{{{{vault.name}}}}", f"Hello.<hr>{CODE}",
    # The whole of a link's title or of an image's description: neither is an address.
    f'<a href="{LINK}" title="{LINK}">Choose</a>', f'<a href="{LINK}" title="{CODE}">Choose</a>',
    f'<img data-resource-id="{uuid.UUID(int=1)}" alt=" {CODE} ">',
    # An arrow, an emoji or a bullet right beside it.
    f"\u2192{LINK}", f"\u27a1\ufe0f{LINK}", f"\U0001f511{CODE}", f"{CODE}\U0001f44d\U0001f3fd!",
    f"\U0001f9d1\u200d\U0001f4bb{CODE}", f"\u2022{CODE}", f"\u21d2 {CODE}",
]
IN_ANOTHER_ADDRESS = [
    f'<a href="https://{EVIL}/?t={LINK}">Choose</a>', f'<a href="https://{EVIL}/{CODE}">Choose</a>',
    f'<a href="{LINK}@{EVIL}">Choose</a>', f'<a href="{LINK} {CODE}">Choose</a>',
    f'<a href="mailto:eve@{EVIL}?body={LINK}">Write</a>', f'<a href="//{EVIL}/{{{{ action.code }}}}">Choose</a>',
    f'<a href="&#123;&#123;action.link}}}}.{EVIL}">Choose</a>',
    f'<a href="{LINK}" title="https://{EVIL}/?t={CODE}">Choose</a>',
    f'<img data-resource-id="{uuid.UUID(int=1)}" alt="{EVIL}/{LINK}">',
    f"https://{EVIL}/?t={LINK}", f"https://{EVIL}/?t=<b>{LINK}</b>", f"https://{EVIL}/<span></span>{CODE}",
    f"{EVIL}/{CODE}", f"{CODE}.{EVIL}", f"<b>{CODE}</b>.{EVIL}", f"eve+{CODE}@{EVIL}", f"{CODE}@{EVIL}",
    f"https://{EVIL}/?t=&#8203;{LINK}", f"https://{EVIL}/?t=&amp;{CODE}", f"https://{EVIL}?{CODE}",
    f"{LINK}{CODE}", f"{{{{vault.url}}}}/{CODE}", f"{{{{user.username}}}}{LINK}", f"{CODE}-abc.{EVIL}",
    f"{EVIL}\\{CODE}", f"{EVIL}%2f{CODE}", f"evil。example／{CODE}",
    f"<table><tr><td>https://{EVIL}/?t=</td><td>{CODE}</td></tr></table>", f"{CODE}).{EVIL}",
    # The same, where only the text part of the message joins the two.
    f"<table><tr><td>{EVIL}?</td><td>{CODE}</td></tr></table>",
    f"<table><tr><td>{EVIL}:</td><td>{CODE}</td></tr></table>",
    f"<table><tr><td>{EVIL}</td><td>:{CODE}</td></tr></table>",
    f"<table><tr><td>https://evil</td><td>.example/</td><td>{CODE}</td></tr></table>",
    f"<table><tr><td>https:</td><td>{CODE}</td><td>.{EVIL}</td></tr></table>",
    f"<table><tr><td>{CODE}</td><td>@{EVIL}</td></tr></table>",
    f"<table><tr><td>{CODE}</td><td>-abc.{EVIL}</td></tr></table>",
    f"<table><tr><td>{CODE}</td><td>(.{EVIL})</td></tr></table>",
    f"<table><caption>https://{EVIL}/?t=</caption><tr><td>{CODE}</td></tr></table>",
    f"<table><tr><th>https://{EVIL}/?t=</th><td>{CODE}</td></tr></table>",
    f"<blockquote>https://{EVIL}/?t=</blockquote>{LINK}", f"<pre>{EVIL}/</pre>{LINK}", f"{EVIL}/<hr>{CODE}",
    f"<table><tr><td>{{{{vault.url}}}}/</td><td>{CODE}</td></tr></table>",
    f"<table><tr><td>{{{{user.email}}}}/</td><td>{CODE}</td></tr></table>",
    f"<table><tr><td>{CODE}</td><td>{LINK}</td></tr></table>",
    # No space for a mail program, though Python counts them as spaces.
    *(f"https://{EVIL}/?t={gap}{CODE}" for gap in "\x1c\x1d\x1e\x1f\x85"), f"{CODE}\x85.{EVIL}",
    # A sign that stands for others, an address in disguise.
    f"\u2105{CODE}", f"{EVIL}/\u2192{CODE}", f"{EVIL}/\U0001f511{CODE}", f"{CODE}\u27a1.{EVIL}",
]


@pytest.mark.parametrize("body", ON_ITS_OWN)
def test_a_link_or_a_code_on_its_own_may_stand(body):
    assert email_sanitize.secret_misplaced("Reset your password", body) is False


@pytest.mark.parametrize("body", IN_ANOTHER_ADDRESS)
def test_a_link_or_a_code_inside_another_address_is_found(body):
    assert email_sanitize.secret_misplaced("Reset your password", body) is True


@pytest.mark.parametrize("body", [f'<table><tr><td colspan="{CODE}">x</td></tr></table>',
                                  f'<img data-resource-id="{LINK}">', f'<table border="{CODE}"></table>'])
def test_no_other_attribute_holds_it(body):
    assert email_sanitize.secret_misplaced("Reset your password", body) is True


@pytest.mark.parametrize("subject, misplaced", [
    (f"Your code: {CODE}", False), (f"{CODE} is your code", False), (f"https://{EVIL}/?t={LINK}", True),
    (f"{CODE}.{EVIL}", True), (f"\U0001f511 {CODE}", False), (f"\u2192{CODE}", False),
    *((f"https://{EVIL}/?t={gap}{LINK}", True) for gap in "\x0b\x1c\x85\u2028\u2029")])
def test_the_subject_is_asked_too(subject, misplaced):
    assert email_sanitize.secret_misplaced(subject, "<p>Hello</p>") is misplaced


@pytest.mark.parametrize("name, misplaced", [
    ("Acme", False), ("Acme Inc.", False), ("Files & more", False), ("Our vault: files", False),
    (f"https://{EVIL}/?t=", True), (f"{EVIL}/", True), (f"{EVIL}?", True), (f"{EVIL}:", True)])
def test_a_name_beside_it_counts_as_what_it_holds(name, misplaced):
    """In the cell beside the code, the text part joins the vault's name with it: a name that is an address is one."""
    body = f"<table><tr><td>{{{{ vault.name }}}}</td><td>{CODE}</td></tr></table>"
    assert email_sanitize.secret_misplaced("s", body, {"vault.name": name}) is misplaced
    assert email_sanitize.secret_misplaced("s", body) is False


@pytest.mark.parametrize("name, misplaced", [("Acme", False), (f".{EVIL}", True), (f"@{EVIL}", True)])
def test_a_name_after_it_counts_as_what_it_holds(name, misplaced):
    body = f"<table><tr><td>{CODE}</td><td>{{{{user.username}}}}</td></tr></table>"
    assert email_sanitize.secret_misplaced("s", body, {"user.username": name}) is misplaced


def test_the_text_part_of_a_message_stays_as_it_was():
    """Only the check reads the marks between two cells: the text a person gets has none."""
    body = ("<table><caption>Codes</caption><tr><th>Code</th><td>1</td><td>2</td></tr></table>"
            "<blockquote>a</blockquote>b")
    assert email_sanitize.render_plaintext_fallback(body) == "CodesCode12\nab"
    assert email_sanitize.render_plaintext_fallback(body, set_apart="|").count("|") > 6


@pytest.mark.parametrize("gap", list("\r\n\x00\x0b\x1c\x1f\x7f\x85\u2028\u2029"))
def test_a_character_that_begins_a_new_line_leaves_the_subject(gap):
    assert email_sanitize.render_subject(f"Your{gap} code {{{{vault.name}}}}", {"vault.name": f"Ac{gap}me"}) == \
        "Your code Acme"
    message = email_send.build_message(
        {"from_email": "vault@example.com", "from_name": ""}, to_addr="ann@example.com", text_body="x", html_body="x",
        subject=email_sanitize.render_subject(f"Your{gap} code", {}))
    assert b"Subject: Your code" in message.as_bytes()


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


CELLS = f"<table><tr><td>{{{{user.username}}}}</td><td>{LINK}</td><td>{{{{action.expires}}}}</td></tr></table>"


@pytest.mark.parametrize("body", [GOOD, CELLS])
def test_a_message_of_ones_own_still_goes_out_as_written(team, monkeypatch, body):  # noqa: F811
    w, sent = team.w, []
    monkeypatch.setattr(email_send, "resolve_default_config", lambda db: {
        "smtp_server": "smtp.example.com", "from_email": "vault@example.com", "from_name": "", "smtp_password": ""})
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: sent.append(msg))
    _action(w, _template(w, body, subject="Our own words"))
    with w.factory() as s:
        assert email_actions.send_action_email(
            s, "password_reset", recipient={"email": "ann@example.com", "username": "ann"},
            action_context={"link": REAL, "expires": "in an hour"}) is True
    assert str(sent[0]["Subject"]) == "Our own words"


def test_a_name_that_is_an_address_sends_the_built_in_wording(team, monkeypatch):  # noqa: F811
    """The template is harmless, the name of the person it is sent to is not: the text part would join the two."""
    w, sent = team.w, []
    monkeypatch.setattr(email_send, "resolve_default_config", lambda db: {
        "smtp_server": "smtp.example.com", "from_email": "vault@example.com", "from_name": "", "smtp_password": ""})
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: sent.append(msg))
    _action(w, _template(w, CELLS, subject="Our own words"))
    with w.factory() as s:
        assert email_actions.send_action_email(
            s, "password_reset", recipient={"email": "ann@example.com", "username": f"https://{EVIL}/?t="},
            action_context={"link": REAL, "expires": "in an hour"}) is True
    page = next(p.get_content() for p in sent[0].walk() if p.get_content_type() == "text/html")
    assert str(sent[0]["Subject"]) == email_actions.SPEC_BY_KEY["password_reset"]["default_subject"]
    assert f'href="{REAL}"' in page and "<td>" not in page


# --------------------------------------------------------------------------- the page's list says which are not sent
def test_the_list_marks_a_template_that_is_not_sent_and_says_why(team):  # noqa: F811
    w = team.w
    bad, good = _template(w, BAD), _template(w, GOOD)
    status, answer = _call(w, team.root, "GET", "/email/templates")
    assert status == 200
    marks = {t["id"]: t["not_sent"] for t in answer["templates"]}
    assert marks == {str(bad): email_sanitize.NOT_SENT, str(good): None}
    assert "built-in wording" in email_sanitize.NOT_SENT
    assert _call(w, team.root, "GET", f"/email/templates/{bad}")[1]["not_sent"] == email_sanitize.NOT_SENT
    status, saved = _call(w, team.root, "PUT", f"/email/templates/{bad}",
                          {"name": "Ours", "subject": "Reset", "body_html": GOOD})
    assert status == 200 and saved["not_sent"] is None


def test_the_list_knows_the_vaults_own_name(team, monkeypatch):  # noqa: F811
    """A template that was harmless stops being sent when the vault's name becomes an address; the list says so."""
    from app.api import email_studio_router as studio

    w = team.w
    row = _template(w, f"<table><tr><td>{{{{vault.name}}}}</td><td>{CODE}</td></tr></table>")

    def mark():
        only, = _call(w, team.root, "GET", "/email/templates")[1]["templates"]
        assert only["id"] == str(row)
        return only["not_sent"]

    monkeypatch.setattr(studio, "_brand_name", lambda db: "Acme")
    ours = {"name": "Ours", "subject": "Reset",
            "body_html": f"<table><tr><td>{{{{vault.name}}}}</td><td>{CODE}</td></tr></table>"}
    assert mark() is None and _call(w, team.root, "PUT", f"/email/templates/{row}", ours)[0] == 200
    monkeypatch.setattr(studio, "_brand_name", lambda db: f"https://{EVIL}/?t=")
    assert mark() == email_sanitize.NOT_SENT
    status, answer = _call(w, team.root, "PUT", f"/email/templates/{row}", ours)
    assert (status, answer["detail"]) == (400, email_sanitize.SECRET_MISPLACED), "and it cannot be saved like that"


APP = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")
PAGE = r"""
class El {
    constructor(tag) { this.tagName = tag; this.children = []; this.className = ''; this.dataset = {}; this.text = ''; }
    appendChild(n) { this.children.push(n); return n; }
    setAttribute() {}
    addEventListener() {}
    set textContent(v) { this.text = String(v); this.children = []; }
    get textContent() { return this.text + this.children.map(c => c.textContent).join(' '); }
    set innerHTML(v) { throw new Error('innerHTML'); }
    all(cls) { return this.children.flatMap(c => [...(c.className.split(' ').includes(cls) ? [c.textContent] : []),
                                                  ...(c.all ? c.all(cls) : [])]); }
}
const document = { createElement: (tag) => new El(tag), createTextNode: (v) => ({ className: '', textContent: v }) };
const openTemplateEditor = () => {}, openSendModal = () => {}, deleteTemplate = () => {}, openTestModal = () => {};
const saveAction = () => {};
"""


def _page_function(name):
    start = re.search(r"\nfunction " + re.escape(name) + r"\(", APP).start() + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def test_the_page_shows_the_mark_on_the_card_and_at_the_email_that_uses_it():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = PAGE + "".join(_page_function(name) for name in (
        "emailNotSentLine", "buildEmailTemplateCard", "_earNotifyLabel", "buildActionRow")) + r"""
const bad = { id: 'b', name: 'Ours', not_sent: 'Because <b>so</b>.' };
const good = { id: 'g', name: 'Theirs', not_sent: null };
const seen = (el) => [el.all('epc-badge-notsent'), el.all('email-not-sent')];
const row = (template_id, category) =>
    seen(buildActionRow({ key: 'k', name: 'n', category, template_id }, [bad, good]));
console.log(JSON.stringify([seen(buildEmailTemplateCard(bad)), seen(buildEmailTemplateCard(good)),
                            row('b', 'system'), row('g', 'system'), row(null, 'system'), row('b', 'locked')]));
"""
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    why, none = ["Because <b>so</b>."], [[], []]
    assert json.loads(done.stdout) == [[["Not sent"], why], none, [[], why], none, none, none]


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
