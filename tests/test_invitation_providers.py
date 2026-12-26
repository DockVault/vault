"""An invitation may be accepted through the organisation's sign-in: the invitation page offers the providers the
server lists for it (GET /invites/{token} ``providers``), offline on a real database.

They are the sign-in page's buttons (a provider that is on and shown there, while the vault has an address a provider
can send the browser back to), and none for an administrator's invitation, which the start refuses before anyone is
sent to a provider (app/api/sso_router.py _invitation_for_start) because it is accepted with the form. The start and
the page read the same rule (app/services/sso_sign_in.py invitation_takes_a_provider). The page itself is driven in
Node: its buttons start the sign-in with the invitation's token, and a start the server refuses is said in the
server's words, as the sign-in page says it.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import invitations  # noqa: E402
from app.core.models import AccountInvitation, RoleEnum, SsoProvider, SystemSetting, User  # noqa: E402

pytestmark = pytest.mark.unit

PEPPER = "p" * 48
BASE = "https://vault.example.test"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def db(monkeypatch):
    from app.core import public_url
    from app.core import rate_limiter
    monkeypatch.setattr(api, "_invite_pepper", lambda: PEPPER)
    monkeypatch.setattr(api, "_account_policy", lambda db: {"invite_enabled": True, "email_requirement": "optional"})
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(public_url, "public_base_url", lambda: BASE)
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'invitation-providers.db'}")
        for model in (User, AccountInvitation, SystemSetting, SsoProvider):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def _admin(db):
    u = User(username="root", email=None, password_hash="x", role=RoleEnum.ADMIN, is_active=True, is_locked=False)
    db.add(u)
    db.commit()
    return u


def _invite(db, by, role):
    token, prefix = invitations.mint_invite()
    db.add(AccountInvitation(username=f"new-{role}", email=None, role=role, token_prefix=prefix,
                             token_hash=invitations.hash_invite_token(token, PEPPER),
                             expires_at=datetime.utcnow() + timedelta(days=1), created_by=by.id))
    db.commit()
    return token


def _provider(db, name, *, state="enabled", shown=True, order=0, label=None):
    row = SsoProvider(id=uuid.uuid4(), kind="oidc", state=state, name=name, label=label, icon="microsoft",
                      sort_order=order, show_on_sign_in=shown, issuer="https://login.example.test", client_id="client",
                      client_secret_enc="enc", token_auth="client_secret_basic", scopes="openid")
    db.add(row)
    db.commit()
    return row


def _info(db, token):
    return run_coroutine(api.get_invite(token=token, request=SimpleNamespace(headers={}, client=None), db=db))


def test_a_users_invitation_lists_the_sign_in_pages_providers_and_an_administrators_none(db):
    root = _admin(db)
    second = _provider(db, "fabrikam", order=2, label="Fabrikam")
    first = _provider(db, "contoso", order=1, label="Sign in with Contoso")
    _provider(db, "off", state="disabled")
    _provider(db, "draft", state="draft")
    _provider(db, "hidden", shown=False)                 # handed out by its link only
    user_info = _info(db, _invite(db, root, "user"))
    assert [p["id"] for p in user_info["providers"]] == [str(first.id), str(second.id)]
    assert user_info["providers"][0] == {"id": str(first.id), "label": "Sign in with Contoso", "kind": "oidc",
                                         "icon": "microsoft", "order": 1}
    assert user_info["providers"] == api._sign_in_providers(db)        # the sign-in page's own list
    assert user_info["origin"] == BASE
    assert _info(db, _invite(db, root, "external"))["providers"] == user_info["providers"]
    # An administrator types the account's password at every sign-in: that invitation is accepted with the form.
    admin_info = _info(db, _invite(db, root, "admin"))
    assert admin_info["providers"] == [] and admin_info["username"] == "new-admin"


def test_without_an_address_a_provider_can_send_the_browser_back_to_there_is_no_provider_to_offer(db, monkeypatch):
    from app.core import public_url
    root = _admin(db)
    _provider(db, "contoso")
    monkeypatch.setattr(public_url, "public_base_url", lambda: "")
    info = _info(db, _invite(db, root, "user"))
    assert info["providers"] == [] and info["origin"] is None


def test_the_start_and_the_page_hold_an_invitation_to_one_rule():
    from app.api import sso_router
    from app.services import sso_sign_in as sso
    assert sso.invitation_takes_a_provider(SimpleNamespace(role="user")) is True
    assert sso.invitation_takes_a_provider(SimpleNamespace(role="external")) is True
    assert sso.invitation_takes_a_provider(SimpleNamespace(role="admin")) is False
    import inspect
    assert "invitation_takes_a_provider(inv)" in inspect.getsource(sso_router._invitation_for_start)
    assert "invitation_takes_a_provider(inv)" in inspect.getsource(api.get_invite)


# --------------------------------------------------------------------------- the page

APP_JS = ROOT / "static" / "js" / "app.js"
_SHIPPED = ("_el", "_inviteCard", "_signInOriginElsewhere", "_addressLink", "_refusalWords", "_chosenUsername",
            "_inviteChoiceClosed", "_inviteProviders", "_renderInviteForm")
_SHIPPED_CONSTANTS = ("_INVITE_CHOICE_CLOSED",)


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    assert found, name
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


def _constant(js, name):
    found = re.search(rf"\nconst {re.escape(name)} = ", js)
    assert found, name
    start = found.start() + 1
    return js[start:js.index(";\n", start) + 2]


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const card = document.createElement('div'); card.id = 'invite-card-body'; document.body.appendChild(card);
global.location = { origin: 'https://vault.example.test' };
var API_BASE = 'https://vault.example.test';
const started = [];
let refuse = null;
window.Sso = { startSignIn: async (id, options) => { started.push([id, options]); if (refuse) throw new Error(refuse); } };
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const byId = (id) => document.getElementById(id);
const out = (value) => console.log(JSON.stringify(value));
const INFO = { username: 'new-user', email: null, email_required: false, password_policy: {},
               expires_at: '2026-12-01T00:00:00', origin: 'https://vault.example.test',
               providers: [{ id: 'p-1', label: 'Sign in with Contoso', kind: 'oidc', icon: 'microsoft', order: 1 },
                           { id: 'p-2', label: 'Fabrikam', kind: 'oidc', icon: 'generic', order: 2 }] };
"""


def _node(scenario):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_constant(js, n) for n in _SHIPPED_CONSTANTS)
              + "".join(_function(js, n) for n in _SHIPPED) + "(async () => {\n" + scenario
              + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_invitation_page_offers_the_listed_providers_and_starts_one_with_the_invitation():
    got = _node(r"""
_renderInviteForm('the-invite-token', INFO);
const box = byId('invite-sso');
const buttons = box.querySelectorAll('button');
const seen = { sub: card.children[1].textContent, say: box.children[0].textContent,
               buttons: buttons.map((b) => [b.textContent, b.dataset.provider, b.dataset.icon, b.type]),
               password: card.querySelectorAll('input').length };
buttons[0].click();
await tick();
out({ seen, started, disabled: buttons.map((b) => b.disabled) });
""")
    seen = got["seen"]
    assert seen["sub"] == ("You are claiming the username new-user. Set a password to finish, or accept it through "
                           "your organisation's sign-in below.")
    assert seen["say"] == ("Or accept it through your organisation's sign-in: you sign in there, and your account "
                           "is made when you come back.")
    assert seen["buttons"] == [["Sign in with Contoso", "p-1", "microsoft", "button"],
                               ["Fabrikam", "p-2", "generic", "button"]]
    assert seen["password"] == 1                          # the form is still there
    assert got["started"] == [["p-1", {"invitation": "the-invite-token"}]]
    assert got["disabled"] == [True, True]                # leaving: no second start


def test_a_start_the_server_refuses_is_said_in_its_words_and_the_buttons_come_back():
    got = _node(r"""
refuse = "An administrator's invitation is accepted with a password: an administrator types it at every sign-in.";
_renderInviteForm('the-invite-token', INFO);
const box = byId('invite-sso');
box.querySelectorAll('button')[1].click();
await tick(); await tick();
const said = byId('invite-sso-error');
out({ said: said.textContent, shown: said.style.display, role: said.getAttribute('role'),
      disabled: box.querySelectorAll('button').map((b) => b.disabled), started });
""")
    assert got["said"].startswith("An administrator's invitation is accepted with a password")
    assert got["shown"] == "block" and got["role"] == "alert" and got["disabled"] == [False, False]
    assert got["started"] == [["p-2", {"invitation": "the-invite-token"}]]


def test_an_invitation_with_no_provider_to_offer_shows_the_form_alone():
    got = _node(r"""
_renderInviteForm('the-invite-token', Object.assign({}, INFO, { providers: [] }));
const none = { box: byId('invite-sso') === null, sub: card.children[1].textContent };
card.replaceChildren();
_renderInviteForm('the-invite-token', Object.assign({}, INFO, { providers: undefined }));
out({ none, older: byId('invite-sso') === null, started });
""")
    assert got["none"] == {"box": True, "sub": "You are claiming the username new-user. Set a password to finish."}
    assert got["older"] is True and got["started"] == []


def test_a_provider_pressed_at_another_address_names_the_vaults_and_keeps_the_invitation():
    """The buttons stand there as ever and nothing is said beforehand. A press starts nothing: it says at which address
    the provider works, and the link opens this same invitation there, or the person would come to a sign-in page
    without it. The words show the address alone, and the invitation's token goes into no link before the press.
    Mutations: the link without the invitation, the token as it is (unescaped), the press starts one: caught."""
    got = _node(r"""
_renderInviteForm('the/invite token', Object.assign({}, INFO, { origin: 'https://vault.example.org',
                                                               username_choosable: true }));
const box = byId('invite-sso'), said = byId('invite-sso-error'), buttons = box.querySelectorAll('button');
const before = { buttons: buttons.map((b) => b.textContent), shown: said.style.display,
                 links: card.querySelectorAll('a').length,
                 named: card.textContent.includes('vault.example.org'), sub: card.children[1].textContent };
buttons[1].click(); buttons[1].click(); await tick();
const link = box.querySelectorAll('a');
out({ before, said: said.textContent, shown: said.style.display, link: link.map((a) => [a.textContent, a.href]),
      disabled: buttons.map((b) => b.disabled), started });
""")
    assert got["before"] == {
        "buttons": ["Sign in with Contoso", "Fabrikam"], "shown": "none", "links": 0, "named": False,
        "sub": ("Choose your username and set a password to finish, or accept it through your organisation's "
                "sign-in below.")}
    assert got["said"] == "Fabrikam works at https://vault.example.org. Open your invitation there."
    assert got["shown"] == "block" and got["disabled"] == [False, False] and got["started"] == []
    assert got["link"] == [["https://vault.example.org", "https://vault.example.org/?invite=the%2Finvite%20token"]]


# --------------------------------------------------------------------------- a username the person chooses

def test_an_invitation_that_names_no_username_asks_for_one_and_sends_it_as_typed():
    got = _node(r"""
const sent = [];
global.fetch = async (url, init) => {
    sent.push([url, JSON.parse(init.body)]);
    return { ok: true, json: async () => ({}) };
};
const accepted = [];
global._inviteAccepted = (name) => accepted.push(name);
_renderInviteForm('the-invite-token', Object.assign({}, INFO, { username: 'user-0a1b2c3d', username_choosable: true }));
const field = byId('invite-accept-username');
const label = card.querySelector('label[for="invite-accept-username"]');
const help = byId(field.getAttribute('aria-describedby'));
const seen = { sub: card.children[1].textContent, label: label && label.textContent, help: help && help.textContent,
               focused: document.activeElement === field, required: field.required,
               inputs: card.querySelectorAll('input').length };
field.value = ' Ada Lovelace ';
card.querySelectorAll('input')[1].value = 'a long enough password';
card.querySelector('form').dispatch('submit');
await tick(); await tick();
const afterSubmit = { sent: sent.slice(), accepted: accepted.slice() };
card.querySelectorAll('#invite-sso button')[0].click();
await tick();
out({ seen, afterSubmit, started });
""")
    seen = got["seen"]
    assert seen["sub"] == ("Choose your username and set a password to finish, or accept it through your "
                           "organisation's sign-in below.")
    assert seen["label"] == "Username" and seen["required"] is True and seen["focused"] is True
    assert seen["help"] == ("This is how people find you: someone who adds you as a contact types it exactly as you "
                            "spell it. 3 to 50 characters, no @.")
    assert seen["inputs"] == 2, "the username and the password"
    assert got["afterSubmit"]["sent"] == [["https://vault.example.test/invites/the-invite-token/accept",
                                           {"password": "a long enough password", "username": "Ada Lovelace"}]]
    assert got["afterSubmit"]["accepted"] == ["Ada Lovelace"]
    assert got["started"] == [["p-1", {"invitation": "the-invite-token", "username": "Ada Lovelace"}]], \
        "through a provider too, the spaces around it taken off as sign-up takes them off"


def test_an_invitation_that_names_its_username_asks_for_none_and_sends_none():
    got = _node(r"""
const sent = [];
global.fetch = async (url, init) => { sent.push(JSON.parse(init.body)); return { ok: true, json: async () => ({}) }; };
global._inviteAccepted = () => {};
_renderInviteForm('the-invite-token', Object.assign({}, INFO, { username_choosable: false }));
card.querySelectorAll('input')[0].value = 'a long enough password';
card.querySelector('form').dispatch('submit');
await tick(); await tick();
out({ field: !!byId('invite-accept-username'), sent });
""")
    assert got == {"field": False, "sent": [{"password": "a long enough password"}]}


def test_the_provider_start_carries_a_chosen_username_only_with_an_invitation():
    sso = (ROOT / "static" / "js" / "sso.js").read_text(encoding="utf-8")
    assert "if (opts.invitation && opts.username) body.username = opts.username;" in sso


def test_a_provider_is_not_started_before_a_username_is_chosen_and_a_refusal_is_said_in_words():
    got = _node(r"""
global._inviteAccepted = () => {};
global.fetch = async () => ({ ok: false, json: async () => ({ detail: [
    { type: 'value_error', msg: "Value error, username may not contain '@'" }] }) });
_renderInviteForm('the-invite-token', Object.assign({}, INFO, { username: 'user-0a1b2c3d', username_choosable: true }));
const field = byId('invite-accept-username');
field.value = '  ';
card.querySelectorAll('#invite-sso button')[0].click();
await tick();
const early = { started: started.slice(), text: byId('invite-sso').textContent,
                focused: document.activeElement === field };
field.value = 'a@b';
card.querySelectorAll('input')[1].value = 'a long enough password';
card.querySelector('form').dispatch('submit');
await tick(); await tick();
const box = card.querySelector('.alert-error');
out({ early, refused: box.textContent, role: box.getAttribute('role') });
""")
    assert got["early"]["started"] == [], "no start with no username chosen"
    assert "Choose your username first: at least 3 characters." in got["early"]["text"]
    assert got["early"]["focused"] is True
    assert got["refused"] == "username may not contain '@'", "the form's problem said in words, never [object Object]"
    assert got["role"] == "alert"


CLOSED = "This invitation's username can no longer be chosen: accept it with the username it shows."
TAKEN = "That username is already taken."


def test_a_choice_closed_shows_the_form_again_with_the_username_the_invitation_keeps():
    """Too many names chosen were counted, so the server refuses any (with the password or at a provider's start). The
    page asks the invitation again after a refusal: it now offers no choice, so the form is shown anew with the
    username it keeps and the server's words for a closed choice, even when the refusal that closed it said only that
    its name was taken; the password and a provider's start then send no username. While the invitation still offers
    a choice, a refusal is said in place, the form kept. Mutation: the refusal's own words shown once closed: the drawn
    name reads as taken, caught."""
    assert CLOSED == api.CHOSEN_USERNAME_WORDS["username_choice_closed"]
    assert TAKEN == api.CHOSEN_USERNAME_WORDS["username_taken"]
    got = _node(r"""
const TAKEN = "That username is already taken.";
const sent = [];
let choosable = true;
global.fetch = async (url, init) => {
    sent.push([url, init && init.body ? JSON.parse(init.body) : null]);
    if (url.endsWith('/accept')) return { ok: false, json: async () => ({ detail: TAKEN }) };
    return { ok: true, json: async () => Object.assign({}, INFO, { username: 'user-0a1b2c3d',
                                                                    username_choosable: choosable }) };
};
global._inviteAccepted = () => {};
const DRAWN = Object.assign({}, INFO, { username: 'user-0a1b2c3d', username_choosable: true });
// Still open: said in place.
_renderInviteForm('the-invite-token', DRAWN);
byId('invite-accept-username').value = 'taken-name';
card.querySelectorAll('input')[1].value = 'a long enough password';
card.querySelector('form').dispatch('submit');
await tick();
const open = { field: !!byId('invite-accept-username'), said: card.querySelector('.alert-error').textContent,
               asked: Array.from(sent, (s) => s[0]) };
// Closed, at the password's acceptance.
sent.length = 0;
choosable = false;
card.querySelector('form').dispatch('submit');
await tick();
const box = card.querySelector('.alert-error');
const closed = { field: !!byId('invite-accept-username'), sub: card.children[1].textContent, said: box.textContent,
                 shown: box.style.display, asked: Array.from(sent, (s) => s[0]) };
card.querySelectorAll('input')[0].value = 'a long enough password';
sent.length = 0;
card.querySelector('form').dispatch('submit');
await tick();
closed.then = sent[0][1];
// Closed, at a provider's start, by a name refused there as taken.
refuse = TAKEN;
_renderInviteForm('the-invite-token', DRAWN);
byId('invite-accept-username').value = 'another-taken';
card.querySelectorAll('#invite-sso button')[0].click();
await tick();
const atStart = { field: !!byId('invite-accept-username'), said: card.querySelector('.alert-error').textContent,
                  ssoSaid: byId('invite-sso-error').style.display };
refuse = null;
card.querySelectorAll('#invite-sso button')[0].click();
await tick();
out({ open, closed, atStart, started });
""")
    base = "https://vault.example.test/invites/the-invite-token"
    assert got["open"] == {"field": True, "said": TAKEN, "asked": [base + "/accept", base]}
    closed = got["closed"]
    assert closed["field"] is False and closed["said"] == CLOSED and closed["shown"] == "block"
    assert closed["sub"].startswith("You are claiming the username user-0a1b2c3d.")
    assert closed["asked"] == [base + "/accept", base]
    assert closed["then"] == {"password": "a long enough password"}, "no username sent once the choice closed"
    assert got["atStart"] == {"field": False, "said": CLOSED, "ssoSaid": "none"}
    assert got["started"] == [["p-1", {"invitation": "the-invite-token", "username": "another-taken"}],
                              ["p-1", {"invitation": "the-invite-token"}]]
