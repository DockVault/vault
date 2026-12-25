"""The sign-in screen's part of single sign-on (static/js/app.js with static/js/sso.js), and where its sentences point.

The provider buttons stand under a heading that names them. A link to one of the app's views, opened while signed
out, goes to the provider and comes back to that view. A link, a test or a confirmation that comes back to a page with
no session says that nothing was done. A sign-in that finds no linked account names both ways in, and the sentences
that send a person to Your account name a place the page has under that name.

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against stand-ins for the server
(the server's side has its own tests).
"""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "static" / "index.html"


class _ItemText(HTMLParser):
    """The text of the element with one id, and of every element inside it."""

    def __init__(self, element_id):
        super().__init__()
        self.element_id, self.depth, self.text = element_id, 0, []

    def handle_starttag(self, tag, attrs):
        if self.depth:
            self.depth += 1
        elif dict(attrs).get("id") == self.element_id:
            self.depth = 1

    def handle_endtag(self, tag):
        if self.depth:
            self.depth -= 1

    def handle_data(self, data):
        if self.depth:
            self.text.append(data)


def _text_of(element_id: str) -> str:
    parser = _ItemText(element_id)
    parser.feed(INDEX.read_text(encoding="utf-8"))
    return " ".join("".join(parser.text).split())


def test_the_profile_menu_names_the_dialog_it_opens_as_the_sentences_name_it():
    """Sentences of the sign-in and of the account send people "under Your account". The profile menu's item that
    opens that dialog is called the same, and the dialog's title and its single sign-on section say so too."""
    assert _text_of("settings-btn") == "Your account"
    html = INDEX.read_text(encoding="utf-8")
    dialog = html[html.index('<div id="user-settings-modal"'):]
    assert re.search(r"<h3>[^<]*<svg[^>]*><use[^>]*/></svg>\s*Your account</h3>", dialog[:600]), dialog[:600]
    assert '<h4 class="us-section-title">Single sign-on</h4>' in dialog


# --------------------------------------------------------------------------- the page's own functions, in Node

APP_JS = ROOT / "static" / "js" / "app.js"
SSO_JS = ROOT / "static" / "js" / "sso.js"
# The sign-in screen's single sign-on, as shipped; a name that is not in app.js is left out (and its test fails on
# what the page does, not on a missing name).
_SHIPPED = ("_el", "_showReasonNote", "_showLoginError", "_signInOriginElsewhere", "_addressFixable", "_noteSignInOrigin",
            "_ssoReturnTo", "_signInHold", "_signInHoldEnd", "_ssoSignInCameBack", "_ssoProviderLabel",
            "_initSsoSignIn", "_ssoStartHandOut", "_takeSsoFinishing", "_ssoReloadedNote", "_ssoOnSignInScreen",
            "_ssoSignInBackToASignedInPage", "_ssoResume", "_signInFetch", "_untilThePageGoes")
_STATE = ("_hashForSignIn", "_passwordStage", "_replacing", "_pageGoing")
_CONSTANTS = ("SSO_BACK_SIGNED_OUT", "SSO_BACK_NOT_CHECKED", "_SSO_BACK_OF_A_SESSION", "SSO_FINISHING_KEY",
              "SSO_BUTTONS_IN_VIEW")


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    if not found:
        return ""
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


def _state(js, name):
    found = re.search(rf"^let {re.escape(name)} = [^;]*;", js, re.M)
    assert found, name
    return found.group(0) + "\n"


def _constant(js, name):
    found = re.search(rf"^const {re.escape(name)} = .*?;\n", js, re.M | re.S)
    return found.group(0) if found else ""


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
window.addEventListener = () => {}; window.removeEventListener = () => {};
const form = document.createElement('form'); form.id = 'login-form'; document.body.appendChild(form);
const ssoBox = document.createElement('div'); ssoBox.id = 'sso-sign-in'; ssoBox.style.display = 'none'; form.appendChild(ssoBox);
const originNote = document.createElement('p'); originNote.id = 'login-origin-note'; form.appendChild(originNote);
const loginError = document.createElement('div'); loginError.id = 'login-error'; loginError.style.display = 'none';
document.body.appendChild(loginError);
const store = {};
global.sessionStorage = {
    getItem: (k) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
    removeItem: (k) => { delete store[k]; },
};
const left = [];
global.location = { hash: '', pathname: '/', search: '', origin: 'https://vault.example.org',
                    assign: (u) => { left.push(u); }, replace: (u) => { left.push(u); } };
global.history = { replaceState: () => { global.location.hash = ''; } };
var API_BASE = '/api';
var authToken = null;
var currentUser = null;
// What a sign-in waits for (_signInFetch): here no sign-out is on its way.
const SIGN_IN_WAIT_MS = 3000;
const _signOutCalls = new Set();
let _signInsSending = 0;
const sent = [];
let answers = {};                     // 'METHOD url' -> {status, json}: what the server answers
global.fetch = async (url, options) => {
    const method = (options || {}).method || 'GET';
    let body = null;
    try { body = JSON.parse((options || {}).body); } catch (_) { body = null; }
    sent.push({ method, url, body });
    const a = answers[method + ' ' + url] || { status: 404, json: { detail: 'Not arranged.' } };
    return { ok: a.status >= 200 && a.status < 300, status: a.status, headers: { get: () => null },
             json: async () => a.json };
};
global.apiRequest = async (path) => { throw new Error('Not arranged: ' + path); };
const toasts = [];
function showError(m) { toasts.push(['error', m]); }
function showSuccess(m) { toasts.push(['success', m]); }
function showToast(m, t) { toasts.push([t, m]); }
function openUserSettingsModal() { toasts.push(['opened', 'Your account']); }
function _noteProviderConfirmation() {}
let _passkeyAddConfirmed = false;
const passkey = [];
function _stopPasskeyOffer() { passkey.push('stop'); }
function _passkeyHoldsPage() { passkey.push('hold'); }
function _passkeyLetsGo() { passkey.push('go'); }
async function _passkeySignInAnswer(data, how) { passkey.push('answer:' + how); }
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const settle = async () => { for (let i = 0; i < 20; i += 1) await tick(); };
const note = () => ({ text: loginError.textContent, shown: loginError.style.display !== 'none' });
// A provider's redirect: the page loads with this fragment, and the module takes it out of the address.
const arrive = (hash) => { location.hash = hash; return window.Sso.takeReturn(); };
const out = (value) => console.log(JSON.stringify(value));
"""


def _node(scenario: str, reasons=None):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + f"const REASONS = {json.dumps(reasons or {})};\n"
              + "".join(_state(js, n) for n in _STATE) + "".join(_constant(js, n) for n in _CONSTANTS)
              + "".join(_function(js, n) for n in _SHIPPED)
              + SSO_JS.read_text(encoding="utf-8")
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def _server_reasons() -> dict:
    """What GET /auth/sso/reasons answers: the server's own sentences."""
    from app.services import sso_sign_in as sso
    return dict(sso.REASON_TEXTS)


def test_a_sign_in_with_no_account_linked_names_both_ways_in():
    """The provider's sign-in worked and no account here is linked to it: the default rule (only invited or linked
    people), or an account whose address the vault never confirmed. The person may well have an account here, and an
    invitation for an address in use is refused: the sentence names the link from Your account first, and an
    invitation for whoever has no account. One sentence for every such refusal, so it says nothing of whether an
    account exists."""
    reasons = _server_reasons()
    said = reasons["no_account"]
    assert "no account here is linked to it" in said
    assert "sign in to it the way you usually do" in said
    assert "link your organisation's sign-in under Your account (Single sign-on)" in said
    assert said.endswith("Otherwise ask an administrator to invite you.")
    assert "no account for you here" not in said
    got = _node(r"""
answers['GET /api/auth/sso/reasons'] = { status: 200, json: { reasons: REASONS } };
await _ssoOnSignInScreen(arrive('#sso-error=no_account'));
out(note());
""", reasons)
    assert got == {"text": said, "shown": True}


def test_a_sign_in_with_no_account_linked_names_the_accounts_your_account_cannot_link():
    """Your account refuses the link for an account with no password anybody can type (one a provider made at a first
    sign-in, or one that signs in only through providers), and for an administrator's or auditor's account when the
    provider's people hold no password; it says to ask an administrator. The sign-in page's sentence names that
    exception beside the link, so such a person is not sent to a page that only refuses them."""
    from app.api import sso_router
    said = _server_reasons()["no_account"]
    assert ("link your organisation's sign-in under Your account (Single sign-on); if your account has no password "
            "of its own, or the link is refused there, ask an administrator.") in said
    assert "no password of its own" in sso_router.NO_PASSWORD_TO_LINK_TEXT
    assert sso_router.NO_PASSWORD_TO_LINK_TEXT.endswith("Ask an administrator.")
    assert said.endswith("Otherwise ask an administrator to invite you.")


TWO = [{"id": "11111111-1111-4111-8111-111111111111", "label": "Company sign-in", "kind": "oidc", "icon": "microsoft",
        "order": 1},
       {"id": "22222222-2222-4222-8222-222222222222", "label": "Contractors", "kind": "oidc", "icon": "generic",
        "order": 2}]


def test_the_provider_buttons_stand_under_a_heading_that_names_the_group():
    """The buttons carry the administrator's name for each provider and no verb: a heading before them says what they
    do, and names the group they form for a screen reader (index.html's role and aria-labelledby). With no provider
    the box, and its heading, are not shown."""
    got = _node(r"""
_initSsoSignIn({ methods: { providers: PROVIDERS } });
const kids = ssoBox.children.map((c) => [c.localName, c.id, c.textContent, c.className]);
const heading = document.getElementById('sso-sign-in-heading');
const buttons = ssoBox.querySelectorAll('button').map((b) => b.textContent);
const shown = ssoBox.style.display !== 'none';
_initSsoSignIn({ methods: { providers: [] } });
out({ kids, heading: heading && heading.textContent, buttons, shown,
      after: { shown: ssoBox.style.display !== 'none', heading: document.getElementById('sso-sign-in-heading') === null,
               children: ssoBox.children.length } });
""".replace("PROVIDERS", json.dumps(TWO)))
    assert got["shown"] is True and got["heading"] == "Sign in with your organisation"
    assert got["kids"][0][:3] == ["p", "sso-sign-in-heading", "Sign in with your organisation"]
    assert "sso-sign-in-heading" in got["kids"][0][3].split()
    assert got["buttons"] == ["Company sign-in", "Contractors"]
    assert [k[0] for k in got["kids"]] == ["p", "button", "button"]          # the heading first, then the buttons
    assert got["after"] == {"shown": False, "heading": True, "children": 0}
    html = INDEX.read_text(encoding="utf-8")
    box = re.search(r'<div id="sso-sign-in"[^>]*>', html).group(0)
    assert 'role="group"' in box and 'aria-labelledby="sso-sign-in-heading"' in box, box
    # The divider beside the heading is drawn in the colour every skin gives its hairlines.
    css = (ROOT / "static" / "css" / "components.css").read_text(encoding="utf-8")
    rule = re.search(r"\.sso-sign-in-heading::before, \.sso-sign-in-heading::after \{([^}]*)\}", css)
    assert rule and "border-top: 1px solid var(--surface-3)" in rule.group(1), rule
    for skin in ("theme.css", "ui-v2.css"):
        assert "--surface-3:" in (ROOT / "static" / "css" / skin).read_text(encoding="utf-8"), skin


FIVE = TWO + [{"id": f"{n}{n}{n}{n}{n}{n}{n}{n}-{n}{n}{n}{n}-4{n}{n}{n}-8{n}{n}{n}-{n * 12}", "label": label,
               "kind": "oidc", "icon": "generic", "order": int(n)}
              for n, label in (("3", "Partners"), ("4", "Suppliers"), ("5", "Auditors"))]


@pytest.mark.parametrize("count, password, in_view, waiting", [
    (1, "visible", ["Company sign-in"], None),
    (2, "visible", ["Company sign-in", "Contractors"], None),
    (3, "visible", ["Company sign-in", "Contractors"], ["Partners"]),
    (5, "visible", ["Company sign-in", "Contractors"], ["Partners", "Suppliers", "Auditors"]),
    (5, "link", ["Company sign-in", "Contractors", "Partners", "Suppliers", "Auditors"], None),
])
def test_more_than_two_providers_wait_behind_more_ways_to_sign_in_unless_the_page_leads_with_them(
        count, password, in_view, waiting):
    """The sign-in page shows two provider buttons at once, in the administrator's order; any more wait behind "More
    ways to sign in", a button that shows and hides them in the box after it and says which it does (aria-expanded,
    aria-controls). A page that leads with the providers (the password form behind its link) shows them all."""
    got = _node(r"""
_initSsoSignIn({ methods: { password: PASSWORD, providers: PROVIDERS } });
const toggle = ssoBox.children.find((c) => c.classList.contains('sso-sign-in-more-toggle')) || null;
const rest = document.getElementById('sso-sign-in-more');
const state = () => ({ expanded: toggle.getAttribute('aria-expanded'), hidden: rest.hidden });
const result = {
    kids: ssoBox.children.map((c) => c.localName + (c.id ? '#' + c.id : '')),
    inView: ssoBox.children.filter((c) => c.classList.contains('sso-sign-in-btn')).map((b) => b.textContent),
    waiting: rest ? rest.children.map((b) => b.textContent) : null,
    toggle: toggle && { text: toggle.textContent, type: toggle.type, controls: toggle.getAttribute('aria-controls'),
                        provider: toggle.classList.contains('sso-sign-in-btn') },
};
if (toggle) {
    result.closed = state();
    toggle.click();
    result.opened = state();
    toggle.click();
    result.closedAgain = state();
}
out(result);
""".replace("PROVIDERS", json.dumps(FIVE[:count])).replace("PASSWORD", json.dumps(password)))
    assert got["inView"] == in_view, got
    assert got["waiting"] == waiting, got
    if waiting is None:
        assert got["toggle"] is None and got["kids"] == ["p#sso-sign-in-heading"] + ["button"] * len(in_view), got
        return
    assert got["kids"] == ["p#sso-sign-in-heading", "button", "button", "button", "div#sso-sign-in-more"], got
    assert got["toggle"] == {"text": "More ways to sign in", "type": "button", "controls": "sso-sign-in-more",
                             "provider": False}, got
    assert got["closed"] == {"expanded": "false", "hidden": True}, got
    assert got["opened"] == {"expanded": "true", "hidden": False}, got
    assert got["closedAgain"] == got["closed"], got


def test_a_provider_behind_more_ways_to_sign_in_starts_as_any_other():
    """A provider shown from behind "More ways to sign in" starts its own sign-in; while the page leaves, every button
    of the box waits (the other providers and the one that opened them), and a start that fails gives them back."""
    got = _node(r"""
_initSsoSignIn({ methods: { password: 'visible', providers: PROVIDERS } });
const third = PROVIDERS[2];
answers['POST /api/auth/sso/' + third.id + '/start'] = { status: 503, json: { detail: 'Partners is not answering.' } };
ssoBox.children.find((c) => c.classList.contains('sso-sign-in-more-toggle')).click();
const button = document.getElementById('sso-sign-in-more').children[0];
button.click();
const waiting = ssoBox.querySelectorAll('button').map((b) => !!b.disabled);
await settle();
out({ name: button.textContent, starts: sent.filter((s) => s.url.endsWith('/start')).map((s) => s.url), waiting,
      after: ssoBox.querySelectorAll('button').map((b) => !!b.disabled), note: note() });
""".replace("PROVIDERS", json.dumps(FIVE)))
    assert got["name"] == "Partners" and got["starts"] == [f"/api/auth/sso/{FIVE[2]['id']}/start"], got
    assert got["waiting"] == [True] * 6 and got["after"] == [False] * 6, got
    assert got["note"] == {"text": "Partners is not answering.", "shown": True}, got


def _start_body(loaded_with: str, *, set_after_drawing: bool = False, hand_out: bool = False) -> dict:
    """What the page sends to start a provider's sign-in when it was loaded at /<loaded_with> signed out."""
    return _node(r"""
const first = PROVIDERS[0].id;
answers['POST /api/auth/sso/' + first + '/start'] = { status: 200, json: { authorization_url: 'https://idp.example.org/a' } };
answers['GET /api/auth/policy'] = { status: 200, json: {} };
if (!AFTER) _hashForSignIn = LOADED;
if (HAND_OUT) {
    _ssoStartHandOut(first);
} else {
    _initSsoSignIn({ methods: { providers: PROVIDERS } });
    if (AFTER) _hashForSignIn = LOADED;          // the page's hash was kept after the buttons were drawn
    ssoBox.querySelectorAll('button')[0].click();
}
await settle();
const start = sent.find((s) => s.method === 'POST');
out({ body: start ? start.body : null, left });
""".replace("PROVIDERS", json.dumps(TWO)).replace("LOADED", json.dumps(loaded_with))
                 .replace("AFTER", "true" if set_after_drawing else "false")
                 .replace("HAND_OUT", "true" if hand_out else "false"))


@pytest.mark.parametrize("hand_out", [False, True], ids=["button", "hand-out link"])
def test_a_link_the_signed_out_page_was_opened_at_goes_to_the_provider_and_back(hand_out):
    """A link to one of the app's own views (Your account, from a notice or an email) opened while signed out: a
    sign-in through a provider leaves the page, so the start names the view (with its '#', the form the server keeps)
    and the provider's answer brings the page back to it. Read at the click: the page keeps the hash after the
    buttons are drawn, as often as not."""
    got = _start_body("#profile", hand_out=hand_out)
    assert got["body"]["return_to"] == "#profile" and set(got["body"]) == {"verifier_hash", "return_to"}, got
    assert got["left"] == ["https://idp.example.org/a"]
    if not hand_out:
        assert _start_body("#users", set_after_drawing=True)["body"]["return_to"] == "#users"


@pytest.mark.parametrize("loaded_with", ["", "#activity?q=x", "#vault/abc", "#sso=x", "#profile2"])
def test_anything_but_one_of_the_apps_own_views_is_not_sent(loaded_with):
    """The server keeps a view on its list and turns anything else into Vaults; the page sends nothing else (an
    Activity search is not on the list)."""
    got = _start_body(loaded_with)
    assert got["body"] is not None and set(got["body"]) == {"verifier_hash"}, got


def test_the_pages_list_of_views_is_the_servers():
    from app.core import sso_state
    js = APP_JS.read_text(encoding="utf-8")
    body = _function(js, "_ssoReturnTo")
    listed = re.search(r"const allowed = \[([^\]]*)\];", body)
    assert listed, body
    assert tuple(re.findall(r"'([^']*)'", listed.group(1))) == sso_state.RETURN_TO


BACK_SIGNED_OUT = ("Your session ended while you were at your organisation's sign-in, so nothing was linked, tested or "
                   "confirmed. Sign in and start again.")


@pytest.mark.parametrize("fragment", ["#sso-linked=abc", "#sso-test=abc", "#sso-stepup=abc"])
def test_a_link_test_or_confirmation_back_to_a_page_with_no_session_says_nothing_was_done(fragment):
    """The provider sends the browser back with a link, a test or a confirmation the signed-in session started. The
    page has no session any more (none stored, or the stored one was refused at the load): the code can be claimed
    only by the session that started it, so nothing was done, and the sign-in screen says so."""
    got = _node(r"""
answers['GET /api/auth/sso/reasons'] = { status: 200, json: { reasons: REASONS } };
// No session stored: the page shows the sign-in screen with what came back.
await _ssoOnSignInScreen(arrive(FRAGMENT));
const none = note();
loginError.textContent = ''; loginError.style.display = 'none';
// A session stored and refused at the load: the sign-out writes no reason, then what came back is looked at.
authToken = null; currentUser = null;
await _ssoResume(arrive(FRAGMENT));
const refused = note();
out({ none, refused, sent: sent.filter((s) => s.method === 'POST').length, toasts });
""".replace("FRAGMENT", json.dumps(fragment)), _server_reasons())
    assert got["none"] == {"text": BACK_SIGNED_OUT, "shown": True}, got
    assert got["refused"] == {"text": BACK_SIGNED_OUT, "shown": True}, got
    assert got["sent"] == 0 and got["toasts"] == []


NOT_CHECKED = ("The page could not check your session as it came back from your organisation's sign-in, so nothing "
               "was linked, tested or confirmed. Start again once you are signed in.")
BUSY = "The vault is busy with this right now. Try again in a moment."


@pytest.mark.parametrize("fragment", ["#sso-linked=abc", "#sso-test=abc", "#sso-stepup=abc"])
def test_a_link_test_or_confirmation_back_to_a_page_whose_session_check_went_unanswered_keeps_the_servers_sentence(
        fragment):
    """The session check at the load was answered busy, or not at all: this tab is signed out, but the session did
    not end. The sentence the sign-out showed (the server's, when it gave one) stays, and what came back is said after
    it, without saying the session ended. A session the check refused did end, and is told so."""
    got = _node(r"""
answers['GET /api/auth/sso/reasons'] = { status: 200, json: { reasons: REASONS } };
authToken = null; currentUser = null;
// Answered busy: the sign-out showed the server's sentence.
_showReasonNote(BUSY);
await _ssoResume(arrive(FRAGMENT), 'unanswered');
const busy = note();
// Not reached at all: the sign-out showed nothing.
loginError.textContent = ''; loginError.style.display = 'none';
await _ssoResume(arrive(FRAGMENT), 'unanswered');
const unreached = note();
loginError.textContent = ''; loginError.style.display = 'none';
await _ssoResume(arrive(FRAGMENT), 'refused');
out({ busy, unreached, refused: note(), sent: sent.filter((s) => s.method === 'POST').length, toasts });
""".replace("FRAGMENT", json.dumps(fragment)).replace("BUSY", json.dumps(BUSY)), _server_reasons())
    assert got["busy"] == {"text": BUSY + " " + NOT_CHECKED, "shown": True}, got
    assert got["unreached"] == {"text": NOT_CHECKED, "shown": True}, got
    assert got["refused"] == {"text": BACK_SIGNED_OUT, "shown": True}, got
    assert "session ended" not in got["busy"]["text"] and "session ended" not in got["unreached"]["text"]
    assert got["sent"] == 0 and got["toasts"] == []


def test_a_sign_in_or_a_refusal_back_to_a_page_with_no_session_is_not_told_its_session_ended():
    """A stored session refused at the load leaves the sign-in screen up: a sign-in's code or a refusal that came back
    is taken as the sign-in screen takes it (here a code with no proof in this tab, then a refusal), never as a link,
    a test or a confirmation the session lost."""
    got = _node(r"""
answers['GET /api/auth/sso/reasons'] = { status: 200, json: { reasons: REASONS } };
await _ssoResume(arrive('#sso=abc'));
const code = note();
await _ssoResume(arrive('#sso-error=no_account'));
const resumed = note();
await _ssoOnSignInScreen(arrive('#sso-error=busy'));
out({ code, resumed, refused: note(), posts: sent.filter((s) => s.method === 'POST').length });
""", _server_reasons())
    assert got["code"] == {"text": "That sign-in did not come back to the tab that started it. Start again.",
                           "shown": True}
    assert got["resumed"] == {"text": _server_reasons()["no_account"], "shown": True}
    assert got["refused"] == {"text": _server_reasons()["busy"], "shown": True}
    assert got["posts"] == 0
    assert BACK_SIGNED_OUT not in (got["code"]["text"], got["resumed"]["text"])


_START_HERE = r"""
answers['GET /api/auth/sso/reasons'] = { status: 200, json: { reasons: REASONS } };
answers['POST /api/auth/sso/p-1/start'] = { status: 200, json: { authorization_url: 'https://idp.example.org/a' } };
await window.Sso.startSignIn('p-1', INVITED ? { invitation: 'inv-token' } : {});
const kept = store.dv_sso_flow;
"""


def test_an_invitation_accepted_through_a_provider_where_the_stored_session_was_refused_is_finished():
    """The invitation page offers its providers whatever session the browser stores. The provider sends the browser
    back, and the load checks the stored session first: refused (it had run out), the sign-in screen is up, and the
    sign-in this tab started is finished there with this tab's proof, as on the sign-in screen, so the invited account
    is made. A refusal the provider's answer brought back is said in the server's words."""
    got = _node(_START_HERE.replace("INVITED", "true") + r"""
answers['POST /api/auth/finish'] = { status: 200, json: { session: 'new-token' } };
// The stored session was refused at the load: its sign-out leaves the sign-in screen up, and no session.
authToken = null; currentUser = null;
await _ssoResume(arrive('#sso=code-1'));
const finished = sent.filter((s) => s.method === 'POST' && s.url === '/api/auth/finish').map((s) => s.body);
await window.Sso.startSignIn('p-1', { invitation: 'inv-token' });
await _ssoResume(arrive('#sso-error=no_account'));
out({ finished, kept: JSON.parse(kept), raw: kept, passkey, refused: note(), toasts });
""", _server_reasons())
    # The flow names an invitation, never its token.
    assert got["kept"]["purpose"] == "sign_in" and got["kept"]["invitation"] is True
    assert "inv-token" not in got["raw"]
    assert got["finished"] == [{"code": "code-1", "verifier": got["kept"]["verifier"]}]
    assert "answer:provider" in got["passkey"]
    assert got["refused"] == {"text": _server_reasons()["no_account"], "shown": True}
    assert got["toasts"] == []


@pytest.mark.parametrize("invited", [True, False])
def test_a_sign_in_that_comes_back_to_a_page_already_signed_in_says_nothing_was_done(invited):
    """The stored session is good: the page opens it, and the code that came back is not claimed for the account
    signed in here (the invitation stays unaccepted, and no account is made). The person is told so, and how to do it
    again, never left to believe it went through."""
    got = _node(_START_HERE.replace("INVITED", json.dumps(invited)) + r"""
authToken = 'stored'; currentUser = { id: 'u-1', username: 'alice' };
await _ssoResume(arrive('#sso=code-1'));
out({ posts: sent.filter((s) => s.method === 'POST').map((s) => s.url), toasts, note: note() });
""", _server_reasons())
    assert got["posts"] == ["/api/auth/sso/p-1/start"]          # nothing was claimed
    told = ("Your organisation's sign-in came back to this page, which is already signed in as alice, so "
            + ("your invitation was not accepted and no account was made. To accept it, choose Logout in your "
               "profile menu (top-right), then open your invitation link again and accept it through your "
               "organisation's sign-in." if invited else
               "nothing was done with it. To sign in as someone else, choose Logout in your profile menu (top-right) "
               "first, then sign in again."))
    assert got["toasts"] == [["warning", told]]
    assert got["note"] == {"text": "", "shown": False}


def test_the_boot_hands_what_came_back_to_the_session_check_and_then_to_the_resume():
    """With a stored session the load checks it first, then hands what came back to _ssoResume, whichever way the
    check went, with why it fell to the sign-in screen: a refused session leaves the sign-in screen up, where a
    sign-in this tab started is finished. (Where nothing came back and the page was only just opened, a browser may ask
    the provider by itself in place of the resume: static/js/quiet-sign-in.js.)"""
    js = APP_JS.read_text(encoding="utf-8")
    then = js[js.index("enterAuthedSession().then((fell) => {"):]
    then = [line.strip() for line in then[:then.index("}).catch(")].splitlines()]
    assert then[-2:] == ["return _ssoResume(ssoBack, fell);", ""]
    assert [line for line in then if line.startswith(("if", "return"))] == [
        "if (fell === 'refused' && byItself && !authToken && QuietSignIn.may()) return QuietSignIn.go(returnTo);",
        "return _ssoResume(ssoBack, fell);"]


# --------------------------------------------------------------------------- a page opened at another address

THERE = "https://vault.example.test"


@pytest.mark.parametrize("here, told", [
    ({"origin": "http://localhost:8200", "hostname": "localhost", "protocol": "http:"}, True),
    ({"origin": "https://vault.example.test:8443", "hostname": "vault.example.test", "protocol": "https:"}, True),
    # No passkey and no provider's sign-in can work at an IP address or a name over plain http: that address is no
    # fix for the vault's, and nothing points there.
    ({"origin": "http://192.168.1.20:8200", "hostname": "192.168.1.20", "protocol": "http:"}, False),
    ({"origin": "https://[fd00::1]:8443", "hostname": "[fd00::1]", "protocol": "https:"}, False),
    ({"origin": "http://vault.lan", "hostname": "vault.lan", "protocol": "http:"}, False),
], ids=["localhost", "a name over https", "an IP address", "an IPv6 address", "a name over http"])
def test_a_page_opened_at_another_address_says_who_can_fix_the_vaults_address(here, told):
    """The vault's address (the first ALLOWED_HOSTS entry) may be the wrong one, as on a vault set up on another port
    with a bare host name: the page then sends people to an address where nothing answers. The note says what to
    tell the administrator, where the address the page was opened at could be the vault's."""
    got = _node(r"""
Object.assign(location, PAGE_AT);
_noteSignInOrigin({ methods: { passkeys: true, origin: VAULT_AT } }, ['a passkey']);
const elsewhere = { text: originNote.textContent, hidden: originNote.hidden,
                    link: originNote.querySelector('a') && originNote.querySelector('a').href };
_noteSignInOrigin({ methods: { passkeys: true, origin: location.origin } }, ['a passkey']);
out({ elsewhere, same: { text: originNote.textContent, hidden: originNote.hidden } });
""".replace("PAGE_AT", json.dumps(here)).replace("VAULT_AT", json.dumps(THERE)))
    said = f"Signing in with a passkey works at {THERE}. Open the vault there to use it."
    if told:
        said += (f" If nothing answers there, tell your administrator: the vault's address is set to {THERE}, and you "
                 f"opened it at {here['origin']}.")
    assert got["elsewhere"] == {"text": said, "hidden": False, "link": THERE + "/"}
    assert got["same"] == {"text": "", "hidden": True}


# --------------------------------------------------------------------------- the screen while a sign-in goes on

# The sign-in screen's hold (index.html #sign-in-hold) inside the screen, with the form, as the page has them.
_HOLD = r"""
const loginScreen = document.createElement('div'); loginScreen.id = 'login-screen';
document.body.appendChild(loginScreen);
const holdBox = document.createElement('div'); holdBox.id = 'sign-in-hold'; loginScreen.appendChild(holdBox);
const holdText = document.createElement('p'); holdText.id = 'sign-in-hold-text'; holdBox.appendChild(holdText);
loginScreen.appendChild(form);
const root = document.documentElement;
const held = () => ({ kind: root.getAttribute('data-sign-in-hold'), text: holdText.textContent });
// What the screen showed while the server had not answered yet: the hold, and the tab's note of a sign-in finishing.
const during = [];
const realFetch = global.fetch;
global.fetch = async (url, options) => {
    during.push(Object.assign({ url, finishing: store.dv_sso_finishing ? JSON.parse(store.dv_sso_finishing) : null },
                              held()));
    if (THROWS && url === '/api/auth/finish') throw new TypeError('Failed to fetch');
    return realFetch(url, options);
};
"""


def _held(scenario: str, *, throws: bool = False, reasons=None) -> dict:
    return _node(_HOLD.replace("THROWS", "true" if throws else "false") + scenario, reasons)


_STARTED = r"""
answers['POST /api/auth/sso/p-1/start'] = { status: 200, json: { authorization_url: 'https://idp.example.org/a' } };
await window.Sso.startSignIn('p-1', { label: 'Contoso' });
const flow = JSON.parse(store.dv_sso_flow);
during.length = 0;
"""


@pytest.mark.parametrize("answer", ["refused", "unreachable"])
def test_a_providers_answer_is_finished_under_the_hold_and_a_refusal_shows_the_form_with_why(answer):
    """The provider sent the browser back with a sign-in's code: the screen says the sign-in is going on, with the
    provider's name the flow kept (never sent to the server), until the server answers. Refused, or not reached, the
    screen is as it was, with what went wrong; the tab's note of a sign-in finishing is gone."""
    got = _held(_STARTED + r"""
answers['POST /api/auth/finish'] = { status: 400, json: { detail: 'That sign-in has expired. Start again.' } };
root.setAttribute('data-sign-in-hold', 'back');           // as auth-boot.js leaves it, before the first paint
await _ssoOnSignInScreen(arrive('#sso=code-1'));
const start = sent.find((s) => s.url === '/api/auth/sso/p-1/start');
out({ flow, startBody: start.body, during: during.filter((d) => d.url === '/api/auth/finish'), after: held(),
      note: note(), finishing: store.dv_sso_finishing || null, passkey });
""", throws=answer == "unreachable")
    assert got["flow"]["label"] == "Contoso" and set(got["startBody"]) == {"verifier_hash"}, got
    [during] = got["during"]
    assert during["kind"] == "back" and during["text"] == "Signing you in with Contoso…", during
    assert during["finishing"]["label"] == "Contoso" and isinstance(during["finishing"]["at"], (int, float)), during
    assert got["after"]["kind"] is None, got
    said = ("That sign-in has expired. Start again." if answer == "refused"
            else "This sign-in could not be finished. Start again.")
    assert got["note"] == {"text": said, "shown": True}, got
    assert got["finishing"] is None and got["passkey"][-1] == "go", got


@pytest.mark.parametrize("then, kept", [
    ("step", False),            # the password or the second factor: the page shows that step
    ("fell", False),            # signed in, but the session could not be opened: the screen as it was
    ("app", True),              # the app is shown (showScreen ends it with the screen)
    ("new page", True),         # a page that ended a session: a new page opens it, and this one goes as it is
])
def test_what_follows_a_providers_answer_ends_the_hold_or_keeps_it_while_the_page_goes(then, kept):
    got = _held(_STARTED + r"""
answers['POST /api/auth/finish'] = { status: 200, json: { session: 'new-token' } };
_passkeySignInAnswer = async () => {
    if (THEN === 'app') authToken = 'new-token';
    if (THEN === 'new page') { authToken = null; _replacing = true; }
};
root.setAttribute('data-sign-in-hold', 'back');
await _ssoOnSignInScreen(arrive('#sso=code-1'));
out({ after: held(), note: note(), finishing: store.dv_sso_finishing || null });
""".replace("THEN", json.dumps(then)))
    assert (got["after"]["kind"] == "back") is kept, got
    assert got["note"] == {"text": "", "shown": False} and got["finishing"] is None, got


@pytest.mark.parametrize("fragment", ["#sso-error=no_account", "#sso-linked=abc", "#sso=abc"])
def test_anything_but_a_sign_in_this_tab_started_shows_the_screen_with_its_note(fragment):
    """auth-boot.js holds the screen only for a sign-in's code with this tab's flow; whatever else came back is said
    on the screen as it is (here a refusal, a link of a session, and a code with no flow in this tab)."""
    got = _held(r"""
answers['GET /api/auth/sso/reasons'] = { status: 200, json: { reasons: REASONS } };
root.setAttribute('data-sign-in-hold', 'back');
await _ssoOnSignInScreen(arrive(FRAGMENT));
out({ after: held(), note: note(), posts: sent.filter((s) => s.method === 'POST').length });
""".replace("FRAGMENT", json.dumps(fragment)), reasons=_server_reasons())
    assert got["after"]["kind"] is None and got["note"]["shown"] is True and got["posts"] == 0, got


@pytest.mark.parametrize("answer", ["leaves", "refused"])
def test_a_hand_out_link_says_where_it_is_taking_the_person_until_the_page_goes(answer):
    """A hand-out link (/?sso=<provider>): the screen says it is taking the person to the provider, named as the
    policy lists it once it is read, and the flow keeps that name for the way back. The page then goes with the
    screen as it is; a start the server refuses shows the form again, with why."""
    got = _held(r"""
const first = PROVIDERS[0].id;
answers['GET /api/auth/policy'] = { status: 200, json: { methods: { providers: PROVIDERS } } };
answers['POST /api/auth/sso/' + first + '/start'] = REFUSED
    ? { status: 409, json: { detail: 'Signing in through Company sign-in is turned off.' } }
    : { status: 200, json: { authorization_url: 'https://idp.example.org/a' } };
_ssoStartHandOut(first);
const first_seen = held();
await settle();
const start = sent.find((s) => s.method === 'POST');
out({ first_seen, during: during.filter((d) => d.url.endsWith('/start')), body: start.body, after: held(), left,
      note: note(), label: store.dv_sso_flow ? JSON.parse(store.dv_sso_flow).label : null });
""".replace("PROVIDERS", json.dumps(TWO)).replace("REFUSED", "true" if answer == "refused" else "false"))
    assert got["first_seen"] == {"kind": "out", "text": "Taking you to your organisation's sign-in…"}, got
    [during] = got["during"]
    assert during["kind"] == "out" and during["text"] == "Taking you to Company sign-in…", during
    assert "label" not in got["body"], got                      # the name stays in the tab
    if answer == "leaves":
        assert got["left"] == ["https://idp.example.org/a"] and got["after"]["kind"] == "out", got
        assert got["label"] == "Company sign-in" and got["note"]["shown"] is False, got
    else:
        assert got["left"] == [] and got["after"]["kind"] is None, got
        assert got["note"] == {"text": "Signing in through Company sign-in is turned off.", "shown": True}, got


@pytest.mark.parametrize("answer", ["leaves", "refused"])
def test_a_providers_button_says_where_it_is_taking_the_person_and_a_refusal_gives_the_button_back(answer):
    """A press on a provider's button: the form goes out of sight with the button, so the screen says where the page
    is going and the keyboard's place moves to that sentence. The page then goes as it is; a start that fails shows
    the form again with why, the buttons usable and the keyboard's place back on the button pressed."""
    got = _held(r"""
const first = PROVIDERS[0].id;
answers['POST /api/auth/sso/' + first + '/start'] = REFUSED
    ? { status: 503, json: { detail: 'Company sign-in is not answering. Try again in a moment.' } }
    : { status: 200, json: { authorization_url: 'https://idp.example.org/a' } };
_initSsoSignIn({ methods: { providers: PROVIDERS } });
const button = ssoBox.querySelectorAll('button')[0];
button.focus();
button.click();
const focusAtPress = document.activeElement === holdBox;
await settle();
out({ during: during.filter((d) => d.url.endsWith('/start')), focusAtPress, after: held(), left, note: note(),
      focusAfter: document.activeElement === button ? 'button' : document.activeElement === holdBox ? 'hold' : 'other',
      disabled: ssoBox.querySelectorAll('button').map((b) => !!b.disabled),
      label: store.dv_sso_flow ? JSON.parse(store.dv_sso_flow).label : null });
""".replace("PROVIDERS", json.dumps(TWO)).replace("REFUSED", "true" if answer == "refused" else "false"))
    [during] = got["during"]
    assert during["kind"] == "out" and during["text"] == "Taking you to Company sign-in…", during
    assert got["focusAtPress"] is True, got
    if answer == "leaves":
        assert got["left"] == ["https://idp.example.org/a"] and got["after"]["kind"] == "out", got
        assert got["label"] == "Company sign-in" and got["focusAfter"] == "hold", got
    else:
        assert got["after"]["kind"] is None and got["focusAfter"] == "button", got
        assert got["disabled"] == [False, False], got
        assert got["note"] == {"text": "Company sign-in is not answering. Try again in a moment.", "shown": True}


def test_a_page_reloaded_while_a_providers_answer_was_finishing_says_why_it_shows_the_form():
    """The note a sign-in finishing leaves in the tab is read once as a page loads, and only a recent one counts; the
    sentence names the provider when the flow knew it."""
    got = _node(r"""
store.dv_sso_finishing = JSON.stringify({ at: Date.now() - 5000, label: 'Contoso' });
const recent = _takeSsoFinishing();
const again = _takeSsoFinishing();
store.dv_sso_finishing = JSON.stringify({ at: Date.now() - 11 * 60 * 1000, label: 'Contoso' });
const old = _takeSsoFinishing();
store.dv_sso_finishing = 'not json';
const broken = _takeSsoFinishing();
out({ recent, again, old, broken, left: store.dv_sso_finishing || null,
      named: _ssoReloadedNote(recent), unnamed: _ssoReloadedNote({ label: '' }) });
""")
    assert got["recent"] == {"label": "Contoso"} and got["again"] is None, got
    assert got["old"] is None and got["broken"] is None and got["left"] is None, got
    assert got["named"] == "The page was reloaded before your sign-in with Contoso finished. Start again."
    assert got["unnamed"] == ("The page was reloaded before your sign-in through your organisation finished. "
                              "Start again.")
    js = APP_JS.read_text(encoding="utf-8")
    # Said on the sign-in screen of a reload only, with nothing else from a provider to act on.
    assert ("if (ssoCutOff && navType === 'reload' && !ssoBack && !handOut) "
            "_showReasonNote(_ssoReloadedNote(ssoCutOff));") in js


def test_a_providers_answer_stopped_by_the_page_going_leaves_the_hold_and_the_note_for_the_next_page():
    """A reload (or any leaving) stops the request that finishes the sign-in, and its failure reaches the page as it
    goes: the screen it no longer shows is left as it was (the form would flash), and the tab's note stays for the
    page that follows, which says what happened."""
    got = _held(_STARTED + r"""
_pageGoing = true;                                         // pagehide: the page is going
root.setAttribute('data-sign-in-hold', 'back');
await _ssoOnSignInScreen(arrive('#sso=code-1'));
out({ after: held(), note: note(), finishing: store.dv_sso_finishing ? JSON.parse(store.dv_sso_finishing) : null });
""", throws=True)
    assert got["after"]["kind"] == "back" and got["note"] == {"text": "", "shown": False}, got
    assert got["finishing"]["label"] == "Contoso", got


@pytest.mark.parametrize("goes", [True, False], ids=["it goes", "it stays"])
def test_a_request_stopped_before_the_page_says_it_goes_waits_to_see_whether_it_does(goes):
    """Firefox stops the request first and says a moment later that the page goes: the note stays for the next page
    all the same. A page that stays (Stop was pressed) says that the sign-in was not finished, and keeps no note.
    Mutations, each caught: the wait taken out; the going no longer looked for after it."""
    got = _held(_STARTED + r"""
const wait = global.setTimeout;
global.setTimeout = (run, ms) => wait(run, ms / 50);       // the five seconds, in a tenth of one
const listeners = [];
window.addEventListener = (kind, run) => { listeners.push([kind, run]); };
window.removeEventListener = (kind, run) => { listeners.splice(listeners.findIndex((l) => l[1] === run), 1); };
const refuse = global.fetch;
global.fetch = (...a) => { listeners.forEach(([kind, run]) => { if (kind === 'beforeunload') run(); });
    if (GOES) wait(() => { _pageGoing = true; }, 30); return refuse(...a); };
root.setAttribute('data-sign-in-hold', 'back');
await _ssoOnSignInScreen(arrive('#sso=code-1'));
out({ after: held(), note: note(), finishing: !!store.dv_sso_finishing, listeners: listeners.length });
""".replace("GOES", json.dumps(goes)), throws=True)
    assert got["listeners"] == 0, got
    if goes:
        assert got["after"]["kind"] == "back" and got["finishing"] is True, got
        assert got["note"] == {"text": "", "shown": False}, got
    else:
        assert got["after"]["kind"] is None and got["finishing"] is False, got
        assert got["note"] == {"text": "This sign-in could not be finished. Start again.", "shown": True}, got
