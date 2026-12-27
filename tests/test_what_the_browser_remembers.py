"""What a browser may remember of what stands in a field of the page.

A browser writes the text of a field to its disk with the tab, and it stays there after a sign-out. Chromium puts such
texts back by the order of the fields, so half a private note can come back as the message of a public link. So
everything a person writes for others or for themselves, and everything secret that a field shows, says
``autocomplete="off"``, a text area through its form too (static/js/auth-boot.js, notKept). No other word keeps a
browser from it, and neither does "read only". A field of type password is not written, whatever it says: so one that
is ever turned into a text field says "off" while it is one.

Every text field is decided here, in the pages, in what the scripts make and in the HTML they write: one that does not
say "off" stands on a list, with the reason why the browser may remember it. A new field fails until somebody decides.
What a tab keeps of its own: test_what_a_tab_keeps.py. In a real browser: test_ui_what_the_browser_remembers.py.
"""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"
AUTH_BOOT = STATIC / "js" / "auth-boot.js"
TAB_STORE = STATIC / "js" / "tab-store.js"

SETTING = "a setting of the vault, which the page fills in from the server"
OWN = "what a person says of themselves, of the kind browsers fill in for them"
SIGN_IN = "the sign-in's own, for the browser and the password manager to fill in"
HIDDEN = "a password, never shown: a browser writes none, and a password manager goes by the word"

# The fields of static/index.html that do not say "off", and why the browser may remember them.
PAGE_MAY = {
    **{name: SIGN_IN for name in ("username", "forgot-identifier", "signup-username", "signup-email")},
    **{name: OWN for name in ("us-full-name", "us-phone", "us-new-email")},
    **{f"setting-{name}": SETTING for name in (
        "app-name", "allowed-types", "storage-path", "brand-full-name", "brand-tagline", "brand-company-name",
        "brand-support-email", "brand-copyright-holder", "brand-company-url", "brand-website-url", "brand-docs-url",
        "brand-privacy-policy-url", "brand-primary-color", "brand-secondary-color", "brand-accent-color",
        "brand-success-color", "brand-warning-color", "brand-error-color", "brand-text-color",
        "brand-background-color")},
    **{name: SETTING for name in (
        "et-name", "et-description", "et-subject", "share-tag-name", "share-tag-description", "nl-tag-name",
        "nl-tag-description", "rt-tag-name", "rt-tag-description", "log-token-name", "recording-notice-contact",
        "ep-name", "ep-description", "ep-server", "ep-from-email", "ep-from-name")},
    **{name: HIDDEN for name in (
        "password", "signup-password", "vault-covered-password", "rc-password", "note-public-password", "pfl-password",
        "vault-password", "new-password", "change-password-new", "change-password-confirm", "us-email-cur-pw",
        "us-cur-pw", "us-new-pw", "us-new-pw2", "current-vault-password", "new-vault-password",
        "confirm-new-vault-password", "ep-password")},
    "confirm-modal-input": "decided for each question: off, or a password's (static/js/app.js, showPrompt)",
}

# The same for the fields a script makes: file, function around it, variable.
CODES = "the six digits of the authenticator app, over in a moment; for a recovery code it says off"
SCRIPT_MAY = {
    ("app.js", "renderVerifyCard", "input"): CODES,
    ("app.js", "_buildStepUpBody", "codeInput"): CODES,
    ("app.js", "renderQrStep", "input"): "the authenticator app's first six digits, over in a moment",
    ("app.js", "_renderInviteForm", "usernameInput"): SIGN_IN,
    ("app.js", "_renderInviteForm", "emailInput"): SIGN_IN,
    ("rooms.js", "field", "input"): "by its argument: looked at below",
    ("key-window.js", "field", "input"): "a passphrase, hidden; off while it is shown: looked at below",
    ("activity.js", "copyText", "ta"): "a text to copy, for the moment of copying",
    ("person-card.js", "copy", "field"): "a text to copy, for the moment of copying",
    ("people.js", "row", "box"): "a tick or a round choice, by its argument",
    ("account-pages.js", "choice", "input"): "a box or a round choice, by its argument",
    ("activity.js", "manageRow", "input"): "the name of a saved view",
    ("calendar_window.js", "choice", "node"): "a round choice",
    ("app.js", "walk", "name"): SETTING + ": a department's name in a template",
    ("settings-decoys.js", "addPair", "reason"): SETTING,
    ("settings-decoys.js", "addPair", "value"): SETTING,
}


class _Fields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found, self.forms = {}, {}
        self._in = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._in = a.get("id")
            self.forms[self._in] = a
        text = tag == "textarea" or (tag == "input" and (a.get("type") or "text") in TEXT_TYPES)
        if text:
            self.found[a["id"]] = {**a, "tag": tag, "of": a.get("form") or self._in}

    def handle_endtag(self, tag):
        if tag == "form":
            self._in = None


TEXT_TYPES = ("text", "search", "email", "url", "tel", "password")


def _page(name="index.html"):
    page = _Fields()
    page.feed((STATIC / name).read_text(encoding="utf-8"))
    return page


def test_every_text_field_of_the_page_is_decided():
    fields = _page().found
    assert len(fields) > 90
    undecided = [i for i, a in fields.items() if a.get("autocomplete") != "off" and i not in PAGE_MAY]
    assert undecided == [], f"may the browser remember what stands here? {undecided}"
    assert [i for i in PAGE_MAY if i not in fields or fields[i].get("autocomplete") == "off"] == [], "a line too many"
    # A password's line holds for a field that is one.
    assert [i for i, a in fields.items() if (PAGE_MAY.get(i) == HIDDEN) != (a.get("type") == "password")] == []


def test_the_other_pages_keep_nothing():
    for path in STATIC.glob("*.html"):
        if path.name != "index.html":
            assert {a.get("autocomplete") for a in _page(path.name).found.values()} <= {"off"}, path.name


@pytest.mark.parametrize("pin, password", (("rc-pin", "rc-password"), ("note-public-pin", "note-public-password"),
                                           ("pfl-pin", "pfl-password")))
def test_no_browser_offers_to_keep_the_password_of_a_link(pin, password):
    """It is somebody else's to type. And with the question whether to keep a password, a browser takes the field
    before it for a user name: here that is the PIN."""
    fields = _page().found
    assert (fields[pin]["autocomplete"], fields[password]["autocomplete"]) == ("off", "one-time-code")


@pytest.mark.parametrize("field", ("rc-link-value", "note-public-link-value", "pfl-link-value", "claim-link-input",
                                   "rc-pin", "note-public-pin", "pfl-pin", "tc-passcode-shared-value", "us-email-code"))
def test_what_opens_something_and_is_shown_is_not_remembered(field):
    """Whoever has it has the file, the note, the place. Read only is no reason: Firefox put a link back in front of
    the next person."""
    assert _page().found[field]["autocomplete"] == "off"


@pytest.mark.parametrize("field", (
    "note-editor-title-input", "note-editor-body-input", "note-public-message", "pfl-message", "rc-message", "rc-label",
    "vault-name", "vault-desc", "edit-vault-name", "edit-vault-description", "rename-name-input", "uc-rename",
    "temp-cred-note", "group-name"))
def test_what_people_write_is_not_remembered(field):
    assert _page().found[field]["autocomplete"] == "off"


def test_nothing_typed_for_somebody_else_is_kept_with_the_administrators_own():
    """A browser that is told of a new password offers to keep it, with the name typed before it, or in place of the
    administrator's own for this address. Mutation: "new-password" on any of these: caught, here and in a browser."""
    fields = _page().found
    for name in ("new-username", "new-email", "invite-username", "invite-email", "edit-user-username",
                 "edit-user-email", "et-test-addr"):
        assert fields[name]["autocomplete"] == "off", name
    for name in ("new-password", "change-password-new", "change-password-confirm"):
        assert fields[name]["autocomplete"] == "one-time-code", name


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
@pytest.mark.parametrize("state, said", (
    ({}, "new-password"), ({"forceNoRememberVaultPassword": True}, "one-time-code"),
    ({"neverRememberVaultPassword": True}, "one-time-code"), ({"rememberChoiceUnknown": True}, "one-time-code")))
def test_a_vaults_new_password_is_offered_to_be_kept_only_where_it_may_be_remembered(state, said):
    """Mutations: any of the three left out, or a field: caught."""
    app = dict(_scripts())["app.js"]
    asks = app[app.index("function sayWhetherToKeepVaultPasswords("):]
    asks = asks[:asks.index("\n}\n") + 3]
    got = subprocess.run(["node", "-e", """
        const fields = {}, state = %s;
        const document = { getElementById: (id) => ({ setAttribute: (k, v) => { fields[id] = [k, v]; } }) };
        %s
        sayWhetherToKeepVaultPasswords();
        console.log(JSON.stringify(fields));""" % (json.dumps(state), asks)],
        capture_output=True, text=True, timeout=30, check=True)
    assert json.loads(got.stdout) == {name: ["autocomplete", said] for name in (
        "vault-password", "new-vault-password", "confirm-new-vault-password")}
    # Asked again each time one of the two windows with such a field opens.
    assert app.count("    sayWhetherToKeepVaultPasswords();\n") == 2


def test_no_password_outside_a_form_makes_a_browser_keep_the_text_before_it():
    """There a browser takes the last text of the whole page for the user name: a link shown a moment ago."""
    loose = {i: a.get("autocomplete") for i, a in _page().found.items() if a.get("type") == "password" and not a["of"]}
    assert len(loose) == 4 and set(loose.values()) == {"one-time-code"}, loose


PASSWORD_OF = {        # a password field a script makes: file, function around it, variable -> what keeps the text away
    ("activity.js", "unlockForm", "input"): "a form of its own",
    ("activity.js", "auditorActions", "input"): "a form of its own",
    ("app.js", "_renderInviteForm", "pw"): "the form with its user name",
    ("app.js", "_renderResetForm", "pw"): "a form of its own",
    ("app.js", "_buildStepUpBody", "pwInput"): "a form of its own",
    ("app.js", "account2FASetup", "pw"): "a form of its own",
    ("app.js", "askToStayIn", "field"): "a form of its own",
}


def test_a_password_field_a_script_makes_keeps_it_away_too():
    made = {}
    for name, src in _scripts():
        for m in re.finditer(r"\b(\w+)\.type = 'password';", src):
            made[(name, _around(src, m.start()), m.group(1))] = src[max(0, m.start() - 2600):m.start() + 900]
    made = {k: around for k, around in made.items() if k[0] != "key-window.js"}         # hidden again: looked at below
    assert set(made) == set(PASSWORD_OF)
    for key, around in made.items():
        assert re.search(r"(?:_ownForm\(|(?:_el|el)\('form')", around), key
    app = dict(_scripts())["app.js"]
    assert re.search(r'class="tc-vault-pw [^`]*? autocomplete="one-time-code"', app)
    assert "secret.autocomplete = 'one-time-code';" in dict(_scripts())["settings-sso.js"]
    own = app[app.index("function _ownForm("):]
    own = own[:own.index("\n}\n")]
    assert "_el('form', className)" in own and "e.preventDefault();" in own


def test_no_text_area_is_remembered_and_its_form_says_so_too():
    """Of itself for Firefox, through its form for Chrome on Android, where the field's own word is taken away."""
    page = _page()
    areas = {i: a for i, a in page.found.items() if a["tag"] == "textarea"}
    assert len(areas) >= 13
    for name, a in areas.items():
        assert a.get("autocomplete") == "off", name
        assert a["of"], f"{name} is in no form: tie it to the form not-kept"
        assert page.forms[a["of"]].get("autocomplete") == "off", f"{name}: its form {a['of']} does not say it"


# --------------------------------------------------------------------------- the fields the scripts make

_MADE = re.compile(r"(?:const |let |this\.|\b)(\w+) = (?:document\.createElement|_el|el|node|input)\("
                   r"'(input|textarea|text|search|email|url|tel)'")
_AROUND = re.compile(r"^\s*(?:async )?(?:function (\w+)|(\w+)\([^)]*\) \{$|(?:const|let) (\w+) = (?:async )?\()", re.M)
_NOT_TEXT = r"""\.type = '(?:checkbox|radio|number|file|date|datetime-local|time|color|range|password)'"""


def _scripts():
    return [(path.name, path.read_text(encoding="utf-8")) for path in sorted((STATIC / "js").glob("*.js"))]


def _around(src, at):
    names = [next(filter(None, a.groups())) for a in _AROUND.finditer(src, 0, at)]
    return names[-1] if names else ""


def _made():
    """Each text field a script makes: (file, function, variable) -> the lines that set it up."""
    out = {}
    for name, src in _scripts():
        for m in _MADE.finditer(src):
            its = re.escape(m.group(1))
            after = src[m.start():].split("\n", 26)
            setup = "\n".join(after[:26])
            if re.search(rf"\b{its}{_NOT_TEXT}", setup):
                continue
            if "type: 'radio'" in after[0] or (name == "compliance.js" and " input('" in after[0]):
                continue                    # that file's one maker of fields says it for all of them: looked at below
            out[(name, _around(src, m.start()), m.group(1))] = setup
    return out


def _says_off(name, setup):
    its = re.escape(name)
    return bool(re.search(rf"\b{its}\.autocomplete = 'off'|\b{its}\.setAttribute\('autocomplete', 'off'\)"
                          rf"|notKept\(this\.{its}\)|Object\.assign\({its}, \{{[^}}]*autocomplete: 'off'", setup)
                or f"DockVaultTab.notKept({name});" in setup or "autocomplete: 'off'" in setup.split("\n", 1)[0])


def test_every_text_field_a_script_makes_is_decided():
    made = _made()
    assert len(made) > 30, "the pattern finds the fields"
    undecided = sorted(k for k, setup in made.items() if not _says_off(k[2], setup) and k not in SCRIPT_MAY)
    assert undecided == [], f"may the browser remember what stands here? {undecided}"
    assert [k for k in SCRIPT_MAY if k not in made or _says_off(k[2], made[k])] == [], "a line too many"
    maker = (STATIC / "js" / "compliance.js").read_text(encoding="utf-8")
    maker = maker[maker.index("    function input(type, attrs) {"):]
    maker = maker[:maker.index("\n    }\n")]
    assert "if (type === 'textarea') DockVaultTab.notKept(i);\n        else i.autocomplete = 'off';" in maker


def test_no_script_makes_a_field_in_a_way_this_does_not_see():
    """In the house's way, `const name = maker('input')`: else nobody is asked whether the browser may remember it.
    Mutations: a maker of another name with nothing before it, double quotes, one handed on at once: caught."""
    not_a_maker = {"addEventListener", "removeEventListener", "Event", "InputEvent", "closest", "matches",
                   "querySelector", "querySelectorAll"}
    for name, src in _scripts():
        seen = {m.end() for m in _MADE.finditer(src)}
        for m in re.finditer(r"""(\w+)\(\s*["'`](?:input|textarea)["'`]""", src, re.I):
            assert m.group(1) in not_a_maker or m.end() in seen, (name, src.count("\n", 0, m.start()) + 1)


def test_a_text_area_a_script_makes_goes_through_not_kept():
    """There a phone's keyboard keeps its suggestions: a field that says "off" itself has none in Chrome on Android."""
    made = [(k, setup) for k, setup in _made().items() if "textarea'" in setup.split("\n", 1)[0]]
    assert len(made) == 7
    copies = {("activity.js", "ta"), ("person-card.js", "field")}           # a moment's, to copy a text from
    assert {(k[0], k[2]) for k, setup in made if ".notKept(" not in setup} == copies


def test_a_field_written_as_html_says_it_too():
    seen = 0
    for name, src in _scripts():
        for m in re.finditer(r"<(?:input|textarea)\b(?:\$\{[^}]*\}|[^>])*>", src):
            tag = m.group()
            if re.match(r"\s*(?://|\*)", src[src.rfind("\n", 0, m.start()) + 1:]):
                continue                    # a comment
            kind = re.search(r'\btype="(\w[\w-]*)"', tag)
            if (kind.group(1) if kind else "text") in TEXT_TYPES:
                seen += 1
                assert 'autocomplete="off"' in tag or 'type="password"' in tag, (name, tag[:120])
    assert seen >= 4, "the pattern finds the fields"


def test_a_field_that_can_show_what_is_secret_says_off_while_it_does():
    """A browser writes a field's text to the disk as soon as the field shows it, whatever other word it says."""
    turned = {}
    for name, src in _scripts():
        assert "setAttribute('type'" not in src, name
        for m in re.finditer(r"\b(\w+)\.type = ([\w.!]+) \? '(\w+)' : '(\w+)'", src):
            if {m.group(3), m.group(4)} != {"text", "password"}:
                continue
            its, when, yes, no = m.groups()
            near = src[max(0, m.start() - 900):m.end() + 900]
            says = re.search(rf"\b{its}(?:\.autocomplete = |\.setAttribute\('autocomplete', ){re.escape(when)} "
                             r"\? '([\w-]+)' : '([\w-]+)'", near)
            assert says and says.group(1 if yes == "text" else 2) == "off", (name, _around(src, m.start()))
            turned[(name, _around(src, m.start()))] = its
    assert turned == {("app.js", "showPrompt"): "inputEl"}
    # The one button that shows what is typed: "off" before it shows, and hidden before it says another word.
    window = (STATIC / "js" / "key-window.js").read_text(encoding="utf-8")
    assert window.count("input.type = ") == 2 and """            if (!on) input.type = 'password';
            input.autocomplete = on ? 'off' : 'one-time-code';
            if (on) input.type = 'text';
""" in window
    # No other script turns a field that hides into one that shows.
    shows = {name for name, src in _scripts() if re.search(r"(?:if \(.*\)|=>) ?\w+\.type = 'text'", src)}
    assert shows == {"key-window.js"}
    # The question's field is emptied before it is a text field again.
    app = (STATIC / "js" / "app.js").read_text(encoding="utf-8")
    over = app[app.index("        const cleanup = () => {", app.index("function showPrompt(")):]
    over = over[:over.index("\n        };\n")]
    assert over.index("inputEl.value = '';") < over.index("inputEl.setAttribute('autocomplete', 'off');") \
        < over.index("inputEl.type = 'text';")
    # Where the code can be a recovery code, which is good until it is used.
    for said in ("input.autocomplete = mode === 'recovery' ? 'off' : 'one-time-code';",
                 "codeInput.autocomplete = otpMode === 'recovery' ? 'off' : 'one-time-code';"):
        assert said in app


def test_the_invitation_page_of_a_room_passes_no_word_but_off_and_the_sign_ins():
    rooms = (STATIC / "js" / "rooms.js").read_text(encoding="utf-8")
    assert re.findall(r" field\('([^']+)', '(\w+)', '([\w-]+)'\)", rooms) == [
        ("Code from the email", "text", "off"), ("Username", "text", "username"),
        ("Password", "password", "new-password")]


# --------------------------------------------------------------------------- the keyboard's suggestions on a phone

_LOAD = r"""
const fs = require('fs'), vm = require('vm');
const area = (own, form) => ({ own, form: form && { getAttribute: () => form },
    removeAttribute() { this.own = null; }, setAttribute(k, v) { this[k] = v; } });
const areas = [area('off', 'off'), area('off', null), area('off', 'on')];
const heard = {}, none = { length: 0, key: () => null, getItem: () => null, setItem() {}, removeItem() {} };
const box = { sessionStorage: none, localStorage: none, navigator: { userAgent: process.argv[3] },
    location: { search: '', hash: '' },
    document: { addEventListener: (k, f) => { heard[k] = f; }, querySelectorAll: () => areas,
                documentElement: { setAttribute() {}, hasAttribute: () => false } } };
vm.createContext(box);
for (const file of [process.argv[1], process.argv[2]]) vm.runInContext(fs.readFileSync(file, 'utf8'), box);
if (heard.DOMContentLoaded) heard.DOMContentLoaded();
const made = area(null, null);
box.DockVaultTab.notKept(made);
console.log(JSON.stringify([areas.map((a) => a.own), [made.form, made.autocomplete || null]]));
"""


ANDROID = ("Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) "
           "Chrome/143.0.0.0 Mobile Safari/537.36")
ANDROID_FIREFOX = "Mozilla/5.0 (Android 16; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0"
COMPUTER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"


@pytest.mark.parametrize("agent, areas, made", (
    (ANDROID, [None, "off", "off"], ["not-kept", None]),
    (ANDROID_FIREFOX, ["off"] * 3, ["not-kept", "off"]),
    (COMPUTER, ["off"] * 3, ["not-kept", "off"])))
def test_only_chrome_on_android_leaves_it_to_the_form(agent, areas, made):
    """There the field's own "off" takes the keyboard's suggestions away. A text whose form does not say it keeps its
    own word: remembered is worse than no suggestions."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-e", _LOAD, str(TAB_STORE), str(AUTH_BOOT), agent], capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == [areas, made]
