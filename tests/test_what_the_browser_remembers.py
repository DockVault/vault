"""What a browser may remember of what is typed into the page.

A browser writes the text of a field to its disk with the tab, and it stays there after a sign-out. Chromium puts such
texts back by the order of the fields, so half a private note can come back as the message of a public link. So
everything a person writes for others or for themselves says ``autocomplete="off"``, a text area through its form too
(static/js/auth-boot.js, notKept). Every text field is decided here: one that says nothing of ``autocomplete`` must be
in one of the two lists, with the reason why the browser may remember it. A new field fails until somebody decides.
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
ACCOUNT = "the address or name of an account, as an administrator types many of them"
READ_ONLY = "read only: the page fills it in"

# The fields of static/index.html that say nothing of autocomplete, and why the browser may remember them.
PAGE_MAY = {
    "rc-link-value": READ_ONLY, "note-public-link-value": READ_ONLY, "pfl-link-value": READ_ONLY,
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
    **{name: ACCOUNT for name in ("new-username", "new-email", "invite-username", "invite-email",
                                  "edit-user-username", "edit-user-email", "et-test-addr")},
    **{name: "a password: a browser keeps none with the tab" for name in (
        "current-vault-password", "new-vault-password", "confirm-new-vault-password")},
    "confirm-modal-input": "decided for each question: off, or a password's (static/js/app.js, showPrompt)",
}

# The same for the fields a script makes: file, function around it, variable.
SCRIPT_MAY = {
    ("activity.js", "copyText", "ta"): "a text to copy, for the moment of copying",
    ("person-card.js", "copy", "field"): "a text to copy, for the moment of copying",
    ("account-pages.js", "choice", "input"): "a box or a round choice, by its argument",
    ("activity.js", "manageRow", "input"): "the name of a saved view",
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


def _page():
    page = _Fields()
    page.feed((STATIC / "index.html").read_text(encoding="utf-8"))
    return page


def test_every_text_field_of_the_page_is_decided():
    fields = _page().found
    assert len(fields) > 90
    undecided = [i for i, a in fields.items() if not a.get("autocomplete") and i not in PAGE_MAY]
    assert undecided == [], f"may the browser remember what is typed here? {undecided}"
    assert [i for i in PAGE_MAY if i not in fields or fields[i].get("autocomplete")] == [], "a line too many"


@pytest.mark.parametrize("field", (
    "note-editor-title-input", "note-editor-body-input", "note-public-message", "pfl-message", "rc-message", "rc-label",
    "vault-name", "vault-desc", "edit-vault-name", "edit-vault-description", "rename-name-input", "uc-rename",
    "temp-cred-note", "group-name"))
def test_what_people_write_is_not_remembered(field):
    assert _page().found[field]["autocomplete"] == "off"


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


def _made():
    """Each text field a script makes: (file, function, variable) -> the lines that set it up."""
    out = {}
    for path in sorted((STATIC / "js").glob("*.js")):
        src = path.read_text(encoding="utf-8")
        for m in _MADE.finditer(src):
            name = m.group(1)
            after = src[m.start():].split("\n", 26)
            setup = "\n".join(after[:26])
            its = re.escape(name)
            if re.search(rf"\b{its}{_NOT_TEXT}", setup) or re.search(rf"\b{its}\.readOnly = true", setup):
                continue
            if "type: 'radio'" in after[0] or (path.name == "compliance.js" and " input('" in after[0]):
                continue                    # that file's one maker of fields says it for all of them: looked at below
            before = [next(filter(None, a.groups())) for a in _AROUND.finditer(src, 0, m.start())]
            out[(path.name, before[-1] if before else "", name)] = setup
    return out


def _says(name, setup):
    its = re.escape(name)
    return bool(re.search(rf"\b{its}\.autocomplete = |\b{its}\.setAttribute\('autocomplete'|notKept\(this\.{its}\)"
                          rf"|Object\.assign\({its}, \{{[^}}]*autocomplete", setup)
                or "autocomplete" in setup.split("\n", 1)[0])


def test_every_text_field_a_script_makes_is_decided():
    made = _made()
    assert len(made) > 30, "the pattern finds the fields"
    undecided = sorted(k for k, setup in made.items() if not _says(k[2], setup) and k not in SCRIPT_MAY)
    assert undecided == [], f"may the browser remember what is typed here? {undecided}"
    assert [k for k in SCRIPT_MAY if k not in made] == [], "a line too many"
    maker = (STATIC / "js" / "compliance.js").read_text(encoding="utf-8")
    maker = maker[maker.index("    function input(type, attrs) {"):]
    assert "        i.autocomplete = 'off';" in maker[:maker.index("\n    }\n")]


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
