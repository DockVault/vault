"""The Compliance page's wiring, offline (static/js/compliance.js, static/css/compliance.css, static/index.html,
the hooks in static/js/app.js and static/js/activity.js). test_ui_compliance.py drives the screens in a browser.

The page is built with createElement and textContent only; the sidebar item, the section and the stylesheet are
in the page once; the app opens the section through initCompliance; the Activity page asks the administrators'
own reads only of an administrator, and sends the selected case and its receipts with every read.
"""
import json
import os
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
# Ways a page runs text as markup or as code (spelled in parts: they are only searched for).
SINKS = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", "document." + "write", "ev" + "al(",
         "new " + "Function")


def _read(*parts) -> str:
    return STATIC.joinpath(*parts).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["compliance.js", "activity.js"])
def test_the_screens_build_nothing_from_markup(name):
    source = _read("js", name)
    for sink in SINKS:
        assert sink not in source, (name, sink)


def test_the_page_has_the_nav_item_the_section_and_the_stylesheet_once():
    page = _read("index.html")
    assert page.count('data-section="compliance" id="nav-compliance" style="display: none;"') == 1
    assert page.count('id="nav-compliance-count" hidden') == 1
    assert page.count('<div id="compliance-section" class="content-section compliance">') == 1
    assert page.count('<div id="cmp-root"></div>') == 1
    assert len(re.findall(r'<link rel="stylesheet" href="/static/css/compliance\.css\?v=\d+a" integrity="sha384-[A-Za-z0-9+/]+={0,2}">', page)) == 1
    assert len(re.findall(r'<script src="/static/js/compliance\.js\?v=\d+a" integrity="sha384-[A-Za-z0-9+/]+={0,2}"></script>', page)) == 1


def test_the_app_opens_the_section_through_init_compliance():
    app = _read("js", "app.js")
    branch = app[app.index("} else if (section === 'compliance') {"):]
    branch = branch[:branch.index("} else if (section === 'settings')")]
    assert "if (typeof initCompliance === 'function') initCompliance();" in branch
    # A notice about the auditor right, and an administration that came after the page was open.
    assert app.count("window.dispatchEvent(new CustomEvent('dockvault:auditor-right'))") == 2
    assert app.count("window.openNotifTarget(n.target);") == 1
    assert "window.initCompliance = initCompliance;" in _read("js", "compliance.js")


def test_a_case_without_its_number_has_a_heading_that_says_why():
    card = _read("js", "compliance.js").split("function caseCard(c) {")[1].split("card.appendChild(head)")[0]
    assert "c.number ? 'Case ' + c.number : 'A case from before you ran the room'" in card


def test_an_approver_reads_which_passkeys_the_account_has():
    """The auditor's right is bound to every one of them. A vault from before the answer had them shows no line."""
    source = _read("js", "compliance.js")
    lines = source[source.index("function provenanceLines(p) {"):]
    lines = lines[:lines.index("\n    }\n") + 7]
    day = source[source.index("function day(iso) {"):]
    day = day[:day.index("\n    }\n") + 7]
    ask = """
const read = (passkeys) => (provenanceLines({ username: 'uma', role: 'user', created_at: '2026-01-01T00:00:00Z', passkeys })
    .find((line) => line[0] === 'Passkeys') || [])[1];
console.log(JSON.stringify([read([{ label: 'Mac', created_at: '2026-09-03T10:00:00Z' },
    { label: '', created_at: '2026-09-09T10:00:00Z' }]), read([]), read(undefined) || null]));
"""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=day + lines + ask, capture_output=True, text=True, encoding="utf-8",
                          timeout=60, env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stderr
    named, none, older = json.loads(done.stdout)
    assert named == "“Mac” since Sep 3, 2026, one without a name since Sep 9, 2026"
    assert none == "none" and older is None


def test_the_activity_page_leaves_the_administrators_reads_to_administrators():
    activity = _read("js", "activity.js")
    now = activity[activity.index("async function loadNow() {"):]
    assert now.split("\n")[1].strip().startswith("if (S.auditor) return;")
    tc = activity[activity.index("async function lookupTcState(id, name) {"):]
    assert tc.split("\n")[1].strip().startswith("if (S.auditor) return;")
    at = activity.index("const d = await get(`/activity/temp-credentials?q=${encodeURIComponent(q)}&limit=8`);")
    assert "if (S.auditor) return [];" in activity[at - 80:at]


def test_every_activity_read_carries_the_selected_case_and_its_receipts():
    activity = _read("js", "activity.js")
    filters = activity[activity.index("function filterParams(f) {"):]
    filters = filters[:filters.index("\n    }\n")]
    assert "if (S.caseId) p.set('case', S.caseId);" in filters
    assert activity.count("unlockHeader(), caseHeader())") == 2
    # One event read on its own (from a link, and after an unlock) goes through the one path that carries the case.
    path = activity[activity.index("function eventPath(id, at) {"):]
    path = path[:path.index("\n    }\n")]
    assert "if (S.caseId) q.set('case', S.caseId);" in path
    assert activity.count("await get(eventPath(") == 2 and activity.count("'/activity/events/' +") == 1


def test_the_propose_sheet_says_who_the_accounts_creator_keeps_from_approving():
    """Where one administrator made all the others and creates an auditor's account, no administrator in the app can
    approve its right or its cases: the sheet that proposes the right says so before it is proposed."""
    source = _read("js", "compliance.js")
    propose = source[source.index("function openPropose() {"):]
    propose = propose[:propose.index("\n    }\n")]
    assert "'text-tertiary text-sm cmp-propose-creator'" in propose
    assert "No administrator in the line of whoever created the account" in propose
    assert "only the server" in propose and "can approve, on the host." in propose


def test_signing_out_forgets_every_receipt_the_page_kept():
    """A vault's password given on the Compliance page (a case's receipts) or on Access to my vaults (the owner's)
    is forgotten when the dashboard closes: the next account signed in on this tab holds none of them."""
    source = _read("js", "compliance.js")
    forget = source[source.index("function forgetStanding() {"):]
    forget = forget[:forget.index("\n    }\n")]
    assert "CASE_RECEIPTS.clear();" in forget and "receipts.clear();" in forget
    assert source.count("const receipts = new Map();") == 1 and source.count("const CASE_RECEIPTS = new Map();") == 1


def test_a_step_that_waits_says_why_not_beside_the_buttons_for_what_one_may():
    """An administrator who may turn a case down and not approve it, or say a hold is still needed and not confirm it,
    reads why, and who can. The rest, and a person who is no administrator, reads nothing of it."""
    source = _read("js", "compliance.js")

    def function(name):
        start = source.index(f"    function {name}(")
        return source[start:source.index("\n    }\n", start) + 7]
    not_told = source[source.index("    const NOT_TOLD = ["):]
    script = """
const el = (tag, cls, text) => ({ tag, cls, text, children: [], dataset: {}, appendChild(c) { this.children.push(c); } });
const button = (text, cls) => el('button', cls, text);
const [badge, lines] = [() => el('i'), () => el('i')];
const [day, when, sizeText, plural, chatsOfText, signedInUser] = Array(6).fill(() => null);
const CP = { admin: true };
""" + not_told[:not_told.index("];\n") + 3] + function("cannot") + function("caseActions") + function("holdCard") + """
const [yes, no] = [{ may: true, why_not: null }, (reason) => ({ may: false, why_not: { reason, text: 'the ' + reason } })];
const said = (bar) => (bar ? bar.children : []).map((c) => c.text);
const aCase = (status, you_may) => said(caseActions({ id: 'c', version: 1, status, you_may }, el('div')));
const aHold = (you_may) => said(holdCard({ id: 'h', holds: [], kept: {}, you_may }).children
    .find((c) => c.cls === 'cmp-actions'));
const out = {
    approve: aCase('pending', { approve: no('sign_in'), reject: yes }),
    close: aCase('active', { approve: no('not_now'), close: no('sign_in'), narrow: yes }),
    may: aCase('pending', { approve: yes, reject: yes }),
    over: aCase('closed', { approve: no('not_now'), close: no('not_now') }),
    confirm: aHold({ confirm: no('sign_in'), review: yes, release: no('sign_in'), undo_release: no('nothing_to_undo') }),
    release: aHold({ confirm: no('nothing_to_confirm'), review: yes, release: no('changed') }),
    undo: aHold({ confirm: no('nothing_to_confirm'), release: no('nothing_to_release'), undo_release: yes }),
    placer: aHold({ confirm: no('placer'), review: yes, release: yes }),
};
CP.admin = false;
out.auditor = aCase('pending', { approve: no('not_allowed'), reject: no('sign_in'), withdraw: yes });
console.log(JSON.stringify(out));
"""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {
        "approve": ["Turn down", "You cannot approve it: the sign_in."],
        "close": ["Narrow", "You cannot close it: the sign_in."],
        "may": ["Approve", "Turn down"], "over": [],
        "confirm": ["Still needed", "You cannot confirm it: the sign_in."],
        "release": ["Still needed", "You cannot release it: the changed."],
        "undo": ["Undo the release"], "placer": ["Still needed", "Release"], "auditor": ["Withdraw"],
    }
