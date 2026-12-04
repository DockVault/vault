"""The person's own pages from the account menu (static/js/account-pages.js).

My plan reads GET /account/plan, the signed-in person's own answer, and shows what the account may hold and what it
holds now: storage (what is set aside for the vaults, or with stored bytes counted the larger of that and what they
store), vaults, the largest file, and the two extras (zero-knowledge vaults, public links: included, included but not
offered here, or not included). It is offered only to the account's own session: its menu item stays hidden until
GET /auth/session says the session is not a temporary credential's, and is hidden again at sign-out, its page emptied.

The page loads the module from a file of its own (the CSP runs no inline script), builds every node with createElement
and textContent, and asks for no other person's numbers. Its functions run in Node on tests/js/mini_dom.js.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
JS = (ROOT / "static" / "js" / "account-pages.js").read_text(encoding="utf-8")
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
GB = 1024 ** 3
# What turns text into markup or code: none of it is used (spelled in pieces so this file does not hold them whole).
SINKS = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", "document." + "write", "ev" + "al(",
         "new " + "Function")


def test_the_page_loads_the_module_and_its_styles_and_the_menu_offers_it_hidden():
    assert len(re.findall(r'<script src="/static/js/account-pages\.js\?v=\d{8}[a-z]"></script>', INDEX)) == 1
    assert len(re.findall(r'<link rel="stylesheet" href="/static/css/account-pages\.css\?v=\d{8}[a-z]">', INDEX)) == 1
    item = re.search(r'<button[^>]*id="my-plan-btn"[^>]*>', INDEX)
    assert item and " hidden" in item.group(0) and 'type="button"' in item.group(0), \
        "hidden until the session is known to be the account's own"
    assert INDEX.index('id="my-plan-btn"') < INDEX.index('id="dropdown-logout-btn"'), "in the account menu"


def test_the_module_builds_nodes_and_never_parses_html():
    for sink in SINKS:
        assert sink not in JS, sink
    assert "/account/plan" in JS and "/users/" not in JS, "the person's own plan, and nobody else's"


def test_app_tells_the_module_the_session_at_sign_in_and_at_sign_out():
    assert APP.count("AccountPages.sessionKnown(sessionAccess)") == 1
    told = APP.index("AccountPages.sessionKnown(sessionAccess)")
    assert APP.rindex("if (asked === _sessionsEnded) {", 0, told) > told - 400, "never for a session that ended"
    assert APP.count("AccountPages.sessionKnown(null)") >= 2, "a session probe that failed, and a sign-out"


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const fs = require('fs');
const vm = require('vm');
const menu = document.createElement('div'); menu.className = 'profile-menu active'; document.body.appendChild(menu);
const item = document.createElement('button'); item.id = 'my-plan-btn'; item.hidden = true; menu.appendChild(item);
const findItem = document.createElement('button'); findItem.id = 'find-me-btn'; findItem.hidden = true;
menu.appendChild(findItem);
const asked = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const key = ((options || {}).method || 'GET') + ' ' + path;
    asked.push(key);
    if (!Object.prototype.hasOwnProperty.call(answers, key)) throw new Error('Not arranged: ' + key);
    if (answers[key] instanceof Error) throw answers[key];
    return answers[key];
};
vm.runInThisContext(fs.readFileSync('static/js/account-pages.js', 'utf8'), { filename: 'account-pages.js' });
const P = window.AccountPages;
const GB = 1024 ** 3, MB = 1024 ** 2;
const plan = (over) => Object.assign({
    account: 'ada', exempt: false, stored_bytes_counted: false,
    limits: { storage_bytes: 2 * GB, vaults: 3, file_size_bytes: 100 * MB },
    use: { storage_bytes: GB / 2, vaults: 1, stored_bytes: 300 * MB },
    entitlements: { zero_knowledge: false, public_links: true },
    entitled: { zero_knowledge: false, public_links: true },
}, over || {});
const rows = (p) => { const s = P.planRows(p); return s && s.rows.reduce((o, r) => { o[r.key] = r; return o; }, {}); };
const shown = () => {
    const modal = document.getElementById('my-plan-modal');
    if (!modal) return null;
    return { open: modal.classList.contains('active'), role: modal.getAttribute('role'),
        labelled: modal.getAttribute('aria-labelledby'), title: document.getElementById('my-plan-modal-title') &&
        document.getElementById('my-plan-modal-title').textContent,
        rows: Array.from(document.querySelectorAll('#my-plan-modal .plan-row'), (r) => [r.getAttribute('data-row'),
            r.querySelector('.plan-label').textContent, r.querySelector('.plan-value').textContent]),
        meters: Array.from(document.querySelectorAll('#my-plan-modal progress'), (m) => [m.getAttribute('value'),
            m.getAttribute('max'), m.getAttribute('aria-label')]),
        text: document.getElementById('my-plan-modal-body').textContent };
};
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_plan_says_what_the_account_may_hold_and_holds():
    got = _node("""
const r = rows(plan());
out(Object.fromEntries(Array.from(Object.entries(r), ([k, v]) => [k, [v.label, v.value, v.detail, v.meter]])));
""")
    assert got["storage"][:2] == ["Storage", "512 MB of 2 GB"]
    assert "set aside for your vaults" in got["storage"][2] and "300 MB" in got["storage"][2]
    assert got["storage"][3] == {"now": GB // 2, "most": 2 * GB}
    assert got["vaults"][:2] == ["Vaults", "1 of 3"] and got["vaults"][3] == {"now": 1, "most": 3}
    assert got["file-size"][:2] == ["Largest file", "100 MB"]
    assert got["zero-knowledge"][1] == "Not included in your plan"
    assert got["public-links"][1] == "Included"


def test_stored_bytes_counted_take_the_larger_and_say_uploads_stop():
    got = _node("""
const r = rows(plan({ stored_bytes_counted: true, use: { storage_bytes: GB / 4, vaults: 1, stored_bytes: GB } }));
out([r.storage.value, r.storage.detail, r.storage.meter]);
""")
    assert got[0] == "1 GB of 2 GB" and got[2] == {"now": GB, "most": 2 * GB}
    assert "new uploads stop, unless other people gave your vaults room of their own" in got[1]


def test_a_bar_never_runs_past_its_end_and_a_number_not_known_is_not_shown_as_nothing():
    got = _node("""
const over = rows(plan({ stored_bytes_counted: true, use: { storage_bytes: GB, vaults: 5, stored_bytes: 3 * GB } }));
const unknown = rows(plan({ use: { storage_bytes: null, vaults: null, stored_bytes: null } }));
out({ over: [over.storage.value, over.storage.meter, over.vaults.value, over.vaults.meter],
      unknown: [unknown.storage.value, unknown.storage.meter, unknown.vaults.value, unknown.vaults.meter] });
""")
    assert got["over"] == ["3 GB of 2 GB", {"now": 2 * GB, "most": 2 * GB}, "5 of 3", {"now": 3, "most": 3}]
    assert got["unknown"] == ["Up to 2 GB", None, "Up to 3", None]


def test_no_limit_an_exemption_and_an_extra_not_offered_here():
    got = _node("""
const exempt = P.planRows(plan({ exempt: true }));
const free = rows(plan({ limits: { storage_bytes: null, vaults: null, file_size_bytes: 100 * MB },
                         entitlements: { zero_knowledge: false, public_links: false },
                         entitled: { zero_knowledge: true, public_links: false } }));
out({ exempt: exempt.exempt, exemptStorage: exempt.rows[0].value, exemptVaults: exempt.rows[1].value,
      storage: [free.storage.value, free.storage.meter], vaults: [free.vaults.value, free.vaults.meter],
      zk: free['zero-knowledge'].value, links: free['public-links'].value, none: P.planRows({}),
      nothing: P.planRows(null) });
""")
    assert got["exempt"] is True and got["exemptStorage"] == "No limit" and got["exemptVaults"] == "1, no limit"
    assert got["storage"] == ["No limit", None] and got["vaults"] == ["1, no limit", None]
    assert got["zk"] == "Included in your plan, but not offered here at the moment"
    assert got["links"] == "Not included in your plan"
    assert got["none"] is None and got["nothing"] is None


def test_offered_to_the_accounts_own_session_only_and_drawn_as_a_dialog():
    got = _node("""
P.sessionKnown({ is_temp_session: true, is_scoped_temp: false });
const temporary = item.hidden;
await P.openMyPlan();
const tempAsked = asked.slice();
P.sessionKnown({ is_temp_session: false, is_scoped_temp: false });
const ownItem = item.hidden;
answers = { 'GET /account/plan': plan() };
item.click();
await new Promise((r) => setTimeout(r, 0));
const page = shown();
const menuOpen = menu.classList.contains('active');
P.sessionKnown(null);
out({ temporary, tempAsked, ownItem, page, menuOpen, after: { item: item.hidden, page: shown() }, asked });
""")
    assert got["temporary"] is True and got["tempAsked"] == [], "a temporary credential is not offered it"
    assert got["ownItem"] is False
    page = got["page"]
    assert page["open"] is True and page["role"] == "dialog" and page["labelled"] == "my-plan-modal-title"
    assert page["title"] == "My plan"
    assert [r[0] for r in page["rows"]] == ["storage", "vaults", "file-size", "zero-knowledge", "public-links"]
    assert page["meters"] == [[str(GB // 2), str(2 * GB), "Storage: 512 MB of 2 GB"], ["1", "3", "Vaults: 1 of 3"]]
    assert got["menuOpen"] is False, "the account menu closes"
    assert got["after"]["item"] is True and got["after"]["page"]["open"] is False
    assert got["after"]["page"]["text"] == "", "nothing of the plan stays on the page after sign-out"
    assert got["asked"] == ["GET /account/plan"]


def test_a_plan_that_cannot_be_read_says_so_and_an_answer_after_sign_out_draws_nothing():
    got = _node("""
P.sessionKnown({ is_temp_session: false });
answers = { 'GET /account/plan': new Error('down') };
await P.openMyPlan();
const failed = shown().text;
let release;
global.apiRequest = () => new Promise((r) => { release = r; });
const opening = P.openMyPlan();
P.sessionKnown(null);
P.sessionKnown({ is_temp_session: false });
release(plan());
await opening;
out({ failed, late: shown().text });
""")
    assert got["failed"] == "Your plan could not be loaded. Try again in a moment."
    assert got["late"] == "", "an answer for an earlier sign-in draws nothing"


# --------------------------------------------------------------------------- Who can find me

PRIVACY = r"""
const privacy = (over) => Object.assign({
    findable_by: null, reachable_by: null,
    default: { findable_by: 'contacts', reachable_by: 'contacts' },
    in_force: { findable_by: 'contacts', reachable_by: 'contacts' },
    directory_discovery: 'exact_username', share_with_contacts_only: true,
    choices: { findable_by: ['anyone', 'contacts', 'nobody'], reachable_by: ['anyone', 'contacts'] },
}, over || {});
const page = () => {
    const b = document.getElementById('find-me-modal-body');
    const q = (sel) => b.querySelector(sel);
    const sw = q('#privacy-findable'), hide = q('#privacy-hidden');
    const label = (id) => { const l = b.querySelector('label[for="' + id + '"]'); return l ? l.textContent : null; };
    const help = (input) => input && document.getElementById(input.getAttribute('aria-describedby'));
    return { text: b.textContent, switchRole: sw && sw.getAttribute('role'), switchOn: sw && sw.checked,
             switchOff: sw && sw.disabled, switchLabel: label('privacy-findable'),
             switchHelp: help(sw) && help(sw).textContent, hidden: hide && hide.checked,
             hideLabel: label('privacy-hidden'), hideHelp: help(hide) && help(hide).textContent,
             radios: Array.from(b.querySelectorAll('input[type="radio"]'), (r) => [r.value, r.checked, label(r.id)]),
             legends: Array.from(b.querySelectorAll('legend'), (l) => l.textContent),
             status: q('.privacy-status') && q('.privacy-status').textContent };
};
const click = (sel) => { document.querySelector(sel).click(); };
const tick = () => new Promise((r) => setTimeout(r, 0));
"""


def _privacy(body: str):
    return _node(PRIVACY + body)


def test_the_choices_are_read_as_the_person_sees_them():
    got = _privacy("""
out({
  personal: P.privacyView(privacy()),
  strangersOn: P.privacyView(privacy({ findable_by: 'anyone' })).switchOn,
  hidden: P.privacyView(privacy({ findable_by: 'nobody' })),
  prefix: P.privacyView(privacy({ directory_discovery: 'prefix', share_with_contacts_only: false,
                                  default: { findable_by: 'anyone', reachable_by: 'anyone' } })),
  off: P.privacyView(privacy({ directory_discovery: 'off' })).off,
  findable: [P.findableOf(true, false), P.findableOf(false, false), P.findableOf(true, true),
             P.findableOf(false, true)],
  none: P.privacyView(null),
});
""")
    personal = got["personal"]
    assert personal["switchLabel"] == "Let people find me by my exact username"
    assert personal["switchOn"] is False and personal["hidden"] is False, \
        "under the personal default a person is found by their contacts only: the switch is off"
    assert personal["contactsOnly"] is True and personal["reachable"] == "contacts"
    assert got["strangersOn"] is True
    assert got["hidden"]["hidden"] is True and got["hidden"]["switchOn"] is False
    assert got["prefix"]["switchLabel"] == "Let people find me by my username or email address"
    assert got["prefix"]["switchOn"] is True and got["prefix"]["reachable"] == "anyone"
    assert got["off"] is True
    assert got["findable"] == ["anyone", "contacts", "nobody", "nobody"], "hidden wins over the switch"
    assert got["none"] is None


def test_only_what_changed_is_sent_and_the_deployments_default_is_sent_as_the_default():
    got = _privacy("""
const p = privacy();
out({
  same: P.privacyChanges(p, { findable_by: 'contacts' }),
  on: P.privacyChanges(p, { findable_by: 'anyone' }),
  hide: P.privacyChanges(p, { findable_by: 'nobody', reachable_by: 'contacts' }),
  backToDefault: P.privacyChanges(privacy({ findable_by: 'anyone' }), { findable_by: 'contacts' }),
  ownKept: P.privacyChanges(privacy({ findable_by: 'contacts' }), { findable_by: 'contacts' }),
  reach: P.privacyChanges(privacy({ default: { findable_by: 'anyone', reachable_by: 'anyone' } }),
                          { reachable_by: 'contacts' }),
});
""")
    assert got["same"] is None, "a person who changes nothing keeps following the deployment's default"
    assert got["on"] == {"findable_by": "anyone"}
    assert got["hide"] == {"findable_by": "nobody"}
    assert got["backToDefault"] == {"findable_by": None}
    assert got["ownKept"] is None
    assert got["reach"] == {"reachable_by": "contacts"}


def test_the_page_says_plainly_what_each_choice_does_and_saves_what_changed():
    got = _privacy("""
P.sessionKnown({ is_temp_session: false });
answers = { 'GET /account/privacy': privacy() };
findItem.click();
await tick(); await tick();
const first = page();
document.querySelector('#privacy-findable').checked = true;
answers['PUT /account/privacy'] = privacy({ findable_by: 'anyone',
                                            in_force: { findable_by: 'anyone', reachable_by: 'contacts' } });
let sent = null;
const real = global.apiRequest;
global.apiRequest = async (path, options) => {
    if ((options || {}).method === 'PUT') sent = JSON.parse(options.body);
    return real(path, options);
};
click('.privacy-actions .btn-primary');
await tick(); await tick();
const saved = page();
const hide = document.querySelector('#privacy-hidden');
hide.checked = true; hide.dispatch('change');
const hiding = page();
out({ first, sent, saved, hiding, modalTitle: document.getElementById('find-me-modal-title').textContent });
""")
    first = got["first"]
    assert got["modalTitle"] == "Who can find me"
    assert first["legends"] == ["Who can find you", "Who can share with you"]
    assert first["switchRole"] == "switch" and first["switchOn"] is False and first["switchOff"] is False
    assert first["switchLabel"] == "Let people find me by my exact username"
    assert first["switchHelp"].startswith("On: anyone signed in here who types your username exactly can find you")
    assert "Nobody but your contacts finds you by part of your name, and nobody by your email address." \
        in first["switchHelp"]
    assert first["switchHelp"].endswith('Off: only your contacts can find you. While "Hide me from my contacts too" '
                                        'is on, this stays off.')
    assert first["hideLabel"] == "Hide me from my contacts too" and first["hidden"] is False
    assert first["hideHelp"].startswith("On: nobody can find you, your contacts included")
    assert "They stay your contacts and may still share with you." in first["hideHelp"]
    assert first["radios"] == [], "only contacts may share here: said, not offered as a choice"
    assert "On this vault only your contacts can share with you" in first["text"]
    assert got["sent"] == {"findable_by": "anyone"}
    assert got["saved"]["status"] == "Saved." and got["saved"]["switchOn"] is True
    assert got["hiding"]["switchOn"] is False and got["hiding"]["switchOff"] is True, \
        "hiding from contacts too turns the switch off and holds it there"


def test_who_may_share_is_a_choice_where_the_deployment_leaves_it_and_nobody_is_found_under_off():
    got = _privacy("""
P.sessionKnown({ is_temp_session: false });
answers = { 'GET /account/privacy': privacy({ share_with_contacts_only: false, directory_discovery: 'off',
                                              default: { findable_by: 'anyone', reachable_by: 'anyone' } }) };
await P.openPrivacy();
out(page());
""")
    assert got["radios"] == [["anyone", True, "Anyone who can find me"], ["contacts", False, "Only my contacts"]]
    assert "Nobody can look people up on this vault, so nobody finds you" in got["text"]


def test_a_temporary_credential_is_not_offered_the_page_and_sign_out_empties_it():
    got = _privacy("""
P.sessionKnown({ is_temp_session: true });
const temporary = findItem.hidden;
await P.openPrivacy();
const tempAsked = asked.slice();
P.sessionKnown({ is_temp_session: false });
const shown = findItem.hidden;
answers = { 'GET /account/privacy': privacy() };
await P.openPrivacy();
P.sessionKnown(null);
out({ temporary, tempAsked, shown, after: findItem.hidden,
      open: document.getElementById('find-me-modal').classList.contains('active'),
      text: document.getElementById('find-me-modal-body').textContent });
""")
    assert got == {"temporary": True, "tempAsked": [], "shown": False, "after": True, "open": False, "text": ""}


def test_the_menu_offers_who_can_find_me_hidden():
    item = re.search(r'<button[^>]*id="find-me-btn"[^>]*>', INDEX)
    assert item and " hidden" in item.group(0) and 'type="button"' in item.group(0)
    assert INDEX.index('id="find-me-btn"') < INDEX.index('id="dropdown-logout-btn"')
    assert "/account/privacy" in JS


def test_a_second_save_starts_from_what_the_first_kept_and_the_share_choice_is_sent():
    got = _privacy("""
P.sessionKnown({ is_temp_session: false });
const open = privacy({ share_with_contacts_only: false, directory_discovery: 'prefix',
                       default: { findable_by: 'anyone', reachable_by: 'anyone' },
                       in_force: { findable_by: 'anyone', reachable_by: 'anyone' } });
answers = { 'GET /account/privacy': open };
await P.openPrivacy();
const help = document.getElementById('privacy-findable-help').textContent;
const bodies = [];
const real = global.apiRequest;
global.apiRequest = async (path, options) => {
    if ((options || {}).method === 'PUT') bodies.push(JSON.parse(options.body));
    return real(path, options);
};
const kept = { findable_by: 'anyone', reachable_by: 'contacts' };
answers['PUT /account/privacy'] = Object.assign({}, open, { reachable_by: 'contacts', in_force: kept });
document.getElementById('privacy-reach-contacts').checked = true;
document.getElementById('privacy-reach-anyone').checked = false;
click('.privacy-actions .btn-primary');
await tick(); await tick();
const first = page().status;
click('.privacy-actions .btn-primary');          // nothing changed since: nothing is sent
await tick(); await tick();
out({ help, bodies, first, second: page().status });
""")
    assert got["help"].startswith("On: anyone signed in here can find you by the start of your username or email "
                                  "address, and ask to add you as a contact.")
    assert got["bodies"] == [{"reachable_by": "contacts"}]
    assert got["first"] == "Saved."
    assert got["second"] == "Nothing to save: these are your choices already."


def test_a_save_answered_after_sign_out_or_a_slower_opening_draws_nothing():
    got = _privacy("""
P.sessionKnown({ is_temp_session: false });
answers = { 'GET /account/privacy': privacy() };
await P.openPrivacy();
document.querySelector('#privacy-findable').checked = true;
let release;
global.apiRequest = (path, options) => new Promise((r) => { release = r; });
click('.privacy-actions .btn-primary');
const statusBefore = page().status;
P.sessionKnown(null);
release(privacy({ findable_by: 'anyone' }));
await tick(); await tick();
const afterSignOut = document.getElementById('find-me-modal-body').textContent;
P.sessionKnown({ is_temp_session: false });
const slow = [];
global.apiRequest = () => new Promise((r) => { slow.push(r); });
const first = P.openPrivacy();
const second = P.openPrivacy();
slow[1](privacy({ findable_by: 'anyone' }));
await second;
slow[0](privacy());
await first;
out({ statusBefore, afterSignOut, switchOn: document.querySelector('#privacy-findable').checked });
""")
    assert got["statusBefore"] == "Saving…"
    assert got["afterSignOut"] == "", "an answer after sign-out draws nothing"
    assert got["switchOn"] is True, "the later opening's answer stands"
