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

import _page_files as pf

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
    assert len(re.findall(pf.script("account-pages.js"), INDEX)) == 1
    assert len(re.findall(pf.stylesheet("account-pages.css"), INDEX)) == 1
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
const contactsItem = document.createElement('button'); contactsItem.id = 'contacts-btn'; contactsItem.hidden = true;
menu.appendChild(contactsItem);
const asked = [];
let policyAsks = 0;      // GET /discovery-policy, read at each sign-in for the pickers: counted apart
let answers = {};
global.apiRequest = async (path, options) => {
    const key = ((options || {}).method || 'GET') + ' ' + path;
    if (key === 'GET /discovery-policy') policyAsks += 1;
    else asked.push(key);
    if (!Object.prototype.hasOwnProperty.call(answers, key)) throw new Error('Not arranged: ' + key);
    if (answers[key] instanceof Error) throw answers[key];
    return answers[key];
};
// As static/js/account-menu.js shows an entry while the menu is closed.
global.AccountMenu = { show(id, on) { const n = document.getElementById(id); if (n) n.hidden = !on; } };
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
    assert got[1].endswith("What your vaults store counts toward the limit too. At the limit, new uploads stop: "
                           "delete files to make room.")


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


NO_LIMIT_NOTE = "As an administrator, no storage or vault limit applies to you."
HELD_NOTE = ("As an administrator you make vaults here with no storage or vault limit, but what your vaults store is "
             "held to your storage limit.")


def test_an_administrator_who_makes_vaults_with_no_limit_is_told_the_limit_their_uploads_stop_at():
    """GET /account/plan's stored_bytes_limit: on the administration of an on-demand deployment an administrator
    makes vaults with no storage or vault limit, but with stored bytes counted what their vaults store is held to
    their storage limit. The storage row says that limit, with a bar of what is stored, and the note above says
    both. With no such limit (null), or an answer without the key, the plan reads as before."""
    got = _node("""
const told = plan({ exempt: true, stored_bytes_counted: true, stored_bytes_limit: 2 * GB,
                    limits: { storage_bytes: null, vaults: null, file_size_bytes: 100 * MB },
                    use: { storage_bytes: GB, vaults: 1, stored_bytes: 300 * MB } });
const r = rows(told);
const unknown = rows(Object.assign({}, told, { use: { storage_bytes: null, vaults: 1, stored_bytes: null } }));
const none = P.planRows(plan({ exempt: true, stored_bytes_counted: true, stored_bytes_limit: null }));
const before = P.planRows(plan({ exempt: true, stored_bytes_counted: true }));
const held = P.planRows(plan({ stored_bytes_limit: null }));      // not exempt: the limit above is the one
P.sessionKnown({ is_temp_session: false });
answers = { 'GET /account/plan': told };
await P.openMyPlan();
out({ storage: [r.storage.value, r.storage.detail, r.storage.meter], vaults: [r.vaults.value, r.vaults.meter],
      note: P.planRows(told).note, unknown: [unknown.storage.value, unknown.storage.meter],
      none: [none.rows[0].value, none.rows[0].meter, none.note], before: [before.rows[0].value, before.note],
      held: [held.rows[0].value, held.note], page: shown() });
""")
    assert got["storage"][0] == "300 MB of 2 GB" and got["storage"][2] == {"now": 300 * 1024 ** 2, "most": 2 * GB}
    assert got["storage"][1] == (
        "1 GB set aside for your vaults, 300 MB stored in them. What your vaults store counts toward this limit. At "
        "the limit, new uploads stop: delete files to make room. The space you set aside for vaults here has no "
        "limit.")
    assert got["vaults"] == ["1, no limit", None]
    assert got["note"] == HELD_NOTE
    assert got["unknown"] == ["Up to 2 GB", None]
    assert got["none"] == ["No limit", None, NO_LIMIT_NOTE] and got["before"] == ["No limit", NO_LIMIT_NOTE]
    assert got["held"] == ["512 MB of 2 GB", ""], "a person held to the limit above sees it as before, with no note"
    page = got["page"]
    assert page["rows"][0] == ["storage", "Storage", "300 MB of 2 GB"]
    assert page["meters"] == [[str(300 * 1024 ** 2), str(2 * GB), "Storage: 300 MB of 2 GB"]]
    assert HELD_NOTE in page["text"] and NO_LIMIT_NOTE not in page["text"]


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
global.apiRequest = (path) => new Promise((r) => { if (path === '/account/plan') release = r; });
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
    others_see: ['full_name', 'email'],
}, over || {});
const page = () => {
    const b = document.getElementById('find-me-modal-body'), foot = document.getElementById('find-me-modal-footer');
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
             status: foot.querySelector('.privacy-status') ? foot.querySelector('.privacy-status').textContent
                                                           : undefined,
             buttons: Array.from(foot.querySelectorAll('button'), (x) => x.textContent) };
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


DETAILS_SEEN = ("This also decides what others may see of you: your full name. Your email address only your contacts "
                "see on this vault. With the switch off, only they see your full name too; hidden from your contacts "
                "too, only administrators do.")


def test_the_page_names_only_what_the_vault_shows_of_a_person():
    got = _privacy("""
P.sessionKnown({ is_temp_session: false });
const seen = {};
const open = { directory_discovery: 'prefix', share_with_contacts_only: false };
for (const [name, fields, over] of [
    ['all', ['full_name', 'email', 'phone'], open], ['one', ['full_name'], { directory_discovery: 'off' }],
    ['none', [], { directory_discovery: 'off' }],
    ['exact', ['full_name', 'email', 'phone'], { ...open, directory_discovery: 'exact_username' }],
    ['contactsShare', ['full_name', 'email'], { ...open, share_with_contacts_only: true }],
    ['off', ['email', 'phone'], { ...open, directory_discovery: 'off' }]]) {
    answers = { 'GET /account/privacy': privacy({ others_see: fields, ...over }) };
    await P.openPrivacy();
    const note = document.getElementById('find-me-modal-body').querySelector('#privacy-details-note');
    seen[name] = page().text;
    seen[name + 'Note'] = note && note.textContent;
}
out(seen);
""")
    assert ("This also decides what others may see of you: your full name, email address and phone number. With the "
            "switch off, only your contacts see them;") in got["all"]
    assert ("what others may see of you: your full name. With the switch off, only your contacts see it; hidden from "
            "your contacts too, only administrators do.") in got["one"]
    assert not re.search("full name|email address and|phone number|may see of you", got["none"])
    assert "Your choices decide who finds you once that changes." in got["none"]
    # An address and a number go no further than a contact where a stranger is not found by the start of one, or may
    # not share: the card keeps them back there whatever this person chooses (app/core/person_card.py).
    assert got["exactNote"].startswith("This also decides what others may see of you: your full name. Your email "
                                       "address and phone number only your contacts see on this vault.")
    assert got["contactsShareNote"] == DETAILS_SEEN
    assert got["offNote"] == ("Your contacts see your email address and phone number, and nobody else does; hidden "
                              "from your contacts too, only administrators do.")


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
click('#find-me-modal .modal-footer .btn-primary');
await tick(); await tick();
const saved = page();
const hide = document.querySelector('#privacy-hidden');
hide.checked = true; hide.dispatch('change');
const hiding = page();
out({ first, sent, saved, hiding, modalTitle: document.getElementById('find-me-modal-title').textContent });
""")
    first = got["first"]
    assert got["modalTitle"] == "Who can find me"
    assert first["buttons"] == ["Close", "Save"], "Save stands beside Close, in the footer"
    assert first["legends"] == ["Who can find you", "Who can share with you"]
    assert first["switchRole"] == "switch" and first["switchOn"] is False and first["switchOff"] is False
    assert first["switchLabel"] == "Let people find me by my exact username"
    assert first["switchHelp"].startswith("On: anyone signed in here who types your username exactly can find you")
    assert "Nobody but your contacts finds you by part of your name, and nobody by your email address." \
        in first["switchHelp"]
    assert first["switchHelp"].endswith('Off: only your contacts can find you. While "Hide me from my contacts too" '
                                        'is on, this stays off.')
    assert DETAILS_SEEN in first["text"]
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
    # Who finds the person is moot, and who sees their details is not: the choice decides that in every mode.
    assert ("Nobody can look people up on this vault, so nobody finds you. Your choices still decide what others may "
            "see of you, and who finds you once that changes.") in got["text"]
    assert "whatever you choose here" not in got["text"] and DETAILS_SEEN in got["text"]


def test_the_page_says_when_the_chat_finds_the_person_whatever_they_choose():
    got = _privacy("""
P.sessionKnown({ is_temp_session: false });
const seen = {};
for (const [name, fact, mode] of [['everyone', 'everyone', 'off'], ['department', 'department', 'prefix'],
                                  ['none', null, 'off']]) {
    answers = { 'GET /account/privacy': privacy({ chat_finds_you: fact, directory_discovery: mode }) };
    await P.openPrivacy();
    seen[name] = page().text;
}
out(seen);
""")
    assert "In the chat, everyone here can find and message you, whatever you choose here." in got["everyone"]
    assert "Outside the chat, nobody can look people up on this vault" in got["everyone"]
    assert "In the chat, everyone in your departments can find and message you" in got["department"]
    assert "In the chat" not in got["none"] and "Nobody can look people up on this vault" in got["none"]


GROUPS = r"""
P.sessionKnown({ is_temp_session: false });
const groups = (over) => privacy(Object.assign({ group_chats: true, group_addable_by: null,
    default: { findable_by: 'contacts', reachable_by: 'contacts', group_addable_by: 'nobody' } }, over || {}));
const sent = [];
const real = global.apiRequest;
global.apiRequest = async (path, options) => {
    if ((options || {}).method === 'PUT') sent.push(JSON.parse(options.body));
    return real(path, options);
};
const GROUP = ['anyone', 'contacts', 'nobody'];
const choose = async (value) => {
    if (value) GROUP.forEach((v) => { document.getElementById('privacy-groups-' + v).checked = v === value; });
    answers['PUT /account/privacy'] = groups({ group_addable_by: value });
    click('#find-me-modal .modal-footer .btn-primary');
    await tick(); await tick();
};
const drawn = () => {
    const note = document.getElementById('privacy-groups-unchosen');
    const set = document.getElementById('privacy-groups-anyone').closest('fieldset');
    return { ...page(), note: note && !note.hidden ? note.textContent : null,
        described: set.getAttribute('aria-describedby') };
};
"""


def test_who_may_add_a_person_to_a_group_chat_is_a_choice_where_there_are_group_chats():
    """Mutations: the choice not sent; offered where there are no group chats: caught."""
    got = _privacy(GROUPS + """
answers = { 'GET /account/privacy': groups({ group_addable_by: 'anyone' }) };
await P.openPrivacy();
const first = drawn();
await choose('contacts');
const saved = drawn();
answers['GET /account/privacy'] = groups({ calendar: true });
await P.openPrivacy();
const withCalendar = drawn();
answers['GET /account/privacy'] = groups({ group_chats: false });
await P.openPrivacy();
out({ first, saved, sent, withCalendar, none: page() });
""")
    words = ["Anyone who can message me", "Only my contacts", "Nobody: always ask me first (default here)"]
    assert got["first"]["legends"] == ["Who can find you", "Who can share with you", "Who can add you to a group chat"]
    assert got["first"]["radios"] == [["anyone", True, words[0]], ["contacts", False, words[1]],
                                      ["nobody", False, words[2]]]
    assert "you see the group's name and who asks, and join only if you accept" in got["first"]["text"]
    said = "Whoever may message you can invite you to an event in the calendar"
    assert said in got["withCalendar"]["text"] and said not in got["first"]["text"]
    assert got["sent"] == [{"group_addable_by": "contacts"}]
    assert [r[1] for r in got["saved"]["radios"]] == [False, True, False] and got["saved"]["status"] == "Saved."
    assert got["none"]["radios"] == [] and "Who can add you to a group chat" not in got["none"]["legends"]


def test_the_groups_choice_is_kept_as_picked_also_when_it_is_the_deployments_default():
    """Who never chose sees no choice drawn as theirs, is told what counts meanwhile, and sends nothing by saving.
    Picking the default is a choice like any other: at the first pick, and after another choice. Mutations: the
    default drawn as chosen; a pick equal to it sent as null, or not sent; saving without a pick sending the default:
    caught."""
    got = _privacy(GROUPS + """
answers = { 'GET /account/privacy': groups() };
await P.openPrivacy();
const first = drawn();
click('#find-me-modal .modal-footer .btn-primary');
await tick();
const untouched = [sent.length, page().status];
await choose('nobody');
const picked = drawn();
click('#find-me-modal .modal-footer .btn-primary');
await tick();
const again = [sent.length, page().status];
await choose('contacts');
await choose('nobody');
answers['GET /account/privacy'] = groups({ group_addable_by: 'nobody' });
await P.openPrivacy();
out({ first, untouched, picked, again, sent, later: drawn() });
""")
    note = "You have not chosen yet. Until you do, the choice marked as the default counts."
    assert [r[1] for r in got["first"]["radios"]] == [False, False, False]
    assert (got["first"]["note"], got["first"]["described"]) == (note, "privacy-groups-unchosen")
    assert got["untouched"] == [0, "Nothing to save: you changed nothing."]
    assert got["sent"] == [{"group_addable_by": v} for v in ("nobody", "contacts", "nobody")]
    for seen in (got["picked"], got["later"]):
        assert [r[1] for r in seen["radios"]] == [False, False, True]
        assert (seen["note"], seen["described"]) == (None, None), "chosen, though it is the default"
    assert got["again"] == [1, "Nothing to save: you changed nothing."]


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
click('#find-me-modal .modal-footer .btn-primary');
await tick(); await tick();
const first = page().status;
click('#find-me-modal .modal-footer .btn-primary');          // nothing changed since: nothing is sent
await tick(); await tick();
out({ help, bodies, first, second: page().status });
""")
    assert got["help"].startswith("On: anyone signed in here can find you by the start of your username or email "
                                  "address, and ask to add you as a contact.")
    assert got["bodies"] == [{"reachable_by": "contacts"}]
    assert got["first"] == "Saved."
    assert got["second"] == "Nothing to save: you changed nothing."


def test_a_save_answered_after_sign_out_or_a_slower_opening_draws_nothing():
    got = _privacy("""
P.sessionKnown({ is_temp_session: false });
answers = { 'GET /account/privacy': privacy() };
await P.openPrivacy();
document.querySelector('#privacy-findable').checked = true;
let release;
global.apiRequest = (path, options) => new Promise((r) => { release = r; });
click('#find-me-modal .modal-footer .btn-primary');
const statusBefore = page().status;
P.sessionKnown(null);
release(privacy({ findable_by: 'anyone' }));
await tick(); await tick();
const afterSignOut = document.getElementById('find-me-modal-body').textContent;
const footerAfter = document.getElementById('find-me-modal-footer').textContent;
P.sessionKnown({ is_temp_session: false });
const slow = [];
global.apiRequest = () => new Promise((r) => { slow.push(r); });
const first = P.openPrivacy();
const second = P.openPrivacy();
slow[1](privacy({ findable_by: 'anyone' }));
await second;
slow[0](privacy());
await first;
out({ statusBefore, afterSignOut, footerAfter, switchOn: document.querySelector('#privacy-findable').checked });
""")
    assert got["statusBefore"] == "Saving…"
    assert got["afterSignOut"] == "", "an answer after sign-out draws nothing"
    assert got["footerAfter"] == "Close", "neither the words nor Save of the person who left"
    assert got["switchOn"] is True, "the later opening's answer stands"


# --------------------------------------------------------------------------- Contacts

CONTACTS = r"""
const tick = () => new Promise((r) => setTimeout(r, 0));
const settle = async () => { for (let i = 0; i < 6; i += 1) await tick(); };
const lists = () => {
    const b = document.getElementById('contacts-modal-body');
    const section = (key) => {
        const s = b.querySelector('section[data-list="' + key + '"]');
        return s ? { title: s.querySelector('h4').textContent,
                     rows: Array.from(s.querySelectorAll('.contact-row'), (r) => [r.querySelector('.contact-name')
                         .textContent, Array.from(r.querySelectorAll('button'), (x) => x.getAttribute('aria-label'))]),
                     empty: s.querySelector('p') ? s.querySelector('p').textContent : null } : null;
    };
    return { incoming: section('incoming'), outgoing: section('outgoing'), contacts: section('contacts'),
             status: b.querySelector('.privacy-status').textContent,
             failed: b.querySelector('.privacy-status').classList.contains('is-error'),
             label: b.querySelector('label[for="contact-username"]').textContent,
             input: b.querySelector('#contact-username') };
};
const filled = {
    'GET /contacts': { contacts: [{ id: 'c1', username: 'cy', since: '2026-11-30T10:00:00' }] },
    'GET /contacts/requests': {
        incoming: [{ id: 'r1', from: { id: 'u2', username: 'bo' }, created_at: '2026-12-01T09:00:00' }],
        outgoing: [{ id: 'r2', to: { id: 'u3', username: 'di' }, created_at: '2026-12-02T09:00:00',
                     state: 'pending' }] },
};
"""


def _contacts(body: str):
    return _node(CONTACTS + body)


def test_contacts_lists_requests_both_ways_and_contacts_with_named_actions():
    got = _contacts("""
P.sessionKnown({ is_temp_session: false });
answers = Object.assign({ 'GET /discovery-policy': { share_with_contacts_only: true } }, filled);
contactsItem.click();
await settle();
out(Object.assign(lists(), { input: null, title: document.getElementById('contacts-modal-title').textContent,
                             role: document.getElementById('contacts-modal').getAttribute('role') }));
""")
    assert got["title"] == "Contacts" and got["role"] == "dialog"
    assert got["label"] == "Their exact username"
    assert got["incoming"] == {"title": "Asking to add you (1)", "empty": None,
                               "rows": [["bo", ["Accept bo as a contact", "Decline the request from bo"]]]}
    assert got["outgoing"] == {"title": "Waiting for an answer (1)", "empty": None,
                               "rows": [["di", ["Withdraw your request to di"]]]}
    assert got["contacts"] == {"title": "Your contacts (1)", "empty": None,
                               "rows": [["cy", ["Remove cy from your contacts"]]]}


def test_a_request_is_answered_in_the_same_words_whoever_it_was_for_and_nothing_is_looked_up():
    got = _contacts("""
P.sessionKnown({ is_temp_session: false });
answers = Object.assign({ 'GET /discovery-policy': {}, 'POST /contacts/requests': { status: 'sent' } }, filled);
await P.openContacts();
await settle();
const sent = [];
const real = global.apiRequest;
global.apiRequest = async (path, options) => {
    if ((options || {}).method === 'POST') sent.push(JSON.parse(options.body));
    return real(path, options);
};
const said = [];
for (const name of ['nosuchperson', 'hidden-one', 'Bo ']) {
    lists().input.value = name;
    document.querySelector('.contact-ask .btn-primary').click();
    await settle();
    said.push([lists().status, lists().failed, lists().input.value]);
}
lists().input.value = '   ';
document.querySelector('.contact-ask .btn-primary').click();
await settle();
out({ said, sent, blank: lists().status, looked: asked.filter((a) => a.indexOf('lookup') !== -1) });
""")
    words = ("Sent. If someone here has exactly that username and lets you find them, they see your request, "
             "unless too many are waiting for them already. If they had asked you first, you are contacts now.",
             False, "")
    assert got["said"] == [list(words)] * 3, "no such person, someone hidden and someone found are said alike"
    assert got["sent"] == [{"username": "nosuchperson"}, {"username": "hidden-one"}, {"username": "Bo "}], \
        "the username goes as typed: the server compares it exactly"
    assert got["blank"] == "Type the username of the person you want to add."
    assert got["looked"] == []


def test_accept_decline_withdraw_and_remove_go_to_their_routes_and_draw_again():
    got = _contacts("""
P.sessionKnown({ is_temp_session: false });
answers = Object.assign({ 'GET /discovery-policy': {},
    'POST /contacts/requests/r1/accept': { status: 'accepted' },
    'POST /contacts/requests/r1/decline': { status: 'declined' },
    'DELETE /contacts/requests/r2': { status: 'withdrawn' },
    'DELETE /contacts/c1': { status: 'removed' } }, filled);
global.showConfirm = async () => true;
await P.openContacts();
await settle();
const said = [];
const press = async (label) => {
    Array.from(document.querySelectorAll('#contacts-modal button')).find((b) => b.getAttribute('aria-label') === label)
        .click();
    await settle();
    said.push(lists().status);
};
await press('Accept bo as a contact');
await press('Decline the request from bo');
await press('Withdraw your request to di');
await press('Remove cy from your contacts');
answers['DELETE /contacts/c1'] = Object.assign(new Error('No such contact.'), { status: 404 });
await press('Remove cy from your contacts');
out({ said, failed: lists().failed,
      writes: asked.filter((a) => !a.startsWith('GET')), reads: asked.filter((a) => a === 'GET /contacts').length });
""")
    assert got["writes"] == ["POST /contacts/requests/r1/accept", "POST /contacts/requests/r1/decline",
                             "DELETE /contacts/requests/r2", "DELETE /contacts/c1", "DELETE /contacts/c1"]
    assert got["said"] == ["bo is now your contact.", "Declined. bo is not told.", "Request withdrawn.",
                           "cy is no longer your contact.", "No such contact."]
    assert got["failed"] is True
    assert got["reads"] == 6, "drawn again after each answer"


def test_every_change_of_ones_contacts_has_the_cards_asked_for_again():
    """A contact is shown more on their card than anybody else, and a card's answer is kept for a minute. The notice
    that a request was accepted, or a contact removed, on the other side does not say whose it was."""
    got = _contacts("""
P.sessionKnown({ is_temp_session: false });
const forgot = [];
window.PersonCard = { forget: (...whom) => forgot.push(whom) };
answers = Object.assign({ 'GET /discovery-policy': {}, 'POST /contacts/requests': { status: 'sent' },
    'POST /contacts/requests/r1/accept': { status: 'accepted' },
    'DELETE /contacts/c1': { status: 'removed' } }, filled);
global.showConfirm = async () => true;
await P.openContacts();
await settle();
const counts = [forgot.length];
for (const label of ['Accept bo as a contact', 'Remove cy from your contacts']) {
    Array.from(document.querySelectorAll('#contacts-modal button')).find((b) => b.getAttribute('aria-label') === label)
        .click();
    await settle();
    counts.push(forgot.length);
}
lists().input.value = 'bo';                      // who had asked this person first is a contact at once
document.querySelector('.contact-ask .btn-primary').click();
await settle();
counts.push(forgot.length);
P.sessionKnown({ is_temp_session: false });      // the page is closed again, and a notice comes
await P.followContacts();
counts.push(forgot.length);
out([counts, forgot.every((whom) => whom.length === 0)]);
""")
    assert got == [[0, 1, 2, 3, 4], True]


def test_a_notice_about_a_request_opens_contacts_and_a_temporary_credential_gets_none():
    got = _contacts("""
global._NOTIF_TARGET_OPEN = {};
vm.runInThisContext(fs.readFileSync('static/js/account-pages.js', 'utf8'), { filename: 'account-pages.js' });
const Q = window.AccountPages;
Q.sessionKnown({ is_temp_session: true });
const temporary = contactsItem.hidden;
await Q.openContacts();
const tempAsked = asked.filter((a) => a.indexOf('/contacts') !== -1);
Q.sessionKnown({ is_temp_session: false });
const ownSession = contactsItem.hidden;
answers = Object.assign({ 'GET /discovery-policy': {} }, filled);
_NOTIF_TARGET_OPEN['#contacts']();
await settle();
const opened = document.getElementById('contacts-modal').classList.contains('active');
Q.sessionKnown(null);
out({ temporary, tempAsked, ownSession, opened, after: contactsItem.hidden,
      text: document.getElementById('contacts-modal-body').textContent });
""")
    assert got == {"temporary": True, "tempAsked": [], "ownSession": False, "opened": True, "after": True, "text": ""}


def test_the_contacts_are_waited_for_where_the_vault_is_busy():
    """Mutation: not told to wait -> somebody with many contacts sees an error, and the pickers offer nobody."""
    got = _contacts("""
const real = global.apiRequest, waits = [];
global.apiRequest = (path, options) => {
    if (path === '/contacts') waits.push(!!options.whenFree);
    return real(path, options);
};
answers = Object.assign({ 'GET /discovery-policy': { share_with_contacts_only: true } }, filled);
P.sessionKnown({ is_temp_session: false });
await P.openContacts();
await settle();
const page = waits.splice(0);
await P.pickable([{ id: 'c1', username: 'cy' }]);
out({ page, picker: waits });
""")
    assert got == {"page": [True], "picker": [True]}


def test_pickers_offer_only_contacts_where_people_share_only_with_them():
    got = _contacts("""
const found = [{ id: 'c1', username: 'cy' }, { id: 'x9', username: 'cyrus' }];
answers = { 'GET /discovery-policy': { share_with_contacts_only: true }, 'GET /contacts': filled['GET /contacts'] };
P.sessionKnown({ is_temp_session: false });
const only = await P.pickable(found);
global.currentUser = { id: 'a', role: 'admin' };
const admin = await P.pickable(found);
global.currentUser = { id: 'u', role: 'user' };
answers['GET /contacts'] = new Error('down');
P.sessionKnown({ is_temp_session: false });
const unread = await P.pickable(found);
answers = { 'GET /discovery-policy': { share_with_contacts_only: false } };
P.sessionKnown({ is_temp_session: false });
const open = await P.pickable(found);
const openFlag = P.contactsOnly();
out({ only, admin, unread, open, openFlag, policyAsks });
""")
    assert got["only"] == [{"id": "c1", "username": "cy"}]
    assert got["admin"] == [{"id": "c1", "username": "cy"}, {"id": "x9", "username": "cyrus"}], \
        "an administrator acting as one is not bound by the rule"
    assert got["unread"] == [], "contacts that could not be read offer nobody"
    assert got["open"] == [{"id": "c1", "username": "cy"}, {"id": "x9", "username": "cyrus"}]
    assert got["openFlag"] is False
    assert got["policyAsks"] == 3, "read again for each sign-in"


def _share_audiences() -> str:
    """The share dialog's list of who to share with, as shipped in static/js/app.js: its labels, what fills it and the
    function after it (what view-only gives), and the helper it asks."""
    start = APP.index("const _SHARE_AUD_LABEL = {")
    head = APP.index("function onShareTagChange() {", start)
    after = APP.index("\n}\n", head) + 3
    helper = APP.index("function sharingWithContactsOnly() {")
    return APP[start:APP.index("\n}\n", after) + 3] + APP[helper:APP.index("\n}\n", helper) + 3]


def test_every_people_picker_and_the_share_audiences_follow_the_contacts_rule():
    assert APP.count("pickablePeople(") == 3, "one helper, used by both searches of the people who may be reached"
    assert ("return pickablePeople(await apiRequest('/users/search?q=' + encodeURIComponent(text), { silent: true }));"
            in APP)
    assert APP.count("ask: searchPeopleToShareWith,") == 1                      # the share dialog
    found = APP[APP.index("async function _noteRecipientsFound("):]             # sending a note
    assert "const found = await searchPeopleToShareWith(text);" in found[:found.index("\n}\n")]
    assert APP.count("ask: _noteRecipientsFound,") == 1
    assert "const users = await pickablePeople(await apiRequest(url, { silent: true }));" in APP  # vault access
    # Who to share with, run as shipped in each policy shape: under a deployment default of contacts (one by one, but
    # people who allow anyone may still be picked) the people are not called "Your contacts".
    got = _contacts(_share_audiences() + """
const _el = (tag, cls, text) => { const e = document.createElement(tag); if (text != null) e.textContent = text;
                                  return e; };
for (const id of ['share-audience-select', 'share-viewonly-group', 'share-view-only', 'share-limits-group']) {
    const e = document.createElement(id === 'share-audience-select' ? 'select' : 'div');
    e.id = id;
    document.body.appendChild(e);
}
const _shareCreate = {};
const _shareRefreshLimitHints = () => {}, onShareAudienceChange = () => {}, _shareToggleRecipientGroups = () => {};
const currentShareTag = () => ({ id: 't1', allowed_audiences: ['anyone_internal', 'users', 'departments'] });
const shapes = {};
for (const [name, policy] of [['open', { share_with_contacts_only: false, one_by_one: false }],
                              ['contacts', { share_with_contacts_only: true, one_by_one: true }],
                              ['reachDefault', { share_with_contacts_only: false, one_by_one: true }]]) {
    answers = { 'GET /discovery-policy': policy };
    P.sessionKnown({ is_temp_session: false });
    await P.discoveryPolicy();
    onShareTagChange();
    shapes[name] = Array.from(document.getElementById('share-audience-select').childNodes,
                              (o) => [o.value, o.textContent]);
}
out(shapes);
""")
    assert got["open"] == [["anyone_internal", "Anyone internal with the link"], ["users", "Specific users"],
                           ["departments", "Departments"]]
    assert got["contacts"] == [["users", "Your contacts"]]
    assert got["reachDefault"] == [["users", "Specific users"]], "people who allow anyone may be picked there too"
    tags = APP.index("function onShareTagChange()")
    body = APP[tags:APP.index("\n}\n", tags)]
    assert "const auds = (t.allowed_audiences || []).filter(a => !oneByOne || a === 'users');" in body
    assert "'Your contacts'" in body
    opens = APP.index("_shareCreate.policy = policy;")
    assert "await AccountPages.discoveryPolicy();" in APP[opens - 400:opens]
    groups = APP.index("async function loadVaultGroupAccess()")
    body = APP[groups:APP.index("\n}\n", groups)]
    assert "const addable = oneByOne ? [] :" in body and "cannot be given access." in body
    assert "if (oneByOne) sel.disabled = true;" in body, "a department's access is not changed there either"
    assert "if (oneByOne && !accessList.length) { el.replaceChildren(); return; }" in body
    assert "await AccountPages.discoveryPolicy();" in body
    tags = APP.index("function populateShareTags()")
    body = APP[tags:APP.index("\n}\n", tags)]
    assert "offered.filter(t => (t.allowed_audiences || []).indexOf('users') !== -1)" in body
    assert "_shareSetError(SHARE_ONE_BY_ONE);" in body
    assert "function sharingWithContactsOnly() {\n    return typeof AccountPages !== 'undefined' && " \
           "AccountPages.oneByOne();" in APP


def test_the_menu_offers_contacts_hidden():
    item = re.search(r'<button[^>]*id="contacts-btn"[^>]*>', INDEX)
    assert item and " hidden" in item.group(0)
    assert INDEX.index('id="contacts-btn"') < INDEX.index('id="dropdown-logout-btn"')
    assert "/contacts/lookup" not in JS, "the page never looks a person up: a request is sent as typed"



def test_a_second_press_while_one_is_answered_sends_nothing_and_the_keyboard_lands_on_what_was_said():
    got = _contacts("""
P.sessionKnown({ is_temp_session: false });
answers = Object.assign({ 'GET /discovery-policy': {} }, filled);
await P.openContacts();
await settle();
let release;
const real = global.apiRequest;
const writes = [];
global.apiRequest = (path, options) => {
    if ((options || {}).method === 'POST') { writes.push(path); return new Promise((r) => { release = r; }); }
    return real(path, options);
};
const accept = () => Array.from(document.querySelectorAll('#contacts-modal button'))
    .find((b) => b.getAttribute('aria-label') === 'Accept bo as a contact');
accept().click();
accept().click();
release({ status: 'accepted' });
await settle();
out({ writes, focused: document.activeElement === document.querySelector('#contacts-modal .privacy-status') });
""")
    assert got == {"writes": ["/contacts/requests/r1/accept"], "focused": True}


def test_a_second_press_while_the_lists_are_read_again_sends_nothing():
    got = _contacts("""
P.sessionKnown({ is_temp_session: false });
answers = Object.assign({ 'GET /discovery-policy': {}, 'POST /contacts/requests/r1/accept': { status: 'accepted' } },
                        filled);
await P.openContacts();
await settle();
let release;
const held = new Promise((r) => { release = r; });
const real = global.apiRequest;
global.apiRequest = async (path, options) => {
    if (!(options || {}).method) await held;     // the lists are read again on a slow network
    return real(path, options);
};
const accept = () => Array.from(document.querySelectorAll('#contacts-modal button'))
    .find((b) => b.getAttribute('aria-label') === 'Accept bo as a contact');
const pressed = accept();
pressed.click();
await settle();
const between = { status: lists().status, stillThere: accept() === pressed };
// The request is answered now: the server knows it no more.
answers['POST /contacts/requests/r1/accept'] = Object.assign(new Error('No such contact request.'), { status: 404 });
answers['GET /contacts'] = { contacts: filled['GET /contacts'].contacts.concat([{ id: 'u2', username: 'bo' }]) };
answers['GET /contacts/requests'] = { incoming: [], outgoing: filled['GET /contacts/requests'].outgoing };
pressed.click();
await settle();
release();
await settle();
out({ between, writes: asked.filter((a) => !a.startsWith('GET')), status: lists().status, failed: lists().failed,
      left: accept() === undefined });
""")
    assert got["between"] == {"status": "bo is now your contact.", "stillThere": True}, "the lists were still read"
    assert got["writes"] == ["POST /contacts/requests/r1/accept"], "the second press sent nothing"
    assert got["status"] == "bo is now your contact." and got["failed"] is False
    assert got["left"] is True, "drawn again once read"


def test_remove_waits_for_the_persons_word_and_enter_sends_a_request():
    got = _contacts("""
P.sessionKnown({ is_temp_session: false });
answers = Object.assign({ 'GET /discovery-policy': {}, 'POST /contacts/requests': { status: 'sent' },
                          'DELETE /contacts/c1': { status: 'removed' } }, filled);
global.showConfirm = async () => false;
await P.openContacts();
await settle();
Array.from(document.querySelectorAll('#contacts-modal button'))
    .find((b) => b.getAttribute('aria-label') === 'Remove cy from your contacts').click();
await settle();
const input = document.querySelector('#contact-username');
input.value = 'di';
input.dispatch('keydown', { key: 'Enter' });
await settle();
out(asked.filter((a) => !a.startsWith('GET')));
""")
    assert got == ["POST /contacts/requests"], "a remove the person did not confirm sends nothing"


def test_the_policy_is_asked_again_after_no_answer_and_the_contacts_after_a_change():
    got = _contacts("""
answers = { 'GET /discovery-policy': new Error('down') };
P.sessionKnown({ is_temp_session: false });
await tick();
answers = { 'GET /discovery-policy': { share_with_contacts_only: true, one_by_one: true },
            'GET /contacts': filled['GET /contacts'], 'GET /contacts/requests': filled['GET /contacts/requests'],
            'POST /contacts/requests/r1/accept': { status: 'accepted' } };
const found = [{ id: 'c1', username: 'cy' }, { id: 'u2', username: 'bo' }];
const before = await P.pickable(found);
const oneByOne = P.oneByOne();
await P.openContacts();
await settle();
answers['GET /contacts'] = { contacts: [{ id: 'c1', username: 'cy' }, { id: 'u2', username: 'bo' }] };
Array.from(document.querySelectorAll('#contacts-modal button'))
    .find((b) => b.getAttribute('aria-label') === 'Accept bo as a contact').click();
await settle();
const after = await P.pickable(found);
global.currentUser = { id: 'a', role: 'admin' };
const admin = [P.oneByOne(), P.contactsOnly()];
global.currentUser = { id: 'u', role: 'user' };
answers['GET /discovery-policy'] = { share_with_contacts_only: false, one_by_one: true };
P.sessionKnown({ is_temp_session: false });
await P.discoveryPolicy();
out({ policyAsks, before, oneByOne, after, admin, reachDefault: [P.oneByOne(), P.contactsOnly()] });
""")
    assert got["policyAsks"] == 3, "an answer that did not come is asked again"
    assert got["before"] == [{"id": "c1", "username": "cy"}]
    assert got["oneByOne"] is True
    assert got["after"] == [{"id": "c1", "username": "cy"}, {"id": "u2", "username": "bo"}], \
        "a contact just accepted is offered at once"
    assert got["admin"] == [False, False], "an administrator acting as one is narrowed by neither"
    assert got["reachDefault"] == [True, False], \
        "a deployment default of contacts refuses departments, while people who allow anyone may still be picked"


def test_a_policy_answered_with_nothing_is_asked_again():
    got = _contacts("""
answers = { 'GET /discovery-policy': null };
P.sessionKnown({ is_temp_session: false });
await tick();
const unknown = P.oneByOne();
answers = { 'GET /discovery-policy': { share_with_contacts_only: false, one_by_one: true } };
await P.discoveryPolicy();
out({ unknown, known: P.oneByOne(), policyAsks });
""")
    assert got == {"unknown": False, "known": True, "policyAsks": 2}
