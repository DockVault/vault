"""The page waits and sends again what a busy server refused, where that is safe: every request of an upload, the
reads of a vault with a password (a listing, a preview), and the lists that may be long: a folder's files, the notes,
the shares and the vaults (tests/test_long_lists_on_the_page.py follows those lists on the page), and whatever else is
made in a turn of its own (app/core/made_aside.py).

Each such request has the vault's password checked, and on a small server the checks go one at a time, so a few people
uploading into vaults with a password at once may be answered 503 with Retry-After. A file then failed on one such
answer, of the many its chunks get.
"""
import json
import re
import shutil
import subprocess

import pytest

from _fetch_when_free import APP_JS, shipped
from _js_source import strip_comments

pytestmark = pytest.mark.unit

HARNESS = """
const log = [], waits = [];
let answers = [];
const setTimeout = (fn, ms) => { waits.push(ms); return globalThis.setTimeout(fn, 0); };
const fetch = async (url, opts) => { log.push(url); const a = answers.shift() || [200];
    return { status: a[0], headers: { get: (h) => (h === 'Retry-After' ? a[1] ?? null : null) } }; };
%s
(async () => { const out = {};
%s
process.stdout.write(JSON.stringify(out)); })();
"""


def _run(script: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the shipped code must not be skipped"
    done = subprocess.run([node, "-"], input=HARNESS % (shipped(), script), capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_a_busy_answer_is_waited_out_as_long_as_it_asks_and_the_request_sent_again():
    out = _run("""
    answers = [[503, '5'], [503, '2'], [200]];
    out.status = (await _fetchWhenFree('/chunk')).status; out.sent = log.length; out.waits = waits;
    """)
    # (mutation: the wait it asks for not read -> the waits are wrong.)
    assert out["status"] == 200 and out["sent"] == 3
    assert 5000 <= out["waits"][0] <= 7500 and 2000 <= out["waits"][1] <= 3000


def test_the_page_is_told_once_at_the_first_busy_answer_before_it_waits():
    out = _run("""
    const told = [];
    answers = [[503, '5'], [503, '5'], [503, '5'], [200]];
    await _fetchWhenFree('/list', {}, undefined, () => told.push(waits.length));
    out.three = [...told];
    told.length = 0; answers = [[200]];
    await _fetchWhenFree('/list', {}, undefined, () => told.push(waits.length));
    out.none = told.length;
    answers = [[503, '5'], [200]];
    out.thrown = (await _fetchWhenFree('/list', {}, undefined, () => { throw new Error('x'); })).status;
    """)
    # Told before the first wait, and only once however many busy answers follow; never when there was none; a
    # mistake of whoever is told does not stop the wait.
    assert out["three"] == [0] and out["none"] == 0 and out["thrown"] == 200


def test_it_gives_up_after_a_few_and_never_repeats_another_answer():
    out = _run("""
    answers = Array.from({ length: 9 }, () => [503, '1']);
    out.last = (await _fetchWhenFree('/chunk')).status; out.sent = log.length;
    for (const [name, a] of [['plain 503', [503]], ['long', [503, '600']], ['429', [429, '5']], ['500', [500, '5']]]) {
        log.length = 0; answers = [a, [200]];
        out[name] = [(await _fetchWhenFree('/x')).status, log.length];
    }
    """)
    assert out["last"] == 503 and out["sent"] == 5
    assert out["plain 503"] == [503, 1] and out["long"] == [503, 1]
    assert out["429"] == [429, 1] and out["500"] == [500, 1]


def test_a_sign_out_ends_the_wait_and_nothing_more_is_sent():
    out = _run("""
    const ctl = new AbortController();
    answers = [[503, '5'], [200]];
    const sent = _fetchWhenFree('/chunk', { signal: ctl.signal }).then(() => 'answered', (e) => e.name);
    await Promise.resolve(); await Promise.resolve(); ctl.abort();
    out.aborted = await sent; out.after_abort = log.length;
    log.length = 0; answers = [[503, '1'], [200]];
    out.asked = await _fetchWhenFree('/chunk', {}, () => { throw new Error('signed out'); }).catch((e) => e.message);
    out.after_asked = log.length;
    log.length = 0; answers = [[503, '1'], [200]];
    out.refused = (await _fetchWhenFree('/chunk', {}, () => false)).status; out.after_refused = log.length;
    """)
    assert (out["refused"], out["after_refused"]) == (503, 1)      # the busy answer is the caller's
    assert (out["aborted"], out["after_abort"]) == ("AbortError", 1)
    assert (out["asked"], out["after_asked"]) == ("signed out", 1)


def test_the_uploads_the_listing_and_the_previews_go_through_it():
    js = strip_comments(APP_JS.read_text(encoding="utf-8"))
    assert "return await _fetchWhenFree(url, sent, () => { ask();" in js     # every request of an upload (_send)
    assert re.search(r"const reads = options\.whenFree \|\| "
                     r"\(vaultHeaderNames\(false\)\.some\(\(name\) => headers\[name\]\)\s+"
                     r"&& \(options\.method \|\| 'GET'\) === 'GET'\);\s+"
                     r"const sent = \{ \.\.\.options, headers \};\s+"
                     r"delete sent\.list;\s+delete sent\.onBusy;\s+"
                     r"if \(options\.list\) sent\.signal = options\.list\.signal;\s+"
                     r"const kept = _listKept\(endpoint, options, sentEnded\);\s+"
                     r"if \(kept && kept\.tag\) headers\['If-None-Match'\] = kept\.tag;\s+"
                     r"const response = await \(reads\s+\? _fetchWhenFree\(`\$\{API_BASE\}\$\{endpoint\}`, sent, "
                     r"\(\) => sentEnded === _sessionsEnded, options\.onBusy\)", js)  # a sign-out ends the wait
    previews = re.findall(r"(\w+)\(`[^`]*/files/\$\{\w+\}/preview`", js)
    assert len(previews) == 2 and set(previews) == {"_fetchWhenFree"}, previews


def _function(name: str) -> str:
    js = APP_JS.read_text(encoding="utf-8")
    start = re.search(rf"^(?:async )?function {name}\(", js, re.M).start()
    return js[start:js.index("\n}\n", start) + 3]


def _list_questions() -> str:
    js = APP_JS.read_text(encoding="utf-8")
    again = re.search(r"^const WHOLE_LIST_AGAIN_MS = \d+;$", js, re.M).group(0)
    return again + "\n" + js[js.index("const _listQuestions = new Map();"):js.index("\nfunction apiRequest(")]


LIST_QUESTIONS = _list_questions()


NOTES_PAGE = """
const asked = [], state = {}, boxes = {};
const box = () => ({ replaceChildren(...all) { this.shown = all.map((x) => x.text); }, style: {}, dataset: {} });
const document = { getElementById: (id) => (boxes[id] ||= box()), querySelectorAll: () => [] };
const _el = (tag, cls, text) => ({ tag, text });
const _notesState = () => {}, wireNotesOnce = () => {}, _markCurrentTab = () => {}, setupNotesSearch = () => {};
const _refreshAccountKeypairFlag = async () => {};
// The page's pauses before a list is asked for again: noted, and over at once.
const paused = [];
globalThis.setTimeout = ((real) => (fn, ms) => { paused.push(ms); return real(fn, 0); })(globalThis.setTimeout);
const _noteShown = (n) => n;
const _linkShown = (l) => l;
let orderly = true, late = 0, meanwhile = 0;
const notesLog = [];
const EncryptedNotes = { orderly: () => orderly, sentToMe: () => { notesLog.push('sent to me'); },
    known: () => { notesLog.push('known'); return new Set(['a']); },
    stillOld: (ids) => notesLog.push(['readable', ...ids]),
    cameLate: (rows, before) => { late--; return late >= 0 && before.has('a') && rows.length === 2; },
    late: (rows) => (meanwhile-- > 0 ? rows.slice(0, 1) : []),
    came: (rows, before) => { notesLog.push(['came', rows.length, [...before].join()]); return rows; } };
const _noteCard = (n) => ({ text: n.title }), _noteLinkCard = _noteCard;
let two = 1, links = null, whole = true, tries = 0, shownError = null;
const showError = (text) => { shownError = text; };
const apiRequest = async (path, options) => {
    if (path !== '/zk-enabled') notesLog.push(path);
    asked.push([path, !!(options && options.whenFree)]);
    if (path === '/notes' && !whole) { tries++; if (whole === null) return null;
        throw Object.assign(new SyntaxError('Unterminated'), { unanswered: true }); }
    const all = [{ id: 'a', title: path }, { id: 'b', encrypted: true }];
    if (path !== '/note-links') return { notes: all.slice(0, two) };
    if (!links) throw new Error('busy');
    return { links }; };
%s
(async () => { const out = {}, shared = () => boxes['notes-shared-list'].shown;
await loadNotes(); out.asked = asked.slice(); out.missing = shared(); out.mine = boxes['notes-list'].shown;
links = []; await loadNotes(); out.none = shared();
links = [{ title: 'one', status: 'active' }]; await loadNotes(); out.one = shared();
links = null; await loadNotes(); out.kept = shared();
for (const how of [false, null]) {
    whole = how; tries = 0; shownError = null; await loadNotes();
    out['cut ' + how] = [tries, boxes['notes-list'].shown, shownError];
}
state.noteLinks = undefined; await loadNotes(); out.first = boxes['notes-list'].shown; out.paused = paused;
whole = true; state.noteLinks = undefined; orderly = false; await loadNotes();
out.disorderly = boxes['notes-list'].shown;
state.noteLinks = []; await loadNotes(); out.disorderlyAgain = shownError;
orderly = true; two = 2; out.log = {};
for (const path of ['/notes', '/notes/received', '/other']) {
    notesLog.length = 0; await wholeList(path, 'notes'); out.log[path] = notesLog.slice();
}
out.late = [];
for (late of [1, 9]) { notesLog.length = 0; await wholeList('/notes', 'notes'); out.late.push(notesLog.slice()); }
late = 0; out.meanwhile = [];
for (const times of [0, 1, 2]) {
    meanwhile = times; asked.length = 0; await loadNotes();
    const [first] = state.notes;
    out.meanwhile.push([asked.filter(([path]) => path === '/notes').length, first.title, first.sealed]);
}
const closed = [];
global.NotesPage = { dialogsClosed: () => closed.push('notes') };
global.closeFilePreview = global.clearCredentialInputsOnClose = global.forgetNamesAskedAbout = () => {};
global.window = {};
document.getElementById = () => null;
closeModal(); out.closed = closed;
process.stdout.write(JSON.stringify(out)); })();
"""


def test_the_lists_of_notes_wait_too_and_links_that_could_not_be_read_are_never_shown_as_none():
    done = subprocess.run([shutil.which("node"), "-"], capture_output=True, text=True, encoding="utf-8", timeout=60,
                          input=NOTES_PAGE % (LIST_QUESTIONS + "".join(map(_function, (
                              "_inOrder", "_knownNotes", "wholeList", "loadNotes", "renderNotes", "closeModal")))))
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    assert out["asked"] == [["/notes", True], ["/notes/received", True], ["/note-links", True],
                            ["/zk-enabled", False]]
    assert out["mine"] == ["/notes"], "the notes are there without the links"
    assert "could not be loaded" in out["missing"][0] and "No public links" in out["none"][0]
    assert out["one"] == ["one"]
    assert out["kept"] == ["Your public links could not be loaded again. These are the ones you saw before.", "one"], \
        "what was read before stays, and is said to be what was read before"
    for how in ("cut false", "cut null"):                             # broken JSON, and a body a proxy left empty
        tries, shown, said = out[how]
        assert tries == 2 and shown == ["/notes"] and "as they were before" in said, how
    assert "could not be loaded" in out["first"][0], "never an empty list"
    assert out["paused"] and min(out["paused"]) >= 2000, "the second question after a cut list waits a moment"
    assert "came in disorder" in out["disorderly"][0]
    assert "came in disorder" in out["disorderlyAgain"] and "before" in out["disorderlyAgain"]
    # What was known is asked before the request; what is readable is said of the whole list of one's own alone.
    came = ["came", 2, "a"]
    assert out["log"] == {"/notes": ["known", "/notes", ["readable", "a"], came],
                          "/notes/received": ["known", "/notes/received", "sent to me", came], "/other": ["/other"]}
    # One that was on its way while a note in it became encrypted is asked for once more, and once only.
    assert out["late"] == [["known", "/notes", *out["log"]["/notes"]]] * 2
    # One that became encrypted while the other lists were on their way, too, and then it is shown without its words.
    assert out["meanwhile"] == [[1, "/notes", None], [2, "/notes", None], [2, "", None]]
    assert out["closed"] == ["notes"], "a dialog that is closed tells the page of the notes"


# ---- The other lists that take turns -----------------------------------------------------------------------------

def _runs(script: str) -> dict:
    done = subprocess.run([shutil.which("node"), "-"], capture_output=True, text=True, encoding="utf-8", timeout=60,
                          input=script, cwd=str(APP_JS.parents[2]))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


KEY = r"""
const js = require('fs').readFileSync('static/js/account-window.js', 'utf8');
const start = js.indexOf('    function addKey(e) {');
const asked = [], fields = { 'us-ssh-name': { value: 'laptop' }, 'us-ssh-public': { value: 'ssh-ed25519 AAAA' } };
let job = null;
Object.assign(global, { KEY_FIELDS: Object.keys(fields), el: (id) => fields[id], wrong: () => {}, formSays: () => {},
    allWrong: () => false, currentUser: { id: 'u1' }, pageOf: () => ({ querySelectorAll: () => [] }),
    AccountSaves: { run: (its) => { job = its; } },
    apiRequest: async (path, options) => { asked.push([path, options.method || 'GET', !!options.whenFree]);
        return [{ id: 'k1', name: 'laptop' }]; } });
require('vm').runInThisContext(js.slice(start, js.indexOf('\n    }\n', start) + 7));
addKey({ preventDefault() {} });
job.look().then((found) => process.stdout.write(JSON.stringify({ asked, found })));
"""


def test_a_key_whose_answer_was_lost_is_looked_for_until_the_vault_has_time():
    """Mutation: not told to wait -> on a busy vault the page says that nobody can tell what became of the key."""
    assert _runs(KEY) == {"asked": [["/users/u1/ssh-keys", "GET", True]], "found": {"id": "k1", "name": "laptop"}}


def test_the_dashboards_one_question_waits_until_the_vault_has_time():
    """Mutation: not told to wait -> on a busy vault the dashboard is an error."""
    assert "apiRequest('/api/dashboard/mine', { silent: true, whenFree: true, list: q," in strip_comments(
        APP_JS.read_text(encoding="utf-8"))


def test_app_js_and_follow_js_wait_for_each_of_these_lists():
    """Mutation: one of them not told to wait -> on a busy vault that page shows an error, or takes busy for none."""
    js = strip_comments(APP_JS.read_text(encoding="utf-8"))
    reads = re.findall(r"apiRequest\(((?:'/(?:temp-creds/list|public-links|receivers)'"
                       r"|'/shares/' \+ shareId \+ '/claims'|`/(?:users|vaults)/[^`/]*/(?:ssh-keys|permissions)`)"
                       r"(?:, \{[^}]*\})?)\)", js)
    writes = [read for read in reads if "method:" in read]
    assert len(reads) - len(writes) == 10 and all("whenFree: true" in read for read in reads if read not in writes), reads
    follow = (APP_JS.parent / "follow.js").read_text(encoding="utf-8")
    assert "const ask = (path) => apiRequest(path, { silent: true, whenFree: true });" in follow


CREDENTIALS = """
let answer = null, shown = null, tempCredTimers = {};
const asked = [];
const container = { replaceChildren: (one) => { shown = one.text; }, set innerHTML(text) { shown = text; } };
const document = { getElementById: (id) => (id === 'active-temp-creds' ? container : null) };
const console = { error() {} }, errorKind = () => '', _el = (_tag, _cls, text) => ({ text });
const tempCredsOfferedKnown = async () => true, parseServerTime = (t) => t, emptyTempCredsState = () => 'none';
const apiRequest = async (path, options) => { asked.push([path, options.whenFree]);
    if (!answer) throw new Error('busy'); return answer; };
let tempCredsAll = [], tempCredsLost = false, tempCredsLimit = 50;
"""


def test_credentials_that_could_not_be_read_are_never_shown_as_none():
    source = (CREDENTIALS + _function("tempCredsNewestFirst") + _function("loadTempCreds") + _function("renderTempCreds")
              + """
(async () => { const out = {};
    await loadTempCreds(); out.lost = shown; renderTempCreds(); out.filtered = shown;
    answer = []; await loadTempCreds(); out.none = shown; out.asked = asked;
    process.stdout.write(JSON.stringify(out)); })();
""")
    out = _runs(source)
    assert "could not be loaded" in out["lost"] and out["filtered"] == out["lost"] and out["none"] == "none"
    assert out["asked"] == [["/temp-creds/list", True]] * 2
