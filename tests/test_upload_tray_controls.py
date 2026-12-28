"""What the upload tray OFFERS for an interrupted upload, and what a refused cancel does.

Two defects were found by running the page, and neither was visible to a pin on the code's shape:

* A zero-knowledge upload sealed as it uploads IS continued by picking the file again -- the resume was
  written and worked when driven by hand -- but the tray asked `!it.isZk` in three separate places, so
  the row showed Cancel alone beside a sentence telling the user to cancel. Cancel destroys the upload.
* `cancel()` never read the status of its DELETE. A refused cancel looked like a cancel, so an upload
  replacing an in-flight one went on to commit while the earlier one was still alive -- and an
  earlier upload that finishes later replaces the newer file by name. The harm is the user's newer
  pick silently overwritten with the older bytes, and nothing was said.

So these tests run the SHIPPED methods -- lifted out of ``app.js`` verbatim -- under Node: the tray
methods against a minimal DOM, and the send loop's tail, the fire point, the cancel and the drop
against a stubbed server that can refuse either DELETE, or both, and then recover. What the browser
draws and sends beyond that is the live lane.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from _fetch_when_free import with_it

pytestmark = pytest.mark.unit

from _js_source import strip_comments  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
APP_JS = ROOT / "static" / "js" / "app.js"


def _method(js: str, head: str) -> str:
    """One method of the upload manager, verbatim, from its head to its closing `},`."""
    start = js.index("    " + head)
    return js[start:js.index("\n    },\n", start) + 7]


def _node(harness: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the shipped tray code must not be skipped"
    # Through stdin as UTF-8: the shipped strings carry an ellipsis and a dash, which must survive.
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.strip(), ("the harness ended without writing its result: a run it was waiting on "
                                 "never settled (parked on a timer or a request nothing released)")
    return json.loads(done.stdout)


CONTINUE = "Paused — click Resume and pick the file again to continue this encrypted upload"
NOT_HERE = "This upload cannot be resumed in this browser. Cancel it and upload the file again."
RESELECT = "Paused — click Resume and re-select the file"


def test_the_tray_offers_the_resume_a_sealed_as_it_uploads_item_can_actually_do():
    js = APP_JS.read_text(encoding="utf-8")
    methods = "".join(_method(js, h) for h in (
        "_canRepick(it) {", "_controlSig(it) {", "_buildControls(el, it) {", "_renderSub(sub, it) {"))
    out = _node("""
const mkEl = () => ({ attrs: {}, children: [], className: '', textContent: '', title: '',
    setAttribute(k, v) { this.attrs[k] = v; }, addEventListener(ev, fn) { this.on = fn; },
    appendChild(c) { this.children.push(c); }, replaceChildren(...c) { this.children = c; } });
const document = { createElement: mkEl, createTextNode: (s) => ({ text: s }) };
const formatBytes = (n) => n + ' B';
const um = {
""" + methods + """
    _percent() { return 0; }, _statusLabel(s) { return s; }, _iconEl(n) { return { icon: n }; },
    pause() {}, cancel(id) { this.cancelledId = id; }, resume(id) { this.resumedId = id; },
};
const look = (it) => {
    const el = mkEl(); um._buildControls(el, it);
    const sub = mkEl(); um._renderSub(sub, it);
    um.resumedId = null;
    const resume = el.children.find(b => b.attrs['data-up-action'] === 'resume');
    if (resume) resume.on();
    return { actions: el.children.map(b => b.attrs['data-up-action'] + (b.textContent ? ':' + b.textContent : '')),
             sig: um._controlSig(it), text: sub.children[0].text, clickResumes: um.resumedId === it.id };
};
const base = { status: 'needs-file', totalSize: 10, error: null };
process.stdout.write(JSON.stringify({
    pipelined: look({ ...base, id: 'p', isZk: true, zkPipelined: true }),
    sealedUpFront: look({ ...base, id: 'l', isZk: true, zkPipelined: false }),
    sealedUpFrontNoFlag: look({ ...base, id: 'n', isZk: true }),
    standard: look({ ...base, id: 's', isZk: false }),
    paused: look({ ...base, id: 'q', status: 'paused', isZk: true, zkPipelined: true }),
}));
""")
    # Sealed as it uploaded: it CAN be continued, so the row offers it, says so, and the button
    # really resumes. (mutation: drop the pipelined case from any ONE of the three gates -> red.)
    p = out["pipelined"]
    assert p["actions"] == ["resume:Resume…", "cancel"], p
    assert p["sig"] == "resume-text,cancel"
    assert p["text"] == CONTINUE and "Cancel it and upload the file again" not in p["text"]
    assert p["clickResumes"] is True
    # Sealed up front, ciphertext not on this device: Cancel only, and the old sentence -- which is
    # true of THIS case and only this one. (mutation: swap the sentences -> red.)
    for key in ("sealedUpFront", "sealedUpFrontNoFlag"):
        legacy = out[key]
        assert legacy["actions"] == ["cancel"] and legacy["sig"] == "cancel", legacy
        assert legacy["text"] == NOT_HERE
    # A Standard upload is unchanged.
    s = out["standard"]
    assert s["actions"] == ["resume:Resume…", "cancel"] and s["sig"] == "resume-text,cancel"
    assert s["text"] == RESELECT
    # And a row that is merely paused is not a re-pick row.
    assert out["paused"]["actions"] == ["resume", "cancel"] and out["paused"]["sig"] == "resume,cancel"


def test_the_three_gates_share_one_answer():
    # They drifted apart once because each asked the question on its own. Now there is one
    # predicate and each gate calls it; none spells `!it.isZk` for itself any more.
    js = APP_JS.read_text(encoding="utf-8")
    for head in ("_controlSig(it) {", "_buildControls(el, it) {", "_renderSub(sub, it) {"):
        body = strip_comments(_method(js, head))
        assert body.count("this._canRepick(it)") == 1, f"{head} does not ask the shared predicate"
        assert "!it.isZk" not in body, f"{head} decides re-pick on its own again"


SERVER = """
const API_BASE = '';
const ZK_RESUME_MAX_FRAMES = 16384;
const state = { currentVault: null };
const log = [];                                  // requests AND toasts, in the order they happened
const server = { refuse: new Set(), stored: new Set(), conflict: new Set(), unreachable: new Set(), stalled: new Set(), onGet: null,
    park: new Set(), parked: new Map(), puts: [], held: null, onInit: null, completes: [],
    told: [] };                                  // what each finish was told
const calls = () => log.filter(e => !e.startsWith('toast'));
const toasts = () => log.filter(e => e.startsWith('toast'));
const signals = [];                              // the signal each request was sent with, in order
const abortable = (p, signal) => !signal ? p : new Promise((res, rej) => {
    const abort = () => { const e = new Error('aborted'); e.name = 'AbortError'; rej(e); };
    if (signal.aborted) return abort();
    signal.addEventListener('abort', abort);
    Promise.resolve(p).then(res, rej);
});
const fetch = (url, opts) => abortable(_fetch(url, opts), opts && opts.signal);
const _fetch = async (url, opts) => {
    const method = (opts && opts.method) || 'GET';
    log.push(method + ' ' + url);
    signals.push(opts && opts.signal);
    if (server.onRequest) await server.onRequest(method, url);
    const sess = url.split('/uploads/')[1] || '';
    if (method === 'DELETE') {
        if (server.unreachable.has(sess)) throw new Error('network');
        if (server.stalled.has(sess)) return new Promise(() => {});      // never answers
        if (server.park.has(sess)) return new Promise(res => server.parked.set(sess, res));  // answered by hand
        if (server.stored.has(sess)) return { ok: false, status: 409,
            json: async () => ({ detail: { code: 'already_stored', file_id: 'F' } }) };
        if (server.conflict.has(sess)) return { ok: false, status: 409, json: async () => ({ detail: 'busy' }) };
        return server.refuse.has(sess) ? { ok: false, status: 500 } : { ok: true, status: 204 };
    }
    if (method === 'GET') {
        if (server.onGet) server.onGet();
        if (server.getFails) return { ok: false, status: 500, json: async () => ({}) };
        return { ok: true, status: 200, json: async () => (server.held || { received_chunks: [0], bytes_received: 10 }) };
    }
    if (method === 'PUT') {
        return server.puts.shift() || { ok: true, status: 200, json: async () => ({ complete: true, bytes_received: 10 }) };
    }
    if (url.endsWith('/complete')) {
        server.told.push(JSON.parse(opts.body));
        if (server.completes.length) return server.completes.shift();
    }
    return { ok: true, status: 200, json: async () => ({}) };
};
const timers = [];                               // the fire point's wait, released by hand
const setTimeout = (fn) => { timers.push(fn); };
const flush = () => { while (timers.length) timers.shift()(); };
const settle = () => new Promise(r => setImmediate(r));
const records = [];
const zkUploadStore = { delete: async (id) => { records.push(id); }, put: async (rec) => { records.push('put ' + rec.sessionId); return { ok: true }; } };
// The question about a name: what it was asked, the answers to come, and whether another window is open.
const questions = [], noted = []; let answers = [], modalOpen = false;
const document = { getElementById: () => null,
    querySelector: (sel) => (sel === '.modal.active' && modalOpen ? {} : null) };
const resolveUploadConflict = async (...asked) => { questions.push(asked); return answers.shift(); };
// Whether the person may replace files now: what the vault answered last, unless a test gives or takes the right.
let mayNow = null; const mayReplaceFilesIn = async (vault, otherwise) => (mayNow === null ? otherwise : mayNow);
const UPLOAD_CHOICES_KEY = 'dv_upload_choices', stored = new Map();
const sessionStorage = { getItem: (k) => (stored.has(k) ? stored.get(k) : null), setItem: (k, v) => stored.set(k, v),
    removeItem: (k) => stored.delete(k) };
let _questions = Promise.resolve();
ASK_IN_TURN
const zkWriteFailureMessage = () => 'not encrypted', ZK_FRAMES_PER_UPLOAD_CHUNK = 2;
const listedHere = () => true, formatBytes = (n) => n + ' B', parseServerTime = (t) => (t ? new Date(t) : null);
const showError = (m) => log.push('toast error ' + m);
const showInfo = (m) => log.push('toast info ' + m);
const showWarning = (m) => log.push('toast warning ' + m);
let loadVaultFiles = async () => {};
// What a finished upload asks of the open folder's list (its own pace is tested in test_long_lists_on_the_page.py).
const filesAfterUpload = (vaultId) => {
    if (state.currentVault && state.currentVault.id === vaultId) loadVaultFiles().catch(() => {});
};
const um = {
    items: new Map(), _landed: [], _aborts: new Set(), preparing: new Map(), _openings: new Map(),
    seq: 100, render() {},
    _vaultHeaders() { return {}; }, _add(id, it) { this.items.set(id, it); },
    run(id) { return (this.lastRun = this._run(id)); },
    async _init(it) { log.push('init'); if (server.onInit) await server.onInit(it); it.sessionId = it.sessionId || 'renewed-sess'; },
    _reselect(id) { log.push('reselect ' + id); },
    noteSkipped(names, place) { noted.push([names, place]); },
%s
};
// An upload with every chunk already on the server: the next thing its run does is the fire point.
const sent = (id, sessionId, extra) => ({ id, order: 50, vaultId: 'V', folderId: null, sessionId, fileName: 'X', file: {}, isZk: false,
    totalChunks: 1, totalSize: 10, received: new Set([0]), lastPut: { complete: true, bytes_received: 10 },
    key: { value: 'a receipt' }, status: 'uploading', cancelled: false, paused: false, ...extra });
// The earlier upload was dropped first (order 1); ours after it (order 2).
const victim = (extra) => sent('v', 'old-sess', { order: 1, ...extra });
// What the tray SHOWED the user when they chose to replace: only these may be cancelled for ours.
const SHOWN = { sessions: ['old-sess', 'a-sess', 'w-sess', 's1', 's2', 's3'], items: ['v', 'q'] };
const chose = () => ({ known: SHOWN });
const ours = (extra) => sent('o', 'new-sess', { order: 2, replaces: chose(), ...extra });
const fresh = (...its) => { log.length = 0; records.length = 0; timers.length = 0; um._landed = []; um._aborts = new Set(); um.seq = 100;
    server.refuse = new Set(); server.stored = new Set(); server.conflict = new Set(); server.unreachable = new Set(); server.stalled = new Set(); server.onGet = null;
    server.park = new Set(); server.parked = new Map(); server.puts = []; server.held = null;
    server.onInit = null; server.completes = []; server.told = []; noted.length = 0; server.onRequest = null; signals.length = 0; server.getFails = false;
    um.items = new Map(its.map(it => [it.id, it])); };
const row = (id) => { const it = um.items.get(id);
    return it ? { status: it.status, cancelled: it.cancelled, error: it.error || null } : null; };
const halted = (id) => { const it = um.items.get(id); return !!(it && it.cancelled && it.paused); };
const snap = () => ({ log: log.slice(), records: records.slice(), v: row('v'), o: row('o') });
const out = {};
(async () => {
%s
    process.stdout.write(JSON.stringify(out));
})().catch(e => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
"""

LIFTED = ("async _run(id) {", "async _serverHoldsAll(it) {", "async _fireReplacement(it) {",
          "async _dropReplacement(it, message) {", "async _endedBy(r, it) {", "async cancel(id, forReplacement) {",
          "_nameKeys(it) {", "_sameName(a, b) {", "_samePlace(a, b) {", "_holdsName(o) {",
          "_sameNameRows(probe) {", "_earlier(o, it) {", "_liveRivals(it) {",
          "_noteLanded(it, epoch) {", "_landedSince(it) {",
          "_knownFrom(rows) {", "_isKnown(it, o) {", "_adoptRivals(it) {", "_rivalsToCancel(it) {",
          "async _abandonSession(it) {", "resume(id) {", "reset() {", "_canRepick(it) {", "_controlSig(it) {",
          "_start(it) {", "_rowForPick(was) {",
          # the run's account: every request and every toast on the run's path asks it
          "_stale(it) {", "_send(it, url, opts, onBehalfOf, wanted) {", "_signedOutError() {", "_signedOut(err, it) {", "_say(it, fn) {",
          "async _persistResume(it) {", "_cancelRefused(it) {",
          "_refusal(answer, sentence) {", "async _placeIsGone(it, reason) {",
          "_fileAtHand(it) {", "async _cannotRead(it) {",
          # a name that another file has after all
          "_mayReplace(it) {", "_choices() {", "_writeChoices(all) {", "_keepChoice(it) {", "_choiceKept(sessionId) {",
          "_forgetChoices(which) {", "async _overdue(it) {", "_nameIsTaken(it, refusal) {", "_standingWords(it) {",
          "async choose(id, byItself) {", "async _answered(it, answer) {", "_freeName(it, base) {",
          "async _keepBoth(it) {", "async _ownName(it) {", "async _giveName(it, name) {")

DEL_OLD, DEL_NEW = "DELETE /vaults/V/uploads/old-sess", "DELETE /vaults/V/uploads/new-sess"
COMPLETE = "POST /vaults/V/uploads/new-sess/complete"
DROPPED = 'toast error Could not cancel the earlier upload of "X"; the new copy was not uploaded.'
# Said only AFTER a commit that succeeded -- never at the step that cancels, which comes before it.
REPLACED = 'toast info The earlier upload of "X" was replaced by this one.'
REPLACED_2 = 'toast info 2 earlier uploads of "X" were replaced by this one.'
CANCELLED_2 = 'toast info 2 earlier uploads of "X" were cancelled.'
WARN_OTHER = 'toast warning Another upload of "X" is still in progress. When it is through, it asks you what to do with it.'
REFUSED_ROW = "Could not cancel this upload — the server did not confirm it. Try again."
# ... and when it was a newer upload asking, not the user, the row does not report a cancel they never made.
REPLACER_REFUSED_ROW = ("A newer upload of this name tried to replace this one, but the server did not "
                        "confirm the cancel.")
STRANDED_ROW = ("Not uploaded, but its data could not be removed from the server — "
                "Cancel to remove it, or Resume to try replacing again.")
DROPPED_ANOTHER = ('toast error Another earlier upload of "X" could not be cancelled and is still in progress, '
                   'so the new copy was not uploaded.')
REMOVING_ROW = "Not uploaded — removing its data from the server…"
CANCELLED_ONLY = 'toast info The earlier upload of "X" was cancelled.'


def _server(methods: str, scenarios: str) -> str:
    js = APP_JS.read_text(encoding="utf-8")
    own = "".join(js[js.index(head):js.index("\n}\n", js.index(head)) + 3]
                  for head in ("function askInTurn(ask) {", "function uniqueUploadName(name, existing) {",
                               "function isCodedCryptoError(e) {", "async function cannotReadFile(file, at) {"))
    own += js[js.index("const VAULT_NOT_REACHED ="):js.index("';\n", js.index("const FILE_NOT_READ =")) + 3]
    return SERVER.replace("ASK_IN_TURN\n", own) % (methods, scenarios)


def _serve(scenarios: str, extra=()) -> dict:
    """Run `scenarios` against the shipped methods in LIFTED (plus any `extra` heads). Whatever happens in them, the
    uploader asks for no file's deletion: the server replaces a file in the step that stores the new one."""
    js = APP_JS.read_text(encoding="utf-8")
    out = _node(_server("".join(_method(js, h) for h in LIFTED + tuple(extra)), scenarios))
    assert "/files/" not in json.dumps(out), out
    return out


def test_a_cancel_the_server_refused_drops_the_replacement_by_name_and_never_commits():
    out = _serve("""
    for (const [key, how] of [['refused', 'refuse'], ['network', 'unreachable']]) {
        fresh(victim(), ours()); server[how].add('old-sess');
        await um._run('o'); out[key] = snap();
    }
    fresh(victim(), ours()); await um._run('o'); out.confirmed = snap();
    fresh(sent('n', null)); out.noSession = await um.cancel('n');
    out.noSuchItem = await um.cancel('nope');
    """)
    for key in ("refused", "network"):
        r = out[key]
        # The victim's cancel was not confirmed, so the run STOPS: no commit. The earlier upload is
        # alive and would later overwrite this one by name. (mutation: skip the drop path -> the
        # commit is in the log -> red.)
        assert COMPLETE not in r["log"], r
        # Said by name, and said BEFORE our own session is removed: that DELETE is a round trip
        # with no bound on it. (mutation: say it after -> red on the order.)
        assert r["log"] == [DEL_OLD, DROPPED, DEL_NEW], r
        # The victim's row STAYS, as an error, with its saved record -- that record is still what
        # could continue it. (mutation: drop the status check -> row and record thrown away -> red.)
        # (mutation: report it as the user's own cancel again -> red.)
        assert r["v"] == {"status": "error", "cancelled": False, "error": REPLACER_REFUSED_ROW}, r
        # OUR upload is what is dropped.
        assert r["o"] is None
    ok = out["confirmed"]
    assert ok["log"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED] and ok["v"] is None and ok["o"]["status"] == "done", ok
    # Nothing to cancel on the server is a cancel that worked.
    assert out["noSession"] is True and out["noSuchItem"] is True


def test_already_gone_is_gone():
    js = APP_JS.read_text(encoding="utf-8")
    harness = (_server("".join(_method(js, h) for h in LIFTED), """
    fresh(victim(), ours()); await um._run('o'); out.gone = snap();
    """)).replace("server.refuse.has(sess) ? { ok: false, status: 500 }",
                  "sess === 'old-sess' ? { ok: false, status: 404 }")
    gone = _node(harness)["gone"]
    # (mutation: 404 no longer counts -> the replacement is dropped -> red.)
    assert gone["log"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED] and gone["v"] is None, gone


def test_a_retry_after_BOTH_cancels_were_refused_never_commits_past_a_live_victim():
    # The two DELETEs go out moments apart, so the fault that refuses the victim's refuses ours too.
    # That leaves OUR row in the tray, offering Resume, beside the victim's -- and the victim is now
    # in 'error'. The fire point used to pass an errored victim over, so that Resume committed
    # straight past a victim whose server session was still open.
    out = _serve("""
    fresh(victim(), ours()); server.refuse.add('old-sess'); server.refuse.add('new-sess');
    await um._run('o'); out.first = snap();
    log.length = 0; um.resume('o'); await um.lastRun; out.retryStillDown = snap();   // the user clicks Resume
    log.length = 0; server.refuse.clear();
    um.resume('o'); await um.lastRun; out.retryRecovered = snap();            // ... and again, later
    """)
    first = out["first"]
    assert first["log"] == [DEL_OLD, DROPPED, DEL_NEW] and COMPLETE not in first["log"], first
    assert first["v"]["status"] == "error"
    # Our row stays, because our data is still on the server, and says what is true of it.
    assert first["o"] == {"status": "error", "cancelled": False, "error": STRANDED_ROW}, first
    assert first["records"] == []
    # THE RETRY. The victim is in 'error' with a live session: it is cancelled AGAIN, not passed
    # over; refused again, so dropped again, by name again, and nothing is committed.
    # (mutation: restore the errored-victim skip -> the log is [COMPLETE] -> red.)
    again = out["retryStillDown"]
    assert again["log"] == [DEL_OLD, DROPPED, DEL_NEW], again
    assert again["v"]["status"] == "error" and again["o"]["error"] == STRANDED_ROW
    # The server recovers: now the victim really is cancelled FIRST, and only then the commit.
    healed = out["retryRecovered"]
    assert healed["log"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED], healed
    assert healed["v"] is None and healed["o"]["status"] == "done"


def test_our_own_cancel_that_never_answers_still_says_what_happened_and_never_commits():
    # The other shape of the same fault, seen live: the DELETE for OUR session is not refused, it
    # simply never comes back (fetch has no timeout). The message used to wait on that round trip,
    # so the tray showed two rows for one name and not a word about either.
    out = _serve("""
    fresh(victim(), ours()); server.refuse.add('old-sess'); server.stalled.add('new-sess');
    um._run('o');                                          // never settles: not awaited
    await settle(); await settle();
    out.stalled = snap(); out.halted = halted('o');
    """)
    r = out["stalled"]
    # Said already, by name, with our DELETE still outstanding. (mutation: say it after -> the log
    # ends at the DELETE and there is no message at all -> red.)
    assert r["log"] == [DEL_OLD, DROPPED, DEL_NEW], r
    assert COMPLETE not in r["log"]
    # The victim's row says its cancel failed. OURS already says what happened to it -- set BEFORE
    # the round trip, not after: it used to read "Uploading 100%" with Pause and Cancel for as long
    # as the DELETE took, which here is for ever. It is marked cancelled and halted as well, so
    # neither the send loop nor the fire point can carry it to a commit if Resume is clicked.
    # (mutation: set the row's state after the await again -> 'uploading' here -> red.)
    assert r["v"] == {"status": "error", "cancelled": False, "error": REPLACER_REFUSED_ROW}, r
    assert r["o"] == {"status": "error", "cancelled": True, "error": REMOVING_ROW} and out["halted"] is True, r
    assert r["records"] == []


def test_which_victims_are_cancelled_and_which_are_passed_over():
    out = _serve("""
    fresh(victim({ status: 'error', sessionId: null }), ours()); await um._run('o'); out.erroredNoSession = snap();
    fresh(victim({ status: 'error', cancelled: true, sessionId: null }), ours()); await um._run('o'); out.alreadyCancelled = snap();
    fresh(ours()); await um._run('o'); out.goneFromTray = snap();
    fresh(victim({ status: 'done' }), ours()); um._noteLanded(um.items.get('v')); await um._run('o'); out.landed = snap();
    // A row's `order` and a landing's stamp are minted from ONE counter, and that is the whole of
    // how "landed after our drop" is known. So here ours is minted FROM the counter -- the last
    // row the tray made -- and the landing follows at once, with nothing minted in between.
    fresh(victim({ status: 'done' })); um.items.set('o', ours({ order: ++um.seq }));
    um._noteLanded(um.items.get('v')); await um._run('o'); out.landedRightAfterOurDrop = snap();
    // ... but one that landed BEFORE ours was dropped is the committed file the user chose to replace.
    fresh(victim({ status: 'done' }), ours({ order: 900, replaces: chose() }));
    um._noteLanded(um.items.get('v')); await um._run('o'); out.landedBeforeOurDrop = snap();
    fresh(victim({ status: 'paused', paused: true }), ours()); await um._run('o'); out.paused = snap();
    fresh(victim({ status: 'needs-file', file: null, restored: true, order: 7000 }), ours()); await um._run('o'); out.waiting = snap();
    """)
    # An errored upload that never opened a session can still be resumed into one: its row goes.
    e = out["erroredNoSession"]
    assert e["log"] == [CANCELLED_ONLY, COMPLETE, REPLACED] and e["v"] is None, e
    # Already cancelled (its session is gone and it can never run again), or no longer in the tray.
    for key in ("alreadyCancelled", "goneFromTray"):
        assert out[key]["log"] == [COMPLETE], out[key]
    assert out["alreadyCancelled"]["v"]["cancelled"] is True
    # Finished first: the landed file stands and OUR copy is dropped.
    landed = out["landed"]
    assert COMPLETE not in landed["log"] and DEL_OLD not in landed["log"], landed
    assert landed["log"][0].startswith('toast error "X" was already uploaded by the earlier transfer')
    assert landed["log"][1:] == [DEL_NEW] and landed["o"] is None
    # A landing must be stamped with a NEW tick of the counter, not the current one: stamped with
    # the current one it equals the `order` of the row minted last, reads as "not after", and a
    # chosen replacement commits past the file that landed first. Every other case here hand-picks
    # orders far from the counter, which is how that survived. (mutation: `at: this.seq` -> red.)
    right_after = out["landedRightAfterOurDrop"]
    assert COMPLETE not in right_after["log"] and right_after["log"][1:] == [DEL_NEW], right_after
    assert right_after["log"][0].startswith('toast error "X" was already uploaded by the earlier transfer')
    assert out["landedBeforeOurDrop"]["log"] == [COMPLETE], out["landedBeforeOurDrop"]
    # Paused, or waiting for its file (rebuilt from the server, so its `order` says nothing): live.
    for key in ("paused", "waiting"):
        assert out[key]["log"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED] and out[key]["v"] is None, out[key]


def test_a_replacement_the_user_cancelled_fires_nothing_on_its_way_out():
    # Its row keeps Cancel for the whole of the fire step, and the step can wait many seconds on a
    # victim that is finalising. A replacement cancelled in that window used to go on and cancel
    # the victim anyway -- on behalf of an upload the user had just withdrawn.
    out = _serve("""
    for (const [key, refuseOurs] of [['cancelled', false], ['cancelRefused', true]]) {
        fresh(victim({ status: 'completing' }), ours());
        if (refuseOurs) server.refuse.add('new-sess');
        const running = um._run('o');
        await settle();                                   // parked in the wait on the victim
        out[key + 'Parked'] = timers.length;
        await um.cancel('o');                             // the user clicks Cancel on OUR row
        um.items.get('v').status = 'uploading';           // the victim's commit did not land
        flush(); await running;
        out[key] = snap();
    }
    // ... and withdrawn while the run was still confirming what the server holds.
    fresh(victim(), ours({ lastPut: null }));
    server.onGet = () => { um.items.get('o').cancelled = true; };
    await um._run('o'); out.whileConfirming = snap();
    """)
    for key in ("cancelled", "cancelRefused"):
        r = out[key]
        assert out[key + "Parked"] == 1, "the run never reached the wait, so this proved nothing"
        # Only OUR session was touched. (mutation: remove the re-check after the wait -> the
        # victim's DELETE is in the log -> red. For the refused half: read only `cancelled` -> red.)
        assert r["log"][0] == DEL_NEW and DEL_OLD not in r["log"] and COMPLETE not in r["log"], r
        assert r["v"] == {"status": "uploading", "cancelled": False, "error": None}, r
    assert out["cancelled"]["o"] is None
    assert out["cancelRefused"]["o"]["status"] == "error"
    b = out["whileConfirming"]
    assert b["log"] == ["GET /vaults/V/uploads/new-sess"], b     # no cancel, no commit


def test_a_row_rebuilt_under_a_new_id_is_still_cancelled():
    # Every row that is waiting for its file is deleted and re-added under a NEW id each time the
    # tray refreshes from the server -- after every commit, and whenever the window regains focus.
    # An id noted when the file was dropped then finds nothing, "gone from the tray" reads as
    # cancelled, and the replacement commits past a session that is as alive as ever.
    out = _serve("""
    const rekey = (from, to) => { const it = um.items.get(from); um.items.delete(from);
        um.items.set(to, { ...it, id: to, order: ++um.seq }); };
    const waiting = (id, sess) => sent(id, sess, { status: 'needs-file', file: null, restored: true, order: 60 });
    // Re-keyed between the drop and the fire point (here: while the run confirms what the server holds).
    fresh(waiting('k1', 'old-sess'), ours({ lastPut: null }));
    server.onGet = () => rekey('k1', 'k2');
    await um._run('o'); out.beforeFire = snap(); out.beforeFireRows = [...um.items.keys()];
    // Re-keyed DURING the fire step's wait on another rival that is finalising.
    fresh(sent('a', 'a-sess', { order: 1, status: 'completing' }), waiting('k1', 'old-sess'), ours());
    const running = um._run('o');
    await settle(); out.parked = timers.length;
    rekey('k1', 'k2'); um.items.get('a').status = 'uploading';
    flush(); await running; out.duringWait = snap(); out.duringWaitRows = [...um.items.keys()];
    """)
    # (mutation: resolve the rivals once, before the loop, and look them up by id -> the re-keyed
    # row is never cancelled and the log is the commit alone -> red.)
    b = out["beforeFire"]
    assert b["log"] == ["GET /vaults/V/uploads/new-sess", DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED], b
    assert out["beforeFireRows"] == ["o"]
    assert out["parked"] == 1, "the run never reached the wait, so this proved nothing"
    d = out["duringWait"]
    assert d["log"] == ["DELETE /vaults/V/uploads/a-sess", DEL_OLD, CANCELLED_2, COMPLETE, REPLACED_2], d
    assert out["duringWaitRows"] == ["o"]


def test_a_stored_file_is_left_to_the_server_and_named_in_the_finish():
    # One name, held twice: a stored file AND an upload still in flight. The upload is cancelled from here; the file is
    # replaced by the server, in the step that stores the new one. Deleted from here first, it was gone when that step
    # was then refused, or never answered.
    # (mutations: the page deletes the file again -> _serve is red; "replaces" left out of the finish -> red.)
    out = _serve("""
    const both = (extra) => fresh(victim(), ours({ mayReplace: ['F'], ...extra }));
    const told = () => server.told.slice();
    both(); await um._run('o'); out.ok = { ...snap(), told: told() };
    both(); server.refuse.add('old-sess'); await um._run('o'); out.cancelRefused = snap();
    both(); server.completes = [{ ok: false, status: 507, json: async () => ({ detail: 'no room' }) }];
    await um._run('o'); out.refused = snap();
    fresh(ours({ replaces: null })); await um._run('o'); out.nothingChosen = told();
    """)
    assert out["ok"]["log"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED], out["ok"]
    assert out["ok"]["told"] == [{"replaces": ["F"]}]
    # Nobody was asked about a file: the finish says that none may be replaced.
    assert out["nothingChosen"] == [{"replaces": "none"}]
    assert out["cancelRefused"]["log"] == [DEL_OLD, DROPPED, DEL_NEW] and out["cancelRefused"]["o"] is None
    assert out["refused"]["o"] == {"status": "error", "cancelled": False, "error": "no room"}, out["refused"]


TAKEN = """
    const standing = [{ id: 'G', size: 20, modified: null, modified_by_name: 'olga' }];
    const taken = (how) => ({ ok: false, status: 409, json: async () => ({ detail: 'Another file with that name is in '
        + 'this folder now.', reason: 'name_taken', can_replace: true, standing, ...how }) });
    const shows = () => { const it = um.items.get('o'); return it && { name: it.fileName, status: it.status,
        may: it.mayReplace, session: it.sessionId, renamed: !!it.renamed }; };
    const through = async () => { for (let k = 0; k < 8; k++) await settle(); await um.lastRun; };
    const rest = async () => { await through(); return { ...shows(), log: log.slice(), told: server.told.slice() }; };
    state.currentVault = { id: 'V' }; state.currentFolderId = null;
    state.currentFiles = [{ id: 'G', name: 'X', type: 'file' }, { id: 'H', name: 'X - 1', type: 'file' }];
"""


def test_a_name_taken_meanwhile_is_asked_about_and_nothing_is_sent_twice():
    out = _serve(TAKEN + """
    const say = async (answer, refused, extra) => {
        fresh(ours({ replaces: null, mayReplace: ['F'], ...extra })); server.completes = [].concat(refused || taken());
        answers = [].concat(answer); questions.length = 0;
        await um._run('o'); const r = await rest(); return { ...r, asked: questions.slice() }; };
    out.replace = await say({ action: 'overwrite', name: 'X' });
    out.again = await say([{ action: 'overwrite', name: 'X' }, { action: 'skip', closed: true }], [taken(), taken()]);
    out.rename = await say({ action: 'rename', name: 'Y' });
    out.both = await say({ action: 'autorename', name: 'whatever' }, [taken(), taken(), taken()]);
    out.skip = await say({ action: 'skip' }); out.skipped = noted.slice();
    out.closed = await say({ action: 'skip', closed: true });
    out.mayNot = await say({ action: 'overwrite', name: 'X' }, taken({ can_replace: false, standing: [] }));
    out.busy = await (async () => { modalOpen = true; const r = await say({ action: 'overwrite', name: 'X' });
        modalOpen = false; answers = [{ action: 'overwrite', name: 'X' }]; await um.choose('o'); return [r, await rest()]; })();
    out.elsewhere = await (async () => { state.currentVault = { id: 'W' }; const r = await say({ action: 'overwrite' });
        state.currentVault = { id: 'V' }; return r; })();
    out.chat = await say([], taken(), { watch: () => {} });
    """)
    # Replaced after the second question: exactly the file it was about, in the session that is there.
    # (mutations: the first answer's ids sent again; the session opened anew -> red.)
    r = out["replace"]
    assert r["log"] == [COMPLETE, COMPLETE] and r["status"] == "done", r
    assert r["told"] == [{"replaces": ["F"]}, {"replaces": ["G"]}], r
    assert r["asked"] == [["X", "X - 2", "taken", {"words": "20 B by olga", "canReplace": True, "others": [],
                                                   "mayNot": False, "wasThere": False, "brought": False}]], r
    # Taken once more: asked once more, never replaced unasked.
    again = out["again"]
    assert again["status"] == "asks" and len(again["asked"]) == 2 and again["may"] == [], again
    # Another name: the finish carries it, and what may be replaced is nothing again.
    assert out["rename"]["told"][1] == {"replaces": "none", "new_name": {"file_name": "Y"}}, out["rename"]
    assert out["rename"]["name"] == "Y" and out["rename"]["status"] == "done"
    # "Keep both" goes on to the next free name by itself. (mutation: ask each time -> three questions -> red.)
    both = out["both"]
    assert [t.get("new_name") for t in both["told"]] == [
        None, {"file_name": "X - 2"}, {"file_name": "X - 3"}, {"file_name": "X - 4"}], both
    assert len(both["asked"]) == 1 and both["name"] == "X - 4" and both["status"] == "done", both
    # "Skip" takes the upload back; closing the window does not: the row waits, with its bytes on the server.
    assert out["skip"]["log"] == [COMPLETE, DEL_NEW] and out["skipped"] == [[["X"], {"vaultId": "V", "folderId": None}]]
    assert out["closed"]["log"] == [COMPLETE] and out["closed"]["session"] == "new-sess", out["closed"]
    assert out["closed"]["status"] == "asks"
    # Somebody who may not replace, or not see, what stands there: the choice does nothing.
    assert out["mayNot"]["log"] == [COMPLETE] and out["mayNot"]["status"] == "asks", out["mayNot"]
    # Another window is open, or another vault: the row waits for its own button.
    first, then = out["busy"]
    assert first["asked"] == [] and first["status"] == "asks" and then["status"] == "done", out["busy"]
    assert out["elsewhere"]["asked"] == [] and out["elsewhere"]["status"] == "asks"
    # A file for a chat message: never asked about, never replaces.
    assert out["chat"]["asked"] == [] and out["chat"]["name"] == "X - 2" and out["chat"]["status"] == "done", out["chat"]


def test_an_answer_for_all_counts_for_the_rows_that_wait_now():
    out = _serve(TAKEN + """
    const waits = (id, extra) => sent(id, id + '-sess', { status: 'asks', standing: [{ id: 'of-' + id, size: 1 }],
        canReplace: true, mayReplace: [], ...extra });
    const all = async (answer) => { answers = [answer]; questions.length = 0; await um.choose('o'); await through();
        return { asked: questions.length, rows: [...um.items.values()].map((it) => [it.id, it.status, it.mayReplace]) }; };
    fresh(waits('o'), waits('p'), waits('q', { canReplace: false }), sent('r', 'r-sess', { status: 'error' }));
    out.replace = await all({ action: 'overwrite', applyAll: true });
    fresh(waits('o'), waits('p')); out.one = await all({ action: 'overwrite', applyAll: false });
    fresh(waits('o'), waits('p')); out.skip = await all({ action: 'skip', applyAll: true });
    fresh(waits('o'), waits('p')); out.signedOut = await (async () => {
        answers = [{ then: (done) => { um.reset(); done({ action: 'overwrite' }); } }]; await um.choose('o');
        return [log.slice(), um.items.size]; })();
    """)
    # (mutation: "all" also for a row that may not replace, or that does not wait -> red.)
    assert out["replace"] == {"asked": 1, "rows": [["o", "done", ["of-o"]], ["p", "done", ["of-p"]], ["q", "asks", []],
                                                   ["r", "error", None]]}, out["replace"]
    assert [r[1] for r in out["one"]["rows"]] == ["done", "asks"], out["one"]
    assert out["skip"] == {"asked": 1, "rows": []}, out["skip"]
    assert out["signedOut"] == [[], 0], out["signedOut"]


def test_the_question_goes_by_the_right_the_person_has_as_it_opens():
    """Refused for the right alone, the file is the one they were shown, not another; with a second one beside it, it
    is. Given the right meanwhile, they are offered Replace without a reload; taken away, no longer."""
    out = _serve(TAKEN + """
    const refused = () => taken({ can_replace: false });
    fresh(ours({ replaces: null, mayReplace: ['G'] })); server.completes = [refused()]; mayNow = false;
    answers = [{ action: 'skip', closed: true }]; questions.length = 0;
    await um._run('o'); out.may_not = { ...(await rest()), asked: questions.at(-1)[3] };
    mayNow = true; answers = [{ action: 'overwrite', name: 'X' }];
    await um.choose('o'); out.given = { ...(await rest()), asked: questions.at(-1)[3] };
    fresh(ours({ replaces: null, mayReplace: ['G'] })); mayNow = false;
    server.completes = [taken({ can_replace: false, standing: [standing[0], { ...standing[0], id: 'H' }] })];
    answers = [{ action: 'skip', closed: true }]; await um._run('o');
    out.a_second = { ...(await rest()), asked: questions.at(-1)[3] };
    fresh(ours({ replaces: null, mayReplace: ['G'] })); server.completes = [refused()]; mayNow = null;
    answers = [{ action: 'skip', closed: true }]; await um._run('o');           // no answer: the refusal's own word
    out.no_answer = { ...(await rest()), asked: questions.at(-1)[3] };
    fresh(ours({ replaces: null, mayReplace: [] })); server.completes = [taken()]; mayNow = false;
    answers = [{ action: 'overwrite', name: 'X' }]; await um._run('o');
    out.taken_away = { ...(await rest()), asked: questions.at(-1)[3] };
    """)
    asked = lambda key: [out[key]["asked"][k] for k in ("canReplace", "mayNot", "wasThere")]  # noqa: E731
    # (mutations: the refusal's word kept -> given red; every refusal called another file -> may_not red.)
    assert asked("a_second") == [False, True, False], out["a_second"]
    assert asked("no_answer") == [False, True, True], out["no_answer"]
    assert asked("may_not") == [False, True, True] and out["may_not"]["status"] == "asks", out["may_not"]
    assert asked("given") == [True, False, True] and out["given"]["told"][1:] == [{"replaces": ["G"]}], out["given"]
    assert asked("taken_away") == [False, True, False] and out["taken_away"]["status"] == "asks", out["taken_away"]
    assert out["taken_away"]["told"] == [{"replaces": "none"}], "replaced without the right"


def test_what_the_person_chose_is_kept_by_the_uploads_session_and_only_until_it_is_spent():
    out = _serve(TAKEN + """
    const kept = () => JSON.parse(stored.get(UPLOAD_CHOICES_KEY) || '{}');
    um._keepChoice(ours({ mayReplace: ['F'] })); um._keepChoice(sent('n', 'free-sess', { mayReplace: [] }));
    um._keepChoice(sent('u', 'unsure-sess', { unsure: true, mayReplace: [] }));
    um._keepChoice(sent('p', null, { mayReplace: ['P'] }));
    out.kept = kept();
    out.rebuilt = ['new-sess', 'free-sess', 'unsure-sess', 'never-heard-of'].map((id) => um._choiceKept(id));
    // The name was taken after all: the choice is spent, and a row built again asks as one that is not known.
    fresh(ours({ replaces: null, mayReplace: ['F'] })); server.completes = [taken()];
    answers = [{ action: 'skip', closed: true }]; await um._run('o'); await through(); out.spent = kept();
    // ... chosen again, it is kept again.
    answers = [{ action: 'overwrite', name: 'X' }]; server.completes = [taken()];
    const upTo = um._start; um._start = () => {}; await um.choose('o'); um._start = upTo; out.again = kept();
    // A row that is not known replaces nothing, and is asked about as a file that was there.
    fresh(ours({ replaces: null, unsure: true, mayReplace: [] })); server.completes = [taken()];
    answers = [{ action: 'skip', closed: true }]; questions.length = 0;
    await um._run('o'); out.unsure = { ...(await rest()), asked: questions[0][3].wasThere };
    um._forgetChoices((id, k) => k.vault === 'V'); out.empty = stored.has(UPLOAD_CHOICES_KEY);
    stored.set(UPLOAD_CHOICES_KEY, 'not JSON'); out.broken = um._choiceKept('new-sess');
    """)
    # Ids alone: no name is kept.
    first = {"new-sess": {"vault": "V", "files": ["F"]}, "free-sess": {"vault": "V", "files": []}}
    assert out["kept"] == first, out["kept"]
    unknown = {"mayReplace": [], "unsure": True}
    assert out["rebuilt"] == [{"mayReplace": ["F"]}, {"mayReplace": []}, unknown, unknown], out["rebuilt"]
    assert out["spent"] == {"free-sess": first["free-sess"]}, out["spent"]
    assert out["again"]["new-sess"] == {"vault": "V", "files": ["G"]}, out["again"]
    assert out["unsure"]["told"] == [{"replaces": "none"}] and out["unsure"]["asked"] is True, out["unsure"]
    assert out["empty"] is False and out["broken"] == unknown


def test_the_answer_for_all_counts_only_for_the_rows_the_window_shows():
    """The window lists the other rows that wait in the folder as it opens. One that begins to wait behind it, waits in
    another folder or vault, or has another file in its way by the time of the answer was not shown, and asks for
    itself; and none asks a second time while the answer is being carried out."""
    out = _serve(TAKEN + """
    const waits = (id, extra) => sent(id, id + '-sess', { status: 'asks', standing: [{ id: 'of-' + id, size: 1 }],
        canReplace: true, mayReplace: [], fileName: id, ...extra });
    const answered = (meanwhile) => ({ then: (done) => { meanwhile(); done({ action: 'overwrite', applyAll: true }); } });
    const rows = () => Object.fromEntries([...um.items.values()].map((it) => [it.id, [it.status, it.mayReplace]]));
    fresh(waits('o'), waits('p'), waits('folder', { folderId: 'D' }), waits('vault', { vaultId: 'W' }), waits('q'));
    answers = [answered(() => { const late = waits('late'); um.items.set('late', late);
        um.items.get('q').standing = [{ id: 'another', size: 2 }]; })]; questions.length = 0;
    await um.choose('o'); await through();
    out.shown = questions.slice(); out.rows = rows();
    fresh(waits('o'), waits('p')); questions.length = 0; answers = [{ action: 'overwrite', applyAll: true }];
    await Promise.all([um.choose('o'), um.choose('p')]); await through(); out.once = [questions.length, rows()];
    """)
    # (mutations: every row that waits when the answer comes; those of every folder; the next question before the
    # answer is carried out -> red.)
    assert out["shown"] == [["o", "o - 1", "taken", {"words": "1 B", "canReplace": True, "others": [
        {"name": "p", "words": "1 B", "canReplace": True}, {"name": "q", "words": "1 B", "canReplace": True}],
        "mayNot": False, "brought": False}]], out
    assert out["rows"] == {"o": ["done", ["of-o"]], "p": ["done", ["of-p"]], "folder": ["asks", []],
                           "vault": ["asks", []], "q": ["asks", []], "late": ["asks", []]}, out["rows"]
    assert out["once"] == [1, {"o": ["done", ["of-o"]], "p": ["done", ["of-p"]]}], out["once"]


ZK_NAMES = """
    const sealedAs = (name, id, epoch) => `${name} for ${id} at ${epoch}`;
    globalThis.eccLib = () => ({ encryptName: async (name, dek, vault, what, epoch, id) => sealedAs(name, id, epoch),
        decryptName: async (sealed) => sealed.split(' for ')[0], nameBlindIndex: async (name) => 'index of ' + name });
    globalThis.zkGetWriteDek = globalThis.zkGetVaultDek = async () => 'key';
    globalThis.zkUploadNameCandidates = async (lib, name) => ['index of ' + name, 'older index of ' + name];
    zkUploadStore.schemaVersion = () => 1; const kept = [];
    zkUploadStore.put = async (record) => { kept.push(record); return { ok: true }; };
    const zk = (extra) => ours({ replaces: null, isZk: true, clientFileId: 'obj', zkKeyVersion: 3, zkPipelined: true,
        frameMacs: [], zkStream: { resumeState: () => ({}) }, encName: sealedAs('X', 'obj', 3), nameBi: 'index of X',
        nameBiCandidates: ['index of X'], ...extra });
"""


def test_another_name_in_a_zero_knowledge_vault_is_told_with_its_own_index():
    """The server tells names apart by the index alone: with the old one, the file would stand under its new name and
    be taken for the old."""
    out = _serve(TAKEN + ZK_NAMES + """
    fresh(zk({ mayReplace: ['F'] })); server.completes = [taken()]; answers = [{ action: 'rename', name: 'Y' }];
    await um._run('o'); out.renamed = await rest(); out.kept = kept.at(-1);
    // Rebuilt after a reload, the row shows a placeholder: the question and the free name are about its own name.
    fresh(zk({ restored: true, fileName: '(encrypted upload)' })); server.completes = [taken()]; questions.length = 0;
    answers = [{ action: 'autorename' }]; await um._run('o'); out.rebuilt = await rest(); out.asked = questions.slice();
    """, extra=("_resumeRecord(it) {",))
    new = {"enc_name": "Y for obj at 3", "name_bi": "index of Y",
           "name_bi_candidates": ["index of Y", "older index of Y"]}
    assert out["renamed"]["told"] == [{"file_id": "obj", "replaces": ["F"]},
                                      {"file_id": "obj", "replaces": "none", "new_name": new}], out["renamed"]
    # ... and so does the record a reload goes on from.
    assert (out["kept"]["encName"], out["kept"]["nameBi"]) == ("Y for obj at 3", "index of Y"), out["kept"]
    assert out["asked"][0][:2] == ["X", "X - 2"], out["asked"]
    assert out["rebuilt"]["told"][1]["new_name"]["name_bi"] == "index of X - 2", out["rebuilt"]


def test_what_an_answer_carries_to_the_server():
    out = _serve(TAKEN + """
    const asks = (id, extra) => sent(id, id + '-sess', { status: 'asks', standing, canReplace: true, mayReplace: ['F'],
        ...extra });
    const answered = async (answer, ...rows) => { fresh(...rows); answers = [answer]; questions.length = 0;
        await um.choose('o'); return rest(); };
    // Two files have the name, sealed under different keys: both are named, or the server asks for ever.
    out.both = await answered({ action: 'overwrite' },
        asks('o', { standing: [{ id: 'G', size: 1 }, { id: 'I', size: 2 }] }));
    // The later answer counts when two rows of one name meet at the finish.
    const seq = um.seq; await answered({ action: 'overwrite' }, asks('o', { askedAt: 1 }));
    out.later = um.items.get('o').askedAt > 100;
    // A name typed for one file is for that file alone.
    out.rename = await answered({ action: 'rename', name: 'Y', applyAll: true },
        asks('o'), asks('p', { fileName: 'P' }));
    out.other = [um.items.get('p').fileName, um.items.get('p').status];
    // A row in the tray has "X - 2" already.
    out.free = await answered({ action: 'autorename' }, asks('o'),
        sent('p', 'p-sess', { fileName: 'X - 2', status: 'asks' }));
    // Taken away while the answers are carried out: not sent.
    const away = asks('p'), first = um._answered;
    um._answered = async function (it, answer) { um._answered = first; um.items.delete('p');
        return first.call(um, it, answer); };
    const waved = [], start = um._start;
    um._start = function (it) { waved.push(it.id); return start.call(um, it); };
    await answered({ action: 'overwrite', applyAll: true }, asks('o'), away);
    out.waved = waved.slice(); um._start = start;
    // The server says "taken" to every name there is: not for ever.
    server.completes = []; fresh(ours({ replaces: null }));
    server.onRequest = async (method, url) => { if (url.endsWith('/complete')) server.completes = [taken()]; };
    answers = [{ action: 'autorename' }]; questions.length = 0;
    const over = (it) => server.told.length > 1 && it.status === 'asks' && !it.keepBoth;
    await um._run('o'); for (let k = 0; k < 9000 && !over(um.items.get('o')); k++) await settle();
    out.end = { status: um.items.get('o').status, times: server.told.length, asked: questions.length };
    """)
    assert out["both"]["told"] == [{"replaces": ["G", "I"]}], out["both"]
    assert out["later"] is True
    assert out["rename"]["name"] == "Y" and out["other"] == ["P", "asks"], out
    assert out["free"]["told"] == [{"replaces": "none", "new_name": {"file_name": "X - 3"}}], out["free"]
    assert out["waved"] == ["o"], out["waved"]
    assert out["end"]["status"] == "asks" and out["end"]["asked"] == 1 and 90 < out["end"]["times"] < 110, out["end"]


def test_the_start_says_what_it_may_replace_and_sent_again_it_has_its_own_name():
    js = APP_JS.read_text(encoding="utf-8")
    start = _method(js, "async _init(it) {")
    out = _serve(TAKEN + """
    const opened = []; const realInit = ({ """ + start + """ })._init;
    um._init = async function (it) { return realInit.call(this, it); };
    um._serverMs = () => 0;
    const really = um._send; um._send = function (it, url, opts, ...more) {
        if (opts.method === 'POST' && url.endsWith('/uploads')) {
            opened.push(JSON.parse(opts.body));
            return Promise.resolve({ ok: true, json: async () => ({ session_id: 's-new' }) });
        }
        return really.call(this, it, url, opts, ...more); };
    const picked = (extra) => ours({ replaces: null, sessionId: null, received: new Set(), lastPut: null, chunkSize: 10,
        file: { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) }, ...extra });
    fresh(picked({ mayReplace: ['F'] })); await um._run('o');
    fresh(picked()); await um._run('o'); out.said = opened.map((o) => o.replaces);
    // Renamed, then expired, which the finish says or a look at the session before it: the new session is opened under
    // the new name, and its finish has none to change.
    for (const [key, how] of [['finish', () => { server.completes = [{ ok: false, status: 410,
            json: async () => ({ detail: 'Upload session expired' }) }]; }],
        ['look', () => { server.held = { status: 'expired' };
            Object.assign(um.items.get('o'), { lastPut: null, replaces: chose() }); }]]) {
        opened.length = 0; fresh(picked({ sessionId: 'new-sess', received: new Set([0]), renamed: true, fileName: 'Y',
            lastPut: { complete: true, bytes_received: 10 } })); how();
        await um._run('o'); const error = row('o').error; server.held = null; server.told = [];
        um.resume('o'); await um.lastRun;
        out[key] = { error, opened: opened.map((o) => o.file_name), told: server.told, after: row('o').status };
    }
    """)
    assert out["said"] == [["F"], "none"], out["said"]
    for key in ("finish", "look"):
        r = out[key]
        assert "waited too long" in (r["error"] or ""), (key, r)
        assert r["opened"] == ["Y"] and r["told"] == [{"replaces": "none"}] and r["after"] == "done", (key, r)


def test_a_row_that_waits_for_the_files_before_it_holds_no_name():
    out = _serve("""
    out.holds = ['waiting', 'asks', 'uploading', 'paused', 'error', 'done'].filter(
        (status) => um._holdsName(sent('o', null, { status })));
    """)
    assert out["holds"] == ["asks", "uploading", "paused", "error"], out


def test_one_question_at_a_time_whatever_became_of_the_one_before():
    out = _serve("""
    const open = []; const asks = (name) => askInTurn(() => new Promise((yes, no) => open.push([name, yes, no])));
    const names = () => open.map(([name]) => name);
    const first = asks('a').catch(() => 'broke'), second = asks('b');
    await settle(); out.one = names(); open[0][2](new Error('x'));
    out.first = await first; await settle(); out.two = names();
    open[1][1]('yes'); out.second = await second;
    """)
    assert out == {"one": ["a"], "first": "broke", "two": ["a", "b"], "second": "yes"}, out


def test_an_upload_that_waited_too_long_says_so_and_can_be_sent_again():
    out = _serve(TAKEN + """
    const gone = (status, detail) => ({ ok: false, status, json: async () => ({ detail }) });
    const late = async (answer, extra) => { fresh(ours({ replaces: null, ...extra })); server.completes = [answer];
        await um._run('o'); const it = um.items.get('o');
        const r = { row: row('o'), sig: um._controlSig(it), session: it.sessionId, held: it.received.size, records: records.slice() };
        it.chunkSize = 10; it.file = { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) };
        log.length = 0; um.resume('o'); await um.lastRun; return { ...r, log: log.slice(), after: row('o').status }; };
    out.expired = await late(gone(410, 'Upload session expired'));
    out.gone = await late(gone(404, 'Upload session not found'), { isZk: true, clientFileId: 'obj' });
    // One was sent before and its answer lost, or in a tab that was closed since: the file may be stored.
    out.perhaps = [];
    for (const extra of [{ finishUnanswered: true }, { restored: true }])
        out.perhaps.push((await late(gone(404, 'Upload session not found'), extra)).row.error);
    fresh(ours({ replaces: null })); server.completes = [gone(404, 'Vault not found')];
    await um._run('o'); out.other = { error: row('o').error, session: um.items.get('o').sessionId };
    """)
    for key in ("expired", "gone"):
        r = out[key]
        assert r["row"]["status"] == "error" and "waited too long" in r["row"]["error"], r
        assert "Nothing was stored or replaced" in r["row"]["error"] and "again" in r["sig"], r
        # (mutation: the dead session kept -> the retry asks it again and fails for ever -> red.)
        assert r["session"] is None and r["held"] == 0, r
        assert r["log"][:2] == ["init", "PUT /vaults/V/uploads/renewed-sess/chunks/0"] and r["after"] == "done", r
    assert out["gone"]["records"][0] == "new-sess"
    assert all("It may have stored the file before that" in e and "Nothing" not in e for e in out["perhaps"]), out
    assert out["other"] == {"error": "Vault not found", "session": "new-sess"}


UNSURE = ("The vault lost its database while it was saving this, and cannot tell whether it was saved. "
          "Look before you try again.")


def test_a_finish_whose_answer_never_came_is_not_said_to_have_stored_nothing():
    """A proxy answered for a server it lost, or the line broke: the file may be stored. The row says that nobody knows
    and the list is read again. A day later, when the server has let go of the upload, it still says so."""
    out = _serve("""
    let looked = 0; loadVaultFiles = async () => { looked++; }; state.currentVault = { id: 'V' };
    const says = (status, body) => ({ ok: false, status, headers: { get: () => null },
        json: async () => { if (body === undefined) throw new Error('html'); return body; } });
    const later = async (...answers) => { fresh(ours({ replaces: null })); looked = 0; const said = [];
        for (const a of [...answers, says(404, { detail: 'Upload session not found' })]) {
            const it = um.items.get('o'); server.completes = [a];
            if (!said.length) await um._run('o'); else { um.resume('o'); await um.lastRun; }
            said.push(row('o').error); if (said.length === 1) out.looks.push(looked); }
        return said; };
    out.looks = [];
    const own = says(500, { detail: 'An internal error occurred.' });
    out.lost = []; for (const a of [says(502), says(504), says(503), says(524), own,
        Promise.reject(new TypeError('net'))])
        out.lost.push(await later(a));
    out.kept = await later(says(502), says(401, { detail: 'Sign in again.' }));
    out.known = []; for (const a of [says(503, { detail: 'busy' }), says(507, { detail: 'no room' }),
        says(400, { detail: 'no' })]) out.known.push(await later(a));
    // Still open when asked again: that finish had stored nothing after all.
    out.open = await later(says(502), says(409, { detail: 'name rule' }));
    // The vault lost its database while it stored, and cannot tell whether it did: no answer of what was done, in its
    // own words.
    out.unsure = await later(says(503, { detail: UNSURE, reason: 'database-unsure' }));
    // Asked again, and it was stored: the row is done, and it is not sent a second time.
    fresh(ours({ replaces: null })); server.completes = [says(502)]; await um._run('o'); log.length = 0;
    um.resume('o'); await um.lastRun; out.again = { log: log.slice(), row: row('o').status };
    """.replace("UNSURE", json.dumps(UNSURE)))
    unknown, stored = "The connection was lost. Press Resume: nothing is stored twice.", "It may have stored the file"
    nothing = "Nothing was stored"
    assert len(out["lost"]) == 6
    for first, last in out["lost"]:
        assert unknown in first and stored in last and nothing not in first + last, (first, last)
    assert out["looks"][:6] == [1] * 6, out["looks"]
    assert unknown in out["kept"][0] and out["kept"][1] == "Sign in again." and stored in out["kept"][2], out["kept"]
    assert [first for first, _ in out["known"]] == ["busy", "no room", "no"], out["known"]
    assert all(nothing in last for _, last in out["known"]) and nothing in out["open"][2], (out["known"], out["open"])
    assert out["looks"][7:10] == [0] * 3, out["looks"]
    assert out["again"] == {"log": [COMPLETE], "row": "done"}, out["again"]
    # (mutation: take the vault's answer that it cannot tell for one that nothing was done -> red.)
    assert out["unsure"][0] == UNSURE + " Resume asks again, and nothing is stored twice.", out["unsure"]
    assert stored in out["unsure"][1] and nothing not in out["unsure"][1], out["unsure"]
    assert out["looks"][11] == 1, out["looks"]


def test_an_earlier_upload_whose_own_cancel_is_in_flight_is_not_taken_for_gone():
    # cancel() marks the row cancelled BEFORE its DELETE goes out. Read then, the row looks dealt
    # with -- and if that DELETE is refused a moment later, it is live and resumable again, with the
    # replacement already committed past it.
    out = _serve("""
    const midCancel = () => fresh(victim({ cancelled: true, paused: true }), ours());
    // ... refused: the row comes back to life, and OUR cancel of it is refused as well.
    midCancel(); server.refuse.add('old-sess');
    let running = um._run('o'); await settle(); out.parkedRefused = timers.length;
    Object.assign(um.items.get('v'), { cancelled: false, status: 'error' });
    flush(); await running; out.refused = snap();
    // ... confirmed: its row goes, and only then is there nothing left to wait for.
    midCancel();
    running = um._run('o'); await settle(); out.parkedConfirmed = timers.length;
    um.items.delete('v'); flush(); await running; out.confirmed = snap();
    // ... never settles: past the wait it gets our own cancel, the same idempotent DELETE.
    midCancel();
    running = um._run('o');
    for (let k = 0; k < 200; k++) { await settle(); flush(); }
    await running; out.neverSettles = snap();
    """)
    assert out["parkedRefused"] == 1 and out["parkedConfirmed"] == 1, "the run never waited"
    # (mutation: pass over a row that reads `cancelled` again -> no wait, and the log is the commit
    # alone -> red on the parked count and on every log below.)
    assert out["refused"]["log"] == [DEL_OLD, DROPPED, DEL_NEW], out["refused"]
    assert out["confirmed"]["log"] == [COMPLETE], out["confirmed"]
    assert out["neverSettles"]["log"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED], out["neverSettles"]


def test_after_a_reload_the_newer_of_two_rows_of_one_name_still_cancels_the_older():
    # What an upload replaces is not kept across a reload: a replacement and the upload it was
    # replacing both come back as plain rows waiting for their files. When the USER continues the
    # newer one, the tray is showing them the older one beside it -- that is the moment it becomes
    # a replacement, for exactly the rows shown. An automatic resume adopts nothing.
    out = _serve("""
    // The server lists sessions newest first, so the rebuild gives the NEWER row the lower order:
    // only when each session was opened says which is the earlier.
    const pair = () => fresh(
        sent('v', 'old-sess', { status: 'needs-file', file: null, restored: true, order: 61, startedAt: 1000 }),
        sent('o', 'new-sess', { status: 'needs-file', file: null, restored: true, order: 60, startedAt: 2000 }));
    pair(); um.resume('o'); out.adopted = um.items.get('o').replaces;          // the user clicks Resume...
    um.items.get('o').file = {}; await um._run('o'); out.newerContinued = snap();   // ... and picks the file
    pair(); um.resume('v'); out.olderAdopted = um.items.get('v').replaces || null;
    um.items.get('v').file = {}; await um._run('v'); out.olderContinued = snap();
    pair(); um.items.get('o').file = {}; await um.run('o'); out.autoResumed = snap();   // nobody was shown anything
    fresh(sent('o', 'new-sess', { lastPut: null })); await um._run('o'); out.alone = snap();
    """)
    # (mutation: do not adopt at the user's Resume -> the older row survives the pair -> red.)
    assert out["adopted"] == {"known": {"sessions": ["old-sess"], "items": ["v"]}}, out["adopted"]
    assert out["newerContinued"]["log"] == ["reselect o", DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED], out["newerContinued"]
    assert out["newerContinued"]["v"] is None
    # The older one is nobody's replacement: it commits, the newer row stays, and continuing THAT
    # later replaces it by name -- the newer pick still wins.
    older = out["olderContinued"]
    assert out["olderAdopted"] is None
    assert older["log"] == ["reselect v", "POST /vaults/V/uploads/old-sess/complete"] and older["o"]["status"] == "needs-file", older
    # ... it cancels nothing and the older row stays. It IS told the older upload is still there and
    # can replace this copy: warned on what is known, cancelled only what was displayed.
    assert out["autoResumed"]["log"] == [WARN_OTHER, COMPLETE] and out["autoResumed"]["v"]["status"] == "needs-file", out["autoResumed"]
    # An upload with nothing to fire goes straight on -- no confirming GET, nothing but its commit.
    assert out["alone"]["log"] == [COMPLETE], out["alone"]


def test_only_a_row_the_tray_showed_the_user_is_ever_cancelled():
    # A session of this account opened somewhere else -- another tab, another device -- is restored
    # into this tray by a refresh. The user never saw it when they chose to replace, so it is not
    # cancelled, not waited for, and nothing is said about it; whatever its clock says.
    out = _serve("""
    const late = (startedAt) => sent('x', 'elsewhere-sess', { status: 'needs-file', file: null, restored: true, order: 900, startedAt });
    fresh(victim(), ours()); um.items.set('x', late(5)); await um._run('o'); out.olderElsewhere = snap(); out.xOlder = row('x');
    fresh(ours({ startedAt: 1000 })); um.items.set('x', late(2000)); await um._run('o'); out.laterElsewhere = snap(); out.xLater = row('x');
    // Known by ROW where it had no session yet when the question was answered -- and it still
    // matches once its session exists.
    fresh(sent('q', 'q-sess', { order: 1 }), ours({ replaces: { known: { sessions: [], items: ['q'] } } }));
    await um._run('o'); out.knownByRow = snap();
    // Our OWN session, rebuilt as a second row by a refresh that ran while it was being opened.
    fresh(ours({ replaces: { known: { sessions: ['new-sess'], items: [] } } }),
          sent('twin', 'new-sess', { status: 'needs-file', file: null, restored: true, order: 900 }));
    await um._run('o'); out.ownTwin = snap();
    """)
    # (mutation: drop the shown-to-the-user filter -> the session opened elsewhere is DELETEd -> red.)
    # ... but not left unmentioned: it can finish later and replace the copy being committed.
    # (mutation: say nothing about an earlier upload that was not ours to cancel -> red.)
    assert out["olderElsewhere"]["log"] == [DEL_OLD, CANCELLED_ONLY, WARN_OTHER, COMPLETE, REPLACED], out["olderElsewhere"]
    assert out["laterElsewhere"]["log"] == [COMPLETE], out["laterElsewhere"]
    for key in ("xOlder", "xLater"):
        assert out[key] == {"status": "needs-file", "cancelled": False, "error": None}, out[key]
    assert out["knownByRow"]["log"] == ["DELETE /vaults/V/uploads/q-sess", CANCELLED_ONLY, COMPLETE, REPLACED], out["knownByRow"]
    # (mutation: remove the same-session test from the resolver -> our own session is DELETEd, or
    # ours is dropped -> red.) One commit, and no DELETE of the session it commits.
    assert out["ownTwin"]["log"] == [COMPLETE], out["ownTwin"]


def test_a_row_whose_cancel_is_out_offers_no_resume_and_gets_it_back_when_the_cancel_is_refused():
    # The cancel request has no bound on it. A row that kept its re-pick control all that time could
    # be re-picked into a run that stops at once on `cancelled`, and then be left 'uploading' with
    # nothing driving it and no control that worked. That shape is now impossible by construction:
    # while the DELETE is out the row offers Cancel and nothing else, a Resume that reaches it
    # anyway does nothing, and a run leaves the row exactly as it is.
    out = _serve("""
    fresh(sent('w', 'wait-sess', { status: 'needs-file', file: null, paused: true }));
    server.park.add('wait-sess');
    out.before = um._controlSig(um.items.get('w'));
    const cancelling = um.cancel('w'); await settle();
    out.during = um._controlSig(um.items.get('w'));
    um.resume('w'); um.items.get('w').file = {}; await um._run('w'); um.items.get('w').file = null;
    out.rowDuring = row('w'); out.logDuring = log.slice();
    server.parked.get('wait-sess')({ ok: false, status: 500 });
    out.answer = await cancelling; out.after = um._controlSig(um.items.get('w')); out.rowAfter = row('w');
    server.park.clear(); log.length = 0;
    um.resume('w'); um.items.get('w').file = {}; um._start(um.items.get('w')); await um.lastRun; out.resumed = snap();
    """)
    assert out["before"] == "resume-text,cancel"
    # (mutations: offer the re-pick while the cancel is out -> red; let a run touch a cancelled
    # row -> its status becomes 'uploading' -> red; let resume() act on it -> 'reselect w' -> red.)
    assert out["during"] == "cancel", out["during"]
    assert out["rowDuring"] == {"status": "needs-file", "cancelled": True, "error": None}, out["rowDuring"]
    assert out["logDuring"] == ["DELETE /vaults/V/uploads/wait-sess"], out["logDuring"]
    # Refused: the row is what it was, with its control back, and the refusal said beside it.
    assert out["answer"] is False and out["after"] == "resume-text,cancel"
    assert out["rowAfter"] == {"status": "needs-file", "cancelled": False, "error": None}, out["rowAfter"]
    assert out["resumed"]["log"] == ["reselect w", "POST /vaults/V/uploads/wait-sess/complete"], out["resumed"]


def test_a_cancel_clicked_during_the_last_destructive_request_is_not_answered_with_a_commit():
    out = _serve("""
    fresh(victim(), ours()); server.park.add('old-sess');
    const running = um._run('o'); await settle();              // the earlier upload's DELETE is out
    await um.cancel('o');                                       // the user cancels OURS meanwhile
    server.parked.get('old-sess')({ ok: true, status: 204 }); await running;
    out.duringRivalCancel = snap();
    """)
    # Held by the read at the top of the next turn.
    r = out["duringRivalCancel"]
    assert r["log"] == [DEL_OLD, DEL_NEW, CANCELLED_ONLY] and r["o"] is None, r


def test_a_cancel_or_a_pause_while_the_server_is_busy_is_not_answered_with_a_commit():
    """A busy answer (503 with Retry-After) is waited out and the request sent again; not one the user took back
    meanwhile. Mutation: ``wanted`` left out: caught (the commit is in the log twice)."""
    out = _serve("""
    const busy = () => ({ ok: false, status: 503, headers: { get: () => '1' }, json: async () => ({ detail: 'busy' }) });
    const meanwhile = async (its, act) => {                    // act while the page waits for the busy server
        fresh(...its); server.completes = [busy()];
        const running = um._run('o'); for (let k = 0; k < 6; k++) await settle();
        await act(); flush(); for (let k = 0; k < 6; k++) { await settle(); flush(); } await running; };
    const pause = () => { Object.assign(um.items.get('o'), { paused: true, status: 'pausing' }); };
    await meanwhile([ours({ replaces: null })], () => {}); out.waited = snap();
    await meanwhile([ours({ replaces: null })], () => um.cancel('o')); out.cancelled = snap();
    await meanwhile([ours({ replaces: null })], pause); out.paused = snap();
    log.length = 0; um.resume('o'); await um.lastRun; out.resumed = snap();
    """)
    assert out["waited"]["log"] == [COMPLETE, COMPLETE] and out["waited"]["o"] is None, out["waited"]
    assert out["cancelled"]["log"] == [COMPLETE, DEL_NEW] and out["cancelled"]["o"] is None, out["cancelled"]
    assert out["paused"]["log"] == [COMPLETE] and out["paused"]["o"]["status"] == "paused", out["paused"]
    assert out["resumed"]["log"][-1] == COMPLETE and out["resumed"]["o"]["status"] == "done", out["resumed"]


def test_an_upload_the_server_had_already_stored_is_finished_by_a_resume_and_sent_again_by_none():
    """The finish stored the file and its answer was lost: Resume asks for the finish again, and the server answers
    with the file it stored. Also for one that replaces another, and for one continued after a reload. Mutations: the
    session's "completed" not read at the fire point, or after a reload (the chunk is sent again): caught."""
    out = _serve("""
    const stored = { status: 'completed', received_chunks: [], bytes_received: 10 };
    fresh(ours({ lastPut: null, replaces: chose() })); server.held = stored;
    await um._run('o'); out.replacing = snap();
    fresh(ours({ received: new Set(), replaces: null, needsServerSync: true, chunkSize: 10,
        file: { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) } })); server.held = stored;
    await um._run('o'); out.reloaded = snap();
    """)
    assert out["replacing"]["log"][-1] == COMPLETE and out["replacing"]["o"]["status"] == "done", out
    log = out["reloaded"]["log"]
    assert log[-1] == COMPLETE and not any(r.startswith("PUT") for r in log), log
    assert out["reloaded"]["o"]["status"] == "done", out["reloaded"]


FOLDER_GONE = ("The folder this file was going into was deleted or moved before the file was stored. "
               "Nothing has been stored.")


VAULT_GONE = "Vault not found. It may have been deleted."


def test_an_upload_whose_folder_is_gone_can_go_into_the_open_one():
    """It was stored at the top of the vault. Now nothing is, and Resume would only hear the same answer again: the
    row offers the folder that is open, in the vault the file was for, and the file goes there as a new upload."""
    out = _serve("""
    const refused = (body) => ({ ok: false, status: 409, json: async () => body });
    const gone = (reason) => refused({ reason, detail: %s });
    const plain = new File([new Uint8Array(10)], 'as picked');
    const rowOf = () => { const it = um.items.get('o');
        return { status: it.status, error: it.error, sig: um._controlSig(it), session: it.sessionId,
                 held: [...it.received] }; };
    const run = async (extra, answer) => { fresh(ours(Object.assign({ replaces: null, file: plain }, extra)));
        server.completes = [answer]; await um._run('o'); return Object.assign(rowOf(), { records: records.slice() }); };
    out.folder = await run({}, gone('folder_gone'));
    out.vault = await run({}, gone('vault_gone'));
    out.other = await run({}, refused({ detail: 'A file with that name already exists in this folder.' }));
    out.chat = await run({ watch: { done() {}, failed(why) { out.chatHears = why; } } }, gone('folder_gone'));
    const zk = { isZk: true, clientFileId: 'c' };
    out.sealed = await run({ ...zk, file: null, zkPlain: { file: plain } }, gone('folder_gone'));
    out.fromTheSavedCopy = await run({ ...zk, file: {} }, gone('folder_gone'));

    // "Upload here" is for the vault the file was for, and the row goes when the new upload is in the tray.
    const sentOn = []; let queued = 1;
    globalThis.uploadFiles = async (files) => { sentOn.push(files.map((f) => [f.name, f.size])); return queued; };
    out.stays = await run({}, gone('folder_gone')) && [];
    log.length = 0;
    for (const vault of [null, { id: 'W' }]) { state.currentVault = vault; await um.uploadHere('o'); }
    out.stays.push(log.slice(), sentOn.length, !!um.items.get('o'));
    state.currentVault = { id: 'V' };
    queued = 0; await um.uploadHere('o'); out.stays.push(!!um.items.get('o'));          // the question was dismissed
    queued = 1; await Promise.all([um.uploadHere('o'), um.uploadHere('o')]);            // pressed twice
    out.stays.push(!!um.items.get('o'));
    out.sentOn = sentOn; state.currentVault = null;
    """ % json.dumps(FOLDER_GONE), extra=("async uploadHere(id) {",))
    offered = FOLDER_GONE + " To put it in the folder that is open, press Upload here."
    assert out["folder"] == {"status": "error", "error": offered, "sig": "here,cancel", "session": None, "held": [],
                             "records": []}
    # A vault that is gone offers nothing to resume and nowhere to go; any other refusal keeps its Resume.
    assert (out["vault"]["sig"], out["vault"]["error"]) == ("cancel", FOLDER_GONE)
    assert (out["other"]["sig"], out["other"]["session"]) == ("resume,cancel", "new-sess")
    # A file the chat waits for is the chat's to send again, and the chat hears why.
    assert out["chat"]["sig"] == "cancel" and out["chatHears"] == FOLDER_GONE
    # Encrypted in this browser: its saved copy goes with the session, and only the file itself can go elsewhere.
    assert out["sealed"]["sig"] == "here,cancel" and out["sealed"]["records"] == ["new-sess"]
    assert out["fromTheSavedCopy"]["sig"] == "cancel"
    said, before, there, dismissed, after = out["stays"]
    assert len(said) == 2 and all('Open the vault "X" was going into' in line for line in said)
    assert (before, there, dismissed, after) == (0, True, True, False)
    assert out["sentOn"] == [[["X", 10]]] * 2, "sent under the row's name, once per press that counted"


def test_an_upload_whose_vault_is_gone_while_its_parts_go_offers_no_resume():
    """The server refused a part: the vault had been deleted. The row said so and still offered Resume, which could
    only hear the same again."""
    out = _serve("""
    const run = async (status, body) => { fresh(ours({ replaces: null, received: new Set(), lastPut: null,
            file: new File([new Uint8Array(10)], 'as picked') }));
        server.puts = [{ ok: false, status, json: async () => body }]; await um._run('o');
        const it = um.items.get('o');
        return { status: it.status, error: it.error, sig: um._controlSig(it), session: it.sessionId,
            calls: calls() }; };
    out.vault = await run(404, { reason: 'vault_gone', detail: %s });
    out.other = await run(503, { detail: 'The vault is busy. Try again in a moment.' });
    """ % json.dumps(VAULT_GONE))
    assert out["vault"] == {"status": "error", "error": VAULT_GONE, "sig": "cancel", "session": None,
                            "calls": ["PUT /vaults/V/uploads/new-sess/chunks/0"]}
    assert (out["other"]["sig"], out["other"]["session"]) == ("resume,cancel", "new-sess")


def test_an_upload_that_may_not_begin_because_its_folder_is_gone_says_so_and_offers_the_open_one():
    js = APP_JS.read_text(encoding="utf-8")
    out = _node(_server("".join(_method(js, h) for h in LIFTED + DRAWN + ("async _init(it) {",)), """
    const authHeaders = () => ({}), authToken = null;
    """ + MINI_DOM + """
    const answer = (body) => ({ ok: false, status: 409, json: async () => body });
    const begin = async (body) => { fresh(sent('o', null, { received: new Set(), file: { type: '' } }));
        um._send = async () => answer(body); await um._run('o'); um.render(); return seen('o'); };
    out.gone = await begin({ reason: 'folder_gone', detail: %s });
    out.other = await begin({ detail: 'This vault is full.' });
    """ % json.dumps(FOLDER_GONE)))
    assert out["gone"] == {"buttons": ["here:Upload here", "cancel"],
                           "sub": FOLDER_GONE + " To put it in the folder that is open, press Upload here."}
    assert out["other"] == {"buttons": ["resume", "cancel"], "sub": "This vault is full."}


def test_a_skipped_file_stays_in_the_list_until_it_is_cleared_and_holds_no_name():
    js = APP_JS.read_text(encoding="utf-8")
    more = ("noteSkipped(names, place, doing = null) {", "_newId() {", "_clearFinished() {")
    out = _node(_server("".join(_method(js, h) for h in LIFTED + DRAWN + more), MINI_DOM + """
    const place = { vaultId: 'V', folderId: null }, rows = () => [...um.items.values()];
    const names = () => tray._body.children.map((r) => seen(r.attrs['data-up-row']));
    fresh(); um.noteSkipped([], place); out.none = um.items.size;
    um.noteSkipped(['X'], place); um.noteSkipped(['a', 'b'], place);
    out.drawn = names(); out.head = tray._label.textContent;
    out.holds = um._sameNameRows({ id: 'n', vaultId: 'V', folderId: null, fileName: 'X' }).length;
    um.items.set('u', sent('u', 'u-sess')); um.render(); out.beside = tray._label.textContent;
    um._clearFinished(); out.left = rows().map((it) => it.id);
    um.noteSkipped(['c'], place, 'Moving'); um.noteSkipped(['d', 'e'], place, 'Copying');
    out.brought = names().slice(1).map((r) => r.sub); out.files = tray._label.textContent;
    um.items.delete('u'); um.render(); out.still = tray._label.textContent;
    """))
    assert out["none"] == 0
    assert out["drawn"] == [{"buttons": ["cancel"], "sub": "Skipped, not uploaded"},
                            {"buttons": ["cancel"], "sub": "Skipped, not uploaded: a, b"}]
    assert (out["head"], out["beside"]) == ("Uploads", "Uploads · 1 active")
    assert out["holds"] == 0, "a file that was never uploaded keeps its name from the next one"
    assert out["left"] == ["u"]
    # Files that come from another vault are no uploads. (mutation: the same words for them -> red.)
    assert out["brought"] == ["Skipped", "Skipped: d, e"]
    assert (out["files"], out["still"]) == ("Files · 1 active", "Files")


def test_the_fire_point_under_the_conditions_nothing_else_exercised():
    out = _serve("""
    // A session the server had expired: restarted under a new one, and the step still fires whole.
    fresh(victim(), ours({ received: new Set(), lastPut: null, chunkSize: 10, replaces: chose(),
        file: { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) } }));
    server.puts = [{ ok: false, status: 410 }];
    await um._run('o'); out.expiredOnce = snap();
    // The server does NOT hold everything: nothing is fired, nothing is committed.
    fresh(victim(), ours({ lastPut: null })); server.held = { received_chunks: [], bytes_received: 0 };
    await um._run('o'); out.notAllHeld = snap();
    // A PAUSE is not a withdrawal -- nothing is said, nothing of ours is dropped -- but it is
    // honoured: no destructive step after it, the row waits as 'paused', and Resume finishes.
    fresh(victim({ status: 'completing' }), ours());
    const running = um._run('o'); await settle();
    Object.assign(um.items.get('o'), { paused: true, status: 'pausing' });
    um.items.get('v').status = 'uploading'; flush(); await running; out.pausedMeanwhile = snap();
    log.length = 0; um.resume('o'); await um.lastRun; out.pausedThenResumed = snap();
    // NO LATCH ACROSS RUNS: the commit fails; Resume resolves everything again and commits.
    fresh(ours({ lastPut: null, replaces: chose() }));
    server.completes = [{ ok: false, status: 503, headers: { get: () => null }, json: async () => ({ detail: 'try later' }) }];
    await um._run('o'); out.commitFailed = snap();
    log.length = 0; um.resume('o'); await um.lastRun; out.thenResumed = snap();
    // ONE RUN PER ROW: a second entry returns at once, while the first is still out, and only one
    // commit is ever sent. (Without the mark the second entry is a full run of its own: it finds
    // the earlier upload mid-cancel and WAITS for it -- so it is given every chance to finish here,
    // rather than being left parked, which would end the harness with nothing written.)
    fresh(victim(), ours({ lastPut: null })); server.park.add('old-sess');
    const firstRun = um._run('o'); await settle();
    let secondReturned = false; const secondRun = um._run('o').then(() => { secondReturned = true; });
    await settle(); out.secondReturnedAtOnce = secondReturned; out.whileFirstIsOut = log.slice();
    server.parked.get('old-sess')({ ok: true, status: 204 });
    for (let k = 0; k < 6; k++) { await settle(); flush(); }
    await firstRun; await secondRun; out.twice = snap();
    // (f) The commit is REFUSED after the earlier upload was really cancelled: an error row with the
    // server's reason, no crash, and Resume goes through the step again.
    fresh(victim(), ours({ lastPut: null }));
    server.completes = [{ ok: false, status: 409, json: async () => ({ detail: 'name rule' }) },
                        { ok: false, status: 410, json: async () => ({ detail: { message: 'session expired' } }) }];
    await um._run('o'); out.refused409 = snap();
    log.length = 0; um.resume('o'); await um.lastRun; out.refused410 = snap();
    log.length = 0; um.resume('o'); await um.lastRun; out.thenAccepted = snap();
    // (c) An upload with NOTHING to fire, cancelled while its last chunk's answer is being read.
    fresh(sent('o', 'new-sess', { received: new Set(), lastPut: null, chunkSize: 10,
        file: { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) } }));
    server.puts = [{ ok: true, status: 200, json: async () => { await um.cancel('o'); return { complete: true, bytes_received: 10 }; } }];
    await um._run('o'); out.cancelledInLastPut = snap();
    """)
    # (mutation: the restart drops what the upload replaces -> the cancel is missing -> red.)
    assert out["expiredOnce"]["log"] == [
        "PUT /vaults/V/uploads/new-sess/chunks/0", "init", "PUT /vaults/V/uploads/renewed-sess/chunks/0",
        DEL_OLD, CANCELLED_ONLY, "POST /vaults/V/uploads/renewed-sess/complete", REPLACED], out["expiredOnce"]
    # (mutation: go on when the server does not hold everything -> the DELETE is in this log -> red.)
    held = out["notAllHeld"]
    assert held["log"] == ["GET /vaults/V/uploads/new-sess"], held
    assert held["o"]["status"] == "error" and held["o"]["error"].startswith("Could not confirm that the whole upload arrived")
    assert held["v"]["status"] == "uploading"
    # (mutation: stop reading the pause at the fire point -> the DELETE and the commit are in the
    # first log -> red.)
    paused = out["pausedMeanwhile"]
    assert paused["log"] == [] and paused["o"]["status"] == "paused" and paused["v"]["status"] == "uploading", paused
    assert out["pausedThenResumed"]["log"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED], out["pausedThenResumed"]
    failed = out["commitFailed"]
    assert failed["log"] == ["GET /vaults/V/uploads/new-sess", COMPLETE], failed
    assert failed["o"] == {"status": "error", "cancelled": False, "error": "try later"}, failed
    # (mutation: a latch that remembers the step has fired -> the second pass skips the GET -> red.)
    assert out["thenResumed"]["log"] == ["GET /vaults/V/uploads/new-sess", COMPLETE], out["thenResumed"]
    assert out["thenResumed"]["o"]["status"] == "done"
    # (mutation: remove the in-flight mark -> the second entry does not return, and sends a GET of
    # its own -> red here, and two commits below.)
    assert out["secondReturnedAtOnce"] is True
    assert out["whileFirstIsOut"] == ["GET /vaults/V/uploads/new-sess", DEL_OLD], out["whileFirstIsOut"]
    assert out["twice"]["log"] == ["GET /vaults/V/uploads/new-sess", DEL_OLD, CANCELLED_ONLY, COMPLETE, REPLACED], out["twice"]
    r409 = out["refused409"]
    # (mutation: claim the replacement at the step, before the commit -> "replaced by this one"
    # beside an error row -> red.)
    assert r409["log"] == ["GET /vaults/V/uploads/new-sess", DEL_OLD, CANCELLED_ONLY, COMPLETE], r409
    assert r409["o"] == {"status": "error", "cancelled": False, "error": "name rule"} and r409["v"] is None, r409
    assert out["refused410"]["log"] == ["GET /vaults/V/uploads/new-sess", COMPLETE], out["refused410"]
    assert out["refused410"]["o"]["error"] == "session expired"
    # ... said exactly once, by the pass whose commit succeeded -- two passes after the cancel.
    assert out["thenAccepted"]["log"] == ["GET /vaults/V/uploads/new-sess", COMPLETE, REPLACED] and out["thenAccepted"]["o"]["status"] == "done"
    # (mutation: remove the send loop's own read before the commit -> the commit is sent -> red.
    # The fire step never runs for this row, so nothing else could hold it.)
    last = out["cancelledInLastPut"]
    assert last["log"] == ["PUT /vaults/V/uploads/new-sess/chunks/0", DEL_NEW] and last["o"] is None, last


def test_every_way_out_says_the_cancels_that_happened_and_counts_them():
    out = _serve("""
    const three = () => [sent('a', 's1', { order: 1 }), sent('b', 's2', { order: 1.5 }), sent('c', 's3', { order: 1.7 })];
    fresh(...three(), ours()); await um._run('o'); out.three = snap();
    fresh(...three().slice(0, 2), ours()); server.refuse.add('s2'); await um._run('o'); out.secondRefused = snap();
    // Ours is cancelled by the user while it waits on the SECOND rival, after the first was cancelled.
    fresh(sent('a', 's1', { order: 1 }), sent('b', 's2', { order: 1.5, status: 'completing' }), ours());
    const running = um._run('o'); await settle(); await settle();
    await um.cancel('o'); um.items.get('b').status = 'uploading'; flush(); await running; out.withdrawnAfterOne = snap();
    // A dropped row whose own DELETE is still out: Resume must not touch it.
    fresh(victim(), ours()); server.refuse.add('old-sess'); server.park.add('new-sess');
    const dropping = um._run('o'); await settle(); await settle();
    log.length = 0; um.resume('o'); await settle();
    out.resumeWhileRemoving = { log: log.slice(), row: row('o'), sig: um._controlSig(um.items.get('o')) };
    """)
    S = lambda n: f"DELETE /vaults/V/uploads/s{n}"
    assert out["three"]["log"] == [S(1), S(2), S(3), 'toast info 3 earlier uploads of "X" were cancelled.', COMPLETE,
                                   'toast info 3 earlier uploads of "X" were replaced by this one.'], out["three"]
    # (mutation: say nothing about a cancel that happened on the way out -> red.)
    # ... and the two sentences are not both about "the earlier upload": one WAS cancelled, ANOTHER
    # could not be. (mutation: the single-refusal wording here too -> red.)
    assert out["secondRefused"]["log"] == [S(1), S(2), CANCELLED_ONLY, DROPPED_ANOTHER, DEL_NEW], out["secondRefused"]
    assert out["withdrawnAfterOne"]["log"] == [S(1), DEL_NEW, CANCELLED_ONLY], out["withdrawnAfterOne"]
    # (mutation: let a run start on a cancelled row -> its text is wiped -> red.)
    r = out["resumeWhileRemoving"]
    assert r["log"] == [] and r["sig"] == "cancel", r
    assert r["row"] == {"status": "error", "cancelled": True, "error": REMOVING_ROW}, r


def test_a_rival_cancelled_while_its_session_is_being_opened_leaves_no_orphan_session():
    out = _serve("""
    let opened;                                            // the rival's session is still being opened
    const holdInit = () => { server.onInit = (it) => it.id === 'q'
        ? new Promise(res => { opened = () => { it.sessionId = 'q-sess'; res(); }; }) : null; };
    fresh(sent('q', null, { order: 1, status: 'queued', received: new Set(), lastPut: null }),
          ours({ replaces: { known: { sessions: [], items: ['q'] } } }));
    holdInit();
    const rival = um._run('q'); await settle();
    const running = um._run('o'); await settle(); out.parked = timers.length;       // ours waits: nothing to delete yet
    opened(); await rival; flush(); await running; out.openedInTime = snap();
    // ... and one cancelled outright while its session is being opened: the session that then
    // arrives is deleted by the run that opened it.
    fresh(sent('q', null, { order: 1, status: 'queued', received: new Set(), lastPut: null }));
    holdInit();
    const again = um._run('q'); await settle();
    out.cancelAnswer = await um.cancel('q'); opened(); await again; out.cancelledDuringInit = snap();
    // The same for a ZERO-KNOWLEDGE row: the record `_init` saved for that session goes with it.
    fresh(sent('q', null, { order: 1, status: 'queued', received: new Set(), lastPut: null, isZk: true }));
    holdInit(); const zkRun = um._run('q'); await settle();
    await um.cancel('q'); opened(); await zkRun; out.zkCancelledDuringInit = snap();
    // ... and when the server REFUSES that delete, the session is alive: the row comes BACK.
    fresh(sent('q', null, { order: 1, status: 'queued', received: new Set(), lastPut: null }));
    holdInit(); server.refuse.add('q-sess'); const refusedRun = um._run('q'); await settle();
    await um.cancel('q'); out.goneMeanwhile = row('q'); opened(); await refusedRun;
    out.abandonRefused = { log: log.slice(), row: row('q') };
    // A rival whose session NEVER finishes opening: past the wait it is not "cancelled" by taking
    // its row away -- nothing was deleted, and the session will exist a moment later.
    fresh(sent('q', null, { order: 1, status: 'queued', received: new Set(), lastPut: null }),
          ours({ replaces: { known: { sessions: [], items: ['q'] } } }));
    holdInit(); um._run('q'); await settle();
    const stuck = um._run('o');
    for (let k = 0; k < 220; k++) { await settle(); flush(); }
    await stuck; out.stuckInit = snap(); out.stuckRival = row('q');
    """)
    assert out["zkCancelledDuringInit"]["log"] == ["init", "DELETE /vaults/V/uploads/q-sess"]
    assert out["zkCancelledDuringInit"]["records"] == ["q-sess"], out["zkCancelledDuringInit"]
    # (mutation: do not read the abandon's answer -> the row stays gone while its session lives -> red.)
    assert out["goneMeanwhile"] is None
    assert out["abandonRefused"] == {"log": ["init", "DELETE /vaults/V/uploads/q-sess"],
                                     "row": {"status": "error", "cancelled": False, "error": REFUSED_ROW}}, out["abandonRefused"]
    # (mutation: count a rival with no session as cancelled -> its row is taken away, "was cancelled"
    # is said with no request behind it, and ours commits -> red.)
    stuck = out["stuckInit"]
    assert stuck["log"] == ["init", DROPPED, DEL_NEW], stuck
    assert out["stuckRival"] == {"status": "uploading", "cancelled": False, "error": None} and stuck["o"] is None
    assert out["parked"] == 1, "ours did not wait for the rival's session to exist"
    # Our wait ends once the session exists; then it gets a REAL delete. (The rival's own run then
    # fails in this harness, which gives it no file to slice: an error row WITH a session -- which
    # is still a rival, and still gets the delete.)
    assert "DELETE /vaults/V/uploads/q-sess" in out["openedInTime"]["log"], out["openedInTime"]
    assert out["openedInTime"]["log"][-3:] == [CANCELLED_ONLY, COMPLETE, REPLACED]
    # (mutation: do not read `cancelled` after the session is opened -> no DELETE, an orphan -> red.)
    assert out["cancelAnswer"] is True
    assert out["cancelledDuringInit"]["log"] == ["init", "DELETE /vaults/V/uploads/q-sess"], out["cancelledDuringInit"]


def test_what_landed_is_forgotten_at_sign_out_but_never_while_an_answer_is_owed():
    out = _serve("""
    fresh(victim({ status: 'done' }), ours());
    um._noteLanded(um.items.get('v'));
    for (let k = 0; k < 260; k++) um._noteLanded({ vaultId: 'V', folderId: null, fileName: 'other-' + k });
    out.kept = um._landed.length; out.stillThere = um._landedSince(um.items.get('o'));
    await um._run('o'); out.standsAside = snap();
    // With no replacement waiting on them, old landings are bounded.
    fresh(); for (let k = 0; k < 260; k++) um._noteLanded({ vaultId: 'V', folderId: null, fileName: 'other-' + k });
    out.bounded = um._landed.length;
    um.items.set('z', sent('z', 'z-sess')); um.preparing.set('V/', new Promise(() => {}));
    um.reset();
    out.afterReset = { landed: um._landed.length, items: um.items.size, seq: um.seq > 100, waits: um.preparing.size > 0 };
    """)
    # (mutation: a flat shift at 200 -> the landing our replacement still has to ask about is
    # evicted, and it commits past the file that landed first -> red.)
    assert out["stillThere"] is True and out["kept"] == 261, out
    assert COMPLETE not in out["standsAside"]["log"], out["standsAside"]
    assert out["bounded"] == 200
    # (mutation: reset leaves what landed -> the next account's tray knows the last one's names -> red.)
    # Nor do the next account's files wait for a question the last one never answered.
    assert out["afterReset"] == {"landed": 0, "items": 0, "seq": True, "waits": False}, out["afterReset"]


def test_two_resume_clicks_behind_a_full_gate_are_one_run_and_a_landed_row_is_never_run_again():
    # The in-flight mark guards two runs that are both STARTED. Behind a full transfer gate neither
    # has started: two Resume clicks used to queue two runs, the first committed, and the second
    # then started on a row that had already landed -- a GET for a finalised session, and an error
    # row for a file that was safely there.
    js = APP_JS.read_text(encoding="utf-8")
    shipped_run = _method(js, "async run(id) {").replace("    async run(id) {", "    async shippedRun(id) {", 1)
    out = _node(_server("".join(_method(js, h) for h in LIFTED) + shipped_run, """
    globalThis.transferGate = { q: [], run(fn) { return new Promise(res => this.q.push(() => fn().then(res))); } };
    um.run = um.shippedRun;
    fresh(ours({ status: 'paused', paused: true, lastPut: null }));
    um.resume('o'); um.resume('o');                              // two clicks while the gate is full
    out.queued = transferGate.q.length;
    for (const start of transferGate.q.splice(0)) await start();
    out.twoClicks = snap();
    log.length = 0; await um._run('o'); out.runOnALandedRow = { log: log.slice(), row: row('o') };
    // ... and the mark is given back, so a row that fails can be resumed again.
    fresh(ours({ status: 'paused', paused: true }));
    server.completes = [{ ok: false, status: 503, json: async () => ({ detail: 'later' }) }];
    um.resume('o'); for (const start of transferGate.q.splice(0)) await start();
    um.resume('o'); out.requeued = transferGate.q.length;
    for (const start of transferGate.q.splice(0)) await start(); out.secondAttempt = row('o');
    """))
    # (mutation: no mark on a QUEUED run -> two are queued -> red.)
    assert out["queued"] == 1, out["queued"]
    assert out["twoClicks"]["log"] == ["GET /vaults/V/uploads/new-sess", COMPLETE], out["twoClicks"]
    assert out["twoClicks"]["o"]["status"] == "done"
    # (mutation: let a run start on a landed row -> a second GET and a second commit -> red.)
    assert out["runOnALandedRow"] == {"log": [], "row": {"status": "done", "cancelled": False, "error": None}}, out["runOnALandedRow"]
    assert out["requeued"] == 1 and out["secondAttempt"]["status"] == "done", out


DRAWN = ("render() {", "_patchRow(row, it) {", "_buildRow(it) {", "_renderSub(sub, it) {", "_buildControls(el, it) {",
         "_percent(it) {", "_statusLabel(status) {", "_nameShown(it) {")

MINI_DOM = """
    // A DOM just big enough for the shipped render(): what is asserted below is what is DRAWN.
    const mk = (tag) => { const e = { tag, children: [], attrs: {}, className: '', textContent: '', style: {}, title: '',
        classList: { add(c) { e.className = (e.className + ' ' + c).trim(); },
                     remove(c) { e.className = e.className.split(' ').filter(x => x !== c).join(' '); } },
        setAttribute(k, v) { e.attrs[k] = String(v); }, getAttribute(k) { return e.attrs[k]; },
        appendChild(c) { e.children.push(c); c.parent = e; return c; }, append(...cs) { cs.forEach(c => e.appendChild(c)); },
        replaceChildren(...cs) { e.children = []; cs.forEach(c => e.appendChild(c)); },
        remove() { if (e.parent) e.parent.children = e.parent.children.filter(x => x !== e); },
        addEventListener(ev, fn) { e.on = fn; },
        querySelector(sel) { const wanted = sel.split('data-up-row="')[1].split('"')[0];
            return e.children.find(c => c.attrs && c.attrs['data-up-row'] === wanted) || null; },
        querySelectorAll() { return e.children.filter(c => (c.className || '').split(' ').includes('up-row')); } };
        return e; };
    let tray = null;
    Object.assign(document, { createElement: mk, createTextNode: (text) => ({ text }),
        body: { appendChild(t) { tray = t; } }, getElementById: (id) => (id === 'upload-tray' ? tray : null) });
    globalThis.window = {}; globalThis.formatBytes = undefined;
    um._iconEl = (name) => ({ icon: name });
    const drawn = (id) => { const r = tray && tray._body && tray._body.children.find(c => c.attrs['data-up-row'] === id);
        return r ? { buttons: r._controls.children.map(b => b.attrs['data-up-action'] + (b.textContent ? ':' + b.textContent : '')),
                     sub: r._sub.children.map(c => c.text).join(''),
                     click: (action) => { const b = r._controls.children.find(x => x.attrs['data-up-action'] === action); if (b) b.on(); return !!b; } } : null; };
    const seen = (id) => { const d = drawn(id); return d ? { buttons: d.buttons, sub: d.sub } : null; };
"""


def test_a_row_whose_cancel_is_out_is_DRAWN_that_way_at_once():
    # Found by clicking: the state of a row whose cancel was out was right, and what was on the
    # screen was not. cancel() marked the row and then waited for the server without drawing it, and
    # a row waiting for its file gets no other render -- so it kept the Resume it had before, a
    # button that did nothing, for as long as the request hung. The model was already pinned; this
    # reads the tray as the shipped render() draws it.
    js = APP_JS.read_text(encoding="utf-8")
    out = _node(_server("".join(_method(js, h) for h in LIFTED + DRAWN), MINI_DOM + """
    fresh(sent('w', 'wait-sess', { status: 'needs-file', file: null, paused: true }));
    um.render(); out.before = seen('w');
    server.park.add('wait-sess');
    const cancelling = um.cancel('w'); await settle();
    out.during = seen('w'); out.resumeWasThere = drawn('w').click('resume'); out.logDuring = log.slice();
    server.parked.get('wait-sess')({ ok: false, status: 500 }); await cancelling;
    out.refused = seen('w'); out.toasts = toasts();
    out.pickerWorksAgain = drawn('w').click('resume'); out.logAfter = log.slice(-1);
    // A row that is uploading, cancelled by the user, the request hanging: the same.
    fresh(sent('u', 'u-sess', { received: new Set() })); um.render(); server.park.add('u-sess');
    const c2 = um.cancel('u'); await settle(); out.uploadingDuring = seen('u');
    server.parked.get('u-sess')({ ok: true, status: 204 }); await c2; out.uploadingAfter = seen('u');
    // A DROPPED replacement says more about itself than "Cancelling", and keeps saying it.
    fresh(victim(), ours()); um.render(); server.refuse.add('old-sess'); server.park.add('new-sess');
    um._run('o'); await settle(); await settle(); out.dropped = seen('o');
    // A row that is `cancelled` for good with NO request out (its session is already gone: the
    // vault key changed under it) keeps saying why -- nothing is being cancelled any more.
    fresh(sent('k', null, { status: 'error', cancelled: true, error: 'The vault key changed during upload' }));
    um.render(); out.keyChanged = seen('k');
    """))
    # (mutation: say "Cancelling" for every cancelled row, request or none -> it would say so for ever -> red.)
    assert out["keyChanged"] == {"buttons": ["cancel"], "sub": "The vault key changed during upload"}, out["keyChanged"]
    sentence = "Paused — click Resume and re-select the file"
    assert out["before"] == {"buttons": ["resume:Resume…", "cancel"], "sub": sentence}, out["before"]
    # (mutation: do not draw the row when it is marked -> the stale Resume is still in the tray,
    # under the old sentence -> red.)
    assert out["during"] == {"buttons": ["cancel"], "sub": "Cancelling…"}, out["during"]
    assert out["resumeWasThere"] is False and out["logDuring"] == ["DELETE /vaults/V/uploads/wait-sess"]
    # Refused: the picker and its sentence are back on the screen, and the refusal is said.
    assert out["refused"] == {"buttons": ["resume:Resume…", "cancel"], "sub": sentence}, out["refused"]
    assert out["toasts"] == ['toast error Could not cancel "X" — the server did not confirm it. Try again.']
    assert out["pickerWorksAgain"] is True and out["logAfter"] == ["reselect w"]
    assert out["uploadingDuring"] == {"buttons": ["cancel"], "sub": "Cancelling…"}, out["uploadingDuring"]
    assert out["uploadingAfter"] is None
    # (mutation: say "Cancelling" on a dropped row too -> red.)
    assert out["dropped"] == {"buttons": ["cancel"], "sub": REMOVING_ROW}, out["dropped"]


def test_an_earlier_upload_stays_known_when_its_session_is_re_opened():
    # The server expires a session; the row that owns it opens another under a new id. A row known
    # to a replacement only by its SESSION stopped being known at that moment, and the replacement
    # committed straight past a live earlier upload of the name -- the one thing this step is for.
    out = _serve("""
    const pairKnownAsTheProductRecordsIt = () => { fresh(victim(), ours());
        um.items.get('o').replaces = { known: um._knownFrom([um.items.get('v')]) }; };
    pairKnownAsTheProductRecordsIt(); out.recorded = um.items.get('o').replaces.known;
    const a = um.items.get('v'); a.sessionId = null; await um._init(a);        // as the 410 restart does
    out.stillToCancel = um._rivalsToCancel(um.items.get('o')).map(r => r.id);
    log.length = 0; await um._run('o'); out.afterRestart = snap();
    """)
    assert out["recorded"] == {"sessions": ["old-sess"], "items": ["v"]}, out["recorded"]
    # (mutation: keep only the session for a row that has one -> [] here, and the commit alone below -> red.)
    assert out["stillToCancel"] == ["v"]
    assert out["afterRestart"]["log"] == ["DELETE /vaults/V/uploads/renewed-sess", CANCELLED_ONLY, COMPLETE, REPLACED], out["afterRestart"]


def _gated(js: str, scenarios: str, extra=()) -> dict:
    # The SHIPPED run() and pause(), so the transfer gate is really in the path.
    shipped = _method(js, "async run(id) {").replace("    async run(id) {", "    async shippedRun(id) {", 1)
    methods = "".join(_method(js, h) for h in LIFTED + ("pause(id) {",) + tuple(extra)) + shipped
    return _node(_server(methods, "    um.run = um.shippedRun;\n" + scenarios))


def test_a_commit_that_reports_parts_missing_is_retried_in_the_slot_it_holds_and_not_for_ever():
    # The retry used to ask the gate for ANOTHER slot from inside the one it held. The outer slot is
    # not given back until the inner run settles, so each round nested one deeper; a handful of
    # uploads doing that at once left the whole tab -- downloads too -- with no slot to give.
    js = APP_JS.read_text(encoding="utf-8")
    out = _gated(js, """
    globalThis.transferGate = { active: 0, deepest: 0, async run(fn) { this.active++;
        this.deepest = Math.max(this.deepest, this.active); try { return await fn(); } finally { this.active--; } } };
    const missing = () => ({ ok: false, status: 409, json: async () => ({ detail: { missing_chunks: [0] } }) });
    const whole = () => sent('o', 'new-sess', { chunkSize: 10, file: { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) } });
    fresh(whole()); server.completes = [missing()];
    await um.run('o'); out.once = snap(); out.onceDeepest = transferGate.deepest;
    transferGate.deepest = 0;
    fresh(whole()); server.completes = [missing(), missing(), missing(), missing(), missing()];
    await um.run('o'); out.always = snap(); out.alwaysDeepest = transferGate.deepest; out.activeAfter = transferGate.active;
    out.resumable = !um.items.get('o')._pending && !um.items.get('o')._running;
    """)
    PUT = "PUT /vaults/V/uploads/new-sess/chunks/0"
    assert out["once"]["log"] == [COMPLETE, PUT, COMPLETE] and out["once"]["o"]["status"] == "done", out["once"]
    # (mutation: retry through the gate again -> two slots deep -> red. The LOG is identical either
    # way, which is how this went unseen: it is the nesting that is asserted.)
    assert out["onceDeepest"] == 1 and out["alwaysDeepest"] == 1, out
    # Bounded: three refills, then a row the user can act on -- never left 'completing'.
    always = out["always"]
    assert always["log"] == [COMPLETE, PUT, COMPLETE, PUT, COMPLETE, PUT, COMPLETE], always
    assert always["o"]["status"] == "error", always
    assert always["o"]["error"] == "This upload stopped before it was complete. Press Resume to try again.", always
    assert out["activeAfter"] == 0 and out["resumable"] is True


def test_pause_on_a_row_that_is_still_queued_holds_when_its_slot_comes():
    # Pause left a queued row's status alone, and the run cleared `paused` as it started -- so the
    # button did nothing and the file went up anyway.
    js = APP_JS.read_text(encoding="utf-8")
    out = _gated(js, """
    globalThis.transferGate = { q: [], run(fn) { return new Promise(res => this.q.push(() => fn().then(res))); } };
    const drain = async () => { for (const start of transferGate.q.splice(0)) await start(); };
    fresh(sent('o', 'new-sess', { status: 'queued', received: new Set(), lastPut: null, chunkSize: 10,
        file: { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) } }));
    um.run('o'); um.pause('o'); out.whileQueued = row('o'); out.offers = um._controlSig(um.items.get('o'));
    await drain(); out.slotCame = snap();
    um.resume('o'); await drain(); out.resumed = snap();
    // Paused while queued AND resumed while still queued: the run already in the queue is the one
    // that goes -- nothing new is queued -- and it must find the row un-paused when its slot comes.
    fresh(sent('o', 'new-sess', { status: 'queued', received: new Set(), lastPut: null, chunkSize: 10,
        file: { size: 10, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(10) }) } }));
    um.run('o'); um.pause('o'); um.resume('o');
    out.stillQueued = { queued: transferGate.q.length, row: row('o'), offers: um._controlSig(um.items.get('o')) };
    await drain(); out.ranWhenTheSlotCame = snap();
    """)
    # Paused at once, so that the row SHOWS Resume: left 'queued' it went on offering only Pause.
    # (mutation: leave a queued row's status alone -> 'queued', offering 'pause,cancel' -> red.)
    assert out["whileQueued"]["status"] == "paused" and out["offers"] == "resume,cancel", out
    # (mutation: Resume on a row whose run is queued does nothing at all -> the slot comes, the row
    # is still paused, and the log is empty -> red.)
    assert out["stillQueued"] == {"queued": 1, "row": {"status": "queued", "cancelled": False, "error": None},
                                  "offers": "pause,cancel"}, out["stillQueued"]
    assert out["ranWhenTheSlotCame"]["log"] == ["PUT /vaults/V/uploads/new-sess/chunks/0", COMPLETE], out["ranWhenTheSlotCame"]
    # (mutation: clear `paused` when the run starts -> the PUT and the commit are in this log -> red.)
    assert out["slotCame"]["log"] == [] and out["slotCame"]["o"]["status"] == "paused", out["slotCame"]
    assert out["resumed"]["log"] == ["PUT /vaults/V/uploads/new-sess/chunks/0", COMPLETE] and out["resumed"]["o"]["status"] == "done"


def test_a_picked_file_goes_to_the_row_that_holds_the_session_now():
    # The chooser stays open as long as the user likes, and the tray is rebuilt from the server
    # meanwhile: every row waiting for its file comes back under a NEW id. The pick used to be
    # handed to the row the chooser was opened for -- by then an object in no list -- and nothing
    # happened, silently.
    js = APP_JS.read_text(encoding="utf-8")
    out = _node(_server("".join(_method(js, h) for h in LIFTED + ("_reselect(id) {", "async _continueWith(it, file) {", "async _continueWithInner(it, file) {")), """
    const input = { style: {}, value: '', click() {} };
    Object.assign(document, { getElementById: (id) => (id === 'upload-reselect-input' ? input : null) });
    globalThis.isZkVault = () => false;
    const waiting = (id) => sent(id, 'old-sess', { status: 'needs-file', file: null, restored: true, paused: true });
    // A real 10-byte file: the re-pick is checked against what the server holds, and a chunk the
    // server has no digest for is read again to be sent again.
    const picked = new Blob([new Uint8Array(10)]); Object.defineProperty(picked, 'name', { value: 'X' });
    const pick = () => input.onchange({ target: { files: [picked] } });
    // Rebuilt under a new id between the click and the pick.
    fresh(waiting('k1')); um._reselect('k1');
    const old = um.items.get('k1'); um.items.delete('k1'); um.items.set('k2', { ...old, id: 'k2' });
    await pick(); await um.lastRun; out.rebuilt = { log: log.slice(), rows: [...um.items.keys()], status: um.items.get('k2').status };
    // Gone altogether (its session finished or was cancelled elsewhere): said, not swallowed.
    fresh(waiting('k1')); um._reselect('k1'); um.items.delete('k1');
    await pick(); out.gone = { log: log.slice(), rows: [...um.items.keys()] };
    // Untouched meanwhile: the row the chooser was opened for.
    fresh(waiting('k1')); um._reselect('k1'); await pick(); await um.lastRun; out.same = log.slice();
    out.pickingCleared = !um.items.get('k1').picking;
    """))
    # The re-pick re-syncs with the server, which (here) reports the chunk with no digest, so the
    # chunk is sent again rather than trusted, and then the upload is committed.
    ran = ["GET /vaults/V/uploads/old-sess", "PUT /vaults/V/uploads/old-sess/chunks/0", "POST /vaults/V/uploads/old-sess/complete"]
    # (mutation: hand the pick to the row the chooser was opened for -> nothing happens -> red.)
    assert out["rebuilt"] == {"log": ran, "rows": ["k2"], "status": "done"}, out["rebuilt"]
    assert out["gone"]["rows"] == [] and len(out["gone"]["log"]) == 1, out["gone"]
    assert out["gone"]["log"][0].startswith('toast error "X" is no longer in the upload list, so nothing was uploaded.')
    assert out["same"] == ran and out["pickingCleared"] is True


def test_a_commit_that_outlives_a_sign_out_writes_nothing_into_the_next_tray():
    out = _serve("""
    fresh(sent('o', 'new-sess'));
    let answer; server.completes = [new Promise(res => { answer = res; })];
    const running = um._run('o'); await settle();               // the commit is out
    um.reset();                                                  // the account signs out
    answer({ ok: true, status: 200, json: async () => ({}) }); await running;
    out.afterSignOut = { landed: um._landed.length, log: log.slice() };
    fresh(sent('o', 'new-sess')); await um._run('o'); out.ordinary = um._landed.map(l => l.fileName);
    // A REPLACEMENT: what it replaced is said after its commit -- but not to the next person. And
    // the tray is not drawn again for a row that is no longer anyone's.
    let renders = 0; um.render = () => { renders++; };
    fresh(victim(), ours());
    let late; server.completes = [new Promise(res => { late = res; })];
    const replacing = um._run('o'); await settle(); await settle();
    um.reset(); renders = 0; const said = log.length;
    late({ ok: true, status: 200, json: async () => ({}) }); await replacing;
    out.replacement = { landed: um._landed.length, saidAfter: log.slice(said), renders, before: log.slice(0, said) };
    // The same for a commit that FAILS after the sign-out: its error row is nobody's to draw.
    fresh(sent('o', 'new-sess'));
    let failing; server.completes = [new Promise(res => { failing = res; })];
    const doomed = um._run('o'); await settle();
    um.reset(); renders = 0;
    failing({ ok: false, status: 503, json: async () => ({ detail: 'later' }) }); await doomed;
    out.failedAfter = renders;
    // The landing's OWN check, asked directly: a stale epoch records nothing, the current one does.
    fresh(); um._noteLanded({ vaultId: 'V', fileName: 'stale' }, (um._epoch || 0) - 1); out.staleNoted = um._landed.length;
    um._noteLanded({ vaultId: 'V', fileName: 'now' }, um._epoch || 0); out.currentNoted = um._landed.length;
    """)
    # (mutation: record the landing whatever has happened since -> the next account's tray knows a
    # file name of the last one -> red.)
    assert out["afterSignOut"] == {"landed": 0, "log": [COMPLETE]}, out["afterSignOut"]
    assert out["ordinary"] == ["X"]
    r = out["replacement"]
    assert r["before"] == [DEL_OLD, CANCELLED_ONLY, COMPLETE], r
    # (mutation: only the landing looks at the sign-out -> "...was replaced by this one", naming the
    # last account's file, on the next person's screen, and a render -> red.)
    assert r["saidAfter"] == [] and r["renders"] == 0 and r["landed"] == 0, r
    assert out["failedAfter"] == 0
    assert out["staleNoted"] == 0 and out["currentNoted"] == 1


def test_an_older_upload_continued_after_a_newer_one_of_the_name_landed_stands_aside():
    # After a reload both come back as rows waiting for their files. The user continues the NEWER
    # one and it lands. Continuing the OLDER one afterwards used to commit it, and the server
    # replaced the newer file with it by name: the older bytes winning, silently.
    out = _serve("""
    const pair = () => fresh(
        sent('v', 'old-sess', { status: 'needs-file', file: null, restored: true, order: 61, startedAt: 1000 }),
        sent('o', 'new-sess', { status: 'needs-file', file: null, restored: true, order: 60, startedAt: 2000 }));
    pair(); um.items.delete('v'); um.items.get('o').file = {}; await um._run('o');   // the newer one lands, alone
    um.items.set('v', sent('v', 'old-sess', { status: 'needs-file', file: null, restored: true, order: 900, startedAt: 1000 }));
    log.length = 0; um.resume('v'); out.adopted = !!um.items.get('v').replaces;
    um.items.get('v').file = {}; await um._run('v'); out.olderAfterNewer = snap();
    // The other way round is the ordinary case: the older landed, the newer is continued, and wins.
    fresh(sent('v', 'old-sess', { restored: true, order: 61, startedAt: 1000 })); await um._run('v');
    um.items.set('o', sent('o', 'new-sess', { status: 'needs-file', file: null, restored: true, order: 900, startedAt: 2000 }));
    log.length = 0; um.resume('o'); um.items.get('o').file = {}; await um._run('o'); out.newerAfterOlder = snap();
    """)
    # (mutation: never ask what landed for a row rebuilt from the server -> the older one commits -> red.)
    assert out["adopted"] is True
    assert out["olderAfterNewer"]["log"] == [
        "reselect v", 'toast error A newer upload of "X" has already finished, so this older copy was not uploaded.',
        DEL_OLD], out["olderAfterNewer"]
    assert out["newerAfterOlder"]["log"] == ["reselect o", COMPLETE], out["newerAfterOlder"]


def test_two_files_of_one_name_in_one_drop_end_as_one_file_whichever_gets_there_first():
    # The second of the pair knows the first (it is added when the batch is enqueued); the first does
    # not know the second, and must not: a relation that ran both ways would have each cancel the
    # other. One direction is enough, because the second cannot LAND while the first is alive --
    # every order below ends with exactly one commit, and says which.
    out = _serve("""
    const E1 = () => sent('e1', 'e1-sess', { order: 1, replaces: chose() });
    const E2 = () => sent('e2', 'e2-sess', { order: 2, replaces: { known: { sessions: [], items: ['e1'] } } });
    const commits = () => log.filter(e => e.endsWith('/complete'));
    fresh(E1(), E2()); await um._run('e2'); await um._run('e1'); out.secondFirst = { log: log.slice(), commits: commits() };
    fresh(E1(), E2()); await um._run('e1'); await um._run('e2'); out.firstFirst = { log: log.slice(), commits: commits() };
    fresh(E1(), E2()); um.items.get('e1').status = 'completing';               // the first is mid-commit
    const waiting = um._run('e2'); await settle(); out.parked = timers.length;
    um._noteLanded(um.items.get('e1')); um.items.get('e1').status = 'done'; flush(); await waiting;
    out.together = { log: log.slice(), commits: commits() };
    """)
    C1, C2 = "POST /vaults/V/uploads/e1-sess/complete", "POST /vaults/V/uploads/e2-sess/complete"
    assert out["secondFirst"]["commits"] == [C2] and out["secondFirst"]["log"][0] == "DELETE /vaults/V/uploads/e1-sess"
    overtaken = 'toast error "X" was already uploaded by the earlier transfer, which finished first; the new copy was not uploaded.'
    assert out["firstFirst"]["commits"] == [C1] and overtaken in out["firstFirst"]["log"], out["firstFirst"]
    assert out["parked"] == 1 and out["together"]["commits"] == [] and overtaken in out["together"]["log"], out["together"]


def test_a_refused_cancel_leaves_a_row_that_is_waiting_for_its_file_as_it_was():
    # An 'error' row swaps the re-pick control for a plain Resume, which cannot work without the
    # file. The row is left alone and the refusal is said beside it, by name.
    out = _serve("""
    for (const [key, extra] of [['standard', {}], ['sealedAsItUploads', { isZk: true, zkPipelined: true }]]) {
        fresh(sent('w', 'wait-sess', { status: 'needs-file', file: null, ...extra }));
        server.refuse.add('wait-sess');
        out[key] = { answer: await um.cancel('w'), row: row('w'), log: log.slice(), records: records.slice() };
    }
    fresh(sent('w', 'wait-sess', { status: 'needs-file', file: null })); server.refuse.add('wait-sess');
    out.askedByANewerUpload = { answer: await um.cancel('w', true), row: row('w'), log: log.slice() };
    """)
    by = out["askedByANewerUpload"]
    # (mutation: report it as the user's own cancel on this branch too -> red.)
    assert by["answer"] is False and by["row"] == {"status": "needs-file", "cancelled": False, "error": None}, by
    assert by["log"][1] == 'toast error A newer upload of "X" could not cancel this one — the server did not confirm it.', by
    for key in ("standard", "sealedAsItUploads"):
        r = out[key]
        assert r["answer"] is False
        # (mutation: make every refusal an 'error' row again -> red.)
        assert r["row"] == {"status": "needs-file", "cancelled": False, "error": None}, r
        assert r["log"] == ["DELETE /vaults/V/uploads/wait-sess",
                            'toast error Could not cancel "X" — the server did not confirm it. Try again.'], r
        assert r["records"] == []


def test_a_cancel_that_comes_after_the_finish_shows_the_upload_as_stored():
    # The server answered "not there" and the row went as cancelled while its file was in the vault.
    out = _serve("""
    const asked = async (key, set, it, by) => {
        fresh(it); server[set].add(it.sessionId);
        out[key] = { answer: await um.cancel(it.id, by), row: row(it.id), log: log.slice(), records: records.slice(), landed: um._landed.length };
        flush(); out[key].after = row(it.id);
    };
    await asked('mine', 'stored', sent('w', 'w-sess', { isZk: true }));
    await asked('bySibling', 'stored', sent('w', 'w-sess', {}), true);
    await asked('otherConflict', 'conflict', sent('w', 'w-sess', {}));
    """)
    mine, sibling, other = out["mine"], out["bySibling"], out["otherConflict"]
    # (mutation: 'stored' taken for cancelled -> red.)
    assert mine["answer"] is True and mine["row"]["status"] == "done" and mine["after"] is None, mine
    assert mine["log"] == ["DELETE /vaults/V/uploads/w-sess",
                           'toast info "X" had already finished uploading. Its file is in the vault.'], mine
    assert mine["records"] == ["w-sess"] and mine["landed"] == 1, mine
    # For a newer upload of its name: the same row, without a message about a cancel nobody made.
    assert sibling["answer"] is True and sibling["row"]["status"] == "done" and len(sibling["log"]) == 1, sibling
    # (mutation: any 409 taken for stored -> red.)
    assert other["answer"] is False and other["row"]["status"] == "error" and other["landed"] == 0, other


def _code(js: str, head: str) -> str:
    return strip_comments(_method(js, head))


def test_the_source_half_on_code_only():
    js = APP_JS.read_text(encoding="utf-8")
    # What landed is a LIST of records (name, place, when) -- a set of row ids cannot answer "did
    # this NAME land after I was dropped", and `.some` on a Set is a crash at the fire point.
    manager = js[js.index("const uploadManager = {"):js.index("    reset() {")]
    assert manager.count("    _landed: [],\n") == 1 and "_landed: new Set()" not in manager
    assert "_landed = new Set()" not in js[js.index("const uploadManager = {"):js.index("    _vaultHeaders(vaultId) {")]
    cancel = _code(js, "async cancel(id, forReplacement) {")
    assert cancel.count("gone = await this._endedBy(r, it);") == 1
    assert "if (!gone) {" in cancel and cancel.index("if (!gone) {") < cancel.index("this.items.delete(id);")
    assert cancel.index("return false;") < cancel.index("await zkUploadStore.delete(it.sessionId);")
    fire = _code(js, "async _fireReplacement(it) {")
    # No row is passed over for what its status says: the resolver decides who is a rival, and the
    # only thing the fire step asks of one is whether it is still settling.
    assert "victim" not in fire and "cancelItemIds" not in fire and "this.items.get(" not in fire
    assert fire.count("const rival = this._rivalsToCancel(it)[0];") == 1
    # The WIDER list is read once, at the very end, and only to SAY that an earlier upload which was
    # not ours to cancel is still there -- never to decide what is cancelled.
    assert fire.count("this._liveRivals(it)") == 1
    assert "/delete" not in fire and "deleteId" not in js
    assert fire.count("|| !(await this.cancel(rival.id, it))) {") == 1
    assert fire.count("(rival.sessionId && rival.sessionId === it.sessionId)") == 1
    assert "replacesFired" not in js
    # Withdrawn is read at the top of EVERY turn -- so before each cancel, after each wait, and,
    # on the turn that finds no rival left, with nothing awaited after it.
    # ... and a sign-out counts as withdrawn: the account the step would act for is gone.
    assert fire.count("const withdrawn = () => it.cancelled || it.status === 'error' || this._stale(it);") == 1
    # ... once per turn; nothing is awaited between the last turn's read and the way out of the step.
    W, H = "if (withdrawn()) { sayCancelled(); return false; }", "if (held()) { sayCancelled(); return false; }"
    # Nothing in this step claims a REPLACEMENT: the commit comes after it and can still fail.
    assert "replaced by this one" not in fire and fire.count("return { cancelled };") == 1
    assert fire.count(W) == 1 and fire.count(H) == 1
    loop = fire.index("for (let turn = 0; ; turn++) {")
    assert loop < fire.index(W) < fire.index(H) < fire.index("if (this._landedSince(it)) {") \
        < fire.index("const rival = this._rivalsToCancel(it)[0];") < fire.index("if (!rival) break;") \
        < fire.index("await this.cancel(rival.id, it)") < fire.index("this._liveRivals(it)")
    # `break` is the ONLY way out of the loop that goes on, and nothing is awaited after the
    # loop's end -- so the read at the top of that last turn still holds.
    assert fire.count("break;") == 1
    assert "await " not in fire[fire.index("            cancelled++;\n        }\n"):]
    drop = _code(js, "async _dropReplacement(it, message) {")
    assert drop.index("showError(message);") < drop.index("it.status = 'error';") \
        < drop.index("if (!(await this.cancel(it.id))) {")
    # A refused cancel leaves `paused` set so the send loop stops. The loop must not then relabel
    # the row "paused": that would wipe the one sentence saying the cancel failed.
    run = _code(js, "async _run(id) {")
    assert run.count("if (it.paused) { if (it.status !== 'error') it.status = 'paused'; this.render(); return; }") == 1
    # (The bare form exists once, AFTER the fire step, where a pause is honoured before the commit;
    # the send loop's own read is the guarded one above.)
    assert run.index("if (it.paused) { if (it.status !== 'error')") < run.index("/chunks/${i}`")
    # And a dropped or withdrawn replacement returns before the commit -- read once more by the
    # run itself, after the step and before the commit.
    FIRED = "const fired = await this._fireReplacement(it);"
    assert run.count(FIRED) == 1 and run.count("if (!fired) return;") == 1
    # ... and the claim is made only after the commit: past `/complete`, past the landing.
    assert run.index("/complete`") < run.index("this._noteLanded(it, epoch);") < run.index("replaced by this one.")
    # Once after the last step, and once when the server was busy at the commit and the user took it back meanwhile.
    assert run.count("if (it.cancelled || it.status === 'error') return;") == 2
    # Twice: at the run's entry (a row paused while it waited for a slot stays paused -- and the flag
    # is NOT cleared there, or Pause on a queued row would do nothing), and after the fire step.
    assert run.count("if (it.paused) { it.status = 'paused'; this.render(); return; }") == 2 and "it.paused = false" not in run
    assert run.index("if (it.paused) { it.status = 'paused'; this.render(); return; }") < run.index("it._running = true;")
    assert run.index(FIRED) \
        < run.index("if (it.cancelled || it.status === 'error') return;") \
        < run.rindex("if (it.paused) { it.status = 'paused'; this.render(); return; }") < run.index("/complete`")
    # resume() stands down for a row that is running or being cancelled. For one whose run is QUEUED
    # it queues nothing more -- but it lifts a pause, so the queued run goes when its slot comes
    # (behaviourally pinned in the queued-pause test). The send loop's read of `cancelled` before
    # the commit is source-only by construction: every cancel also sets `paused`, read on the next line.
    resume = _code(js, "resume(id) {")
    assert resume.count("if (it._running || it.cancelled) return;") == 1 and resume.count("if (it._pending) {") == 1
    assert resume.index("if (it._pending) {") < resume.index("this._adoptRivals(it);")
    ENTRY = "if (it.cancelled || it._running || it.status === 'done' || it.stored) return;"
    assert run.count(ENTRY) == 1 and run.index("it._pending = false;") < run.index(ENTRY) < run.index("it.status = 'uploading';")
    assert run.count("if (it.cancelled) { await this._abandonSession(it); return; }") == 2
    # The run re-enters ITSELF when the commit reports missing chunks; the mark is given up first,
    # or that retry would be turned away by the guard meant for a second, foreign entry.
    # ... and it is retried IN THE SLOT THIS RUN HOLDS: never through the gate again from inside it.
    assert "this.run(id)" not in run
    retry = run.index("return await this._run(id);")
    assert run.rindex("it._running = false;", 0, retry) > run.index("missing_chunks")
    assert run.count("} finally {\n            this._aborts.delete(it._abort);\n            it._running = false;\n"
                     "            if (taken) this._nameIsTaken(it, taken);\n"
                     "            if (again) this.resume(id);\n        }") == 1
    # The refusal is decided on the row as it is THEN; no snapshot of it is taken at entry.
    assert "waitingForFile" not in cancel and cancel.count("if (it.status === 'needs-file') {") == 1
    assert cancel.index("it.cancelled = false;") < cancel.index("if (it.status === 'needs-file') {")


def test_the_open_vaults_password_goes_only_to_that_vault():
    """An upload into another vault than the one open (the chat's, into the person's main vault; a row left running
    after moving to another vault) is never sent what the open one gave for its password, but what its own did.
    What it sends, run: test_a_transfer_goes_to_its_own_vault.py."""
    js = APP_JS.read_text(encoding="utf-8")
    headers = _code(js, "_vaultHeaders(vaultId) {")
    assert "VaultReceipts.keyOf(vaultId)" in headers and "currentVault" not in headers and "vaultKey" not in headers
    # (mutation: drop the vault argument from any call -> red.)
    assert "_vaultHeaders()" not in js
    assert js.count("this._vaultHeaders(it.vaultId)") >= 10


def test_a_file_that_cannot_be_read_is_told_from_a_lost_connection():
    """One byte at the first part the server does not hold: before the part is sent, for in two browsers the request
    would have no end, and after a failure the server did not name, for the file may have gone meanwhile. The real
    files: test_ui_unreadable_file.py.

    Mutations: the byte at the start of the file; a slow read taken for a failed one; asked after a refusal too; not
    asked before; not asked after; an encrypted upload's failure not asked about; the row written to after a cancel or a
    sign-out."""
    out = _serve("""
    const lost = { then: (_, no) => no(new TypeError('Failed to fetch')) };
    // ``bytes``: what each read of one byte comes to, in turn.
    const go = async (answer, bytes, extra) => {
        const asked = [];
        let told = null;                               // whoever waits for the upload, as a message does
        const file = { size: 25, slice: (from, to) => {
            if (to - from !== 1) return { arrayBuffer: async () => new ArrayBuffer(to - from) };
            asked.push([from, to]);
            return { arrayBuffer: bytes.shift() };
        } };
        fresh(sent('o', 'new-sess', { file, zkPlain: { file }, totalChunks: 3, totalSize: 25, chunkSize: 10,
            watch: { failed: (why) => { told = why; } }, ...extra }));
        server.puts = [answer, answer];
        const run = um._run('o');
        for (let i = 0; i < 4; i++) { await settle(); flush(); }
        await run;
        return { asked, told, puts: log.filter(e => e.startsWith('PUT')).length, row: row('o') };
    };
    const no = async () => { throw Object.assign(new Error('gone'), { name: 'NotReadableError' }); };
    const yes = async () => new ArrayBuffer(1);
    const slow = () => new Promise(() => {});
    out.before = await go(lost, [no]);
    out.meanwhile = await go(lost, [yes, no]);
    out.lost = await go(lost, [yes, yes]);
    out.slow = await go(lost, [slow, slow]);
    out.refused = await go({ ok: false, status: 507, json: async () => ({ detail: 'The vault is full' }) }, [yes, no]);
    const seal = um._sealUploadChunk;
    um._sealUploadChunk = async () => { throw Object.assign(new Error('CryptoError(X@y)'), { name: 'CryptoError',
        isCryptoError: true, code: 'X' }); };
    const zk = { isZk: true, zkPipelined: true, zkStream: { chunkSize: 5 } };
    out.sealed = await go(lost, [no], zk);
    out.unsealed = await go(lost, [yes], zk);
    um._sealUploadChunk = seal;
    out.cancelled = await go(lost, [yes, async () => { um.items.get('o').cancelled = true; throw new Error('gone'); }]);
    let held = null;
    const leaves = async () => { held = um.items.get('o'); um.reset(); throw new Error('gone'); };
    out.signedOut = await go(lost, [yes, leaves]);
    out.signedOut.error = held.error || null;
    """)
    at = [10, 11]
    for key, asked, puts in (("before", [at], 0), ("meanwhile", [at, at], 1), ("sealed", [at], 0)):
        one = out[key]
        assert (one["asked"], one["puts"], one["row"]["status"]) == (asked, puts, "error"), (key, one)
        assert one["row"]["error"].startswith("DockVault could not read this file. "), (key, one)
        assert one["told"] == one["row"]["error"], (key, one)
    # Not the browser's own words for it ("Failed to fetch"). Mutation: the error not marked where it is sent.
    away = "The vault could not be reached. Resume goes on where it stopped."
    assert out["lost"]["row"]["error"] == out["slow"]["row"]["error"] == out["lost"]["told"] == away, out
    assert out["unsealed"]["row"]["error"] == "not encrypted", out
    assert out["refused"]["row"]["error"] == "The vault is full" and out["refused"]["asked"] == [at], out
    assert not out["cancelled"]["row"]["error"] and not out["signedOut"]["error"], out
