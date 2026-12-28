"""Guards in the upload path, each RUN with its condition true and false.

Each of these had a pin already, and each pin was a count-and-order check on the source: the guarded
line present exactly once, in its place. Every one of them stayed green with `if (false)` written on
the line above -- the string intact, the count one, the order unchanged, the behaviour dead. A pin on
the shape of code is a smoke alarm; it is not the claim. The claim is made here by lifting the
shipped code verbatim into the same Node harness that already drives the send loop, and DRIVING it:

* the zero-knowledge over-threshold guard in ``uploadFiles`` -- a file the uploader's context could
  never download again is refused BEFORE anything is sealed, and the rest of the drop still goes;
* the question about a taken name -- one answer is for one file, and dismissing it skips that file alone;
* the refused-entry filter in ``uploadFiles`` -- a refused entry leaves the batch WITH the
  destructive step it carried, so a refused overwrite cannot delete the original it will not replace;
* the per-chunk MAC persist in ``_run`` -- each frame's MAC is on disk BEFORE its bytes go out;
* the MAC-mismatch restart in ``_reopenPipelined`` -- a resume handed a different file, or a frame
  the record cannot vouch for, becomes a NEW attempt under a new token, never a continuation.
"""
import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

from _js_source import strip_comments  # noqa: E402
from test_upload_tray_controls import _method, _node, _serve  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
APP_JS = ROOT / "static" / "js" / "app.js"


def _function(js: str, head: str) -> str:
    """One top-level function, verbatim, from its head to its closing `}` at column 0."""
    start = js.index(head)
    return js[start:js.index("\n}\n", start) + 3]


def _js() -> str:
    return APP_JS.read_text(encoding="utf-8")


# ---- uploadFiles: the over-threshold guard and the refused-entry filter --------------------------------

UPLOAD_FILES = """
const API_BASE = '';
const MAX_BUFFERED_DOWNLOAD_BYTES = 100;
const formatBytes = (n) => n + ' B';
const said = [];
const showError = (m) => said.push(m);
const enqueued = [];
const state = { currentVault: { id: 'V', zk: true }, currentFolderId: null, currentFiles: [], downloadSink: 'buffered',
                canWriteCurrentVault: true };
const isZkVault = (v) => !!(v && v.zk);
const zkGetCurrentDekVersion = async () => 1;
const zkGetVaultDek = async () => 'dek';
let zkGetWriteDek = async () => 'dek';
const zkNewObjId = () => 'obj-' + (zkNewObjId.n = (zkNewObjId.n || 0) + 1);
const zkUploadNameCandidates = async () => ['bi'];
const isCodedCryptoError = () => false, safeMessageForCode = () => '';
const zkWriteFailureMessage = (e) => (e && e.zkKeyMismatch) ? e.message
    : (isCodedCryptoError(e) ? safeMessageForCode(e.code, 'unlock') : 'This could not be saved. Try again.');
const sealed = [];                                 // every name the library was asked to seal
const lib = {
    nameBlindIndex: async (name) => 'bi:' + name,
    encryptName: async (name) => { sealed.push(name); return 'enc:' + name; } };
const eccLib = () => lib;
let answer = { action: 'skip' };                  // the user's answer to a same-name question
const asked = [];
let ask = async () => answer;
let resolveUploadConflict = (name) => { asked.push(name); return ask(name); };
let may = true, mayAsked = 0;                      // whether the person may replace files, and how often it was asked
const mayReplaceFilesIn = async () => { mayAsked += 1; return may; };
const noted = [];                                  // the skipped files the tray is told of, batch by batch
let _questions = Promise.resolve(), listed = true, modalOpen = false;
const listedHere = () => listed;
const document = { querySelector: () => (modalOpen ? {} : null) };
const held = [];                                   // the rows the tray was asked to show meanwhile, and what they said
const uploadManager = { items: new Map(), _samePlace: () => true, _holdsName: () => true, _epoch: 0, preparing: new Map(),
    noteSkipped(names, place) { if (names.length) noted.push([names, place.folderId]); },
    holdPlaces(files, place, why) {
        const h = { names: files.map((f) => f.name), said: [why], dropped: new Set(), over: false };
        held.push(h);
        return { say: (t) => h.said.push(t), wants: (f) => !h.dropped.has(f.name), end: () => { h.over = true; } }; },
    _sameNameRows: () => [], _knownFrom: (rows) => ({ rows }),
    enqueueNamed(list, place) { enqueued.push(...list.map(e => ({ name: e.name, size: e.file.size,
        sealedFrameByFrame: !!e.zkPlain, refusedButQueued: !e.zkPlain, replaces: e.replaces || null,
        ...(e.keepBoth ? { keepBoth: e.keepBoth } : {}) }))); } };
class File { constructor(parts, name, opts) { this.name = name; this.size = parts.reduce((n, p) => n + (p.byteLength || p.size || 0), 0); this.type = (opts || {}).type || ''; }
    slice() { return this; } async arrayBuffer() { return new ArrayBuffer(this.size); } }
const file = (name, size) => ({ name, size, type: '', arrayBuffer: async () => new ArrayBuffer(size) });
%s
const drop = async (files, setup) => {
    said.length = 0; enqueued.length = 0; sealed.length = 0; answer = { action: 'skip' };
    state.downloadSink = 'buffered'; state.currentFiles = [];
    if (setup) setup();
    await uploadFiles(files);
    return { said: said.slice(), enqueued: enqueued.slice(), sealed: sealed.slice() };
};
(async () => {
    const out = {};
%s
    process.stdout.write(JSON.stringify(out));
})().catch(e => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
"""


def _upload_files(scenarios: str) -> dict:
    js = _js()
    lifted = "".join(_function(js, h) for h in (
        "async function uploadFiles(files) {", "async function prepareUploads(arr, _place, epoch, held) {",
        "function askInTurn(ask) {", "function nameAsStored(name) {", "function withAnEnd(step) {",
        "function zkUploadDecision(size, sink, threshold) {",
        "function uniqueUploadName(name, existing) {"))
    return _node(UPLOAD_FILES % (lifted, scenarios))


def test_a_file_the_uploaders_context_could_never_download_is_refused_before_anything_is_sealed():
    out = _upload_files("""
    // A context that cannot stream a download: the big file is refused, the small one goes.
    out.buffered = await drop([file('big.bin', 1000), file('small.bin', 50)]);
    // A streaming context: the same drop is unrestricted.
    out.streaming = await drop([file('big.bin', 1000), file('small.bin', 50)], () => { state.downloadSink = 'streaming'; });
    // The policy is not known: refused too, with the wording that asks for a retry, not the browser blamed.
    out.unknown = await drop([file('big.bin', 1000)], () => { state.downloadSink = undefined; });
    """)
    b = out["buffered"]
    # (mutation: `if (false)` on the line above the guard -> the big file is enqueued, sealed frame
    # by frame, and this round's first medium is back -> red.)
    assert [e["name"] for e in b["enqueued"]] == ["small.bin"], b
    assert b["enqueued"][0]["sealedFrameByFrame"] is True
    assert len(b["said"]) == 1 and b["said"][0].endswith(
        "too large to download again in this browser. Ask an administrator."), b
    # Nothing of the refused file was sealed: not its name, and it never reached the uploader.
    assert b["sealed"] == ["small.bin"], b
    s = out["streaming"]
    assert [e["name"] for e in s["enqueued"]] == ["big.bin", "small.bin"] and s["said"] == [], s
    u = out["unknown"]
    assert u["enqueued"] == [] and len(u["said"]) == 1, u
    assert "could not be uploaded. Reload the page and try again." in u["said"][0], u


def test_a_refused_entry_leaves_the_batch_with_the_destructive_step_it_carried():
    out = _upload_files("""
    // 'big.bin' already exists as file F; the user answers "replace". The entry carries F's id.
    // It is then refused (over the threshold in a buffered context) -- and must leave WITH what it
    // replaces, or the uploader would cancel an upload for a file that will never take its place.
    out.refusedOverwrite = await drop([file('big.bin', 1000), file('small.bin', 50)], () => {
        state.currentFiles = [{ id: 'F', name: 'big.bin', type: 'file' }];
        answer = { action: 'overwrite' };
    });
    // The same answer for a file that is NOT refused: the step travels with the entry to the uploader.
    out.keptOverwrite = await drop([file('big.bin', 1000)], () => {
        state.currentFiles = [{ id: 'F', name: 'big.bin', type: 'file' }];
        state.downloadSink = 'streaming';
        answer = { action: 'overwrite' };
    });
    """)
    r = out["refusedOverwrite"]
    # (mutation: `if (false)` on the line above the filter -> the refused entry is enqueued,
    # unsealed, with `replaces.files` naming F -> red.)
    assert [e["name"] for e in r["enqueued"]] == ["small.bin"], r
    assert all(e["replaces"] is None for e in r["enqueued"]), r
    assert not any(e["refusedButQueued"] for e in r["enqueued"]), r
    k = out["keptOverwrite"]
    assert len(k["enqueued"]) == 1 and k["enqueued"][0]["replaces"]["files"] == ["F"], k


# ---- _run: each frame's MAC is persisted BEFORE its chunk is sent ------------------------------------

def test_each_chunks_frame_macs_are_on_disk_before_its_bytes_go_out():
    js = _js()
    seal = _method(js, "async _sealUploadChunk(it, index) {")
    frames = _function(js, "function zkUploadChunkFrames(index, totalFrames, framesPerChunk) {")
    out = _serve(frames + """
    const ZK_FRAMES_PER_UPLOAD_CHUNK = 2;
    um._openZkStream = async () => {};
    // The real sealer, fed by a writer session that returns one MAC per frame.
    um._sealUploadChunk = (function () { return { """ + seal + """ }; })()._sealUploadChunk;
    const persisted = [];                        // what the record held, each time it was written
    um._persistResume = async (it) => { persisted.push({ at: log.length, macs: it.frameMacs.slice() }); };
    const stream = { totalChunks: 6, header: () => new Uint8Array(28),
        sealFrame: async (f) => ({ mac: 'mac' + f, frame: new Uint8Array(4) }) };
    // Three chunks of two frames each; nothing on the server yet.
    const it = sent('z', 'z-sess', { isZk: true, zkPipelined: true, zkStream: stream, frameMacs: [],
        clientFileId: 'obj', totalChunks: 3, chunkSize: 8, received: new Set(), lastPut: null, replaces: null });
    fresh(it);
    server.puts = [0, 1, 2].map(i => ({ ok: true, status: 200, json: async () => ({ complete: i === 2, bytes_received: 10 }) }));
    await um._run('z');
    out.puts = log.filter(e => e.startsWith('PUT ')).map(e => log.indexOf(e));
    out.persisted = persisted;
    out.status = row('z').status;
    out.macs = it.frameMacs;
    """)
    assert out["status"] == "done", out
    assert out["macs"] == ["mac0", "mac1", "mac2", "mac3", "mac4", "mac5"]
    # (mutation: `if (false)` on the line above the persist -> nothing is ever persisted -> red.
    #  mutation: persist AFTER the PUT -> the record written before chunk i's PUT lacks chunk i's
    #  MACs -> red.)
    assert len(out["puts"]) == 3
    for i, put_at in enumerate(out["puts"]):
        before = [p for p in out["persisted"] if p["at"] <= put_at]
        assert before, "chunk %d went out with no record written first" % i
        held = before[-1]["macs"]
        want = ["mac%d" % f for f in range(2 * i, 2 * i + 2)]
        assert held[2 * i:2 * i + 2] == want, "chunk %d went out before its MACs were on disk: %r" % (i, held)


# ---- _reopenPipelined: a different file becomes a new attempt, never a continuation --------------------

REOPEN = """
const API_BASE = '';
const said = [], log = [];
const showError = (m) => said.push(m);
const showWarning = (m) => said.push(m), showInfo = (m) => said.push(m);
const state = { currentVault: null }, isZkVault = () => false;
const zkUploadStore = { delete: async () => {} };
const isCodedCryptoError = (e) => !!(e && e.code), safeMessageForCode = () => 'coded';
const FILE_NOT_READ = 'not read';
const VAULT_NOT_REACHED = 'not reached';
let gone = false; const cannotReadFile = async (file, at) => gone && at === 0;
const zkGetVaultDek = async () => 'dek';
const zkGetWriteDek = async () => 'dek';
const ZK_FRAMES_PER_UPLOAD_CHUNK = 2;
let held = [];                                    // what the server says it holds
let signOutDuringGet = false, duringGet = null;
const fetch = async (url, opts) => {
    log.push(((opts && opts.method) || 'GET') + ' ' + url);
    if (!opts || opts.method !== 'DELETE') {
        duringGet = um._aborts.size;          // looked at WHILE the request is in flight
        if (signOutDuringGet) { um._epoch = (um._epoch || 0) + 1; }
    }
    return { ok: true, json: async () => ({ received_chunks: held }) };
};
// The writer session for a given file: its frame MACs are a function of the file's bytes.
const lib = { resumeContentV2Encryption: async (file, dek, ctx, st) => ({ totalChunks: 6, blobId: 'blob-' + file.bytes,
    frameMac: async (f) => file.bytes + ':' + f }) };
const eccLib = () => lib;
%s
const um = {
    _vaultHeaders() { return {}; },
    // Every request the manager makes goes through the gate, this one included: the harness lifts
    // the real one rather than stubbing it, so a reopen that bypassed it would not be exercised here.
    _epoch: 0, _aborts: new Set(),
    _stale(it) { return it._epoch !== undefined && it._epoch !== (this._epoch || 0); },
    _say(it, fn) { if (!this._stale(it)) fn(); },
    _send(it, url, opts) { if (this._stale(it)) throw new Error('signed out'); return fetch(url, opts); },
    _restartAsNewAttempt(it, file) { log.push('restart'); this.restarted = { it: it.id, file: file.bytes };
        // The shipped restart's first act is a DELETE of the old session, through the gate.
        return this._send(it, '/vaults/' + it.vaultId + '/uploads/' + it.sessionId,
            { method: 'DELETE' }).then(() => log.push('DELETE sent'), () => log.push('DELETE refused')); },
    _start(it) { log.push('start'); this.started = it.id;
        // The shipped _start schedules the run, which re-stamps the row with a controller of
        // its OWN before the re-pick's finally runs. Modelled here because that ordering is
        // what decides whether the finally releases the right one.
        it._epoch = this._epoch || 0; it._abort = new AbortController(); this._aborts.add(it._abort); },
%s
};
const attempt = async (fileBytes, serverHeld, record) => {
    said.length = 0; log.length = 0; um.restarted = null; um.started = null; held = serverHeld;
    const it = { id: 'r', vaultId: 'V', sessionId: 'old-sess', clientFileId: 'obj', zkKeyVersion: 1,
        zkResume: record, received: new Set(), needsServerSync: true };
    await um._reopenPipelined(it, { size: 100, bytes: fileBytes });
    return { log: log.slice(), restarted: um.restarted, started: um.started, said: said.slice(),
             continued: !!it.zkStream, received: [...it.received], blobId: it.blobId || null };
};
// The record a first attempt on file 'A' left: its MACs, for all six frames.
const recordOfA = () => ({ totalPlaintext: 100, frameMacs: [0, 1, 2, 3, 4, 5].map(f => 'A:' + f) });
(async () => {
    const out = {};
%s
    process.stdout.write(JSON.stringify(out));
})().catch(e => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
"""


def _reopen(scenarios: str) -> dict:
    js = _js()
    frames = _function(js, "function zkUploadChunkFrames(index, totalFrames, framesPerChunk) {")
    bodies = (_method(js, "async _reopenPipelined(it, file) {")
              + _method(js, "async _continueWith(it, file) {")
              + _method(js, "async _continueWithInner(it, file) {"))
    return _node(REOPEN % (frames, bodies, scenarios))


def test_a_resume_handed_a_different_file_becomes_a_new_attempt_and_never_continues_under_the_old_token():
    out = _reopen("""
    // The same file the record was made from: every held frame checks out; the upload continues.
    out.same = await attempt('A', [0, 1], recordOfA());
    // A DIFFERENT file of the same size: the held frames do not check out -> a new attempt.
    out.edited = await attempt('B', [0, 1], recordOfA());
    // The same file, but a held frame the record cannot vouch for (no MAC stored): a new attempt.
    const partial = recordOfA(); partial.frameMacs[3] = undefined;
    out.unvouched = await attempt('A', [0, 1], partial);
    // A different size: a new attempt, before the server is even asked.
    out.resized = await attempt('A', [0], { totalPlaintext: 99, frameMacs: recordOfA().frameMacs });
    // Nothing held yet: nothing to check, so the record's file continues.
    out.nothingHeld = await attempt('B', [], recordOfA());
    // One that cannot be read: said, and nothing asked, ended or begun. (mutation: not asked -> red.)
    gone = true; out.gone = await attempt('A', [0, 1], recordOfA());
    """)
    unread = out["gone"]
    assert unread["said"] == ["not read"] and unread["log"] == [] and unread["restarted"] is None, unread
    s = out["same"]
    assert s["started"] == "r" and s["restarted"] is None and s["continued"] is True, s
    assert s["received"] == [0, 1] and s["blobId"] == "blob-A", s
    # (mutation: `if (false)` on the line above the restart inside the frame loop -> the edited file
    # CONTINUES under the old token with the server's frames of the other file -> red.)
    for key in ("edited", "unvouched"):
        r = out[key]
        assert r["restarted"] == {"it": "r", "file": "A" if key == "unvouched" else "B"}, (key, r)
        assert r["started"] is None and r["continued"] is False and r["received"] == [], (key, r)
        # The stub logs the restart and then makes the DELETE the real one makes, through the
        # gate; what matters here is that the restart happened and nothing was continued.
        assert "restart" in r["log"] and r["log"].count("start") == 0, (key, r)
    rs = out["resized"]
    assert rs["restarted"] == {"it": "r", "file": "A"}, rs
    assert rs["log"][0] == "restart" and "GET" not in " ".join(rs["log"]), rs
    n = out["nothingHeld"]
    assert n["started"] == "r" and n["restarted"] is None, n


# ---- the question about a taken name: one answer, one file ------------------------------------------------

ONE_EACH = """
    // Every name but 'free' is taken, and the vault is not a zero-knowledge one: only the question matters here.
    state.currentVault = { id: 'V' };
    state.currentFiles = ['a', 'b', 'c'].map((name) => ({ id: 'id-' + name, name, type: 'file' }));
    const went = () => enqueued.map((e) => [e.name, e.replaces && e.replaces.files[0]]);
    const rest = async () => { for (let i = 0; i < 30; i++) await null; };
"""


def test_one_skipped_file_leaves_the_others_and_is_named():
    out = _upload_files(ONE_EACH + """
    ask = async (name) => ({ a: { action: 'skip' }, b: { action: 'overwrite' }, c: { action: 'skip' } })[name];
    out.count = await uploadFiles(['a', 'b', 'free', 'c'].map((name) => file(name, 1)));
    Object.assign(out, { asked, went: went(), noted, said });""")
    assert out["asked"] == ["a", "b", "c"] and out["said"] == []
    assert out["went"] == [["b", "id-b"], ["free", None]]
    assert out["noted"] == [[["a", "c"], None]], "one row for the whole drop, in the folder it was dropped into"
    assert out["count"] == 2


def test_what_was_chosen_goes_with_the_file():
    """"Keep both" goes on by itself when the next name is taken too, a name somebody typed is asked about; and of two
    files of one name, sealed under different keys, both are named."""
    out = _upload_files(ONE_EACH + """
    state.currentFiles.push({ id: 'id-a2', name: 'a', type: 'file' });
    ask = async (name) => ({ a: { action: 'overwrite' }, b: { action: 'autorename', name: 'b - 1' },
        c: { action: 'rename', name: 'typed' } })[name];
    await uploadFiles(['a', 'b', 'c'].map((name) => file(name, 1)));
    out.went = enqueued.map((e) => [e.name, e.replaces && e.replaces.files, e.keepBoth || null]);""")
    assert out["went"] == [["a", ["id-a", "id-a2"], None], ["b - 1", None, {"base": "b", "tried": []}],
                           ["typed", None, None]], out


def test_one_answer_for_all_and_two_files_of_one_name_in_one_drop():
    out = _upload_files(ONE_EACH + """
    ask = async () => ({ action: 'overwrite', applyAll: true });
    await uploadFiles(['a', 'b', 'free', 'c'].map((name) => file(name, 1)));
    out.all = [asked.splice(0), went()]; enqueued.length = 0;
    // "Keep both" twice for one name: the second one's name is not the first one's.
    resolveUploadConflict = async (name, free) => ({ action: 'autorename', name: free });
    await uploadFiles([file('a', 1), file('a', 2)]); out.names = went().map(([name]) => name);
    """)
    assert out["all"] == [["a"], [["a", "id-a"], ["b", "id-b"], ["free", None], ["c", "id-c"]]], out
    assert len(set(out["names"])) == 2 and "a" not in out["names"], out["names"]


def test_replace_is_not_offered_to_somebody_who_may_not_delete():
    """The question knows it before a byte is sent. "Replace" for all, said of an upload of theirs that is on its way,
    is not said of a file: that one is asked about, without it."""
    out = _upload_files(ONE_EACH + """
    const told = [];
    resolveUploadConflict = async (name, free, by, more) => { told.push([name, by, !!(more && more.mayNot)]);
        return by === 'upload' ? { action: 'overwrite', applyAll: true } : { action: 'autorename', name: free }; };
    const go = async (names, right) => { may = right; mayAsked = 0; told.length = 0; enqueued.length = 0;
        await uploadFiles(names.map((name) => file(name, 1))); return [told.slice(), went(), mayAsked]; };
    out.may = await go(['a'], true); out.may_not = await go(['a', 'b'], false);
    uploadManager.items.set('u', { id: 'u', fileName: 'u' });
    out.after_all = await go(['u', 'a'], false); out.for_all = await go(['u', 'a', 'b', 'c'], true);
    """)
    assert out["may"][0] == [["a", "file", False]], out["may"]
    assert out["may_not"][0] == [["a", "file", True], ["b", "file", True]], out["may_not"]
    # (mutation: the answer for all counts for a file they may not replace -> asked once, and sent for nothing -> red.)
    assert out["after_all"][0] == [["u", "upload", False], ["a", "file", True]], out["after_all"]
    assert ["a", "id-a"] not in out["after_all"][1], out["after_all"]
    # Allowed, the one answer is for all of them, and the vault is asked once, not for each file.
    assert out["for_all"][0] == [["u", "upload", False]] and out["for_all"][2] == 1, out["for_all"]
    assert out["for_all"][1][1:] == [["a", "id-a"], ["b", "id-b"], ["c", "id-c"]], out["for_all"]


def test_a_drop_that_waited_looks_again_when_its_turn_comes():
    """The list may be on its way again by then, or the person signed out; its rows go either way."""
    out = _upload_files(ONE_EACH + """
    const turn = async (meanwhile) => { const open = []; held.length = 0; enqueued.length = 0; said.length = 0;
        ask = (name) => new Promise((resolve) => open.push([name, resolve]));
        const first = uploadFiles([file('a', 1)]), second = uploadFiles([file('free', 1)]); await rest();
        meanwhile(); open[0][1]({ action: 'skip' }); await first; await second;
        return { went: went(), said: said.slice(), over: held.map((h) => h.over) }; };
    out.still = await turn(() => {});
    out.opening = await turn(() => { listed = false; }); listed = true;
    // Two folders' questions, one behind the other; the second one's person signs out before it is asked.
    const open = []; asked.length = 0; ask = (name) => new Promise((resolve) => open.push([name, resolve]));
    const first = uploadFiles([file('a', 1)]);
    await rest(); state.currentFolderId = 'D'; const second = uploadFiles([file('b', 1)]); await rest();
    uploadManager._epoch = 1; open[0][1]({ action: 'skip' }); await first; await rest();
    out.signedOut = open.map(([name]) => name); if (open[1]) open[1][1]({ action: 'skip' }); await second;""")
    assert out["still"]["went"] == [["free", None]] and set(out["still"]["over"]) == {True}, out["still"]
    assert out["opening"]["went"] == [] and "being opened again" in out["opening"]["said"][-1], out["opening"]
    assert set(out["opening"]["over"]) == {True}, out["opening"]
    assert out["signedOut"] == ["a"], out


def test_a_second_drop_waits_for_the_question_about_the_first():
    # Two questions at once stood in one window: "Replace" for the second file answered the first one too, and
    # replaced it without a word.
    out = _upload_files(ONE_EACH + """
    const open = [];
    ask = (name) => new Promise((resolve) => open.push([name, resolve]));
    const [first, second, third] = ['a', 'b', 'free'].map((name) => uploadFiles([file(name, 1)]));
    await rest();
    out.atOnce = open.map(([name]) => name);
    open[0][1]({ action: 'skip' }); await first; await rest();
    out.then = open.map(([name]) => name); out.meanwhile = went();
    open[1][1]({ action: 'overwrite' });
    out.counts = [await first, await second, await third];
    Object.assign(out, { went: went(), noted, idle: uploadManager.preparing.size });""")
    assert out["atOnce"] == ["a"], "a second question was asked beside an open one"
    assert out["then"] == ["a", "b"] and out["meanwhile"] == []
    assert out["went"] == [["b", "id-b"], ["free", None]] and out["noted"] == [[["a"], None]]
    assert out["counts"] == [0, 1, 1] and out["idle"] == 0


def test_a_third_drop_waits_for_the_second_when_the_first_is_through():
    out = _upload_files(ONE_EACH + """
    const open = [];
    ask = (name) => new Promise((resolve) => open.push([name, resolve]));
    const first = uploadFiles([file('a', 1)]), second = uploadFiles([file('b', 1)]);
    await rest();
    open[0][1]({ action: 'skip' }); await first; await rest();
    const third = uploadFiles([file('c', 1)]);           // the question about the second is open
    await rest(); out.meanwhile = open.map(([name]) => name);
    open[1][1]({ action: 'skip' }); await second; await rest();
    out.then = open.map(([name]) => name);
    if (open[2]) open[2][1]({ action: 'overwrite' });
    await third; out.went = went();""")
    assert out["meanwhile"] == ["a", "b"], "asked beside the question that was open"
    assert out["then"] == ["a", "b", "c"] and out["went"] == [["c", "id-c"]]


QUESTION = """
const said = [], heard = {};
const part = (id) => heard[id] = heard[id] || { id, on: new Set(), classes: new Set(), value: '', textContent: '',
    classList: { add: (c) => heard[id].classes.add(c), remove: (c) => heard[id].classes.delete(c) },
    addEventListener: (_, fn) => heard[id].on.add(fn), removeEventListener: (_, fn) => heard[id].on.delete(fn),
    focus() {}, select() {}, replaceChildren() {}, style: {},
    closest: () => part(id === 'uc-applyall' ? 'all-row' : 'replace-row'),
    click: () => [...heard[id].on].forEach((fn) => fn()) };
const radios = ['autorename', 'overwrite', 'rename'].map((value) => Object.assign(part('radio-' + value), { value }));
const modal = Object.assign(part('upload-conflict-modal'), { querySelectorAll: () => radios,
    querySelector: () => radios.find((r) => r.checked) || null });
const document = { getElementById: part };
const forgetNamesAskedAbout = () => {};           // in a browser: test_ui_a_left_vault_is_forgotten.py
let closeIt = null;                                // what Escape and a click beside the window call (dialogs.js)
const window = { Dialogs: { own: (dialog, close) => { closeIt = close; } } };
%s
(async () => {
    const out = {}, open = () => modal.classes.has('active');
    const answers = [], put = (name) => resolveUploadConflict(name, name + ' - 1').then((a) => answers.push([name, a]));
    const rest = async () => { for (let i = 0; i < 5; i++) await null; };
    put('a'); out.asks = [open(), heard['uc-name'].textContent];
    closeIt(); await rest(); out.closed = [open(), answers.slice()];
    const late = closeIt;
    put('b'); radios.forEach((r) => { r.checked = r.value === 'overwrite'; });
    late(); await rest(); out.late = [open(), answers.length];      // the first question's close, once more
    heard['uc-confirm'].click(); await rest(); out.second = [open(), answers.slice(1)];
    put('c'); heard['uc-skip'].click(); put('d'); heard['uc-close'].click(); await rest();
    out.rest = [open(), answers.slice(2)];
    // Another name is held to Rename's rules, in the window itself.
    out.names = [];
    for (const typed of ['..', 'a/b', 'x'.repeat(256), 'tab\there.txt', ' ']) {
        const before = answers.length; put('e'); radios.forEach((r) => { r.checked = r.value === 'rename'; });
        heard['uc-rename'].value = typed; heard['uc-confirm'].click(); await rest();
        out.names.push(open() ? heard['uc-error'].textContent : answers[before][1].name);
        if (open()) { heard['uc-rename'].value = 'good'; heard['uc-confirm'].click(); await rest(); }
    }
    // "Skip this file" for all of them; closing the window is for this one alone.
    put('f'); heard['uc-applyall'].checked = true; heard['uc-skip'].click();
    put('g'); heard['uc-applyall'].checked = true; heard['uc-close'].click(); await rest();
    out.all = answers.slice(-2).map(([, a]) => a);
    out.left = ['uc-confirm', 'uc-skip', 'uc-close', 'radio-rename'].map((id) => heard[id].on.size);
    process.stdout.write(JSON.stringify(out));
})().catch(e => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
"""


def test_every_way_of_closing_the_question_answers_it_once():
    out = _node(QUESTION % "".join(_function(_js(), head) for head in (
        "function nameAsStored(name) {", "function nameRefusal(name) {",
        "function resolveUploadConflict(name, autoName, heldBy, standing) {")))
    skip, closed = {"action": "skip", "applyAll": False}, {"action": "skip", "closed": True}
    assert out["asks"] == [True, "a"]
    # Escape or a click beside the window: this file is skipped, and the files behind it go on.
    assert out["closed"] == [False, [["a", closed]]]
    # An answer that comes twice neither closes the next question nor answers it.
    assert out["late"] == [True, 1]
    assert out["second"] == [False, [["b", {"action": "overwrite", "name": "b", "applyAll": False}]]]
    assert out["rest"] == [False, [["c", skip], ["d", closed]]]
    # (mutation: the typed name taken as it is -> a name the server refuses after the whole upload -> red.)
    assert out["names"] == ['A name cannot be "." or "..".', 'A name cannot contain "/".',
                            "A name can have at most 255 characters.", "tabhere.txt", "e - 1"], out["names"]
    # (mutation: the button without "Apply to all" -> the next file is asked about again -> red.)
    assert out["all"] == [{"action": "skip", "applyAll": True}, closed]
    assert out["left"] == [0, 0, 0, 0], "a button of the window still answers for an earlier file"


def test_a_second_drop_is_for_the_folder_it_was_dropped_into():
    out = _upload_files(ONE_EACH + """
    const open = [];
    ask = (name) => new Promise((resolve) => open.push([name, resolve]));
    const first = uploadFiles([file('a', 1)]), second = uploadFiles([file('b', 1)]);
    await rest();
    state.currentFolderId = 'elsewhere';                 // a walk into another folder while the question is open
    open[0][1]({ action: 'overwrite' });
    await first; await rest(); out.asked = open.map(([name]) => name);
    if (open[1]) open[1][1]({ action: 'skip' });
    out.counts = [await first, await second];
    Object.assign(out, { went: went(), said });""")
    assert out["counts"] == [0, 0] and out["went"] == [], "a file went into a folder nobody dropped it into"
    assert out["asked"] == ["a"], "asked about a name in a folder the file was never dropped into"
    assert len(out["said"]) == 2 and all("The folder changed" in said for said in out["said"]), out["said"]


def test_a_sign_out_during_the_question_ends_every_batch():
    out = _upload_files(ONE_EACH + """
    const open = [];
    ask = (name) => new Promise((resolve) => open.push([name, resolve]));
    const first = uploadFiles([file('a', 1), file('free', 1)]), second = uploadFiles([file('free', 1)]);
    await rest();
    uploadManager._epoch = 1; uploadManager.preparing.clear();                    // as reset() leaves it
    open[0][1]({ action: 'skip' });                                                  // the closed window answers this
    out.counts = [await first, await second];
    Object.assign(out, { went: went(), noted, said });""")
    assert out == {"counts": [0, 0], "went": [], "noted": [], "said": []}


def test_a_drop_while_the_folder_is_still_being_opened_is_refused_with_a_word():
    # The open folder was already the new one while the page still showed the last one's files: a drop went into a
    # folder nobody saw, asked about the wrong names, and "Replace" removed a file of the folder left behind.
    out = _upload_files(ONE_EACH + """
    ask = async () => ({ action: 'overwrite' });
    listed = false; out.count = await uploadFiles([file('a', 1)]);
    Object.assign(out, { went: went(), asked: asked.slice(), said: said.slice(), idle: uploadManager.preparing.size });
    listed = true; out.then = await uploadFiles([file('a', 1)]);""")
    assert (out["count"], out["went"], out["asked"], out["idle"]) == (0, [], [], 0), out
    assert len(out["said"]) == 1 and "still being opened" in out["said"][0], out["said"]
    assert out["then"] == 1


def test_files_that_wait_are_in_the_tray_and_only_those_of_the_same_folder_wait():
    out = _upload_files(ONE_EACH + """
    const open = [];
    ask = (name) => new Promise((resolve) => open.push([name, resolve]));
    const first = uploadFiles([file('a', 1)]), second = uploadFiles([file('free', 1), file('b', 1)]);
    await rest();
    out.rows = held.map((h) => [h.names, h.said.slice(), h.over]);
    state.currentFolderId = 'other';                                   // files for another folder do not wait
    out.elsewhere = await uploadFiles([file('new', 1)]); out.wentAtOnce = went();
    state.currentFolderId = null;
    held[0].dropped.add('b');                                          // one that waits is taken out of the tray
    open[0][1]({ action: 'skip' }); await first; out.second = await second;
    Object.assign(out, { asked: asked.slice(), went: went(), after: held.map((h) => [h.said, h.over]) });""")
    assert out["rows"] == [[["free", "b"], ["Waiting for the files before them"], False]], out["rows"]
    assert out["elsewhere"] == 1 and out["wentAtOnce"] == [["new", None]], out
    # (mutation: a file whose row was taken away uploaded all the same -> asked about -> red.)
    assert out["asked"] == ["a"] and out["second"] == 1 and out["went"][-1] == ["free", None], out
    assert out["after"][0][1] is True, "its placeholder stays beside the real row"


def test_a_preparation_the_server_never_answers_ends_with_a_sentence():
    out = _upload_files("""
    const realInterval = setInterval; globalThis.setInterval = (fn) => realInterval(fn, 1);
    zkGetWriteDek = () => new Promise(() => {});                       // the answer is lost
    modalOpen = true;                                                  // a window asks for the passphrase meanwhile
    const never = uploadFiles([file('a', 1)]);
    out.whileOpen = await Promise.race([never, new Promise((r) => setTimeout(() => r('waits'), 200))]);
    modalOpen = false;
    out.count = await never; out.said = said.slice();
    zkGetWriteDek = async () => 'dek';
    out.next = await uploadFiles([file('a', 1)]);""")
    assert out["whileOpen"] == "waits" and out["count"] == 0
    assert len(out["said"]) == 1 and "did not arrive in time" in out["said"][0], out["said"]
    assert out["next"] == 1, "the files after it wait for ever"


def test_a_name_is_compared_as_the_server_stores_it():
    out = _upload_files(ONE_EACH + """
    ask = async () => ({ action: 'overwrite' });
    out.count = await uploadFiles([file('a\\n', 1), file('\\t', 1)]);
    Object.assign(out, { asked: asked.slice(), went: went() });""")
    # (mutation: the name as the computer has it -> no question, and the server stores it over "a" unasked -> red.)
    assert out["asked"] == ["a"] and out["went"] == [["a", "id-a"], ["download", None]], out


# ---- the smoke alarms: the shape, on code with every comment gone ------------------------------------

def test_the_four_guarded_lines_are_where_they_were_on_comment_free_code():
    # The claim above is behavioural. This only says the lines still exist ONCE each, on code with
    # block and trailing comments gone too -- so a line commented out at the end of another cannot
    # satisfy it. It is a smoke alarm beside the driven tests, never the guard.
    js = _js()
    up = strip_comments(_function(js, "async function prepareUploads(arr, _place, epoch, held) {"))
    assert up.count("if (zkUploadDecision(entry.file.size, state.downloadSink, MAX_BUFFERED_DOWNLOAD_BYTES) === 'refuse') {") == 1
    assert up.count("toUpload = toUpload.filter(e => !refused.has(e) && held.wants(e.file));") == 1
    run = strip_comments(_method(js, "async _run(id) {"))
    assert run.count("await this._persistResume(it);") == 1
    assert run.index("buf = await this._sealUploadChunk(it, i);") < run.index("await this._persistResume(it);") \
        < run.index("method: 'PUT',")
    reopen = strip_comments(_method(js, "async _reopenPipelined(it, file) {"))
    assert reopen.count("return await this._restartAsNewAttempt(it, file);") == 2


# ---- the stripper the smoke alarms stand on -------------------------------------------------------------

def test_the_comment_stripper_removes_every_kind_of_comment_and_nothing_else():
    src = ("const a = 'https://x/y'; // trailing\n"
           "/* block\n   spanning */ const b = `t ${ fn('/*not*/') } u`;\n"
           "const re = /\\/\\/[^/]*\\/\\*/g; // a regex holding both comment openers\n"
           "// whole line\n"
           "const c = \"//\";\n")
    out = strip_comments(src)
    # Strings, templates and regular expressions are untouched -- a `//` inside them is not a comment.
    assert "'https://x/y'" in out and "`t ${ fn('/*not*/') } u`" in out and "/\\/\\/[^/]*\\/\\*/g" in out
    assert '"//"' in out
    # Every comment is gone, and the line count is the file's.
    assert "trailing" not in out and "block" not in out and "spanning" not in out and "whole line" not in out
    assert "regex holding" not in out
    assert out.count("\n") == src.count("\n")


def test_the_stripped_application_still_parses_and_holds_no_comment():
    # Run on the real file: what is left is JavaScript Node can parse (so no string or regular
    # expression was cut through), with no comment opener outside a string left in it.
    import re
    import shutil
    import subprocess
    import tempfile
    src = _js()
    out = strip_comments(src)
    assert out.count("\n") == src.count("\n")
    assert not re.search(r"^\s*//", out, re.M)
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(out)
    try:
        node = shutil.which("node")
        assert node, "Node is required"
        r = subprocess.run([node, "--check", f.name], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr[-1500:]
    finally:
        Path(f.name).unlink(missing_ok=True)


def test_a_re_pick_is_under_the_accounts_lock_before_its_first_request_leaves():
    # THE HOLE THIS CLOSES. The whole re-pick chain -- the reopen's GET, the full-file MAC re-read it
    # waits on, the restart's DELETE -- runs BEFORE `_run`, which is where a row is normally stamped
    # with its epoch and controller. An unstamped row is judged by nothing (`_stale` treats a missing
    # epoch as "never ran", which is correct for a row that genuinely has not) and has no controller
    # to abort, so routing those requests through the gate put them through the door without putting
    # them behind the lock. It is the ordinary case: the tray is rebuilt from the server while the
    # chooser is open, so any re-pick that outlives one rebuild lands on a rebuilt row.
    #
    # Pinned on the OBSERVABLE, not on the stamp: a pin that only checked `it._epoch !== undefined`
    # would pass a stamp assigned too late. The account signs out DURING the reopen's GET; what must
    # not happen is the DELETE leaving afterwards.
    out = _reopen("""
    // The file does not match the record, so the chain reaches _restartAsNewAttempt and its DELETE.
    signOutDuringGet = true;
    const it = { id: 'r', vaultId: 'V', sessionId: 'old-sess', clientFileId: 'obj', zkKeyVersion: 1,
        zkPipelined: true, zkResume: recordOfA(), received: new Set(), needsServerSync: true };
    held = [0];
    await um._continueWith(it, { size: 100, bytes: 'B' });
    out.signedOutMidGet = { log: log.slice(), aborts: um._aborts.size };

    // The control: the same chain with nobody signing out sends its DELETE. Without this, "no
    // DELETE" above could mean the chain never got there at all.
    signOutDuringGet = false; um._epoch = 0; log.length = 0;
    const it2 = { id: 'r2', vaultId: 'V', sessionId: 'old-sess', clientFileId: 'obj', zkKeyVersion: 1,
        zkPipelined: true, zkResume: recordOfA(), received: new Set(), needsServerSync: true };
    await um._continueWith(it2, { size: 100, bytes: 'B' });
    out.control = { log: log.slice(), aborts: um._aborts.size };
    """)
    signed_out = out["signedOutMidGet"]
    # Not one DELETE of any kind: the gate refuses it before it is built, which is the point --
    # the previous account's session must not be deleted under the next account's token.
    assert not [e for e in signed_out["log"] if e.startswith("DELETE")], signed_out
    # The controller the re-pick registered is released when it ends, either way.
    assert signed_out["aborts"] == 0 and out["control"]["aborts"] == 0, out
    assert "DELETE sent" in out["control"]["log"], out["control"]


def test_a_re_pick_registers_a_controller_a_sign_out_can_abort():
    # The other half of the lock, and the one the epoch cannot cover: a request already ON THE WIRE
    # when the account signs out. reset() aborts every registered controller, so the re-pick's must
    # be in that set WHILE its request is in flight -- pinned by looking during the GET, not after.
    out = _reopen("""
    const it = { id: 'r', vaultId: 'V', sessionId: 'old-sess', clientFileId: 'obj', zkKeyVersion: 1,
        zkPipelined: true, zkResume: recordOfA(), received: new Set(), needsServerSync: true };
    held = [0]; duringGet = null;
    await um._continueWith(it, { size: 100, bytes: 'A' });
    out.duringGet = duringGet;
    """)
    assert out["duringGet"] == 1, "no controller was registered while the re-pick's request was in flight"


def test_after_a_re_pick_the_upload_is_still_reachable_by_a_sign_out():
    # THE REGRESSION THIS CATCHES. The re-pick ends by starting the run, un-awaited, and the run
    # re-stamps `it._abort` with a controller of its own before the re-pick's finally runs. A
    # finally that released `it._abort` would therefore release the RUN's controller and leave its
    # own in the set for ever: the upload would be unreachable by reset() for the rest of its life
    # -- its epoch would still refuse requests not yet made, but nothing could tear down what was
    # already on the wire, which is the half the controller exists for.
    #
    # Asserted on the OBSERVABLE -- can a sign-out still reach this upload -- rather than on which
    # object a line names: the controller the row carries must be one reset() would abort.
    out = _reopen("""
    const it = { id: 'r', vaultId: 'V', sessionId: 'old-sess', clientFileId: 'obj', zkKeyVersion: 1,
        zkPipelined: true, zkResume: recordOfA(), received: new Set(), needsServerSync: true };
    held = [0];
    await um._continueWith(it, { size: 100, bytes: 'A' });
    out.afterRePick = {
        started: um.started,                        // the run was started, so it re-stamped
        rowsController: um._aborts.has(it._abort),  // what the row carries is what reset() aborts
        stale: um._aborts.size,                     // and nothing dead was left behind
    };
    """)
    a = out["afterRePick"]
    assert a["started"] == "r", a
    assert a["rowsController"] is True, "reset() can no longer abort this upload's requests"
    assert a["stale"] == 1, ("a controller was left in the abort set for ever", a)
