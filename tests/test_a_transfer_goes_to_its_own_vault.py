"""A download or an upload belongs to the vault it was started in, to its end (static/js/app.js, run in Node).

It waits for its turn, for an answer, for a lost connection to come back, and meanwhile the person opens another vault
or none. It goes on with its own vault, what that vault gave for its password and the key its file was stored under.
In a browser, with a running vault: test_ui_a_transfer_goes_to_its_own_vault.py.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _vault_receipts_page import GIVES, RECEIPTS

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _between(start, end):
    at = APP.index(start)
    return APP[at:APP.index(end, at) + len(end)]


def _function(name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", APP)
    assert found, name
    return APP[found.start() + 1:APP.index("\n}\n", found.start()) + 3]


PAGE = RECEIPTS + _between("const state = {", "\n};\n") + _between("const VAULT_PASSWORD_REFUSED = ", ";\n")
PAGE += "".join(map(_function, (
    "authHeaders", "noteVaultRefusal", "vaultHeaderNames", "vaultPasswordRefused", "isOpenVault", "fileAsked",
    "downloadHeaders", "downloadFile", "_downloadFile", "_downloadRefusal", "bulkDownloadFiles",
    "zkFileKeyVersion"))) + "const uploads = { items: new Map()," + _between(
    "    _vaultHeaders(vaultId) {", "\n    },\n") + _between("    _add(id, it) {", "\n    },\n") + "};\n"

STAGE = r"""
const TransferGate = require('./static/js/transfer_gate.js');
const print = console.log.bind(console);
console.error = () => {};
const errorKind = () => '';
var API_BASE = '', authToken = 't', _pageEnded = false, _sinkUnavailableReason = null;
const MAX_BUFFERED_DOWNLOAD_BYTES = 1024 * 1024;
const _downloadsOfThisSession = new Set();
globalThis.sessionStorage = { setItem() {}, getItem() { return null; } };
let changingPasswordOf = null;
globalThis.document = {
    createElement: () => ({ click() { saved.push(this.download); } }), body: { appendChild() {}, removeChild() {} } };
globalThis.window = { URL: { createObjectURL: () => 'blob:x', revokeObjectURL() {} } };
const said = [], saved = [], asked = [], opened = [];
const showError = (m) => said.push(m), showInfo = () => {}, showSuccess = () => {};
const isZkVault = (v) => v.type === 'zero_knowledge';
const isCodedCryptoError = () => false, safeMessageForCode = () => '';
const downloadProgress = { start: () => 1, update() {}, done() {} };
const readResponseWithProgress = async (r) => r.blob();
const zkMaybeDecryptResponse = async (r, vault, keyVersion, id) => {
    opened.push([vault.id, keyVersion, id]); return r.blob(); };
const covered = [];
const coverVault = () => { covered.push(state.currentVault.id); if (state.vaultKey) state.vaultKey.clear(); };
const realTimeout = globalThis.setTimeout;
// The pause between two files takes no time here. A kept receipt is looked at a minute later: never in this run.
globalThis.setTimeout = (fn, ms) => (ms >= 60000 ? null : realTimeout(fn, 0));

const A = { id: '11111111-2222-3333-4444-aaaaaaaaaaaa', name: 'A', has_password: true },
      B = { id: '11111111-2222-3333-4444-bbbbbbbbbbbb', name: 'B', has_password: true };
const server = { [A.id]: 'of A', [B.id]: 'of B' };
// The person types the password a vault has now (nothing of it is remembered: "always ask").
const type = (vault, how) => VaultReceipts.take(vault.id, server[vault.id]
    ? receiptsFor(server[vault.id], { minutes: 0, ...how }) : { open: null, stored: null });
// What the page shows: a vault, its files, and what the vault gave for the password typed.
const show = (vault, files = []) => {
    state.currentVault = vault; state.vaultKey = vault && type(vault);
    state.currentFiles = files; state.unlockedVaultId = vault && vault.id;
};
const files = (n) => Array.from({ length: n },
    (_, i) => ({ id: 'f' + i, name: 'f' + i, type: 'file', size: 4, key_version: 3 }));
let at = {};                                                     // what happens while the n-th request is on its way
const fetch = async (url, how) => {
    const [, vault, file] = url.match(/\/vaults\/([^/]+)\/files\/([^/]+)\/download/);
    if (how.headers['X-Vault-Password']) throw new Error('a password was sent with a request');
    const given = opensWith(how.headers) || null;
    asked.push([vault === A.id ? 'A' : 'B', file, given]);
    if (at[asked.length]) at[asked.length]();
    if (how.signal.aborted) { const e = new Error('aborted'); e.name = 'AbortError'; throw e; }
    const right = given === server[vault];
    const body = { detail: 'Vault password is required', ...(given ? { reason: 'password_changed' } : {}) };
    return { ok: right, status: right ? 200 : 401, headers: { get: () => null }, blob: async () => new Blob(['x']),
             json: async () => body, clone() { return this; } };
};
let transferGate = new TransferGate(5);
const out = (v) => print(JSON.stringify({ asked, saved, said, covered, ...v }));
"""


def _node(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = STAGE + GIVES + PAGE + "(async () => {\n" + body + (
        "\n})().catch((e) => { print(e.stack); process.exit(1); });")
    done = subprocess.run([node, "--expose-gc", "-"], input=script, capture_output=True, text=True, encoding="utf-8",
                          timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


LEFT = {"for the list of vaults": "show(null)", "for another vault": "show(B, files(4))"}


@pytest.mark.parametrize("left", LEFT)
def test_several_files_all_come_from_the_vault_they_were_chosen_in(left):
    got = _node(f"""
    show(A, files(3)); state.selectedFileIds = new Set(['f0', 'f1', 'f2']);
    at[1] = () => {LEFT[left]};
    await bulkDownloadFiles(); out();""")
    assert got["asked"] == [["A", f"f{i}", "of A"] for i in range(3)]
    assert got["saved"] == ["f0", "f1", "f2"] and got["said"] == []


@pytest.mark.parametrize("left", LEFT)
def test_a_file_that_waits_for_its_turn_is_the_one_that_was_pressed(left):
    got = _node(f"""
    transferGate = new TransferGate(1);
    show(A, files(3));
    const all = [0, 1, 2].map((i) => downloadFile('f' + i, 'f' + i));
    {LEFT[left]};
    await Promise.all(all); out();""")
    assert got["asked"] == [["A", f"f{i}", "of A"] for i in range(3)]
    assert got["saved"] == ["f0", "f1", "f2"] and got["said"] == []


@pytest.mark.parametrize("sink", ["buffered", "streaming"])
@pytest.mark.parametrize("left", LEFT)
def test_an_encrypted_file_is_opened_with_its_own_vaults_key(left, sink):
    """Its vault, whether it is encrypted, and the version of the key are the ones of the press. Mutations: the kind of
    vault read from the open one: caught; the version looked up when the answer is there: caught."""
    got = _node(f"""
    state.downloadSink = '{sink}';                                 // read in one piece, or written as it comes
    globalThis.zkTryStreamedDownload = async (r, of, id, name) => {{
        saved.push(name); await zkMaybeDecryptResponse(r, of.vault, of.keyVersion, id); return true; }};
    globalThis.dvTryStandardStreamedDownload = async (r, name) => {{ saved.push(name); return true; }};
    const secret = {{ ...A, type: 'zero_knowledge' }}, plain = {{ ...A }};
    show(secret, files(1)); at[1] = () => {LEFT[left]};
    await downloadFile('f0', 'f0'); const first = opened.splice(0);
    show(plain, files(1)); at[2] = () => show({{ ...B, type: 'zero_knowledge' }}, files(1));
    await downloadFile('f0', 'f0');
    out({{ first: first.map(([v, k, f]) => [v === A.id, k, f]), second: opened }});""")
    assert got["first"] == [[True, 3, "f0"]] and got["second"] == [], "the second needs no key"
    assert got["saved"] == ["f0", "f0"] and got["said"] == []


def test_a_refused_receipt_is_not_sent_again_for_the_files_that_wait():
    """They go on with what was given since. Mutation: each waiting file keeps the receipt it was pressed with:
    caught."""
    got = _node("""
    transferGate = new TransferGate(1);
    show(A, files(3)); server[A.id] = 'new';
    const all = [0, 1, 2].map((i) => downloadFile('f' + i, 'f' + i));
    at[2] = () => type(A);              // typed into the cover meanwhile
    await Promise.all(all); out();""")
    assert got["asked"] == [["A", "f0", "of A"], ["A", "f1", None], ["A", "f2", "new"]]
    assert got["saved"] == ["f2"] and len(got["covered"]) == 1


@pytest.mark.parametrize("left", [None, *LEFT])
def test_several_files_stop_at_a_changed_password(left):
    got = _node(f"""
    show(A, files(3)); state.selectedFileIds = new Set(['f0', 'f1', 'f2']); server[A.id] = 'new';
    at[1] = () => {{ {LEFT.get(left, "")} }};
    await bulkDownloadFiles(); out();""")
    assert got["asked"] == [["A", "f0", "of A"]] and got["saved"] == []


CHANGED = {"changed": "true, 'of A'", "set for the first time": "false, null"}     # had one before, and which


@pytest.mark.parametrize("before", CHANGED)
@pytest.mark.parametrize("left", [None, *LEFT])
def test_the_rest_still_comes_when_the_password_is_changed_on_this_page(left, before):
    """By the person themselves, in the vault's settings, while files wait. Mutations: the receipt of the press before
    the one held now: caught; the files end where none was held at the press: caught."""
    got = _node(f"""
    const [had, old] = [{CHANGED[before]}];
    A.has_password = had; server[A.id] = old;
    show(A, files(3)); state.selectedFileIds = new Set(['f0', 'f1', 'f2']);
    at[1] = () => setTimeout(() => {{                               // once the first one was answered
        server[A.id] = 'new'; A.has_password = true; type(A);
        {LEFT.get(left, "")}; }}, 0);
    await bulkDownloadFiles(); out({{ old }});""")
    assert got["asked"] == [["A", "f0", got["old"]], ["A", "f1", "new"], ["A", "f2", "new"]]
    assert got["saved"] == ["f0", "f1", "f2"] and got["said"] == got["covered"] == []


def test_signing_out_ends_the_files_that_are_left():
    got = _node("""
    show(A, files(3)); state.selectedFileIds = new Set(['f0', 'f1', 'f2']);
    at[1] = () => { _pageEnded = true; _downloadsOfThisSession.forEach((c) => c.abort()); show(null); };
    await bulkDownloadFiles(); out();""")
    assert got["asked"] == [["A", "f0", "of A"]] and got["saved"] == []


def test_an_upload_carries_what_its_own_vault_gave_last():
    """And goes on with it when its vault is left; the open vault's goes only to that one. Mutations: the row keeps no
    key: caught; the open vault's key: caught."""
    got = _node("""
    const h = (id) => opensWith(uploads._vaultHeaders(id)) || null;
    show(A); uploads._add('u', { vaultId: A.id }); const open = [h(A.id), h(B.id)];
    show(B); globalThis.gc(); const left = [h(A.id), h(B.id)];
    server[A.id] = 'new'; type(A); const again = h(A.id);
    uploads.items.clear(); await new Promise((done) => setImmediate(done)); globalThis.gc();
    show(null); await new Promise((done) => setImmediate(done)); globalThis.gc();
    out({ open, left, again, none: [h(A.id), h(B.id)] });""")
    assert got["open"] == ["of A", None] and got["left"] == ["of A", "of B"] and got["again"] == "new"
    assert got["none"] == [None, None], "nobody has them any more, and they are still there"


STREAM = r"""
const ZK_RESUME_ATTEMPTS = 3;
const steps = [];
let key = async () => ({ dek: 'k', context: 'c' });
const zkResolveKey = (...of) => { steps.push('key ' + of[1]); return key(); };
const dvOpenDownloadSink = async () => { steps.push('opened');
    return { write() {}, done() { steps.push('done'); }, abort(why) { steps.push('ended ' + why); } }; };
let broken = 0;                                                  // how often the connection is lost
const eccLib = () => ({
    _peekStream: async (body) => ({ head: 'H', stream: body }), _inspectV2Header: () => 'UNSUPPORTED',
    v2ContentResumeOffset: () => ({ totalPlaintext: 64, offset: 40, done: false }),
    decryptStreamV2: async (s, n, dek, c, piece) => {
        piece(new Uint8Array([1])); if (broken-- > 0) throw new Error('network'); },
});
const response = { body: {}, headers: { get: (n) => ({ 'Content-Length': '100', ETag: '"e"' })[n] || null } };
const read = (of) => zkTryStreamedDownload(response, of, 'f0', 'f0', new AbortController());
"""


def _stream(body):
    return _node(STREAM + _function("zkTryStreamedDownload") + "show({ ...A, type: 'zero_knowledge' }, files(1));\n"
                 + body)


def test_no_download_is_opened_in_the_browser_before_its_key_is_there():
    """A key that cannot be found leaves no download that nothing ends. Mutation: opened first: caught."""
    got = _stream("""
    const of = fileAsked('f0'); await read(of); const found = steps.splice(0);
    key = async () => { throw Object.assign(new Error('zk.epoch.unknown'), { userMessage: 'Reopen the folder.' }); };
    const why = await read(of).catch((e) => e.userMessage);
    out({ found, why, steps });""")
    assert got["found"] == ["key 3", "opened", "done"]
    assert got["why"] == "Reopen the folder." and got["steps"] == ["key 3"]


@pytest.mark.parametrize("left", LEFT)
def test_a_download_that_goes_on_after_a_lost_connection_sends_its_own_vaults_receipt(left):
    """Mutation: the open vault's: caught."""
    got = _stream(f"""
    const of = fileAsked('f0'); {LEFT[left]};
    broken = 1; await read(of); out();""")
    assert got["asked"] == [["A", "f0", "of A"]]


def test_a_download_that_goes_on_sends_what_its_vault_gave_last():
    """Mutation: the one of the press first: caught."""
    got = _stream("""
    const of = fileAsked('f0'); server[A.id] = 'new'; type(A);
    broken = 1; await read(of); out();""")
    assert got["asked"] == [["A", "f0", "new"]]


@pytest.mark.parametrize("left", [None, *LEFT])
def test_a_download_that_goes_on_does_not_send_a_refused_receipt_again(left):
    """Nor that of the vault that is open by then. Mutation: that one where the own one is gone: caught."""
    got = _stream(f"""
    const of = fileAsked('f0');
    server[A.id] = 'new'; broken = 3;
    await read(of);                                                  // refused: the download ends
    {LEFT.get(left, "")};
    broken = 1; await read(of);
    out();""")
    assert got["asked"] == [["A", "f0", "of A"], ["A", "f0", None]]
