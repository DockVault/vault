"""What the page does and says about data a later version wrote.

The library answers "unsupported" for a later version at any length. That is worth nothing if the
page then hands such data to a version-2 reader, words "unsupported" as damage, or offers a remedy
meant for damage. So the page's own functions are lifted out of ``app.js`` verbatim and run under
Node against the real crypto module, each beside a control that must still behave as before.
"""
import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parent.parent
CRYPTO_JS = ROOT / "static" / "js" / "ecc_crypto.js"
APP_JS = ROOT / "static" / "js" / "app.js"

VAULT = "11111111-2222-4333-8444-555555555555"
OBJECT = "66666666-7777-4888-8999-aaaaaaaaaaaa"

def _fn(js: str, head: str) -> str:
    start = js.index(head)
    return js[start:js.index("\n}\n", start) + 3]


def _const(js: str, head: str) -> str:
    start = js.index(head)
    return js[start:js.index("\n};\n", start) + 4]


def _seam(js: str) -> str:
    return "\n".join([
        _const(js, "const ZK_MISMATCH_SENTENCE = {"),
        _const(js, "const ZK_AUTH_SENTENCE = {"),
        _fn(js, "function safeMessageForCode("),
        _fn(js, "function isCodedCryptoError("),
        _fn(js, "function errorKind("),
    ])


def _run(script: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped into passing"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True,
                          encoding="utf-8", timeout=180, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads([ln for ln in done.stdout.splitlines() if ln.startswith("{")][-1])


# ---------------------------------------------------------------------------------------------
# The download paths, run end to end with the real crypto module
# ---------------------------------------------------------------------------------------------

DOWNLOAD = """
const {{ webcrypto }} = require('crypto');
global.window = {{ crypto: webcrypto, URL: {{ createObjectURL: () => 'blob:x', revokeObjectURL() {{}} }} }};
global.atob = s => Buffer.from(s, 'base64').toString('binary');
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
// What the page writes to the console, a value that is not a string by its kind.
const logged = [];
const kindOf = x => typeof x === 'string' ? x : '<' + (x && x.constructor ? x.constructor.name : typeof x) + '>';
console.error = (...a) => {{ logged.push(a.map(kindOf)); }};
const ECCCryptoLibrary = require({crypto});
const lib = new ECCCryptoLibrary();
const eccLib = () => lib;
const watched = {{ decryptBlobV2: 0, decryptStreamV2: 0, decryptFile: 0 }};
for (const name of Object.keys(watched)) {{
    const real = lib[name].bind(lib);
    lib[name] = (...a) => {{ watched[name] += 1; return real(...a); }};
}}
const MAX_BUFFERED_DOWNLOAD_BYTES = 4096;
const ZK_RESUME_ATTEMPTS = 0;
const API_BASE = '', authToken = 't';
let _sinkUnavailableReason = null, _pageEnded = false;
const _downloadsOfThisSession = new Set();
const said = [];
const showError = m => said.push('error:' + m), showInfo = () => {{}}, showSuccess = m => said.push('ok:' + m);
const formatBytes = n => n + ' B';
const isZkVault = () => true;
const zkFileKeyVersion = () => 1, VaultReceipts = {{ keyOf: () => ({{ value: null, headers: () => ({{}}) }}) }};
const downloadProgress = {{ start: () => 1, update() {{}}, done() {{}} }};
const readResponseWithProgress = async r => r.blob();
const dvTryStandardStreamedDownload = async () => false;
const _downloadRefusal = async () => new Error('refused');
let saved = 0;
const document = {{ createElement: () => ({{ click() {{ saved += 1; }} }}),
                   body: {{ appendChild() {{}}, removeChild() {{}} }} }};
let sinks = 0, sinkEnd = null;
const dvOpenDownloadSink = async () => {{ sinks += 1;
    return {{ write() {{}}, done() {{ sinkEnd = 'done'; }}, abort(r) {{ sinkEnd = 'abort ' + r; }} }}; }};
let resolved = null;
const zkResolveKey = async () => resolved;
const state = {{ currentVault: {{ id: 'V', has_password: false }}, currentFiles: [], downloadSink: 'streaming' }};
// A body that counts what the page pulls from it, and whether the page let it go.
let pulled = 0, total = 0, released = false;
const bodyOf = (bytes) => {{
    pulled = 0; total = bytes.length; released = false;
    let at = 0;
    return new ReadableStream({{
        pull(c) {{ if (at >= bytes.length) {{ c.close(); return; }}
                   const piece = bytes.slice(at, at + 64); at += piece.length; pulled += piece.length;
                   c.enqueue(piece); }},
        cancel() {{ released = true; }},
    }});
}};
let served = null, unreachable = false;
const fetch = async () => {{
    if (unreachable) throw new TypeError('Failed to fetch');
    return new Response(bodyOf(served), {{ headers: {{
        'Content-Length': String(served.length), 'Content-Type': 'application/octet-stream' }} }});
}};
{seam}
{functions}
(async () => {{
  const CTX = {{ vaultId: '{vault}', objectId: '{object}', dekEpoch: 1 }};
  const dek = await lib.generateVaultDEK();
  resolved = {{ dek, context: CTX }};
  const run = async (bytes, sink, size) => {{
    said.length = 0; saved = 0; sinks = 0; sinkEnd = null; logged.length = 0;
    for (const k of Object.keys(watched)) watched[k] = 0;
    served = bytes; state.downloadSink = sink;
    state.currentFiles = [{{ id: 'f', size: size === undefined ? bytes.length : size }}];
    await _downloadFile('f', 'f.bin');
    await new Promise(r => setTimeout(r, 0));
    return {{ said: said.slice(), saved, sinks, sinkEnd, pulled, total, released,
             readers: Object.assign({{}}, watched), logged: logged.slice() }};
  }};
  const later = new Uint8Array(Buffer.from({later}, 'base64'));
  const plain = new Uint8Array(9000).map((_, i) => (i * 7) & 0xff);
  const v2 = (await lib.encryptFileV2(plain, dek, CTX, {{ chunkSize: 4096 }})).bytes;
  const small = (await lib.encryptFileV2(plain.subarray(0, 100), dek, CTX, {{ chunkSize: 4096 }})).bytes;
  const blobCode = async b => {{ for (const k of Object.keys(watched)) watched[k] = 0;
                                 try {{ await zkMaybeDecryptBlob(new Blob([b]), state.currentVault, 1, 'f');
                                       return 'ok'; }}
                                 catch (e) {{ return e.code + ' @ ' + e.operation; }} }};
  const res = {{
    streaming_later: await run(later, 'streaming'),
    buffered_later: await run(later.subarray(0, 2048), 'buffered'),
    streaming_v2: await run(v2, 'streaming'),
    buffered_v2: await run(small, 'buffered'),
    unreachable: await (async () => {{ unreachable = true; try {{ return await run(small, 'buffered'); }}
                                      finally {{ unreachable = false; }} }})(),
    blob_later: await blobCode(later),
    blob_later_readers: Object.assign({{}}, watched),
    unsupported: safeMessageForCode('CONTENT_UNSUPPORTED', 'unlock'),
  }};
  console.log(JSON.stringify(res));
}})().catch(e => {{ process.stderr.write('HARNESS ' + (e && e.stack || e)); process.exit(1); }});
"""


def _later_file(length: int) -> str:
    head = b"DVZ2" + bytes([0x03, 0x04]) + b"\x00\x51"
    return base64.b64encode(head + bytes((5 * i) & 0xFF for i in range(length - 8))).decode()


@pytest.fixture(scope="module")
def downloads() -> dict:
    js = APP_JS.read_text(encoding="utf-8")
    functions = "\n".join(_fn(js, head) for head in (
        "function authHeaders(token) {",
        "function fileAsked(fileId) {",
        "function downloadHeaders(of) {",
        "async function _downloadFile(",
        "async function zkTryStreamedDownload(",
        "async function zkMaybeDecryptResponse(",
        "async function zkMaybeDecryptBlob(",
    ))
    return _run(DOWNLOAD.format(crypto=json.dumps(str(CRYPTO_JS)), seam=_seam(js), functions=functions,
                                vault=VAULT, object=OBJECT, later=json.dumps(_later_file(200_000))))


def test_a_later_file_streamed_to_disk_ends_in_the_update_sentence(downloads) -> None:
    """Larger than the in-memory ceiling, so a `false` from the streaming attempt would have ended in
    "too large to download here" instead: a refusal that is true of the browser and not the reason."""
    r = downloads["streaming_later"]
    assert r["said"] == ["error:" + downloads["unsupported"]], r
    assert r["sinks"] == 0, "a download was opened for a file this page cannot read"
    assert r["saved"] == 0
    assert r["readers"]["decryptStreamV2"] == 0, "the later file reached the version-2 reader"
    assert r["released"] and r["pulled"] < r["total"], "the rest of the file was fetched anyway"


def test_a_later_file_read_whole_ends_in_the_update_sentence_without_being_fetched(downloads) -> None:
    r = downloads["buffered_later"]
    assert r["said"] == ["error:" + downloads["unsupported"]], r
    assert r["saved"] == 0
    assert r["readers"]["decryptStreamV2"] == 0 and r["readers"]["decryptFile"] == 0, r
    assert r["released"] and r["pulled"] < r["total"], "the whole file was fetched to be refused"


def test_a_failed_download_logs_a_coded_error_by_its_code_alone(downloads) -> None:
    """A coded crypto failure keeps its cause off the console, as every crypto path does: the download's own
    catch logs the code, not the error that carries it."""
    logged = downloads["streaming_later"]["logged"]
    failed = [entry for entry in logged if entry[0] == "Download failed:"]
    assert failed == [["Download failed:", "CONTENT_UNSUPPORTED"]], logged
    assert not [part for entry in logged for part in entry if part.startswith("<")], logged
    # The control: an error that is not a coded crypto failure is named by its type, and the harness sees it.
    assert downloads["unreachable"]["logged"] == [["Download failed:", "TypeError"]], downloads["unreachable"]


def test_a_later_blob_never_reaches_the_version_two_reader(downloads) -> None:
    assert downloads["blob_later"] == "CONTENT_UNSUPPORTED @ refuseNewerContent"
    assert downloads["blob_later_readers"]["decryptBlobV2"] == 0


def test_a_version_two_file_still_downloads_both_ways(downloads) -> None:
    """The control: the same harness, a real file, and both paths still end in a saved download."""
    streamed = downloads["streaming_v2"]
    assert streamed["sinks"] == 1 and streamed["sinkEnd"] == "done", streamed
    assert streamed["said"] == ['ok:Downloading "f.bin"'], streamed
    assert streamed["readers"]["decryptStreamV2"] == 1
    buffered = downloads["buffered_v2"]
    assert buffered["saved"] == 1 and buffered["said"] == ["ok:File downloaded successfully"], buffered


# ---------------------------------------------------------------------------------------------
# The sentences
# ---------------------------------------------------------------------------------------------

UNSUPPORTED = ("CONTENT_UNSUPPORTED", "WRAP_UNSUPPORTED", "ENVELOPE_UNSUPPORTED",
               "RECOVERY_KIT_UNSUPPORTED")
FLOWS = ("unlock", "change", "export", "restore")
# Words of damage or loss, and the remedies of the INVALID codes. None belongs in a sentence about
# data that is intact and only newer than the page.
DAMAGE = ("damaged", "corrupt", "lost", "broken", "deleted", "restore", "backup", "share the vault",
          "share it", "recognise", "malformed", "invalid", "passphrase")


def test_every_unsupported_sentence_says_update_and_that_nothing_is_wrong() -> None:
    js = APP_JS.read_text(encoding="utf-8")
    out = _run(_seam(js) + """
const res = {};
for (const code of %s) for (const flow of %s) res[code + '/' + flow] = safeMessageForCode(code, flow);
res.invalid = ['CONTENT_INVALID', 'WRAP_INVALID', 'ENVELOPE_INVALID', 'RECOVERY_KIT_INVALID']
    .map(c => safeMessageForCode(c, 'unlock'));
console.log(JSON.stringify(res));
""" % (json.dumps(UNSUPPORTED), json.dumps(FLOWS)))
    invalid = set(out.pop("invalid"))
    assert len(out) == len(UNSUPPORTED) * len(FLOWS)
    for key, sentence in out.items():
        low = sentence.lower()
        # Who wrote it, what the person can do alone, and when to ask someone else.
        assert "newer version" in low, (key, sentence)
        assert "reload the page" in low, (key, sentence)
        assert "update the dockvault desktop app" in low, (key, sentence)
        assert "ask your administrator to update" in low, (key, sentence)
        # That the data itself is intact.
        assert "fine" in low, (key, sentence)
        for word in DAMAGE:
            assert word not in low, f"{key} says {word!r}: {sentence}"
        assert sentence not in invalid
        if key.startswith("ENVELOPE_UNSUPPORTED"):
            # Re-registration only as a prohibition: the server refuses it while a key exists, and
            # it would orphan every vault key if it did not.
            assert low.count("re-register") == 1 and "do not re-register" in low, sentence
        else:
            assert "register" not in low, sentence


# ---------------------------------------------------------------------------------------------
# The key check: a newer one is not a failed one
# ---------------------------------------------------------------------------------------------

KEY_CHECK = """
const {{ webcrypto }} = require('crypto');
global.window = {{ crypto: webcrypto }};
global.atob = s => Buffer.from(s, 'base64').toString('binary');
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
console.error = () => {{}};
const ECCCryptoLibrary = require({crypto});
const lib = new ECCCryptoLibrary();
const eccLib = () => lib;
const zkState = {{ keyProofKeys: {{}}, keyChecks: {{}} }};
const isZkVault = () => true, zkKeyUnlocked = () => true;
let dekOf = null;
const zkGetVaultDek = async () => dekOf();
const zkRecordKeyView = () => ({{ mode: 'direct' }});
const zkWriteKeyVerdict = async () => ({{ verdict: 'ok' }});
const ZkKeyChecks = {{ WRITE_MISMATCH: 'mismatch', LINEAGE_FAILED: 'failed', lineageState: async () => 'first' }};
const findings = [];
const zkReportKeyFinding = (vid, epoch, finding) => findings.push(finding);
let keys = null;
const apiRequest = async () => keys;
{functions}
(async () => {{
  const dek = await lib.generateVaultDEK();
  const sealed = await lib.sealKeyProofKey(dek, '{vault}', 1);
  const raw = Buffer.from(sealed.sealedKey, 'base64');
  const later = Buffer.from(raw); later[4] = 0x03; later[6] = 0x00; later[7] = 0x51;
  const reserved = Buffer.from(raw); reserved[7] = 0x01;
  const check = async (blob, dekFn) => {{
    zkState.keyProofKeys = {{}}; zkState.keyChecks = {{}}; findings.length = 0;
    dekOf = dekFn || (async () => dek);
    keys = {{ has_access: true, key_version: 1,
             key_proof: {{ state: 'set', sealed_private_key: blob.toString('base64'),
                           public_key: sealed.publicKeyPem }} }};
    const summary = await zkCheckVaultKey({{ id: '{vault}' }});
    return {{ seal: summary.seal, trouble: zkKeyTrouble(summary), findings: findings.slice() }};
  }};
  const opened = async (blob, dekArg, dekFn) => {{
    zkState.keyProofKeys = {{}};
    dekOf = dekFn || (async () => dek);
    try {{ await zkOpenProofKey('{vault}', 1, {{ sealed_private_key: blob.toString('base64'),
                                               public_key: sealed.publicKeyPem }}, dekArg);
          return {{ ok: true }}; }}
    catch (e) {{ return {{ reason: e.reason, message: e.message }}; }}
  }};
  // The platform fails at the open itself, once it has worked: nothing is known of the key check.
  const broken = async () => {{
    const lost = {{ configurable: true, value: async () => {{ throw new Error('out of order'); }} }};
    Object.defineProperty(webcrypto.subtle, 'decrypt', lost);
    try {{
      return {{ check_broken: await check(raw), open_broken: await opened(raw, dek) }};
    }} finally {{ delete webcrypto.subtle.decrypt; }}
  }};
  const laterGrant = async () => {{
    const e = new ECCCryptoLibrary.CryptoError('WRAP_UNSUPPORTED', 'unwrapVaultDEK.newer'); throw e; }};
  console.log(JSON.stringify({{
    check_good: await check(raw),
    check_later: await check(later),
    check_reserved: await check(reserved),
    open_later: await opened(later, dek),
    open_later_grant: await opened(raw, null, laterGrant),
    open_reserved: await opened(reserved, dek),
    ...await broken(),
  }}));
}})().catch(e => {{ process.stderr.write('HARNESS ' + (e && e.stack || e)); process.exit(1); }});
"""


@pytest.fixture(scope="module")
def key_checks() -> dict:
    js = APP_JS.read_text(encoding="utf-8")
    functions = "\n".join(_fn(js, head) for head in (
        "function isCodedCryptoError(",
        "function zkKeyProofError(",
        "function safeMessageForCode(",
        "async function zkOpenProofKey(",
        "async function zkCheckVaultKey(",
        "function zkKeyTrouble(",
    ))
    return _run(KEY_CHECK.format(crypto=json.dumps(str(CRYPTO_JS)), functions=functions, vault=VAULT))


def test_a_key_check_a_newer_version_wrote_is_not_a_failed_one(key_checks) -> None:
    """A failed key check is reported to the vault's owner and answered with an offer to reset
    the vault's key. Neither is right for a check that is intact and only newer than this page."""
    assert key_checks["check_good"] == {"seal": "ok", "trouble": None, "findings": []}
    assert key_checks["check_later"] == {"seal": "newer", "trouble": None, "findings": []}


def test_a_key_check_that_does_not_open_still_fails_and_is_reported(key_checks) -> None:
    """The control: the distinction must not swallow the real failure, which is a tamper signal."""
    r = key_checks["check_reserved"]
    assert r["seal"] == "failed" and r["findings"] == ["seal"], r
    assert r["trouble"] and r["trouble"]["seal"] is True, r


def test_a_key_check_this_browser_could_not_open_is_not_said_to_have_failed(key_checks) -> None:
    """Said to have failed, it would be reported to the owner, who would be offered a reset of a good key."""
    assert key_checks["check_broken"] == {"seal": None, "trouble": None, "findings": []}
    assert key_checks["open_broken"] == {"reason": "zk-key-proof-not-checked",
                                         "message": "That did not work. Try again. "
                                                    "If it does not help, reload the page."}


def test_opening_a_newer_key_check_says_update_and_offers_no_reset(key_checks) -> None:
    """The rotation offers an owner's reset only for the two "unusable" reasons, so a newer check
    and a grant a newer version wrote must carry a reason of their own."""
    for case in ("open_later", "open_later_grant"):
        r = key_checks[case]
        assert r["reason"] == "zk-key-proof-material-newer", (case, r)
        low = r["message"].lower()
        assert "newer version" in low and "reload the page" in low and "update" in low, r
        assert "does not open" not in low and "damaged" not in low, r
    assert key_checks["open_reserved"]["reason"] == "zk-key-proof-material-unusable"
    js = APP_JS.read_text(encoding="utf-8")
    rekey = _fn(js, "async function zkRekeyForRevoke(")
    damaged = rekey[rekey.index("const damaged = "):]
    damaged = damaged[:damaged.index(";")]
    assert "zk-key-proof-material-newer" not in damaged, "a newer key check would be offered a reset"


# ---------------------------------------------------------------------------------------------
# The key details: a newer key check is shown without the warning
# ---------------------------------------------------------------------------------------------

KEY_DETAILS = """
const ZkKeyChecks = require({checks});
const isZkVault = v => !!v && v.type === 'zero_knowledge', zkKeyUnlocked = () => true;
const parseServerTime = () => null;
const zkIsCurrentVaultOwner = () => true, zkOwnerResetFromDetails = () => {{}};
// Just enough of the DOM for the details card: elements that keep their children, class and text.
const element = tag => ({{ tag, id: '', className: '', textContent: '', hidden: false, type: '', dataset: {{}},
    children: [], append(...c) {{ this.children.push(...c); }}, appendChild(c) {{ this.children.push(c); return c; }},
    replaceChildren() {{ this.children = []; }}, addEventListener() {{}} }});
const card = element('div'), body = element('div');
const byId = {{ 'vault-key-details-card': card, 'vault-key-details': body }};
const document = {{ createElement: element, getElementById: id => byId[id] || null }};
const find = (node, id) => node.id === id ? node
    : node.children.reduce((hit, child) => hit || find(child, id), null);
{functions}
const shown = seal => {{
  zkRenderKeyDetails({{ id: 'V', type: 'zero_knowledge' }},
                     {{ epoch: 2, mode: 'direct', write: {{ verdict: ZkKeyChecks.WRITE_OK }}, seal,
                        lineage: ZkKeyChecks.LINEAGE_FIRST }});
  const row = find(body, 'vault-key-seal'), reset = find(body, 'vault-key-reset-btn');
  return {{ text: row.textContent, cls: row.className, reset: reset.className }};
}};
console.log(JSON.stringify({{ ok: shown('ok'), newer: shown('newer'), failed: shown('failed') }}));
"""


def test_a_key_check_a_newer_version_wrote_is_shown_without_the_warning() -> None:
    """The key details colour a key check that fails as a warning and offer the reset as the danger it then is.
    A check a newer version wrote is intact, so it is shown as the one that opens is: plainly."""
    js = APP_JS.read_text(encoding="utf-8")
    functions = "\n".join(_fn(js, head) for head in ("function zkKeyTrouble(", "function zkRenderKeyDetails("))
    out = _run(KEY_DETAILS.format(checks=json.dumps(str(ROOT / "static" / "js" / "zk_key_checks.js")),
                                  functions=functions))
    newer = out["newer"]
    assert "newer version" in newer["text"].lower() and "reload the page" in newer["text"].lower(), newer
    assert "text-warning" not in newer["cls"] and newer["cls"] == out["ok"]["cls"], out
    assert "btn-danger" not in newer["reset"], newer
    # The control: a key check that does not open is still shown as a warning, with the reset as a danger.
    assert out["failed"]["cls"] == "text-warning" and "btn-danger" in out["failed"]["reset"], out["failed"]
