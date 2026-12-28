"""The file preview never mints an object URL under the type the uploader sent.

A stored MIME type is whatever the uploading browser claimed. An object URL (``blob:``) carries this
vault's origin, and a tab that opens one as a page of its own runs it with none of the page's
Content-Security-Policy. So a picture stored as ``application/xhtml+xml`` or ``image/svg+xml`` would
run its script with this origin and could read the sign-in token. The preview therefore re-mints
every image, video and audio blob under a type that cannot be a page, shows an SVG from a ``data:``
address (an opaque origin), and never turns text into a URL at all.

These tests run the SHIPPED code, lifted verbatim from ``static/js/app.js``, under Node: the type
rule on its own, and the whole ``openFilePreview`` against a stand-in page over every combination of
stored type, extension, vault kind and size, with the download allowed and refused (a view-only
share recipient previews and never downloads). Opening the preview's address in a tab of its own is
the UI lane (``test_ui_preview_object_urls.py``).
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _fetch_when_free import with_it

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _block(head: str, end: str) -> str:
    start = APP.index(head)
    return APP[start:APP.index(end, start) + len(end)]


TYPE_RULE = (_block("const _PREVIEW_TYPE_BY_EXT = {", "\n};\n")
             + _block("function _previewBlobType(kind, type, ext) {", "\n}\n")
             + _block("function _previewAsSvg(type, ext) {", "\n}\n"))
PREVIEW = _block("async function openFilePreview(", "\nfunction closeFilePreview(")[:-len("\nfunction closeFilePreview(")]
CLOSE = _block("function closeFilePreview() {", "\n}\n")

# A type the preview may mint: a PDF, a download-only type, or an image, video or audio type with
# nothing in it a browser could run as a page.
INERT = re.compile(r"^(?:application/pdf|application/octet-stream|(?:image|video|audio)/[a-z0-9.+-]+)$")
ACTIVE = re.compile(r"svg|xml|html")


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=with_it(body), capture_output=True, text=True, encoding="utf-8",
                          timeout=120, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.strip(), "the harness wrote nothing"
    return json.loads(done.stdout)


def _inert(t: str) -> bool:
    return bool(INERT.match(t)) and not ACTIVE.search(t)


# ---- the type rule on its own --------------------------------------------------------------------

CASES = [
    # (kind, stored type, extension) -> the type the object URL is minted under
    (("image", "image/png", "png"), "image/png"),
    (("image", "IMAGE/JPEG; charset=binary", "jpg"), "image/jpeg"),
    (("image", "application/xhtml+xml", "png"), "image/png"),
    (("image", "text/html", "jpg"), "image/jpeg"),
    (("image", "image/svg+xml", "png"), "image/png"),
    (("image", "image/svg", "gif"), "image/gif"),
    (("image", "image/x-thing+xml", "dat"), "application/octet-stream"),
    (("image", "image/pngé", "png"), "image/png"),
    (("image", "image/png,text/html", "png"), "image/png"),
    (("image", "", "bmp"), "image/bmp"),
    (("image", "", "svg"), "application/octet-stream"),
    (("image", "image/avif", "avif"), "image/avif"),
    (("image", "image/avif; q=1", "bin"), "image/avif"),
    (("video", "video/mp4", "mp4"), "video/mp4"),
    (("video", "video/x-matroska", "mkv"), "video/x-matroska"),
    (("video", "application/xhtml+xml", "webm"), "video/webm"),
    (("video", "image/png", "mov"), "video/quicktime"),
    (("video", "text/html", "png"), "application/octet-stream"),
    (("audio", "audio/flac", "flac"), "audio/flac"),
    (("audio", "text/html", "mp3"), "audio/mpeg"),
    (("audio", "audio/x-thing+xml", "wav"), "audio/wav"),
    (("audio", "audio/ogg ,text/xsl", "ogg"), "application/octet-stream"),
    # An extension that names what every object inherits is no entry of the list.
    (("image", "", "constructor"), "application/octet-stream"),
    (("video", "", "__proto__"), "application/octet-stream"),
    (("audio", "", "constructor"), "application/octet-stream"),
]


def test_the_minted_type_is_never_one_a_browser_can_run_as_a_page():
    out = _node(TYPE_RULE + "process.stdout.write(JSON.stringify("
                + json.dumps([list(c) for c, _ in CASES])
                + ".map(([k, t, e]) => _previewBlobType(k, t, e))));")
    assert out == [want for _, want in CASES]
    assert all(_inert(t) for t in out), out


def test_only_an_svg_type_or_an_untyped_svg_name_is_drawn_as_svg():
    cases = [(("image/svg+xml", "svg"), True), (("IMAGE/SVG+XML; x=1", "png"), True), (("", "svg"), True),
             (("application/octet-stream", "svg"), True), (("image/png", "svg"), False),
             (("image/jpeg", "svg"), False), (("image/png", "png"), False), (("", "png"), False)]
    out = _node(TYPE_RULE + "process.stdout.write(JSON.stringify("
                + json.dumps([list(c) for c, _ in cases]) + ".map(([t, e]) => _previewAsSvg(t, e))));")
    assert out == [want for _, want in cases]


# ---- the whole preview, every combination --------------------------------------------------------

LIFTED = "\n".join([
    TYPE_RULE,
    _block("function _blobToDataUrl(blob) {", "\n}\n"),
    _block("const MEDIA_PREVIEW_MAX_BYTES", ";"),
    _block("const SVG_PREVIEW_MAX_BYTES", ";"),
    _block("const TEXT_PREVIEW_WINDOW_BYTES", ";"),
    _block("const LARGE_MEDIA_EXTS = new Set([", "]);"),
    _block("const WINDOWABLE_TEXT_EXTS = new Set([", "]);"),
    _block("const RENDERABLE_PREVIEW_EXTS = new Set([", "]);"),
    # Whether the open vault's claims let it preview at all, and how a refused preview is told.
    _block("function viaShareNoPreview(vault) {", "\n}\n"),
    _block("const PREVIEW_NOT_SHARED =", ";\n"),
    _block("async function _previewRefusal(resp) {", "\n}\n"),
    # What a preview can show of a type, and what it says of a file it shows nothing of.
    _block("function viaShareViewOnly(vault) {", "\n}\n"),
    _block("function _previewSaveHint(withDownload) {", "\n}\n"),
    _block("function _previewNeverText(type) {", "\n}\n"),
    _block("function _previewKinds(type, ext) {", "\n}\n"),
    _block("function _previewTextAlone(k) {", "\n}\n"),
    _block("function _previewRoom(type, ext) {", "\n}\n"),
    # How the answer's bytes are read (the stand-in below gives them in one piece only).
    _block("const PREVIEW_IN_MEMORY_ON_A_PHONE", ";"),
    _block("async function previewInMemory(response,", "\n}\n"),
    _block("function zkPlainSize(stored) {", "\n}\n"),
    _block("function _renderNoInlinePreview(bodyEl) {", "\n}\n"),
    # Where a PDF is shown, and what holds it.
    _block("function _previewNote(said, hint, action) {", "\n}\n"),
    _block("function _pdfPlace(mayKeep) {", "\n}\n"),
    _block("const PDF_CHECK_WORKER =", "\n};\n"),
    _block("function _pdfLook(blob, shown) {", "\n}\n"),
    _block("let _pdfOpen = null;", "\n});\n"),
    _block("async function pdfPreview(blob, name, hint, mayKeep, {", "\n}\n"),
    # The headers the preview sends its request with.
    _block("function authHeaders(token) {", "\n}\n"),
    # What it takes of the page when it is opened.
    _block("function fileAsked(fileId) {", "\n}\n"),
    PREVIEW,
    CLOSE,
])

# What the lifted code needs as it is read: the window, and the worker that looks into a PDF, which answers `word`
# (tests/test_pdf_check.py has the real one). A word of undefined: it says nothing at all.
BEFORE = r"""
const leaves = [];
global.window = { addEventListener: (what, run) => { if (what === 'beforeunload') leaves.push(run); } };
let word = '', looks = [];
global.Worker = class {
  constructor(at) { this.at = at; this.over = 0; looks.push(this); if (word === 'no worker') throw new Error('no'); }
  postMessage(what) { this.sent = what; setTimeout(() => { if (this.over || word === undefined) return;
    if (word === 'breaks') this.onerror(); else this.onmessage({ data: word }); }); }
  terminate() { this.over += 1; }
};
"""
STAGE = r"""
const minted = [], srcs = [], fetched = []; let branch = null, _previewUrl = null;
let _previewAsked = 0, _sessionsEnded = 0;
let canDownload = true;
const vaultCapAllowed = (cap) => cap !== 'file.download' || canDownload;
class El {
  constructor(tag) { this.tagName = tag; this.children = []; this.style = {}; this.attrs = {};
    const cls = new Set(); this.classList = { add: (c) => cls.add(c), remove: (c) => cls.delete(c),
    contains: (c) => cls.has(c) }; this._src = ''; this.textContent = ''; }
  set src(v) { this._src = v; srcs.push([this.tagName, String(v).slice(0, 80)]); }
  get src() { return this._src; }
  setAttribute(k, v) { this.attrs[k] = v; } append(...c) { this.children.push(...c); }
  appendChild(c) { this.children.push(c); } replaceChildren(...c) { this.children = c; }
  remove() {}
}
const bodyEl = new El('div'), downloadEl = new El('button');
global.document = { getElementById: (id) => id === 'file-preview-body' ? bodyEl
                      : id === 'file-preview-download' ? downloadEl : new El('x'),
                    createElement: (t) => new El(t) };
global.FileReader = class { readAsDataURL(b) { b.arrayBuffer().then((buf) => {
  this.result = 'data:' + b.type + ';base64,' + Buffer.from(buf).toString('base64'); this.onload(); }); } };
URL.createObjectURL = (b) => { minted.push(b.type); return 'blob:https://vault/' + minted.length; };
URL.revokeObjectURL = () => {};
global.navigator = { pdfViewerEnabled: true, vendor: 'Google Inc.' };
const API_BASE = 'https://vault'; let authToken = 't';
const state = { currentVault: { id: 'v1', has_password: false, type: 'standard' }, currentFiles: [] };
const isZkVault = (v) => v && v.type === 'zero_knowledge';
// What ecc_crypto.js adds around a file: 28 bytes at the front, and 28 to each piece of a megabyte.
const SEALED = { V2_CONTENT_HEADER_BYTES: 28, V2_CONTENT_CHUNK_OVERHEAD: 28, V2_CONTENT_CHUNK_DEFAULT: 1048576 };
const eccLib = () => SEALED;
const zkFileKeyVersion = () => 1, VaultReceipts = { keyOf: () => ({ value: null, headers: () => ({}) }) };
async function zkMaybeDecryptResponse(resp) { return resp.blob(); }
function _renderPreviewTooLarge() { branch = 'too-large'; }
function _renderPdfNotInline() { branch = 'pdf-not-inline'; }
async function _renderTextWindow() { branch = 'text-window'; }
function _buildRenderablePreview() { branch = 'renderable'; return new El('div'); }
const buildZoomControls = () => ({ el: new El('div') }), setupImageZoom = () => {}, iconSvg = () => '';
const _svgIcon = () => new El('svg');
const isCodedCryptoError = () => false, safeMessageForCode = () => '', saved = [];
const downloadFile = (id) => saved.push(id);
let answers = {}, read = [];                            // the preview route's headers, and what became of its body
const failures = [];
console.error = (...a) => failures.push(a.map(String).join(' '));
async function run(name, mime, size, zk, bytes, download = true) {
  minted.length = 0; srcs.length = 0; fetched.length = 0; branch = null; failures.length = 0;
  canDownload = download; downloadEl.style.display = 'unset';
  state.currentVault.type = zk ? 'zero_knowledge' : 'standard';
  state.currentFiles = [{ id: 'f', size }];
  read = [];
  global.fetch = async (u) => { fetched.push(u); return { ok: true, headers: new Headers(answers),
    body: { cancel: async () => { read.push('let go'); } },
    blob: async () => { read.push('read');
      return new Blob([bytes], { type: String(mime).replace(/[^\x20-\x7e]/g, '') }); } }; };
  await openFilePreview('f', name, mime);
  return { name, mime, size, zk, download, branch, minted: [...minted], srcs: srcs.map((s) => s.join(' ')),
           fetched: fetched.length, urls: [...fetched], button: downloadEl.style.display, failures: [...failures] };
}
"""


def _walk(script: str):
    return _node(BEFORE + LIFTED + STAGE + "(async () => {\n" + script + "\n})().catch((e) => { console.log(String(e && e.stack)); process.exit(1); });")


MIMES = ["", "image/png", "IMAGE/PNG", "image/svg+xml", "image/svg", "IMAGE/SVG+XML; charset=utf-8",
         "application/xhtml+xml", "text/html", "text/xml", "application/xml", "multipart/x-mixed-replace",
         "image/png,text/html", "image/pngé", "image/png\u0000", "video/mp4", "video/html",
         "audio/x-thing+xml", "application/pdf", "text/plain", "application/octet-stream", "image/avif",
         "video/x-matroska", "audio/mp4", "image/x-foo+xml", "text/html; x=pdf", "application/x-pdf+xml",
         "image/vnd.microsoft.icon", "text/xsl", "audio/ogg ,text/xsl", "image/heic", "image/tiff",
         "application/sql", "application/x-php", "application/toml", "application/zip", "application/wasm",
         "application/vnd.ms-excel", "application/webbundle"]
EXTS = ["png", "svg", "html", "xhtml", "xml", "mp4", "mp3", "pdf", "txt", "bin", "avif", "webm", "sql", "php", "go",
        "toml", None]
# A page that is a PDF by its first bytes too, so that no file of the walk is told apart by them.
PAGE = '%PDF-1.4 <html xmlns="http://www.w3.org/1999/xhtml"><script>document.title="ran"</script></html>'


WALK = (
    f"const MIMES = {json.dumps(MIMES)}, EXTS = {json.dumps(EXTS)}, PAGE = {json.dumps(PAGE)};\n"
    "const texts = (el) => [el.textContent, ...(el.children || []).flatMap(texts)].filter(Boolean);\n"
    "const rows = [];\n"
    "for (const download of [true, false]) for (const zk of [false, true]) for (const big of [false, true])\n"
    "for (const mime of MIMES) for (const ext of EXTS) {\n"
    "  const size = big ? 3 * 1024 * 1024 : PAGE.length;\n"
    "  const bytes = big ? Buffer.alloc(size, 'a') : Buffer.from(PAGE);\n"
    "  if (big) bytes.write('%PDF-');\n"
    "  const r = await run(ext ? 'file.' + ext : 'file', mime, size, zk, bytes, download);\n"
    "  delete r.urls; r.previewOnly = fetched.every((u) => String(u).endsWith('/preview'));\n"
    "  r.none = bodyEl.children.some((c) => String(c.className || '').split(' ').includes('preview-none'));\n"
    "  r.text = texts(bodyEl); const k = _previewKinds(mime.toLowerCase(), ext || 'file');\n"
    "  r.kind = Object.keys(k).filter((key) => k[key]);\n"
    "  rows.push(r);\n"
    "}\n"
    "process.stdout.write(JSON.stringify(rows));")
# The preview's decision, before the fetch, that nothing of a file with a stored type would be shown.
EARLY = re.search(r"\n        if \(_mt0\) \{\n.*?\n        \}\n", PREVIEW, flags=re.S)


def test_no_combination_mints_an_address_a_browser_could_run_as_a_page():
    rows = _walk(WALK)
    assert len(rows) == 2 * 2 * 2 * len(MIMES) * len(EXTS)
    bad = []
    for r in rows:
        assert not r["failures"], r
        bad += [(r["name"], r["mime"], t) for t in r["minted"] if not _inert(t)]
        bad += [(r["name"], r["mime"], s[:60]) for s in r["srcs"]
                if " data:" in s and not s.split(" ", 1)[1].startswith("data:image/svg+xml;")]
        bad += [(r["name"], r["mime"], s[:60]) for s in r["srcs"]
                if not (s.split(" ", 1)[1].startswith(("blob:https://vault/", "data:image/svg+xml;")))]
    assert not bad, bad[:20]
    # Whatever is previewed is read from the preview route, never the download route.
    assert all(r["previewOnly"] for r in rows if r["fetched"]), [r["name"] for r in rows if not r["previewOnly"]][:5]
    # Without the download: no rendered document (it comes from the download path), and no Download button.
    refused = [r for r in rows if not r["download"]]
    assert refused and all(r["branch"] != "renderable" and r["button"] == "none" for r in refused)
    assert all(r["button"] == "" for r in rows if r["download"])
    # The walk reached every kind of preview, so the property above is not vacuous.
    assert {r["branch"] for r in rows} >= {None, "renderable"}
    tags = {s.split(" ", 1)[0] for r in rows for s in r["srcs"]}
    assert tags == {"img", "video", "audio", "iframe"}, tags
    assert any(s.startswith("img data:image/svg+xml;") for r in rows for s in r["srcs"])
    # The walk holds the case that gave the early decision its place after the text window: a large file the text
    # window takes by its name, whatever type was stored for it.
    assert any(r["branch"] == "text-window" and not r["download"] and r["mime"] == "application/sql" for r in rows)


def test_deciding_before_the_fetch_takes_nothing_away_and_fetches_nothing_shown_nothing_of():
    """The same walk run on the preview without its early decision: every file shows exactly what it showed, and a
    file with a stored type the preview shows nothing of (by that type and its name) is not fetched, with a Download
    button or without."""
    assert EARLY and "_renderNoInlinePreview(bodyEl);" in EARLY.group(0), PREVIEW
    shipped = _walk(WALK)
    late = _node(BEFORE + LIFTED.replace(EARLY.group(0), "\n") + STAGE + "(async () => {\n" + WALK
                 + "\n})().catch((e) => { console.log(String(e && e.stack)); process.exit(1); });")
    assert len(shipped) == len(late)
    shown = ("branch", "minted", "srcs", "none", "text", "button", "failures")
    bad = [(a["name"], a["mime"], a["size"], a["zk"], a["download"]) for a, b in zip(shipped, late)
           if [a[k] for k in shown] != [b[k] for k in shown]]
    assert not bad, bad[:20]
    # Every file whose stored type and name leave the preview nothing to show is shown nothing of without a fetch.
    owed = [(a, b) for a, b in zip(shipped, late) if b["none"] and a["mime"] and not a["kind"]]
    assert len({a["mime"] for a, _ in owed}) >= 10 and {a["download"] for a, _ in owed} == {True, False}, owed[:3]
    fetched = [(a["name"], a["mime"], a["size"], a["zk"], a["download"]) for a, b in owed
               if a["fetched"] != 0 or b["fetched"] != 1]
    assert not fetched, fetched[:20]
    assert not [a["name"] for a, b in zip(shipped, late) if b["none"] and a["mime"] and a["kind"]]
    # With no stored type the server's answer decides, after the fetch.
    assert any(a["none"] and a["fetched"] == 1 for a in shipped if not a["mime"])


def test_text_over_the_cap_in_a_zero_knowledge_vault_is_called_too_large_before_anything_is_fetched():
    """The text window cannot read there, so a file that is text and nothing else is refused by its size, as a large
    film is; it used to be fetched and unlocked whole, and then the dialog said there is no preview for its type."""
    rows = [r for r in _walk(WALK) if r["zk"] and r["kind"] == ["isText"]]
    big = [r for r in rows if r["size"] > 2 * 1024 * 1024]
    assert len(big) > 50 and {r["download"] for r in big} == {True, False}
    assert {(r["branch"], r["fetched"], r["none"]) for r in big} == {("too-large", 0, False)}
    small = [r for r in rows if r["size"] <= 2 * 1024 * 1024]
    assert small and {(r["branch"], r["fetched"]) for r in small} == {(None, 1)}
    out = _walk(
        "const at = 2 * 1024 * 1024, text = (n) => Buffer.alloc(n, 'a'), o = {};\n"
        "const pre = () => bodyEl.children.map((c) => c.textContent.length);\n"
        "o.at = [(await run('a.txt', 'text/plain', at, true, text(at))).branch, fetched.length, pre()];\n"
        "o.unknown = [(await run('a.txt', 'text/plain', 0, true, text(at + 1))).branch, fetched.length];\n"
        "o.standard = [(await run('a.txt', 'text/plain', at + 1, false, text(9))).branch, fetched.length];\n"
        "o.page = [(await run('a.html', 'image/png', at + 1, true, text(9))).branch, fetched.length];\n"
        "process.stdout.write(JSON.stringify(o));")
    assert out == {"at": [None, 1, [2 * 1024 * 1024]], "unknown": ["too-large", 1], "standard": ["text-window", 0],
                   "page": [None, 1]}


def test_the_size_of_a_file_of_a_zero_knowledge_vault_is_its_own_not_its_sealed_one():
    """It is stored with a header and a few bytes around each megabyte: a text of just under 2 MB was called too large
    there, by its sealed size, and a film at the edge of its own limit too."""
    out = _walk("""
        const MB = 1048576, sealed = (n) => n + 28 + 28 * Math.ceil(n / MB), o = {};
        o.own = [0, 1, 9, MB - 1, MB, MB + 1, 2 * MB - 1, 2 * MB, 2 * MB + 1, 150 * MB, 150 * MB + 1]
            .every((n) => zkPlainSize(sealed(n)) === n) && zkPlainSize(0) === 0 && zkPlainSize(12) === 0;
        const show = async (name, mime, stored, zk, n) =>
            (await run(name, mime, stored, zk, Buffer.alloc(n || 1, 'a'))).branch;
        o.stored = sealed(2 * MB);
        o.text = [];
        for (const n of [2 * MB, 2 * MB + 1]) o.text.push(await show('a.txt', 'text/plain', sealed(n), true, n));
        o.film = [];
        for (const n of [150 * MB, 150 * MB + 1]) o.film.push(await show('a.mp4', 'video/mp4', sealed(n), true));
        o.drawing = [];
        for (const n of [20 * MB, 20 * MB + 1]) o.drawing.push(await show('a.svg', 'image/svg+xml', sealed(n), true));
        o.drawing.push(await show('a.svg', 'image/svg+xml', 20 * MB + 1, false));
        o.standard = await show('a.mp4', 'video/mp4', sealed(150 * MB), false);
        process.stdout.write(JSON.stringify(o));""")
    assert out == {"own": True, "stored": 2097236, "text": [None, "too-large"], "film": [None, "too-large"],
                   "drawing": [None, "too-large", "too-large"], "standard": "too-large"}
    crypto = (ROOT / "static" / "js" / "ecc_crypto.js").read_text(encoding="utf-8")
    for name, value in (("HEADER_BYTES", 28), ("CHUNK_OVERHEAD", 28), ("CHUNK_DEFAULT", 1048576)):
        assert re.search(rf"this\.V2_CONTENT_{name} = {value};", crypto), name


def test_a_file_of_unknown_size_is_not_read_when_the_answer_says_it_is_too_large():
    """A file that is not in the open list (a note's, a search's) has no size before the request: all of it was read,
    and unlocked, only to be called too large."""
    out = _walk("""
        const o = {}, MB = 1048576;
        const ask = async (name, mime, length, type, size, zk) => {
            answers = length === null ? {} : { 'content-length': String(length), 'content-type': type || mime };
            const r = await run(name, mime, size || 0, !!zk, Buffer.from('x')); return [r.branch, r.fetched, read];
        };
        o.text = [await ask('a.txt', 'text/plain', 2 * MB), await ask('a.txt', 'text/plain', 2 * MB + 1)];
        o.sealed = [await ask('a.txt', 'text/plain', 2 * MB + 84, null, 0, true),
                    await ask('a.txt', 'text/plain', 2 * MB + 113, null, 0, true)];
        o.film = [await ask('a.mp4', 'video/mp4', 150 * MB), await ask('a.mp4', 'video/mp4', 150 * MB + 1)];
        o.drawing = await ask('a.svg', 'image/svg+xml', 20 * MB + 1);
        o.byTheAnswersType = await ask('file', '', 2 * MB + 1, 'image/png');
        o.byTheAnswersTypeText = await ask('file', '', 2 * MB + 1, 'text/plain; charset=utf-8');
        o.silent = await ask('a.txt', 'text/plain', null);
        process.stdout.write(JSON.stringify(o));""")
    shown, not_read = [None, 1, ["read"]], ["too-large", 1, ["let go"]]
    assert out == {"text": [shown, not_read], "sealed": [shown, not_read], "film": [shown, not_read],
                   "drawing": not_read, "byTheAnswersType": shown, "byTheAnswersTypeText": not_read, "silent": shown}


def test_each_kind_still_shows_and_is_minted_under_its_own_type():
    out = _walk(
        "const b = Buffer.from('x'); const o = {};\n"
        "o.png = await run('a.png', 'image/png', 1, false, b);\n"
        "o.pageAsPng = await run('a.png', 'application/xhtml+xml', 1, false, b);\n"
        "o.svg = await run('a.svg', 'image/svg+xml', 1, false, b);\n"
        "o.pngNamedSvg = await run('a.svg', 'image/png', 1, false, b);\n"
        "o.zkSvg = await run('a.svg', '', 1, true, b);\n"
        "o.mp4 = await run('a.mp4', 'application/xhtml+xml', 1, false, b);\n"
        "o.mp3 = await run('a.mp3', 'audio/mpeg', 1, false, b);\n"
        "o.pdf = await run('a.pdf', 'application/x-pdf+xml', 1, false, Buffer.from('%PDF-1.4'));\n"
        "o.text = await run('a.txt', 'text/html', 1, false, b);\n"
        "o.none = await run('a.bin', 'application/xhtml+xml', 1, false, b);\n"
        "process.stdout.write(JSON.stringify(o));")
    assert out["png"]["minted"] == ["image/png"] and out["png"]["srcs"] == ["img blob:https://vault/1"]
    assert out["pageAsPng"]["minted"] == ["image/png"]
    assert out["svg"]["minted"] == [] and out["svg"]["srcs"][0].startswith("img data:image/svg+xml;base64,")
    assert out["pngNamedSvg"]["minted"] == ["image/png"]
    assert out["zkSvg"]["minted"] == [] and out["zkSvg"]["srcs"][0].startswith("img data:image/svg+xml;")
    assert out["mp4"]["minted"] == ["video/mp4"] and out["mp4"]["srcs"][0].startswith("video blob:")
    assert out["mp3"]["minted"] == ["audio/mpeg"] and out["mp3"]["srcs"][0].startswith("audio blob:")
    assert out["pdf"]["minted"] == ["application/pdf"] and out["pdf"]["srcs"][0].startswith("iframe blob:")
    assert out["text"]["minted"] == [] and out["text"]["srcs"] == []
    assert out["none"]["minted"] == [] and out["none"]["srcs"] == []


def test_a_large_svg_is_offered_as_a_download_and_never_copied_into_an_address():
    out = _walk(
        "const big = 21 * 1024 * 1024, o = {};\n"
        "o.listed = await run('a.svg', 'image/svg+xml', big, false, Buffer.from('x'));\n"
        "state.currentFiles = [];\n"
        "o.unlisted = await (async () => { minted.length = 0; srcs.length = 0; fetched.length = 0; branch = null;\n"
        "  global.fetch = async () => ({ ok: true, headers: new Headers(),\n"
        "      blob: async () => new Blob([Buffer.alloc(big)], { type: 'image/svg+xml' }) });\n"
        "  await openFilePreview('f', 'a.svg', 'image/svg+xml');\n"
        "  return { branch, srcs: [...srcs], fetched: 1 }; })();\n"
        "o.pngNamedSvg = await run('a.svg', 'image/png', big, false, Buffer.from('x'));\n"
        "process.stdout.write(JSON.stringify(o));")
    # Listed at its size: refused before anything is fetched.
    assert out["listed"]["branch"] == "too-large" and out["listed"]["fetched"] == 0
    # Its size unknown until fetched (a zero-knowledge listing, say): refused before the copy.
    assert out["unlisted"]["branch"] == "too-large" and out["unlisted"]["srcs"] == []
    # A picture that is not an SVG keeps the media limit, not the SVG one.
    assert out["pngNamedSvg"]["branch"] is None and out["pngNamedSvg"]["minted"] == ["image/png"]


def test_closing_the_preview_drops_what_it_drew():
    out = _walk(
        "await run('a.svg', 'image/svg+xml', 1, false, Buffer.from('x'));\n"
        "const before = bodyEl.children.length; bodyEl.classList.add('preview-has-image');\n"
        "closeFilePreview();\n"
        "process.stdout.write(JSON.stringify({ before, after: bodyEl.children.length,\n"
        "  image: bodyEl.classList.contains('preview-has-image') }));")
    assert out == {"before": 1, "after": 0, "image": False}


def test_every_object_url_in_the_preview_takes_a_type_of_its_own():
    """A new mint added to the preview must take one of the two typed forms, never the bytes' own."""
    pdf = _block("async function pdfPreview(blob, name, hint, mayKeep, {", "\n}\n")
    args = re.findall(r"URL\.createObjectURL\((.*?)\);", PREVIEW + pdf, flags=re.S)
    allowed = {
        "new Blob([blob], { type: _previewBlobType('image', type, ext) })",
        "new Blob([blob], { type: _previewBlobType(tag, type, ext) })",
        "new Blob([blob], { type: 'application/pdf' })",
    }
    assert len(args) == 3 and set(args) == allowed, args


def test_a_pdf_is_held_as_each_browser_can_hold_it_and_by_nobody_who_may_not_keep_it():
    """Chrome does not start its PDF viewer in a sandboxed frame, so there alone the frame has no sandbox; elsewhere it
    keeps it. Safari refuses the frame: a link opens the PDF in a tab, only for a person who may download it."""
    out = _walk("""
        const pdf = Buffer.from('%PDF-1.4'), o = {};
        const texts = (el) => [el.textContent, ...(el.children || []).flatMap(texts)].filter(Boolean);
        const show = async (vendor, download, bytes = pdf, name = 'a.pdf', type = 'application/pdf') => {
            Object.assign(navigator, { vendor });
            const r = await run(name, type, 8, false, bytes, download);
            const node = bodyEl.children[0], held = node && node.tagName === 'iframe' ? node
                : ((node && node.children) || []).find((c) => c.tagName === 'a') || null;
            return { fetched: r.fetched, minted: r.minted, branch: r.branch, failures: r.failures,
                held: held && [held.tagName, held.tagName === 'a' ? held.href : held.src, held.attrs.sandbox || null,
                               held.target || null, held.rel || null], text: texts(bodyEl) };
        };
        const APPLE = 'Apple Computer, Inc.', CHROME = 'Google Inc.';
        for (const [who, vendor] of [['chrome', CHROME], ['firefox', ''], ['safari', APPLE]]) {
            o[who] = await show(vendor, true); o[who + 'Look'] = await show(vendor, false);
        }
        // A page or a drawing that only calls itself a PDF, by its name or by its type.
        o.page = await show(CHROME, true, Buffer.from('<html><script>1</script></html>'));
        o.typed = await show(CHROME, false, Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>'), 'drawing');
        // The PDF's first bytes may stand a little into the file.
        o.later = await show(CHROME, true, Buffer.from('x'.repeat(900) + '%PDF-1.4'));
        o.tooLate = await show(CHROME, true, Buffer.from('x'.repeat(1024) + '%PDF-1.4'));
        process.stdout.write(JSON.stringify(o));""")
    assert not [r for r in out.values() if r["failures"]], out
    url, sandbox = "blob:https://vault/1", "allow-same-origin allow-scripts"
    assert out["chrome"]["held"] == ["iframe", url, None, None, None], out
    # Without its bar, Chrome's viewer has no Save and no Print.
    assert out["chromeLook"]["held"] == ["iframe", url + "#toolbar=0", None, None, None], out
    assert out["firefox"]["held"] == out["firefoxLook"]["held"] == ["iframe", url, sandbox, None, None], out
    assert out["safari"]["held"] == ["a", url, None, "_blank", "noopener"], out
    assert out["safari"]["text"] == ["This browser opens PDF files in a tab of their own.", "Open in a new tab"], out
    looked = out["safariLook"]
    assert (looked["held"], looked["branch"], looked["fetched"], looked["minted"]) == (None, "pdf-not-inline", 0, [])
    for name in ("chrome", "chromeLook", "firefox", "firefoxLook", "safari", "later"):
        assert out[name]["minted"] == ["application/pdf"], (name, out[name])
    for name, hint in (("page", "Use Download to save it."), ("typed", "This sign-in cannot download files."),
                       ("tooLate", "Use Download to save it.")):
        assert out[name]["held"] is None and out[name]["minted"] == [], (name, out[name])
        assert out[name]["text"] == ["This file calls itself a PDF, but it is not one.", hint], (name, out[name])


NOT_SHOWN = {
    "acts": "This PDF can run a program, send data or open something else, so it is not shown here.",
    "locked": "This PDF is protected, so it could not be checked and is not shown here.",
    "unsure": "This PDF could not be checked, so it is not shown here.",
}


def test_a_pdf_that_may_do_something_is_not_shown_where_no_sandbox_would_hold_it():
    """In Chrome's frame and behind Safari's link the word of the check decides: one short line and the download in
    place of the PDF, and no address was made for it. A check that breaks is a no as well. Firefox's sandbox holds its
    viewer, so there every PDF is shown."""
    out = _walk("""
        const pdf = Buffer.from('%PDF-1.4'), o = {};
        const texts = (el) => [el.textContent, ...(el.children || []).flatMap(texts)].filter(Boolean);
        const find = (el, tag) => (el.tagName === tag ? el
            : (el.children || []).map((c) => find(c, tag)).find(Boolean));
        for (const [who, vendor] of [['chrome', 'Google Inc.'], ['safari', 'Apple Computer, Inc.'], ['firefox', '']]) {
            Object.assign(navigator, { vendor });
            for (const [i, said] of ['acts', 'locked', 'unsure', 'breaks', 'no worker', 'constructor', null, '']
                    .entries()) {
                for (const download of [true, false]) {
                    word = said; looks = []; saved.length = 0;
                    const r = await run('a.pdf', 'application/pdf', 8, false, pdf, download);
                    const button = find(bodyEl, 'button');
                    if (button) button.onclick();
                    o[[who, i, download]] = { minted: r.minted, failures: r.failures, branch: r.branch,
                        text: texts(bodyEl), saved: [...saved], frame: !!find(bodyEl, 'iframe'),
                        looked: looks.map((w) => [w.at, w.sent ? w.sent.size : 0, w.over]) };
                }
            }
        }
        process.stdout.write(JSON.stringify(o));""")
    address = re.search(r"PDF_CHECK_WORKER = '(.*?)';", APP).group(1)
    assert len(out) == 48 and not [r for r in out.values() if r["failures"]], out
    words = ["acts", "locked", "unsure", "unsure", "unsure", "unsure", "unsure"]
    for who in ("chrome", "safari"):
        for i, said in enumerate(words):
            keeps = out[f"{who},{i},true"]
            assert keeps["minted"] == [] and not keeps["frame"], (who, i, keeps)
            assert keeps["text"] == [NOT_SHOWN[said], "Download it if you trust who sent it.", "Download"], keeps
            assert keeps["saved"] == ["f"], keeps
            assert keeps["looked"] == [[address, 0, 0] if i == 4 else [address, 8, 1]], (who, i, keeps)
            looks = out[f"{who},{i},false"]
            assert looks["minted"] == [] and not looks["frame"] and looks["saved"] == [], (who, i, looks)
            if who == "chrome":
                assert looks["text"] == [NOT_SHOWN[said], "This sign-in cannot download files."], looks
        assert out[f"{who},7,true"]["minted"] == ["application/pdf"], out[f"{who},7,true"]
    for i in range(8):
        for keep in ("true", "false"):
            shown = out[f"firefox,{i},{keep}"]
            assert shown["frame"] and shown["minted"] == ["application/pdf"] and shown["looked"] == [], shown


def test_a_check_that_says_nothing_or_is_not_wanted_any_more_is_given_up():
    """(mutation: leave out the limit, or the look whether it is still wanted -> the test waits for ever.)"""
    out = _walk("""
        word = undefined;
        const real = setTimeout; let limit = 0;
        global.setTimeout = (run, ms, ...a) => { if (ms > 1000) { limit = ms; ms = 50; } return real(run, ms, ...a); };
        const late = await _pdfLook(new Blob(['x']), () => true);
        global.setTimeout = (run, ms, ...a) => real(run, ms, ...a);
        let wanted = true;
        real(() => { wanted = false; }, 50);
        const closed = await _pdfLook(new Blob(['x']), () => wanted);
        process.stdout.write(JSON.stringify({ late, limit, closed, over: looks.map((w) => w.over) }));
        process.exit(0);""")
    assert out == {"late": "unsure", "limit": 35000, "closed": "unsure", "over": [1, 1]}
    own = re.search(r"ms: (\d+),", (ROOT / "static" / "js" / "pdf_check.worker.js").read_text(encoding="utf-8"))
    assert int(own.group(1)) < out["limit"], "the check gives up by itself first, and says so"


def test_the_browser_asks_before_the_page_is_left_from_inside_a_pdf_alone():
    """A link pressed in a PDF replaces the vault in Chrome. The question comes while the person is in the PDF and
    signed in, and nowhere else: not after a sign-out, not from another place of the page, not without a PDF."""
    out = _walk("""
        const ask = () => { let asked = false;
            leaves.forEach((run) => run({ preventDefault: () => { asked = true; } })); return asked; };
        const o = { listeners: leaves.length, none: ask() };
        Object.assign(navigator, { vendor: 'Google Inc.' });
        await run('a.pdf', 'application/pdf', 8, false, Buffer.from('%PDF-1.4'));
        o.elsewhere = ask();
        document.activeElement = bodyEl.children[0];
        o.inside = ask();
        authToken = null;
        o.signedOut = ask();
        authToken = 't';
        closeFilePreview(); document.activeElement = new El('body');
        o.closed = ask();
        process.stdout.write(JSON.stringify(o));""")
    assert out == {"listeners": 1, "none": False, "elsewhere": False, "inside": True, "signedOut": False,
                   "closed": False}


def test_without_the_download_a_document_is_shown_as_its_text_and_read_from_the_preview_route():
    out = _walk(
        "const b = Buffer.from('# Notes'), o = {};\n"
        "o.allowed = await run('a.md', 'text/markdown', 7, false, b, true);\n"
        "o.refused = await run('a.md', 'text/markdown', 7, false, b, false);\n"
        "o.picture = await run('a.png', 'image/png', 1, false, Buffer.from('x'), false);\n"
        "process.stdout.write(JSON.stringify(o));")
    assert out["allowed"]["branch"] == "renderable" and out["allowed"]["button"] == ""
    assert out["refused"]["branch"] is None and out["refused"]["button"] == "none"
    assert out["picture"]["minted"] == ["image/png"] and out["picture"]["button"] == "none"
    for r in out.values():
        assert r["urls"] and all(u.endswith("/preview") for u in r["urls"]), r["urls"]


def test_a_names_only_claim_asks_for_nothing_and_a_refusal_shows_the_servers_own_sentence():
    """A vault reached through claims that do not let the person view files (via_share.preview false): opening a
    file asks the server for nothing and says why. Where the page could not tell and the server refuses, the
    server's own sentence is shown, as text."""
    out = _walk(
        "const o = {};\n"
        "state.currentVault.via_share = { view_only: true, preview: false };\n"
        "o.names = await run('a.png', 'image/png', 1, false, Buffer.from('x'), false);\n"
        "o.namesText = bodyEl.children.map((c) => c.textContent);\n"
        "o.download = downloadEl.style.display;\n"
        "state.currentVault.via_share = { view_only: true, preview: true };\n"
        "global.fetch = async (u) => { fetched.push(u); return { ok: false, status: 403,\n"
        "  json: async () => ({ detail: 'the server said no' }) }; };\n"
        "fetched.length = 0; failures.length = 0;\n"
        "await openFilePreview('f', 'a.png', 'image/png');\n"
        "o.refused = { fetched: fetched.length, text: bodyEl.children.map((c) => c.textContent) };\n"
        "process.stdout.write(JSON.stringify(o));")
    assert out["names"]["fetched"] == 0, out
    assert out["namesText"] == ["This share shows names and sizes only. "
                                "Ask the person who shared it if you need the files."], out
    assert out["download"] == "none", out
    assert out["refused"]["fetched"] == 1 and out["refused"]["text"] == ["the server said no"], out


DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
NO_DOWNLOADS = "This share does not include downloads; ask the person who shared it for a copy."


def test_a_type_shown_nothing_of_is_not_fetched_and_the_sentence_fits_the_button():
    """A file the preview shows nothing of, opened by a view-only share's recipient, a sign-in without the download
    right or one with it: said so without fetching it, so no preview is spent, and in words that point at a
    Download button only where there is one."""
    out = _walk(
        "const b = Buffer.from('PK'), o = {};\n"
        "const texts = (el) => [el.textContent, ...(el.children || []).flatMap(texts)].filter(Boolean);\n"
        f"const DOCX = {json.dumps(DOCX)};\n"
        "state.currentVault.via_share = { view_only: true, preview: true };\n"
        "o.refused = await run('report.docx', DOCX, 4, false, b, false); o.refused.text = texts(bodyEl);\n"
        "o.refusedZk = await run('report.docx', DOCX, 4, true, b, false);\n"
        "o.refusedUntyped = await run('report.docx', '', 4, false, b, false); o.refusedUntyped.text = texts(bodyEl);\n"
        "o.refusedImage = await run('a.png', 'image/png', 1, false, Buffer.from('x'), false);\n"
        "const big = 3 * 1024 * 1024; o.window = {};\n"
        "for (const [n, t] of [['dump.sql', 'application/sql'], ['app.php', 'application/x-php'],\n"
        "                      ['conf.toml', 'application/toml'], ['subs.srt', 'application/x-subrip']])\n"
        "  o.window[n] = await run(n, t, big, false, b, false);\n"
        "o.smallSql = await run('dump.sql', 'application/sql', 4, false, b, false);\n"
        "o.smallSqlTwin = await run('dump.sql', 'application/sql', 4, false, b, true);\n"
        "o.smallSqlTwin.text = texts(bodyEl);\n"
        "state.currentVault.via_share = null;\n"
        "o.scoped = await run('report.docx', DOCX, 4, false, b, false); o.scoped.text = texts(bodyEl);\n"
        "o.allowed = await run('report.docx', DOCX, 4, false, b, true); o.allowed.text = texts(bodyEl);\n"
        "process.stdout.write(JSON.stringify(o));")
    # Nothing fetched, nothing spent, and a true sentence.
    for key in ("refused", "refusedZk", "scoped"):
        assert out[key]["fetched"] == 0 and not out[key]["failures"], out[key]
    assert out["refused"]["text"] == ["No inline preview for this file type.", NO_DOWNLOADS], out["refused"]
    assert out["scoped"]["text"] == ["No inline preview for this file type.", "This sign-in cannot download files."]
    # With no stored type the server's answer decides, so it is fetched; the page then says the same.
    assert out["refusedUntyped"]["fetched"] == 1, out["refusedUntyped"]
    assert out["refusedUntyped"]["text"] == ["No inline preview for this file type.", NO_DOWNLOADS]
    # A type the preview shows is fetched as before.
    assert out["refusedImage"]["fetched"] == 1 and out["refusedImage"]["minted"] == ["image/png"]
    # A large file whose name the text window takes keeps its window, whatever type was stored for it.
    for name, r in out["window"].items():
        assert r["branch"] == "text-window", (name, r)
    # Small, the same file is one the whole-file preview shows nothing of, with the button or without it.
    assert out["smallSql"]["fetched"] == 0 and out["smallSql"]["branch"] is None, out["smallSql"]
    assert out["smallSqlTwin"]["text"] == ["No inline preview for this file type.", "Use Download to save it."]
    # With the Download button it is not fetched either, and the sentence points at Download.
    assert out["allowed"]["fetched"] == 0 and out["smallSqlTwin"]["fetched"] == 0, out
    assert out["allowed"]["text"] == ["No inline preview for this file type.", "Use Download to save it."]


def test_the_too_large_and_pdf_notes_point_at_download_only_when_there_is_one():
    page = r"""
class El { constructor(t) { this.tagName = t; this.children = []; this.textContent = ''; this.className = '';
  this.attrs = {}; }
  setAttribute(k, v) { this.attrs[k] = String(v); } appendChild(c) { this.children.push(c); }
  append(...c) { this.children.push(...c); } replaceChildren(...c) { this.children = c; } }
global.document = { createElement: (t) => new El(t), createElementNS: (ns, t) => new El(t) };
const formatBytes = (n) => n + ' B';
let canDownload = true;
const vaultCapAllowed = (cap) => cap !== 'file.download' || canDownload;
const state = { currentVault: { id: 'v1' } };
const API_BASE = 'https://vault';
global.fetch = async () => ({ ok: false, status: 206, body: null,
                              arrayBuffer: async () => new TextEncoder().encode('line one').buffer });
"""
    lifted = "\n".join([
        _block("function viaShareViewOnly(vault) {", "\n}\n"),
        _block("function _previewSaveHint(withDownload) {", "\n}\n"),
        _block("function _renderNoInlinePreview(bodyEl) {", "\n}\n"),
        _block("function _renderPreviewTooLarge(bodyEl, fsize) {", "\n}\n"),
        _block("function _previewNote(said, hint, action) {", "\n}\n"),
        _block("function _renderPdfNotInline(bodyEl) {", "\n}\n"),
        _block("const TEXT_WINDOW_FETCH_BYTES", ";"),
        _block("async function _renderTextWindow(", "\n}\n"),
        _block("const _SVGNS =", ";\n"),
        _block("function _svgIcon(name, cls) {", "\n}\n"),
    ])
    script = r"""
(async () => {
const texts = (el) => [el.textContent, ...(el.children || []).flatMap(texts)].filter(Boolean);
const out = {};
for (const [who, download, via] of [['downloader', true, null], ['recipient', false, { view_only: true }],
                                      ['scoped', false, null], ['guest', false, null]]) {
    canDownload = download; state.currentVault.via_share = via; state.currentVault.view_only = who === 'guest';
    const row = {};
    for (const [name, draw] of [['large', (b) => _renderPreviewTooLarge(b, 5)], ['pdf', _renderPdfNotInline],
                                ['none', _renderNoInlinePreview]]) {
        const body = new El('div'); draw(body); row[name] = texts(body).slice(-1)[0];
    }
    const win = new El('div');
    await _renderTextWindow(win, 'f', 'big.log', 9000000, () => ({}));
    row.window = win.children[0].children[0].textContent;
    out[who] = row;
}
const none = new El('div'); _renderNoInlinePreview(none);
const [wrap] = none.children, [icon, p1, p2] = wrap.children;
out.noneShape = { wrap: wrap.className, icon: [icon.tagName, icon.attrs.class, icon.attrs['aria-hidden'],
                  icon.children[0].attrs.href], p1: p1.className, p2: p2.className };
process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.log(String(e && e.stack)); process.exit(1); });
"""
    out = _node(page + lifted + script)
    shown = "Showing the first 8 B of 9000000 B"
    assert out["downloader"] == {"large": "Use Download to save it, then open it locally.",
                                 "pdf": "Use Download to open it in your PDF app.",
                                 "none": "Use Download to save it.",
                                 "window": shown + " \u2014 download the file to view all of it."}, out
    assert out["recipient"] == {**{k: NO_DOWNLOADS for k in ("large", "pdf", "none")},
                                "window": shown + ". " + NO_DOWNLOADS}, out
    assert out["scoped"] == {**{k: "This sign-in cannot download files." for k in ("large", "pdf", "none")},
                             "window": shown + ". This sign-in cannot download files."}, out
    room = "This room's files can be viewed here but not downloaded; ask the room's admin for a copy."
    assert out["guest"] == {**{k: room for k in ("large", "pdf", "none")}, "window": shown + ". " + room}, out
    # The note on a file shown nothing of: its icon is hidden from screen readers, and the classes are the page's.
    assert out["noneShape"] == {"wrap": "preview-none text-center text-secondary p-xl",
                                "icon": ["svg", "icon icon-lg", "true", "#i-file"],
                                "p1": "mt-sm", "p2": "text-sm"}, out


# ---- what a names-only recipient and an administrator are told ------------------------------------

def test_opening_a_file_says_names_only_exactly_when_no_claim_lets_its_recipient_view_files():
    """The title on a file's name in the list: a preview, or why there is none. It follows the open vault's claims
    (via_share.preview), not whether the share is view-only."""
    lifted = _block("function viaShareNoPreview(vault) {", "\n}\n") + _block("function _fileOpenTitle() {", "\n}\n")
    out = _node("const state = { currentVault: null };\n" + lifted + r"""
const out = {};
for (const [name, vault] of [
    ['own', { id: 'v' }],
    ['downloadable', { id: 'v', via_share: { view_only: false, preview: true } }],
    ['viewable', { id: 'v', via_share: { view_only: true, preview: true } }],
    ['names', { id: 'v', via_share: { view_only: true, preview: false } }],
    ['unsaid', { id: 'v', via_share: { view_only: true } }],
]) { state.currentVault = vault; out[name] = _fileOpenTitle(); }
process.stdout.write(JSON.stringify(out));
""")
    names = "Names and sizes only: this share does not let you view the file"
    assert out == {"own": "Click to preview", "downloadable": "Click to preview", "viewable": "Click to preview",
                   "names": names, "unsaid": "Click to preview"}, out


def test_the_tag_list_says_what_a_view_only_share_under_each_tag_gives():
    """The administrator's list of share tags: a tag that allows view-only says whether such a share's recipients
    view files or see names and sizes; a tag that does not allow view-only says neither."""
    lifted = "".join(_block(f"function {name}(", "\n}\n") for name in ("howMany", "howLong", "renderShareTagsList"))
    stage = r"""
class El {
  constructor(tag) { this.tagName = tag; this.children = []; this.style = {}; this.attrs = {}; this.className = '';
    this.textContent = ''; }
  setAttribute(k, v) { this.attrs[k] = v; } appendChild(c) { this.children.push(c); }
  replaceChildren(...c) { this.children = c; } addEventListener() {}
}
const host = new El('div');
global.document = { createElement: (t) => new El(t) };
const _stEl = (id) => (id === 'share-tags-list' ? host : null);
const chipColorValue = (c) => c, _svgIcon = () => new El('svg');
const openShareTagEditor = () => {}, deactivateShareTag = () => {}, reactivateShareTag = () => {};
const base = { is_active: true, max_lifetime_minutes: 60, default_lifetime_minutes: 30, max_recipients_cap: null,
               max_downloads_cap: 3, allowed_audiences: ['users'], force_view_only: false, default_view_only: false,
               auto_enroll_new_users: false };
let shareTagsCache = [
  { ...base, id: 'a', name: 'a-viewable', allow_view_only: true, view_only_preview: true },
  { ...base, id: 'b', name: 'b-names', allow_view_only: true, view_only_preview: false },
  { ...base, id: 'c', name: 'c-no-view-only', allow_view_only: false, view_only_preview: true },
];
"""
    out = _node(stage + lifted + r"""
renderShareTagsList();
const out = {};
for (const row of host.children) {
  const [left] = row.children, [named, summary] = left.children;
  out[row.attrs['data-tag-id']] = { name: named.children.find((c) => c.className === 'font-medium').textContent,
                                    summary: summary.textContent };
}
process.stdout.write(JSON.stringify(out));
""")
    assert {k: v["name"] for k, v in out.items()} == {"a": "a-viewable", "b": "b-names", "c": "c-no-view-only"}, out
    parts = {k: v["summary"].split(" \u00b7 ") for k, v in out.items()}
    assert parts["a"][-1] == "view only shows the file", out
    assert parts["b"][-1] == "view only shows names and sizes", out
    assert not [p for p in parts["c"] if p.startswith("view only")], out
    assert parts["c"] == ["up to 1 hour, 30 minutes unless changed", "any number of people", "up to 3 downloads each",
                          "for chosen people"], out
