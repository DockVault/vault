"""The file preview never draws a WebAssembly module, a web bundle or a multipart file as text, whatever its name.

The server answers each of these stored types as plain text, so neither the answer's type nor the file's name can
tell them from a page's source. The preview goes by the stored type (static/js/app.js _previewNeverText): such a
file is shown as one the preview shows nothing of, with no text, no text window and no rendered document. The
compliance case viewer keeps the same list (static/js/compliance.js viewerShowsText); the two are checked to agree.

These run the shipped code, lifted from the page's scripts, under Node, with the stand-in page of
test_preview_object_url_types.py.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _fetch_when_free import with_it

from test_preview_object_url_types import APP, _block, _walk

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
COMPLIANCE = (ROOT / "static" / "js" / "compliance.js").read_text(encoding="utf-8")

NOT_TEXT = [
    "application/wasm", "Application/Wasm", "application/wasm; x=1", "application/webbundle",
    "APPLICATION/WEBBUNDLE; v=b2", "multipart/x-mixed-replace", "multipart/x-mixed-replace; boundary=frame",
    "multipart/mixed", "MULTIPART/Related; boundary=part", "multipart/byteranges", "multipart/form-data",
]
TEXT_NAMES = ["a.html", "a.htm", "a.txt", "a.md", "a.json", "a.log", "a.js", "a.css", "a.xml", "a.sql", "a.csv",
              "a.py", "a.wasm", "a"]
# Types the rule leaves to the old decision: text drawn as text, and near names that are none of the three kinds.
STILL_TEXT = ["text/html", "text/plain", "application/json", "application/xhtml+xml", "",
              "application/wasm2", "application/x-wasm", "application/webbundle+x", "multipartx/mixed",
              "text/multipart", "application/multipart"]
NONE_SAID = "No inline preview for this file type."


def _texts():
    return "const texts = (el) => [el.textContent, ...(el.children || []).flatMap(texts)].filter(Boolean);\n"


def test_a_wasm_bundle_or_multipart_file_is_never_drawn_as_text_whatever_its_name():
    rows = _walk(
        _texts()
        + f"const S = {json.dumps(NOT_TEXT)}, N = {json.dumps(TEXT_NAMES)}, rows = [];\n"
        "for (const download of [true, false]) for (const zk of [false, true]) for (const big of [false, true])\n"
        "for (const s of S) for (const n of N) {\n"
        "  const size = big ? 3 * 1024 * 1024 : 8;\n"
        "  const r = await run(n, s, size, zk, big ? Buffer.alloc(size, 'a') : Buffer.from('<b>hi</b>'), download);\n"
        "  r.tags = bodyEl.children.map((c) => c.tagName); r.text = texts(bodyEl); delete r.urls;\n"
        "  rows.push(r);\n"
        "}\n"
        "process.stdout.write(JSON.stringify(rows));")
    assert len(rows) == 2 * 2 * 2 * len(NOT_TEXT) * len(TEXT_NAMES)
    bad = [(r["name"], r["mime"], r["size"], r["zk"], r["download"], r["branch"], r["tags"]) for r in rows
           if r["failures"] or r["branch"] is not None or "pre" in r["tags"] or r["minted"] or r["srcs"]
           or not r["text"] or r["text"][0] != NONE_SAID]
    assert not bad, bad[:20]
    # It is said without fetching the file, with a Download button or without, as for any type the preview shows
    # nothing of.
    assert all(r["fetched"] == 0 for r in rows)


def test_a_preview_answered_late_draws_nothing_over_the_next_one():
    """The server busy, its answer comes after the window was closed, shows another file, or its person signed out.
    Mutations: shown() always true: caught; the close not counted: caught."""
    out = _walk(_texts() + """
    const late = async (name, act) => {
        state.currentFiles = [{ id: 'f', size: 8 }, { id: 'g', size: 8 }];
        const waiting = [];
        global.fetch = (u) => new Promise((res) => waiting.push((s) => res({ ok: true, status: 200,
            headers: new Headers(), blob: async () => new Blob([s], { type: 'text/plain' }) })));
        const first = openFilePreview('f', name, 'text/plain');
        const then = act(); bodyEl.mark = bodyEl.children.slice();
        waiting[0]('FIRST'); await first;
        const drawn = JSON.stringify(texts(bodyEl)).includes('FIRST'), kept = bodyEl.children[0] === bodyEl.mark[0];
        if (then) { waiting[1]('SECOND'); await then; }
        return [drawn, kept, JSON.stringify(texts(bodyEl)).includes('SECOND')];
    };
    const r = { alone: await late('a.log', () => null), closed: await late('a.log', () => { closeFilePreview(); }),
                next: await late('a.log', () => openFilePreview('g', 'b.log', 'text/plain')),
                signedOut: await late('a.log', () => { _sessionsEnded++; }) };
    process.stdout.write(JSON.stringify(r));""")
    assert out == {"alone": [True, False, False], "closed": [False, True, False], "next": [False, True, True],
                   "signedOut": [False, True, False]}, out


def test_text_stored_as_text_is_still_drawn_as_text_by_its_name():
    rows = _walk(
        f"const S = {json.dumps(STILL_TEXT)}, rows = [];\n"
        "for (const big of [false, true]) for (const s of S) for (const n of ['a.html', 'a.txt']) {\n"
        "  const size = big ? 3 * 1024 * 1024 : 8;\n"
        "  const r = await run(n, s, size, false, big ? Buffer.alloc(size, 'a') : Buffer.from('<b>hi</b>'), true);\n"
        "  rows.push([s, n, big, r.branch, bodyEl.children.map((c) => c.tagName), r.failures]);\n"
        "}\n"
        "process.stdout.write(JSON.stringify(rows));")
    want = {("a.html", False): "renderable", ("a.txt", False): "pre", ("a.html", True): "text-window",
            ("a.txt", True): "text-window"}
    got = [(s, n, big, branch or (tags[0] if tags else None), fails) for s, n, big, branch, tags, fails in rows]
    bad = [g for g in got if g[3] != want[(g[1], g[2])] or g[4]]
    assert not bad, bad


def _lift_compliance(name: str, kind: str) -> str:
    start = COMPLIANCE.index("    " + kind + " " + name)
    end = COMPLIANCE.index("\n", start) + 1 if kind == "const" else COMPLIANCE.index("\n    }\n", start) + 7
    return COMPLIANCE[start:end]


def test_the_rule_and_the_case_viewers_agree_on_every_type():
    node = shutil.which("node")
    assert node, "Node is required: the shipped page code must not be skipped"
    corpus = NOT_TEXT + STILL_TEXT + [
        " application/wasm ", "application/wasm;", "multipart/", "MULTIPART/X", "image/png", "video/mp4",
        "application/octet-stream", "application/pdf", "application/zip", None,
    ]
    script = (_block("function _previewNeverText(type) {", "\n}\n")
              + _lift_compliance("VIEWER_TEXT_EXT", "const") + _lift_compliance("viewerShowsText(", "function")
              + f"\nconst C = {json.dumps(corpus)};\n"
              "process.stdout.write(JSON.stringify(C.map((t) => [_previewNeverText(t),\n"
              "  !viewerShowsText(t, 'text/plain', 'txt', 10)])));\n")
    done = subprocess.run([node, "-"], input=with_it(script), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    got = json.loads(done.stdout)
    disagree = [t for t, (main, case) in zip(corpus, got) if main is not case]
    assert not disagree, disagree
    never = {t for t, (main, _) in zip(corpus, got) if main}
    assert never == set(NOT_TEXT) | {" application/wasm ", "application/wasm;", "multipart/", "MULTIPART/X"}, never


def test_both_text_decisions_of_the_preview_call_the_rule():
    kinds = _block("function _previewKinds(type, ext) {", "\n}\n")
    is_text = re.search(r"\n        isText: (.*?),\n    \};", kinds, flags=re.S)
    assert is_text and is_text.group(1).startswith("!_previewNeverText(type) && ("), kinds
    preview = _block("async function openFilePreview(", "\nfunction closeFilePreview(")
    window = re.findall(r"const _isTextish = (.*?);\n", preview)
    assert window == ["!_previewNeverText(_mt0) && (_mt0.startsWith('text/') || WINDOWABLE_TEXT_EXTS.has(_ext0))"]
    # The whole-file text branch decides by _previewKinds over the stored type first, and nothing else draws text.
    assert "const type = (mime || blob.type || '').toLowerCase();" in preview
    assert "const kinds = _previewKinds(type, ext);\n        const { isImg, isPdf, isVideo, isAudio, isText } = kinds;" \
        in preview
    assert re.findall(r"if \((isText[^)]*)\) \{\n\s*const pre = ", preview) \
        == ["isText && blob.size <= TEXT_PREVIEW_WINDOW_BYTES"]
    assert APP.count("_previewNeverText(") == 3
