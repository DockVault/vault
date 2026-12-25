"""What is looked at is held in memory, not written to the browser's own files, as far as a phone's memory goes.

The page's own script under Node (tests/js/whole_page.js). Which files are looked at this way is read from the source.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent

PAGE = r"""
const assert = require('assert');
require(require('path').resolve('tests/js/whole_page.js')).load();
let phone = false, whole = 0, let_go = 0, asked = 0;
window.matchMedia = (q) => ({ matches: q === '(pointer: coarse)' && phone, addEventListener() {} });
const MB = 1024 * 1024;
// An answer of `size` bytes that comes in pieces of `step`: each says its number, so an order can be told.
function answer(size, { step = 300000, said = size, body = true, type = 'video/mp4' } = {}) {
    let at = 0; whole = 0; let_go = 0; asked = 0;
    return { headers: new Headers({ ...(said === null ? {} : { 'Content-Length': String(said) }), 'Content-Type': type }),
        blob: async () => { whole += 1; return new Blob(['left to the browser']); },
        body: body && { getReader: () => ({ cancel: async () => { let_go += 1; },
            read: async () => {
                if (at >= size) return { done: true, value: undefined };
                const value = new Uint8Array(Math.min(step, size - at)).fill(asked % 251);
                at += value.length; asked += 1; return { done: false, value };
            } }) } };
}
"""


def _page(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PAGE + "(async () => {" + body + "})().then(() => process.exit(0), (e) => {"
                          " console.error(e); process.exit(1); });", capture_output=True, text=True, encoding="utf-8",
                          timeout=60, cwd=ROOT)
    assert done.returncode == 0, done.stderr


def test_every_byte_arrives_in_its_place_a_little_at_a_time():
    _page(r"""
const made = [], Real = Blob;
global.Blob = class extends Real {
    constructor(parts, how) { super(parts, how); made.push(parts.reduce((n, p) => n + (p.length || 0), 0)); }
};
for (const size of [0, 5, MB, 5 * MB + 7]) {
    made.length = 0;
    const got = await previewInMemory(answer(size));
    assert.equal(whole, 0);
    assert.equal(got.type, 'video/mp4');
    const bytes = new Uint8Array(await got.arrayBuffer());
    assert.equal(bytes.length, size);
    assert.ok(bytes.every((b, i) => b === Math.floor(i / 300000) % 251), 'another order');
    assert.ok(Math.max(...made.slice(0, -1), 0) < 2 * MB, 'collected whole before it was handed over');
}
""")


def test_a_phone_leaves_a_large_one_and_one_of_unknown_size_to_the_browser():
    _page(r"""
const left = async (...a) => { await previewInMemory(answer(...a)); return whole === 1 && asked === 0; };
assert.ok(!await left(5, { said: 40 * MB }));
assert.ok(!await left(5, { said: 41 * MB }));
assert.ok(!await left(5, { said: null }));
assert.ok(await left(5, { said: 151 * MB }), 'more than a preview may load');
assert.ok(await left(5, { body: false }), 'a browser that gives no pieces');
phone = true;
assert.ok(!await left(5, { said: 40 * MB }));
assert.ok(await left(5, { said: 40 * MB + 1 }));
assert.ok(await left(5, { said: null }));
""")


def test_what_nobody_waits_for_any_more_is_not_fetched_to_its_end():
    _page(r"""
let looks = 0;
assert.equal(await previewInMemory(answer(9 * MB), () => (looks += 1) < 4), null);
assert.deepEqual([asked, let_go], [4, 1]);
""")


def test_both_windows_that_show_a_file_read_it_so():
    """What the browser is asked for in one piece is a download, a small picture, or an export."""
    app, cases = ((ROOT / "static" / "js" / f"{name}.js").read_text(encoding="utf-8") for name in ("app", "compliance"))
    shows = app[app.index("async function openFilePreview("):app.index("\nfunction closeFilePreview(")]
    assert "await previewInMemory(resp, shown);" in shows and ".blob()" not in shows
    viewer = cases[cases.index("const seq = ++WS.seq;"):cases.index("viewerBlobType('image', type)")]
    assert "blob = await previewInMemory(resp);" in viewer and "resp.blob()" not in viewer
