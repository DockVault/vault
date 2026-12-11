"""Which files a compliance case's viewer draws as text (static/js/compliance.js viewerShowsText).

The server answers a case's file under plain text whenever its stored type is one a browser would run
(app/api/compliance_router.py _content_type), so the answer's type cannot tell a page's source from a WebAssembly
module or a stream of parts. The viewer goes by the file's stored type for those: they are bytes, and are offered
for export rather than drawn as text.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import compliance_router as cr  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
COMPLIANCE_JS = ROOT / "static" / "js" / "compliance.js"
TEXT = "text/plain; charset=utf-8"
MB = 1024 * 1024

NOT_TEXT = [
    "application/wasm", "Application/Wasm", "application/wasm; x=1", " application/wasm ", "application/webbundle",
    "multipart/x-mixed-replace", "multipart/x-mixed-replace; boundary=frame", "multipart/mixed",
    "MULTIPART/Mixed; boundary=part", "multipart/related; boundary=part", "multipart/byteranges",
]

_CASES = [
    # (stored type, the answer's type, extension, size, drawn as text)
    *[(stored, "text/plain", ext, 10, False) for stored in NOT_TEXT for ext in ("wasm", "txt", "html", "")],
    ("text/html", "text/plain", "html", 10, True),
    ("application/xhtml+xml", "text/plain", "xhtml", 10, True),
    ("text/javascript", "text/plain", "mjs", 10, True),
    ("application/javascript", "text/plain", "js", 10, True),
    ("text/css", "text/plain", "css", 10, True),
    ("image/svg+xml", "text/plain", "svg", 10, True),
    ("text/plain", "text/plain", "txt", 10, True),
    ("text/markdown", "text/markdown", "md", 10, True),
    ("application/json", "application/json", "json", 10, True),
    ("application/json", "application/json", "json", 3 * MB, False),
    ("application/octet-stream", "application/octet-stream", "bin", 10, False),
    ("application/zip", "application/zip", "zip", 10, False),
    (None, "text/plain", "", 10, True),
    (None, "application/octet-stream", "csv", 10, True),
    (None, "application/octet-stream", "wasm", 10, False),
    ("", "application/octet-stream", "", 10, False),
]


def _lift(js: str, name: str) -> str:
    start = js.index("    function " + name + "(")
    return js[start:js.index("\n    }\n", start) + 7]


def _const(js: str, name: str) -> str:
    start = js.index("    const " + name + " = ")
    return js[start:js.index("\n", start) + 1]


@pytest.mark.parametrize("stored", NOT_TEXT)
def test_the_server_answers_these_types_as_text_so_the_answer_cannot_decide(stored):
    assert cr._content_type(stored) == TEXT


def test_the_viewer_draws_wasm_and_multipart_files_as_bytes_whatever_the_answer_or_the_name():
    node = shutil.which("node")
    assert node, "Node is required: the shipped page code must not be skipped"
    js = COMPLIANCE_JS.read_text(encoding="utf-8")
    helper = _const(js, "VIEWER_TEXT_EXT") + _lift(js, "viewerShowsText")
    cases = json.dumps([[stored, answer, ext, size] for stored, answer, ext, size, _ in _CASES])
    script = (helper + "\nprocess.stdout.write(JSON.stringify(" + cases
              + ".map(([s, t, e, n]) => viewerShowsText(s, t, e, n))));\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    got = json.loads(done.stdout)
    wrong = [case for case, drawn in zip(_CASES, got) if drawn is not case[-1]]
    assert not wrong, wrong


def test_the_viewer_decides_text_by_that_rule_with_the_files_stored_type():
    js = COMPLIANCE_JS.read_text(encoding="utf-8")
    start = js.index("    async function drawViewer(")
    viewer = js[start:js.index("\n    }\n", start) + 7]
    branches = re.findall(r"\} else if \((.*?)\) \{\n\s*const text = await blob", viewer)
    assert branches == ["viewerShowsText(f.mime_type, type, ext, blob.size)"], branches
    assert viewer.count("VIEWER_TEXT_EXT") == 0 and viewer.count(".test(ext)") == 0
