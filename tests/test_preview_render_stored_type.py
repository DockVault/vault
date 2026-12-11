"""The rendered preview goes by the stored type for a WebAssembly module, a web bundle and a multipart file.

A file stored as one of these is never text, whatever its name, and the web page's preview shows nothing of it
(static/js/app.js _previewNeverText). The vault's preview-render route answers such a file as it answers any preview
that is not available (400, "Rendered preview is not available for this file."), before it takes a transfer slot,
reads the file or starts a render, so ``a.html`` stored as multipart/mixed is not rendered as a page. Every other
stored type renders as before. Driven offline through the route, with the harness of
tests/test_preview_render_time_limit.py.
"""
import json
import shutil
import subprocess

import pytest

from app.core import preview_render as pr
from test_preview_object_url_types import _block
from test_preview_render_time_limit import _record_processes, _stop_left_over, _vault_preview

pytestmark = pytest.mark.unit

PAGE = b"<h1>Hello</h1><p>a page</p><script>document.title = 'ran'</script>"
NEVER_RENDERED = [
    ("a.html", "multipart/mixed"), ("x.html", "application/wasm"), ("a.md", "application/webbundle"),
    ("a.html", "MULTIPART/Related; boundary=part"), ("a.txt", " Application/Wasm ; x=1"),
    ("a.py", "multipart/x-mixed-replace"), ("a.json", "APPLICATION/WEBBUNDLE; v=b2"),
]
STILL_RENDERED = [
    ("a.html", "text/html"), ("a.html", "application/wasm2"), ("a.html", "application/x-wasm"),
    ("a.html", "text/multipart"), ("a.html", "application/webbundle+x"), ("a.html", ""), ("a.html", None),
]


@pytest.mark.parametrize("name, stored", NEVER_RENDERED)
def test_a_file_stored_as_a_type_that_is_never_text_is_not_rendered_whatever_its_name(monkeypatch, name, stored):
    from fastapi import HTTPException
    started = _record_processes(monkeypatch)
    try:
        answer, audited, stats, _ticks, _took = _vault_preview(monkeypatch, PAGE, name, stored)
    finally:
        _stop_left_over(started)
    assert isinstance(answer, HTTPException), answer
    assert answer.status_code == 400 and answer.detail == pr.PREVIEW_NOT_AVAILABLE
    # Refused before the transfer slot, the read and the render: nothing shown, nothing recorded as shown.
    assert started == [] and audited == []
    assert stats["admitted"] == 0 and stats["in_flight"] == 0


@pytest.mark.parametrize("name, stored", STILL_RENDERED)
def test_every_other_stored_type_renders_as_before(monkeypatch, name, stored):
    answer, audited, stats, _ticks, _took = _vault_preview(monkeypatch, PAGE, name, stored)
    assert answer.status_code == 200, getattr(answer, "detail", answer)
    body = json.loads(answer.body)
    document, kind = pr.render_preview_document(PAGE.decode("utf-8"), name)
    assert body == {"html": document, "kind": kind} and kind == "html"
    assert "<h1>Hello</h1>" in body["html"] and "<script" not in body["html"]
    assert audited == ["file_preview_rendered"] and stats["admitted"] == 1 and stats["in_flight"] == 0


def test_the_route_and_the_pages_preview_agree_on_every_type():
    import app.api.api_server as S
    node = shutil.which("node")
    assert node, "Node is required: the page's own rule must not be skipped"
    corpus = [s for _, s in NEVER_RENDERED + STILL_RENDERED] + [
        "multipart/", "MULTIPART/X", "application/wasm;", "text/plain", "image/png", "application/octet-stream",
        "multipartx/mixed", "application/multipart", " multipart/mixed",
    ]
    script = (_block("function _previewNeverText(type) {", "\n}\n")
              + f"\nprocess.stdout.write(JSON.stringify({json.dumps(corpus)}.map((t) => _previewNeverText(t))));\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    page = json.loads(done.stdout)
    route = [S._never_rendered_as_text(t) for t in corpus]
    assert route == page, [t for t, a, b in zip(corpus, route, page) if a != b]
    assert sum(route) == len(NEVER_RENDERED) + 4, [t for t, r in zip(corpus, route) if r]
