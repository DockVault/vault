"""Workers come from the vault's own files only: the pages' Content-Security-Policy carries worker-src 'self'.

Before the directive was added, every worker the app starts was found to be a same-origin file, and this holds it:
there are the download sink's service worker, registered from the vault's own address and served from its own file, the
frame worker of a call and the one that looks into a PDF, files of their own too; nothing makes a worker from a blob, a
data address or another site. A new kind of worker start shows here, to be looked at before it ships.
"""
import pathlib
import re

import pytest

import _page_files as pf
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_csp_form_action import _csp_for_html  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"

# Every way a page or a worker can start running code in another context.
_STARTS = re.compile(r"new\s+Worker\s*\(|new\s+SharedWorker\s*\(|serviceWorker\s*\.\s*register\s*\(|importScripts\s*\("
                     r"|\.addModule\s*\(|audioWorklet|paintWorklet")


def _starts():
    found = []
    for path in sorted(STATIC.rglob("*")):
        if path.suffix not in (".js", ".html", ".mjs") or not path.is_file():
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _STARTS.search(line) and not line.lstrip().startswith(("//", "*")):
                found.append((path.relative_to(ROOT).as_posix(), line.strip()))
    return found


def test_the_only_workers_the_app_starts_are_its_own_service_worker_file_that_of_a_call_and_that_of_a_pdf():
    """Two places register the service worker: the streamed downloads (app.js) and the notices on a device (push.js),
    the same file at the same scope, so the origin has one. A call starts its frame worker in one place, and a preview
    the one that looks into a PDF."""
    starts = _starts()
    assert [path for path, _ in starts] == ["static/js/app.js", "static/js/app.js", "static/js/call_crypto.js",
                                            "static/js/push.js"], starts
    for line, page, name, file in (("this.worker = new Worker(WORKER);", "call_crypto.js", "WORKER", "call_frames"),
                                   ("worker = new Worker(PDF_CHECK_WORKER);", "app.js", "PDF_CHECK_WORKER", "pdf_check")):
        assert [text for _, text in starts].count(line) == 1, starts
        starts = [start for start in starts if start[1] != line]
        source = (STATIC / "js" / page).read_text(encoding="utf-8")
        assert re.findall(rf"\b{name} = (.*);", source) == [f"'{pf.address(f'/static/js/{file}.worker.js')}'"]
        assert not _STARTS.search((STATIC / "js" / f"{file}.worker.js").read_text(encoding="utf-8"))
    for _, line in starts:
        assert re.search(r"navigator\.serviceWorker\.register\('/download-sw\.js', \{ scope: '/' \}\)", line), line
    worker = (STATIC / "js" / "download-sw.js").read_text(encoding="utf-8")
    assert not _STARTS.search(worker), "the service worker loads no code of its own"
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    assert 'path = PROJECT_ROOT / "static" / "js" / "download-sw.js"' in source


@pytest.mark.parametrize("worker", ["call_frames.worker.js", "pdf_check.worker.js"])
def test_the_workers_of_a_call_and_of_a_pdf_may_load_nothing_and_reach_nobody(worker):
    def of(name):
        return _csp_for_html(path=f"/static/js/{name}", kind="text/javascript")
    assert (STATIC / "js" / worker).is_file()
    assert of(worker) == "default-src 'none'"
    assert of("calls.js") is None and of("download-sw.js") is None


def test_the_pattern_finds_every_kind_of_worker_start():
    for line in ("new Worker(url)", "new SharedWorker('/x.js')", "navigator.serviceWorker.register(a)",
                 "importScripts('x')", "ctx.audioWorklet.addModule(u)", "CSS.paintWorklet.addModule(u)"):
        assert _STARTS.search(line), line


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_every_page_says_workers_come_from_the_vault_itself(scheme):
    directives = [d.strip() for d in _csp_for_html(scheme=scheme).split(";")]
    assert [d for d in directives if d.split(" ", 1)[0] == "worker-src"] == ["worker-src 'self'"], directives
    assert "script-src 'self'" in directives
