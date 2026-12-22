"""UI: the page's key operations in each browser engine: make an account key, lock and unlock it, share a vault's key,
and read and write the version-3 key wraps with the hybrid key type.

The page is a folder of static files (tests/crypto_engine_page.py): it loads the three crypto files as
static/index.html does, integrity values included, and tests/js/crypto_engines.js, whose window.check() gives the
whole answer. The engines do not check the same things: one of them (WebKit on Linux) imports a point that is not on
the curve and agrees a key with it, so the page checks every point itself; and none gives the public point of a
private scalar, so the page works it out. Every engine gives the same answers here, the frozen vectors' own among
them. The self-tests a page runs before its first use of a key must pass in all of them.

Chromium runs everywhere; Firefox and WebKit run where Playwright has them installed.
"""
import functools
import http.server
import threading
from pathlib import Path

import pytest

import crypto_engine_page
from hybrid_wrap_v3_answers import not_opened_by_the_reference

pytestmark = pytest.mark.ui


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def address(tmp_path_factory):
    folder = tmp_path_factory.mktemp("engine-page")
    crypto_engine_page.write(folder)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Quiet, directory=str(folder)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("engine", ["chromium", "firefox", "webkit"])
def test_keys_are_made_unlocked_and_shared_in_every_engine(playwright, address, engine):
    """(mutation: drop checkPoint from publicFromRaw or checkSpki from publicFromSpki -> red in WebKit, where the
    self-test then finds a point off the curve accepted.)"""
    kind = getattr(playwright, engine)
    if engine != "chromium" and not Path(kind.executable_path).exists():
        pytest.skip(f"Playwright's {engine} is not installed here")
    browser = kind.launch()
    try:
        page = browser.new_page()
        failed = []
        page.on("pageerror", lambda e: failed.append(str(e)))
        page.goto(address)
        out = page.evaluate("() => window.check()")
    finally:
        browser.close()
    assert failed == []
    engine_says = out.pop("engine")
    assert engine_says["imports"] and engine_says["ms"]
    assert crypto_engine_page.differences(out) == {}
    assert not_opened_by_the_reference(engine_says["sealed"]) == {}
