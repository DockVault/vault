"""LIVE: a reload loads no script again, and does not even ask for one: each stands under an address with its
checksum (app/core/page_files.py; the headers themselves: tests/test_page_files.py)."""
import http.client
import threading
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest


@contextmanager
def _counted(base_url):
    """An address in front of the vault, and what was sent through it: (path, status, bytes of the body)."""
    sent, vault = [], urlsplit(base_url)

    class Between(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            way = http.client.HTTPConnection(vault.hostname, vault.port or 80, timeout=30)
            length = int(self.headers.get("Content-Length") or 0)
            way.request(self.command, self.path, self.rfile.read(length) or None,
                        {**dict(self.headers.items()), "Host": vault.netloc, "Connection": "close"})
            answer = way.getresponse()
            body = answer.read()
            way.close()
            sent.append((self.path.partition("?")[0], answer.status, len(body)))
            self.send_response_only(answer.status)
            for name, value in answer.getheaders():
                if name.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(name, value)
            if answer.status != 304:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            with suppress(ConnectionError):                 # the browser left before the end
                self.wfile.write(body)

        do_POST = do_GET

    server = ThreadingHTTPServer(("127.0.0.1", 0), Between)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://localhost:{server.server_address[1]}", sent
    finally:
        server.shutdown()
        server.server_close()


def test_a_reload_and_a_second_visit_load_no_script_or_style_again(page, base_url, browser_name):
    if not base_url.startswith("http://"):
        pytest.skip("the page of a vault with an https address loads nothing over http, which is what is counted here")
    # A browser with a route keeps nothing. The suite's own finishes sign-ins on a personal deployment; nobody signs in.
    page.context.unroute_all(behavior="wait")

    def files(sent):
        return {path: (status, size) for path, status, size in sent
                if path.startswith("/static/") and path.endswith((".js", ".css"))}

    lost = []
    page.on("requestfailed", lambda request: lost.append(f"{request.url}: {request.failure}"))

    def load(how):
        """What one load sent. Again where Chromium dropped requests because a network of this computer came or went
        meanwhile (a container started beside it: tests/README.md); a file it did not get is loaded the next time."""
        for _ in range(8):
            del sent[:], lost[:]
            how(wait_until="load")
            page.wait_for_load_state("networkidle")
            if not any("ERR_NETWORK_CHANGED" in line for line in lost):
                page.wait_for_selector("#login-form", state="visible")
                return list(sent)
        raise AssertionError(lost)

    with _counted(base_url) as (address, sent):
        first = files(load(lambda **kw: page.goto(address + "/", **kw)))
        assert len(first) > 50
        load(page.reload)                                   # what a first load that was tried twice had already
        for again in (page.reload, lambda **kw: page.goto(address + "/", **kw)):
            seen = load(again)
            asked = files(seen)
            if browser_name == "webkit":            # Safari asks at a reload all the same, and is told that it has it
                assert set(asked.values()) <= {(304, 0)}
            else:
                assert asked == {}
            # The page itself is kept nowhere.
            assert [status for path, status, size in seen if path == "/" and size] == [200]
