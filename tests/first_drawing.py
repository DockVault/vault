"""When a browser first draws the sign-in page while the web app's own script is still on its way.

    python tests/first_drawing.py webkit
    python tests/first_drawing.py safari            on a Mac, after: sudo safaridriver --enable

    --tries N          so many cold openings (5)
    --hold SECONDS     how long app.js is held back (5)
    --static FOLDER    another version's static folder, to compare with

Serves the static files from this machine, with nothing behind them, and holds app.js back as a slow line does. The
browser says itself when it first drew text or a picture (its `first-contentful-paint`). WebKit draws nothing before a
page has more than 200 characters of text or more than 1,024 pixels of pictures, or has been read to its end, which is
after app.js. Playwright's WebKit is not Safari, so both can be asked.

Prints a line for every opening. Exit status 0 when each was drawn before app.js came, 1 when one was not, 3 when the
browser could not be asked.
"""
from __future__ import annotations

import argparse
import http.server
import json
import mimetypes
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import unquote, urlsplit

STATIC = Path(__file__).resolve().parents[1] / "static"
ENGINES = ("chromium", "firefox", "webkit", "safari")
HELD = "/static/js/app.js"
WHEN = """const first = performance.getEntriesByName('first-contentful-paint')[0];
const script = performance.getEntriesByType('resource').find((e) => e.name.includes('/static/js/app.js'));
return JSON.stringify({ drawn: first ? Math.round(first.startTime) : null,
    script: script && script.responseEnd ? Math.round(script.responseEnd) : null });"""


class _Server(socketserver.ThreadingTCPServer):
    """Not http.server's own: that one asks the name service for its name first, which takes a Mac half a minute."""
    daemon_threads = True


@contextmanager
def slow_page(static: Path = STATIC, hold: float = 5.0):
    """The address of the page, whose app.js comes ``hold`` seconds late."""
    root = static.resolve()

    class Page(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args) -> None:
            pass

        def do_GET(self) -> None:
            path = unquote(urlsplit(self.path).path)
            file = root / "index.html" if path == "/" else root / path.removeprefix("/static/")
            found = (path == "/" or path.startswith("/static/")) and ".." not in file.parts and file.is_file()
            if path == HELD:
                time.sleep(hold)
            body = file.read_bytes() if found else b"{}"
            self.send_response(200 if found else 404)
            kind = mimetypes.guess_type(file.name)[0] if found else "application/json"
            self.send_header("Content-Type", kind or "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass                                                        # the browser was closed meanwhile

    server = _Server(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
    try:
        yield f"http://localhost:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()


def _by_playwright(engine: str, address: str, tries: int):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as playwright:
        for _ in range(tries):
            browser = getattr(playwright, engine).launch()
            page = browser.new_page()
            page.goto(address, wait_until="load", timeout=90_000)
            page.wait_for_timeout(300)
            yield json.loads(page.evaluate(f"() => {{ {WHEN} }}"))
            browser.close()


def _call(port: int, method: str, path: str, body=None, seconds: float = 120):
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=seconds) as answer:
        return json.load(answer)["value"]


def _by_safari(address: str, tries: int):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    driver = subprocess.Popen(["safaridriver", "-p", str(port)])
    try:
        for _ in range(150):
            try:
                _call(port, "GET", "/status", seconds=5)
                break
            except (OSError, ValueError):
                time.sleep(0.2)
        for _ in range(tries):
            session = _call(port, "POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "safari"}}})
            at = f"/session/{session['sessionId']}"
            try:
                _call(port, "POST", f"{at}/url", {"url": address})
                time.sleep(0.3)
                yield json.loads(_call(port, "POST", f"{at}/execute/sync", {"script": WHEN, "args": []}))
            finally:
                _call(port, "DELETE", at)
    finally:
        driver.terminate()
        driver.wait(10)


def ask(engine: str, address: str, tries: int = 5):
    """For each opening: when something was drawn and when app.js had come, in milliseconds."""
    return _by_safari(address, tries) if engine == "safari" else _by_playwright(engine, address, tries)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("engine", choices=ENGINES)
    parser.add_argument("--tries", type=int, default=5)
    parser.add_argument("--hold", type=float, default=5.0)
    parser.add_argument("--static", type=Path, default=STATIC)
    options = parser.parse_args(argv)
    late = 0
    try:
        with slow_page(options.static, options.hold) as address:
            for n, when in enumerate(ask(options.engine, address, options.tries), 1):
                early = when["drawn"] is not None and when["script"] is not None and when["drawn"] < when["script"]
                late += not early
                print(f"{n}: first drawn at {when['drawn']} ms, app.js there at {when['script']} ms"
                      + ("" if early else ": NOT BEFORE IT"), flush=True)
    except (OSError, ValueError, LookupError, urllib.error.URLError) as error:
        print(f"error: {options.engine} could not be asked: {type(error).__name__}: {error}", file=sys.stderr)
        return 3
    return 1 if late else 0


if __name__ == "__main__":
    raise SystemExit(main())
