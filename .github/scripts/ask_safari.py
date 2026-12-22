#!/usr/bin/env python3
"""Ask Apple's Safari whether the web app's encryption works in it.

    python tests/crypto_engine_page.py <folder>
    sudo safaridriver --enable
    python .github/scripts/ask_safari.py <folder>

Serves the folder on localhost, opens its page in Safari through safaridriver, runs window.check() there and compares
the answer with the folder's expected.json, in everything but its member `engine`: how this Safari goes about it, which
is printed. Playwright's WebKit is not Safari: it runs on another system's cryptography, and takes and refuses other
keys.

Exit status 0 when every member is as expected; 1 when one is not, or when the page gave no answer; 3 when Safari did
not start, which says nothing about the web app. Only the start is tried a second time.
"""

from __future__ import annotations

import argparse
import functools
import http.client
import http.server
import json
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator, Sequence
from pathlib import Path

NOT_AS_EXPECTED, DID_NOT_START = 1, 3
#: Seconds for the driver to answer at all, for Safari to open, and for the page's whole answer, which takes a few.
DRIVER, START, ANSWER = 30, 120, 240
#: At most so many differences are printed: one broken operation changes every answer that builds on it.
SHOWN = 40
#: The page's promise is asked for from inside another one, so that a page without window.check() says so too.
ASK = """const done = arguments[arguments.length - 1];
Promise.resolve().then(() => window.check()).then(
  answer => done(JSON.stringify({ answer })), error => done(JSON.stringify({ threw: String(error) })));"""


class Unanswered(Exception):
    """The driver refused, or there is no answer from it."""


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass


class _Server(socketserver.ThreadingTCPServer):
    """Not http.server's own: that one asks the name service for its name first, which took a Mac 35 seconds. A
    connection Safari opened and never used is not waited for at the end."""
    daemon_threads = True


def differences(got: object, want: object, at: str = "") -> Iterator[str]:
    """Where `got` is not `want`, a line for each place. True is not 1 here."""
    if isinstance(got, dict) and isinstance(want, dict):
        for name in sorted(got.keys() | want.keys()):
            if name in got and name in want:
                yield from differences(got[name], want[name], f"{at}/{name}")
            else:
                yield f"{at}/{name}: {'not in the answer' if name in want else 'only in the answer'}"
    elif isinstance(got, list) and isinstance(want, list) and len(got) == len(want):
        for n, pair in enumerate(zip(got, want)):
            yield from differences(*pair, f"{at}/{n}")
    elif type(got) is not type(want) or got != want:
        yield f"{at}: {json.dumps(got)[:200]} where {json.dumps(want)[:200]} was expected"


def _call(port: int, method: str, path: str, body: dict | None = None, *, seconds: float) -> object:
    """One WebDriver command. `Unanswered`, with the driver's own words, when it is not carried out."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode("ascii"),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=seconds) as answer:
            return json.load(answer)["value"]
    except urllib.error.HTTPError as error:
        raise Unanswered(f"{method} {path}: {error.code} {error.read()[:600].decode('utf-8', 'replace')}") from None
    except (OSError, http.client.HTTPException, ValueError, LookupError, TypeError) as error:
        raise Unanswered(f"{method} {path}: {type(error).__name__}: {error}") from None


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _stop(driver: subprocess.Popen) -> None:
    driver.terminate()
    try:
        driver.wait(10)
    except subprocess.TimeoutExpired:
        driver.kill()
        driver.wait()


def _open(command: Sequence[str]) -> tuple[subprocess.Popen, int, dict]:
    """Start the driver and, through it, Safari: the driver, its port and the session it gave. `Unanswered` when either
    does not start; nothing is left running then."""
    port = _free_port()
    try:
        driver = subprocess.Popen([*command, "-p", str(port)])
    except OSError as error:
        raise Unanswered(f"{command[0]}: {error.strerror}") from None
    try:
        until = time.monotonic() + DRIVER
        while True:
            try:
                _call(port, "GET", "/status", seconds=5)
                break
            except Unanswered:
                if driver.poll() is not None:
                    raise Unanswered(f"{command[0]} ended with {driver.returncode}") from None
                if time.monotonic() > until:
                    raise
                time.sleep(0.2)
        session = _call(port, "POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "safari"}}},
                        seconds=START)
        if not isinstance(session, dict) or not session.get("sessionId"):
            raise Unanswered(f"no session in the answer: {json.dumps(session)[:200]}")
        return driver, port, session
    except BaseException:
        _stop(driver)
        raise


def _answer(port: int, session: str, address: str) -> object:
    """What window.check() gives on the page at `address`. `Unanswered` when it gives nothing."""
    at = f"/session/{session}"
    _call(port, "POST", f"{at}/timeouts", {"script": ANSWER * 1000, "pageLoad": 60000}, seconds=30)
    _call(port, "POST", f"{at}/url", {"url": address}, seconds=90)
    said = _call(port, "POST", f"{at}/execute/async", {"script": ASK, "args": []}, seconds=ANSWER + 30)
    try:
        said = json.loads(said)
        if "threw" in said:
            raise Unanswered(f"the page threw {said['threw']}")
        return said["answer"]
    except (ValueError, LookupError, TypeError) as error:
        raise Unanswered(f"window.check() gave no answer ({type(error).__name__})") from None


def main(argv: Sequence[str] | None = None, command: Sequence[str] = ("safaridriver",)) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("folder", type=Path, help="what tests/crypto_engine_page.py wrote")
    folder = parser.parse_args(argv).folder
    want = json.loads((folder / "expected.json").read_text(encoding="utf-8"))
    if not isinstance(want, dict) or not want:
        print("error: expected.json expects nothing", file=sys.stderr)
        return NOT_AS_EXPECTED

    for again in (True, False):
        try:
            driver, port, session = _open(command)
            break
        except Unanswered as error:
            print(f"Safari did not start: {error}", file=sys.stderr, flush=True)
            if not again:
                print("error: Safari did not start, twice, so it was not asked anything. That is no answer about the "
                      "web app: run the job again.", file=sys.stderr)
                return DID_NOT_START
    of = session.get("capabilities") or {}
    print(f"Asking {of.get('browserName')} {of.get('browserVersion')} on {of.get('platformName')}.", flush=True)
    server = _Server(("127.0.0.1", 0), functools.partial(_Quiet, directory=str(folder)))
    threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
    try:
        got = _answer(port, session["sessionId"], f"http://localhost:{server.server_address[1]}/index.html")
    except Unanswered as error:
        print(f"error: Safari started, and the page gave no answer: {error}", file=sys.stderr)
        return NOT_AS_EXPECTED
    finally:
        try:
            _call(port, "DELETE", f"/session/{session['sessionId']}", seconds=30)
        except Unanswered as error:
            print(f"The session was not ended: {error}", file=sys.stderr)
        _stop(driver)
        server.shutdown()
        server.server_close()

    if isinstance(got, dict):
        print("How this Safari goes about it:", json.dumps(got.pop("engine", None), indent=1))
    found = list(differences(got, want))
    if found:
        print(f"error: Safari's answer differs from the expected one in {len(found)} places:", file=sys.stderr)
        print("\n".join(f"  {line}" for line in found[:SHOWN]), file=sys.stderr)
        return NOT_AS_EXPECTED
    print(f"All {len(want)} members of the answer are as expected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
