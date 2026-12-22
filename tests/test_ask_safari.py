"""The program that asks Apple's Safari about the page's key files (.github/scripts/ask_safari.py), without Safari.

A Mac runs it for real (.github/workflows/browser-engines.yml). Here a stand-in for safaridriver speaks the same
WebDriver commands, opens the page the program serves, and gives the answer a test wants. What matters: an answer that
is another one, or none, is never a pass, and a Safari that does not start says so in its own words and status.
"""
import importlib.util
import json
import re
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("ask_safari_under_test", ROOT / ".github" / "scripts" / "ask_safari.py")
ask_safari = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ask_safari)

EXPECTED = {"library_waits": True, "points": {"one": "04aa"}, "lengths": [1665, 32], "accepted": None}
ANSWER = {**EXPECTED, "engine": {"imports": {"bare": "DataError"}, "ms": 9}}

DRIVER = r'''
import http.server, json, sys, urllib.request
from pathlib import Path

here = Path(__file__).parent
plan = json.loads((here / "plan.json").read_text())
with open(here / "log", "a") as log:
    print("start", file=log)
turn = (here / "log").read_text().split().count("start")
start = plan["starts"][min(turn, len(plan["starts"])) - 1]
if start == "dies":
    sys.exit(7)


class Driver(http.server.BaseHTTPRequestHandler):
    def do(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "null")
        with open(here / "log", "a") as log:
            print(self.command + self.path, file=log)
        status, value = 200, None
        if self.path == "/session":
            if start == "refuses":
                status, value = 500, {"error": "session not created", "message": "Could not start Safari"}
            elif start == "no session":
                value = {}
            else:
                assert body == {"capabilities": {"alwaysMatch": {"browserName": "safari"}}}
                value = {"sessionId": "s1", "capabilities": {
                    "browserName": "Safari", "browserVersion": "27.2", "platformName": "macOS"}}
        elif self.path.endswith("/url"):
            assert body["url"].startswith("http://localhost:") and body["url"].endswith("/index.html")
            # On this machine by its number: another service may have the name's other address.
            at = body["url"].replace("//localhost:", "//127.0.0.1:")
            with urllib.request.urlopen(at, timeout=10) as page:
                assert page.read() == (here / "page" / "index.html").read_bytes()
        elif self.path.endswith("/execute/async"):
            assert "window.check()" in body["script"] and body["args"] == []
            status, value = plan["answer"]
        answer = json.dumps({"value": value}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)
    do_GET = do_POST = do_DELETE = do

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[sys.argv.index("-p") + 1])), Driver).serve_forever()
'''


@pytest.fixture
def ask(tmp_path, capfd):
    """Run the program against a driver that starts and answers as told: its status, what it printed, the commands."""
    page = tmp_path / "page"
    page.mkdir()
    (page / "index.html").write_text("<title>keys</title>")
    (tmp_path / "driver.py").write_text(DRIVER)

    def run(answer=ANSWER, starts=("starts",), expected=EXPECTED, raw=None):
        (tmp_path / "log").write_text("")
        (page / "expected.json").write_text(json.dumps(expected))
        said = raw if raw is not None else [200, json.dumps({"answer": answer})]
        (tmp_path / "plan.json").write_text(json.dumps({"starts": starts, "answer": said}))
        status = ask_safari.main([str(page)], [sys.executable, "-I", str(tmp_path / "driver.py")])
        out, err = capfd.readouterr()
        return status, out + err, (tmp_path / "log").read_text().split()
    return run


def test_the_expected_answer_passes_and_says_which_safari_gave_it(ask):
    status, said, commands = ask()
    assert status == 0, said
    assert "Asking Safari 27.2 on macOS." in said and "All 4 members of the answer are as expected." in said
    assert '"bare": "DataError"' in said            # its member `engine`, printed and not compared
    asked = [c for c in commands if c not in ("start", "GET/status")]
    assert asked == ["POST/session", "POST/session/s1/timeouts", "POST/session/s1/url",
                     "POST/session/s1/execute/async", "DELETE/session/s1"]


@pytest.mark.parametrize("answer, said", [
    ({**ANSWER, "library_waits": False}, "/library_waits: false where true was expected"),
    ({**ANSWER, "library_waits": 1}, "/library_waits: 1 where true was expected"),
    ({**ANSWER, "accepted": False}, "/accepted: false where null was expected"),
    ({**ANSWER, "points": {"one": "04ab"}}, '/points/one: "04ab" where "04aa" was expected'),
    ({**ANSWER, "points": {}}, "/points/one: not in the answer"),
    ({**ANSWER, "points": "04aa"}, '/points: "04aa" where {"one": "04aa"} was expected'),
    ({**ANSWER, "lengths": [1665, 33]}, "/lengths/1: 33 where 32 was expected"),
    ({**ANSWER, "lengths": [1665]}, "/lengths: [1665] where [1665, 32] was expected"),
    ({**ANSWER, "more": 1}, "/more: only in the answer"),
    ({k: v for k, v in ANSWER.items() if k != "accepted"}, "/accepted: not in the answer"),
    ({}, "differs from the expected one in 4 places"),
    ([], ": [] where {"),
    (None, ": null where {"),
])
def test_any_other_answer_is_a_failure_that_names_the_place(ask, answer, said):
    status, printed, commands = ask(answer)
    assert status == 1 and said in printed and "as expected." not in printed
    assert commands[-1] == "DELETE/session/s1" and commands.count("start") == 1


@pytest.mark.parametrize("raw, said", [
    ([200, json.dumps({"threw": "TypeError: window.check is not a function"})], "window.check is not a function"),
    ([500, {"error": "script timeout"}], "500"),
    ([200, None], "window.check() gave no answer (TypeError)"),
    ([200, "undefined"], "window.check() gave no answer (JSONDecodeError)"),
    ([200, "{}"], "window.check() gave no answer (KeyError)"),
])
def test_a_page_that_gives_no_answer_is_a_failure_and_is_not_asked_again(ask, raw, said):
    status, printed, commands = ask(raw=raw)
    assert status == 1 and "Safari started, and the page gave no answer" in printed and said in printed
    assert commands[-1] == "DELETE/session/s1" and commands.count("start") == 1


@pytest.mark.parametrize("how, said", [
    ("dies", "ended with 7"), ("refuses", "Could not start Safari"), ("no session", "no session in the answer")])
def test_a_safari_that_does_not_start_is_tried_once_more_and_then_said(ask, how, said):
    status, printed, commands = ask(starts=[how])
    assert status == 3 and printed.count("Safari did not start: ") == 2 and said in printed
    assert "That is no answer about the web app" in printed and commands.count("start") == 2
    status, printed, commands = ask(starts=[how, "starts"])
    assert status == 0 and printed.count("Safari did not start: ") == 1 and commands.count("start") == 2


def test_a_mac_without_the_driver_says_so(tmp_path, capfd):
    (tmp_path / "expected.json").write_text(json.dumps(EXPECTED))
    assert ask_safari.main([str(tmp_path)], [str(tmp_path / "no-such-driver")]) == 3
    assert capfd.readouterr().err.count("no-such-driver") == 2


@pytest.mark.parametrize("expected", [{}, [], None])
def test_an_expectation_of_nothing_is_no_pass(ask, expected):
    status, printed, commands = ask({}, expected=expected)
    assert status == 1 and "expected.json expects nothing" in printed and commands == []


def test_the_driver_is_gone_when_the_program_ends(ask):
    """Another job step, or the next try, must not meet the last one's driver."""
    before = ask_safari.subprocess.Popen
    started = []

    def popen(*args, **kwargs):
        started.append(before(*args, **kwargs))
        return started[-1]
    ask_safari.subprocess.Popen = popen
    try:
        ask()
        ask(raw=[500, None])
        ask(starts=["refuses"])
    finally:
        ask_safari.subprocess.Popen = before
    assert len(started) == 4 and all(isinstance(d, subprocess.Popen) and d.poll() is not None for d in started)


def test_a_connection_that_is_never_used_does_not_hold_up_the_end():
    """A browser opens one ahead of time; the page's server must not wait for a request on it."""
    taken = threading.Event()

    class Handler(ask_safari._Quiet):
        def setup(self):
            taken.set()
            super().setup()
    server = ask_safari._Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
    with socket.create_connection(server.server_address):
        assert taken.wait(30)
        server.shutdown()
        closing = threading.Thread(target=server.server_close, daemon=True)
        closing.start()
        closing.join(10)
        assert not closing.is_alive()


def test_the_whole_answer_can_be_waited_for_within_the_steps_own_time():
    """A step that is cut off says nothing of what it waited for."""
    workflow = (ROOT / ".github" / "workflows" / "browser-engines.yml").read_text(encoding="utf-8")
    step = workflow.split("- name: Ask Safari", 1)[1]
    minutes = int(re.search(r"timeout-minutes: (\d+)", step).group(1))
    assert ask_safari.START + ask_safari.ANSWER + 60 <= minutes * 60
