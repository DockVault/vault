"""The suite's client opens a new connection after a pause (conftest.FreshAfterIdle): the server closes one that is idle
for five seconds, and a request sent on it as it closes fails with RemoteDisconnected. Against a server of the test's
own; and several host commands run by one process are answered one by one (conftest.host_commands)."""
import json
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import conftest

pytestmark = pytest.mark.unit


@pytest.fixture
def server():
    """Its address, and the client's port of every request it answered: one port, one connection."""
    ports = []

    class Answers(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            ports.append(self.client_address[1])
            if self.path == "/slow":
                time.sleep(0.6)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Answers)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", ports
    httpd.shutdown()
    httpd.server_close()


def test_a_connection_is_kept_between_requests_and_a_new_one_opened_after_a_pause(server, monkeypatch):
    base, ports = server
    client = conftest.ApiClient(base)
    monkeypatch.setattr(conftest.FreshAfterIdle, "IDLE_SECONDS", 0.3)
    client.get("/one")
    client.get("/two")
    assert ports[0] == ports[1], "requests that follow each other share a connection"
    time.sleep(0.5)
    client.get("/three")
    client.session.get(base + "/four")          # as a test that uses the session itself
    assert ports[2] != ports[1] and ports[3] == ports[2], ports


def test_the_pause_it_allows_is_shorter_than_the_servers():
    import uvicorn
    from app.api import api_server
    given = api_server.uvicorn_options(host="127.0.0.1", port=8000)
    closes_after = uvicorn.Config("app", **{k: v for k, v in given.items() if k == "timeout_keep_alive"}).timeout_keep_alive
    assert conftest.FreshAfterIdle.IDLE_SECONDS <= closes_after - 1


def test_a_request_longer_than_the_pause_is_not_cut_by_another_threads(server, monkeypatch):
    base, ports = server
    client = conftest.ApiClient(base)
    monkeypatch.setattr(conftest.FreshAfterIdle, "IDLE_SECONDS", 0.2)
    answers = []
    slow = threading.Thread(target=lambda: answers.append(client.get("/slow").text))
    slow.start()
    time.sleep(0.4)
    assert client.get("/quick").text == "ok"
    slow.join(10)
    assert answers == ["ok"]


def test_several_host_commands_run_in_one_process_and_each_is_answered(monkeypatch):
    ran = []

    def run(argv, input=None, **_kw):
        ran.append(argv)
        lines = ["a start-up note"] + [json.dumps({"ok": True, "did": args}) for args in json.loads(input)]
        return subprocess.CompletedProcess(argv, 0, "\n".join(lines) + "\n", "")
    monkeypatch.setattr(conftest.subprocess, "run", run)
    assert conftest.host_commands([["invite", "--ttl-hours", 24], ["list"]]) == [
        {"ok": True, "did": ["invite", "--ttl-hours", "24"]}, {"ok": True, "did": ["list"]}]
    assert len(ran) == 1


def test_a_host_process_that_stopped_part_way_is_a_failure_that_says_so(monkeypatch):
    monkeypatch.setattr(conftest.subprocess, "run", lambda argv, **_kw: subprocess.CompletedProcess(
        argv, 1, json.dumps({"ok": True}) + "\n", "out of memory"))
    with pytest.raises(AssertionError, match="1 answers to 2 host commands.*out of memory"):
        conftest.host_commands([["list"], ["list"]])
