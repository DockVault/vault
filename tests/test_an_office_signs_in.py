"""An office signing in in the morning: many people behind one address, which the limit on sign-ins goes by.

The sign-in page's own reading does not take from that limit. Who meets it is told how long to wait and why, and the
page waits and sends the sign-in again by itself; an account's own pause after wrong passwords is never waited out so.
"""
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from starlette.requests import Request
from starlette.responses import Response

from app.core.rate_limiter import RateLimitMiddleware
from _async_run import run_coroutine

pytestmark = pytest.mark.unit

APP_JS = Path(__file__).resolve().parents[1] / "static" / "js" / "app.js"


class _Counts:
    """The limiter's answers from a count in this process: each bucket and caller has its own."""

    def __init__(self):
        self.seen = {}

    def check_rate_limit(self, identifier, limit, window, prefix="", **_):
        key = (prefix, identifier)
        self.seen[key] = self.seen.get(key, 0) + 1
        return self.seen[key] <= limit, max(0, limit - self.seen[key]), int(time.time()) + 23

    def get_rate_limit_headers(self, *_):
        return {}


@pytest.fixture
def ask(monkeypatch):
    monkeypatch.setattr("app.core.net_utils.client_ip", lambda _request: "203.0.113.7")
    counting = RateLimitMiddleware(None, _Counts(), default_limit=100, default_window=60, auth_limit=10, auth_window=60)

    async def answer(_request):
        return Response("ok")

    def request(method, path):
        scope = {"type": "http", "method": method, "path": path, "headers": [], "client": ("203.0.113.7", 1234),
                 "scheme": "https", "server": ("vault.example", 443), "query_string": b""}
        return run_coroutine(counting.dispatch(Request(scope), answer))
    return request


def test_ten_people_of_one_address_open_the_page_and_sign_in_within_a_minute(ask):
    answers = [(ask("GET", "/auth/policy").status_code, ask("POST", "/auth/login").status_code) for _ in range(10)]
    assert answers == [(200, 200)] * 10


def test_who_is_over_the_limit_is_told_why_and_how_long(ask):
    refused = [ask("POST", "/auth/login") for _ in range(11)][-1]
    said = json.loads(refused.body)
    seconds = said["retry_after"]
    assert refused.status_code == 429 and refused.headers["Retry-After"] == str(seconds) and 20 <= seconds <= 23
    assert said["detail"] == f"Many sign-ins are coming from your network at the moment. Try again in {seconds} seconds."


# ------------------------------------------------------------------------------------------------ the page

HARNESS = """
const waits = [], said = [];
let sent = 0, answers = [], wanted = () => true;
const setTimeout = (fn, ms) => { waits.push(ms); return globalThis.setTimeout(fn, 0); };
const answer = ([status, after, body]) => ({ status,
    headers: { get: (h) => (h === 'Retry-After' ? after ?? null : null) }, clone() { return this; }, json: async () => body ?? {} });
const send = async () => { sent += 1; return answer(answers.shift() || [200]); };
%s
(async () => { const out = {};
%s
process.stdout.write(JSON.stringify(out)); })();
"""


def _run(script: str) -> dict:
    js = APP_JS.read_text(encoding="utf-8")
    most = re.search(r"^const SIGN_OUT_RETRY_MOST_MS = \d+;$", js, re.M).group(0)
    after = re.search(r"^function _retryAfterMs\(value\) \{\n.*?^\}\n", js, re.M | re.S).group(0)
    start = js.index("const SIGN_IN_TRIES = ")
    shipped = "\n".join((most, after, js[start:js.index("\n}\n", start) + 3]))
    node = shutil.which("node")
    assert node, "Node is required: the shipped code must not be skipped"
    done = subprocess.run([node, "-"], input=HARNESS % (shipped, script), capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_the_page_waits_as_long_as_it_is_asked_to_and_signs_in_by_itself():
    out = _run("""
    answers = [[429, '23', { retry_after: 23 }], [429, '40', { retry_after: 40 }], [200]];
    out.status = (await _whenSignInsAreTaken(send, wanted, (s) => said.push(s))).status;
    out.sent = sent; out.waits = waits; out.said = said;
    """)
    assert out["status"] == 200 and out["sent"] == 3
    assert 23000 <= out["waits"][0] <= 43000 and 40000 <= out["waits"][1] <= 60000
    assert [s * 1000 >= w for s, w in zip(out["said"], out["waits"])] == [True, True]


def test_it_never_sends_again_what_may_have_counted_as_a_wrong_password():
    out = _run("""
    const cases = { pause: [429, '30', { detail: 'Too many failed attempts.' }], wrong: [401], busy: [503, '5'],
                    long: [429, '600', { retry_after: 600 }], bare: [429, null, { retry_after: 5 }] };
    for (const [name, a] of Object.entries(cases)) {
        sent = 0; answers = [a, [200]];
        out[name] = [(await _whenSignInsAreTaken(send, wanted, () => {})).status, sent];
    }
    sent = 0; answers = Array.from({ length: 9 }, () => [429, '1', { retry_after: 1 }]);
    out.enough = [(await _whenSignInsAreTaken(send, wanted, () => {})).status, sent];
    """)
    assert out == {"pause": [429, 1], "wrong": [401, 1], "busy": [503, 1], "long": [429, 1], "bare": [429, 1],
                   "enough": [429, 4]}


def test_a_form_sent_again_ends_the_wait_of_the_one_before():
    out = _run("""
    answers = [[429, '5', { retry_after: 5 }], [200]]; let still = true; wanted = () => still;
    out.answer = await _whenSignInsAreTaken(send, wanted, () => { still = false; }); out.sent = sent;
    """)
    assert out == {"answer": None, "sent": 1}


def test_the_sign_in_form_uses_it():
    js = APP_JS.read_text(encoding="utf-8")
    form = js[js.index("document.getElementById('login-form').addEventListener('submit'"):]
    form = form[:form.index("\n});\n")]
    assert re.search(r"await _whenSignInsAreTaken\(\(\) => _signInFetch\(`\$\{API_BASE\}/auth/login`", form)
    assert "const mine = ++_passwordTries;" in form and "() => mine === _passwordTries" in form
    assert "if (mine === _passwordTries) _passwordSending = false;" in form
