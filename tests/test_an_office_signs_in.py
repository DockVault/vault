"""An office signing in in the morning: many people behind one address, which the limit on sign-ins goes by.

The sign-in page's own reading does not take from that limit. Who meets it is told how long to wait and why, and the
page waits and sends the sign-in again by itself; an account's own pause after wrong passwords is never waited out so.

Opening the page comes before that. The page is a file and always opens, and what it asks as it opens is counted apart
from the other requests without a sign-in: enough for a hundred and fifty people in a minute. A question refused after
that is asked again by itself.
"""
import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.requests import Request
from starlette.responses import Response

from app.core.rate_limiter import OPENING_PATHS, RateLimitMiddleware, is_opening, is_page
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
    monkeypatch.setattr("app.core.security.verify_access_token",
                        lambda token: {"sub": token} if token.startswith("person-") else None)
    counts = _Counts()
    counting = RateLimitMiddleware(None, counts, default_limit=100, default_window=60, auth_limit=10, auth_window=60,
                                   poll_limit=600, poll_window=60)

    async def answer(_request):
        return Response("ok")

    def request(method, path, token=None):
        headers = [(b"authorization", f"Bearer {token}".encode())] if token else []
        scope = {"type": "http", "method": method, "path": path, "headers": headers, "client": ("203.0.113.7", 1234),
                 "scheme": "https", "server": ("vault.example", 443), "query_string": b""}
        return run_coroutine(counting.dispatch(Request(scope), answer))
    request.counted = counts.seen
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


def test_an_office_that_a_provider_signs_in_by_itself_leaves_the_sign_ins_people_press_for(ask):
    """A browser that asks its provider by itself makes a start, comes back, and hands in its code: nothing of it is
    counted with the sign-ins of the address (its two routes count themselves, app/services/quiet_sign_in.py)."""
    for _ in range(150):
        assert [ask("POST", "/auth/sso/p-1/quiet").status_code, ask("GET", "/auth/sso/p-1/callback").status_code,
                ask("POST", "/auth/sso/quiet/finish").status_code] == [200, 200, 200]
    assert set(ask.counted) == {("rate_limit:api:poll", "ip:203.0.113.7")}
    assert [ask("POST", "/auth/sso/p-1/start").status_code for _ in range(11)] == [200] * 10 + [429]


# ------------------------------------------------------------------------------------------------ opening the page

ASKED = ("/branding", "/info", "/features", "/auth/policy")     # by the page as it opens, before the sign-in


def test_the_page_asks_for_what_is_counted_so():
    """The questions above are the page's own: each is asked by the scripts the sign-in page loads."""
    scripts = APP_JS.read_text(encoding="utf-8") + (APP_JS.parent / "brand.js").read_text(encoding="utf-8")
    assert OPENING_PATHS == set(ASKED)
    assert all(f"fetch(`${{API_BASE}}{path}`" in scripts or f"fetch('{path}'" in scripts for path in ASKED)


@pytest.mark.parametrize("people", [24, 60, 150])
def test_so_many_people_of_one_address_open_the_page_within_a_minute(ask, people):
    answers = [[ask("GET", path).status_code for path in ("/", *ASKED)] for _ in range(people)]
    assert answers == [[200] * 5] * people
    # What they do next has its budgets whole: a hundred other requests, and ten sign-ins.
    assert [ask("GET", "/invites/a").status_code for _ in range(101)] == [200] * 100 + [429]
    assert [ask("POST", "/auth/login").status_code for _ in range(11)] == [200] * 10 + [429]


def test_there_is_an_end_to_it_and_with_a_sign_in_it_is_counted_for_the_account(ask):
    assert [ask("GET", "/info").status_code for _ in range(601)] == [200] * 600 + [429]
    assert ask("GET", "/").status_code == 200, "the page opens, and asks again by itself"
    assert [ask("GET", "/info", "person-a").status_code for _ in range(101)] == [200] * 100 + [429]
    assert ask("GET", "/notifications", "person-a").status_code == 200, "an account's polled reads were used up"


@pytest.mark.parametrize("path", ["/", "/recording", "/l/a", "/p/a", "/u/a"])
def test_a_page_is_a_file_and_is_counted_as_little_as_the_files_it_names(ask, path):
    for method in ("GET", "HEAD"):
        assert {ask(method, path).status_code for _ in range(700)} == {200}
    assert not ask.counted


@pytest.mark.parametrize("method, path", [
    ("POST", "/"), ("POST", "/p/a"), ("GET", "/l"), ("GET", "/l/"), ("GET", "/l/a/b"), ("GET", "//l/a"),
    ("GET", "/x/a"), ("HEAD", "/info"), ("POST", "/auth/policy"), ("GET", "/invites/a"),
    ("GET", "/receivers/a/page"), ("GET", "")])
def test_nothing_else_is_taken_for_a_page_or_its_questions(method, path):
    assert not is_page(method, path) and not is_opening(method, path)


# ------------------------------------------------------------------------------------------------ the page

ASKING = """
const waits = [], timers = [], asked = [];
const setTimeout = (fn, ms) => { waits.push(ms); timers.push(fn); return timers.length; };
const refused = (after) => ({ status: 429, headers: { get: () => after } });
const busy = (after) => ({ status: 503, headers: { get: () => after } });
let authToken = 'a', _sessionsEnded = 0;
%s
const out = {};
%s
process.stdout.write(JSON.stringify(out));
"""


def _asking(script: str) -> dict:
    js = APP_JS.read_text(encoding="utf-8")
    start = js.index("const OPENING_TRIES = ")
    shipped = js[start:js.index("\n}\n", js.index("function askAgainForSession(", start)) + 3]
    done = subprocess.run([shutil.which("node"), "-"], input=ASKING % (shipped, script), capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_a_question_refused_is_asked_again_after_the_time_the_refusal_names():
    out = _asking("""
    askAgainWhenTold('policy', refused('30'), () => asked.push('policy'));
    askAgainWhenTold('policy', refused('30'), () => asked.push('twice'));
    askAgainWhenTold('info', refused(null), () => asked.push('info'));
    askAgainWhenTold('features', { status: 200 }, () => asked.push('no'));
    askAgainWhenTold('features', busy(null), () => asked.push('no'));       // not the vault's word that it is busy
    timers.splice(0).forEach((fn) => fn());
    out.asked = asked; out.waits = waits;
    out.told = [refused('30'), { status: 404 }].map((resp) => askAgainWhenTold('invite', resp, () => 0));
    """)
    assert out["asked"] == ["policy", "info"] and 30 <= out["told"][0] <= 50 and out["told"][1] == 0
    assert 30000 <= out["waits"][0] <= 50000 and 60000 <= out["waits"][1] <= 80000


def test_it_does_not_ask_for_ever():
    out = _asking("""
    const ask = () => { out.n = (out.n || 0) + 1; askAgainWhenTold('policy', refused('1'), ask); };
    ask();
    while (timers.length) timers.shift()();
    """)
    assert out["n"] == 10


def test_a_busy_vault_is_asked_again_soon_then_ever_later_and_not_for_ever():
    out = _asking("""
    const ask = () => { out.n = (out.n || 0) + 1; askAgainWhenTold('policy', busy('5'), ask); };
    ask();
    while (timers.length) timers.shift()();
    out.waits = waits;
    """)
    assert out["n"] == 10
    for waited, least in zip(out["waits"], [5, 10, 20, 40, 60, 60, 60, 60, 60], strict=True):
        assert least * 1000 <= waited <= 2 * least * 1000


def test_what_a_sign_in_asks_is_asked_again_only_where_the_vault_was_busy():
    out = _asking("""
    const again = (name, got) => askAgainForSession(name, got, () => asked.push(name));
    out.stands = [[200], [401], [403], [404], [429, '5'], [500, '5'], [503, null]].map(([status, after]) =>
        again(`no ${status}`, { status, headers: { get: () => after } }));
    out.stands.push(again('nothing came', null), again('an error', { status: 503, reason: 'maintenance' }));
    out.asks = [again('rights', busy('5')), again('rights', busy('5')),
        again('chats', { status: 503, reason: 'busy' })];
    timers.splice(0).forEach((fn) => fn());
    out.asked = asked;
    """)
    assert out["stands"] == [False] * 9
    assert out["asks"] == [True] * 3 and out["asked"] == ["rights", "chats"], "one question waits once"


def test_what_a_sign_in_asked_is_nobody_elses_question():
    out = _asking("""
    const again = (name) => askAgainForSession(name, busy('5'), () => asked.push(`${name} ${authToken}`));
    again('rights');
    authToken = null; _sessionsEnded += 1;                       // signed out while it waited
    out.signedOut = again('rights');
    timers.splice(0).forEach((fn) => fn());
    authToken = 'a';
    for (let i = 0; i < 9; i += 1) { again('chats'); timers.splice(0).forEach((fn) => fn()); }
    out.enough = again('chats');
    again('rooms');
    authToken = 'b'; _sessionsEnded += 1;                        // the next person, with the first one's still waiting
    out.theirs = [again('rooms'), again('chats')];
    timers.splice(0).forEach((fn) => fn());
    out.asked = asked;
    """)
    assert out["signedOut"] is False and out["enough"] is False and out["theirs"] == [True, True]
    assert out["asked"] == ["chats a"] * 9 + ["rooms b", "chats b"]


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
    busy = re.search(r"^function saysBusy\(got\) \{\n.*?^\}\n", js, re.M | re.S).group(0)
    start = js.index("const SIGN_IN_TRIES = ")
    shipped = "\n".join((most, after, busy, js[start:js.index("\n}\n", start) + 3]))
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


def test_a_vault_with_no_room_for_the_check_is_asked_again_soon():
    """The answer the vault gives before it looks at the password (hash_slots.Busy). A 503 without that reason, a
    proxy's or one that came after the password was judged, stands."""
    out = _run("""
    answers = [[503, '5', { reason: 'busy' }], [503, '5', { reason: 'busy' }], [200]];
    out.status = (await _whenSignInsAreTaken(send, wanted, (s, busy) => said.push([s, busy]))).status;
    out.sent = sent; out.waits = waits.slice(); out.said = said;
    const cases = { proxy: [503, '5', {}], no_wait: [503, null, { reason: 'busy' }], fault: [500, '5', { reason: 'busy' }] };
    for (const [name, a] of Object.entries(cases)) {
        sent = 0; answers = [a, [200]];
        out[name] = [(await _whenSignInsAreTaken(send, wanted, () => {})).status, sent];
    }
    sent = 0; answers = Array.from({ length: 9 }, () => [503, '5', { reason: 'busy' }]);
    out.enough = [(await _whenSignInsAreTaken(send, wanted, () => {})).status, sent];
    """)
    assert out["status"] == 200 and out["sent"] == 3 and len(out["waits"]) == 2
    assert all(5000 <= wait <= 10000 for wait in out["waits"]), out["waits"]
    assert [busy for _, busy in out["said"]] == [True, True] and all(5 <= s <= 10 for s, _ in out["said"])
    assert out["proxy"] == [503, 1] and out["no_wait"] == [503, 1] and out["fault"] == [500, 1]
    assert out["enough"] == [503, 4]


def test_the_vault_gives_that_answer_before_it_looks_at_the_password():
    """The turn of the check is a dependency of the route, so it is waited for before the route begins; and the answer
    carries what the page goes by."""
    from app.api import api_server as api
    from app.core import hash_slots
    route = next(r for r in api.app.routes if getattr(r, "path", "") == "/auth/login")
    assert hash_slots.take_for_request in [d.call for d in route.dependant.dependencies]
    request = SimpleNamespace(method="POST", url=SimpleNamespace(path="/auth/login"), scope={"route": route}, headers={})
    answer = run_coroutine(api._no_turn_handler(request, hash_slots.Busy()))
    assert answer.status_code == 503 and answer.headers["Retry-After"] == "5"
    assert json.loads(answer.body)["reason"] == "busy"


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
    assert "const mine = ++_passwordTries;" in form and "const still = mine === _passwordTries;" in form
    assert "if (mine === _passwordTries) _passwordSending = false;" in form
