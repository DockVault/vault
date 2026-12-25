"""The link page hands a public file to the browser to download itself, offline.

A Download click redeems the link for a single-use grant and then navigates to the download address
with the grant in its query: an ordinary request the browser saves as the server's Content-Disposition
says, never a fetch into the page and a blob (which held the whole file in the page's memory and which
in-app browsers often cannot save). What that rests on, pinned here:

- the route takes the grant from the query as well as from the X-Download-Grant header, and serves
  both the same way; a refusal of the query form sends the browser back to the link's page, which says
  why in its own words, and the header form keeps its JSON body;
- a prefetch, prerender or preview is refused before the grant is looked at;
- an address that holds a secret is served with a referrer policy that sends the origin alone, so the
  page's own requests (its redeem, the download) never repeat its token in a Referer;
- the page's script downloads by navigation, holds no grant between clicks, and never builds a blob.

tests/test_ui_public_link_native_download.py checks it in a browser against a running deployment.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
PAGE_JS = (ROOT / "static" / "js" / "public-link.js").read_text(encoding="utf-8")


# ---- the route: two ways to present the grant ----------------------------------------------------

@pytest.fixture
def served(monkeypatch):
    calls = []
    outcome = {"refuse": None}

    async def fake_serve(token, file_id, request, db, presented_grant):
        calls.append(presented_grant)
        if outcome["refuse"] is not None:
            raise outcome["refuse"]
        return "the file"

    monkeypatch.setattr(S, "_serve_public_link_download", fake_serve)

    def call(header=None, query=None, refuse=None):
        outcome["refuse"] = refuse
        calls.clear()
        result = run_coroutine(S.download_public_link("tok", "fid", None, None,
                                                      x_download_grant=header, grant=query))
        return result, list(calls)

    return call


def test_the_query_grant_and_the_header_grant_are_served_alike(served):
    assert served(query="g-query") == ("the file", ["g-query"])
    assert served(header="g-header") == ("the file", ["g-header"])
    assert served(header="g-header", query="g-query") == ("the file", ["g-header"])  # the header wins


def test_no_grant_at_all_is_served_as_the_header_form(served):
    with pytest.raises(HTTPException) as refused:
        served(refuse=HTTPException(status_code=404, detail="This file is not available."))
    assert refused.value.status_code == 404


@pytest.mark.parametrize("status, code", [(404, 404), (429, 429), (503, 503), (400, 404), (500, 404)])
def test_a_refused_query_download_goes_back_to_the_links_page_which_says_why(served, status, code):
    """The browser is on its way to a document, and the vault's only documents are its listed pages: no page is
    made here. The wait a limit names is not repeated: on a redirect it would hold the redirect itself back."""
    answer, calls = served(query="g", refuse=HTTPException(status_code=status, detail="x",
                                                           headers={"Retry-After": "17"}))
    assert calls == ["g"]
    assert answer.status_code == 303
    assert answer.headers["Location"] == f"/p/tok?refused={code}"
    assert answer.body == b"" and "content-type" not in answer.headers and "retry-after" not in answer.headers
    assert answer.headers["Cache-Control"] == "no-store"
    assert answer.headers["X-Robots-Tag"] == "noindex, nofollow"


def test_a_refused_prefetch_is_not_sent_anywhere(monkeypatch):
    """A browser may keep the answer to a request it made ahead of the person and use it for the person's own."""
    async def refuse(token, file_id, request, db, presented_grant):
        raise HTTPException(status_code=404, detail="This file is not available.")
    monkeypatch.setattr(S, "_serve_public_link_download", refuse)
    with pytest.raises(HTTPException) as refused:
        run_coroutine(S.download_public_link("tok", "fid", _Request(sec_purpose="prefetch"), None,
                                             x_download_grant=None, grant="g"))
    assert refused.value.status_code == 404


@pytest.mark.parametrize("token, path", [
    ("//evil.example", "/p/%2F%2Fevil.example?refused=404"),
    ("a?b#c&refused=503", "/p/a%3Fb%23c%26refused%3D503?refused=404"),
    ("x\r\nSet-Cookie: a=b", "/p/x%0D%0ASet-Cookie%3A%20a%3Db?refused=404")])
def test_the_way_back_is_this_vaults_link_page_whatever_the_token_holds(token, path):
    answer = S._public_download_refused(token, HTTPException(status_code=404, detail="x"))
    assert answer.headers["Location"] == path and "set-cookie" not in answer.headers


# The page's own script run in a page made of stand-ins: what it shows when it is opened as the way back.
_PAGE_HARNESS = r"""
const fs = require('fs'); const vm = require('vm');
const [file, search, status] = process.argv.slice(2);
const made = {};
const element = () => { const held = new Set(['hidden']); return { textContent: '', value: '', disabled: false,
    classList: { add: (c) => held.add(c), remove: (c) => held.delete(c), contains: (c) => held.has(c) },
    addEventListener(type, fn) { this['on' + type] = fn; }, appendChild() {}, setAttribute() {}, focus() {} }; };
const asked = []; const replaced = [];
const document = { readyState: 'complete', getElementById: (id) => (made[id] = made[id] || element()),
    createElement: element, querySelector: () => null, addEventListener() {}, body: element() };
const window = { location: { pathname: '/p/tok', search },
    history: { replaceState: (state, title, url) => replaced.push(url) } };
const fetch = async (url, init) => { asked.push([url, init.body]);
    return { status: Number(status), json: async () => ({ kind: 'file', name: 'a.txt', size: 1, file_id: 'f' }) }; };
new vm.Script(fs.readFileSync(file, 'utf8')).runInNewContext({ document, window, fetch, URLSearchParams, setTimeout });
setTimeout(() => process.stdout.write(JSON.stringify({ asked, replaced,
    refused: made.refused && !made.refused.classList.contains('hidden') ? made.refused.textContent : null,
    content: !made.content.classList.contains('hidden'),
    notice: made.notice && !made.notice.classList.contains('hidden') ? made.notice.textContent : null })), 20);
"""


def _open_page(search, status=200):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-", str(ROOT / "static" / "js" / "public-link.js"), search, str(status)],
                          input=_PAGE_HARNESS, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("code, said", [
    ("404", "This file could not be downloaded. If the link is still open below, you can try again."),
    ("429", "Too many requests. Wait a minute, then try again."),
    ("503", "The server is busy. Wait a few seconds, then try again.")])
def test_the_page_says_why_a_download_was_refused_and_still_opens_the_link(code, said):
    shown = _open_page("?refused=" + code)
    assert shown["refused"] == said and shown["content"] is True and shown["notice"] is None
    assert shown["asked"] == [["/public-links/tok/redeem", '{"peek":true}']]      # it spends nothing
    assert shown["replaced"] == ["/p/tok"], "a reload must not say it again"


def test_the_page_says_why_beside_the_notice_when_the_link_is_used_up():
    shown = _open_page("?refused=404", status=404)
    assert shown["refused"].startswith("This file could not be downloaded.")
    assert shown["content"] is False and shown["notice"].startswith("This link is not available.")


@pytest.mark.parametrize("search", ["", "?refused=", "?refused=500", "?refused=constructor",
                                    "?refused=%3Cb%3Ehello%3C%2Fb%3E"])
def test_any_other_address_of_the_page_says_nothing_of_a_refusal(search):
    shown = _open_page(search)
    assert shown["refused"] is None and shown["content"] is True and shown["replaced"] == []


def test_the_page_has_the_place_the_refusal_is_shown_in():
    html = (ROOT / "static" / "public-link.html").read_text(encoding="utf-8")
    assert html.count('<div id="refused" class="msg error hidden" role="alert"></div>') == 1
    assert html.index('id="refused"') < html.index('id="loading"')


def test_a_refused_header_download_keeps_its_json_body(served):
    with pytest.raises(HTTPException) as refused:
        served(header="g", refuse=HTTPException(status_code=404, detail="This file is not available."))
    assert refused.value.detail == "This file is not available."


# ---- a request made ahead of the person spends nothing -------------------------------------------

class _Headers(dict):
    def get(self, name, default=None):
        return super().get(name.lower(), default)


class _Request:
    def __init__(self, **headers):
        self.headers = _Headers({k.lower().replace("_", "-"): v for k, v in headers.items()})


@pytest.mark.parametrize("headers", [
    {"Sec-Purpose": "prefetch"}, {"Sec-Purpose": "prefetch;prerender"}, {"Purpose": "prefetch"},
    {"X-Purpose": "preview"}, {"X-Moz": "prefetch"}, {"Sec-Purpose": "Prefetch"},
])
def test_a_prefetch_or_preview_is_recognised(headers):
    assert S._publiclink_is_speculative(_Request(**headers)) is True


@pytest.mark.parametrize("headers", [{}, {"Sec-Fetch-Dest": "document"}, {"Sec-Purpose": ""}])
def test_the_persons_own_request_is_not(headers):
    assert S._publiclink_is_speculative(_Request(**headers)) is False


def test_a_speculative_request_is_refused_before_the_grant_is_looked_at(monkeypatch):
    seen = []
    monkeypatch.setattr(S, "_publiclink_consume_grant", lambda *a, **k: seen.append(a) or True)
    monkeypatch.setattr(S, "get_client_ip", lambda request: "192.0.2.10")

    async def go():
        await S._serve_public_link_download("tok", "fid", _Request(sec_purpose="prefetch"), None, "g")

    with pytest.raises(HTTPException) as refused:
        run_coroutine(go())
    assert refused.value.status_code == 404 and seen == []


def test_the_speculative_check_comes_before_the_rate_limit_and_the_database():
    import inspect

    src = inspect.getsource(S._serve_public_link_download)
    code = "\n".join(line for line in src.splitlines() if not line.strip().startswith("#"))
    check = code.index("if _publiclink_is_speculative(request):")
    assert code.count("if _publiclink_is_speculative(request):") == 1
    assert check < code.index("_rl.check_rate_limit(") < code.index("_publiclink_consume_grant(")


# ---- the referrer policy of an address that holds a secret ---------------------------------------

@pytest.mark.parametrize("path, query", [
    ("/p/aToken", ""), ("/l/aToken", ""), ("/u/aToken", ""),
    ("/public-links/aToken/redeem", ""), ("/public-links/aToken/download/fid", "grant=g"),
    ("/note-links/aToken/redeem", ""), ("/receivers/aToken/upload-session", ""),
    ("/invites/aToken", ""), ("/reset/aToken", ""), ("/", "invite=aToken"), ("/", "reset=aToken"),
    ("/", "room_invitation=aToken"),
])
def test_an_address_that_holds_a_secret_sends_the_origin_alone(path, query):
    assert S._referrer_policy(path, query) == "strict-origin"


@pytest.mark.parametrize("path, query", [
    ("/", ""), ("/vaults", "page=2"), ("/public-links", ""), ("/public-links/1234/revoke", ""),
    ("/static/js/public-link.js", "v=1"), ("/note-links", ""),
])
def test_any_other_address_keeps_the_default(path, query):
    assert S._referrer_policy(path, query) == "strict-origin-when-cross-origin"


def _policy_through_the_middleware(path, query=b""):
    from starlette.requests import Request
    from starlette.responses import HTMLResponse

    mw = S.SecurityHeadersMiddleware(app=None)
    request = Request({"type": "http", "method": "GET", "path": path, "raw_path": path.encode(),
                       "query_string": query, "headers": [(b"host", b"vault.example")],
                       "client": ("198.51.100.20", 5000), "server": ("vault.example", 80), "scheme": "http",
                       "root_path": ""})

    async def call_next(_request):
        return HTMLResponse("<!doctype html><title>x</title>")

    return run_coroutine(mw.dispatch(request, call_next)).headers["Referrer-Policy"]


def test_the_middleware_sets_the_policy_from_the_address():
    assert _policy_through_the_middleware("/p/aToken") == "strict-origin"
    assert _policy_through_the_middleware("/public-links/aToken/download/fid", b"grant=g") == "strict-origin"
    assert _policy_through_the_middleware("/", b"invite=aToken") == "strict-origin"
    assert _policy_through_the_middleware("/") == "strict-origin-when-cross-origin"


# ---- the page's script ----------------------------------------------------------------------------

def _code(js):
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", js, flags=re.S)


def test_the_page_downloads_by_navigation_and_never_into_its_own_memory():
    code = _code(PAGE_JS)
    for gone in ("createObjectURL", ".blob(", "X-Download-Grant", "arrayBuffer", "pendingGrant",
                 "a.download", "window.open("):
        assert gone not in code, gone
    # One download address, with the grant in its query, opened by a link the click makes and removes.
    assert code.count('"?grant=" + encodeURIComponent(grant)') == 1
    start = code[code.index("function startDownload("):code.index("function refusedText(")]
    assert "a.href = downloadAddress(fileId, grant);" in start
    assert start.index("document.body.appendChild(a);") < start.index("a.click();") < start.index("a.remove();")
    # The only fetches are the redeems; the download is the grant's single request.
    assert code.count("fetch(") == 1 and 'fetch("/public-links/" + encodeURIComponent(token) + "/redeem"' in code


def test_a_download_click_redeems_for_real_then_starts_the_download():
    code = _code(PAGE_JS)
    body = code[code.index("function download(fileId, btn) {"):code.index("function fileRow(")]
    assert body.count("redeemWhenFree(false, ") == 1 and "redeem(" not in body and "WhenFree(true" not in body
    assert body.count("startDownload(fileId, data.grant);") == 1
    assert body.index("redeemWhenFree(false, ") < body.index("startDownload(fileId, data.grant);")
    # The listing and the unlock only ever peek.
    rest = code.replace(body, "")
    assert "WhenFree(false" not in rest and rest.count("redeemWhenFree(true, stillComing)") == 2
    # One function asks, with what it was given, again too while the vault is busy.
    for once in ("return redeem(peek)", "return redeemWhenFree(peek, waiting, asked + 1);"):
        assert rest.count(once) == 1, once
