"""A file link downloaded with one command of curl or wget: POST /p/TOKEN (app/core/link_terminal.py).

The route itself runs on a real database, with a stand-in for Redis and for the stored file. What it must hold:

  * a browser, and a request made ahead of the person, is refused before the database is asked, whatever the link;
  * the checks, the limit of wrong passwords and the use are the page's own, through the page's own functions;
  * what was asked for is settled before a use is spent, and a download refused before it began gives its use back;
  * every refusal is one line of plain text, and no name somebody else chose reaches the reader's disk.

tests/test_api_link_terminal.py does the same with the real programs against a running vault.
"""
import inspect
import re
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy.exc import OperationalError, TimeoutError as PoolTimeout

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _link_terminal import Redis, Request, Untouched, basic, line, sent  # noqa: E402
from test_account_entitlements import _make, _settings, links, SWITCHES  # noqa: E402,F401
from test_account_limits_enforcement import people  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import link_terminal, models as m  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = pytest.mark.unit

RIGHT = "the-right-1"
BYTES = b"the bytes of the file"


class _Id(str):
    """A folder's id as folder_ancestry gives it, which SQLite can compare too: it asks an id for its hex."""

    @property
    def hex(self):
        return uuid.UUID(self).hex


# --------------------------------------------------------------------------- before anything is read

@pytest.mark.parametrize("headers", [
    {"origin": "https://evil.example"}, {"origin": "null"}, {"sec-fetch-site": "cross-site"},
    {"sec-fetch-site": "same-origin"}, {"sec-fetch-site": "none"}, {"sec-purpose": "prefetch"},
    {"x-purpose": "preview"}])
@pytest.mark.parametrize("token", ["a-token", "x" * 500])
def test_a_browser_is_refused_before_anything_is_read(headers, token):
    request = Request(b"get", {**headers, **basic("a-guess")})
    answer = run_coroutine(api.download_from_a_terminal(token, request, Untouched()))
    assert answer.status_code == 403 and line(answer) == "Open the link in the browser instead."
    assert "www-authenticate" not in answer.headers and not request.read


@pytest.mark.parametrize("body", [b"", b"GET", b"get x", b"get" + b" " * 80, b"\xff\xfe", b"a" * 65,
                                  b"1234", [b"g", b"et", b" the", b" file"]])
def test_a_body_that_asks_for_nothing_is_answered_with_the_command(body):
    answer = run_coroutine(api.download_from_a_terminal("a-token", Request(body), Untouched()))
    assert answer.status_code == 400 and line(answer) == "Send the word get: -d get"


def test_a_sender_that_leaves_before_the_word_is_no_error():
    from starlette.requests import ClientDisconnect
    answer = run_coroutine(api.download_from_a_terminal("a-token", Request([b"g", ClientDisconnect()]), Untouched()))
    assert answer.status_code == 400


def test_a_body_that_asks_for_a_file():
    assert link_terminal.asked_for(b"get") is None and link_terminal.asked_for(b"get\r\n") is None
    one = uuid.uuid4()
    assert link_terminal.asked_for(str(one).encode()) == one


@pytest.mark.parametrize("headers, given", [
    ({}, ""), (basic("s3cret"), "s3cret"), (basic("a:b:"), "a:b:"), (basic("κωδικός"), "κωδικός"),
    (basic(""), ""),
    (basic("s3cret", user="admin"), ""), (basic("s3cret", user="LINK"), ""), (basic("s3cret", user=""), ""),
    ({"authorization": "Bearer abc"}, ""), ({"authorization": "Basic"}, ""), ({"authorization": "Basic %%%"}, ""),
    ({"authorization": basic("s3cret")["authorization"].replace("Basic", "bAsIc")}, "s3cret")])
def test_the_password_is_the_one_of_the_user_link(headers, given):
    assert link_terminal.password_given(Request(headers=headers).headers) == given


# --------------------------------------------------------------------------- a link, end to end

@pytest.fixture
def terminal(links, monkeypatch):  # noqa: F811
    """``terminal(token, body, headers)``: the route's answer. The stored file is a stand-in, and the check of a
    password is a comparison."""
    R._cb_record_success()
    redis = Redis()
    monkeypatch.setattr(R.rate_limiter, "redis", redis, raising=False)
    monkeypatch.setattr(api, "get_client_ip", lambda request: getattr(request, "address", "192.0.2.10"))

    async def hash_or_check(fn, secret, hashed=None):
        return "a-hash" if hashed is None else secret == RIGHT
    monkeypatch.setattr(api, "_hash_off_the_loop", hash_or_check)
    ancestry = api.folder_ancestry
    monkeypatch.setattr(api, "folder_ancestry", lambda *a: [_Id(one) for one in ancestry(*a)])

    class Stored:
        name, mime_type, total_length = ".curlrc", "text/html", len(BYTES)

        def going_out(self):
            yield BYTES

        def close(self):
            pass
    monkeypatch.setattr(api.VaultService, "_open_stored_file", lambda self, *a, **k: Stored())
    rows = []

    class Audit:
        def __init__(self, db):
            pass

        def log_action(self, **row):
            rows.append(row)
    monkeypatch.setattr(api, "AuditLogger", Audit)

    def call(token, body=b"get", headers=None, **kw):
        with links.w.factory() as db:
            answer = run_coroutine(api.download_from_a_terminal(token, Request(body, headers, **kw), db))
            answer.bytes = sent(answer) if answer.status_code == 200 else None
            return answer

    def page(token, secret=None, peek=True):
        with links.w.factory() as db:
            try:
                return run_coroutine(api.redeem_public_link(token, api.PublicLinkRedeem(secret=secret, peek=peek),
                                                            Request(), db))
            except api.HTTPException as refused:
                return refused.status_code
    call.page, call.redis, call.audit, call.links = page, redis, rows, links
    call.uses = lambda: _uses(links)
    return call


def _uses(L):
    with L.w.factory() as db:
        (link,) = db.query(m.PublicLink).all()
        return link.use_count, link.download_count


def _folder_link(L, **extra):
    """A link of a folder that holds ``inside``, with a file elsewhere, one in a folder below, and one of its own
    password: (token, inside, [the others])."""
    with L.w.factory() as db:
        folder = m.Folder(vault_id=L.vault, name="Reports", created_by=L.owen)
        db.add(folder)
        db.flush()
        below = m.Folder(vault_id=L.vault, name="Below", parent_folder_id=folder.id, created_by=L.owen)
        db.add(below)
        db.flush()
        model = db.get(m.File, L.file)
        made = {}
        for name, where, password in (("inside", folder.id, None), ("below", below.id, None), ("over", folder.id, None),
                                      ("locked", folder.id, "a-hash"), ("elsewhere", None, None)):
            columns = {c.name: getattr(model, c.key, None) for c in m.File.__table__.columns if c.name != "id"}
            row = {**columns, "folder_id": where, "password_hash": password}
            made[name] = uuid.uuid4()
            row.pop("name", None)
            row.pop("original_name", None)
            if name == "over":                              # its own end has come, and no sweep has removed it yet
                row["expires_at"] = datetime.utcnow() - timedelta(minutes=1)
            db.execute(m.File.__table__.insert().values(id=made[name], **row))
        folder_id = folder.id
        db.commit()
    from test_account_entitlements import _as, _request
    token = _as(L.w, L.owen, api.create_public_link, request=_request(), payload=api.PublicLinkCreate(
        vault_id=L.vault, target_type="folder", target_folder_id=folder_id, tag_id=L.note_tag, ttl_hours=24,
        **extra))["token"]
    return token, made["inside"], [made["below"], made["over"], made["locked"], made["elsewhere"], uuid.uuid4()]


def test_get_downloads_the_links_file_and_spends_one_use(terminal):
    L = terminal.links
    token = _make(L, "file", max_uses=1)["token"]
    answer = terminal(token)
    assert answer.status_code == 200 and answer.bytes == BYTES
    named = answer.headers["content-disposition"]
    assert named == "attachment; filename=\"download\"; filename*=UTF-8''download", "never the name in the vault"
    assert answer.headers["content-length"] == str(len(BYTES)) and answer.headers["cache-control"] == "no-store"
    assert terminal.uses() == (1, 1) and terminal.redis.values == {}, "the grant was used up, and never left"
    again = terminal(token)
    assert again.status_code == 404 and line(again) == "This link is not available."
    said = [(r["action"], r["status"], r["details"].get("via")) for r in terminal.audit
            if r["action"] != "public_link_create"]
    assert said == [("public_link_redeem", "success", "terminal"), ("public_link_download", "authorized", "terminal"),
                    ("public_link_download_completed", "success", "terminal"),
                    ("public_link_redeem", "failure", "terminal")]


def test_the_links_file_may_be_named_and_no_other(terminal):
    L = terminal.links
    token = _make(L, "file", max_uses=5)["token"]
    refused = terminal(token, str(uuid.uuid4()).encode())
    assert refused.status_code == 404 and line(refused) == "This file is not available." and terminal.uses() == (0, 0)
    assert terminal(token, str(L.file).encode()).bytes == BYTES and terminal.uses() == (1, 1)


def test_a_folders_file_is_chosen_before_a_use_is_spent(terminal):
    token, inside, others = _folder_link(terminal.links, max_uses=2)
    hint = terminal(token)
    assert hint.status_code == 400
    assert line(hint) == "This link is a folder. Open it in a browser: each file has its own command there."
    for other in others:
        answer = terminal(token, str(other).encode())
        assert answer.status_code == 404 and line(answer) == "This file is not available."
    assert terminal.uses() == (0, 0) and terminal.redis.values == {}
    assert not [r for r in terminal.audit if r["action"] == "public_link_use_refunded"], "none was spent and given back"
    assert terminal(token, str(inside).encode()).bytes == BYTES and terminal.uses() == (1, 1)


def test_a_password_is_asked_for_and_checked_as_on_the_page(terminal):
    token = _make(terminal.links, "file", secret_kind="password", password=RIGHT)["token"]
    asks = 'Basic realm="Link password", charset="UTF-8"'
    for headers in (None, basic(""), basic(RIGHT, user="somebody"), {"authorization": "Bearer x"}):
        answer = terminal(token, headers=headers)
        assert answer.status_code == 401 and answer.headers["www-authenticate"] == asks
        assert line(answer) == "This link needs a password. Add: -u link (wget: --user=link --ask-password)"
    odd = terminal(token, headers=basic("κωδικός".encode("cp1253")))
    assert odd.status_code == 400
    assert line(odd) == "The password could not be read. Use the page: open the link in a browser."
    assert terminal.redis.wrong == 0, "none of these is a guess"
    wrong = terminal(token, headers=basic("a-guess"))
    assert wrong.status_code == 401 and line(wrong) == "Wrong password." and terminal.redis.wrong == 1
    assert wrong.headers["www-authenticate"] == asks
    assert terminal(token, headers=basic(RIGHT)).bytes == BYTES


def test_a_pin_is_a_password(terminal):
    token = _make(terminal.links, "file", secret_kind="pin", pin="4321")["token"]
    assert line(terminal(token)).startswith("This link needs a password.")
    assert line(terminal(token, headers=basic("4321"))) == "Wrong password."      # the stand-in knows RIGHT alone


def test_wrong_ones_on_the_page_and_in_a_terminal_lock_the_link_for_both(terminal):
    token = _make(terminal.links, "file", secret_kind="password", password=RIGHT)["token"]
    assert [terminal.page(token, "a-guess") for _ in range(3)] == [401] * 3
    assert terminal(token, headers=basic("a-guess")).status_code == 401
    fifth = terminal(token, headers=basic("a-guess"))
    assert fifth.status_code == 429 and fifth.headers["retry-after"] == "900"
    assert "www-authenticate" not in fifth.headers
    assert line(fifth) == "Too many attempts. Wait 15 minutes."
    assert terminal(token, headers=basic(RIGHT)).status_code == 429 and terminal.page(token, RIGHT) == 429
    assert terminal.uses() == (0, 0)


def test_the_switch_turns_the_command_off_and_leaves_the_page(terminal):
    L = terminal.links
    token = _make(L, "file")["token"]
    assert terminal.page(token)["terminal"] is True
    _settings(L.w, **SWITCHES, link_terminal_enabled=False)
    answer = terminal(token)
    assert answer.status_code == 404 and line(answer) == "This link is not available."
    assert terminal.audit[-1]["details"] == {"reason": "feature_disabled", "via": "terminal"}
    assert terminal.page(token)["terminal"] is False and terminal.uses() == (0, 0)
    # It only narrows: with file links off, on is still off.
    _settings(L.w, **{**SWITCHES, "public_file_links_enabled": False}, link_terminal_enabled=True)
    assert terminal(token).status_code == 404 and terminal.page(token) == 404


@pytest.mark.parametrize("refused, status, said, reason", [
    (api.HTTPException(429, "Too many requests.", {"Retry-After": "7"}), 429, "Too many requests. Wait a minute.",
     "too_many_requests"),
    (api.HTTPException(503, "Service temporarily unavailable."), 503, "The server is busy. Try again in a minute.",
     "busy"),
    (api.HTTPException(404, "This file is not available."), 404, "This link is not available.",
     "no_longer_available")])
def test_a_download_refused_before_it_began_gives_the_use_back_once(terminal, monkeypatch, refused, status, said,
                                                                    reason):
    token = _make(terminal.links, "file", max_uses=1)["token"]

    async def refuse(*a, **k):
        assert terminal.uses() == (1, 0)
        raise refused
    with monkeypatch.context() as patch:
        patch.setattr(api, "_serve_public_link_download", refuse)
        answer = terminal(token)
    assert answer.status_code == status and line(answer) == said and terminal.uses() == (0, 0)
    assert answer.headers.get("retry-after") == {429: "7", 503: "60"}.get(status)
    assert [(r["details"]["reason"], r["details"]["via"]) for r in terminal.audit
            if r["action"] == "public_link_use_refunded"] == [(reason, "terminal")]
    assert terminal(token).bytes == BYTES, "the one use is still there"


def test_a_download_that_used_its_grant_settles_its_own_use(terminal, monkeypatch):
    """The stored file cannot be opened: the download gives the use back itself, and the route not a second time."""
    token = _make(terminal.links, "file", max_uses=5)["token"]
    assert terminal(token).status_code == 200

    def missing(self, *a, **k):
        raise FileNotFoundError("gone")
    monkeypatch.setattr(api.VaultService, "_open_stored_file", missing)
    answer = terminal(token)
    assert answer.status_code == 404 and terminal.uses() == (1, 1)
    assert [r["details"]["via"] for r in terminal.audit if r["action"] == "public_link_use_refunded"] == ["terminal"]


@pytest.mark.parametrize("failure, status, said", [
    (OSError("/app/storage/a-name.pdf is gone"), 500, "The file could not be sent. Try again in a minute."),
    (api.HTTPException(500, "a-name.pdf"), 500, "The file could not be sent. Try again in a minute."),
    (PoolTimeout("no connection"), 503, "The server is busy. Try again in a minute."),
    (OperationalError("SELECT a-name.pdf", {}, SimpleNamespace(pgcode="55P03")), 503,
     "The server is busy. Try again in a minute.")])
def test_an_error_is_one_line_too_and_its_message_is_said_nowhere(terminal, monkeypatch, capsys, failure, status, said):
    token = _make(terminal.links, "file")["token"]

    async def fail(*a, **k):
        raise failure
    monkeypatch.setattr(api, "_publiclink_open", fail)
    answer = terminal(token)
    assert answer.status_code == status and line(answer) == said
    log = capsys.readouterr().out
    assert "a-name.pdf" not in log and token not in log
    assert ("A command on a link failed" in log and type(failure).__name__ in log) == (status == 500)


# --------------------------------------------------------------------------- the words, and the shared functions

def test_no_answer_carries_a_character_a_terminal_acts_on():
    answer = link_terminal.answer(400, "File type \x1b[2J.exe\r\nis not\x07 allowed‮")
    assert line(answer) == "File type ?[2J.exe??is not? allowed?"


def _code(fn):
    return "\n".join(ln for ln in inspect.getsource(fn).splitlines() if not ln.strip().startswith("#"))


def test_the_page_and_the_terminal_ask_a_link_through_the_same_functions():
    # The page's route, and what it answers a short and a long folder with.
    page = "\n".join(map(_code, (api.redeem_public_link, api._publiclink_redeemed, api._publiclink_long_folder)))
    terminal = _code(api.download_from_a_terminal)
    for shared in ("_publiclink_open(", "_publiclink_spend("):
        assert page.count(shared) == 1 and terminal.count(shared) == 1, shared
    assert terminal.count("_serve_public_link_download(") == 1
    # Neither has a check, a count or a spending of its own.
    for own in ("verify_password", "check_rate_limit", "_publiclink_attempts", "use_count", "_publiclink_issue_grant"):
        assert own not in page and own not in terminal, own
    # And a public link's password is checked in one place.
    source = inspect.getsource(api)
    assert len(re.findall(r"_publiclink_attempts\.record_wrong\(", source)) == 1


def test_the_lists_know_the_route():
    from app.core import body_limit, response_tripwire, surfaces
    assert body_limit.rule_for("POST", "/p/a-token") is body_limit.PUBLIC
    assert surfaces.ROUTES["POST /p/{token}"] == surfaces.USER
    assert response_tripwire.exemption_for("POST", "/p/a-token") is not None
    assert response_tripwire.exemption_for("GET", "/p/a-token") is None


def test_the_setting_is_a_yes_or_a_no_and_on_unless_it_was_turned_off():
    policy = api.note_link_policy
    assert [policy.link_terminal_enabled(b) for b in (None, {}, {"link_terminal_enabled": True},
                                                      {"link_terminal_enabled": False})] == [True, True, True, False]
    policy.validate_settings({"link_terminal_enabled": False})
    with pytest.raises(ValueError, match="link_terminal_enabled must be true or false"):
        policy.validate_settings({"link_terminal_enabled": "off"})


def test_a_request_object_is_what_the_routes_read():
    """The stand-in request gives the routes what Starlette's gives them, no more."""
    from starlette.requests import Request as Real
    assert all(hasattr(Real, name) for name in ("headers", "stream", "is_disconnected", "receive"))
    assert SimpleNamespace(**vars(Request())).read is False
