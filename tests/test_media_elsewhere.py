"""A media server for group calls that runs elsewhere: the entry on the settings page (app/core/media_elsewhere.py), the
connection to it (app/core/media_server.py) and its test (app/core/media_check.py)."""
import http.server
import json
import ssl
import threading
import time
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import media_check as mc  # noqa: E402
from app.core import media_elsewhere as me  # noqa: E402
from app.core import media_server as ms  # noqa: E402
from _tls_pair import write_pair  # noqa: E402
import _page_files as pf

pytestmark = pytest.mark.unit

SECRET, OTHER = "s" * 40, "t" * 40
URL = "wss://media.example.com"


@pytest.fixture
def db(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.core import database
    from app.core.models import SystemSetting
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    SystemSetting.__table__.create(engine)
    make = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", make)
    monkeypatch.setitem(me._HELD, "server", None)
    with make() as session:
        yield session


# --------------------------------------------------------------------------- the entry

@pytest.mark.parametrize("url, at", [
    ("wss://media.example.com", ("media.example.com", 443)), ("https://Media.example.com/", ("media.example.com", 443)),
    ("WSS://media.example.com:7443", ("media.example.com", 7443))])
def test_an_address_is_a_name_and_a_port(url, at):
    assert me.place(url) == at


@pytest.mark.parametrize("url", [
    "", None, "media.example.com", "ws://media.example.com", "http://media.example.com", "wss://", "wss://203.0.113.5",
    "wss://[2001:db8::1]", "wss://localhost", "wss://call-media.internal", "wss://media.lan",
    "wss://a:b@media.example.com", "wss://media.example.com/rtc", "wss://media.example.com?x=1",
    "wss://media.example.com#x", "wss://media.example.com:x",
    "wss://media .example.com", "wss://" + "a" * 300 + ".example.com"])
def test_any_other_address_is_refused_in_words(url):
    with pytest.raises(me.Refused) as why:
        me.place(url)
    assert "wss://" in str(why.value) or "name and the port" in str(why.value)


def test_the_deployment_may_name_one_inside_its_own_network():
    assert me.place("wss://10.0.0.8:7443", private=True) == ("10.0.0.8", 7443)
    assert me.place("wss://media.lan", private=True) == ("media.lan", 443)
    with pytest.raises(me.Refused):
        me.place("ws://media.lan", private=True)


def test_a_saved_secret_is_sealed_and_never_goes_to_another_address(db):
    assert me.save(db, URL, "key1", SECRET) == {
        "media_server": URL, "media_server_before": None, "secret_changed": True}
    db.commit()
    entry = me.saved(db)
    assert SECRET not in json.dumps(entry) and set(entry) == {"host", "port", "key", "secret_enc"}
    assert me.save(db, URL + "/", "key1", None) == {
        "media_server": URL, "media_server_before": URL, "secret_changed": False}
    for url, key in ((URL + ":7443", "key1"), ("wss://other.example.com", "key1"), (URL, "key2")):
        for nothing in (None, "", "  "):
            with pytest.raises(me.Refused, match="secret too"):
                me.save(db, url, key, nothing)
    assert me.saved(db) == entry
    assert me.save(db, "wss://other.example.com", "key1", OTHER)["media_server_before"] == URL
    for key, secret in (("", SECRET), ("a\nb", SECRET), ("k" * 201, SECRET), ("k", "short"), ("k", "s" * 501)):
        with pytest.raises(me.Refused):
            me.save(db, URL, key, secret)


def test_what_this_process_holds_follows_the_entry(db, monkeypatch, caplog):
    nothing_given = SimpleNamespace(call_media="", call_media_url="", call_media_secret="")
    assert ms.server(nothing_given) is None
    me.save(db, URL, "key1", SECRET)
    db.commit()
    assert ms.server(nothing_given) is None                                      # read, never asked for, by a call
    me.refresh()
    at = ms.server(nothing_given)
    assert at == ms.Server("media.example.com", 443, "key1", SECRET, True, False)
    assert at.signalling == "wss://media.example.com:443/rtc" and SECRET not in repr(at)

    from app.core import database
    working = database.SessionLocal

    def away():
        raise RuntimeError("away")
    monkeypatch.setattr(database, "SessionLocal", away)
    me.refresh()
    assert ms.server(nothing_given) == at                                        # the database is away: as it was
    monkeypatch.setattr(database, "SessionLocal", working)
    from app.core import settings_store
    settings_store.write(db, me.KEY, dict(me.saved(db), secret_enc="not sealed here"))
    db.commit()
    me.refresh()
    assert ms.server(nothing_given) is None and "enter it again" in caplog.text and "not sealed" not in caplog.text
    assert me.forget(db) == URL and me.forget(db) is None


def test_what_the_deployment_names_comes_first(db):
    me.save(db, URL, "key1", SECRET)
    db.commit()
    me.refresh()
    beside = SimpleNamespace(call_media="on", call_media_url="", call_media_secret=OTHER)
    assert ms.server(beside) == ms.Server("call-media", 7880, "vault", OTHER)
    named = SimpleNamespace(call_media="", call_media_url="wss://10.0.0.8", call_media_key="k", call_media_secret=OTHER)
    assert ms.server(named) == ms.Server("10.0.0.8", 443, "k", OTHER, True, True)
    for wrong in (dict(call_media_secret="short"), dict(call_media_url="ws://10.0.0.8")):
        assert ms.server(SimpleNamespace(**{**vars(named), **wrong})) is None    # never the page's instead


# --------------------------------------------------------------------------- the connection

def looked_up(monkeypatch, *addresses):
    real = ms.socket.getaddrinfo                    # a number is still what it is
    monkeypatch.setattr(ms.socket, "getaddrinfo", lambda host, *a, **k: (
        real(host, *a, **k) if host[0].isdigit() else [(0, 0, 0, "", (x, 0)) for x in addresses]))


def test_only_a_public_address_is_taken_where_the_connection_is_made(monkeypatch):
    at = ms.Server("media.example.com", 443, "k", SECRET, True, False)
    looked_up(monkeypatch, "10.0.0.8", "169.254.169.254", "::1", "8.8.8.8")
    assert ms.address(at) == "8.8.8.8"
    looked_up(monkeypatch, "10.0.0.8", "127.0.0.1")
    monkeypatch.setattr(ms.http.client.HTTPConnection, "connect", lambda self: pytest.fail("connected"))
    with pytest.raises(ms.Unreachable, match="no public address"):
        ms.address(at)
    assert ms.healthy(at) is False
    assert ms.address(at._replace(anywhere=True)) == "10.0.0.8"                  # the deployment named it


@pytest.fixture
def https(tmp_path, monkeypatch):
    """A server with a certificate for media.example.com, which this process trusts; what it was asked."""
    pem = write_pair(tmp_path / "both.pem", "media.example.com")
    asked = []

    class Answers(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.headers["Host"])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answers)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    trusting = ssl.create_default_context(cafile=pem)
    monkeypatch.setattr(ms, "_checked", lambda: trusting)
    looked_up(monkeypatch, "127.0.0.1")
    yield SimpleNamespace(port=server.server_address[1], asked=asked, trust=lambda c: monkeypatch.setattr(
        ms, "_checked", lambda: c))
    server.shutdown()
    server.server_close()


def test_the_certificate_is_checked_for_the_name_that_was_entered(https):
    at = ms.Server("media.example.com", https.port, "k", SECRET, True, True)
    assert ms.healthy(at) is True and https.asked == [f"media.example.com:{https.port}"]
    assert ms.healthy(at._replace(host="other.example.com")) is False            # another name's certificate
    https.trust(ssl.create_default_context())
    assert ms.healthy(at) is False and len(https.asked) == 1                     # signed by nobody the system trusts


# --------------------------------------------------------------------------- the test of it

UDP = "candidate:1 1 udp 2130706431 8.8.4.4 7882 typ host generation 0"


@pytest.mark.parametrize("candidate, way", [
    (UDP, mc.Way("udp", "8.8.4.4", 7882, True)),
    (UDP.replace("8.8.4.4", "10.0.0.8"), mc.Way("udp", "10.0.0.8", 7882, False)),
    ("candidate:2 1 tcp 1 8.8.4.4 7881 typ host tcptype passive", mc.Way("tcp", "8.8.4.4", 7881, True)),
    ("candidate:2 1 tcp 1 8.8.4.4 9 typ host tcptype active", None),
    (UDP.replace("8.8.4.4", "abc.local"), None), (UDP.replace("7882", "0"), None), (UDP.replace("7882", "99999"), None),
    ("candidate:1 1 sctp 1 8.8.4.4 1 typ host", None), ("", None), (None, None), ("candidate:", None)])
def test_reading_the_ways_in(candidate, way):
    assert mc.way_of(candidate) == way


AT = ms.Server("media.example.com", 443, "k", SECRET, True, False)


@pytest.fixture
def asked(monkeypatch):
    """The media server's part of a test, step by step; each may be made to fail."""
    state = SimpleNamespace(healthy=True, room=None, joined=("1.14.1", []), closed=[], tried=[], open=True)

    def opened(at, room, people):
        if state.room:
            raise state.room

    def connected(at, room):
        if isinstance(state.joined, Exception):
            raise state.joined
        return state.joined

    def tried(address, timeout):
        state.tried.append(address)
        if not state.open:
            raise OSError
        return SimpleNamespace(close=lambda: None)
    monkeypatch.setattr(ms, "healthy", lambda at: state.healthy)
    monkeypatch.setattr(ms, "open_room", opened)
    monkeypatch.setattr(ms, "close_room", lambda at, room: state.closed.append(room))
    monkeypatch.setattr(mc, "_connected", connected)
    monkeypatch.setattr(mc.socket, "create_connection", tried)
    return state


def test_each_step_says_what_is_wrong_and_the_test_room_is_closed(asked):
    def said(at=AT):
        out = mc.run(at)
        return out["ok"], [s["ok"] for s in out["steps"]], out["steps"][-1]["text"]
    assert said(None) == (False, [False], "No media server is set up.")
    asked.healthy = False
    assert said()[:2] == (False, [False]) and asked.closed == []
    asked.healthy, asked.room = True, ms.Unreachable("CreateRoom answered 401")
    ok, steps, text = said()
    assert (ok, steps) == (False, [True, False]) and "key and secret" in text and asked.closed == []
    asked.room, asked.joined = None, ms.Unreachable("x")
    assert said()[:2] == (False, [True, True, False]) and len(asked.closed) == 1
    asked.joined = ("1.14.1", [])
    assert "no address" in said()[2] and len(asked.closed) == 2


def test_an_address_of_its_own_network_is_said_and_not_tried(asked):
    inside = [mc.Way("udp", "10.0.0.8", 7882, False), mc.Way("tcp", "10.0.0.8", 7881, False)]
    asked.joined = ("1.14.1", inside)
    out = mc.run(AT)
    assert out["ok"] and out["version"] == "1.14.1" and asked.tried == []
    assert "only inside its own network" in out["steps"][-1]["text"] and out["steps"][-1]["ok"] is None
    mc.run(AT._replace(anywhere=True))
    assert asked.tried == [("10.0.0.8", 7881)]
    asked.joined = ("1.14.1", [w._replace(address="8.8.4.4", public=True) for w in inside])
    out = mc.run(AT)
    assert out["ok"] and out["steps"][-1] == {
        "ok": True, "text": "People reach it at 8.8.4.4, port 7882 (UDP), 7881 (TCP)."}
    asked.open = False
    assert "did not get through to 8.8.4.4, port 7881" in mc.run(AT)["steps"][-1]["text"]
    asked.joined = ("1.14.1", asked.joined[1][1:])
    assert any("TCP only" in s["text"] for s in mc.run(AT)["steps"])


# --------------------------------------------------------------------------- the routes

@pytest.fixture
def page(db, monkeypatch):
    from app.api import api_server as api
    from app.api import media_server_router as routes
    from app.api.media_passage_router import WATCH
    seen = SimpleNamespace(rows=[], step_ups=[], changed=0, given=False, charged=[])
    monkeypatch.setattr(routes, "_record_change", lambda db, user, request, details: seen.rows.append(details))
    monkeypatch.setattr(routes, "_record_test", lambda db, user, request, passed: seen.rows.append(passed))
    monkeypatch.setattr(api, "_enforce_step_up", lambda db, user, request, action: seen.step_ups.append(action))
    monkeypatch.setattr(WATCH, "server_changed", lambda: setattr(seen, "changed", seen.changed + 1))
    monkeypatch.setattr(ms, "given", lambda settings=None: seen.given)
    from app.api import chat_router
    monkeypatch.setattr(chat_router, "_charge", lambda user, limit, **k: seen.charged.append(limit))
    seen.put = lambda **b: routes.media_server_entered(routes.MediaServerEntry(**b), None, None, db)
    seen.delete = lambda: routes.media_server_removed(None, None, db)
    seen.get = lambda: routes.media_server_shown(None, db)
    seen.test = lambda: routes.media_server_tested(None, None, db)
    return seen


def test_entering_showing_and_removing_one(page):
    from fastapi import HTTPException
    assert page.get() == {"from": None, "ready": False, "beside": False, "address": None, "key": None}
    shown = page.put(url=URL, key="key1", secret=SECRET)
    assert shown == page.get() == {"from": "page", "ready": True, "beside": False, "address": URL, "key": "key1"}
    assert page.step_ups == ["admin.chat.write"] and page.changed == 1
    with pytest.raises(HTTPException) as why:
        page.put(url="wss://other.example.com", key="key1")
    assert why.value.status_code == 422 and page.get() == shown and page.changed == 1
    assert page.delete()["from"] is None and page.delete()["from"] is None
    assert page.step_ups == ["admin.chat.write"] * 3                             # none for the refused one
    assert page.rows == [
        {"media_server": URL, "media_server_before": None, "secret_changed": True},
        {"media_server": None, "media_server_before": URL}]
    assert SECRET not in repr(page.rows)


def test_one_the_deployment_names_is_only_shown(page, monkeypatch):
    from fastapi import HTTPException
    page.given = True
    monkeypatch.setattr(ms, "server", lambda settings=None: ms.Server("10.0.0.8", 443, "k", SECRET, True, True))
    assert page.get() == {
        "from": "deployment", "ready": True, "beside": False, "address": "wss://10.0.0.8", "key": None}
    for change in (page.delete, lambda: page.put(url=URL, key="k", secret=SECRET)):
        with pytest.raises(HTTPException) as why:
            change()
        assert why.value.status_code == 409
    assert page.step_ups == [] and page.rows == []
    monkeypatch.setattr(mc, "run", lambda at: {"ok": False, "version": "", "steps": []})
    assert page.test()["ok"] is False and page.rows == [False]
    assert page.charged == [(10, 60, "rate_limit:call_media_test")] and page.step_ups == []


def test_another_media_server_ends_the_passages_to_the_one_before(monkeypatch):
    from app.api import media_passage_router as r
    now = {"at": None}
    monkeypatch.setattr(r.media_server, "server", lambda settings=None: now["at"])
    watch = r.Watch()

    def opened():
        held = r.Open("call", "room", f"name{time.monotonic_ns()}", {})
        watch.add(held)
        return held
    now["at"] = AT
    watch._other_server()
    first = opened()
    watch._other_server()
    assert not first.over.is_set()                                               # the same one: nothing happens
    now["at"] = AT._replace(host="other.example.com")
    watch._other_server()
    assert first.over.is_set() and first.code == r.CLOSE_AWAY                    # its page comes back, to the new one
    second = opened()
    now["at"] = None
    watch._other_server()
    assert second.over.is_set()


def test_the_card_on_the_settings_page_never_builds_markup_from_text():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    js = (root / "static" / "js" / "settings-media-server.js").read_text(encoding="utf-8")
    html = (root / "static" / "index.html").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "'/admin/calls/media-server'" in js
    chat = html[html.index('id="settings-tab-chat"'):html.index('id="settings-tab-email"')]
    assert 'id="media-server-box"' in chat and pf.count(html, "/static/js/settings-media-server.js")


def test_the_vaults_name_and_the_media_servers_address_are_compared(monkeypatch, asked):
    looked_up(monkeypatch, "8.8.8.8", "10.0.0.8")
    assert mc._beside_name({"8.8.8.8"}, "vault.example.com") == [] == mc._beside_name(set(), "vault.example.com")
    assert mc._beside_name({"8.8.4.4"}, "") == []
    note, = mc._beside_name({"8.8.4.4"}, "vault.example.com")
    assert note["ok"] is None and "points to 8.8.8.8, the media server gives out 8.8.4.4." in note["text"]
    looked_up(monkeypatch, "10.0.0.8")
    assert mc._beside_name({"8.8.4.4"}, "vault.example.com") == []        # a name of the own network says nothing
    monkeypatch.setattr(mc, "_public_name", lambda: "vault.example.com")
    looked_up(monkeypatch, "8.8.8.8")
    asked.joined = ("1.14.1", [mc.Way("udp", "8.8.4.4", 7882, True)])
    beside = ms.Server("call-media", 7880, "vault", SECRET)
    assert "points to" in mc.run(beside)["steps"][-1]["text"]
    assert not any("points to" in s["text"] for s in mc.run(AT)["steps"])        # one elsewhere has its own address
