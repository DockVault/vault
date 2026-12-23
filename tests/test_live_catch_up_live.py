"""Open pages catch up after their live socket missed frames: through a Redis outage, and after an unplanned close.

Two people are signed in, each with a page that shows live state: a person's bell, and an administrator's
Activity page filtered to a name. Each check reads what crosses the wire and what the page shows:

- A Redis outage. Redis is paused until the web process logs that its one subscription failed (the breaker has
  opened by then: a GET is served without counting). A note is sent to the person and a sign-in fails under the
  watched name: neither page receives a frame for them, as nothing can be published. Redis is unpaused: each socket
  receives one ``catch_up`` frame, sent within the subscription's longest retry pause of Redis coming back, and
  within the client's spread (APP_SOCKET_CATCH_UP_SPREAD_MS) of that frame the page reads again (the bell's unread
  count, the Activity page's newer rows) and shows the change, with no reload. The sockets stayed open throughout:
  each page opened one socket, and none again.
- An unplanned close. Both pages' network is cut (the browser's offline mode: the open sockets stay up, new ones
  cannot open) and the web container is restarted, which closes the sockets from the server's side. The same two
  changes are made while the pages cannot connect. The network comes back; each page opens one socket again, within
  its back-off, and within the spread after that open it reads again and shows the change. The server sends no
  ``catch_up`` frame to a socket that has just opened: the page catches up because it opened again after a close.

Opt-in, as the other Redis-outage files (VAULT_REDIS_OUTAGE_TEST); the second test also restarts the web container
(VAULT_API_CONTAINER). Redis is unpaused and the network given back in a ``finally``, and the first test waits the
rate limiter's breaker out before it returns, so the next test starts on Redis.
"""
import json
import math
import os
import subprocess
import time

import pytest
import requests
from playwright.sync_api import Browser, expect

from _activity_ui import failed_sign_in, filter_by_person, login, open_activity, rows
from conftest import BASE_URL, ApiClient, unique, wait_out_breaker_cooldown

_REDIS_CONTAINER = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")
_API_CONTAINER = os.environ.get("VAULT_API_CONTAINER", "vault-api")

pytestmark = [
    pytest.mark.ui,
    pytest.mark.websocket,
    pytest.mark.timeout(720),
    pytest.mark.skipif(
        os.environ.get("VAULT_REDIS_OUTAGE_TEST") not in ("1", "true", "yes"),
        reason="opt-in: set VAULT_REDIS_OUTAGE_TEST=1 to run the open pages' catch-up after a Redis outage and "
               "after an unplanned close (it pauses Redis and restarts the web container via docker)",
    ),
]

# What the web process logs when its one subscription fails, and when it stands again (app/core/live_feed.py).
_SUBSCRIPTION_FAILED = "[WS] the live sockets' subscription failed"
_SUBSCRIPTION_BACK = "[WS] the live sockets' subscription stands again"
# The page tells this event to whatever it refreshes when it catches up (static/js/app.js, appSocketCatchUp). The
# script only listens: it records the moment, in the page's clock, which is this machine's.
_HEAR_CATCH_UP = ("window.__caughtUp = [];"
                  "window.addEventListener('dockvault:catch-up', () => window.__caughtUp.push(Date.now() / 1000));")
# Where the page's read lies around its catch-up moment: the bell reads its list, with the count, in the same call,
# around the event; the Activity page reads its rows when it hears the event, just after. A read is timed here when
# the browser reports it, which can only be later than it was made.
_BELL_READ_WINDOW = (-1.5, 1.0)
_ACTIVITY_READ_WINDOW = (0.0, 1.5)


def _docker(*args, timeout=60):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _client_constants():
    """The web app's catch-up spread and its first and longest reconnect waits, in seconds, as static/js/app.js
    sets them."""
    from pathlib import Path
    import re
    source = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")

    def ms(name):
        found = re.search(rf"^const {name} = (\d+);", source, re.M)
        assert found, f"static/js/app.js no longer sets {name}"
        return int(found.group(1)) / 1000.0
    return ms("APP_SOCKET_CATCH_UP_SPREAD_MS"), ms("APP_SOCKET_RETRY_FIRST_MS"), ms("APP_SOCKET_RETRY_MAX_MS")


class _Person:
    """One person's browser, with everything its page's live socket receives and every read of what it shows."""

    def __init__(self, browser: Browser, user):
        self.user = user
        self.context = browser.new_context(base_url=BASE_URL, viewport={"width": 1440, "height": 900})
        self.context.add_init_script(_HEAR_CATCH_UP)
        self.page = self.context.new_page()
        self.sockets = []      # (when it was made, the socket): every try, open or not
        self.frames = []       # (when, which socket, the frame as sent)
        self.closes = []       # (when, which socket)
        self.reads = []        # (when, the address, the request): the bell's list and the Activity page's rows
        self.page.on("websocket", self._socket)
        self.page.on("request", self._request)

    def _socket(self, ws):
        if "/ws/monitor" not in ws.url:
            return
        number = len(self.sockets)
        self.sockets.append((time.time(), ws))
        ws.on("framereceived", lambda payload: self._frame(number, payload))
        ws.on("close", lambda _ws: self.closes.append((time.time(), number)))

    def _frame(self, number, payload):
        try:
            frame = json.loads(payload)
        except (TypeError, ValueError):
            frame = {"unreadable": str(payload)[:80]}
        self.frames.append((time.time(), number, frame))

    def _request(self, request):
        if "/notifications?" in request.url or "/activity/events" in request.url:
            self.reads.append((time.time(), request.url, request))

    def connected(self):
        """The sockets the server accepted: each sends one "connected" frame once it has the token."""
        return [(at, n) for at, n, f in self.frames if f.get("type") == "connected"]

    def frames_of(self, kind, since=0.0):
        return [(at, n, f) for at, n, f in self.frames if at >= since and _kind(f) == kind]

    def caught_up(self):
        return self.page.evaluate("window.__caughtUp.slice()")

    def answers_near(self, moment, what, window):
        """What the server answered to the page's reads of ``what`` made within ``window`` of ``moment``."""
        answers = []
        for at, url, request in self.reads:
            if what in url and window[0] <= at - moment <= window[1]:
                response = request.response()
                answers.append(response.json() if response is not None and response.ok else None)
        return answers

    def close(self):
        try:
            self.context.close()
        except Exception:  # noqa: BLE001 -- a context already gone is closed
            pass


def _kind(frame):
    """A frame's kind: its type, or for a notification nudge the type of the event it carries."""
    if frame.get("type"):
        return frame["type"]
    event = frame.get("event")
    return event.get("type") if isinstance(event, dict) else None


def _wait(pump, until, seconds, what):
    """Pump the browser's events (pump: a page) until ``until()`` is true; fail after ``seconds``."""
    deadline = time.time() + seconds
    while True:
        found = until()
        if found:
            return found
        if time.time() >= deadline:
            raise AssertionError(f"waited {seconds:.0f} s for {what}")
        pump.wait_for_timeout(250)


def _logged_since(since, text):
    logs = _docker("logs", "--since", f"{since:.3f}", _API_CONTAINER)
    return text in (logs.stdout or "") + (logs.stderr or "")


def _live_feed_state(admin):
    """What the web process says its one subscription is doing: subscribed, connecting, down or idle."""
    r = admin.get("/api/monitoring/metrics")
    return r.json().get("liveFeed") if r.status_code == 200 else None


def _send_note(admin, recipient_id):
    note = admin.post("/notes", json={"title": unique("CatchUpNote"), "body": "sent while the page missed it"})
    note.raise_for_status()
    admin.post(f"/notes/{note.json()['id']}/send", json={"recipient_user_id": recipient_id}).raise_for_status()


def _unread(client) -> int:
    r = client.get("/notifications/unread-count")
    r.raise_for_status()
    return int(r.json()["count"])


def _wait_healthy(seconds=180):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if requests.get(f"{BASE_URL}/health", timeout=3).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(1)
    return False


def _redis_healthy(seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        state = _docker("inspect", "--format", "{{.State.Health.Status}}", _REDIS_CONTAINER)
        if state.returncode == 0 and state.stdout.strip() == "healthy":
            return True
        time.sleep(2)
    return False


def _unpause_redis():
    """Unpause Redis, trying again on a failure; whether it runs now."""
    for _ in range(3):
        try:
            _docker("unpause", _REDIS_CONTAINER)
        except subprocess.TimeoutExpired:
            continue
        state = _docker("inspect", "--format", "{{.State.Paused}}", _REDIS_CONTAINER)
        if state.returncode == 0 and state.stdout.strip() == "false":
            return True
    return False


def _web_container_up():
    """The web container is answering, started again if it is not; whether it answers."""
    if _wait_healthy(5):
        return True
    _docker("start", _API_CONTAINER, timeout=120)
    return _wait_healthy()


def _require_docker(*containers):
    if _docker("version").returncode != 0:
        pytest.skip("docker not available")
    for name in containers:
        if _docker("inspect", name).returncode != 0:
            pytest.skip(f"container {name!r} not found")


@pytest.fixture
def two_pages(browser: Browser, admin, anon):
    """A person with their bell, and an administrator with the Activity page filtered to a name no account has.
    Yields (bell, activity, the name, the person's own client, the person's unread count at the start)."""
    made, pages = [], []
    try:
        person = admin.create_user(role="user")
        made.append(person)
        watcher = admin.create_user(role="admin")
        made.append(watcher)
        name = failed_sign_in(anon)
        own = ApiClient()
        own.login(person["_username"], person["_password"])
        own.person_id = person["id"]
        bell = _Person(browser, person)
        pages.append(bell)
        login(bell.page, person)
        activity = _Person(browser, watcher)
        pages.append(activity)
        login(activity.page, watcher)
        open_activity(activity.page)
        filter_by_person(activity.page, name)
        expect(rows(activity.page)).to_have_count(1, timeout=10000)
        expect(activity.page.locator("#act-live")).to_have_attribute("data-state", "live", timeout=10000)
        for each in pages:
            _wait(each.page, each.connected, 20, "the page's socket to be accepted")
        yield bell, activity, name, own, _unread(own)
    finally:
        try:
            for each in pages:
                each.close()
        finally:
            # A test that restarted the web container may have left it down: the accounts are deleted through it.
            _web_container_up()
            for user in made:
                try:
                    admin.delete_user(user["id"])
                except Exception as e:  # noqa: BLE001 -- the other account is still deleted
                    print(f"could not delete a test account: {type(e).__name__}")


def _shows_the_change(bell, activity, expected_unread, caught_up_at, changed_at):
    """The page read again at its catch-up, the read brought the change, and the page shows it: the bell's count,
    and the newer row. Returns the ids of the newer rows."""
    counts = bell.answers_near(caught_up_at["bell"], "/notifications?", _BELL_READ_WINDOW)
    assert expected_unread in [answer and answer.get("unread_count") for answer in counts], (
        f"the bell's read at its catch-up did not bring the new count {expected_unread}: {counts}, "
        f"reads {[(at, url) for at, url, _ in bell.reads[-5:]]}")
    pages = activity.answers_near(caught_up_at["activity"], "/activity/events", _ACTIVITY_READ_WINDOW)
    newer = [e for page in pages if page for e in page.get("events", [])
             if e.get("timestamp") and _epoch(e["timestamp"]) >= changed_at - 1]
    assert newer, (f"the Activity page's read at its catch-up did not bring the newer row: {pages}, "
                   f"reads {[(at, url) for at, url, _ in activity.reads[-5:]]}")
    expect(bell.page.locator("#notif-badge")).to_have_text(str(expected_unread), timeout=5000)
    expect(rows(activity.page)).to_have_count(2, timeout=5000)
    return {e["id"] for e in newer}


def _told_by_a_frame(activity, ids, since):
    """Which of these rows a frame named: the vault may write another row meanwhile, and tell of that one."""
    told = {e["id"] for _at, _n, frame in activity.frames_of("activity", since=since) for e in frame["events"]}
    return ids & told


def _epoch(iso):
    from datetime import datetime, timezone
    moment = datetime.fromisoformat(iso)
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()


def test_a_redis_outage_ends_in_a_catch_up_on_every_open_page(two_pages, admin, anon):
    from app.core.live_feed import RETRY_MAX_SECONDS, SUBSCRIBE_SECONDS
    spread, _first, _longest = _client_constants()
    _require_docker(_REDIS_CONTAINER, _API_CONTAINER)
    bell, activity, name, own, unread_before = two_pages

    paused_at = time.time()
    try:
        assert _docker("pause", _REDIS_CONTAINER).returncode == 0
        try:
            # The breaker opens: a GET during the outage is served without counting, so it reports the full limit.
            during = None
            for _ in range(3):
                during = own.get("/vaults")
                assert during.status_code == 200, during.text
            limit, remaining = during.headers.get("X-RateLimit-Limit"), during.headers.get("X-RateLimit-Remaining")
            assert limit is not None and remaining == limit, (
                f"the breaker did not open during the outage (remaining {remaining} of {limit})")
            # The web process finds its subscription gone (a ping unanswered after a silence): its own metrics say so.
            _wait(bell.page, lambda: _live_feed_state(admin) == "down", 60,
                  "the web process to report its subscription down")
            changed_at = time.time()
            _send_note(admin, own.person_id)
            failed_sign_in(anon, name)
            bell.page.wait_for_timeout(3000)
            # Nothing could be published: neither page received a frame for the changes.
            assert not bell.frames_of("notification", since=paused_at), bell.frames
            assert not activity.frames_of("activity", since=changed_at), activity.frames
            assert not bell.caught_up() and not activity.caught_up()
        finally:
            unpaused_at = time.time()
            _unpause_redis()

        # Each socket that stayed open is sent one catch-up frame once the subscription stands again: within the
        # subscription's longest pause between tries, and the time one try may take, of Redis coming back.
        heal = RETRY_MAX_SECONDS + SUBSCRIBE_SECONDS + 5
        for each in (bell, activity):
            _wait(each.page, lambda each=each: each.frames_of("catch_up", since=unpaused_at), heal,
                  "a catch_up frame on the page's socket")
        assert _live_feed_state(admin) == "subscribed"
        frame_at = {key: p.frames_of("catch_up")[0][0] for key, p in (("bell", bell), ("activity", activity))}
        # Within the spread of that frame, each page catches up.
        caught_up_at = {}
        for key, each in (("bell", bell), ("activity", activity)):
            seen = _wait(each.page, each.caught_up, spread + 3, "the page to catch up after the frame")
            caught_up_at[key] = seen[0]
            # The page's clock tells milliseconds, and this process hears of the frame a moment after the page does.
            assert -1 <= seen[0] - frame_at[key] <= spread + 1, (key, seen[0] - frame_at[key])
        missed = _shows_the_change(bell, activity, unread_before + 1, caught_up_at, changed_at)
        # No socket looped: each page opened its one socket, and it stayed open through the outage.
        bell.page.wait_for_timeout(10000)
        for each in (bell, activity):
            assert len(each.sockets) == 1 and len(each.connected()) == 1 and not each.closes, (
                len(each.sockets), each.connected(), each.closes)
            assert len(each.frames_of("catch_up")) == 1, each.frames_of("catch_up")
            assert len(each.caught_up()) == 1, each.caught_up()
        # What was published while Redis was down was lost, not sent later: the pages learnt of it only by reading.
        assert not bell.frames_of("notification", since=paused_at), bell.frames
        assert not _told_by_a_frame(activity, missed, changed_at), activity.frames
        # The web process logged both. Its output reaches the container's log when Python flushes it, which may be
        # some seconds after the line was written, so the log is read last and waited for.
        _wait(bell.page, lambda: _logged_since(paused_at, _SUBSCRIPTION_FAILED)
              and _logged_since(unpaused_at - 1, _SUBSCRIPTION_BACK), 90,
              "the web process's log to say its subscription failed and stands again")
        print(f"[catch-up timings] Redis paused {unpaused_at - paused_at:.1f} s; catch_up frame "
              f"{frame_at['bell'] - unpaused_at:.1f} s / {frame_at['activity'] - unpaused_at:.1f} s after the "
              f"unpause; the pages caught up {caught_up_at['bell'] - frame_at['bell']:.1f} s / "
              f"{caught_up_at['activity'] - frame_at['activity']:.1f} s after it")
    finally:
        # Whatever happened above: Redis runs again, and the rate limiter's breaker is waited out.
        running = _unpause_redis()
        healthy = _redis_healthy()
        wait_out_breaker_cooldown()
    assert running and healthy, "Redis was left paused or unhealthy"


@pytest.mark.disruptive
def test_an_unplanned_close_ends_in_a_catch_up_on_every_open_page(two_pages, admin, anon):
    spread, first, longest = _client_constants()
    _require_docker(_API_CONTAINER)
    bell, activity, name, own, unread_before = two_pages

    offline_at = time.time()
    try:
        for each in (bell, activity):
            each.context.set_offline(True)
        try:
            restart = _docker("restart", "-t", "10", _API_CONTAINER, timeout=120)
            assert restart.returncode == 0, restart.stderr
            assert _wait_healthy(), "the web container did not come back"
            # The server closed both sockets; the pages cannot open new ones.
            for each in (bell, activity):
                _wait(each.page, lambda each=each: any(n == 0 for _, n in each.closes), 30,
                      "the server to close the page's socket")
            changed_at = time.time()
            _send_note(admin, own.person_id)
            failed_sign_in(anon, name)
        finally:
            online_at = time.time()
            for each in (bell, activity):
                each.context.set_offline(False)

        # Each page opens its socket again at its next try: the waits double from the first, up to the longest.
        for each in (bell, activity):
            _wait(each.page, lambda each=each: len(each.connected()) >= 2, longest + 5,
                  "the page to open its socket again")
        caught_up_at = {}
        for key, each in (("bell", bell), ("activity", activity)):
            opened_at = each.connected()[1][0]
            seen = _wait(each.page, each.caught_up, spread + 3, "the page to catch up after it opened again")
            caught_up_at[key] = seen[0]
            # Its own network came back, so it does that at once (wakeAppSocket), in the millisecond the socket opened
            # or before this process heard of it.
            assert -1 <= seen[0] - opened_at <= spread + 1, (key, seen[0] - opened_at)
        missed = _shows_the_change(bell, activity, unread_before + 1, caught_up_at, changed_at)
        bell.page.wait_for_timeout(10000)
        offline_for = online_at - offline_at
        for each in (bell, activity):
            # Once open again it stays open: no second reopen, no catch_up frame from the server (the subscription
            # never went down in the new process), and one catch-up.
            assert len(each.connected()) == 2, each.connected()
            assert each.connected()[1][0] >= online_at, ("opened again before the network came back",
                                                         each.connected(), online_at)
            assert not each.frames_of("catch_up"), each.frames_of("catch_up")
            assert len(each.caught_up()) == 1, each.caught_up()
            # The tries while the network was out back off: waits from ``first`` s, each about twice the last.
            tries = len([at for at, _ in each.sockets if offline_at <= at <= online_at])
            assert 1 <= tries <= int(math.log2(offline_for / (first / 2) + 1)) + 1, (tries, offline_for)
        # The changes reached the pages only through their reads: no frame carried them.
        assert not bell.frames_of("notification", since=offline_at), bell.frames
        assert not _told_by_a_frame(activity, missed, changed_at), activity.frames
        print(f"[catch-up timings] offline {offline_for:.1f} s (web container restarted); tries while offline "
              f"{[len([a for a, _ in p.sockets if offline_at <= a <= online_at]) for p in (bell, activity)]}; "
              f"reopened {bell.connected()[1][0] - online_at:.1f} s / "
              f"{activity.connected()[1][0] - online_at:.1f} s after the network came back; caught up "
              f"{caught_up_at['bell'] - bell.connected()[1][0]:.1f} s / "
              f"{caught_up_at['activity'] - activity.connected()[1][0]:.1f} s after the reopen")
    finally:
        # Whatever happened above: the pages' network is back and the web container answers.
        for each in (bell, activity):
            try:
                each.context.set_offline(False)
            except Exception:  # noqa: BLE001 -- a context already gone has no network to give back
                pass
        up = _web_container_up()
    assert up, "the web container was left down"
