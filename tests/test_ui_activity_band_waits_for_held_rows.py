"""UI -- the Activity page when its range moves on to a new block while rows wait behind the pill.

The last 7 days start at a six-hour block and the last 24 hours at the top of an hour, so where they start moves on
as time passes. An answer of the summary band says where the range starts now, and when the list was read from an
earlier start the page reads the list again from the band's. While new rows wait behind the pill (here: the detail
is open), that read waits too: the rows stay where they are, the pill keeps its count, and only when the reader
takes the rows (the pill) or closes the detail does the list go in and get read again from the new start.

The page is the shipped one (static/), opened in Chromium from an address this module answers itself: every answer
of the server is stood in for, so it needs no running vault and no account. The browser's clock is the test's: it
starts three minutes before a block begins, stops, and then jumps past the block's start. The time zone is UTC, so
the page's blocks and the stand-in's are the same ones.
"""
import json
import mimetypes
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Browser, Page, expect

from _activity_ui import open_activity, rows
from _page_session import STAND_IN_MARKER

pytestmark = pytest.mark.ui

STATIC = Path(__file__).resolve().parent.parent / "static"
ORIGIN = "http://vault.test"
# 12:00 UTC starts both an hour and a six-hour block.
BLOCK_STARTS = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
# Each preset: the size of its blocks, how many blocks back it starts from the current one, and its block count.
RANGES = {"7d": (timedelta(hours=6), 27, 28), "24h": (timedelta(hours=1), 23, 24)}
ADMIN = {"id": "a0", "username": "ada", "role": "admin", "email": None, "is_active": True, "permissions": []}
CATALOG = {
    "categories": [{"key": "sign_in", "label": "Sign-in",
                    "actions": [{"name": "login_failed", "label": "Sign-in failed"}]}],
    "channels": ["web"], "statuses": ["failed"],
    "sign_in_outcomes": {"succeeded": [], "failed": ["login_failed"], "locked": []},
}
NOW_PANEL = {"as_of": None, "sessions": 1, "people": 1, "temporary_credentials": 0, "transfers_in_progress": 0,
             "transfers_in_flight": 0, "transfers_waiting": 0, "transfer_limit": None, "transfers_partial": False,
             "transfer_processes": None}

# Counts what the page asks for and each answer of the band it applies, as the page asks and applies them: a read the
# page starts is in __reads before the code that started it returns.
COUNTING = """
window.__reads = [];
window.__bands = 0;
const pageFetch = window.fetch;
window.fetch = function (input, init) {
    window.__reads.push(typeof input === 'string' ? input : input.url);
    return pageFetch.apply(this, arguments);
};
document.addEventListener('activity:band', () => { window.__bands += 1; });
"""


def _iso(at: datetime) -> str:
    return at.isoformat()


def _when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _range_start(kind: str, now: datetime) -> datetime:
    """Where the preset starts at ``now``, as the server snaps it (UTC): the current block, then whole blocks back."""
    size, back, _ = RANGES[kind]
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    current = epoch + size * ((now - epoch) // size)
    return current - size * back


def _row(rid: str, at: datetime) -> dict:
    return {
        "id": rid, "cursor": "c-" + rid, "timestamp": _iso(at), "username": "ghost-" + rid, "user_id": None,
        "signin_fingerprint": None, "host_operator": False, "temp_credential_id": None,
        "temp_credential_name": None, "action": "login_failed", "label": "Sign-in failed", "category": "sign_in",
        "severity": "warning", "automatic": False, "status": "failed", "channel": "web", "ip_address": "192.0.2.10",
        "privacy_version": None, "recorded_by_earlier_release": False, "method": "POST", "endpoint": "/auth/login",
        "user_agent": None, "resource_type": None, "resource_id": None, "details": None, "error_message": None,
    }


class _Vault:
    """The server, stood in for: the log's rows, the band, and the reads of the list it was asked for."""

    def __init__(self, kind: str):
        self.kind = kind
        self.now = BLOCK_STARTS - timedelta(minutes=3)
        self.rows = []
        self.list_reads = []          # where each read of the list started (from_date), in order

    def add(self, rid: str, at: datetime) -> dict:
        row = _row(rid, at)
        self.rows.append(row)
        return row

    def _visible(self, q: dict) -> list:
        start = q.get("from_date")
        out = [r for r in self.rows if not start or datetime.fromisoformat(r["timestamp"]) >= _when(start)]
        return sorted(out, key=lambda r: (r["timestamp"], r["id"]), reverse=True)

    def events(self, q: dict) -> dict:
        found = self._visible(q)
        if "ids" in q:
            wanted = set(q["ids"].split(","))
            return {"events": [r for r in found if r["id"] in wanted]}
        if q.get("count_only"):
            return {"count": 0}
        if "after" in q:
            after = next((r for r in self.rows if r["cursor"] == q["after"]), None)
            newer = [r for r in found if after and (r["timestamp"], r["id"]) > (after["timestamp"], after["id"])]
            return {"events": newer, "more": False}
        limit = int(q.get("limit", "50"))
        if limit > 1:
            self.list_reads.append(_when(q["from_date"]) if q.get("from_date") else None)
        return {"events": found[:limit], "total": len(found), "pages": 1, "next_cursor": None,
                "head_cursor": found[0]["cursor"] if found else None}

    def band(self) -> dict:
        size, _, count = RANGES[self.kind]
        start = _range_start(self.kind, self.now)
        totals = [0] * count
        for r in self.rows:
            at = datetime.fromisoformat(r["timestamp"])
            i = (at - start) // size
            if 0 <= i < count:
                totals[i] += 1
        total = sum(totals)
        return {
            "range": self.kind, "time_zone": "UTC", "from": _iso(start), "to": _iso(start + size * count),
            "bucket_seconds": int(size.total_seconds()),
            "buckets": [{"start": _iso(start + size * i), "end": _iso(start + size * (i + 1)), "total": n,
                         "failed": n, "counts": {"sign_in": n} if n else {}} for i, n in enumerate(totals)],
            "total": total, "failed": total,
            "categories": [{"key": "sign_in", "label": "Sign-in", "count": total, "failed": total}],
            "sign_ins": {"succeeded": 0, "failed": total, "locked": 0}, "top_users": [],
            "no_account": {"total": total, "failed": total}, "top_addresses": [],
            "age_seconds": 0, "fresh_seconds": 0, "now": None,
        }

    def answer(self, path: str, q: dict):
        if path == "/info":
            return {}                  # a server that serves everything
        if path == "/users/me":
            return ADMIN
        if path == "/users/me/preferences":
            return {"activity_range": self.kind}
        if path == "/auth/session":
            return {"is_temp_session": False, "is_scoped_temp": False}
        if path == "/activity/catalog":
            return CATALOG
        if path == "/activity/saved-searches":
            return {"searches": []}
        if path == "/activity/now":
            return dict(NOW_PANEL, as_of=_iso(self.now))
        if path == "/activity/summary":
            return self.band()
        if path == "/activity/events":
            return self.events(q)
        return None

    def handle(self, route):
        url = urlparse(route.request.url)
        if url.path == "/":
            return route.fulfill(status=200, body=(STATIC / "index.html").read_bytes(), content_type="text/html")
        if url.path.startswith("/static/"):
            f = STATIC / url.path[len("/static/"):]
            if f.is_file():
                return route.fulfill(status=200, body=f.read_bytes(),
                                     content_type=mimetypes.guess_type(f.name)[0] or "application/octet-stream")
            return route.fulfill(status=404, body="")
        q = {k: v[-1] for k, v in parse_qs(url.query).items()}
        body = self.answer(url.path, q) if route.request.method == "GET" else None
        if body is None:
            return route.fulfill(status=404, json={"detail": "Not Found"})
        return route.fulfill(status=200, json=body)


@pytest.fixture
def opened(browser: Browser):
    """Open a page on the stood-in server, its clock the test's; yields (page, vault, errors) for a range."""
    made = []

    def open_on(kind: str):
        vault = _Vault(kind)
        context = browser.new_context(base_url=ORIGIN, viewport={"width": 1440, "height": 900}, timezone_id="UTC",
                                      reduced_motion="reduce")
        made.append(context)
        context.route("**/*", vault.handle)
        context.route_web_socket(re.compile(r".*"), lambda ws: None)     # an open socket that says nothing
        context.add_init_script(f"try {{ localStorage.setItem('authToken', '{STAND_IN_MARKER}');"
                                f" localStorage.setItem('currentUser', {json.dumps(json.dumps(ADMIN))}); }}"
                                " catch (e) {}")
        context.add_init_script(COUNTING)
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.clock.install(time=vault.now)
        page.goto("/")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        return page, vault, errors

    yield open_on
    for context in made:
        context.close()


def _ids(page: Page) -> list:
    return rows(page).evaluate_all("rs => rs.map((r) => r.dataset.id)")


def _list_reads(page: Page) -> int:
    """The reads of the list the page started: not a read of rows by id, of newer rows, or of a count."""
    return page.evaluate("""() => window.__reads.filter((u) => {
        const q = new URL(u, location.href);
        return q.pathname === '/activity/events' && !q.searchParams.has('ids') && !q.searchParams.has('after')
            && !q.searchParams.has('count_only') && q.searchParams.get('limit') !== '1';
    }).length""")


def _read_before_the_block(page: Page, vault: _Vault, open_on: int = 0) -> datetime:
    """Two rows, one of them in the first block of the range; the list read three minutes before a block starts,
    the detail open on a row (by default the newest; 1 is the row of the block the range leaves behind), the pointer
    away from the list; then the clock stops. Returns where the list was read from."""
    old_start = _range_start(vault.kind, vault.now)
    vault.add("oldest", old_start + RANGES[vault.kind][0] / 2)        # in the block the range leaves behind
    vault.add("read", BLOCK_STARTS - timedelta(minutes=30))
    open_activity(page)
    expect(rows(page)).to_have_count(2)
    assert vault.list_reads == [old_start]
    rows(page).nth(open_on).click()
    expect(page.locator("#act-detail .act-d-pos")).to_have_text(f"{open_on + 1} of 2")
    page.mouse.move(1, 1)                                     # only the open detail holds rows back
    page.clock.pause_at(BLOCK_STARTS - timedelta(minutes=2))
    return old_start


def _signal(page: Page, rid: str):
    """The socket's word that an event was written: the page asks for it by its id, and reads the band 10 s later."""
    page.evaluate("""id => window.dispatchEvent(new CustomEvent('dockvault:activity',
                     { detail: { events: [{ id, category: 'sign_in' }] } }))""", rid)
    page.clock.run_for(1500)                                  # the fetch by id goes out


def _hold_a_new_row(page: Page, vault: _Vault) -> str:
    """A new row, written a minute before the block starts, held behind the pill."""
    new = vault.add("new", BLOCK_STARTS - timedelta(minutes=1))
    _signal(page, new["id"])
    expect(page.locator("#act-new-pill")).to_have_text("↑ 1 new event")
    assert _ids(page) == ["read", "oldest"]
    return new["id"]


def _past_the_block(page: Page, vault: _Vault):
    """The clock jumps past the block's start; the band, read again then, says the range starts there. Returns the
    new start and how many reads of the list the page had started before the jump."""
    reads, bands = _list_reads(page), page.evaluate("() => window.__bands")
    old_start = _range_start(vault.kind, vault.now)
    vault.now = BLOCK_STARTS + timedelta(seconds=5)
    new_start = _range_start(vault.kind, vault.now)
    assert new_start == old_start + RANGES[vault.kind][0]
    page.clock.pause_at(vault.now)                            # the band's read, due meanwhile, is made now
    page.wait_for_function("n => window.__bands > n", arg=bands)
    return new_start, reads


def _still_held(page: Page, reads: int, at: str = "1 of 2"):
    """Nothing moved under the reader: the list was not read again, the held row and its pill are still there, and
    the detail is where it was (``at``)."""
    assert _list_reads(page) == reads, "the band's answer read the list again under the held rows"
    pill = page.locator("#act-new-pill")
    expect(pill).to_be_visible()
    expect(pill).to_have_text("↑ 1 new event")
    assert _ids(page) == ["read", "oldest"]
    expect(page.locator("#act-detail .act-d-pos")).to_have_text(at)


@pytest.mark.parametrize("kind", ["7d", "24h"])
def test_taking_the_held_rows_reads_the_list_from_the_new_start(opened, kind):
    page, vault, errors = opened(kind)
    old_start = _read_before_the_block(page, vault)
    new_id = _hold_a_new_row(page, vault)
    new_start, reads = _past_the_block(page, vault)
    _still_held(page, reads)

    page.locator("#act-new-pill").click()
    expect(page.locator("#act-new-pill")).to_be_hidden()
    expect(rows(page)).to_have_count(2)
    assert _ids(page) == [new_id, "read"]                     # the row of the block the range left is gone
    assert vault.list_reads == [old_start, new_start]
    pane = page.locator("#act-detail")
    expect(pane).to_be_visible()
    expect(pane.locator(".act-d-pos")).to_have_text("2 of 2")
    expect(rows(page).nth(1)).to_have_attribute("aria-current", "true")    # the detail stayed on its event
    expect(rows(page).first).to_have_class(re.compile(r"\bis-new\b"))      # the taken row reads as new
    expect(page.locator("#activity-summary")).to_have_text("1–2 of 2")
    assert errors == []


@pytest.mark.parametrize("kind", ["7d", "24h"])
def test_taking_the_held_rows_keeps_the_detail_open_on_an_event_the_new_start_leaves_out(opened, kind):
    """The detail is open on the row of the block the range leaves behind. Taking the held rows reads the list from
    the new start, which leaves that row out; the detail stays open on its event all the same: the pill does not
    close it under the reader."""
    page, vault, errors = opened(kind)
    old_start = _read_before_the_block(page, vault, open_on=1)
    new_id = _hold_a_new_row(page, vault)
    new_start, reads = _past_the_block(page, vault)
    _still_held(page, reads, at="2 of 2")

    page.locator("#act-new-pill").click()
    expect(page.locator("#act-new-pill")).to_be_hidden()
    expect(rows(page)).to_have_count(2)
    assert _ids(page) == [new_id, "read"]                     # the row the detail is open on is not in the list
    assert vault.list_reads == [old_start, new_start]
    pane = page.locator("#act-detail")
    expect(pane).to_be_visible()
    expect(pane.locator(".act-d-pos")).to_have_text("Not in the list below")
    expect(pane).to_contain_text("ghost-oldest")              # still on its event
    expect(page.locator("#activity-rows tr.act-row[aria-current='true']")).to_have_count(0)
    assert errors == []


@pytest.mark.parametrize("kind", ["7d", "24h"])
def test_closing_the_detail_lets_the_held_rows_in_and_reads_the_list_from_the_new_start(opened, kind):
    page, vault, errors = opened(kind)
    old_start = _read_before_the_block(page, vault)
    new_id = _hold_a_new_row(page, vault)
    new_start, reads = _past_the_block(page, vault)
    _still_held(page, reads)

    page.locator("#act-detail .act-d-close").click()
    expect(page.locator("#act-detail")).to_be_hidden()
    expect(page.locator("#act-new-pill")).to_be_hidden()
    expect(rows(page)).to_have_count(2)
    assert _ids(page) == [new_id, "read"]
    assert vault.list_reads == [old_start, new_start]
    expect(page.locator("#activity-summary")).to_have_text("1–2 of 2")
    assert errors == []


@pytest.mark.parametrize("kind", ["7d", "24h"])
def test_with_no_row_held_the_band_reads_the_list_again_at_once(opened, kind):
    """With nothing behind the pill, the band's answer reads the list again from the new start at once, the detail
    open as it is, and the detail stays on its event."""
    page, vault, errors = opened(kind)
    old_start = _read_before_the_block(page, vault)
    _signal(page, "elsewhere")                                # an event the list does not show: nothing is held
    new_start, _ = _past_the_block(page, vault)
    expect(rows(page)).to_have_count(1)
    assert _ids(page) == ["read"]
    assert vault.list_reads == [old_start, new_start]
    expect(page.locator("#act-new-pill")).to_be_hidden()
    expect(page.locator("#act-detail .act-d-pos")).to_have_text("1 of 1")
    expect(rows(page).first).to_have_attribute("aria-current", "true")
    assert errors == []
