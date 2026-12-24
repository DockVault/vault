"""UI — the Activity page: the summary band, the events list and its detail, wide and on a phone.

Logs in as a THROWAWAY admin, so a skin or preference stored on the shared account cannot change the page."""
import csv

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import open_drawer
from conftest import unique

pytestmark = pytest.mark.ui


@pytest.fixture
def activity_admin(admin):
    u = admin.create_user(role="admin")
    yield u
    admin.delete_user(u["id"])


def _login(page: Page, user, width=1280, height=900):
    page.set_viewport_size({"width": width, "height": height})
    page.goto("/")
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _open_activity(page: Page):
    open_drawer(page)   # on a phone; the menu button collapses the rail on a wide screen
    page.click('.sidebar-item[data-section="activity"]')
    expect(page.locator("#activity-section")).to_be_visible(timeout=10000)


def test_the_activity_page_is_for_administrators_only(page: Page, admin, temp_user):
    _login(page, temp_user)
    expect(page.locator('.sidebar-item[data-section="activity"]')).to_be_hidden()


def _filter_by_person(page: Page, name):
    """Type a name into the filter panel's Person field: free text is a "contains" match."""
    page.click("#act-filter-btn")
    field = page.locator("#act-fp-user")
    expect(field).to_be_visible()
    field.fill(name)
    field.press("Enter")


def test_the_band_counts_and_filters_the_list(page: Page, anon, activity_admin):
    anon.post("/auth/login", json={"username": unique("ghost"), "password": "not-it-1"})
    _login(page, activity_admin)
    _open_activity(page)
    failed = page.locator("#act-p-signin .act-signin-row").nth(1)
    expect(failed).to_contain_text("Failed", timeout=10000)
    assert int(failed.locator(".act-rank-count").inner_text().replace(",", "")) >= 1
    page.click("#act-p-time .act-key-btn[data-fkey=key-bad]")          # the "failed or refused" key
    expect(page.locator("#act-chips")).to_contain_text("Status: Failed or refused")
    expect(page.locator("#activity-rows tr.act-row").first).to_contain_text("Failed", timeout=10000)


def test_events_filter_by_user_and_open_a_row(page: Page, anon, activity_admin):
    name = unique("ghost")
    anon.post("/auth/login", json={"username": name, "password": "not-it-1"})
    _login(page, activity_admin)
    _open_activity(page)
    _filter_by_person(page, name)
    rows = page.locator("#activity-rows tr.act-row")
    expect(rows).to_have_count(1, timeout=10000)
    expect(page.locator("#activity-summary")).to_have_text("1–1 of 1")
    expect(page.locator("#act-chips")).to_contain_text(f"Person contains: {name}")
    page.keyboard.press("Escape")                                           # closes the filter panel
    rows.first.click()
    pane = page.locator("#act-detail")
    expect(pane).to_be_visible()
    expect(pane).to_contain_text("Sign-in failed")
    expect(pane).to_contain_text("POST /auth/login")
    expect(pane).to_contain_text(name)
    page.keyboard.press("Escape")
    expect(pane).to_be_hidden()


def test_an_open_events_recheck_reads_only_its_own_instant(page: Page, anon, activity_admin, admin):
    """When the list is read again with an event open, the page asks whether that event still matches with the
    list's filters and the range narrowed to the event's own instant (to the millisecond after it): over archived
    days the server then reads only the part that holds it, not every archived day of the range."""
    import json
    from datetime import datetime, timedelta, timezone
    from urllib.parse import parse_qs, urlparse
    name = unique("ghost")
    anon.post("/auth/login", json={"username": name, "password": "not-it-1"})
    _login(page, activity_admin)
    _open_activity(page)
    _filter_by_person(page, name)
    rows = page.locator("#activity-rows tr.act-row")
    expect(rows).to_have_count(1, timeout=10000)
    page.keyboard.press("Escape")
    rows.first.click()
    expect(page.locator("#act-detail")).to_be_visible()
    ts = admin.get("/activity/events", params={"user": name, "user_match": "exact"}).json()["events"][0]["timestamp"]
    open_id = rows.first.get_attribute("data-id")
    # Paused, so no live event reads the list again while the check is awaited. A paused page still reads with
    # ids: it counts the events it keeps (count_only, their ids), so the check is told apart by its own id.
    page.locator("#act-pause").click()
    expect(page.locator("#act-pause")).to_have_attribute("aria-pressed", "true")

    def asked_by(r):
        # A list read with a typed filter (the person here) goes as a POST with the filters in its body.
        if r.method == "POST":
            return {k: v if isinstance(v, list) else [v] for k, v in json.loads(r.post_data or "{}").items()}
        return parse_qs(urlparse(r.url).query)

    def is_recheck(r):
        if "/activity/events" not in r.url:
            return False
        asked = asked_by(r)
        return "count_only" not in asked and asked.get("ids") == [open_id]

    with page.expect_request(is_recheck) as recheck:
        page.click("#act-range [data-range='30d']")         # the page opens on 7 days
    asked = asked_by(recheck.value)
    moment = datetime.fromisoformat(ts).astimezone(timezone.utc)
    end = moment.replace(microsecond=moment.microsecond // 1000 * 1000) + timedelta(milliseconds=1)
    assert asked["from_date"] == [ts], asked
    assert asked["to_date"] == [end.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"], asked
    assert asked["user"] == [name] and len(asked["ids"]) == 1, asked
    expect(page.locator("#act-detail")).to_be_visible()
    expect(page.locator("#act-detail")).to_contain_text(name)


def test_on_a_phone_the_filters_are_a_sheet_and_results_are_rows(page: Page, anon, activity_admin):
    name = unique("ghost")
    anon.post("/auth/login", json={"username": name, "password": "not-it-1"})
    _login(page, activity_admin, width=390, height=844)
    _open_activity(page)
    expect(page.locator("#act-table")).to_be_hidden()
    page.click("#act-filter-btn")
    sheet = page.locator("#act-filter-modal")
    expect(sheet).to_be_visible()
    page.fill("#act-fp-user", name)
    page.locator("#act-fp-user").press("Enter")
    expect(page.locator("#act-fp-done")).to_have_text("Show 1 event", timeout=10000)
    page.click("#act-fp-done")
    expect(sheet).to_be_hidden()
    expect(page.locator("#act-filter-label")).to_have_text("Filters 1")
    expect(page.locator("#activity-cards .act-card")).to_have_count(1, timeout=10000)
    assert page.evaluate("() => document.documentElement.scrollWidth") <= 391


def test_the_filter_panel_closes_on_a_click_elsewhere(page: Page, activity_admin):
    _login(page, activity_admin)
    _open_activity(page)
    page.click("#act-filter-btn")
    expect(page.locator("#act-filter-panel")).to_be_visible()
    expect(page.locator("#act-filter-btn")).to_have_attribute("aria-expanded", "true")
    # The panel ignores clicks elsewhere for its first 60 ms, so the click that opened it cannot close
    # it again; a person cannot click twice that fast, a test can.
    page.wait_for_timeout(200)
    page.click("#activity-section h2")                                   # a click elsewhere closes it
    expect(page.locator("#act-filter-panel")).to_be_hidden()
    expect(page.locator("#act-filter-btn")).to_have_attribute("aria-expanded", "false")


def test_the_events_export_downloads_the_rows_that_match(page: Page, anon, activity_admin):
    name = unique("ghost")
    anon.post("/auth/login", json={"username": name, "password": "not-it-1"})
    _login(page, activity_admin)
    _open_activity(page)
    _filter_by_person(page, name)
    expect(page.locator("#activity-rows tr.act-row")).to_have_count(1, timeout=10000)
    page.keyboard.press("Escape")
    page.click("#activity-export")
    with page.expect_download() as dl:
        page.click('[data-activity-export="csv"]')
    path = dl.value.path()
    with open(path, encoding="utf-8", newline="") as f:
        table = list(csv.reader(f))
    assert dl.value.suggested_filename.startswith("activity-") and dl.value.suggested_filename.endswith(".csv")
    # The header and the one row: the closing lines (the audit chain's head once the log is sealed) start with "#".
    rows = [row for row in table if row and not row[0].startswith("#")]
    assert len(rows) == 2 and name in rows[1]
    expect(page.locator(".toast").last).to_contain_text("Exported 1 event")


def test_an_export_the_server_refuses_says_why(page: Page, activity_admin):
    """An export the server could not record in the audit log is refused (503): the page says the
    server's reason rather than a bare status number. The refusal is served here."""
    reason = "The export could not be recorded in the audit log, so it was not made. Try again shortly."
    page.route("**/activity/export", lambda route: route.fulfill(status=503, json={"detail": reason}))
    _login(page, activity_admin)
    _open_activity(page)
    expect(page.locator("#activity-rows tr.act-row").first).to_be_visible(timeout=15000)
    page.click("#activity-export")
    page.click('[data-activity-export="csv"]')
    expect(page.locator(".toast").last).to_contain_text(f"Export failed: {reason}")


def test_an_export_that_breaks_off_is_said_so_and_saves_nothing(page: Page, activity_admin):
    """The vault ends the connection part-way (app/core/true_end.py). The page saved what had come and gave the count
    the answer's headers named."""
    _login(page, activity_admin)
    _open_activity(page)
    expect(page.locator("#activity-rows tr.act-row").first).to_be_visible(timeout=15000)
    downloads = []
    page.on("download", lambda d: downloads.append(d))
    page.evaluate("""() => {
        const real = window.fetch;
        window.fetch = (url, opts) => !String(url && url.url || url).includes('/activity/export') ? real(url, opts)
            : Promise.resolve(new Response(new ReadableStream({
                start(c) { c.enqueue(new TextEncoder().encode('Time,Event\\n')); },
                pull(c) { c.error(new TypeError('network error')); },
            }), { headers: { 'X-Export-Total': '60000', 'X-Export-Rows': '60000' } }));
    }""")
    page.click("#activity-export")
    page.click('[data-activity-export="csv"]')
    expect(page.locator(".toast").last).to_contain_text(
        "Export failed: it stopped before it was complete. Nothing was saved.")
    page.wait_for_timeout(500)
    assert downloads == []


def test_an_event_the_server_records_on_its_own_is_by_the_system(page: Page, activity_admin):
    """A file deleted at its expiry has no one behind it: the page says System, not Unknown, which
    stays for a row whose actor is simply not recorded. The events are served here, so the test does
    not wait for the sweep."""
    import json

    def event(action, label, automatic):
        return {"id": action, "timestamp": "2026-09-26T12:00:00+00:00", "action": action, "label": label,
                "category": "files", "severity": "info", "automatic": automatic, "status": "success",
                "channel": None, "username": None, "temp_credential_id": None, "ip_address": None,
                "method": None, "endpoint": None, "user_agent": None, "resource_type": "file",
                "resource_id": action, "details": {}, "error_message": None,
                "names": {"vault": None, "item": None}}

    body = json.dumps({"events": [event("file_expired", "File deleted at its expiry", True),
                                  event("file_download", "File download started", False)],
                       "next_cursor": None, "total": 2})
    page.route(lambda url: "/activity/events" in url,
               lambda route: route.fulfill(status=200, content_type="application/json", body=body))
    _login(page, activity_admin)
    _open_activity(page)
    rows = page.locator("#activity-rows tr.act-row")
    expect(rows).to_have_count(2, timeout=10000)
    expect(rows.nth(0).locator("td").nth(2)).to_have_text("System")
    expect(rows.nth(1).locator("td").nth(2)).to_have_text("Unknown")
