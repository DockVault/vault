"""The Client tasks page under Activity (static/js/client_task_admin.js) in a real browser: the page's own script and
styles on a page with the Activity header, with the app's request helper and step-up dialog stood in for. No vault
runs.

* the button shows only while the app has a handler for a task;
* the page shows the server's counts with what the apps reported beside them, the failures by code, the people not
  signed in, and the rest of the Activity page is out of sight while it is open;
* an action sends the units chosen and shows the page its answer carries, with no second request;
* the export asks for the step-up, sends the request again with the receipt, and saves the file;
* closing it (as a sign-out does) forgets what it showed.
"""

from __future__ import annotations

import json
import mimetypes
import re
import urllib.parse
from pathlib import Path

import pytest

pytestmark = pytest.mark.ui

STATIC = Path(__file__).resolve().parent.parent / "static"
ORIGIN = "http://vault.test"

PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<link rel="stylesheet" href="/static/css/client-tasks.css">
</head><body>
<div id="activity-section" class="content-section activity">
  <header class="act-head"><h2>Activity</h2><div class="act-head-tools">
    <button type="button" class="btn btn-secondary btn-sm act-client-tasks-btn"
            id="act-client-tasks" hidden>Client tasks</button></div></header>
  <div class="act-integrity" id="act-integrity" hidden></div>
  <section class="ct-admin" id="client-task-admin" aria-labelledby="ct-admin-title" hidden></section>
  <section id="act-band">The events</section>
</div>
<script src="/static/js/stand.js"></script>
<script src="/static/js/client_task_admin.js"></script>
</body></html>
"""


def _counts(**values):
    out = {s: 0 for s in ("pending", "waiting", "running", "done", "failed", "skipped", "cancelled")}
    out.update(values)
    return out


OVERVIEW = {
    "tasks": [{"key": "test.admin", "version": 1, "trigger": "admin", "scope": "user", "mode": "blocking",
               "modes": ["blocking", "background"], "says": "The tests' change.", "deadline": None,
               "counts": _counts(done=1, pending=1), "reported": _counts(done=2), "units": 2,
               "failures": [{"code": "wrap.unreadable", "units": 1}]}],
    "units": [
        {"id": "u-ann", "key": "test.admin", "version": 1, "scope": "user", "person": {"id": "p1", "username": "ann"},
         "vault": None, "state": "done", "reported_state": "done", "mode": "blocking", "items_done": 4,
         "items_total": 4, "attempts": 0, "last_error_code": None, "updated": "2026-12-09T09:00:00Z"},
        {"id": "u-ben", "key": "test.admin", "version": 1, "scope": "user", "person": {"id": "p2", "username": "ben"},
         "vault": None, "state": "pending", "reported_state": "done", "mode": "blocking", "items_done": 4,
         "items_total": 4, "attempts": 1, "last_error_code": "wrap.unreadable", "updated": "2026-12-09T09:00:00Z"},
    ],
    "unknown_units": 0, "by_vault": [],
    "by_person": [{"user_id": "p1", "username": "ann", "counts": _counts(done=1)},
                  {"user_id": "p2", "username": "ben", "counts": _counts(pending=1)}],
    "inactive": {"days": 30, "people": [{"user_id": "p2", "username": "ben", "last_sign_in": None,
                                         "units_waiting": 1},
                                        {"user_id": "p3", "username": "cara", "units_waiting": 1,
                                         "last_sign_in": "2026-11-02T09:00:00Z"}]},
}

# What the page's other scripts give it, stood in for: the list of handlers, the app's request helper (which
# proves a step-up and sends again on its own) and the step-up dialog.
STAND = """
window.API_BASE = '';
window.authToken = 'a.b.c';
window.ctCalls = [];
window.ClientTasks = { listed: () => (window.ctHandlers || []) };
window.requestStepUpReceipt = async (action) => { window.ctCalls.push(['step-up', action]); return 'R1'; };
window.apiRequest = async (path, options) => {
  const body = options && options.body ? JSON.parse(options.body) : null;
  window.ctCalls.push([(options && options.method) || 'GET', path, body]);
  const page = %s;
  if (path.startsWith('/admin/client-tasks/cancel')) {
    const after = JSON.parse(JSON.stringify(page));
    after.tasks[0].counts.cancelled = 1; after.tasks[0].counts.pending = 0;
    return { cancelled: ['u-ben'], overview: after };
  }
  return page;
};
""" % json.dumps(OVERVIEW)
# The headers a request of the session sends, from the app itself (static/js/app.js).
_APP = (STATIC / "js" / "app.js").read_text(encoding="utf-8")
_HEADERS = _APP.index("function authHeaders(token) {")
STAND += _APP[_HEADERS:_APP.index("\n}\n", _HEADERS) + 3]


class Stand:
    def __init__(self):
        self.exports = []

    def handle(self, route):
        url = urllib.parse.urlsplit(route.request.url)
        if f"{url.scheme}://{url.netloc}" != ORIGIN:
            route.abort()
            return
        if url.path == "/":
            route.fulfill(status=200, body=PAGE, headers={"Content-Type": "text/html"})
        elif url.path == "/static/js/stand.js":
            route.fulfill(status=200, body=STAND, headers={"Content-Type": "text/javascript"})
        elif url.path.startswith("/static/"):
            file = STATIC / url.path[len("/static/"):]
            ctype = mimetypes.guess_type(str(file))[0] or "application/octet-stream"
            route.fulfill(status=200, body=file.read_bytes(), headers={"Content-Type": ctype})
        elif url.path == "/admin/client-tasks/export":
            receipt = route.request.headers.get("x-second-factor")
            self.exports.append(receipt)
            if not receipt:
                route.fulfill(status=403, json={"detail": {"second_factor_required": True,
                                                           "action": "admin.client_task.force",
                                                           "reason": "step_up_required", "methods": ["password"]}})
            else:
                route.fulfill(status=200, body="task,version\r\ntest.admin,1\r\n",
                              headers={"Content-Type": "text/csv",
                                       "Content-Disposition": "attachment; filename=client-tasks-1.csv"})
        else:
            route.fulfill(status=404, json={"detail": "Not Found"})


def _open(browser, handlers):
    context = browser.new_context(base_url=ORIGIN, viewport={"width": 1280, "height": 900}, accept_downloads=True)
    stand = Stand()
    context.route("**/*", stand.handle)
    if handlers:
        context.add_init_script("window.ctHandlers = [{ key: 'test.admin', version: 1, routes: [] }];")
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto("/")
    return context, page, stand, errors


def test_with_no_handler_the_button_stays_hidden_and_the_page_never_opens(browser):
    context, page, _stand, errors = _open(browser, handlers=False)
    try:
        assert page.locator("#act-client-tasks").is_hidden()
        page.evaluate("ClientTaskAdmin.open()")
        assert page.locator("#client-task-admin").is_hidden()
        assert page.evaluate("window.ctCalls") == [] and errors == []
    finally:
        context.close()


def test_the_page_shows_the_servers_counts_acts_on_the_chosen_and_exports_with_the_step_up(browser):
    context, page, stand, errors = _open(browser, handlers=True)
    try:
        page.locator("#act-client-tasks").click()
        box = page.locator("#client-task-admin")
        box.locator(".ct-admin-task").wait_for()
        assert page.locator("#act-band").is_hidden()                 # the rest of Activity is out of sight
        rows = box.locator(".ct-admin-task table").first.locator("tbody tr")
        assert rows.nth(0).inner_text().split("\t") == ["Not started", "1", "0"]
        assert rows.nth(3).inner_text().split("\t") == ["Done", "1", "2"]
        assert "wrap.unreadable: 1" in box.locator(".ct-admin-failures").inner_text()
        assert "ben" in box.locator(".ct-admin-inactive").inner_text()
        assert "Never" in box.locator(".ct-admin-inactive").inner_text()
        # Days and times as everywhere else, never as the server writes them.
        assert "09:00:00Z" not in box.inner_text()
        for place in (".ct-admin-units tbody tr", ".ct-admin-inactive"):
            assert "2026" in box.locator(place).first.inner_text(), place
        assert page.evaluate("window.ctCalls") == [["GET", "/admin/client-tasks?inactive_days=30", None]]

        box.locator('input.ct-admin-pick[data-unit="u-ben"]').check()
        page.once("dialog", lambda d: d.accept())
        box.get_by_role("button", name="Cancel the chosen").click()
        page.wait_for_function("document.querySelector('.ct-admin-message').textContent === 'Done.'")
        calls = page.evaluate("window.ctCalls")
        assert calls[1] == ["POST", "/admin/client-tasks/cancel", {"key": "test.admin", "version": 1,
                                                                    "unit_ids": ["u-ben"], "inactive_days": 30}]
        assert len(calls) == 2                                      # the answer carried the page
        assert box.locator(".ct-admin-task table").first.locator("tbody tr").nth(6).inner_text().split("\t") == [
            "Cancelled", "1", "0"]

        with page.expect_download() as got:
            box.get_by_role("button", name="Export CSV").click()
        assert got.value.suggested_filename == "client-tasks-1.csv"
        assert stand.exports == [None, "R1"]
        assert page.evaluate("window.ctCalls")[-1] == ["step-up", "admin.client_task.force"]

        page.evaluate("ClientTaskAdmin.close()")
        assert box.is_hidden() and box.inner_text() == "" and page.evaluate("ClientTaskAdmin.state()") is None
        assert page.locator("#act-band").is_visible()
        assert errors == []
    finally:
        context.close()


# The vault's own styles in the order of its page; of the two looks the one of today.
STYLES = [href for href in re.findall(r'<link rel="stylesheet" href="(/static/css/[a-z0-9_-]+\.css)',
                                      (STATIC / "index.html").read_text(encoding="utf-8"))
          if not href.endswith("/redesign.css")]
# What of the page ends outside the window, but for what a box of its own scrolls into sight.
OUTSIDE = """() => [...document.querySelectorAll('#client-task-admin *')].filter((one) => one.checkVisibility()
    && !one.closest('.sr-only') && !(one.parentElement.closest('.ct-admin-scroll'))
    && one.getBoundingClientRect().right > document.documentElement.clientWidth + .5)
    .map((one) => `${one.tagName} ${one.className}`)"""


@pytest.mark.parametrize("width", [390, 768])
def test_nothing_of_the_page_ends_outside_the_window_and_a_wide_table_scrolls(browser, width):
    """On a phone the page was twice as wide as the window, and the button back to Activity was not to be seen.
    Mutations: a table without its box, and a column of the page that grows with what is in it: each caught."""
    context, page, _stand, errors = _open(browser, handlers=True)
    try:
        page.set_viewport_size({"width": width, "height": 844})
        for style in STYLES:
            page.add_style_tag(url=style)
        page.evaluate("() => { document.documentElement.dataset.ui = 'v2';"
                      " document.getElementById('activity-section').classList.add('active'); }")
        page.locator("#act-client-tasks").click()
        box = page.locator("#client-task-admin")
        box.locator(".ct-admin-task").wait_for()
        assert page.evaluate(OUTSIDE) == []
        assert page.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth") <= 0
        units = box.locator(".ct-admin-units .ct-admin-scroll")
        if width == 390:
            assert units.evaluate("(one) => one.scrollWidth > one.clientWidth + 100")
            assert units.locator("tbody tr").first.bounding_box()["height"] < 64, "a unit takes more than a line"
        below = box.locator(".ct-admin-units .ct-admin-actions").bounding_box()["y"]
        table = units.bounding_box()
        assert below - table["y"] - table["height"] >= 8, "the buttons stand on the table"
        last = units.locator("th").last
        last.scroll_into_view_if_needed()
        seen = last.bounding_box()
        assert seen["x"] >= 0 and seen["x"] + seen["width"] <= width
        assert errors == []
    finally:
        context.close()


@pytest.mark.parametrize("units,counts,task,words", [
    (0, {}, {}, "Nobody has this change yet. It begins by itself, and people go on working meanwhile."),
    (1, {"done": 1}, {}, "It ran for 1 person and is done. It begins by itself, and people go on working meanwhile."),
    (12, {"done": 12}, {"trigger": "admin", "mode": "blocking"},
     "It ran for 12 people and is done for all of them. An administrator starts it, and people wait until it is done."),
    (1, {"waiting": 1}, {}, "It runs for 1 person and is not done yet. It begins by itself, and people go on working "
     "meanwhile."),
    (12, {"done": 9, "running": 1, "failed": 1, "skipped": 1}, {"scope": "vault"},
     "It runs for 12 vaults and is done for 9 of them. It failed for 1. It is left out for 1. It begins by itself, and "
     "people go on working meanwhile."),
    (3, {"pending": 2, "cancelled": 1}, {"trigger": "consent", "deadline": {"days": 14, "then_blocking": True}},
     "It runs for 3 people and is not done for any of them yet. It is left out for 1. Everybody is asked before it "
     "begins, and people go on working meanwhile. After 14 days it can no longer be put off."),
], ids=["nobody", "one, done", "all done", "one, waiting", "some done", "none done"])
def test_a_change_is_told_in_words_for_how_many_it_runs_and_how_far_it_is(browser, units, counts, task, words):
    """It said "notes.encrypt version 1; started by: product; for each: user; mode: background". Mutations: the line of
    before, and a count that leaves out who failed: each caught."""
    page_now = {**OVERVIEW, "units": [], "by_person": [], "tasks": [{
        **OVERVIEW["tasks"][0], "trigger": "product", "mode": "background", "failures": [], **task,
        "counts": _counts(**counts), "units": units}]}
    context, page, _stand, errors = _open(browser, handlers=True)
    try:
        page.evaluate("(now) => { window.apiRequest = async () => now; }", page_now)
        page.locator("#act-client-tasks").click()
        block = page.locator(".ct-admin-task")
        assert block.locator("h4").inner_text() == "The tests' change."
        assert block.locator("h4 + p").inner_text() == words
        # An administrator has nothing to start where it begins by itself.
        assert block.locator(".ct-admin-start").count() == (1 if task.get("trigger") == "admin" else 0)
        texts = page.locator("#client-task-admin").inner_text()
        assert "test.admin" not in texts and ";" not in texts
        assert errors == []
    finally:
        context.close()
