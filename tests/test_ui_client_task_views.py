"""The standard view, the header indicator and the progress panel of the changes the browser makes to the person's
stored data (static/js/client_task_views.js), in a real browser, in both skins.

The page is the repository's own static/ tree, served in the browser through its request routing, with a stand-in
for the API: no vault runs. The shipped client_tasks.js is served with two handlers of the tests' own listed
between its marker lines (one that moves four items, one that always fails), so the runner the app starts at
sign-in runs them as it would run real ones, and its sign-out clears them. The page names the hash of each script, and
the browser refuses one that differs, so the page served with those handlers names the hash of the script as served.

* With no task listed (and with an older server that answers 404), the page is the page without the client-task
  scripts: the same document and the same picture, and the one GET is the only request added.
* Each state: a task that asks ("Do it now" / "Later"), one waiting for an unlock (and the person who cannot
  unlock), one running "n of m", one that failed, one that failed three times in a row, one this app has no handler
  for, and one whose need this app cannot meet. The standard view shows only while a task holds the person; every
  state offers the progress panel, account recovery and sign out: on the view while it shows, and otherwise
  through the indicator and its panel.
* The escapes do what they say: the panel opens over the view, account recovery opens the encryption key dialog
  over it, and sign out signs out and takes the views away.

Owed: both skins against a live stack (the item's tasks are listed by the server there, not by this stand-in).
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import re
import urllib.parse
from pathlib import Path

import pytest
from playwright.sync_api import expect

from _page_session import STAND_IN_MARKER

pytestmark = pytest.mark.ui

STATIC = Path(__file__).resolve().parent.parent / "static"
ORIGIN = "http://vault.test"
USER = {"id": "11111111-1111-4111-8111-111111111111", "username": "ada", "role": "user", "email": None,
        "is_active": True}
SKINS = ("v2", "v1")
BEGIN = "// @@ begin client task handlers\n"
END = "// @@ end client task handlers\n"
CLIENT_TASK_TAGS = re.compile(r'^.*(client-tasks[.]css|client_tasks[.]js|client_task_views[.]js).*\n', re.M)

HANDLERS = """
async function ctTestItems(ctx) {
    const from = ctx.cursor && Number.isInteger(ctx.cursor.at) ? ctx.cursor.at : 0;
    for (let n = from; n < 4; n++) {
        await ctx.item({ write: () => ctx.call('PUT', `/test/items/${n}`, { n }), readBack: async () => true,
            cursor: { at: n + 1 }, itemsDone: n + 1, itemsTotal: 4 });
        if (window.ctHold) await window.ctHold;
    }
}
async function ctTestFails(ctx) {
    ctx.fail('wrap.unreadable');
}
"""
ENTRIES = ("    { key: 'test.items', version: 1, routes: ['PUT /test/items/{n}'], run: ctTestItems },\n"
           "    { key: 'test.fails', version: 1, routes: ['PUT /test/items/{n}'], run: ctTestFails },\n")


def _with_handlers() -> tuple[bytes, bytes]:
    """client_tasks.js with the tests' handlers listed, and the page that names that script's hash."""
    script = (STATIC / "js" / "client_tasks.js").read_bytes()
    text = script.decode("utf-8")
    assert text.count("'use strict';\n") >= 1 and text.count(BEGIN) == 1
    changed = text.replace("'use strict';\n", "'use strict';\n" + HANDLERS, 1).replace(BEGIN, BEGIN + ENTRIES, 1)
    changed = changed.encode("utf-8")
    page = (STATIC / "index.html").read_bytes()
    shipped, served = (b"sha384-" + base64.b64encode(hashlib.sha384(b).digest()) for b in (script, changed))
    assert page.count(shipped) == 1, "index.html does not name client_tasks.js by its hash"
    return changed, page.replace(shipped, served)


def _unit(**changes):
    unit = {"id": "u1", "key": "test.items", "version": 1, "trigger": "product", "scope": "user", "mode": "blocking",
            "needs": [], "access_before_done": "old-way", "text": {"says": "", "why": "", "meanwhile": ""},
            "state": "pending", "cursor": None, "items_done": 0, "items_total": None, "attempts": 0,
            "generation": None, "vault_id": None, "consented_at": None}
    unit.update(changes)
    return unit


class Stand:
    """The API's stand-in: the page's requests, answered from what the test lists."""

    def __init__(self, mine=None, fail_attempts=None, without_client_tasks=False, handlers=True):
        self.mine = mine if mine is not None else {"status": 200, "data": {"tasks": [], "lease_seconds": 120}}
        self.fail_attempts = fail_attempts
        self.without_client_tasks = without_client_tasks
        self.handlers = handlers
        self.requests = []

    def _static(self, route, path):
        file = STATIC / ("index.html" if path == "/" else path[len("/static/"):])
        if not file.is_file():
            route.fulfill(status=404, body="")
            return
        body = file.read_bytes()
        if self.handlers and path in ("/", "/static/js/client_tasks.js"):
            body = _with_handlers()[path == "/"]
        if path == "/" and self.without_client_tasks:
            body = CLIENT_TASK_TAGS.sub("", body.decode("utf-8")).encode("utf-8")
        ctype = mimetypes.guess_type(str(file))[0] or "application/octet-stream"
        route.fulfill(status=200, body=body, headers={"Content-Type": ctype, "Cache-Control": "no-store"})

    def _progress(self, route, body):
        state = body.get("state")
        if state == "failed" and self.fail_attempts is not None:
            task = {"state": "failed", "attempts": self.fail_attempts, "mode": "blocking"}
        else:
            task = {"state": state, "items_done": body.get("items_done"), "items_total": body.get("items_total")}
        route.fulfill(status=200, json={"mismatch": False, "dropped_to_background": False, "task": task})

    def handle(self, route):
        url = urllib.parse.urlsplit(route.request.url)
        if f"{url.scheme}://{url.netloc}" != ORIGIN:
            route.abort()
            return
        path = url.path
        if path == "/" or path.startswith("/static/"):
            self._static(route, path)
            return
        method = route.request.method
        self.requests.append(f"{method} {path}")
        if path == "/users/me" and method == "GET":
            route.fulfill(status=200, json=USER)
        elif path == "/client-tasks/mine":
            route.fulfill(status=self.mine["status"], json=self.mine["data"])
        elif re.fullmatch(r"/client-tasks/[^/]+/lease", path):
            route.fulfill(status=200, json={"lease": "L1", "lease_until": "2026-12-09T12:00:00", "lease_seconds": 120})
        elif re.fullmatch(r"/client-tasks/[^/]+/progress", path):
            self._progress(route, json.loads(route.request.post_data or "{}"))
        elif path.startswith("/test/items/"):
            route.fulfill(status=200, json={})
        elif path in ("/vaults", "/notifications", "/ecc/keys/invites"):
            route.fulfill(status=200, json=[])
        else:
            route.fulfill(status=404, json={"detail": "Not Found"})


def _open(browser, skin, stand, hold=False):
    context = browser.new_context(base_url=ORIGIN, viewport={"width": 1280, "height": 800})
    context.route("**/*", stand.handle)
    # The page only: the sandboxed frames it opens (a file shown in a frame) have no storage of their own.
    context.add_init_script(
        "if (window.top === window) {"
        f"localStorage.setItem('authToken', '{STAND_IN_MARKER}');"
        f"localStorage.setItem('currentUser', {json.dumps(json.dumps(USER))});"
        f"localStorage.setItem('ui', {json.dumps(skin)});"
        + ("window.ctHold = new Promise((resolve) => { window.ctRelease = resolve; });" if hold else "") + "}")
    page = context.new_page()
    page.errors = []
    page.on("pageerror", lambda e: page.errors.append(str(e)))
    page.goto("/")
    expect(page.locator("#dashboard-screen")).to_have_class(re.compile(r"\bactive\b"), timeout=15000)
    assert page.evaluate("document.getElementById('skin-v1').disabled") is (skin != "v1")
    assert page.evaluate("document.getElementById('skin-v2').disabled") is (skin == "v1")
    return context, page


def _settled(page, stand):
    """Wait until the runner's list was asked for and the runner has nothing under way."""
    page.wait_for_function("() => typeof ClientTasks === 'undefined' || !ClientTasks.state().running", timeout=10000)
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(300)


@pytest.fixture
def opened(browser):
    made = []

    def open_(skin, stand, hold=False):
        context, page = _open(browser, skin, stand, hold)
        made.append(context)
        return page

    yield open_
    for context in made:
        context.close()


VIEW = "#client-task-view"
INDICATOR = "#client-task-indicator"
PANEL = "#client-task-panel"


def _escapes_on_the_view(page):
    view = page.locator(VIEW)
    expect(view).to_be_visible()
    for action, label in (("panel", "Show progress"), ("recovery", "Account recovery"), ("sign-out", "Sign out")):
        expect(view.locator(f".ct-escapes [data-action='{action}']")).to_have_text(label)
        expect(view.locator(f".ct-escapes [data-action='{action}']")).to_be_visible()
    # The panel opens over the view.
    view.locator(".ct-escapes [data-action='panel']").click()
    panel = page.locator(PANEL)
    expect(panel).to_be_visible()
    assert page.evaluate("""() => {
        const p = document.getElementById('client-task-panel').getBoundingClientRect();
        const top = document.elementFromPoint(p.left + p.width / 2, p.top + p.height / 2);
        return !!top && !!top.closest('#client-task-panel');
    }""")
    page.locator(f"{PANEL} [data-action='close-panel']").click()
    expect(panel).to_have_count(0)


def _escapes_through_the_indicator(page):
    expect(page.locator(VIEW)).to_have_count(0)
    chip = page.locator(f"#dashboard-screen .navbar-menu > {INDICATOR}")
    expect(chip).to_be_visible()
    chip.click()
    panel = page.locator(PANEL)
    expect(panel).to_be_visible()
    for action, label in (("recovery", "Account recovery"), ("sign-out", "Sign out")):
        expect(panel.locator(f".ct-escapes [data-action='{action}']")).to_have_text(label)
        expect(panel.locator(f".ct-escapes [data-action='{action}']")).to_be_visible()
    return panel


# ------------------------------------------------------------------------------------------ nothing to show


def _picture(page):
    page.mouse.move(0, 799)
    # Laid out and drawn once more from the start: a card that rests between two pixels can be drawn a pixel up or
    # down, by the order in which its parts first appeared, which changes from one load to the next.
    page.evaluate("""async () => {
        const frame = () => new Promise((resolve) => requestAnimationFrame(() => resolve()));
        await document.fonts.ready;
        document.body.style.display = 'none';
        await frame(); await frame();
        document.body.style.removeProperty('display');
        await frame(); await frame();
    }""")
    return page.screenshot(animations="disabled", caret="hide")


# Two pictures of one page can differ by a shade on a rounded corner, where the browser smooths the edge (seen: three
# pixels of 1280 x 800, by at most 13 of 255). So a few pixels may differ by SHADE at most: many that do are a surface
# in another of the skins' own colours, some of which are closer together than that.
SHADE = 16
A_FEW = 32


def _pixels_that_differ(browser, one: bytes, other: bytes) -> tuple:
    """(how many pixels of the two pictures differ at all, how many by more than SHADE in any colour); every one for
    both, when the sizes differ."""
    page = browser.new_page()
    try:
        return page.evaluate("""async ([one, other, shade]) => {
            const read = async (b64) => {
                const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
                const bitmap = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
                const ctx = new OffscreenCanvas(bitmap.width, bitmap.height).getContext('2d');
                ctx.drawImage(bitmap, 0, 0);
                return ctx.getImageData(0, 0, bitmap.width, bitmap.height);
            };
            const [a, b] = [await read(one), await read(other)];
            if (a.width !== b.width || a.height !== b.height) return [a.width * a.height, a.width * a.height];
            let any = 0, far = 0;
            for (let i = 0; i < a.data.length; i += 4) {
                const most = Math.max(...[0, 1, 2].map((c) => Math.abs(a.data[i + c] - b.data[i + c])));
                if (most > 0) any += 1;
                if (most > shade) far += 1;
            }
            return [any, far];
        }""", [base64.b64encode(one).decode("ascii"), base64.b64encode(other).decode("ascii"), SHADE])
    finally:
        page.close()


def _where_it_stands(page):
    """What the repaint before a picture would hide: where the keyboard is, and how far the page is scrolled."""
    return page.evaluate("""() => {
        const at = document.activeElement;
        const root = document.scrollingElement;
        return [at ? `${at.tagName} ${at.id} ${at.className}` : '', root.scrollLeft, root.scrollTop];
    }""")


def _document(page):
    """The page's body, without the button of the Activity page that opens the list of tasks: it shows as soon as the
    app has a handler for one, whether or not anybody has a task (test_client_task_admin.py holds it)."""
    return page.evaluate("""() => {
        const copy = document.body.cloneNode(true);
        copy.querySelector('#act-client-tasks').remove();
        copy.querySelectorAll('script').forEach((s) => s.remove());
        // The lines of the two script tags leave their indentation behind: text that is only whitespace is not
        // compared.
        const walker = document.createTreeWalker(copy, NodeFilter.SHOW_TEXT);
        const blank = [];
        while (walker.nextNode()) if (!walker.currentNode.nodeValue.trim()) blank.push(walker.currentNode);
        blank.forEach((t) => t.remove());
        return copy.outerHTML;
    }""")


@pytest.mark.parametrize("skin", SKINS)
@pytest.mark.parametrize("answer", [
    {"status": 200, "data": {"tasks": [], "lease_seconds": 120}},
    {"status": 404, "data": {"detail": "Not Found"}},
], ids=["no-task", "older-server"])
def test_with_no_task_the_page_is_the_page_without_the_client_task_scripts(browser, opened, skin, answer):
    before_stand = Stand(without_client_tasks=True, handlers=False)
    before = opened(skin, before_stand)
    _settled(before, before_stand)
    assert before.evaluate("typeof ClientTasks") == "undefined"
    after_stand = Stand(mine=answer, handlers=False)
    after = opened(skin, after_stand)
    _settled(after, after_stand)
    assert after.evaluate("typeof ClientTasks") == "object" and after.evaluate("typeof ClientTaskViews") == "object"

    assert _document(after) == _document(before)
    assert _where_it_stands(after) == _where_it_stands(before)
    differ, far = _pixels_that_differ(browser, _picture(after), _picture(before))
    assert far == 0 and differ <= A_FEW, f"{differ} pixels differ, {far} of them by more than {SHADE}"
    # The page polls on timers of its own, so the requests are compared as kinds: the one GET is the only new one,
    # sent once, and nothing else of the client tasks is asked.
    assert set(after_stand.requests) == set(before_stand.requests) | {"GET /client-tasks/mine"}
    assert [r for r in after_stand.requests if "/client-tasks" in r] == ["GET /client-tasks/mine"]
    for page in (before, after):
        assert page.locator(f"{VIEW}, {INDICATOR}, {PANEL}").count() == 0
    assert after.errors == before.errors


# ---------------------------------------------------------------------------------------------- each state


@pytest.mark.parametrize("skin", SKINS)
def test_a_task_that_asks_shows_do_it_now_and_later(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(trigger="consent", mode="background", text={
        "says": "DockVault adds a newer kind of key to your account.", "why": "Newer apps read it.",
        "meanwhile": "Everything keeps working."})]}})
    page = opened(skin, stand)
    _settled(page, stand)
    view = page.locator(VIEW)
    expect(view).to_have_attribute("data-kind", "asking")
    expect(view.locator(".ct-view-title")).to_have_text("DockVault adds a newer kind of key to your account.")
    expect(view.locator(".ct-why")).to_have_text("Newer apps read it.")
    expect(view.locator(".ct-meanwhile")).to_have_text("Everything keeps working.")
    expect(view.locator(".ct-actions [data-action='now']")).to_have_text("Do it now")
    expect(view.locator(".ct-actions [data-action='later']")).to_have_text("Later")
    assert not any("/lease" in r for r in stand.requests)
    _escapes_on_the_view(page)

    view.locator("[data-action='later']").click()
    expect(view).to_have_count(0)
    expect(page.locator(INDICATOR)).to_have_attribute("data-tone", "asking")
    panel = _escapes_through_the_indicator(page)
    panel.locator("[data-action='now']").click()
    expect(page.locator(INDICATOR)).to_have_count(0, timeout=10000)
    expect(panel.locator(".ct-row-status")).to_have_text("Done.")
    assert "POST /client-tasks/u1/lease" in stand.requests
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS)
def test_the_keyboard_stays_on_its_own_tasks_button_when_the_panel_is_drawn_again(opened, skin):
    """Three tasks, each with a "Do it now". One starts while the keyboard is on the second's: it had moved to the first
    one's, and Enter would have started that."""
    asks = {"trigger": "consent", "mode": "background"}
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(id=f"u{n}", **asks) for n in (1, 2, 3)]}})
    page = opened(skin, stand)
    _settled(page, stand)
    for n in (1, 2, 3):
        page.locator(f"{VIEW} [data-action='later'][data-task='u{n}']").click()
    expect(page.locator(VIEW)).to_have_count(0)
    page.locator(INDICATOR).click()
    panel = page.locator(PANEL)
    expect(panel.locator("[data-action='now']")).to_have_count(3)
    second = panel.locator("[data-action='now'][data-task='u2']")
    second.focus()
    panel.locator("[data-action='now'][data-task='u3']").evaluate("(b) => b.click()")
    expect(panel.locator("[data-task='u3'] .ct-row-status")).to_have_text("Done.", timeout=10000)
    expect(panel.locator("[data-action='now']")).to_have_count(2)
    expect(second).to_be_focused()
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS)
def test_a_task_waiting_for_an_unlock_says_so_and_the_person_who_cannot_unlock_is_not_held(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(needs=["unlocked-key"], access_before_done="wait")]}})
    page = opened(skin, stand)
    _settled(page, stand)
    view = page.locator(VIEW)
    expect(view).to_have_attribute("data-kind", "waiting")
    expect(view.locator(".ct-note")).to_have_text("Unlock your encryption key to continue.")
    expect(view.locator(".ct-meanwhile")).to_have_text(
        "Items not yet updated stay locked until they are; everything else works.")
    expect(view.locator(".ct-actions [data-action='unlock']")).to_have_text("Unlock")
    _escapes_on_the_view(page)

    view.locator("[data-action='cannot-meet']").click()
    expect(view).to_have_count(0)
    expect(page.locator(INDICATOR)).to_have_attribute("data-tone", "update")
    panel = _escapes_through_the_indicator(page)
    expect(panel.locator(".ct-row-status")).to_have_text("It cannot run here. Unlock your encryption key to continue.")
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS)
def test_a_running_task_shows_n_of_m(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit()]}})
    page = opened(skin, stand, hold=True)
    view = page.locator(VIEW)
    expect(view).to_have_attribute("data-kind", "running", timeout=10000)
    expect(view.locator(".ct-count")).to_have_text("1 of 4")
    expect(view.locator("progress.ct-progress")).to_have_attribute("value", "1")
    assert page.evaluate("document.querySelector('#client-task-view progress').max") == 4
    expect(view.locator(".ct-note")).to_have_text(
        "Keep this tab open while it runs. You can also close it: we continue at your next sign-in.")
    expect(page.locator(INDICATOR)).to_have_attribute("data-tone", "busy")
    _escapes_on_the_view(page)
    page.evaluate("window.ctHold = null; window.ctRelease();")
    expect(view).to_have_count(0, timeout=10000)
    expect(page.locator(INDICATOR)).to_have_count(0)
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS)
def test_a_failed_task_shows_try_again(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(key="test.fails")]}}, fail_attempts=1)
    page = opened(skin, stand)
    _settled(page, stand)
    view = page.locator(VIEW)
    expect(view).to_have_attribute("data-kind", "failed")
    expect(view.locator(".ct-note")).to_have_text(
        "It did not finish this time (wrap.unreadable). Nothing was lost: your data is kept in its old form.")
    expect(view.locator(".ct-actions [data-action='retry']")).to_have_text("Try again")
    expect(page.locator(INDICATOR)).to_have_attribute("data-tone", "error")
    _escapes_on_the_view(page)
    lists = stand.requests.count("GET /client-tasks/mine")
    view.locator("[data-action='retry']").click()
    _settled(page, stand)
    assert stand.requests.count("GET /client-tasks/mine") == lists + 1
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS)
def test_after_three_failures_the_task_drops_to_the_background_with_an_error(opened, skin):
    # The stand-in answers the third failure with the task still blocking: the app never holds the person after it.
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(key="test.fails", attempts=2)]}}, fail_attempts=3)
    page = opened(skin, stand)
    _settled(page, stand)
    expect(page.locator(INDICATOR)).to_have_attribute("data-tone", "error")
    expect(page.locator(f"{INDICATOR} .ct-label")).to_have_text("Update keeps failing")
    panel = _escapes_through_the_indicator(page)
    expect(panel.locator(".ct-row-status")).to_have_text(
        "This update keeps failing; your administrator has been told.")
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS)
def test_a_task_this_app_has_no_handler_for_needs_an_update_of_the_app(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(key="test.newer")]}})
    page = opened(skin, stand)
    _settled(page, stand)
    expect(page.locator(f"{INDICATOR} .ct-label")).to_have_text("App update needed")
    panel = _escapes_through_the_indicator(page)
    expect(panel.locator(".ct-row-status")).to_have_text(
        "This app needs an update to make this change: reload the page, or update the desktop app.")
    assert not any("/lease" in r or "/progress" in r for r in stand.requests)
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS)
def test_a_need_this_app_cannot_meet_never_holds_the_person(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(needs=["capability:pq-keys"])]}})
    page = opened(skin, stand)
    _settled(page, stand)
    expect(page.locator(f"{INDICATOR} .ct-label")).to_have_text("Update cannot run here")
    panel = _escapes_through_the_indicator(page)
    expect(panel.locator(".ct-row-status")).to_have_text(
        "It cannot run here. This app cannot do it yet: it needs an update.")
    assert page.errors == []


# --------------------------------------------------------------------------------------------- the escapes


@pytest.mark.parametrize("skin", SKINS)
def test_account_recovery_opens_over_the_view_and_sign_out_takes_the_views_away(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(key="test.fails")]}}, fail_attempts=1)
    page = opened(skin, stand)
    _settled(page, stand)
    view = page.locator(VIEW)
    expect(view).to_be_visible()
    view.locator("[data-action='recovery']").click()
    modal = page.locator("#encryption-key-modal")
    expect(modal).to_have_class(re.compile(r"\bactive\b"))
    assert page.evaluate("""() => {
        const c = document.querySelector('#encryption-key-modal .modal-content').getBoundingClientRect();
        const top = document.elementFromPoint(c.left + c.width / 2, c.top + 10);
        return !!top && !!top.closest('#encryption-key-modal');
    }""")
    page.evaluate("document.getElementById('encryption-key-modal').classList.remove('active')")
    view.locator("[data-action='sign-out']").click()
    expect(page.locator("#login-screen")).to_be_visible(timeout=10000)
    expect(page.locator(f"{VIEW}, {INDICATOR}, {PANEL}")).to_have_count(0)
    assert page.errors == []


@pytest.mark.parametrize("skin", SKINS[:1])
def test_a_sign_out_forgets_the_tasks_at_once_before_the_page_is_replaced(opened, skin):
    stand = Stand(mine={"status": 200, "data": {"tasks": [_unit(key="test.fails")]}}, fail_attempts=1)
    page = opened(skin, stand)
    _settled(page, stand)
    expect(page.locator(VIEW)).to_be_visible()
    seen = page.evaluate("""() => {
        const before = ClientTasks.state().tasks.length;
        logout();
        return [before, ClientTasks.state().tasks.length, document.querySelectorAll(
            '#client-task-view, #client-task-indicator, #client-task-panel').length];
    }""")
    assert seen == [1, 0, 0]
