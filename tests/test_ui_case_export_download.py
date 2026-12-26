"""A case export too large to read whole, in a real browser (static/js/compliance.js: openExport, fetchExport).

The server spends an export, and tells each owner of a vault it reads from, as soon as it is asked for (GET
.../exports/{id}): it can then never be fetched again. An export larger than the app reads whole (256 MB) can only
be saved through the browser's download service, which a private window, or a page not served over https, does
not have. Held here:

- without that service, an export the server says is larger is never asked for: the auditor is told why, the
  export is not marked fetched, and no owner is told;
- with it, the download is opened first and the same export streams into it (the control);
- when the files listed are the ones chosen and their sizes already say the export is larger, it is refused before
  it is prepared, so no code is asked for either;
- an export on its way when the auditor signs out stops: one whose answer has not come yet is cancelled, and one
  whose answer is being read never lands in the browser's downloads.

The export's real files are small; its size is the server's answer (the prepare's ``bytes``, a listing's ``size``)
made larger on its way to the page. Waits are on state, never on time.
"""
import io
import time
import zipfile

import pytest
from playwright.sync_api import Browser, Page, expect

from _account_change_helpers import psql
from _activity_ui import ENTRIES_CAME
from _auditor_helpers import compliance_receipt, forget_grants, grant_right, new_auditor_account, two_admins
from _owner_notice_helpers import approved_case, forget_cases, outbox, owner_with_vault
from _ui_hand_over import ANSWERED, SIGN_OUT_STANDS, added, replaced, sign_out_as, wait_replaced, watch_added
from conftest import BASE_URL

pytestmark = pytest.mark.ui

LARGE = 300 * 1024 * 1024
DESK = {"width": 1440, "height": 900}
ERRORS = {}


@pytest.fixture(scope="module")
def world(admin):
    with two_admins(admin) as admins:
        uma, uma_c, codes = new_auditor_account(admin)
        grant_right(admins, uma["id"])
        olga, olga_c, vid = owner_with_vault(admin)
        r = olga_c.post(f"/vaults/{vid}/files", files=[("files", ("ledger.txt", b"rows of the ledger", "text/plain"))])
        assert r.status_code in (200, 201), r.text
        case = approved_case(admins, (uma, uma_c, codes), [vid], can_export=True)
        try:
            yield {"uma": uma, "uma_c": uma_c, "codes": codes, "olga": olga, "vid": vid, "case": case}
        finally:
            forget_cases([case["id"]], [vid])
            forget_grants(uma["id"])
            olga_c.delete_vault(vid)


@pytest.fixture
def codes(world):
    """At least four of uma's recovery codes left for the test (a sign-in and a step-up take one each): when fewer
    are left, ten new ones, asked for with one of them."""
    if len(world["codes"]) < 4:
        r = world["uma_c"].post("/users/me/second-factor/recovery/regenerate", headers=compliance_receipt(
            world["uma_c"], "account.second_factor", world["uma"]["_password"], world["codes"]))
        assert r.status_code == 200, r.text
        world["codes"][:] = r.json()["recovery_codes"]
    return world["codes"]


# What the browser's own blocking of service workers reports as the page loads (its script reads the property it
# blocks), in Chromium's words and in WebKit's, and WebKit's note of a size seen in the next picture: not errors of
# the page's code.
BLOCKED = ("Failed to read the 'serviceWorker' property from 'Navigator'", "Service Worker is disabled because",
           "ResizeObserver loop completed")


def _page(browser: Browser, service_workers: str) -> Page:
    context = browser.new_context(base_url=BASE_URL, viewport=DESK, accept_downloads=True,
                                  service_workers=service_workers)
    page = context.new_page()
    ERRORS[id(page)] = []
    page.on("pageerror", lambda exc: None if str(exc).startswith(BLOCKED) and "/static/js/" not in (exc.stack or "")
            else ERRORS[id(page)].append(str(exc)))
    return page


def _login(page: Page, world):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", world["uma"]["_username"])
    page.fill("#password", world["uma"]["_password"])
    page.click("#login-form button[type=submit]")
    card = page.locator("#login-second-factor")
    expect(card).to_be_visible(timeout=15000)
    card.get_by_role("button", name="Use a recovery code instead").click()
    page.fill("#sf-code-input", world["codes"].pop(0))
    card.locator("button").last.click()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _step_up(page: Page, world):
    modal = page.locator("#stepup-modal.active")
    expect(modal).to_be_visible(timeout=15000)
    modal.get_by_role("button", name="Use a recovery code instead").click()
    modal.locator("#stepup-code-input").fill(world["codes"].pop(0))
    modal.locator("#stepup-password-input").fill(world["uma"]["_password"])
    modal.get_by_role("button", name="Confirm").click()
    expect(page.locator("#stepup-modal.active")).to_have_count(0, timeout=15000)


def _workspace(page: Page, world):
    page.evaluate(ENTRIES_CAME)
    page.locator("#nav-compliance").click()
    expect(page.locator("#compliance-section.active .cmp-title")).to_be_visible(timeout=15000)
    page.locator(f'.cmp-case-row[data-case-id="{world["case"]["id"]}"]').click()
    page.locator(".cmp-open-ws").click()
    expect(page.locator(".cmp-ws-export")).to_be_visible(timeout=15000)


def _prepared_as_large(page: Page):
    """The prepare's answer (POST .../exports) says the export is LARGE bytes; the export itself is made."""
    def larger(route):
        if route.request.method != "POST":
            route.continue_()
            return
        answer = route.fetch()
        if answer.status != 201:
            route.fulfill(response=answer)
            return
        body = answer.json()
        body["bytes"] = LARGE
        route.fulfill(response=answer, json=body)
    page.route("**/compliance/cases/*/exports", larger)


def _requests_for_the_archive(page: Page):
    asked = []
    page.on("request", lambda r: r.method == "GET" and "/exports/" in r.url and "/compliance/cases/" in r.url
            and asked.append(r.url))
    return asked


def _exports(case_id):
    """The case's exports as the server keeps them: "status|fetched", oldest first."""
    out = psql("SELECT status || '|' || (fetched_at IS NOT NULL) FROM compliance_exports "
               f"WHERE case_id = '{case_id}' ORDER BY created_at")
    return [row for row in out.splitlines() if row]


def _until(condition, what, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.2)
    raise AssertionError(what)


def _export_notices(case_id):
    return [row for row in outbox(case_id) if row[0] == "export"]


def test_an_export_too_large_to_read_whole_is_never_asked_for_without_a_download_service(browser: Browser, world, codes):
    page = _page(browser, "block")
    try:
        _login(page, world)
        case_id = world["case"]["id"]
        before, notices = _exports(case_id), _export_notices(case_id)
        _prepared_as_large(page)
        asked = _requests_for_the_archive(page)
        _workspace(page, world)
        page.locator(".cmp-ws-export").click()
        sheet = page.locator("#cmp-export-sheet.active")
        sheet.get_by_label("Every file of the case", exact=False).check()
        sheet.locator(".cmp-export-go").click()
        _step_up(page, world)
        expect(page.locator("#toast-container .toast", has_text="too large to save")).to_have_count(1, timeout=15000)
        expect(page.locator("#toast-container .toast", has_text="no owner was told")).to_have_count(1)
        assert asked == [], f"the archive was asked for: {asked}"
        after = _exports(case_id)
        assert len(after) == len(before) + 1 and after[-1] == "ready|false", after
        assert _export_notices(case_id) == notices, "an owner was told of an export that was never fetched"
        assert ERRORS[id(page)] == []
    finally:
        page.context.close()


def test_an_export_too_large_to_read_whole_streams_into_a_download_opened_first(browser: Browser, world, codes):
    page = _page(browser, "allow")
    try:
        _login(page, world)
        case_id = world["case"]["id"]
        notices = _export_notices(case_id)
        _prepared_as_large(page)
        asked = _requests_for_the_archive(page)
        _workspace(page, world)
        page.locator(".cmp-ws-export").click()
        sheet = page.locator("#cmp-export-sheet.active")
        sheet.get_by_label("Every file of the case", exact=False).check()
        sheet.locator(".cmp-export-go").click()
        with page.expect_download(timeout=60000) as got:
            _step_up(page, world)
        with open(got.value.path(), "rb") as fh:
            data = fh.read()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
        assert "SHA256SUMS" in names and any(n.endswith("ledger.txt") for n in names), names
        assert len(asked) == 1, asked
        _until(lambda: _exports(case_id)[-1] == "completed|true", f"not recorded as completed: {_exports(case_id)}")
        assert len(_export_notices(case_id)) == len(notices) + 1
        assert ERRORS[id(page)] == []
    finally:
        page.context.close()


def test_listed_files_too_large_to_read_whole_are_refused_before_the_export_is_prepared(browser: Browser, world, codes):
    page = _page(browser, "block")
    try:
        _login(page, world)
        case_id = world["case"]["id"]
        before = _exports(case_id)

        def sized(route):
            answer = route.fetch()
            body = answer.json()
            for entry in body.get("entries") or []:
                if entry.get("kind") == "file":
                    entry["size"] = LARGE
            route.fulfill(response=answer, json=body)

        page.route(lambda url: "/compliance/cases/" in url and "/tree?vault_id=" in url, sized)
        prepares = []
        page.on("request", lambda r: r.method == "POST" and r.url.endswith("/exports") and prepares.append(r.url))
        _workspace(page, world)
        page.locator(f'.cmp-tree-vault[data-vault-id="{world["vid"]}"] .cmp-tree-btn').click()
        expect(page.locator(".cmp-ws .cmp-file-row").filter(has_text="ledger.txt")).to_have_count(1, timeout=15000)
        page.locator(".cmp-ws-export").click()
        sheet = page.locator("#cmp-export-sheet.active")
        sheet.get_by_label("The files listed now", exact=False).check()
        sheet.locator(".cmp-export-go").click()
        expect(sheet.locator(".alert-error")).to_contain_text("too large to save", timeout=15000)
        expect(page.locator("#stepup-modal.active")).to_have_count(0)
        assert prepares == [], "the export was prepared"
        assert _exports(case_id) == before
        assert ERRORS[id(page)] == []
    finally:
        page.context.close()


# Notes, in localStorage (which outlives a sign-out), each export's request (an
# address under /exports/) that is cancelled.
WATCH_CANCELS = """() => {
    localStorage.setItem('probe_cancelled', '[]');
    const fetchOf = window.fetch;
    window.fetch = function (url, init) {
        const sent = fetchOf.apply(this, arguments);
        sent.catch((e) => {
            if (!(e && e.name === 'AbortError' && String(url).includes('/exports/'))) return;
            const cancelled = JSON.parse(localStorage.getItem('probe_cancelled') || '[]');
            cancelled.push(String(url));
            localStorage.setItem('probe_cancelled', JSON.stringify(cancelled));
        });
        return sent;
    };
}"""
CANCELLED = "() => JSON.parse(localStorage.getItem('probe_cancelled') || '[]').length"

# Holds the page's read of an export's answer (an address under /exports/) until window.__letRead() is called.
HOLD_READ = """() => {
    const read = Response.prototype.blob;
    Response.prototype.blob = function () {
        if (!String(this.url).includes('/exports/')) return read.call(this);
        return new Promise((resolve, reject) => {
            window.__letRead = () => read.call(this).then(resolve, reject);
        });
    };
}"""


def _export_with_the_step_up(page: Page, world):
    page.locator(".cmp-ws-export").click()
    sheet = page.locator("#cmp-export-sheet.active")
    sheet.get_by_label("Every file of the case", exact=False).check()
    sheet.locator(".cmp-export-go").click()
    _step_up(page, world)


def test_an_export_whose_answer_has_not_come_at_a_sign_out_is_cancelled(browser: Browser, world, codes):
    page = _page(browser, "block")
    held = []
    try:
        _login(page, world)
        case_id = world["case"]["id"]
        downloads = []
        page.on("download", lambda d: downloads.append(d))
        page.route(lambda url: "/compliance/cases/" in url and "/exports/" in url, lambda route: held.append(route))
        _workspace(page, world)
        page.evaluate(WATCH_CANCELS)
        _export_with_the_step_up(page, world)
        for _ in range(300):
            if held:
                break
            page.wait_for_timeout(50)
        assert len(held) == 1, "the export was not asked for"
        with replaced(page):
            page.evaluate("() => logout()")
        # Cancelled at the sign-out, by the page that was replaced after.
        assert page.evaluate(CANCELLED) == 1
        page.wait_for_timeout(1000)
        assert downloads == []
        expect(page.locator("#toast-container .toast-error")).to_have_count(0)
        assert _exports(case_id)[-1] == "ready|false", "the export reached the server"
        assert ERRORS[id(page)] == []
    finally:
        for route in held:
            try:
                route.abort()
            except Exception:  # noqa: BLE001 -- already cancelled by the page
                pass
        page.context.close()


def test_an_export_that_breaks_off_is_said_so_without_a_download_service(browser: Browser, world, codes):
    """The vault ends the connection part-way (app/core/true_end.py): the page's own words, not the browser's."""
    page = _page(browser, "block")
    try:
        _login(page, world)
        downloads = []
        page.on("download", lambda d: downloads.append(d))
        _workspace(page, world)
        page.evaluate("""() => {
            const read = Response.prototype.blob;
            Response.prototype.blob = function () {
                return String(this.url).includes('/exports/') ? Promise.reject(new TypeError('network error'))
                    : read.call(this);
            };
        }""")
        _export_with_the_step_up(page, world)
        expect(page.get_by_text("The export stopped before it was complete; it was recorded as stopped.").first
               ).to_be_visible(timeout=60000)
        page.wait_for_timeout(500)
        assert downloads == [] and ERRORS[id(page)] == []
    finally:
        page.context.close()


@pytest.mark.parametrize("how", SIGN_OUT_STANDS)
def test_an_export_being_read_at_a_sign_out_never_lands_in_the_downloads(browser: Browser, world, codes, how):
    """Sign-out answered: the read belonged to the page that was replaced, and nothing of it is left to finish.
    Sign-out on its way: the page signed out stays, holding the sign-in screen alone, and the read let go there hands
    nothing over and adds nothing to it; nor does it once the sign-out goes through and the page is replaced."""
    page = _page(browser, "block")
    try:
        _login(page, world)
        downloads = []
        page.on("download", lambda d: downloads.append(d))
        _workspace(page, world)
        page.evaluate(HOLD_READ)
        _export_with_the_step_up(page, world)
        page.wait_for_function("() => typeof window.__letRead === 'function'", timeout=30000)
        signing_out = sign_out_as(page, how)
        if how == ANSWERED:
            assert page.evaluate("() => typeof window.__letRead") == "undefined"
        else:
            # The page that stays has no toast container left (it holds the sign-in screen alone): what the read adds
            # to it, a message among it, is watched from its body.
            watch_added(page)
            page.evaluate("() => window.__letRead()")
        page.wait_for_timeout(1500)                     # the moment in which the file would be handed over
        assert downloads == [], "the archive landed in the downloads after the sign-out"
        expect(page.locator(".toast-error")).to_have_count(0)
        if signing_out:
            assert added(page) == [], f"the read added to the page that waits for its sign-out: {added(page)}"
            signing_out.release()
            wait_replaced(page)
            page.wait_for_timeout(1000)
            assert downloads == [], "the archive landed in the downloads once the page was replaced"
        assert ERRORS[id(page)] == []
    finally:
        page.context.close()
