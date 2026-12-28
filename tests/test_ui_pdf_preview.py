"""UI: a PDF is seen in the file preview, and nothing but a PDF ever runs there.

A real PDF is shown by the browser's own viewer: in a frame of the page in Chrome and Firefox, and in a tab of its own
in Safari, which refuses the frame. Files that call themselves a PDF and hold a page or a drawing with a script run
nothing, in the preview or opened on their own. Which frame each browser gets is the unit lane's
(test_preview_object_url_types.py). The same for the auditor's viewer: test_ui_compliance.py.

With `--browser webkit` the tests ask WebKit in place of the engine they name.
"""
import pytest
from playwright.sync_api import Error, Page, expect

from _browsers import needs
from _pdf_files import HTML, PRETENDERS, RAN, browser_with_a_pdf_viewer, pdf, share_of_red
from conftest import BASE_URL, ApiClient, unique

pytestmark = pytest.mark.ui

BODY = "#file-preview-body"
FRAME = f"{BODY} iframe.preview-frame"
OPEN = f"{BODY} .preview-open-pdf"


@pytest.fixture(scope="module")
def shelf(admin):
    """A person with one vault that holds a PDF, a PDF with a link, and the pretenders."""
    person = admin.create_user(role="user")
    client = ApiClient()
    client.login(person["_username"], person["_password"])
    vault = client.create_vault(name=unique("pdfs"))
    files = {"report.pdf": pdf(), "link.pdf": pdf("https://example.com/away"), **PRETENDERS}
    for name, data in files.items():
        r = client.post(f"/vaults/{vault['id']}/files", files=[("files", (name, data, "application/pdf"))])
        assert r.status_code in (200, 201), r.text
    yield {"person": person, "vault": vault["id"]}
    client.delete_vault(vault["id"])
    admin.delete_user(person["id"])


@pytest.fixture
def engine(request, browser_name):
    return "webkit" if browser_name == "webkit" else request.param


BOTH = pytest.mark.parametrize("engine", ["chromium", "firefox"], indirect=True)


@pytest.fixture
def page(playwright, engine, base_url, shelf):
    needs(playwright, engine)
    browser = browser_with_a_pdf_viewer(playwright, engine)
    try:
        page = browser.new_context(base_url=base_url or BASE_URL, ignore_https_errors=True,
                                   viewport={"width": 1280, "height": 900}).new_page()
        page.goto("/")
        page.fill("#username", shelf["person"]["_username"])
        page.fill("#password", shelf["person"]["_password"])
        page.click("#login-form button[type=submit]")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        page.click('.sidebar-item[data-section="vaults"]')
        page.click(f'.open-vault-btn[data-vault-id="{shelf["vault"]}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        yield page
    finally:
        browser.close()


def _look_at(page: Page, name: str):
    """The preview of a file, once it shows something."""
    page.get_by_role("button", name=name, exact=True).first.click(timeout=15000)
    expect(page.locator("#file-preview-modal")).to_be_visible(timeout=8000)
    expect(page.locator(f"{BODY} .spinner")).to_have_count(0, timeout=15000)


def _open_alone(page: Page, engine: str, address: str):
    """The address in a tab of its own, as a person pasting it there gets it: none of the page's rules hold there."""
    if engine == "webkit":                  # it opens no such address typed in, only one opened by the page
        with page.context.expect_page(timeout=10000) as opened:
            page.evaluate("(url) => { window.open(url); }", address)
        tab = opened.value
    else:
        tab = page.context.new_page()
        try:
            tab.goto(address, timeout=5000)
        except Error as exc:                # a file the browser saves instead of showing it
            assert "Download is starting" in str(exc), exc
    tab.wait_for_timeout(1000)
    return tab


def _red_seen(page: Page, at_least: float) -> float:
    """The share of the preview that shows the PDF's red page, once it does."""
    seen = 0.0
    for _ in range(40):
        seen = share_of_red(page, page.locator(BODY).screenshot())
        if seen >= at_least:
            break
        page.wait_for_timeout(250)
    return seen


@BOTH
def test_a_pdf_is_seen_in_the_preview(page: Page, engine):
    """(mutation: give the frame a sandbox in every browser -> Chromium shows a grey box, no red.)"""
    _look_at(page, "report.pdf")
    if engine == "webkit":
        link = page.locator(OPEN)
        expect(link).to_have_text("Open in a new tab")
        assert (link.get_attribute("href") or "").startswith("blob:")
        assert page.locator(FRAME).count() == 0
        # This build of WebKit has no PDF viewer, so what opens is a download. Safari shows the PDF in the tab.
        with page.context.expect_page(timeout=10000):
            link.click()
        return
    expect(page.locator(FRAME)).to_have_attribute("title", "report.pdf")
    assert _red_seen(page, 0.05) >= 0.05, "the PDF is not on the screen"


@BOTH
def test_a_preview_closed_while_it_is_made_keeps_no_address(page: Page, engine):
    """(mutation: do not give the address back where the preview is no longer shown -> one is left.)"""
    page.evaluate("""() => {
        const make = URL.createObjectURL.bind(URL), back = URL.revokeObjectURL.bind(URL), slice = Blob.prototype.slice;
        window.held = new Set();
        URL.createObjectURL = (b) => {
            const url = make(b);
            if (b.type === 'application/pdf') held.add(url);
            return url;
        };
        URL.revokeObjectURL = (url) => { held.delete(url); back(url); };
        window.goOn = new Promise((go) => { window.letGo = go; });
        Blob.prototype.slice = function (...a) {
            const part = slice.apply(this, a), read = part.arrayBuffer.bind(part);
            part.arrayBuffer = async () => { window.waits = true; await window.goOn; return read(); };
            return part;
        };
    }""")
    page.get_by_role("button", name="report.pdf", exact=True).first.click(timeout=15000)
    page.wait_for_function("() => window.waits", timeout=15000)
    page.keyboard.press("Escape")
    expect(page.locator("#file-preview-modal")).to_be_hidden()
    page.evaluate("() => letGo()")
    page.wait_for_timeout(500)
    assert page.evaluate("() => [...held]") == []
    page.get_by_role("button", name="report.pdf", exact=True).first.click()      # control: it is seen that one is made
    page.wait_for_function("() => held.size === 1", timeout=15000)


@BOTH
@pytest.mark.parametrize("name", sorted(PRETENDERS))
def test_a_file_that_only_calls_itself_a_pdf_runs_nothing(page: Page, engine, name):
    """(mutation: make the address under text/html in pdfPreview -> the page behind a PDF's first bytes runs.)"""
    asked = []
    page.context.on("request", lambda r: asked.append(r.url))
    if engine != "webkit":      # Control: this browser does run such a page from an address made for it.
        address = page.evaluate("(x) => URL.createObjectURL(new Blob([x], { type: 'text/html' }))", HTML.decode())
        alone = _open_alone(page, engine, address)
        assert alone.title() == RAN, "control: this browser no longer runs such a page"
        alone.close()
        assert [url for url in asked if RAN in url], asked
    asked.clear()

    _look_at(page, name)
    page.wait_for_timeout(1500)
    held = page.locator(f"{FRAME}, {OPEN}")
    assert held.count() == (1 if name == "both.pdf" else 0), page.locator(BODY).inner_html()
    if name != "both.pdf":
        expect(page.locator(BODY)).to_contain_text("This file calls itself a PDF, but it is not one.")
    assert page.title() != RAN
    if held.count():
        address = page.evaluate("(held) => { const n = document.querySelector(held); return n.src || n.href; }",
                                f"{FRAME}, {OPEN}")
        tab = _open_alone(page, engine, address)
        assert page.title() != RAN and (tab.is_closed() or tab.title() != RAN)
        tab.close()
    assert not [url for url in asked if RAN in url], asked


@pytest.mark.parametrize("engine", ["firefox"], indirect=True)
def test_a_link_in_a_pdf_does_not_take_the_vault_away(page: Page, engine):
    """Firefox shows a PDF in a sandboxed frame too, so its frame keeps the sandbox: without it, a press on a link in
    the PDF leaves the vault, with everything that is open there. Chrome's viewer does not start in such a frame."""
    if engine == "webkit":
        pytest.skip("Safari has no frame")
    left = []
    page.context.route("https://example.com/**", lambda route: (left.append(route.request.url),
                                                                route.fulfill(status=200, body="away")))
    _look_at(page, "link.pdf")
    assert _red_seen(page, 0.05) >= 0.05, "the PDF is not on the screen"
    box = page.locator(FRAME).bounding_box()
    page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] * 0.6)
    page.wait_for_timeout(1500)
    assert page.locator("#file-preview-modal").is_visible(), page.url
    assert "example.com" not in page.url and not left, (page.url, left)
