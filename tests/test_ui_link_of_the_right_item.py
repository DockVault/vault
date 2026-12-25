"""UI: a link that is ready late is never shown in the form of another item.

Somebody presses Create link, leaves the form while the server is still at it, and opens the form of the next item.
The answer to the first belongs to the first: the address goes to whoever gets the second one otherwise. The request is
held back here, as a slow server or connection holds it.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, unique

pytestmark = pytest.mark.ui

PREFIX = {"note": "note-public", "file": "pfl", "folder": "pfl", "upload": "rc"}
ROUTE = {"note": "**/note-links", "file": "**/public-links", "folder": "**/public-links", "upload": "**/receivers"}


@pytest.fixture
def person(admin):
    before = admin.get("/settings").json()
    on = {"public_note_links_enabled": True, "public_file_links_enabled": True, "public_receivers_enabled": True}
    snap = {k: before.get(k) for k in on}
    assert admin.put("/settings", json=on).status_code == 200
    tags = []
    for path, more in (("/note-link-tags", {"allowed_targets": ["note", "file", "folder"], "require_secret": "none"}),
                       ("/receiver-tags", {"require_secret": "none"})):
        made = admin.post(path, json={"name": unique("Late"), "min_token_len": 20, "auto_enroll_new_users": True,
                                      "is_active": True, **more})
        assert made.status_code in (200, 201), made.text
        tags.append((path, made.json()["id"], made.json()["name"]))
    user = admin.create_user(role="user")
    client = ApiClient(BASE_URL)
    client.login(user["_username"], user["_password"])
    yield user, client, {"note": tags[0][2], "file": tags[0][2], "folder": tags[0][2], "upload": tags[1][2]}
    admin.delete_user(user["id"])
    for path, tag, _ in tags:
        admin.delete(f"{path}/{tag}")
    admin.put("/settings", json=snap)


def _sign_in(page: Page, user):
    page.goto("/")
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)


def _two_items(page: Page, client, kind):
    """Two items of the kind, and what opens the form of one of them by its name."""
    if kind == "note":
        for title in ("Alpha", "Bravo"):
            client.post("/notes", json={"title": title, "body": "text of " + title}).raise_for_status()
        page.click('.sidebar-item[data-section="notes"]')

        def form(title):
            page.locator("#notes-list .card", has_text=title).get_by_role("button", name="Share", exact=True).click()
            page.click("#note-share-public")
    elif kind in ("file", "folder"):
        vault = client.create_vault(name=unique("late-links"))
        for title in ("Alpha", "Bravo"):
            if kind == "folder":
                sent = client.post(f"/vaults/{vault['id']}/folders", json={"name": title})
            else:
                sent = client.post(f"/vaults/{vault['id']}/files",
                                   files=[("files", (title + ".txt", b"text of " + title.encode(), "text/plain"))])
            assert sent.status_code in (200, 201), sent.text
        page.evaluate("(id) => { openVault(id); }", vault["id"])

        def form(title):
            row = page.locator("#vault-files-table-body tr", has_text=title).first
            row.locator('button[data-action="more"]').click()
            page.locator(f'#file-context-menu button[data-action="publiclink-{kind}"]').click()
    else:
        page.click("#nav-uploadlinks")

        def form(title):
            page.click("#receiver-new-btn")
            expect(page.locator("#receiver-create-modal")).to_be_visible(timeout=10000)
            page.fill("#rc-label", title)
    return form


def _shown(page: Page, kind):
    p = PREFIX[kind]
    return {"address": page.locator(f"#{p}-link-value").input_value() if page.locator(f"#{p}-result").is_visible()
            else None, "asks": page.locator(f"#{p}-form").is_visible(),
            "message": page.locator(f"#{p}-message").input_value(), "pin": page.locator(f"#{p}-pin").input_value(),
            "ready": page.locator(f"#{p}-create").is_enabled()}


@pytest.mark.parametrize("answer", ["made", "refused"])
@pytest.mark.parametrize("kind", ["note", "file", "folder", "upload"])
def test_an_answer_that_comes_late_is_not_shown_in_the_form_of_the_next(page: Page, person, kind, answer):
    user, client, tags = person
    p = PREFIX[kind]
    _sign_in(page, user)
    form = _two_items(page, client, kind)
    held, answers = [], []

    def hold(route):
        if route.request.method == "POST" and not held:
            held.append(route)
        else:
            route.continue_()
    page.route(ROUTE[kind], hold)
    page.on("response", lambda r: answers.append(r) if r.request.method == "POST" and held
            and r.url == held[0].request.url else None)

    form("Alpha")
    page.select_option(f"#{p}-tag", label=tags[kind])
    page.select_option(f"#{p}-secret", "pin")
    page.fill(f"#{p}-pin", "482913")
    page.fill(f"#{p}-message", "Only for Ada")
    page.click(f"#{p}-create")
    page.wait_for_timeout(500)
    assert held, "the request was not sent"
    page.click(f"#{p}-cancel")
    form("Bravo")
    page.select_option(f"#{p}-tag", label=tags[kind])
    expect(page.locator(f"#{p}-create")).to_be_enabled()
    before = _shown(page, kind)
    if answer == "made":
        held[0].continue_()
    else:
        held[0].fulfill(status=400, content_type="application/json", body='{"detail": "No more links"}')
    page.wait_for_timeout(2500)
    after = _shown(page, kind)
    of_the_first = answers[0].json().get("token") if answer == "made" else None
    assert not (after["address"] and of_the_first and after["address"].endswith(of_the_first)), (
        f"the form of Bravo shows the address of Alpha: {before} then {after}")
    assert before == after == {"address": None, "asks": True, "message": "", "pin": "", "ready": True}
    assert not page.locator(f"#{p}-error").is_visible()
    said = page.locator("#toast-container").inner_text()
    assert "Alpha" in said and ("No more links" in said) == (answer == "refused"), said

    # The form of the second makes the second's link.
    page.click(f"#{p}-create")
    expect(page.locator(f"#{p}-result")).to_be_visible(timeout=10000)
    page.wait_for_timeout(300)
    assert page.locator(f"#{p}-link-value").input_value().endswith(answers[-1].json()["token"])
    assert len(answers) == 2
