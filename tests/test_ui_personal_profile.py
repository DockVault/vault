"""The web app on a deployment run with DEPLOYMENT_PROFILE=personal and ADMIN_SURFACE=on_demand, at its web address.

That address serves the user surface: GET /info says ``user``, no administration route answers, and the page shows
no entry of the administration to anyone, an administrator included (whose account acts as a user there, with a line
on the dashboard saying the administration runs elsewhere).

These run against such a stack only (they skip elsewhere). People are invited from the host
(python -m app.core.host_operator invite --email ... --ttl-hours ..., run in the web container) and accept in the
app, as people do there.
"""
import json
import os
import re
import subprocess
import uuid
from urllib.parse import urlsplit

import pytest
import requests
from playwright.sync_api import Page, expect

from conftest import BASE_URL, skip_if_container_absent
from _users_ui import search_users
from app.core import surfaces

pytestmark = pytest.mark.ui

API = os.environ.get("VAULT_API_CONTAINER", "vault-api")
PASSWORD = "Pers0nal-" + uuid.uuid4().hex[:12]
ADMIN_ITEMS = ("users", "groups", "activity", "settings")
INVITE_HOURS = "24"


def _route_pattern(path: str) -> str:
    return "".join("[^/]+" if part.startswith("{") else re.escape(part) for part in re.split(r"(\{[^}]+\})", path))


# Every route the app declares, as (method, a pattern of its path, how many of its parts are named, its surface).
ROUTES = [(key.split(" ", 1)[0], re.compile(_route_pattern(key.split(" ", 1)[1])), key.count("{"), surface)
          for key, surface in surfaces.ROUTES.items()]


def is_administration(method: str, url: str) -> bool:
    """Whether a request the page sent is to a route of the administration (app/core/surfaces.py), judged by its
    method and its path: the declared route it meets, the one with the fewest named parts where several do (as
    /users/me before /users/{user_id}). A file under /static/ is none, whatever its name says."""
    path = urlsplit(url).path
    if path.startswith("/static/"):
        return False
    met = sorted((named, surface) for m, pattern, named, surface in ROUTES
                 if m == method.upper() and pattern.fullmatch(path))
    return bool(met) and met[0][1] == surfaces.ADMIN


@pytest.fixture(scope="module", autouse=True)
def personal_stack():
    """Skip unless the vault under test serves the user surface of a personal deployment."""
    try:
        info = requests.get(f"{BASE_URL}/info", timeout=10, verify=False).json()
        features = requests.get(f"{BASE_URL}/features", timeout=10, verify=False).json()
    except Exception as exc:  # noqa: BLE001 -- no stack: nothing to run against
        pytest.skip(f"no vault answers at {BASE_URL}: {type(exc).__name__}")
    if info.get("surface") != "user" or features.get("signup", {}).get("enabled") is not False:
        pytest.skip("the vault under test is not the web address of a personal, on-demand deployment "
                    "(DEPLOYMENT_PROFILE=personal)")


def host(*args):
    """Run the host command in the web container: its one JSON line."""
    try:
        r = subprocess.run(["docker", "exec", "-i", API, "python", "-m", "app.core.host_operator", *args],
                           capture_output=True, text=True, timeout=120)
    except FileNotFoundError as exc:
        pytest.skip(f"docker unavailable: {exc}")
    skip_if_container_absent(r, API)
    assert r.returncode == 0, (r.stderr or r.stdout)[-800:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@pytest.fixture
def person():
    """A person invited from the host who accepted, signed in nowhere yet: (username, password). Deleted after."""
    made = []

    def make(prefix="p"):
        name = f"{prefix}{uuid.uuid4().hex[:8]}"
        invitation = host("invite", "--username", name, "--email", f"{name}@example.com",
                          "--ttl-hours", INVITE_HOURS)
        r = requests.post(f"{BASE_URL}/invites/{invitation['token']}/accept", json={"password": PASSWORD},
                          timeout=30, verify=False)
        assert r.status_code in (200, 201), r.text[:300]
        made.append(name)
        return name, PASSWORD
    yield make
    for name in made:
        try:
            host("delete-person", "--username", name, "--confirm-username", name, "--with-data")
        except BaseException:  # noqa: BLE001 -- the next run's names are new
            pass


def sign_in(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _item(page: Page, section: str):
    return page.locator(f'.sidebar-item[data-section="{section}"]')


# --------------------------------------------------------------------------- the surface

def test_an_administrator_sees_no_administration_and_a_line_saying_where_it_runs(page: Page, admin_creds):
    asked = []
    page.on("request", lambda req: asked.append((req.method, req.url)))
    sign_in(page, admin_creds["username"], admin_creds["password"])
    for section in ADMIN_ITEMS:
        expect(_item(page, section)).to_be_attached()
        expect(_item(page, section)).to_be_hidden()
    expect(page.locator("#dashboard-users-card")).to_be_hidden()
    line = page.locator("#administration-elsewhere")
    expect(line).to_be_visible(timeout=10000)
    expect(line).to_have_attribute("role", "note")
    expect(line).to_contain_text("the administration of this vault runs at an address of its own")
    page.click("#profile-btn")
    expect(page.locator("#profile-role")).to_have_text("Administrator")
    assert not [(m, u) for m, u in asked if is_administration(m, u)], "no administration route is asked"


def test_a_person_sees_no_administration_and_no_line(page: Page, person):
    name, password = person()
    sign_in(page, name, password)
    for section in ADMIN_ITEMS:
        expect(_item(page, section)).to_be_hidden()
    expect(page.locator("#administration-elsewhere")).to_have_count(0)


# --------------------------------------------------------------------------- My plan

def test_my_plan_shows_the_persons_own_limits_from_the_account_menu(page: Page, person):
    name, password = person()
    host("set-limits", "--username", name, "--confirm-username", name, "--vaults", "2")
    sign_in(page, name, password)
    # Their main vault, made at this first sign-in, is their one vault and counts here
    # (account_limits.main_vault_counted): the plan is read once it is there.
    expect(page.locator("#dashboard-vaults-count")).to_have_text("1", timeout=15000)
    page.click("#profile-btn")
    item = page.locator("#my-plan-btn")
    expect(item).to_be_visible(timeout=10000)
    item.click()
    dialog = page.locator("#my-plan-modal")
    expect(dialog).to_be_visible()
    expect(dialog).to_have_attribute("role", "dialog")
    expect(page.locator("#my-plan-modal-title")).to_have_text("My plan")
    expect(dialog.locator('.plan-row[data-row="vaults"] .plan-value')).to_have_text("1 of 2")
    for row in ("storage", "file-size", "zero-knowledge", "public-links"):
        expect(dialog.locator(f'.plan-row[data-row="{row}"]')).to_be_visible()
    page.keyboard.press("Escape")
    expect(dialog).to_be_hidden()
    expect(page.locator("#profile-btn")).to_be_focused()


# --------------------------------------------------------------------------- Who can find me

def test_a_person_turns_on_being_found_by_exact_username_and_hides_from_contacts(page: Page, person):
    name, password = person()
    sign_in(page, name, password)
    page.click("#profile-btn")
    page.click("#find-me-btn")
    dialog = page.locator("#find-me-modal")
    expect(dialog).to_be_visible()
    switch = dialog.locator("#privacy-findable")
    expect(switch).to_have_attribute("role", "switch")
    if switch.is_checked():                     # a deployment whose default lets strangers find people
        switch.uncheck()
        dialog.locator(".modal-footer .btn-primary").click()
        expect(dialog.locator(".privacy-status")).to_have_text("Saved.")
    expect(dialog.get_by_label("Let people find me by my exact username")).to_be_visible()
    expect(dialog).to_contain_text("only your contacts can share with you")
    switch.check()
    dialog.locator(".modal-footer .btn-primary").click()
    expect(dialog.locator(".privacy-status")).to_have_text("Saved.")
    hide = dialog.locator("#privacy-hidden")
    hide.check()
    expect(switch).to_be_disabled()
    expect(switch).not_to_be_checked()
    dialog.locator(".modal-footer .btn-primary").click()
    expect(dialog.locator(".privacy-status")).to_have_text("Saved.")
    page.keyboard.press("Escape")
    page.click("#profile-btn")
    page.click("#find-me-btn")
    expect(page.locator("#privacy-hidden")).to_be_checked()


def test_nobody_may_add_me_to_a_group_is_kept_as_my_choice_though_it_is_the_default_here(page: Page, person):
    """A person who never chose is shown no choice as theirs; the default they pick is stored as picked."""
    name, password = person()
    sign_in(page, name, password)
    page.click("#profile-btn")
    page.click("#find-me-btn")
    group = page.locator("#find-me-modal").get_by_role("group", name="Who can add you to a group chat")
    nobody = group.get_by_label("Nobody: always ask me first (default here)")
    unchosen = group.get_by_text("You have not chosen yet.")
    expect(unchosen).to_be_visible()
    expect(group.get_by_role("radio")).to_have_count(3)
    expect(group.get_by_role("radio", checked=True)).to_have_count(0)
    nobody.check()
    page.locator("#find-me-modal .modal-footer .btn-primary").click()
    expect(page.locator("#find-me-modal .privacy-status")).to_have_text("Saved.")
    expect(unchosen).to_be_hidden()
    page.keyboard.press("Escape")
    page.click("#profile-btn")
    page.click("#find-me-btn")
    expect(nobody).to_be_checked()
    expect(unchosen).to_be_hidden()
    r = requests.get(f"{BASE_URL}/account/privacy", timeout=30, verify=False,
                     headers={"Authorization": f"Bearer {_api_token(name, password)}"})
    assert r.json()["group_addable_by"] == "nobody", r.text[:300]


# --------------------------------------------------------------------------- Contacts

def _api_token(name, password):
    r = requests.post(f"{BASE_URL}/auth/login", json={"username": name, "password": password}, timeout=30,
                      verify=False)
    assert r.status_code == 200, r.text[:300]
    return r.json()["access_token"]


def test_a_request_by_exact_username_is_answered_alike_and_accepted_by_its_target(page: Page, browser, person):
    asker, password = person("a")
    target, target_password = person("t")
    token = _api_token(target, target_password)
    r = requests.put(f"{BASE_URL}/account/privacy", json={"findable_by": "anyone"},
                     headers={"Authorization": f"Bearer {token}"}, timeout=30, verify=False)
    assert r.status_code == 200, r.text[:300]
    sign_in(page, asker, password)
    page.click("#profile-btn")
    page.click("#contacts-btn")
    dialog = page.locator("#contacts-modal")
    expect(dialog).to_be_visible()
    status = dialog.locator(".privacy-status")
    said = []
    for name in ("nobody-" + uuid.uuid4().hex[:8], target):
        dialog.get_by_label("Their exact username").fill(name)
        with page.expect_response(lambda r: r.url.endswith("/contacts/requests") and r.request.method == "POST"):
            dialog.get_by_role("button", name="Send request").click()
        expect(status).to_contain_text("Sent.")
        said.append(status.text_content())
    assert said[0] == said[1], "no such person and a person found are said alike"
    expect(dialog.locator('section[data-list="outgoing"]')).to_contain_text(target)

    other = browser.new_context(ignore_https_errors=True, base_url=BASE_URL)
    try:
        second = other.new_page()
        sign_in(second, target, target_password)
        second.click("#profile-btn")
        second.click("#contacts-btn")
        box = second.locator("#contacts-modal")
        box.get_by_role("button", name=f"Accept {asker} as a contact").click()
        expect(box.locator('section[data-list="contacts"]')).to_contain_text(asker)
    finally:
        other.close()


# --------------------------------------------------------------------------- limits set by the host

ADMIN_URL = os.environ.get("VAULT_ADMIN_SURFACE_URL")      # the administration's address while it runs on demand


def test_on_the_administration_limits_are_left_to_the_host_and_no_account_is_made(page: Page, admin, person):
    """Runs only with VAULT_ADMIN_SURFACE_URL, the administration's address while it runs on demand. To give it one
    on a stack (the one-container layout, ADMIN_SURFACE=on_demand, ADMIN_ALLOWED_NETWORKS naming ``gateway``):

    * publish the administration's port on the host's loopback: dockvault.py adds
      deploy/docker-compose.admin-on-demand.yml to its compose commands, which publishes
      127.0.0.1:${ADMIN_HOST_PORT} to the container's ADMIN_API_PORT (both 8001 unless .env says otherwise); with
      Compose by hand, name that file beside docker-compose.secure.yml in every command;
    * start it, from the repository's root: ``python dockvault.py admin start --minutes 30``, or in the container:
      ``docker exec <the vault container> python -m app.core.host_operator admin-surface start --minutes 30``;
      ``admin status`` says when it runs;
    * then set VAULT_ADMIN_SURFACE_URL=https://127.0.0.1:8001 (http:// when API_USE_HTTPS is off), the host port
      above.

    The administration asks for the password and a code from an authenticator app: an administrator made for the
    test, who holds none, is asked on the page to set one up after the password, and does. Deleted after.
    """
    if not ADMIN_URL:
        pytest.skip("set VAULT_ADMIN_SURFACE_URL to the administration's address, started with admin-surface start")
    from _sf_helpers import totp
    name, _password = person("lim")
    # Made a user and given the role at the administration, with no sign-in after: an administrator the suite makes
    # signs in at the administration at once, and is given an authenticator there, which this one must not hold.
    manager = admin.create_user()
    side = admin.administration()
    given = side.patch(f"/users/{manager['id']}", json={"role": "admin", "choose_new_password": False})
    assert given.status_code == 200, given.text[:300]
    held = side.get(f"/users/{manager['id']}")
    assert held.status_code == 200, held.text[:300]
    assert held.json()["role"] == "admin" and held.json()["second_factor_enabled"] is False, held.json()
    try:
        _on_the_administration_limits_are_left_to_the_host(page, manager, name, totp)
    finally:
        admin.delete_user(manager["id"])


def _on_the_administration_limits_are_left_to_the_host(page, manager, name, totp):
    page.goto(ADMIN_URL)
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", manager["_username"])
    page.fill("#password", manager["_password"])
    # The page's own set-up is what is tested: its sign-in goes to the vault as it is. Without this route the suite's
    # context route (conftest's _finish_the_sign_in) would do the set-up itself and hand the page a finished sign-in,
    # so the page's set-up would never be shown; a page's route is asked before its context's.
    page.route(f"{ADMIN_URL}/auth/login", lambda route: route.continue_())
    page.click("#login-form button[type=submit]")
    # The password alone signs no one in there: the set-up of an authenticator app comes first.
    expect(page.locator("#sf-enroll-secret")).to_be_visible(timeout=15000)
    expect(page.locator("#dashboard-screen")).to_be_hidden()
    page.fill("#sf-enroll-code", totp(page.locator("#sf-enroll-secret").inner_text().strip()))
    page.get_by_role("button", name="Continue").click()
    expect(page.locator("#sf-ack-cb")).to_be_visible(timeout=10000)
    page.check("#sf-ack-cb")
    page.get_by_role("button", name="Finish and sign in").click()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.click('.sidebar-item[data-section="users"]')
    search_users(page, name)                                # 50 accounts a page: the one made here, alone
    expect(page.locator("#users-list")).to_contain_text(name, timeout=15000)
    expect(page.locator("#create-user-btn")).to_be_hidden()
    row = page.locator(".exp-row").filter(has_text=name)
    expect(row).to_have_count(1)
    row.locator(".exp-toggle").click()                      # the Edit button lives in the row's collapsed detail
    page.locator(f'.edit-user-btn[data-user-id="{row.get_attribute("data-id")}"]').click()
    dialog = page.locator("#edit-user-modal")
    expect(dialog).to_be_visible()
    expect(dialog.locator("#edit-user-storage-quota")).to_be_hidden()
    expect(dialog.locator("#edit-user-limits-from-host")).to_be_visible()
    dialog.locator("#edit-user-email").fill(f"{name}@example.org")
    with page.expect_response(lambda r: "/users/" in r.url and r.request.method == "PATCH") as answered:
        dialog.locator("button[type=submit]").click()
    assert answered.value.status == 200, "the dialog's other changes save"
    assert "storage_quota_gb" not in (answered.value.request.post_data or "")


# --------------------------------------------------------------------------- a username chosen at acceptance

def test_a_person_invited_without_a_username_chooses_theirs_and_signs_in_with_it(page: Page):
    chosen = f"chosen{uuid.uuid4().hex[:6]}"
    # No --username: the host draws one, and the person chooses.
    invitation = host("invite", "--email", f"{chosen}@example.com", "--ttl-hours", INVITE_HOURS)
    try:
        page.goto(invitation["path"])
        expect(page.locator("#invite-screen")).to_be_visible(timeout=15000)
        card = page.locator("#invite-card-body")
        expect(card).to_contain_text("Choose your username")
        field = card.get_by_label("Username")
        expect(field).to_be_focused()
        expect(field).to_have_attribute("aria-describedby", "invite-accept-username-help")
        field.fill(chosen)
        card.locator("input[type=password]").fill(PASSWORD)
        card.locator("button[type=submit]").click()
        expect(card).to_contain_text("Account created", timeout=15000)
        sign_in(page, chosen, PASSWORD)
        page.click("#profile-btn")
        expect(page.locator("#profile-username")).to_have_text(chosen)
    finally:
        try:
            host("delete-person", "--username", chosen, "--confirm-username", chosen, "--with-data")
        except BaseException:  # noqa: BLE001 -- the next run's names are new
            pass
