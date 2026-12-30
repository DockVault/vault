"""In a real browser: the lists of who has access show the people of the vault that is open, however late an answer
about another vault comes, and what is chosen beside a name is sent for the vault that name was shown for, or not at
all."""
import re

import pytest
from playwright.sync_api import expect

from conftest import personal, unique
from test_ui_e2e import _create_zk_vault_via_ui, _login
from test_ui_zk_member_checks import MEMBER_PASS, OWNER_PASS, SHARE, zk  # noqa: F401  (a fixture)
from _ui_encryption_key import set_up_a_key

pytestmark = pytest.mark.ui

PEOPLE, DEPARTMENTS = "#permissions-table-body", "#vault-group-access-list"


@pytest.fixture
def two_vaults(admin):
    """Two vaults of the administrator, each with one member and one department of its own (``group``; None on a
    personal vault, where a department is given no access)."""
    made = []
    try:
        for i in range(2):
            v = {"vault": admin.create_vault(name=unique("list")), "person": admin.create_user(), "group": None}
            made.append(v)
            vid = v["vault"]["id"]
            admin.post(f"/vaults/{vid}/permissions",
                       json={"user_id": v["person"]["id"], "level": "read"}).raise_for_status()
            if personal():
                continue
            r = admin.post("/groups", json={"name": unique("dept")})
            r.raise_for_status()
            v["group"] = r.json()
            admin.post(f"/vaults/{vid}/group-access",
                       json={"group_id": v["group"]["id"], "permission": "read"}).raise_for_status()
        yield made
    finally:
        for v in made:
            admin.delete_vault(v["vault"]["id"])
            admin.delete_user(v["person"]["id"])
            if v["group"]:
                admin.delete(f"/groups/{v['group']['id']}")


def _expect_departments_of(page, v, timeout=5000):
    """The vault's list of departments has been read: it names its one department. On a personal vault, where none can
    have access, it is not there."""
    if v["group"]:
        expect(page.locator(DEPARTMENTS)).to_contain_text(v["group"]["name"], timeout=timeout)
    else:
        expect(page.locator(DEPARTMENTS)).to_have_text("", timeout=timeout)
        expect(page.locator("#vault-group-access")).to_be_hidden()


def _open(page, v):
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{v["vault"]["id"]}"]')
    page.wait_for_function("(id) => !!state.currentVault && state.currentVault.id === id", arg=v["vault"]["id"])
    page.click('[data-vault-tab="permissions"]')


def _hold(page, v, held):
    """The answers about this vault's access wait in ``held`` until the test lets them go."""
    for what in ("permissions", "group-access"):
        page.route(f"**/vaults/{v['vault']['id']}/{what}", lambda route: held.append(route))


def _let_go(page, held, status=None):
    while held:
        route = held.pop()
        with page.expect_event("requestfinished", lambda q, u=route.request.url: q.url == u):
            if status:
                route.fulfill(status=status, content_type="application/json", body='{"detail": "It broke."}')
            else:
                route.continue_()
    page.wait_for_timeout(300)


def _wait_for(page, held, n):
    for _ in range(100):
        if len(held) >= n:
            return
        page.wait_for_timeout(50)
    raise AssertionError(f"{len(held)} of {n} questions were asked")


@pytest.mark.parametrize("status", [None, 500], ids=["answered", "failed"])
def test_a_late_answer_about_another_vault_changes_nothing(page, admin_creds, two_vaults, status):
    first, second = two_vaults
    held = []
    _login(page, admin_creds["username"], admin_creds["password"])
    _hold(page, first, held)
    _open(page, first)
    _wait_for(page, held, 2)
    _open(page, second)
    expect(page.locator(PEOPLE)).to_contain_text(second["person"]["_username"])
    _expect_departments_of(page, second)
    _let_go(page, held, status)
    expect(page.locator(PEOPLE)).to_contain_text(second["person"]["_username"])
    expect(page.locator(PEOPLE)).not_to_contain_text(first["person"]["_username"])
    people = page.locator(f"{PEOPLE} select.perm-level-select")
    assert [s.get_attribute("data-user-id") for s in people.all()] == [second["person"]["id"]]
    departments = page.locator(f"{DEPARTMENTS} select.vga-level-select")
    assert [s.get_attribute("data-group-id") for s in departments.all()] == [g["id"] for g in [second["group"]] if g]


def test_the_people_of_the_vault_before_go_before_the_answer_comes(page, admin_creds, two_vaults):
    first, second = two_vaults
    held = []
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    expect(page.locator(PEOPLE)).to_contain_text(first["person"]["_username"])
    _expect_departments_of(page, first)
    _hold(page, second, held)
    _open(page, second)
    _wait_for(page, held, 2)
    expect(page.locator(PEOPLE)).to_have_text("Loading who has access…")
    expect(page.locator(DEPARTMENTS)).to_have_text("Loading which departments have access…")
    _let_go(page, held)
    expect(page.locator(PEOPLE)).to_contain_text(second["person"]["_username"])
    _expect_departments_of(page, second)


@pytest.mark.parametrize("status", [None, 500], ids=["answered", "failed"])
def test_the_dialog_offers_by_the_vault_it_was_opened_for(page, admin_creds, two_vaults, status):
    """Opened for one vault, closed, and opened for another: who has access already is asked for each of them."""
    first, second = two_vaults
    held = []
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    expect(page.locator(PEOPLE)).to_contain_text(first["person"]["_username"])
    _hold(page, first, held)
    page.click("#add-permission-btn")
    _wait_for(page, held, 1)
    page.evaluate("() => closeModal()")
    _open(page, second)
    expect(page.locator(PEOPLE)).to_contain_text(second["person"]["_username"])
    page.click("#add-permission-btn")
    page.wait_for_function("() => !!vaultGrantState.excluded")
    _let_go(page, held, status)
    page.fill("#vault-grant-search", second["person"]["_username"])
    expect(page.locator("#vault-grant-list")).to_contain_text("No matching users")
    page.fill("#vault-grant-search", first["person"]["_username"])
    expect(page.locator(f'#vault-grant-list input[value="{first["person"]["id"]}"]')).to_be_visible()


# Each action beside a name: how its row is pressed (``q``: the row's own element, kept from when it was drawn), and
# what goes to the vault then.
PRESS = {
    "level": (f"{PEOPLE} select.perm-level-select", "write", "POST", "permissions"),
    "manager": (f"{PEOPLE} select.perm-level-select", "manage", "POST", "permissions"),
    "remove": (f"{PEOPLE} button[data-action=revoke-permission]", None, "DELETE", "permissions/{person}"),
    "department's level": (f"{DEPARTMENTS} select.vga-level-select", "write", "POST", "group-access"),
    "remove department": (f"{DEPARTMENTS} .vga-remove", None, "DELETE", "group-access/{group}"),
    "add department": (f"{DEPARTMENTS} #vga-add-btn", None, "POST", "group-access"),
}
KEEP = "(q) => { window.__kept = document.querySelector(q); return !!window.__kept; }"
PRESS_KEPT = """([value, group]) => {
    const el = window.__kept, dept = document.getElementById('vga-group-select');
    if (el.id === 'vga-add-btn') { dept.value = group; if (dept.value !== group) throw new Error('not offered'); }
    if (value) { el.value = value; el.dispatchEvent(new Event('change')); } else el.click();
}"""
NOT_SENT = re.compile("is no longer the open vault, so nothing was changed")


def _changes(page):
    """Every request that changes who has access to a vault, as (method, path)."""
    sent = []

    def note(q):
        if q.method != "GET" and re.search(r"/vaults/[^/]+/(permissions|group-access|members|rekey|invites)", q.url):
            sent.append((q.method, q.url.split("/vaults/", 1)[1].split("?")[0]))
    page.on("request", note)
    return sent


@pytest.fixture
def another_group(admin):
    r = admin.post("/groups", json={"name": unique("dept")})
    r.raise_for_status()
    yield r.json()
    admin.delete(f"/groups/{r.json()['id']}")


@pytest.mark.parametrize("act", PRESS)
@pytest.mark.parametrize("switched", [False, True], ids=["its vault is open", "another vault is open"])
def test_what_is_chosen_beside_a_name_goes_to_its_own_vault_or_nowhere(page, admin_creds, two_vaults, another_group,
                                                                      act, switched):
    first, second = two_vaults
    where, value, method, path = PRESS[act]
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    expect(page.locator(PEOPLE)).to_contain_text(first["person"]["_username"])
    _expect_departments_of(page, first)
    assert page.evaluate(KEEP, where) is True
    if switched:
        _open(page, second)
        expect(page.locator(PEOPLE)).to_contain_text(second["person"]["_username"])
        _expect_departments_of(page, second)
    sent = _changes(page)
    page.evaluate(PRESS_KEPT, [value, another_group["id"]])
    if not switched:
        if act == "remove":
            page.click("#confirm-modal-confirm-btn")
        expect(page.locator(".toast-success").first).to_be_visible(timeout=10000)
        path = path.format(person=first["person"]["id"], group=(first["group"] or {}).get("id"))
        assert sent == [(method, f"{first['vault']['id']}/{path}")]
        return
    expect(page.get_by_text(NOT_SENT).first).to_be_visible()
    expect(page.locator("#confirm-modal")).to_be_hidden()
    page.wait_for_timeout(500)
    assert sent == []


def test_the_message_names_the_level_that_was_chosen(page, admin_creds, two_vaults):
    first, _ = two_vaults
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    level = page.locator(f'{PEOPLE} select.perm-level-select[data-user-id="{first["person"]["id"]}"]')
    for chosen in ("Manager", "Read & write", "Read only"):
        level.select_option(label=chosen)
        expect(page.locator(".toast-success", has_text=f"Access updated to {chosen}").first).to_be_visible(timeout=10000)


def test_a_removal_confirmed_after_another_vault_was_opened_is_not_sent(page, admin_creds, two_vaults):
    first, second = two_vaults
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.click(PRESS["remove"][0])
    expect(page.locator("#confirm-modal")).to_be_visible()
    sent = _changes(page)
    page.evaluate("(vault) => { state.currentVault = vault; state.currentVaultId = vault.id; }", second["vault"])
    page.click("#confirm-modal-confirm-btn")
    expect(page.get_by_text(NOT_SENT).first).to_be_visible()
    page.wait_for_timeout(500)
    assert sent == []


@pytest.mark.parametrize("switched", [False, True], ids=["its vault is open", "another vault is open"])
def test_the_dialog_gives_access_to_the_vault_it_was_opened_for_or_to_none(page, admin_creds, two_vaults, switched):
    first, second = two_vaults
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.click("#add-permission-btn")
    page.fill("#vault-grant-search", second["person"]["_username"])
    page.check(f'#vault-grant-list input[value="{second["person"]["id"]}"]')
    sent = _changes(page)
    if switched:
        page.evaluate("(vault) => { state.currentVault = vault; state.currentVaultId = vault.id; }", second["vault"])
    page.click("#vault-grant-confirm")
    if not switched:
        expect(page.get_by_text("Granted access to 1 person").first).to_be_visible(timeout=10000)
        assert sent == [("POST", f"{first['vault']['id']}/permissions")]
        return
    expect(page.get_by_text(NOT_SENT).first).to_be_visible()
    page.wait_for_timeout(500)
    assert sent == []


def test_a_key_given_or_rotated_is_followed_by_the_change_in_the_same_vault(browser, zk):  # noqa: F811
    """Giving somebody a zero-knowledge vault's key, and making a new key for their removal, take a while. Another vault
    opened meanwhile gets neither the person nor the removal."""
    from conftest import BASE_URL
    owner, co = zk()
    member, cm = zk()
    ctx_o, ctx_m = browser.new_context(base_url=BASE_URL), browser.new_context(base_url=BASE_URL)
    page, page_m = ctx_o.new_page(), ctx_m.new_page()
    vid, other = None, co.create_vault(name=unique("other"))
    held = []

    def other_open():
        page.evaluate("(vault) => { state.currentVault = vault; state.currentVaultId = vault.id; }", other)

    def of(vault_id):
        return {p["user_id"] for p in co.get(f"/vaults/{vault_id}/permissions").json()}
    try:
        _login(page_m, member["_username"], member["_password"])
        set_up_a_key(page_m, MEMBER_PASS)
        _login(page, owner["_username"], owner["_password"])
        vid = _create_zk_vault_via_ui(page, co, OWNER_PASS)
        sent = _changes(page)
        _open(page, {"vault": {"id": vid}})
        page.click("#add-permission-btn")
        page.fill("#vault-grant-search", member["_username"])
        page.check(f'#vault-grant-list input[value="{member["id"]}"]')
        page.wait_for_selector("#vault-grant-list [data-key-fingerprint]")
        page.route(f"**/ecc/vaults/{vid}/members", lambda route: held.append(route))
        page.click("#vault-grant-confirm")
        _wait_for(page, held, 1)
        other_open()
        held.pop().continue_()
        expect(page.get_by_text("Granted access to 1 person").first).to_be_visible(timeout=15000)
        assert sent == [("POST", f"{vid}/members"), ("POST", f"{vid}/permissions")]
        assert member["id"] in of(vid) and member["id"] not in of(other["id"])

        co.post(f"/vaults/{other['id']}/permissions",
                json={"user_id": member["id"], "level": "read"}).raise_for_status()
        del sent[:]
        _open(page, {"vault": {"id": vid}})
        page.route(f"**/ecc/vaults/{vid}/rekey", lambda route: held.append(route))
        page.click(f'{PEOPLE} button[data-user-id="{member["id"]}"]')
        page.click("#confirm-modal-confirm-btn")
        _wait_for(page, held, 1)
        other_open()
        held.pop().continue_()
        expect(page.get_by_text("Permission revoked successfully").first).to_be_visible(timeout=15000)
        assert sent == [("POST", f"{vid}/rekey"), ("DELETE", f"{vid}/permissions/{member['id']}")]
        assert member["id"] not in of(vid) and member["id"] in of(other["id"])
        assert not cm.get(f"/ecc/vaults/{vid}/keys").json().get("has_access")
    finally:
        ctx_o.close()
        ctx_m.close()
        co.delete_vault(other["id"])
        if vid:
            co.delete_vault(vid)


BUSY = {"status": 503, "headers": {"Retry-After": "1"}, "content_type": "application/json",
        "body": '{"detail": "The vault is busy."}'}
BROKE = {"status": 500, "content_type": "application/json", "body": '{"detail": "It broke."}'}


def _answers(page, path, *first):
    """The question at ``path`` is answered with each of ``first`` in turn, and by the vault after them."""
    left = list(first)
    page.route(path, lambda route: route.fulfill(**left.pop(0)) if left else route.continue_())
    return left


def test_a_list_the_vault_was_too_busy_for_is_waited_for(page, admin_creds, two_vaults):
    first, _ = two_vaults
    _login(page, admin_creds["username"], admin_creds["password"])
    for what in ("permissions", "group-access"):
        _answers(page, f"**/vaults/{first['vault']['id']}/{what}", BUSY)
    _open(page, first)
    expect(page.locator(PEOPLE)).to_contain_text(first["person"]["_username"], timeout=10000)
    _expect_departments_of(page, first, timeout=10000)


def test_a_list_that_could_not_be_read_never_says_that_nobody_has_access(page, admin_creds, two_vaults):
    first, _ = two_vaults
    _login(page, admin_creds["username"], admin_creds["password"])
    for what in ("permissions", "group-access"):
        _answers(page, f"**/vaults/{first['vault']['id']}/{what}", BROKE)
    _open(page, first)
    group = first["group"]["name"] if first["group"] else ""
    lost = ((DEPARTMENTS, "Which departments have access could not be loaded.", group),
            (PEOPLE, "Who has access could not be loaded.", first["person"]["_username"]))
    for box, says, _ in lost:
        expect(page.locator(box)).to_have_text(re.compile(rf"^\s*{re.escape(says)}\s*Try again\s*$"))
    for box, _, there in lost:
        page.locator(box).get_by_role("button", name="Try again").click()
        expect(page.locator(box)).to_contain_text(there)


def test_without_the_list_of_departments_those_with_access_are_shown(page, admin, admin_creds, two_vaults):
    first, _ = two_vaults
    _login(page, admin_creds["username"], admin_creds["password"])
    _answers(page, "**/groups", *[BROKE] * 20)
    _open(page, first)
    box = page.locator(DEPARTMENTS)
    expect(box).to_contain_text("The departments you can add could not be loaded.")
    expect(box).to_contain_text(first["group"]["name"])
    expect(box.locator("#vga-add-btn")).to_have_count(0)
    admin.delete(f"/vaults/{first['vault']['id']}/group-access/{first['group']['id']}").raise_for_status()
    box.get_by_role("button", name="Try again").click()
    expect(box).to_contain_text("No departments have access yet")
    expect(box).not_to_contain_text("No departments exist yet")
    expect(box).not_to_contain_text("above")


@pytest.mark.parametrize("status", [403, 404])
def test_who_may_not_read_the_list_is_told_so(page, admin_creds, two_vaults, status):
    first, _ = two_vaults
    _login(page, admin_creds["username"], admin_creds["password"])
    _answers(page, f"**/vaults/{first['vault']['id']}/group-access",
             {**BROKE, "status": status, "body": '{"detail": "Only the vault owner or a manager can view access"}'})
    _open(page, first)
    expect(page.locator(DEPARTMENTS)).to_have_text("Only the vault owner or a manager can view access")
