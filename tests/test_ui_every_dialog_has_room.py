"""UI: every dialog has room inside, and the dialogs a script makes with Dialogs.build (static/js/dialogs.js: the
secure rooms' four, the temporary credential and the password reset link shown once) open, answer and close.

  * text and controls stand at least 12 px from the box's edge on every side, in both looks and themes, on a desktop
    and on a phone: in the built ones, in every dialog of index.html, and in those that a script still makes by hand;
  * a named X; its text clicked and Escape pressed, the dialog is off the page and what waited for it is answered;
    the focus is back on the button that opened it; it opens and works a second time;
  * what is shown once stays for a click beside it, and for Escape until it was copied;
  * handing a room over says whom the list leaves out, and why behind a question that starts closed.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_rooms import _login, _ok, _open_rooms, errors, people  # noqa: F401 -- errors and people are fixtures

pytestmark = pytest.mark.ui

DIALOG = ".modal.active"
SIZES = ((1280, 800), (375, 812))
CREDENTIAL = """() => showTempCredsModal({ temp_username: 'temp_%s', credential: 'one-time-%s', sftp_port: 2222,
    expires_at: '2030-01-01T00:00:00Z', validity_minutes: 60 })"""
RESET = "() => _showResetLinkModal('https://vault.example/?reset=one-time', 'carol', 30)"
# What stands nearer to an edge of the dialog's box than 12 px: its texts and its controls.
# What a list or a body scrolls out of sight, or cuts at its own edge, is left out; so is, below, what only happens to
# stand at that edge while the list goes on under it (how long the list of Activity's events is, the vault's log says).
CLOSE = """() => {
    const box = document.querySelector('.modal.active .modal-content');
    const edge = box.getBoundingClientRect();
    const near = [];
    const check = (n, r, what) => {
        if (!r.width || !r.height) return;
        let goesOn = 0, pinned = false;     // a foot that stays at the edge is measured, however long the list is
        for (let a = n; a !== box; a = a.parentElement) {
            const s = getComputedStyle(a), c = a.getBoundingClientRect();
            pinned = pinned || s.position === 'sticky';
            if (s.overflowX === 'visible' && s.overflowY === 'visible') continue;
            if (r.bottom > c.bottom + 1 || r.right > c.right + 1 || r.left < c.left - 1 || r.top < c.top - 1) return;
            if (pinned || !/auto|scroll/.test(s.overflowY)) continue;
            goesOn += Math.max(0, a.scrollHeight - a.clientHeight - a.scrollTop);
        }
        const gap = Math.min(r.left - edge.left, edge.right - r.right, r.top - edge.top + box.scrollTop);
        if (gap < 12) near.push([what, Math.round(gap)]);
        const below = goesOn + box.scrollHeight - (r.bottom - edge.top + box.scrollTop);
        if (below < 10.5) near.push([what, 'below', Math.round(below)]);
    };
    const words = document.createTreeWalker(box, NodeFilter.SHOW_TEXT);
    for (let n = words.nextNode(); n; n = words.nextNode()) {
        if (!n.textContent.trim() || !n.parentElement.checkVisibility()) continue;
        if (n.parentElement.closest('.modal-close, option')) continue;
        const range = document.createRange();
        range.selectNodeContents(n);
        check(n.parentElement, range.getBoundingClientRect(), n.textContent.trim().slice(0, 30));
    }
    box.querySelectorAll('input, button:not(.modal-close), select, textarea').forEach((c) => {
        if (c.checkVisibility()) check(c, c.getBoundingClientRect(), c.tagName + '#' + c.id);
    });
    return near;
}"""
# Everything the dialog can show at once: its hidden parts, and a sentence in every place that waits for one.
SHOW_ALL = """() => document.querySelectorAll('.modal.active .modal-content *').forEach((n) => {
    if (n.type === 'file') return;                                      // never shown: a button stands for it
    n.hidden = false;
    if (n.style && n.style.display === 'none') n.style.display = '';
    if (n.childNodes.length || !['P', 'DIV', 'SPAN', 'SMALL', 'H3', 'H4'].includes(n.tagName)) return;
    if (!n.closest('svg, .person-chip, .person-avatar, #act-filter-modal-body')) n.textContent = 'What is said here';
})"""
# The dialogs a script makes by hand (the files are listed in test_dialogs_built_once.py). A case's other forms are
# the same sheet as the two here.
BY_HAND = {
    "a zero-knowledge vault in a credential": "() => _tcConfirmZkAck(() => {})",
    "members of a department": "(id) => { openGroupMembersModal(id, 'Tides'); }",
    "an upload link": """() => openReceiverInfoModal({ id: 'r', label: 'Invoices', status: 'active', upload_count: 0,
        retention_days: 30 })""",
    "files moved": """() => _rcShowMoveResult({ id: 'r', label: 'Invoices' }, { status: 'active', folder_id: 'f',
        left: 3, moved: [{ name: 'a.txt', note: 'renamed' }], not_moved: [{ name: 'b.txt', reason: 'Too big.' }] })""",
    "my plan": "() => { AccountPages.openMyPlan(); }",
    "who can find me": "() => { AccountPages.openPrivacy(); }",
    "contacts": "() => { AccountPages.openContacts(); }",
    "files to attach": "() => { ChatPicker.open({}); }",
    "a folder to choose": "() => { ChatPicker.chooseFolder({ vault_id: 'v', vault_name: 'Books' }); }",
    "my photo": "() => { ProfilePhoto.openMine(); }",
    "notices and sounds": "() => { Push.open(); }",
    "access to my vaults": "() => { openMyAccess(); }",
    "a new case": "() => { openNewCase({}); }",
    "names revealed": "() => openRevealDialog({ id: 'x', timestamp: null })",
}

# Where the name and the address of someone to choose stand.
PLACES = """() => [...document.querySelectorAll('.rooms-pick .person-row-text > *')].map((n) => {
    const range = document.createRange();
    range.selectNodeContents(n);
    const r = range.getBoundingClientRect();
    const broken = [...n.childNodes].filter((t) => {
        if (t.nodeType !== Node.TEXT_NODE || !t.length) return false;
        range.selectNodeContents(t);
        return range.getClientRects().length > 1;
    }).map((t) => t.textContent);
    return { top: r.top, bottom: r.bottom, left: r.left, right: r.right, broken };
})"""


@pytest.fixture
def room(page: Page, people):  # noqa: F811
    """An administrator with a room and a channel in it that others may be added to, on the Rooms page."""
    ada, ada_u = people("ada", role="admin")
    _bob, bob_u = people("bob")
    people("cy")
    made = _ok(ada.post("/rooms", json={"name": "Sandpiper deal"}))
    _ok(ada.post(f"/rooms/{made['id']}/members", json={"user_id": bob_u["id"], "role": "member"}))
    _ok(ada.post(f"/rooms/{made['id']}/channels", json={"name": "Plans", "people": []}))
    return ada_u, made


def _into_the_channel(page: Page):
    page.evaluate("() => navigateToSection('rooms')")
    expect(page.locator("#rooms-section [aria-busy]")).to_have_count(0)     # the page before is gone
    card = page.locator(".rooms-card", has_text="Sandpiper deal")
    back = page.locator("#rooms-section").get_by_role("button", name="Back to the rooms")
    expect(card.or_(back).first).to_be_visible(timeout=10000)
    if back.count():
        back.click()
    card.click()
    expect(page.locator(".rooms-room-name")).to_have_text("Sandpiper deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("Plans")


def _new_channel(page):
    _into_the_channel(page)
    to_list = page.locator("#rooms-section .rooms-back")
    if to_list.is_visible():                    # a phone shows the channel or the list
        to_list.click()
    return page.locator("#rooms-section").get_by_role("button", name="New channel")


def _to_channel(page):
    _into_the_channel(page)
    return page.locator(".rooms-channel-bar").get_by_role("button", name="Add people")


def _to_room(page):
    _into_the_channel(page)
    page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    return page.locator("#rooms-section").get_by_role("button", name="Add someone from this vault")


def _hand_over(page):
    _into_the_channel(page)
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    page.locator("#rooms-section").get_by_role("button", name="Every room").click()
    row = page.locator(".rooms-table tr", has_text="Sandpiper deal").first       # other people's have the same name
    return row.get_by_role("button", name="Hand Sandpiper deal over")


def _press(page, opener, what):
    """Open the dialog; the one that looks people up finds somebody, so that a row stands in it too."""
    opener.click()
    if what.startswith("Add someone"):
        page.fill("#rooms-add-person", "cy")
        expect(page.locator(".rooms-modal .person-row").first).to_be_visible(timeout=10000)


ROOMS = {'New channel in "Sandpiper deal"': _new_channel, 'Add people to "Plans" in "Sandpiper deal"': _to_channel,
         'Add someone from this vault to "Sandpiper deal"': _to_room,
         'Hand "Sandpiper deal" over': _hand_over}


@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_nothing_in_a_dialog_touches_its_edge(page: Page, room, errors, skin):  # noqa: F811
    ada_u, _ = room
    page.goto("/")
    page.evaluate("(ui) => localStorage.setItem('ui', ui)", skin)
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.add_style_tag(content="*, *::before, *::after "
                       "{ animation-duration: 0s !important; transition: none !important; }")

    # Someone to choose, with an address as long as a company's may be: all of it can be read.
    someone = {"id": "someone", "username": "maximiliane.oberhuber",
               "email": "maximiliane.oberhuber@subsidiary.example.com"}
    page.route("**/hand-over?*", lambda route: (lambda got: route.fulfill(
        response=got, json={**got.json(), "people": [someone]}))(route.fetch()))

    def measure(what):
        dialog = page.locator(DIALOG)
        expect(dialog).to_be_visible(timeout=10000)
        if "Hand" in what:
            expect(dialog.locator(".rooms-pick-who")).not_to_be_empty(timeout=10000)
        if "Hand" in what:
            expect(dialog.locator(".person-row-sub")).to_have_text(someone["email"])
            name, address = page.evaluate(PLACES)
            assert address["broken"] == name["broken"] == []            # an address goes on after its @ at most
            assert address["top"] >= name["bottom"] - 1, (name, address)            # under the name
            assert abs(address["left"] - name["left"]) <= 1, (name, address)
        expect(dialog).to_have_css("opacity", "1")                      # drawn, not only there
        for theme in ("light", "dark"):
            page.evaluate("(t) => document.documentElement.setAttribute('data-theme', t)", theme)
            assert page.evaluate(CLOSE) == [], (what, skin, theme, width)
            if "Hand" in what:
                dialog.locator("summary").click()                      # why someone may be missing, open and shut
                expect(dialog.locator(".rooms-pick-list")).to_be_visible()
                assert page.evaluate(CLOSE) == [], (what, skin, theme, width, "open")
                dialog.locator("summary").click()
        assert page.evaluate("() => { const r = document.querySelector('.modal.active .modal-content')"
                             ".getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth; }"), (what, width)
        dialog.get_by_role("button", name="Close", exact=True).click()
        expect(dialog).to_have_count(0)
    for width, height in SIZES:
        page.set_viewport_size({"width": width, "height": height})
        for what, opener in ROOMS.items():
            _press(page, opener(page), what)
            measure(what)
        page.evaluate(CREDENTIAL % ("a", "a"))
        measure("credential")
        page.evaluate(RESET)
        measure("reset link")
    assert errors == []


# Activity moves its toolbar as the charts above it arrive. A mouse that goes down before that and up after it presses
# nothing, so the press waits until the button has stood in one place for half a second.
STANDS_STILL = """(id) => new Promise((done) => {
    const button = document.getElementById(id);
    let top = null, since = 0;
    (function look() {
        const now = button.getBoundingClientRect().top;
        if (now !== top) { top = now; since = performance.now(); }
        if (performance.now() - since > 500) done(); else requestAnimationFrame(look);
    })();
})"""


@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width, height", SIZES)
def test_nothing_touches_the_edge_of_the_other_dialogs(page: Page, admin, errors, skin, width, height):  # noqa: F811
    """Every dialog that stands in index.html, and those a script makes by hand: as it opens, and with everything in
    it shown that is hidden or empty at first."""
    ada = admin.create_user(role="admin")
    group = _ok(admin.post("/groups", json={"name": unique("tides")}))
    _ok(admin.post(f"/groups/{group['id']}/members", json={"user_ids": [ada["id"]]}))
    page.goto("/")
    page.evaluate("(ui) => localStorage.setItem('ui', ui)", skin)
    _login(page, ada["_username"], ada["_password"])
    page.set_viewport_size({"width": width, "height": height})
    page.add_style_tag(content="*, *::before, *::after "
                       "{ animation-duration: 0s !important; transition: none !important; }")
    close = {}

    def measure(what):
        expect(page.locator(DIALOG)).to_have_count(1, timeout=10000)
        expect(page.locator(DIALOG)).to_have_css("opacity", "1")
        close[what] = page.evaluate(CLOSE)
        page.evaluate(SHOW_ALL)
        close[what] += page.evaluate(CLOSE)

    ids = page.evaluate("() => [...document.querySelectorAll('.modal')].map((m) => m.id)")
    assert len(ids) > 40 and all(ids), ids
    for one in ids:
        page.evaluate("(id) => document.getElementById(id).classList.add('active')", one)
        measure(one)
        page.evaluate("(id) => document.getElementById(id).classList.remove('active')", one)
    for what, opener in BY_HAND.items():
        page.evaluate(opener, group["id"])
        measure(what)
        page.evaluate("() => document.querySelector('.modal.active').classList.remove('active')")
        expect(page.locator(DIALOG)).to_have_count(0)
    if width < 768:                                                     # the filters of Activity, a sheet on a phone
        page.evaluate("() => navigateToSection('activity')")
        page.evaluate(STANDS_STILL, "act-filter-btn")
        page.click("#act-filter-btn")
        measure("filters")
    assert {what: near for what, near in close.items() if near} == {}
    admin.delete(f"/groups/{group['id']}")
    admin.delete_user(ada["id"])


@pytest.mark.parametrize("what", list(ROOMS))
def test_a_rooms_dialog_closes_answers_and_opens_again(page: Page, room, errors, what):  # noqa: F811
    ada_u, _ = room
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    opener = ROOMS[what](page)
    dialog = page.locator(DIALOG)
    for way in ("Escape", "beside", "Cancel"):
        _press(page, opener, what)
        expect(dialog).to_be_visible(timeout=10000)
        expect(dialog.locator(".modal-header h3")).to_contain_text(what)
        dialog.locator(".modal-header h3").click()                      # its text, not a field
        if way == "Escape":
            page.keyboard.press("Escape")
        elif way == "beside":
            if what.startswith("Add someone"):
                page.fill("#rooms-add-person", "")                      # a name typed keeps the dialog, as anywhere
            page.mouse.click(5, 400)
        else:
            dialog.get_by_role("button", name="Cancel").click()
        expect(page.locator(".rooms-modal")).to_have_count(0)           # off the page, not only hidden
        expect(opener).to_be_focused()
    _press(page, opener, what)
    expect(dialog).to_have_count(1)
    if what.startswith("New channel"):
        dialog.locator("input[type=text], input:not([type])").first.fill("Tides")
        page.keyboard.press("Enter")
        expect(page.locator(".rooms-channel-title")).to_have_text("Tides", timeout=10000)
    elif what.startswith("Hand"):
        expect(dialog.locator(".rooms-pick-who")).to_have_text(
            "People whose account you could get into yourself are left out.", timeout=10000)
        why = dialog.locator("details.rooms-pick-why")
        assert why.get_attribute("open") is None
        why.locator("summary").click()
        expect(why.locator("li")).to_have_count(6)
        expect(why.locator("li").first).to_be_visible()
    assert errors == []


def test_a_second_credential_works_and_the_first_is_off_the_page(page: Page, room, errors, browser_name):  # noqa: F811
    ada_u, _ = room
    if browser_name == "chromium":                                      # the others ask nobody after a press
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    _login(page, ada_u["_username"], ada_u["_password"])
    dialog = page.locator("#temp-creds-modal")
    page.evaluate(CREDENTIAL % ("first", "first"))
    expect(dialog).to_be_visible()
    page.mouse.click(5, 400)
    page.keyboard.press("Escape")                                       # not copied yet: it stays
    page.wait_for_timeout(300)
    expect(dialog).to_be_visible()
    dialog.locator(".cred-copy-btn").first.click()                      # the name alone: the password is not saved
    expect(dialog.locator(".cred-copy-btn").first).to_contain_text("Copied")
    page.keyboard.press("Escape")
    page.wait_for_timeout(300)
    expect(dialog).to_be_visible()
    dialog.locator(".cred-copy-btn").nth(1).click()
    expect(dialog.locator(".cred-copy-btn").nth(1)).to_contain_text("Copied")
    page.mouse.click(5, 400)
    expect(dialog).to_be_visible()                                      # beside it: never
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    page.evaluate(CREDENTIAL % ("second", "second"))
    page.evaluate(CREDENTIAL % ("third", "third"))                      # made over one still open
    expect(dialog).to_have_count(1)
    assert page.evaluate("() => [...document.querySelectorAll('input')].filter((i) => /one-time-(first|second)/"
                         ".test(i.value)).length") == 0
    dialog.locator(".cred-copy-btn").nth(1).click()
    expect(dialog.locator(".cred-copy-btn").nth(1)).to_contain_text("Copied")
    if browser_name == "chromium":                                      # only there may a test read it back
        assert page.evaluate("() => navigator.clipboard.readText()") == "one-time-third"
    page.click("#close-temp-creds-modal")
    expect(dialog).to_have_count(0)
    page.evaluate(CREDENTIAL % ("fourth", "fourth"))
    page.evaluate("() => closeModal()")
    expect(dialog).to_have_count(0)
    assert errors == []


def test_a_reset_link_stays_for_a_stray_click_and_keeps_the_focus_inside(page: Page, room, errors,  # noqa: F811
                                                                         browser_name):
    ada_u, _ = room
    if browser_name == "chromium":                                      # the others ask nobody after a press
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    _login(page, ada_u["_username"], ada_u["_password"])
    page.locator("#notif-btn").focus()
    page.evaluate(RESET)
    dialog = page.locator(".reset-link-overlay")
    expect(dialog.locator("input")).to_be_focused()
    page.mouse.click(5, 400)
    page.keyboard.press("Escape")
    page.wait_for_timeout(300)
    expect(dialog).to_be_visible()
    for _ in range(6):
        page.keyboard.press("Tab")
        assert page.evaluate("() => !!document.activeElement.closest('.reset-link-overlay')")
    dialog.get_by_role("button", name="Copy link").click()
    expect(dialog.get_by_role("button", name="Copied")).to_be_visible()
    if browser_name == "chromium":                                      # only there may a test read it back
        assert page.evaluate("() => navigator.clipboard.readText()") == "https://vault.example/?reset=one-time"
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    expect(page.locator("#notif-btn")).to_be_focused()
    page.evaluate(RESET)
    dialog.get_by_role("button", name="I've saved it").click()
    expect(dialog).to_have_count(0)
    assert errors == []
