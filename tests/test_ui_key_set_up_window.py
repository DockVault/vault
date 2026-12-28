"""In real browsers: "Set up your encryption key", one window from the passphrase to the recovery file.

Every way into the set-up opens it. A mistake is said at its field and nothing else is lost; what is stored stays, so a
closed window goes on where it was, and a lock, a sign-out, another tab or an answer that was lost leave a window that
says what is true. What each step sends, and when, is tests/test_zk_hybrid_page_js.py's; the post-quantum key's own
pages are tests/test_ui_encryption_key_being_made.py's.
"""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from _ui_encryption_key import (ACCOUNTS, MAIN, OTHER, SAYS, STATUS, WINDOW, at, close_the_accounts_key, enter,
                                leave_the_rest, open_the_accounts_key, open_the_set_up)
from _ui_hand_over import sign_out
from conftest import ApiClient
from test_api_profile_photo import picture, send_photo
from test_ui_accessibility import _findings, _said
from test_ui_key_reminder import _enter, _look, _told, allowed, person  # noqa: F401 - two are fixtures

pytestmark = pytest.mark.ui

PASSPHRASE, OF_THE_FILE = "orchid-lantern-72", "copper-harbour-58"
KEY_NOTICE = "An encryption key was set up for your account"
FIELDS = "input[id^='key-window-']:not([type=radio])"
SIZES = {"desktop": (1280, 800), "phone": (360, 640), "tablet": (1180, 820),
         "small laptop": (1366, 633), "phone on its side": (844, 390), "page at 200 %": (640, 360)}


@pytest.fixture
def opened(page: Page, person):  # noqa: F811
    """``opened(size, skin, theme)``: somebody without a key, signed in and at the window's first step."""
    def go(size="desktop", skin="v2", theme="light", account=None):
        page.set_viewport_size(dict(zip(("width", "height"), SIZES[size])))
        page.emulate_media(reduced_motion="reduce")
        _look(page, skin, theme)
        account = account or person()
        _enter(page, account)
        open_the_set_up(page)
        client = ApiClient()
        client.login(account["_username"], account["_password"])
        return client
    return go


def _choose(page: Page, when: str):
    page.check(f"{WINDOW}-choose-{when}")
    page.click(MAIN)


def _to_the_file(page: Page):
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")
    _choose(page, "later")
    at(page, "file", "new")


def _parts(page: Page) -> dict:
    return page.evaluate(f"""() => Object.fromEntries([...document.querySelectorAll('{WINDOW}-done [data-state]')]
        .map(one => [one.dataset.part, one.dataset.state]))""")


def _held_back(page: Page, where):
    """The answers to requests ``where`` wait until the function this gives back is called."""
    held, waits = [], [True]
    page.route(where, lambda route: held.append(route) if waits else route.continue_())

    def go_on():
        waits.clear()
        for route in held:
            route.continue_()
    return go_on


def _still_there(page: Page) -> list:
    """The fields that hold one of the passphrases, seen or not."""
    return page.evaluate("""(those) => [...document.querySelectorAll('input')]
        .filter(i => those.some(one => i.value.includes(one))).map(i => i.id)""", [PASSPHRASE, OF_THE_FILE])


def _fits(page: Page, size: str, where: str) -> list:
    """The step as a finger and an eye meet it."""
    got = page.evaluate("""([win, main]) => {
        const box = (n) => { const b = n.getBoundingClientRect(); return [b.width, b.height].map(Math.round); };
        const seen = (n) => n.getClientRects().length > 0;
        const buttons = [...document.querySelectorAll(`${win} button`)].filter(seen);
        const at = document.querySelector(main).getBoundingClientRect();
        return {
            sideways: document.querySelector(`${win} .modal-body`).scrollWidth
                - document.querySelector(`${win} .modal-body`).clientWidth,
            fields: [...document.querySelectorAll(`${win} input`)].filter(seen).filter(i => i.type !== 'radio')
                .map(i => parseFloat(getComputedStyle(i).fontSize)),
            low: buttons.filter(b => box(b)[1] < 44).map(b => [b.id || b.textContent, ...box(b)]),
            main: at.top >= 0 && at.bottom <= innerHeight,
        };
    }""", [WINDOW, MAIN])
    wrong = []
    if got["sideways"] > 0 or not got["main"]:
        wrong.append(f"{where}: {got}")
    if size == "phone" and (got["low"] or any(px < 16 for px in got["fields"])):
        wrong.append(f"{where}: too small for a finger: {got}")
    return wrong


@pytest.mark.parametrize("skin, theme, size", [
    ("v1", "light", "phone"), ("v1", "dark", "desktop"), ("v2", "dark", "phone"), ("v2", "light", "desktop"),
])
def test_the_whole_way(page: Page, opened, skin, theme, size, tmp_path):
    client = opened(size, skin, theme)
    wrong = []

    def look(where):
        wrong.extend(_fits(page, size, where))
        found = _findings(page, where, WINDOW)
        wrong.extend([_said(found)] if found else [])

    expect(page.locator(f"{WINDOW}-new")).to_be_focused()
    steps = page.locator(f"{WINDOW}-steps li")
    expect(steps).to_have_count(4)
    look("the passphrase")
    first = [page.query_selector(f"{WINDOW}-{name}") for name in ("new", "again")]
    enter(page, new=PASSPHRASE, again=PASSPHRASE)

    at(page, "post-quantum", "choice")
    # Emptied before they went, too: a browser may remember what stood in a field that is taken away.
    assert [field.evaluate("i => i.value") for field in first] == ["", ""]
    assert page.locator(f"{WINDOW} input:checked").count() == 0, "nothing is chosen beforehand"
    expect(page.locator(f"{WINDOW}-choose-now")).to_be_focused()
    assert _still_there(page) == [], "a passphrase stayed in the page after its step"
    look("when to add the post-quantum key")
    page.click(MAIN)
    expect(page.locator(f"{WINDOW}-choice-error")).to_have_text("Choose one of the two.")
    _choose(page, "now")

    at(page, "file", "new")
    expect(page.locator(f"{WINDOW}-new")).to_be_focused()
    assert _still_there(page) == []
    look("the recovery file")
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    expect(page.locator(f"{WINDOW}-new-error")).to_have_text(
        "The recovery passphrase must be different from your encryption passphrase.")
    expect(page.locator(f"{WINDOW}-new-help")).to_be_hidden()       # not "Long enough" above it
    look("a passphrase that is taken already")
    with page.expect_download() as download:
        enter(page, new=OF_THE_FILE, again=OF_THE_FILE)
    kit = json.loads(open(download.value.path(), encoding="utf-8").read())
    assert kit["type"] == "dockvault-zk-recovery-key" and download.value.suggested_filename.endswith(".json")

    expect(at(page, "file", "saved")).to_contain_text(download.value.suggested_filename)
    look("is the file in a safe place")
    with page.expect_download() as once_more:
        page.click(OTHER)
    assert open(once_more.value.path(), encoding="utf-8").read() == open(download.value.path(), encoding="utf-8").read()
    page.click(MAIN)

    at(page, "done")
    assert _parts(page) == {"key": "done", "post-quantum": "done", "file": "done"}
    expect(page.locator(f"{WINDOW}-heading")).to_have_text("Everything is ready")
    look("everything is ready")
    page.click(MAIN)
    expect(page.locator(WINDOW)).to_have_count(0)
    expect(page.locator(STATUS)).to_contain_text("Your post-quantum key is active.", timeout=10000)
    assert wrong == [], "\n".join(map(str, wrong))
    assert client.get("/ecc/keys/public").json()["has_keypair"] is True


FOR_NOTES = "It protects what you write in your calendar."


def _from_the_calendar(page: Page):
    page.evaluate("""(about) => { window.wentOn = 0;
        openKeySetUp({ back: 'Go on to your new event', about, then: () => { window.wentOn += 1; } }); }""", FOR_NOTES)
    return at(page, "passphrase")


def test_whoever_comes_from_the_calendar_reads_what_it_is_for_there_and_goes_on(page: Page, opened):
    """The first sentence spoke of vaults to somebody who had pressed "New event", and after four steps they stood where
    they were and had to press again. Mutations: the sentence stays the one about vaults; nothing goes on; it goes on
    also where the window is only closed, or before the key is there: caught."""
    opened()
    page.click(OTHER)
    expect(page.locator(WINDOW)).to_have_count(0)
    first = _from_the_calendar(page)
    expect(first).to_contain_text(FOR_NOTES)
    expect(first).not_to_contain_text("which opens your zero-knowledge vaults")
    page.click(OTHER)                                       # Cancel
    expect(page.locator(WINDOW)).to_have_count(0)
    assert page.evaluate("() => window.wentOn") == 0
    _from_the_calendar(page)
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")
    _choose(page, "later")
    at(page, "file", "new")
    page.click(OTHER)
    at(page, "done")
    assert page.evaluate("() => window.wentOn") == 0
    expect(page.locator(MAIN)).to_have_text("Go on to your new event")
    page.click(MAIN)
    expect(page.locator(WINDOW)).to_have_count(0)
    page.wait_for_function("() => window.wentOn === 1")
    assert page.evaluate("() => Boolean(zkState.privateKey)") is True       # and nothing asks for the passphrase


def _in_sight(page: Page) -> list:
    """What cannot be seen of the step's buttons, the window's last lines, without scrolling."""
    page.wait_for_timeout(200)              # Safari's engine draws a change a moment later
    return page.evaluate("""(win) => [...document.querySelectorAll(`${win} .modal-footer button`)]
        .filter(b => b.getClientRects().length > 0).filter((b) => {
            const at = b.getBoundingClientRect();
            const over = document.elementFromPoint(at.left + at.width / 2, at.top + at.height / 2);
            return at.top < 0 || at.bottom > innerHeight || over !== b;
        }).map(b => b.id)""", WINDOW)


@pytest.mark.parametrize("skin, size", [
    ("v1", "small laptop"), ("v1", "phone on its side"), ("v2", "phone on its side"), ("v2", "page at 200 %"),
])
def test_the_buttons_are_in_sight_on_a_low_screen(page: Page, opened, skin, size):
    """(mutation: the footer scrolls with the rest above 640 px of width -> red.)"""
    opened(size, skin)
    hidden = {"passphrase": _in_sight(page)}
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")
    hidden["post-quantum"] = _in_sight(page)
    _choose(page, "later")
    at(page, "file", "new")
    hidden["file"] = _in_sight(page)
    page.click(OTHER)
    at(page, "done")
    hidden["done"] = _in_sight(page)
    assert hidden == {"passphrase": [], "post-quantum": [], "file": [], "done": []}


@pytest.mark.parametrize("skin, size", [("v1", "desktop"), ("v2", "desktop"), ("v1", "phone"), ("v2", "phone")])
def test_the_place_it_names_is_there(page: Page, opened, person, skin, size):  # noqa: F811
    """Where the rest can be done later, as the window says it: also for somebody with a photo and no initials there."""
    account = person()
    client = ApiClient()
    client.login(account["_username"], account["_password"])
    assert send_photo(client, picture(180, 60, 40)).status_code == 200
    opened(size, skin, account=account)
    _to_the_file(page)
    place = "in the account menu at the top right, under Encryption key."
    expect(page.locator(WINDOW)).to_contain_text(place)
    page.click(OTHER)
    expect(at(page, "done")).to_contain_text(place)
    page.click(MAIN)
    close_the_accounts_key(page)
    button = page.locator("#profile-btn")
    expect(button).to_have_accessible_name(re.compile("Account menu"))
    expect(button.locator("img.person-photo")).to_have_count(1)
    box = button.bounding_box()
    width, height = SIZES[size]
    assert box["x"] > width * 3 / 4 and box["y"] + box["height"] < height / 8, box
    button.click()
    page.get_by_role("button", name="Encryption key", exact=True).click()
    expect(page.locator(ACCOUNTS).get_by_role("button", name=re.compile("recovery", re.I)).first).to_be_visible()


@pytest.mark.parametrize("skin, size", [
    ("v1", "small laptop"), ("v2", "phone on its side"), ("v2", "page at 200 %"), ("v1", "phone"),
])
def test_a_new_step_begins_at_its_top(page: Page, opened, skin, size):
    """Its heading is read first, wherever the person had scrolled to in the step before; from then on the field that is
    filled in is kept in view. (mutations: the window is not scrolled back, or the new step's field is scrolled to when
    the window gets its size -> red.)"""
    opened(size, skin)
    box = page.locator(f"{WINDOW} .modal-content")
    places = {}

    def look(step):
        page.wait_for_timeout(200)
        places[step] = box.evaluate("""(box) => {
            const at = box.querySelector('.kw-heading').getBoundingClientRect();
            const foot = box.querySelector('.modal-footer').getBoundingClientRect();
            return [box.scrollTop, at.top >= box.getBoundingClientRect().top && at.bottom <= foot.top]; }""")
        box.evaluate("box => { box.scrollTop = box.scrollHeight; }")

    look("passphrase")
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")
    look("post-quantum")
    _choose(page, "later")
    at(page, "file", "new")
    look("file")
    page.click(OTHER)
    at(page, "done")
    look("done")
    assert places == {step: [0, True] for step in ("passphrase", "post-quantum", "file", "done")}


def test_what_is_left_out_can_be_done_from_the_last_step(page: Page, opened):
    opened()
    _to_the_file(page)
    page.click(OTHER)
    expect(at(page, "done")).to_contain_text("There is no recovery file yet. You can save one here, or later in the")
    assert _parts(page) == {"key": "done", "post-quantum": "later", "file": "later"}
    page.locator(f"{WINDOW}-done").get_by_role("button", name="Save it now").click()
    at(page, "file", "export")          # the passphrase is not kept to the last step
    with page.expect_download():
        enter(page, current=PASSPHRASE, new=OF_THE_FILE, again=OF_THE_FILE)
    at(page, "file", "saved")
    page.click(MAIN)
    at(page, "done")
    assert _parts(page) == {"key": "done", "post-quantum": "later", "file": "done"}
    page.locator(f"{WINDOW}-done").get_by_role("button", name="Add it now").click()
    at(page, "post-quantum", "choice")
    _choose(page, "now")
    at(page, "post-quantum", "unlock")
    enter(page, current=PASSPHRASE)
    at(page, "file", "new")             # the file from before does not hold the new key
    page.click(OTHER)
    at(page, "done")
    assert _parts(page) == {"key": "done", "post-quantum": "done", "file": "old"}


def test_enter_goes_on_and_twice_is_once(page: Page, opened):
    opened()
    sent = []
    page.on("request", lambda r: sent.append(r.url) if r.url.endswith("/ecc/keys/register") else None)
    page.fill(f"{WINDOW}-new", PASSPHRASE)
    page.fill(f"{WINDOW}-again", PASSPHRASE)
    page.press(f"{WINDOW}-again", "Enter")
    page.keyboard.press("Enter")
    page.keyboard.press("Enter")
    at(page, "post-quantum", "choice")
    assert len(sent) == 1, sent


@pytest.mark.parametrize("typed, says", [
    (f" {PASSPHRASE}", " The space at the beginning counts too."),
    (f"{PASSPHRASE} ", " The space at the end counts too."),
    (f" {PASSPHRASE} ", " The space at the beginning and at the end counts too."), (PASSPHRASE, ""),
], ids=["in front", "behind", "both", "none"])
def test_a_space_nobody_sees_is_said_and_allowed(page: Page, opened, typed, says):
    """Not while the passphrase is typed: a space may be the one before its next word. (mutations: nothing said, or said
    while the person is in the field -> red.)"""
    opened()
    line = page.locator(f"{WINDOW}-new-help")
    page.fill(f"{WINDOW}-new", typed)
    expect(line).to_have_text("Long enough, and not a common one.")
    page.focus(f"{WINDOW}-again")
    expect(line).to_have_text("Long enough, and not a common one." + says)
    enter(page, again=typed)
    at(page, "post-quantum", "choice")


def test_escape_asks_only_where_something_would_be_lost(page: Page, opened):
    opened()
    page.keyboard.press("Escape")
    expect(page.locator(WINDOW)).to_have_count(0)
    page.click("#encryption-key-setup-btn")
    at(page, "passphrase")
    page.fill(f"{WINDOW}-new", PASSPHRASE)
    page.keyboard.press("Escape")
    asked = page.locator("#confirm-modal")
    expect(asked).to_contain_text("Close this window?")
    page.click("#confirm-modal-cancel-btn")
    expect(page.locator(f"{WINDOW}-new")).to_have_value(PASSPHRASE)
    page.keyboard.press("Escape")
    expect(asked).to_contain_text("Close this window?")
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(WINDOW)).to_have_count(0)
    assert _still_there(page) == []
    page.click("#encryption-key-setup-btn")
    at(page, "passphrase")
    page.fill(f"{WINDOW}-new", PASSPHRASE)
    page.click(OTHER)       # "Cancel" is pressed on purpose
    expect(page.locator(WINDOW)).to_have_count(0)
    assert _still_there(page) == []
    expect(page.locator("#toast-container .toast")).to_have_count(0)


def test_the_question_lies_over_the_window_before_it_is_drawn(page: Page, opened):
    """In Safari's engine, for a person who wants no movement, the layer a dialog is lifted to counts a moment later.
    The question asked in that moment came to lie under the window, where nobody could press it. (mutation: read the
    layer only from the computed style -> red.)"""
    page.add_init_script("""addEventListener('DOMContentLoaded', () => {
        const slow = document.createElement('style');
        slow.textContent = '.modal.modal { transition: z-index 60s !important; }';
        document.head.append(slow); });""")
    opened()
    page.fill(f"{WINDOW}-new", PASSPHRASE)
    page.keyboard.press("Escape")
    expect(page.locator("#confirm-modal")).to_contain_text("Close this window?")
    layer = page.evaluate("(ids) => ids.map(id => Number(document.querySelector(id).style.zIndex))",
                          [WINDOW, "#confirm-modal"])
    assert layer[1] > layer[0] > 1000, layer


def test_a_closed_window_opens_at_the_first_step_that_is_not_done(page: Page, opened):
    opened()
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")
    page.locator(f"{WINDOW} .modal-close").click()
    expect(page.locator(WINDOW)).to_have_count(0)
    expect(page.locator(STATUS)).to_contain_text("set up and active", timeout=10000)
    page.reload()
    page.wait_for_load_state("networkidle")
    open_the_accounts_key(page)
    page.locator(STATUS).get_by_role("button", name="Add it now").click()
    at(page, "post-quantum", "choice")
    _choose(page, "now")
    at(page, "post-quantum", "unlock")
    enter(page, current="wrong-lantern-72")
    expect(page.locator(f"{WINDOW}-current-error")).to_have_text("This is not your encryption passphrase. Try again.",
                                                                 timeout=20000)
    expect(page.locator("#toast-container .toast")).to_have_count(0)
    enter(page, current=PASSPHRASE)
    at(page, "file", "new")


def test_an_answer_that_is_lost_makes_no_second_key(page: Page, opened):
    """The server stores the key and the answer never arrives: the same press again finds it.
    (mutation: a new pair at every press, or no look at what is stored -> red.)"""
    client = opened()
    sent = []

    def lost(route):
        sent.append(route.request.post_data_json["public_key"])
        if len(sent) == 1:
            route.abort("connectionfailed")         # this one does not reach the server at all
            return
        route.fetch()
        route.abort("connectionfailed")
    page.route("**/ecc/keys/register", lost)
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "passphrase")
    expect(page.locator(SAYS)).to_have_text(
        "The vault did not answer. Nothing is lost: press the button again.", timeout=20000)
    expect(page.locator(f"{WINDOW}-new")).to_have_value(PASSPHRASE)
    page.click(MAIN)
    at(page, "post-quantum", "choice")
    assert len(sent) == 2 and sent[0] == sent[1], "two different keys were sent"
    assert client.get("/ecc/keys/public").json()["public_key"] == sent[0]


def test_a_page_from_in_between_is_not_the_vaults_answer(page: Page, opened):
    """A proxy's sign-in page came in place of the vault's answer, with a status that says all is well: the window said
    that the key was ready, and nothing was stored. The vault's own answer names the key. (mutations: take any answer
    of that status, or name the key in another way than the vault -> red.)"""
    client = opened()
    sent = []

    def between(route):
        sent.append(route.request.post_data_json["public_key"])
        if len(sent) == 1:
            route.fulfill(status=200, content_type="text/html", body="<h1>Sign in</h1>")
        else:
            route.continue_()
    page.route("**/ecc/keys/register", between)
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "passphrase")
    expect(page.locator(SAYS)).to_have_text(
        "The vault did not answer. Nothing is lost: press the button again.", timeout=20000)
    page.click(MAIN)
    at(page, "post-quantum", "choice")
    stored = client.get("/ecc/keys/public").json()
    assert page.evaluate("pem => zkServerKeyName(pem)", stored["public_key"]) == stored["fingerprint"]


def test_the_key_another_tab_made_is_the_key(page: Page, opened):
    opened()
    other = page.context.new_page()
    other.goto("/")
    expect(other.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    open_the_set_up(other)
    enter(other, new="silver-meadow-41", again="silver-meadow-41")
    leave_the_rest(other)
    other.close()
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")
    expect(page.locator(SAYS)).to_have_text(
        "Your encryption key was set up in another tab, with the passphrase you chose there.")
    _choose(page, "later")
    at(page, "file", "export")
    enter(page, current=PASSPHRASE, new=OF_THE_FILE, again=OF_THE_FILE)
    expect(page.locator(f"{WINDOW}-current-error")).to_have_text("This is not your encryption passphrase. Try again.",
                                                                 timeout=20000)
    expect(page.locator(f"{WINDOW}-new")).to_have_value(OF_THE_FILE)
    with page.expect_download():
        enter(page, current="silver-meadow-41")
    at(page, "file", "saved")


def test_the_notice_of_its_own_key_stands_in_the_list(page: Page, opened):
    """The server tells the person of every new key, in case it is somebody else's. Of the one this page made nothing
    pops up: on a phone it would lie over the fields of the next step."""
    opened("phone")
    _to_the_file(page)
    page.evaluate("() => loadNotifications()")
    expect(page.locator("#notif-btn")).to_have_attribute("aria-label", "Notifications, 1 new")
    expect(page.locator("#toast-container .toast")).to_have_count(0)
    page.evaluate("() => loadNotifications()")
    expect(page.locator("#toast-container .toast")).to_have_count(0)


def test_somebody_elses_key_pops_up_while_this_page_makes_its_own(page: Page, opened):
    """The same account signed in elsewhere is a moment faster. (mutation: match the notice by its title, or by a key
    being made here -> red.)"""
    opened()
    go_on = _held_back(page, "**/ecc/keys/register")
    page.fill(f"{WINDOW}-new", PASSPHRASE)
    page.fill(f"{WINDOW}-again", PASSPHRASE)
    with page.expect_request("**/ecc/keys/register"):
        page.click(MAIN)
    other = page.context.new_page()
    other.goto("/")
    expect(other.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    open_the_set_up(other)
    enter(other, new="silver-meadow-41", again="silver-meadow-41")
    at(other, "post-quantum", "choice")
    page.evaluate("() => loadNotifications()")
    expect(page.locator("#toast-container .toast")).to_contain_text(KEY_NOTICE)
    expect(other.locator("#toast-container .toast")).to_have_count(0)
    go_on()
    at(page, "post-quantum", "choice")
    expect(page.locator(SAYS)).to_contain_text("was set up in another tab")


@pytest.mark.parametrize("second", ["names another key", "names none", "by somebody named like this key"])
def test_of_two_notices_only_its_own_is_quiet(page: Page, opened, second):
    """The last one is about a vault, and names its owner, who may be called anything. (mutation: look for the key's
    name in the words -> red.)"""
    title = "A vault's key was reset by its owner" if "somebody" in second else KEY_NOTICE
    opened()

    def two(route):
        answer = route.fetch()
        got = answer.json()
        for one in [n for n in got["notifications"] if n["title"] == KEY_NOTICE]:
            assert re.fullmatch(r"[0-9a-f]{16}", one["key_name"]) and one["key_name"] not in one["body"]
            told = {"names another key": {"key_name": "0" * 16}, "names none": {"key_name": None}}.get(second)
            if told is None:
                told = {"body": f"{one['key_name']}, the owner of a zero-knowledge vault you manage, reset its key."}
                one = {k: v for k, v in one.items() if k != "key_name"}
            got["notifications"].insert(0, {**one, "id": "11111111-2222-4333-8444-555555555555", "title": title,
                                            **told})
        route.fulfill(response=answer, json=got)
    page.route(re.compile(r"/notifications\?"), two)
    _to_the_file(page)
    page.evaluate("() => loadNotifications()")
    expect(page.locator("#toast-container .toast")).to_have_count(1)
    expect(page.locator("#toast-container .toast")).to_contain_text(title)


def test_what_was_typed_goes_when_nothing_happens(page: Page, opened):
    """Before there is a key the vault's idle lock has nothing to lock, so the window keeps the same time itself.
    (mutation: leave the fields as they are -> red.)"""
    opened()
    page.evaluate("() => { _zkIdleLockMinutes = 0.03; }")
    page.fill(f"{WINDOW}-new", PASSPHRASE)
    expect(page.locator(SAYS)).to_have_text(
        "What you had typed was cleared, because nothing happened here for a while.", timeout=10000)
    assert _still_there(page) == []
    page.evaluate("() => { _zkIdleLockMinutes = 0; }")
    enter(page, new=PASSPHRASE, again=PASSPHRASE)       # and it goes on as if nothing had been
    at(page, "post-quantum", "choice")


def test_the_window_locks_itself_when_nobody_is_there_and_not_while_somebody_reads(page: Page, opened):
    """It has the passphrase from the step before, and in this page nobody has unlocked the key: the vault's idle lock
    has nothing to lock. (mutations: the window keeps the passphrase, or counts only what is typed -> red.)"""
    opened()
    _to_the_file(page)
    page.evaluate("() => { zkState.privateKey = null; _zkIdleLockMinutes = 0.1; }")
    for _ in range(9):
        page.click(f"{WINDOW}-heading")
        page.wait_for_timeout(1000)
    at(page, "file", "new")
    expect(page.locator(f"{WINDOW}[data-form='export']")).to_be_visible(timeout=15000)
    expect(page.locator(SAYS)).to_have_text("Your encryption key was locked. Enter your passphrase to go on.")
    assert _still_there(page) == []


def test_a_lock_takes_the_passphrase_and_the_window_goes_on(page: Page, opened):
    opened()
    _to_the_file(page)
    page.fill(f"{WINDOW}-new", OF_THE_FILE)
    page.evaluate("() => zkLockAllVaults()")
    at(page, "file", "export")
    expect(page.locator(SAYS)).to_have_text("Your encryption key was locked. Enter your passphrase to go on.")
    assert _still_there(page) == []
    with page.expect_download():
        enter(page, current=PASSPHRASE, new=OF_THE_FILE, again=OF_THE_FILE)
    at(page, "file", "saved")


def test_a_sign_out_leaves_nothing_of_it_for_the_next_person(page: Page, opened, person):  # noqa: F811
    opened()
    _to_the_file(page)
    page.fill(f"{WINDOW}-new", OF_THE_FILE)
    sign_out(page)
    expect(page.locator(WINDOW)).to_have_count(0)
    assert OF_THE_FILE not in page.content() and _still_there(page) == []
    _enter(page, person())
    expect(page.locator(WINDOW)).to_have_count(0)
    open_the_set_up(page)
    expect(page.locator(SAYS)).to_have_count(0)
    assert _still_there(page) == []


def test_the_first_zero_knowledge_vault_is_kept_under_it(page: Page, person):  # noqa: F811
    """(mutation: close the new vault's form as the window opens -> red.)"""
    _look(page)
    account = person("admin")
    _enter(page, account)
    page.click('.sidebar-item[data-section="vaults"]')
    page.click("#create-vault-btn")
    page.fill("#vault-name", "Contracts")
    page.select_option("#vault-type", "zero_knowledge")
    page.fill("#vault-desc", "Signed ones")
    page.click("#create-vault-form button[type=submit]")
    at(page, "passphrase")
    expect(page.locator(SAYS)).to_have_text(
        "First choose the passphrase that opens vaults like this one. What you entered for the vault is kept.")
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    _choose(page, "later")
    at(page, "file", "new")
    page.click(OTHER)
    at(page, "done")
    expect(page.locator(MAIN)).to_have_text("Continue with your new vault")
    page.click(MAIN)
    expect(page.locator(WINDOW)).to_have_count(0)
    expect(page.locator("#vault-name")).to_have_value("Contracts")
    expect(page.locator("#vault-desc")).to_have_value("Signed ones")
    page.click("#create-vault-form button[type=submit]")
    expect(page.locator("#create-vault-modal")).to_be_hidden(timeout=20000)
    client = ApiClient()
    client.login(account["_username"], account["_password"])
    made = [v["id"] for v in client.get("/vaults").json() if v["type"] == "zero_knowledge"]
    assert len(made) == 1, made
    client.delete(f"/vaults/{made[0]}")


def test_the_reminder_opens_it_and_a_slow_server_is_no_dead_button(page: Page, person):  # noqa: F811
    _look(page)
    _enter(page, person())
    _told(page)
    go_on = _held_back(page, "**/ecc/keys/public")
    page.get_by_role("button", name="Set it up").click()
    waiting = page.locator(f'{WINDOW}[data-step="opening"][aria-busy="true"]')
    expect(waiting).to_contain_text("Looking up your encryption key")
    expect(page.locator(MAIN)).to_have_text("One moment…")
    go_on()
    at(page, "passphrase")
    expect(page.locator(f"{WINDOW}-new")).to_be_focused()


@pytest.mark.parametrize("how, size, left", [
    ("the page gets smaller", "phone", 350),
    ("the keyboard lies over the page", "phone", 350),
    ("the keyboard lies over the page", "tablet", 400),
], ids=["the page gets smaller", "the keyboard lies over the page", "on a tablet"])
def test_the_button_stands_above_a_phones_keyboard(page: Page, opened, how, size, left):
    """``left``: what the keyboard leaves of the height. It comes after the press on a field, which stays in view.
    (mutations: no part of the window's for what can be seen (fit() in key-window.js), its selectors off, or no look at
    the field once the window has its new size -> red; in Safari's engine also: no look at it when it is pressed.)"""
    if how == "the keyboard lies over the page":
        page.add_init_script("""(() => {
            let height = null;
            const own = Object.getOwnPropertyDescriptor(VisualViewport.prototype, 'height');
            Object.defineProperty(VisualViewport.prototype, 'height', {
                get() { return height === null ? own.get.call(this) : height; }, configurable: true });
            window.__keyboard = (left) => { height = left; visualViewport.dispatchEvent(new Event('resize')); };
        })();""")
    opened(size)
    page.focus(f"{WINDOW}-again")
    page.wait_for_timeout(200)
    if how == "the page gets smaller":
        page.set_viewport_size({"width": SIZES[size][0], "height": left})
    else:
        page.evaluate("(left) => window.__keyboard(left)", left)
    for step in ("passphrase", "file"):
        for name in ("again", "new", "again"):
            if name == "new":               # from the top, as after the person has looked there
                page.locator(f"{WINDOW} .modal-content").evaluate("box => { box.scrollTop = 0; }")
            page.focus(f"{WINDOW}-{name}")
            page.wait_for_timeout(200)      # Safari's engine draws a change a moment later
            at_ = page.evaluate("""(ids) => ids.map((id) => {
                const b = document.querySelector(id).getBoundingClientRect();
                const over = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2);
                return [Math.round(b.top), Math.round(b.bottom), !!over && !!over.closest(id)]; })""",
                                [f"{WINDOW}-{name}", MAIN, OTHER])
            assert all(top >= 0 and bottom <= left and free for top, bottom, free in at_), (step, name, at_)
            tops = {bottom - top for top, bottom, _ in at_[1:]}
            assert len(tops) == 1 and at_[1][0] == at_[2][0], f"the two buttons stand in one row: {at_}"
        if step == "passphrase":
            _to_the_file(page)
    if how == "the keyboard lies over the page":
        page.evaluate("() => window.__keyboard(null)")
        assert _fits(page, size, "without the keyboard") == []


def test_its_fields_are_no_sign_in(page: Page, opened):
    """A password manager neither offers to save the passphrases nor fills the account's in."""
    opened()

    def fields():
        return page.evaluate("""(those) => [...document.querySelectorAll(those)]
            .map(i => [i.id, i.type, i.getAttribute('autocomplete'), !!i.form])""", FIELDS)
    assert fields() == [[f"key-window-{name}", "password", "one-time-code", False] for name in ("new", "again")]
    page.click(f"{WINDOW}-show")
    assert [kind for _, kind, *_ in fields()] == ["text", "text"]
    enter(page, new="short", again="short")
    expect(page.locator(f"{WINDOW}-new-error")).to_contain_text("at least 12 characters")
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")
    _choose(page, "later")
    at(page, "file", "new")
    assert fields() == [[f"key-window-{name}", "password", "one-time-code", False] for name in ("new", "again")]


def test_every_step_is_read_out(page: Page, opened):
    """The dialog has its name, each field its words, and where the person is is said in the list of steps."""
    opened()
    window = page.get_by_role("dialog", name="Set up your encryption key")
    expect(window).to_be_visible()
    now = window.locator('[aria-current="step"]')
    expect(now).to_contain_text("Passphrase")
    expect(page.locator(f"{WINDOW}-new")).to_have_accessible_name("Passphrase")
    expect(page.locator(f"{WINDOW}-new")).to_have_accessible_description(
        re.compile("At least 12 characters.*Nobody can recover this passphrase"))
    enter(page, new="short")        # one line about a field: what is wrong with it, and no hint beside it
    expect(page.locator(f"{WINDOW}-new-error")).to_be_visible()
    expect(page.locator(f"{WINDOW}-new-help")).to_be_hidden()
    _to_the_file(page)
    expect(now).to_contain_text("Recovery file")
    page.click(OTHER)
    at(page, "done")
    expect(page.locator(f"{WINDOW}-heading")).to_be_focused()
    page.click(MAIN)
    close_the_accounts_key(page)
    expect(page.locator(ACCOUNTS)).to_be_hidden()
