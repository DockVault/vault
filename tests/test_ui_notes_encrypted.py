"""UI: notes the server cannot read, through the real page and the real server, in each browser engine: choosing it,
the notes there were before, writing and reading, two devices, a lock in the middle, and turning back.

What the server has is read over the API, as whoever holds the database would see it. Chromium runs everywhere; Firefox
and WebKit run where Playwright has them installed.
"""
import json
import re
import time
from pathlib import Path

import pytest
from playwright.sync_api import TimeoutError as PlaywrightTimeout
from playwright.sync_api import expect

from _ui_encryption_key import without_a_post_quantum_key
from conftest import ApiClient, BASE_URL, unique

from app.core import note_encryption as ne
from app.core import note_encryption_settings

pytestmark = [pytest.mark.ui, pytest.mark.skipif(
    note_encryption_settings.HELD, reason="no deployment offers encrypted notes yet")]

PASSPHRASE = "passphrase-NE-123"
WORDS = "bread and milk"
ASK, EDITOR, MEANWHILE = "#notes-encrypt-modal", "#note-editor-modal", "#note-meanwhile-modal"
MORE = "#notes-encrypt-more-modal"
TITLE, BODY = "#note-editor-title-input", "#note-editor-body-input"
PROMPT = "#confirm-modal-input"
CUT_OFF = re.compile(r"(https?:/)?/[^/ ]+/client-tasks/[0-9a-f-]{36}/progress due to access control checks\.")


@pytest.fixture(params=["chromium", "firefox", "webkit"])
def engine(playwright, request):
    kind = getattr(playwright, request.param)
    if request.param != "chromium" and not Path(kind.executable_path).exists():
        pytest.skip(f"Playwright's {request.param} is not installed here")
    browser = kind.launch()
    yield browser
    browser.close()


@pytest.fixture
def ann(admin):
    """(her client, her name, her password)."""
    before = {k: admin.get("/settings").json().get(k) for k in ("zero_knowledge_enabled", "notes_encryption")}
    admin.put("/settings", json={"zero_knowledge_enabled": True}).raise_for_status()
    user = admin.create_user(role="user")
    client = ApiClient(BASE_URL)
    client.login(user["_username"], user["_password"])
    assert client.get("/zk-enabled").json()["notes_encryption"]["offered"] is False         # no key yet
    try:
        yield client, user["_username"], user["_password"]
    finally:
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": before["zero_knowledge_enabled"]})


class Device:
    """A browser of its own, signed in, with everything it sent about notes."""

    def __init__(self, browser, ann, state=None):
        _client, name, password = ann
        self.context = browser.new_context(base_url=BASE_URL, storage_state=state)
        self.sent, self.failed = [], []
        self.page = self.context.new_page()
        self.context.on("request", self._note)
        # A layout notice that WebKit calls an error; nothing is wrong and nothing is lost.
        self.page.on("pageerror", lambda e: None if "ResizeObserver loop" in str(e) else self.failed.append(str(e)))
        self.page.goto("/")
        self.page.fill("#username", name)
        self.page.fill("#password", password)
        self.page.click("#login-form button[type=submit]")
        expect(self.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)

    def _note(self, request):
        if "/note" in request.url and request.method != "GET":
            self.sent.append((request.method, request.url, request.post_data or ""))

    def key(self):
        page = self.page
        page.click("#profile-btn")
        page.click("#encryption-key-btn")
        expect(page.locator("#encryption-key-modal")).to_be_visible(timeout=10000)
        page.click("#encryption-key-setup-btn")
        expect(page.locator("#confirm-modal")).to_be_visible(timeout=10000)
        page.click("#confirm-modal-confirm-btn")
        for _ in range(2):
            expect(page.locator(PROMPT)).to_be_visible(timeout=10000)
            page.fill(PROMPT, PASSPHRASE)
            page.click("#confirm-modal-confirm-btn")
        without_a_post_quantum_key(page)
        expect(page.locator("#encryption-key-status")).to_contain_text("set up and active", timeout=30000)
        page.locator("#encryption-key-modal .close-modal-btn").first.click()
        expect(page.locator("#encryption-key-modal")).to_be_hidden(timeout=10000)

    def notes(self):
        self.page.click('.sidebar-item[data-section="notes"]')
        expect(self.page.locator("#notes-section")).to_be_visible(timeout=10000)

    def passphrase(self):
        expect(self.page.locator(PROMPT)).to_be_visible(timeout=15000)
        self.page.fill(PROMPT, PASSPHRASE)
        self.page.click("#confirm-modal-confirm-btn")

    def press(self, button):
        """Press a button (a selector or a locator) that a message may lie over. One stays for as long as the pointer
        rests on it, so the pointer goes away and comes back, as a person's does."""
        button = self.page.locator(button) if isinstance(button, str) else button
        for _ in range(5):
            self.page.mouse.move(2, 400)
            expect(self.page.locator("#toast-container .toast")).to_have_count(0, timeout=20000)
            try:
                return button.click(timeout=3000)
            except PlaywrightTimeout:           # one came at that very moment
                continue
        pytest.fail("a message stayed over the button")

    def new(self):
        """The editor for another note."""
        self.press("#note-new-btn")
        expect(self.page.locator(EDITOR)).to_be_visible(timeout=10000)

    def card(self, text):
        return self.page.locator("#notes-list .card", has_text=text)

    def edit(self, title):
        self.card(title).get_by_role("button", name="Edit", exact=True).click()
        expect(self.page.locator(EDITOR)).to_be_visible(timeout=10000)

    def save(self, *, body, title=None):
        if title is not None:
            self.page.fill(TITLE, title)
        self.page.fill(BODY, body)
        self.page.click("#note-editor-save")

    def saved(self, **typed):
        self.save(**typed)
        expect(self.page.locator(EDITOR)).to_be_hidden(timeout=20000)


@pytest.fixture
def device(engine, ann):
    made = []

    def another(state=None):
        made.append(Device(engine, ann, state))
        return made[-1]
    yield another
    for one in made:
        assert one.failed == []
        one.context.close()


def kept(client):
    return {n["id"]: n for n in client.get("/notes").json()["notes"]}


def until(check, what, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        got = check()
        if got:
            return got
        time.sleep(0.25)
    pytest.fail(f"timed out waiting for {what}")


def all_encrypted(client, how_many):
    def look():
        notes = kept(client)
        return len(notes) == how_many and all(n["encrypted"] for n in notes.values()) and notes
    return until(look, f"{how_many} encrypted notes")


def nothing_readable(client, *devices):
    """No word of a note went to the server or came from it."""
    assert WORDS not in json.dumps(kept(client))
    for one in devices:
        assert one.sent and not [sent for sent in one.sent if WORDS in sent[2]]
    assert {(n["title"], n["body"]) for n in kept(client).values()} <= {(ne.PLACEHOLDER_TITLE, ne.PLACEHOLDER_BODY),
                                                                       ("", "")}


def before_it(client, how_many):
    made = [unique("old") for _ in range(how_many)]
    for title in made:
        client.post("/notes", json={"title": title, "body": f"{WORDS} {title}"}).raise_for_status()
    return made


def more(one, how_many):
    """The question about notes this browser never heard a yes for, answered with yes."""
    expect(one.page.locator(MORE)).to_contain_text("Encrypt 1 more note?" if how_many == 1 else
                                                   f"Encrypt {how_many} more notes?", timeout=20000)
    one.page.locator(f"{MORE} button.btn-primary").click()


def chosen(one):
    """The question, answered with yes on the notes page."""
    one.notes()
    expect(one.page.locator(ASK)).to_be_visible(timeout=15000)
    expect(one.page.locator(ASK)).to_contain_text("The server then cannot read them.")
    one.page.click(f"{ASK} button:has-text('Encrypt my notes')")


def test_the_notes_there_were_are_encrypted_and_read_again_after_a_sign_in(ann, device):
    client = ann[0]
    titles = before_it(client, 3)
    first = device()
    first.key()
    chosen(first)
    all_encrypted(client, 3)
    nothing_readable(client, first)
    for title in titles:                                            # and the page still shows them
        expect(first.card(title)).to_contain_text(f"{WORDS} {title}", timeout=20000)

    second = device()
    second.notes()
    second.passphrase()                                             # asked for once, by the page itself
    for title in titles:
        expect(second.card(title)).to_contain_text(f"{WORDS} {title}", timeout=20000)
    second.page.fill("#notes-search", titles[1])
    expect(second.page.locator("#notes-list .card")).to_have_count(1, timeout=10000)
    expect(second.card(titles[1])).to_be_visible()


def test_a_note_is_written_and_changed_encrypted(ann, device):
    client = ann[0]
    one = device()
    one.key()
    chosen(one)
    title = unique("new")
    one.new()
    one.saved(title=title, body=f"{WORDS}, first")
    expect(one.card(title)).to_contain_text(f"{WORDS}, first", timeout=10000)
    one.edit(title)
    expect(one.page.locator(BODY)).to_have_value(f"{WORDS}, first")
    one.saved(body=f"{WORDS}, second")
    expect(one.card(title)).to_contain_text(f"{WORDS}, second", timeout=10000)
    (note,) = all_encrypted(client, 1).values()
    assert note["revision"] == 2
    nothing_readable(client, one)

    one.page.reload()
    expect(one.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    one.notes()
    one.passphrase()
    expect(one.card(title)).to_contain_text(f"{WORDS}, second", timeout=20000)


@pytest.mark.parametrize("keep", ["mine", "theirs"])
def test_two_devices_in_one_note_lose_neither_text(ann, device, keep):
    client = ann[0]
    first = device()
    first.key()
    chosen(first)
    title = unique("both")
    first.new()
    first.saved(title=title, body=f"{WORDS} as it was")
    expect(first.card(title)).to_be_visible(timeout=10000)
    second = device()
    second.notes()
    second.passphrase()
    expect(second.card(title)).to_be_visible(timeout=20000)
    first.edit(title)
    second.edit(title)
    first.saved(body=f"{WORDS} from the first")
    second.save(body=f"{WORDS} from the second")
    expect(second.page.locator(MEANWHILE)).to_be_visible(timeout=20000)
    expect(second.page.locator(BODY)).to_have_value(f"{WORDS} from the second")
    if keep == "mine":
        second.page.click(f"{MEANWHILE} button:has-text('Keep mine as a new note')")
        expect(second.page.locator(EDITOR)).to_be_hidden(timeout=20000)
        expect(second.card(title)).to_have_count(2, timeout=20000)
        expect(second.card(f"{WORDS} from the first")).to_be_visible(timeout=20000)
        expect(second.card(f"{WORDS} from the second")).to_be_visible(timeout=20000)
        all_encrypted(client, 2)
    else:
        second.page.click(f"{MEANWHILE} button:has-text('Show the other version')")
        second.page.click("#confirm-modal-confirm-btn")
        expect(second.page.locator(BODY)).to_have_value(f"{WORDS} from the first", timeout=20000)
        second.saved(body=f"{WORDS} from both")
        (note,) = all_encrypted(client, 1).values()
        assert note["revision"] == 3
    nothing_readable(client, first, second)


def test_a_lock_midway_stops_it_and_an_unlock_goes_on(ann, device):
    client = ann[0]
    titles = before_it(client, 12)
    one = device()
    one.key()
    held = []

    def locks(route):
        """The fourth note's encrypted version, asked for after the lock."""
        held.append(route.request.url)
        if len(held) == 4:
            one.page.evaluate("() => zkLockAllVaults()")
        route.continue_()
    one.page.route(re.compile(r"/notes/[0-9a-f-]+/beside$"), locks)
    chosen(one)
    until(lambda: len(held) >= 4 or one.page.wait_for_timeout(50), "the fourth step")
    one.page.wait_for_timeout(1500)
    some = [n for n in kept(client).values() if n["encrypted"]]
    assert 0 < len(some) < 12, "locked too early or too late to say anything"
    before = len(held)
    one.page.wait_for_timeout(1500)
    assert len(held) == before                                      # nothing goes on behind a lock
    expect(one.page.locator("#notes-lock-btn")).to_contain_text("Unlock", timeout=10000)
    # What is encrypted is no longer on the page, what is not still is.
    assert one.page.locator("#notes-list .card", has_text=WORDS).count() == 12 - len(some)
    one.press("#notes-lock-btn")
    one.passphrase()
    until(lambda: all(n["encrypted"] for n in kept(client).values()) or one.page.wait_for_timeout(200), "the rest")
    for title in titles:
        expect(one.card(title)).to_contain_text(f"{WORDS} {title}", timeout=20000)
    nothing_readable(client, one)


def test_a_lock_leaves_no_word_of_a_note_in_the_page(ann, device, links_on):
    """With a question open that names the note, with an editor that shows it, and with a link that is being made."""
    client = ann[0]
    one = device()
    one.key()
    chosen(one)
    title = unique("mine")
    one.new()
    one.saved(title=title, body=WORDS)
    page = one.page

    def nothing_left(opened):
        expect(opened).to_be_visible(timeout=10000)
        page.evaluate("() => zkLockAllVaults()")
        expect(opened).to_be_hidden(timeout=10000)
        there = page.evaluate("() => document.body.textContent + '|' + [...document.querySelectorAll("
                              "'input, textarea')].map((field) => field.value).join('|')")
        assert title not in there and WORDS not in there and "/l/" not in there
        one.press("#notes-lock-btn")
        one.passphrase()
        expect(one.card(title)).to_contain_text(WORDS, timeout=20000)

    one.press(one.card(title).get_by_role("button", name="Delete", exact=True))
    expect(page.locator("#confirm-modal")).to_contain_text(title)
    nothing_left(page.locator("#confirm-modal"))
    assert len(kept(client)) == 1
    one.edit(title)
    nothing_left(page.locator(EDITOR))

    held = []
    page.route(re.compile(r"/note-links$"), lambda route: held.append(route) if route.request.method == "POST"
               else route.continue_())
    one.press(one.card(title).get_by_role("button", name="Share", exact=True))
    page.click("#note-share-public")
    page.select_option("#note-public-tag", label="Open")
    page.fill("#note-public-message", f"{WORDS} for you")
    page.click("#note-public-create")
    until(lambda: held or page.wait_for_timeout(50), "the link on its way")
    nothing_left(page.locator("#note-public-link-modal"))
    held[0].continue_()
    expect(page.locator("#toast-container")).to_contain_text("It is under Shared.", timeout=20000)
    assert page.input_value("#note-public-link-value") == ""
    nothing_readable(client, one)


@pytest.mark.parametrize("step", ["PUT", "GET", "POST"])
def test_a_page_closed_midway_loses_nothing_and_the_next_one_goes_on(ann, device, step):
    """The step is done on the server and its answer never comes. The next page waits for the turn of the closed one.
    The same browser remembers what was chosen, but no hash of a note's words outlives a sign-in screen: it asks for the
    rest, by number, as another browser does (after the GET)."""
    client = ann[0]
    titles = before_it(client, 3)
    one = device()
    one.key()
    done = []

    def lost(route):
        if done or route.request.method != step:
            return route.continue_() if not done else None
        route.fetch()
        done.append(True)
    one.page.route(re.compile(r"/notes/[0-9a-f-]+/beside(/confirm)?$"), lost)
    chosen(one)
    until(lambda: done or one.page.wait_for_timeout(50), step)
    state = one.context.storage_state()
    state["cookies"] = []                                           # its storage alone: it signs in again
    one.context.close()
    notes = kept(client).values()
    assert sum(n["encrypted"] for n in notes) == (1 if step == "POST" else 0)
    assert {n["title"] for n in notes if not n["encrypted"]} <= set(titles)

    two = device(None if step == "GET" else state)
    two.notes()
    if step == "POST":
        two.passphrase()                                            # an encrypted note is there
    else:
        two.page.evaluate("() => { zkEnsureUnlocked(); }")
        two.passphrase()
    more(two, 2 if step == "POST" else 3)
    for title in titles:
        expect(two.card(title)).to_contain_text(f"{WORDS} {title}", timeout=20000)
    # The closed page's turn runs out first (two minutes); a page left open looks again by itself or at an unlock.

    def look():
        if all(n["encrypted"] for n in kept(client).values()):
            return True
        two.page.evaluate("() => clientTasksAt('unlock')")
        two.page.wait_for_timeout(5000)
        return False
    until(look, "the rest", seconds=240)
    expect(two.page.locator(MORE)).to_be_hidden()
    for title in titles:
        expect(two.card(title)).to_contain_text(f"{WORDS} {title}", timeout=20000)
    nothing_readable(client, two)


def test_a_page_loaded_again_midway_goes_on_with_its_own_turn(ann, device):
    """The same tab does not wait for the two minutes a turn lasts: it is its own."""
    client = ann[0]
    titles = before_it(client, 8)
    one = device()
    one.key()
    held = []

    def third(route):
        held.append(route.request.url)
        if len(held) != 3:                                          # that one is never answered
            route.continue_()
    one.page.route(re.compile(r"/notes/[0-9a-f-]+/beside$"), third)
    chosen(one)
    until(lambda: len(held) >= 3 or one.page.wait_for_timeout(50), "the third step")
    one.page.reload()
    expect(one.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    assert not all(n["encrypted"] for n in kept(client).values())
    one.notes()
    one.passphrase()                                                # an encrypted note is there
    until(lambda: all(n["encrypted"] for n in kept(client).values()) or one.page.wait_for_timeout(200), "the rest")
    for title in titles:
        expect(one.card(title)).to_contain_text(f"{WORDS} {title}", timeout=20000)
    expect(one.page.locator(MORE)).to_be_hidden()
    nothing_readable(client, one)
    # WebKit calls it an error of the page that the reload cut off the request which says how far it is.
    cut = [e for e in one.failed if CUT_OFF.fullmatch(e)]
    assert len(cut) <= 1 and one.failed == cut
    one.failed.clear()


def test_a_note_that_turns_up_later_waits_for_its_own_yes(ann, device):
    """Written elsewhere without encryption, or put there by the server: nothing takes it over by itself."""
    client = ann[0]
    one = device()
    one.key()
    chosen(one)
    until(lambda: client.get("/zk-enabled").json()["notes_encryption"]["choice"] == "on"
          or one.page.wait_for_timeout(50), "the choice on the server")
    (late,) = before_it(client, 1)
    one.page.reload()
    expect(one.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    one.notes()
    one.page.evaluate("() => { zkEnsureUnlocked(); }")
    one.passphrase()
    expect(one.page.locator(MORE)).to_contain_text(late, timeout=20000)
    one.page.wait_for_timeout(1500)
    assert not any(n["encrypted"] for n in kept(client).values())
    more(one, 1)
    all_encrypted(client, 1)
    expect(one.card(late)).to_contain_text(f"{WORDS} {late}", timeout=20000)
    nothing_readable(client, one)


def test_an_encrypted_note_sent_readable_is_said_and_left_alone(ann, device):
    """The answer to the list is changed on its way, as a server could."""
    client = ann[0]
    one = device()
    one.key()
    chosen(one)
    one.page.mouse.move(2, 400)
    one.page.evaluate("() => openNoteEditor()")                     # at once, while the choice is on its way
    expect(one.page.locator("#note-editor-who")).to_contain_text("The server cannot read this note.", timeout=10000)
    one.saved(title=(title := unique("mine")), body=WORDS)
    expect(one.card(title)).to_be_visible(timeout=10000)

    def forged(route):
        answer = route.fetch()
        data = answer.json()
        for note in data["notes"]:
            note.update(encrypted=False, title="the account is", body="XX99")
            note.pop("sealed", None)
        route.fulfill(response=answer, json=data)
    one.page.route(re.compile(r"/notes(\?.*)?$"), forged)
    one.page.click('.sidebar-item[data-section="dashboard"]')
    one.notes()
    expect(one.card("the account is")).to_contain_text("It was encrypted before.", timeout=20000)
    expect(one.page.locator("#notes-readable-again")).to_contain_text("1 note was encrypted before", timeout=10000)
    one.page.evaluate("() => clientTasksAt('unlock')")
    one.page.wait_for_timeout(1500)
    assert not [sent for sent in one.sent if "/beside" in sent[1]]
    expect(one.page.locator(MORE)).to_be_hidden()


def test_a_note_made_readable_elsewhere_is_encrypted_again_by_whoever_looked_at_it(ann, device):
    client = ann[0]
    (title,) = before_it(client, 1)
    one = device()
    one.key()
    chosen(one)
    (note,) = all_encrypted(client, 1).values()
    expect(one.card(title)).to_contain_text(WORDS, timeout=20000)
    client.patch(f"/notes/{note['id']}", json={"title": title, "body": f"{WORDS}, elsewhere", "readable": True,
                                               "revision": note["revision"]}).raise_for_status()
    one.page.click('.sidebar-item[data-section="dashboard"]')
    one.notes()
    said = one.page.locator("#notes-readable-again")
    expect(said).to_contain_text("1 note was encrypted before", timeout=20000)
    one.page.wait_for_timeout(1500)
    assert not any(n["encrypted"] for n in kept(client).values())
    one.press(said.get_by_role("button", name="I looked at it, encrypt it again"))
    all_encrypted(client, 1)
    expect(said).to_be_hidden(timeout=20000)
    expect(one.card(title)).to_contain_text(f"{WORDS}, elsewhere", timeout=20000)
    nothing_readable(client, one)


def test_turning_back_makes_them_readable_again(ann, device):
    client = ann[0]
    titles = before_it(client, 3)
    one = device()
    one.key()
    chosen(one)
    all_encrypted(client, 3)
    page = one.page
    page.click("#profile-btn")
    page.click("#encryption-key-btn")
    page.click("button:has-text('Stop encrypting my notes')")
    expect(page.locator("#confirm-modal")).to_contain_text("The server will be able to read your notes again.")
    page.click("#confirm-modal-confirm-btn")
    until(lambda: not any(n["encrypted"] for n in kept(client).values()) or page.wait_for_timeout(200), "readable")
    assert {(n["title"], n["body"]) for n in kept(client).values()} == {(t, f"{WORDS} {t}") for t in titles}


@pytest.fixture
def links_on(admin):
    before = admin.get("/settings").json()
    admin.put("/settings", json={"public_note_links_enabled": True}).raise_for_status()
    yield
    admin.put("/settings", json={"public_note_links_enabled": before["public_note_links_enabled"]})


def test_a_link_to_an_encrypted_note_opens_only_with_its_whole_address(ann, device, engine, links_on):
    """Made, shown again on another device, and opened by somebody with no account."""
    client = ann[0]
    one = device()
    one.key()
    chosen(one)
    title, message = unique("shared"), f"{WORDS} for you"
    one.new()
    one.saved(title=title, body=f"{WORDS}, <b>two</b>")
    page = one.page
    one.press(one.card(title).get_by_role("button", name="Share", exact=True))
    page.click("#note-share-public")
    expect(page.locator("#note-public-who")).to_have_text(
        "Encrypted in your browser. Whoever has the whole link can read it. The server cannot. The browser that opens it "
        "keeps the link in its history: for a shared computer, set a PIN, an end date or a number of views.")
    page.select_option("#note-public-tag", label="Open")
    page.fill("#note-public-message", message)
    page.click("#note-public-create")
    expect(page.locator("#note-public-whole")).to_be_visible(timeout=20000)
    address = page.input_value("#note-public-link-value")
    start, key = address.split("#")
    assert re.fullmatch(r"[A-Za-z0-9_-]{64}", key)
    page.click("#note-public-done")

    listed = json.dumps(client.get("/note-links").json())
    assert WORDS not in listed and title not in listed and key not in listed
    page.click('[data-notes-tab="shared"]')
    expect(page.locator("#notes-shared-list .note-link-title")).to_have_text(title, timeout=20000)

    visitor = engine.new_context(base_url=BASE_URL)
    asked = []
    visitor.on("request", lambda r: asked.append(r.url + (r.post_data or "")))
    try:
        cut = visitor.new_page()
        cut.goto(start)
        expect(cut.locator("#notice")).to_contain_text("The address of this link is not complete", timeout=10000)
        opened = visitor.new_page()
        failed = []
        opened.on("pageerror", lambda e: failed.append(str(e)))
        opened.goto(address)
        opened.click("#reveal-btn", timeout=10000)
        expect(opened.locator("#note-title")).to_have_text(title, timeout=10000)
        expect(opened.locator("#note-body")).to_have_text(f"{WORDS}, <b>two</b>")
        expect(opened.locator("#owner-message")).to_have_text(message)
        assert opened.url == start and failed == []
        # Nor does the tab's history have it: going on and back does not bring the key again.
        opened.goto("/recording")
        opened.go_back()
        assert opened.url == start and "#" not in opened.evaluate("() => location.href")
        assert not [sent for sent in asked if key in sent]
    finally:
        visitor.close()
    (link,) = client.get("/note-links").json()["links"]
    assert link["use_count"] == 1                                   # the address that was cut spent nothing
    nothing_readable(client, one)

    other = device()
    other.notes()
    other.passphrase()
    other.page.click('[data-notes-tab="shared"]')
    expect(other.page.locator("#notes-shared-list .note-link-title")).to_have_text(title, timeout=20000)
    other.page.evaluate("() => { navigator.clipboard.writeText = async (text) => { window.copied = text; }; }")
    other.page.locator("#notes-shared-list").get_by_role("button", name="Show link again").click()
    until(lambda: other.page.evaluate("() => window.copied") or other.page.wait_for_timeout(50), "the address", 20)
    assert other.page.evaluate("() => window.copied") == address
