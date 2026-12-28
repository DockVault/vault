"""What could not be read is not "none", and a question without an answer is not a "no".

Where the vault gave no answer (busy for longer than the page waits, or a fault), the page says "... could not be
loaded" with "Try again" in the place of the list, and a dialog that needs the answer waits with its button. Nothing of
a failure is kept: the next question is asked. What the server refuses, or has turned off, reads as the server has it.
And the copy that shows a link again is given up only where there is no key: else the page says, with the link still on
the screen, that it was not saved, and saves it once more.
"""
# ruff: noqa: F811 -- the fixture of the rooms' tests is taken by its name
import json
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_busy_once_costs_nothing import SENTENCE, _refuse, _sign_in, wrong      # noqa: F401 -- a fixture
from test_ui_rooms import people                                                    # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

OFF = {"enabled": False, "tags": [], "reason": None}


def _answers(page: Page, path, *answers):
    """The questions for ``path``, in turn: a number is a refusal with that status, anything else the answer; the last
    one for every question after. Answers the questions that were asked."""
    asked = []

    def answer(route):
        if route.request.method != "GET":
            return route.fallback()
        asked.append(route.request.url)
        it = answers[min(len(asked), len(answers)) - 1]
        if it is None:
            return route.fallback()
        if isinstance(it, int):
            status = it
            body = {"detail": SENTENCE, "reason": "busy"} if it == 503 else {"detail": "Not this time."}
        else:
            body, status = it, 200
        return route.fulfill(status=status, body=json.dumps(body),
                             headers={"Content-Type": "application/json",
                                      **({"Retry-After": "1"} if it == 503 else {})})
    page.route(lambda url: re.fullmatch(path, urlparse(url).path) is not None, answer)
    return asked


def _administrator(page: Page, admin_creds):
    # The lists of tags are among the advanced settings. (A sandboxed frame in the page has no storage.)
    page.add_init_script("try { localStorage.setItem('settingsAdvanced', 'true'); } catch (_) {}")
    _sign_in(page, {"_username": admin_creds["username"], "_password": admin_creds["password"]})


# ------------------------------------------------------------------------- the administrators' lists

LISTS = {
    "departments": ("() => navigateToSection('groups')", "/groups", "#groups-tree",
                    "The departments could not be loaded.", "No departments yet"),
    "share tags": ("sharing", "/share-tags", "#share-tags-list", "The share tags could not be loaded.",
                   "No share tags yet"),
    "link tags": ("notelinks", "/note-link-tags", "#nl-tags-list", "The link tags could not be loaded.",
                  "No note-link tags yet"),
    "upload-link tags": ("uploadlinks", "/receiver-tags", "#rt-tags-list", "The upload-link tags could not be loaded.",
                         "No upload-link tags yet"),
}
TO_TAB = """(tab) => { navigateToSection('settings');
    document.querySelector(`.settings-nav [data-tab="${tab}"]`).click(); }"""


@pytest.mark.parametrize("name", list(LISTS))
def test_a_list_that_did_not_come_says_so_and_is_asked_again(page: Page, admin_creds, wrong, name):
    open_it, path, place, sentence, none = LISTS[name]
    asked = _answers(page, path, 500)
    _administrator(page, admin_creds)
    if open_it.startswith("()"):
        page.evaluate(open_it)
    else:
        page.evaluate(TO_TAB, open_it)
    said = page.locator(place).get_by_role("alert")
    expect(said).to_contain_text(sentence, timeout=15000)
    expect(page.locator(place)).not_to_contain_text(none)
    before = 0
    while before != len(asked):             # a page that opens may ask for its list more than once
        before = len(asked)
        page.wait_for_timeout(1000)
    again = said.get_by_role("button", name="Try again")
    again.focus()
    again.press("Enter")
    expect(again).to_be_focused(timeout=15000)                             # in vain, and the keyboard is still there
    page.unroute_all()
    asked = _answers(page, path, [])
    again.click()
    expect(page.locator(place)).to_contain_text(none, timeout=15000)       # an answer: there are none
    expect(said).to_have_count(0)
    assert before and asked


def test_a_busy_list_says_it_is_still_coming_and_comes(page: Page, admin_creds, wrong):
    busy = _answers(page, "/share-tags", 503)
    _administrator(page, admin_creds)
    page.evaluate(TO_TAB, "sharing")
    place = page.locator("#share-tags-list")
    expect(place).to_contain_text("The list is still coming.", timeout=15000)
    expect(place).not_to_contain_text("No share tags yet")
    # Busy until the sentence was seen, however slow this machine is; the later answer goes first, with no gap between
    # the two in which the vault's own list would come.
    asked = _answers(page, "/share-tags", [])
    expect(place).to_contain_text("No share tags yet", timeout=15000)
    assert busy and asked


def test_an_auditors_open_cases_that_did_not_come_are_not_none(page: Page, admin_creds, wrong):
    grant = {"id": "g1", "user_id": "u1", "username": "uma", "status": "active", "role": "user"}
    _answers(page, "/compliance/auditors", {"grants": [grant], "grant_days": 90})
    asked = _answers(page, "/compliance/cases", 500)
    _administrator(page, admin_creds)
    page.evaluate("() => navigateToSection('compliance')")
    page.locator('#compliance-section .tab-btn[data-cmp-tab="auditors"]').click()
    cell = page.locator('.cmp-grant-row[data-username="uma"] [data-label="Open cases"]')
    expect(cell).to_have_text("Not known", timeout=15000)
    said = page.locator("#compliance-section .list-not-loaded")
    expect(said).to_contain_text("The open cases could not be loaded.")
    page.unroute_all()
    _answers(page, "/compliance/auditors", {"grants": [grant], "grant_days": 90})
    _answers(page, "/compliance/cases", {"cases": [{"id": "c1", "auditor": "uma", "status": "active", "vaults": []}]})
    said.get_by_role("button", name="Try again").click()
    expect(cell).to_have_text("1", timeout=15000)
    expect(said).to_have_count(0)
    assert asked


# ------------------------------------------------------------------------------ dialogs that need an answer

@pytest.fixture
def in_a_vault(page: Page, people, wrong):
    """Somebody inside a vault of their own, with one file in it."""
    client, user = people("ada")
    vault = client.create_vault(name=unique("Papers"))
    _sign_in(page, user)
    page.evaluate("(id) => openVault(id)", vault["id"])
    expect(page.locator("#vault-view-title")).to_have_text(vault["name"], timeout=15000)
    yield client, user, vault
    client.delete_vault(vault["id"])


# A tag that lets people be named: where a share names them one by one (a personal vault), no other tag is offered.
TAG = {"id": "11111111-1111-4111-8111-111111111111", "name": "Everyday", "is_active": True,
       "targets": ["file", "folder"], "allowed_audiences": ["users", "departments"], "colour": "#336699",
       "color": "#336699"}

DIALOGS = {
    "a new share": {
        "path": "/share-policy", "dialog": "#create-share-modal", "button": "#share-create-submit",
        "place": "#share-tag-select", "sentence": "What you can share here could not be loaded.",
        "no": "Sharing is not enabled on this deployment",
        "open": "() => { openCreateShareModal('vault', state.currentVault.id, state.currentVault.name); }",
        "yes": {"sharing_enabled": True, "tags": [TAG]}, "off": {"sharing_enabled": False, "tags": []}},
    "a public link": {
        "path": "/public-link-policy", "dialog": "#public-file-link-modal", "button": "#pfl-create",
        "place": "#pfl-tag", "sentence": "The link types could not be loaded.",
        "no": "Public file links are turned off",
        "open": """() => { state._pflPolicy = null;
            openPublicFileLink(state.currentVault.id, 'file', '22222222-2222-4222-8222-222222222222', 'a.txt'); }""",
        "yes": {"enabled": True, "tags": [TAG]}, "off": OFF},
    "moving files into a vault": {
        "path": "/vaults", "dialog": "#move-to-vault-modal", "button": "#mtv-move",
        "place": "#mtv-dest", "sentence": "Your vaults could not be loaded.",
        "no": "No vault of yours can take",
        "open": """() => { window._moveToVaultTargets = () => [{ id: 'f', name: 'a.txt', type: 'file' }];
            openMoveToVaultModal(); }""",
        "yes": [{"id": "44444444-4444-4444-8444-444444444444", "name": TAG["name"], "type": "standard",
                 "is_owner": True}], "off": []},
}


@pytest.mark.parametrize("name", list(DIALOGS))
def test_a_dialog_waits_with_its_button_until_it_knows(page: Page, in_a_vault, name):
    d = DIALOGS[name]
    _answers(page, d["path"], 500, d["yes"])
    page.evaluate(d["open"])
    dialog, button = page.locator(d["dialog"]), page.locator(d["button"])
    expect(dialog).to_be_visible()
    said = dialog.locator(".list-not-loaded")
    expect(said).to_contain_text(d["sentence"], timeout=15000)
    expect(button).to_be_disabled()
    expect(dialog).not_to_contain_text(d["no"])
    assert page.locator(d["place"]).input_value() == "", "the words are sent as a choice"
    again = said.get_by_role("button", name="Try again")
    again.focus()
    again.press("Enter")
    expect(page.locator(d["place"])).to_contain_text(TAG["name"], timeout=15000)
    expect(button).to_be_enabled()
    expect(said).to_have_count(0)
    expect(page.locator(d["place"])).to_be_focused()        # the button that had the keyboard is gone


@pytest.mark.parametrize("name", list(DIALOGS))
def test_a_dialog_asked_of_a_busy_vault_opens_and_fills_itself(page: Page, in_a_vault, name):
    d = DIALOGS[name]
    asked = _answers(page, d["path"], 503, d["yes"])
    page.evaluate(d["open"])
    expect(page.locator(d["dialog"])).to_be_visible()
    assert page.locator(d["button"]).is_disabled()
    expect(page.locator(d["dialog"])).not_to_contain_text(d["no"])
    expect(page.locator(d["place"])).to_contain_text(TAG["name"], timeout=15000)
    expect(page.locator(d["button"])).to_be_enabled()
    assert len(asked) >= 2


@pytest.mark.parametrize("answer", ["off", 403, 404])
@pytest.mark.parametrize("name", list(DIALOGS))
def test_what_is_turned_off_reads_as_it_did(page: Page, in_a_vault, name, answer):
    d = DIALOGS[name]
    asked = _answers(page, d["path"], d["off"] if answer == "off" else answer)
    page.evaluate(d["open"])
    expect(page.locator(d["dialog"])).to_contain_text(d["no"], timeout=15000)
    expect(page.locator(d["dialog"]).locator(".list-not-loaded")).to_have_count(0)
    expect(page.locator(d["button"])).to_be_disabled()
    assert asked


def test_a_note_offers_its_public_link_when_it_is_known_to(page: Page, in_a_vault):
    _answers(page, "/note-link-policy", 500, {"enabled": True, "tags": [TAG], "entitled": True})
    page.evaluate("() => openNoteShare('33333333-3333-4333-8333-333333333333')")
    dialog, tile = page.locator("#note-share-modal"), page.locator("#note-share-public")
    expect(dialog).to_be_visible()
    said = dialog.locator(".list-not-loaded")
    expect(said).to_contain_text("Whether you can make a public link could not be loaded.", timeout=15000)
    expect(tile).to_be_disabled()
    expect(page.locator("#note-share-public-disabled")).to_be_hidden()           # not "turned off"
    said.get_by_role("button", name="Try again").click()
    expect(tile).to_be_enabled(timeout=15000)
    expect(said).to_have_count(0)


@pytest.mark.parametrize("answer", ["off", 403, 404])
def test_a_note_is_offered_no_public_link_where_they_are_turned_off(page: Page, in_a_vault, answer):
    asked = _answers(page, "/note-link-policy", OFF if answer == "off" else answer)
    page.evaluate("() => openNoteShare('33333333-3333-4333-8333-333333333333')")
    expect(page.locator("#note-share-public-disabled")).to_be_visible(timeout=15000)
    expect(page.locator("#note-share-public")).to_be_disabled()
    expect(page.locator("#note-share-modal .list-not-loaded")).to_have_count(0)
    assert asked


def test_a_vault_that_opened_while_public_links_were_not_known_offers_them_when_they_are(page: Page, people, wrong):
    """The answer that did not come is not kept as "turned off" for the visit."""
    client, user = people("ada")
    vault = client.create_vault(name=unique("Papers"))
    try:
        _answers(page, "/public-link-policy", 503, {"enabled": True, "tags": [TAG]})
        _sign_in(page, user)
        page.evaluate("(id) => openVault(id)", vault["id"])
        expect(page.locator("#vault-view-title")).to_have_text(vault["name"], timeout=15000)
        expect(page.locator("#public-links-btn")).to_be_visible(timeout=25000)
    finally:
        client.delete_vault(vault["id"])


@pytest.mark.parametrize("first", ["failed", "still on its way"])
def test_link_types_that_came_another_way_are_offered_at_the_next_opening(page: Page, in_a_vault, first):
    """Opening a vault asks for them as well: nothing of the dialog's own lost question stays over that answer."""
    d = DIALOGS["a public link"]
    failed = {"status": 500, "headers": {"Content-Type": "application/json"}, "body": '{"detail": "It broke."}'}
    held = []
    page.route("**/public-link-policy", lambda route: held.append(route))
    page.evaluate(d["open"])
    dialog, types = page.locator(d["dialog"]), page.locator(d["place"])
    expect(types).to_contain_text("Loading")
    if first == "failed":
        held[0].fulfill(**failed)
        expect(dialog.locator(".list-not-loaded")).to_be_visible(timeout=15000)
    page.keyboard.press("Escape")
    expect(dialog).to_be_hidden()
    page.evaluate("(known) => { keepPflPolicy(known); }", d["yes"])
    page.evaluate(d["open"].replace("state._pflPolicy = null;", ""))
    expect(types).to_contain_text(TAG["name"])
    if first != "failed":
        held[0].fulfill(**failed)
        page.wait_for_timeout(500)
    expect(types).to_have_value(TAG["id"])
    expect(types).to_be_enabled()
    expect(page.locator(d["button"])).to_be_enabled()
    expect(dialog.locator(".list-not-loaded")).to_have_count(0)
    assert len(held) == 1, "what is known was asked for again"


# ------------------------------------------------------------------------------------- the copy of a link

KEY = {"has_keypair": True, "public_key": "stand-in"}
MADE = """() => { window.eccLib = () => ({ importPublicKeyPEM: async () => ({}), wrapLinkTokenV2: async () => 'copy' });
    openModal('public-file-link-modal');
    document.getElementById('pfl-form').hidden = true; document.getElementById('pfl-result').hidden = false;
    window.__saved = 0;
    _keepLinkReCopy('pfl-result', 'public', { id: 'link-1', token: 'secret-token', owner_id: 'me' },
        () => { window.__saved += 1; }); }"""


@pytest.fixture
def copies(page: Page):
    """The copies the page sends, refused as often as ``refuse`` says."""
    kept = {"refuse": 0, "sent": []}

    def answer(route):
        kept["sent"].append(json.loads(route.request.post_data))
        if len(kept["sent"]) <= kept["refuse"]:
            return route.fulfill(status=500, body='{"detail": "Not this time."}',
                                 headers={"Content-Type": "application/json"})
        return route.fulfill(status=200, body='{"stored": true}', headers={"Content-Type": "application/json"})
    page.route("**/public-links/link-1/token-copy", answer)
    return kept


@pytest.mark.parametrize("lost", ["the key's status", "the copy"])
def test_a_link_whose_copy_was_not_saved_is_offered_to_be_saved_once_more(page: Page, in_a_vault, copies, lost):
    if lost == "the copy":
        copies["refuse"] = 1
    _answers(page, "/ecc/keys/public", *([500, KEY] if lost != "the copy" else [KEY]))
    page.evaluate(MADE)
    note = page.locator("#pfl-result .link-recopy-note")
    expect(note).to_contain_text("Copy it now, it could not be saved to be shown again.", timeout=15000)
    expect(note).not_to_contain_text("Set up your encryption key")
    assert page.evaluate("() => window.__saved") == 0
    note.get_by_role("button", name="Save it once more").click()
    expect(note).to_have_text("You can see this link again in its vault, under Public links.", timeout=15000)
    assert copies["sent"][-1] == {"token_enc": "copy"} and page.evaluate("() => window.__saved") == 1


def test_a_busy_vault_is_waited_for_before_a_links_copy_is_given_up(page: Page, in_a_vault, copies):
    asked = _answers(page, "/ecc/keys/public", 503, 503, KEY)
    page.evaluate(MADE)
    note = page.locator("#pfl-result .link-recopy-note")
    expect(note).to_have_text("You can see this link again in its vault, under Public links.", timeout=20000)
    assert len(asked) == 3 and len(copies["sent"]) == 1


def test_without_a_key_the_note_says_so(page: Page, in_a_vault, copies):
    _answers(page, "/ecc/keys/public", {"has_keypair": False})
    page.evaluate(MADE)
    note = page.locator("#pfl-result .link-recopy-note")
    expect(note).to_have_text("Copy this link now: it is shown only once. Set up your encryption key to be able to see "
                              "links again.", timeout=15000)
    assert not copies["sent"]


@pytest.mark.parametrize("answer, words", [(500, "The saved copy could not be loaded"),
                                           (404, "No saved copy for this link."),
                                           ({"token_enc": None}, "No saved copy for this link.")])
def test_a_copy_that_could_not_be_read_is_not_said_to_be_missing(page: Page, in_a_vault, answer, words):
    _answers(page, "/public-links/link-1/token-copy", answer)
    page.evaluate("() => { _showLinkAgain('public', 'link-1', '/p/'); }")
    expect(page.locator(".toast-error").last).to_contain_text(words, timeout=30000)


# ------------------------------------------------------------------------------------------- people, vaults

def test_a_search_for_people_that_did_not_come_is_not_nobody(page: Page, people, wrong):
    _, bob = people("bob")
    _, user = people("ada")
    found = {"people": [{"id": bob["id"], "username": bob["_username"]}]}
    _answers(page, "/chat/people", 500, found, 500, found)
    _sign_in(page, user)
    page.locator("#nav-chats").click()
    page.locator("#chats-section .chat-search").fill(bob["_username"])
    listed = page.locator("#chat-list")
    expect(listed.get_by_role("alert")).to_contain_text("The people could not be loaded.", timeout=15000)
    expect(listed).not_to_contain_text("Nobody found")
    listed.get_by_role("button", name="Try again").click()
    expect(listed).to_contain_text(bob["_username"], timeout=15000)
    expect(listed.get_by_role("alert")).to_have_count(0)
    # The same in the dialog that chooses people for a group.
    page.locator('#chats-section .chat-tool[title="New group"]').click()
    dialog = page.locator(".modal.active")
    dialog.get_by_role("searchbox").fill(bob["_username"])
    expect(dialog.get_by_role("alert")).to_contain_text("The people could not be loaded.", timeout=15000)
    expect(dialog).not_to_contain_text("Nobody found")
    dialog.get_by_role("button", name="Try again").click()
    expect(dialog.locator(".chat-people-row")).to_contain_text(bob["_username"], timeout=15000)


def test_files_dropped_on_a_chat_while_the_main_vault_is_not_known(page: Page, in_a_vault):
    """Not "You have no main vault": it is asked for again at the next try."""
    none = {"available": False, "detail": "You have no vault of your own here."}
    asked = _answers(page, "/vaults/default", 500, none)
    seen = page.evaluate("""async () => { window.MainVault.reset();
        const first = await window.MainVault.main(); const second = await window.MainVault.main();
        return [first, second]; }""")
    assert seen == [None, none] and len(asked) == 2


# ---------------------------------------------------------------------------------- notices on this device

def test_the_notices_dialog_says_that_it_does_not_know(page: Page, in_a_vault):
    _answers(page, "/push/config", 500, {"available": False, "reason": "Notices are turned off on this vault."})
    page.evaluate("() => document.getElementById('push-notices-btn').click()")
    dialog = page.locator("#push-notices-modal")
    said = dialog.locator(".list-not-loaded")
    expect(said).to_contain_text("Whether notices can be turned on here could not be loaded.", timeout=15000)
    expect(dialog).not_to_contain_text("cannot be turned on")
    said.get_by_role("button", name="Try again").click()
    expect(dialog).to_contain_text("Notices are turned off on this vault.", timeout=15000)
    expect(said).to_have_count(0)
