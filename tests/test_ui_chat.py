"""UI: the Chats page, its floating window, sending files, and the main vault (static/js/chat.js, chat-picker.js,
main-vault.js).

  * a person finds someone, starts a conversation, writes; the answer arrives live, with its typing dots first;
    editing marks the message "edited", deleting for everyone leaves "This message was deleted";
  * the conversation detached into a floating window stays open on other pages and takes new messages there;
  * files picked from a vault in the picker are sent; the recipient's "Show in Shared" opens their main vault's
    Shared folder with the file lit, "Sent by" beside it;
  * the Vaults page: the main vault first with its mark and no delete, its fixed folders with no checkbox, rename,
    move or delete, and "Vaults opens: my main vault" opening it from the side menu;
  * an administrator's Settings has a Chat tab with the chat's settings;
  * a message's menu (right click), the reply toolbar, the keyboard through the messages, search within the
    conversation, and a link to a conversation (one's own opens; another's opens nothing);
  * who is online, both ways, and hiding it (then nobody's is shown, and nobody sees one's own);
  * a file uploaded from the computer goes to the main vault and is sent with the message;
  * nothing of this writes an error to the console.
"""
import re
import time

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, personal, unique

pytestmark = pytest.mark.ui


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _client(user):
    c = ApiClient(BASE_URL)
    c.login(user["_username"], user["_password"])
    return c


@pytest.fixture
def pair(admin):
    ada = admin.create_user(username=unique("ada"))
    bob = admin.create_user(username=unique("bob"))
    yield ada, bob
    for u in (ada, bob):
        try:
            admin.delete_user(u["id"])
        except Exception:  # noqa: BLE001
            pass


@pytest.fixture
def errors(page: Page):
    """What the page reports as an error. Not Safari's engine saying that a size changed while sizes were told of (the
    browser's own notice, at a layout that settles a frame later): that text alone."""
    quiet = "ResizeObserver loop completed with undelivered notifications."
    seen = []

    # A message deleted for oneself: the vault tells one's own pages, which ask for it again and take it away when it
    # is gone (readMessage in chat.js). Where that comes before the deletion's own answer, the browser notes the 404.
    def gone(m):
        return "404" in m.text and re.search(r"/chat/messages/[0-9a-f-]{36}$", (m.location or {}).get("url", ""))

    page.on("console", lambda m: seen.append(m.text) if m.type == "error" and not gone(m) else None)
    page.on("pageerror", lambda e: None if str(e) == quiet else seen.append(str(e)))
    return seen


def _open_chats(page: Page):
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")
    expect(page.locator("#chats-section")).to_be_visible()


def _direct(bob_c, ada):
    conv = bob_c.post("/chat/conversations", json={"people": [ada["id"]]}).json()["conversation"]
    return conv["id"]


def test_a_conversation_live_with_typing_editing_and_deleting(page: Page, pair, errors):
    ada, bob = pair
    bob_c = _client(bob)
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    expect(page.locator(".chat-list-empty")).to_contain_text("No conversations yet")

    page.fill(".chat-search", bob["_username"][:6])
    person = page.locator(".chat-person", has_text=bob["_username"])
    expect(person).to_be_visible(timeout=10000)
    person.click()
    expect(page.locator(".chat-head-title")).to_have_text(bob["_username"])

    box = page.locator(".chat-main .chat-input")
    box.fill("hello from the browser")
    box.press("Enter")
    mine = page.locator(".chat-main .chat-row.is-mine .chat-text", has_text="hello from the browser")
    expect(mine).to_be_visible()
    # Written: the bubble shown at once gives way to the server's message (which carries its id).
    expect(page.locator(".chat-main .chat-row.is-mine[data-message-id]", has_text="hello from the browser")
           ).to_be_visible(timeout=10000)
    cid = page.locator(".chat-item.is-active").get_attribute("data-conversation-id")
    texts = [m["text"] for m in bob_c.get(f"/chat/conversations/{cid}/messages").json()["messages"]]
    assert texts == ["hello from the browser"]
    # The list shows the last message, also after the conversation was opened (which reads it without one).
    expect(page.locator(".chat-item.is-active .chat-item-preview")).to_have_text("You: hello from the browser",
                                                                                  timeout=10000)
    page.locator(".chat-item.is-active").click()
    page.wait_for_timeout(600)
    expect(page.locator(".chat-item.is-active .chat-item-preview")).to_have_text("You: hello from the browser")

    # bob types, then answers: the dots first, then the bubble, without a reload.
    bob_c.post(f"/chat/conversations/{cid}/typing")
    expect(page.locator(".chat-main .chat-typing.is-on")).to_contain_text("is typing", timeout=10000)
    bob_c.post(f"/chat/conversations/{cid}/messages", json={"text": "answer from bob"})
    expect(page.locator(".chat-main .chat-row:not(.is-mine) .chat-text", has_text="answer from bob")).to_be_visible(
        timeout=10000)
    expect(page.locator(".chat-main .chat-typing.is-on")).to_have_count(0)

    # Edit with the arrow key, then delete for everyone.
    box.press("ArrowUp")
    expect(page.locator(".chat-composer-banner")).to_contain_text("Editing your message")
    box.fill("hello, edited")
    box.press("Enter")
    expect(page.locator(".chat-main .chat-row.is-mine .chat-edited")).to_be_visible()
    row = page.locator(".chat-main .chat-row.is-mine", has_text="hello, edited")
    row.hover()
    row.locator(".chat-act[title=Delete]").click()
    dialog = page.locator(".chat-delete-modal")
    expect(dialog).to_be_visible()
    # The focus starts on Cancel (Enter deletes nothing), Tab stays in the dialog, Escape cancels.
    assert page.evaluate("() => document.activeElement.textContent") == "Cancel"
    for _ in range(4):
        page.keyboard.press("Tab")
        assert page.evaluate("() => !!document.activeElement.closest('.chat-delete-modal')")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    assert page.evaluate("() => document.activeElement.getAttribute('title')") == "Delete"   # back where it was
    expect(page.locator(".chat-main .chat-row.is-mine", has_text="hello, edited")).to_be_visible()
    row.hover()
    row.locator(".chat-act[title=Delete]").click()
    page.locator(".chat-delete-modal .btn-danger").click()
    expect(page.locator(".chat-main .chat-deleted", has_text="You deleted this message")).to_be_visible()
    # Deleted for everyone: bob's copy of the conversation holds no text of it.
    gone = [m for m in bob_c.get(f"/chat/conversations/{cid}/messages").json()["messages"]
            if m.get("sender_id") == ada["id"]]
    assert gone and all(m.get("deleted") and not m.get("text") for m in gone), gone
    assert errors == []


def test_the_chats_search_says_when_the_lookups_limits_left_people_out(page: Page, pair, errors):
    """Past the lookup's limits the people search answers 429: the Chats list says so, not "Nobody found.", and the
    next answer within the limits lists people again."""
    ada, bob = pair
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    people = re.compile(r"/chat/people\?q=")
    page.route(people, lambda route: route.fulfill(status=429, json={"detail": "Too many lookups; please slow down."},
                                                   headers={"Retry-After": "60"}))
    page.fill(".chat-search", bob["_username"][:6])
    limited = page.locator(".chat-people-limited")
    expect(limited).to_have_text("Too many searches for people just now: try again in a minute.", timeout=10000)
    expect(page.locator(".chat-list-empty", has_text="Nobody found.")).to_have_count(0)
    page.unroute(people)
    page.fill(".chat-search", bob["_username"][:7])
    expect(page.locator(".chat-person", has_text=bob["_username"])).to_be_visible(timeout=10000)
    expect(limited).to_have_count(0)
    assert [e for e in errors if "429" not in e] == []


def test_new_messages_are_announced_once_and_sign_out_leaves_nothing_behind(page: Page, pair, errors):
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    bob_c.post(f"/chat/conversations/{cid}/messages", json={"text": "already here"})
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    log = page.locator(".chat-main .chat-scroll")
    expect(log).to_have_attribute("aria-live", "off")             # the redrawn list is not read out again
    announcer = page.locator(".chat-main .chat-conv > .sr-only[aria-live=polite]")
    # What was there when the conversation opened is shown, and not read out.
    expect(page.locator(".chat-main .chat-text", has_text="already here")).to_be_visible()
    expect(announcer).to_have_text("")
    bob_c.post(f"/chat/conversations/{cid}/messages", json={"text": "a new one"})
    expect(announcer).to_have_text(f"{bob['_username']}: a new one", timeout=10000)
    # A conversation with the focus keeps it while the list redraws.
    item = page.locator(f'.chat-item[data-conversation-id="{cid}"]')
    item.focus()
    bob_c.post(f"/chat/conversations/{cid}/messages", json={"text": "and another"})
    expect(announcer).to_have_text(f"{bob['_username']}: and another", timeout=10000)
    assert page.evaluate("() => document.activeElement.dataset.conversationId") == cid
    page.fill(".chat-search", bob["_username"][:5])
    # Signing out: the next person at this browser sees nothing of the search or the conversation's head.
    page.evaluate("() => window.Chat && window.Chat.reset && window.Chat.reset()")
    assert page.locator(".chat-search").input_value() == ""
    expect(page.locator("#chat-main-head")).to_be_empty()
    assert errors == []


def test_the_floating_window_stays_on_other_pages(page: Page, pair, errors):
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    bob_c.post(f"/chat/conversations/{cid}/messages", json={"text": "first"})
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    page.locator('.chat-head-tools .chat-tool[title="More options"]').click()
    page.locator(".chat-menu .chat-menu-item", has_text="Open in a floating window").click()
    float_ = page.locator("#chat-float")
    expect(float_).to_be_visible()
    expect(float_.locator(".chat-bubble").first).to_have_css("border-top-style", "solid")   # drawn as on the page
    page.click('.sidebar-item[data-section="vaults"]')
    expect(page.locator("#vaults-section")).to_be_visible()
    expect(float_).to_be_visible()
    bob_c.post(f"/chat/conversations/{cid}/messages", json={"text": "seen in the window"})
    expect(float_.locator(".chat-text", has_text="seen in the window")).to_be_visible(timeout=10000)
    float_.locator(".chat-input").fill("written in the window")
    float_.locator(".chat-input").press("Enter")
    expect(float_.locator(".chat-row.is-mine .chat-text", has_text="written in the window")).to_be_visible()
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    expect(page.locator("#chat-float")).to_be_visible(timeout=10000)          # kept for the tab
    page.locator('#chat-float .chat-tool[title="Close"]').click()
    expect(page.locator("#chat-float")).to_be_hidden()
    assert errors == []


def test_files_picked_are_sent_and_shown_in_the_recipients_shared_folder(page: Page, pair, errors, browser):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    vault = ada_c.create_vault(name=unique("Projects"))
    up = ada_c.post(f"/vaults/{vault['id']}/files", files=[("files", ("plan.txt", b"the plan", "text/plain"))])
    up.raise_for_status()
    cid = _direct(bob_c, ada)

    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    page.locator('.chat-main .chat-tool[title="Attach files"]').click()
    page.locator(".chat-menu .chat-menu-item", has_text="From your vaults").click()
    picker = page.locator("#chat-picker-modal")
    expect(picker).to_be_visible()
    picker.locator(".chat-picker-vault", has_text=vault["name"]).click()
    picker.locator(".chat-picker-file", has_text="plan.txt").locator("input").check()
    expect(picker.locator(".chat-picker-count")).to_contain_text("1 of")
    picker.locator(".btn-primary", has_text="Attach").click()
    expect(page.locator(".chat-main .chat-chip", has_text="plan.txt")).to_be_visible()
    page.locator(".chat-main .chat-input").fill("the plan")
    page.locator(".chat-main .chat-input").press("Enter")
    expect(page.locator(".chat-main .chat-row.is-mine .chat-file-name", has_text="plan.txt")).to_be_visible()

    # ada previews her own file over the chat, without leaving it.
    page.locator(".chat-main .chat-row.is-mine .chat-file.is-openable", has_text="plan.txt").click()
    preview = page.locator("#file-preview-modal")
    expect(preview).to_be_visible()
    expect(preview.locator("#file-preview-body pre")).to_have_text("the plan", timeout=10000)
    expect(preview.locator("#file-preview-go")).to_contain_text("Show in its vault")
    expect(page.locator("#chats-section")).to_be_visible()
    preview.locator(".modal-close").click()
    expect(preview).to_be_hidden()
    expect(page.locator("#file-preview-go")).to_have_count(0)

    # bob, in a browser of his own: the file arrives, opens over the chat, and "Show in Shared" lights it in his
    # Shared folder.
    ctx = browser.new_context(base_url=BASE_URL)
    bob_page = ctx.new_page()
    try:
        _login(bob_page, bob["_username"], bob["_password"])
        _open_chats(bob_page)
        bob_page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
        card = bob_page.locator(".chat-main .chat-file.is-delivered", has_text="plan.txt")
        expect(card).to_be_visible(timeout=30000)
        card.click()
        bob_preview = bob_page.locator("#file-preview-modal")
        expect(bob_preview.locator("#file-preview-body pre")).to_have_text("the plan", timeout=10000)
        expect(bob_page.locator("#chats-section")).to_be_visible()                  # still in the chat
        bob_preview.locator("#file-preview-go", has_text="Show in Shared").click()
        expect(bob_preview).to_be_hidden()
        expect(bob_page.locator("#vault-view-section")).to_be_visible(timeout=15000)
        row = bob_page.locator("tr.is-revealed, .file-tile.is-revealed")
        expect(row).to_contain_text("plan.txt", timeout=10000)
        expect(row).to_have_count(0, timeout=6000)                                    # the light fades by itself
        # The folder button on the card goes there too.
        _open_chats(bob_page)
        bob_page.locator(".chat-main .chat-file.is-delivered", has_text="plan.txt") \
            .locator('.chat-file-btn[title="Show in Shared"]').click()
        expect(bob_page.locator("tr.is-revealed, .file-tile.is-revealed")).to_contain_text("plan.txt", timeout=10000)
        expect(bob_page.locator(".file-from", has_text=ada["_username"])).to_be_visible()
        expect(bob_page.locator("#vault-breadcrumb")).to_contain_text("Shared")
    finally:
        ctx.close()
    assert errors == []


def test_the_main_vault_on_the_vaults_page(page: Page, pair, errors):
    ada, _ = pair
    ada_c = _client(ada)
    main = ada_c.get("/vaults/default").json()
    other = ada_c.create_vault(name=unique("Another"))
    _login(page, ada["_username"], ada["_password"])
    page.click('.sidebar-item[data-section="vaults"]')
    first = page.locator("#vaults-list .vault-card").first
    expect(first).to_have_attribute("data-vault-id", main["vault_id"])
    expect(first.locator(".vault-name")).to_have_text(re.compile(r"^\S+'s Vault$"))
    expect(first.locator(".vault-badge-main")).to_have_text("Main")        # also where its name says whose it is
    expect(first.locator(".vault-del")).to_have_count(0)

    assert ada_c.get("/users/me/preferences").json().get("vaults_open") != "default"    # the list, to start
    with page.expect_response(lambda r: r.url.endswith("/users/me/preferences") and r.request.method == "PUT"):
        page.select_option("#vaults-open-mode", "default")
    assert ada_c.get("/users/me/preferences").json().get("vaults_open") == "default"
    page.click('.sidebar-item[data-section="dashboard"]')
    page.click('.sidebar-item[data-section="vaults"]')
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    shared = page.locator("tr.is-fixed-folder", has_text="Shared")
    expect(shared).to_be_visible()
    expect(shared.locator(".fixed-folder-mark")).to_contain_text("Fixed")
    expect(shared.locator("input[type=checkbox]")).to_have_count(0)
    shared.click(button="right")
    menu = page.locator("#file-context-menu")
    expect(menu).to_be_visible()
    expect(menu.locator("button", has_text="Open")).to_have_count(1)
    for hidden in ("Rename", "Delete", "Move", "move list"):
        expect(menu.locator("button", has_text=hidden)).to_have_count(0)
    page.keyboard.press("Escape")
    ada_c.put("/users/me/preferences", json={"vaults_open": "all"})
    ada_c.delete_vault(other["id"])
    assert errors == []


def test_an_administrator_has_a_chat_tab_in_settings(page: Page, admin, errors):
    import os
    _login(page, os.environ.get("VAULT_ADMIN_USER", "admin"), os.environ["VAULT_ADMIN_PASS"])
    page.click('.sidebar-item[data-section="settings"]')
    page.click('#sidebar .sidebar-settings-item[data-tab="chat"]')
    panel = page.locator("#settings-tab-chat")
    expect(panel).to_be_visible()
    expect(panel.locator("[data-setting]").first).to_be_visible(timeout=10000)
    if personal():
        # Held by the profile: no field for it, and it is read in the list folded away.
        expect(panel.locator("select#retention-input-chat_reach")).to_have_count(0)
        held = page.locator("details", has_text="Set by your provider").filter(has_text="Who may message whom")
        expect(held).to_be_visible()
        assert errors == []
        return
    expect(panel).to_contain_text("Who may message whom")
    # Its choices in words, not the values the code keeps.
    reach = panel.locator("select#retention-input-chat_reach option")
    expect(reach).to_have_text(["As people chose (who may find them)", "Contacts only",
                                "Everyone (a company directory)"])
    assert errors == []


def test_message_menus_keyboard_search_and_a_link_to_the_conversation(page: Page, pair, errors):
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    for text in ("alpha one", "beta two", "alpha three"):
        bob_c.post(f"/chat/conversations/{cid}/messages", json={"text": text})
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    row = page.locator(".chat-main .chat-row", has_text="beta two")
    expect(row).to_be_visible()

    # A right click opens the message's menu: someone else's message can be replied to and copied, not edited.
    row.locator(".chat-bubble").click(button="right")
    menu = page.locator(".chat-menu")
    expect(menu).to_be_visible()
    expect(menu.locator(".chat-menu-item", has_text="Reply")).to_be_visible()
    expect(menu.locator(".chat-menu-item", has_text="Copy text")).to_be_visible()
    expect(menu.locator(".chat-menu-item", has_text="Edit")).to_have_count(0)
    page.keyboard.press("Escape")
    expect(menu).to_have_count(0)

    # Reply from the toolbar: the banner names whom, the message box has the focus.
    row.hover()
    row.locator(".chat-act[title=Reply]").click()
    expect(page.locator(".chat-composer-banner")).to_contain_text("Replying to")
    assert page.evaluate("() => document.activeElement.classList.contains('chat-input')")
    page.keyboard.press("Escape")
    expect(page.locator(".chat-composer-banner")).to_be_hidden()

    # The keyboard moves through the messages and Escape returns to the message box.
    page.locator(".chat-main .chat-messages").focus()
    page.keyboard.press("End")
    assert page.evaluate("() => document.activeElement.classList.contains('chat-row')")
    page.keyboard.press("ArrowUp")
    assert "beta two" in page.evaluate("() => document.activeElement.textContent")
    page.keyboard.press("Escape")
    assert page.evaluate("() => document.activeElement.classList.contains('chat-input')")

    # Search in the conversation finds both "alpha" messages and marks the current one.
    page.locator('.chat-main .chat-tool[title="Search in this conversation"]').click()
    find = page.locator(".chat-main .chat-find-input")
    expect(find).to_be_focused()
    find.fill("alpha")
    expect(page.locator(".chat-main .chat-find-count")).to_contain_text("of 2")
    expect(page.locator(".chat-main .chat-row.is-match")).to_have_count(2)
    expect(page.locator(".chat-main .chat-row.is-current")).to_have_count(1)
    find.press("Escape")
    expect(page.locator(".chat-main .chat-row.is-match")).to_have_count(0)

    # A link to the conversation opens it, pasted into this tab from another page or loaded afresh; a link to a
    # conversation that is not one's own opens nothing and says so.
    page.click('.sidebar-item[data-section="vaults"]')
    expect(page.locator("#vaults-section")).to_be_visible()
    page.goto(f"/#chat={cid}")
    expect(page.locator("#chats-section")).to_be_visible(timeout=10000)
    expect(page.locator(f'.chat-item.is-active[data-conversation-id="{cid}"]')).to_be_visible(timeout=10000)
    page.click('.sidebar-item[data-section="vaults"]')
    expect(page.locator("#vaults-section")).to_be_visible()
    page.goto("/")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.goto(f"/#chat={cid}")
    page.reload()
    expect(page.locator(f'.chat-item.is-active[data-conversation-id="{cid}"]')).to_be_visible(timeout=15000)
    page.goto("/#chat=00000000-0000-4000-8000-000000000000")
    expect(page.get_by_text("That conversation is not one of yours.")).to_be_visible(timeout=10000)
    expect(page.locator(".chat-item.is-active")).to_have_count(1)   # the one open stays open
    assert errors == []


def test_a_message_that_comes_does_not_turn_reply_into_delete(page: Page, pair, admin, errors):
    """The keyboard is on a message's button when another message comes and the messages are drawn again. In a group the
    writer's name opens a card, so it counted as a control before and not after: Reply became Delete."""
    ada, bob = pair
    cy = admin.create_user(username=unique("cy"))
    try:
        ada_c, bob_c = _client(ada), _client(bob)
        made = bob_c.post("/chat/conversations", json={"people": [ada["id"], cy["id"]], "title": "Three"})
        assert made.status_code in (200, 201), made.text
        cid = made.json()["conversation"]["id"]

        def says(client, text):
            assert client.post(f"/chat/conversations/{cid}/messages", json={"text": text}).status_code in (200, 201)

        says(bob_c, "the first one")
        says(ada_c, "my own")
        _login(page, ada["_username"], ada["_password"])
        _open_chats(page)
        page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
        row = page.locator(".chat-main .chat-row", has_text="the first one")
        expect(row.locator(".chat-sender")).to_have_attribute("role", "button")
        on = "() => { const a = document.activeElement; return [a.title, a.closest('.chat-row').textContent]; }"
        for i, name in enumerate(("Reply", "Delete", "More actions")):
            row.locator(f".chat-act[title='{name}']").focus()
            says(bob_c, f"and number {i}")
            expect(page.locator(".chat-main .chat-row", has_text=f"and number {i}")).to_be_visible(timeout=10000)
            page.wait_for_timeout(200)
            title, words = page.evaluate(on)
            assert title == name and "the first one" in words, (title, words)

        # A button that is gone leaves the keyboard on its message.
        own = page.locator(".chat-main .chat-row.is-mine")
        own.locator(".chat-act[title=Edit]").focus()
        gone = ada_c.post(f"/chat/messages/{own.get_attribute('data-message-id')}/delete", json={"scope": "everyone"})
        assert gone.status_code == 200, gone.text
        expect(own).to_contain_text("You deleted this message", timeout=10000)
        expect(own).to_be_focused()
        assert errors == []
    finally:
        admin.delete_user(cy["id"])


def test_who_is_online_and_hiding_it(page: Page, pair, errors):
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    assert bob_c.post("/chat/presence").json()["enabled"] is True
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    item = page.locator(f'.chat-item[data-conversation-id="{cid}"]')
    expect(item.locator(".chat-presence.is-online")).to_be_visible(timeout=10000)
    item.click()
    expect(page.locator(".chat-main .chat-head-sub")).to_have_text("Online")
    # bob sees ada, as she sees him.
    assert ada["id"] in [str(i) for i in bob_c.post("/chat/presence").json()["online"]]

    # Hiding it: ada sees nobody's, and nobody sees hers.
    page.locator('.chat-rail .chat-tool[title="Chat options"]').click()
    page.locator(".chat-menu .chat-menu-item", has_text="Hide when I am online").click()
    expect(item.locator(".chat-presence.is-online")).to_have_count(0, timeout=10000)
    assert ada["id"] not in [str(i) for i in bob_c.post("/chat/presence").json()["online"]]
    ada_c = _client(ada)
    assert ada_c.get("/chat/config").json()["show_online"] is False
    ada_c.put("/chat/me", json={"show_online": True}).raise_for_status()
    assert errors == []


def test_a_file_uploaded_from_the_computer_is_sent(page: Page, pair, errors):
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    page.locator('.chat-main .chat-tool[title="Attach files"]').click()
    with page.expect_file_chooser() as chooser:
        page.locator(".chat-menu .chat-menu-item", has_text="Upload from this computer").click()
    chooser.value.set_files(files=[{"name": "notes.txt", "mimeType": "text/plain", "buffer": b"from the computer"}])
    chip = page.locator(".chat-main .chat-chip", has_text="notes.txt")
    expect(chip).to_be_visible()
    expect(chip).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    page.locator(".chat-main .chat-input").fill("here it is")
    page.locator(".chat-main .chat-input").press("Enter")
    expect(page.locator(".chat-main .chat-row.is-mine .chat-file-name", has_text="notes.txt")).to_be_visible(
        timeout=15000)
    # The card shows at once; bob's copy once the message has been sent and the file delivered to him.
    got = []
    for _ in range(30):
        got = [(f["name"], f.get("state")) for m in bob_c.get(f"/chat/conversations/{cid}/messages").json()["messages"]
               for f in (m.get("files") or [])]
        if ("notes.txt", "delivered") in got:
            break
        time.sleep(0.5)
    assert ("notes.txt", "delivered") in got, got
    assert errors == []
