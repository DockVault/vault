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
  * nothing of this writes an error to the console.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, unique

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
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: seen.append(str(e)))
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
    page.locator('.chat-head-tools .chat-tool[title="Open in a floating window"]').click()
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
    page.locator('.chat-main .chat-tool[title="Attach files from your vaults"]').click()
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
    expect(first.locator(".vault-badge-main")).to_have_count(0)                   # its name says whose it is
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
    expect(panel).to_contain_text("Who may message whom")
    # Its choices in words, not the values the code keeps.
    reach = panel.locator("select#retention-input-chat_reach option")
    expect(reach).to_have_text(["As people chose (who may find them)", "Contacts only",
                                "Everyone (a company directory)"])
    assert errors == []
