"""UI: what one message costs the vault while ten chats are on the list (static/js/chat.js; the rules one by one are in
tests/test_chat_one_question.py, with the shipped file under Node).

The requests of a signed-in page are counted while somebody else writes, reads, edits and deletes. The list of chats is
asked for by none of it; the number, the last line, the order and the open chat are as they were.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_chat import _client, _direct, _login, _open_chats, errors  # noqa: F401

pytestmark = pytest.mark.ui

LIST = re.compile(r"/chat/conversations$")
ONE = re.compile(r"/chat/conversations/([0-9a-f-]{36})$")


@pytest.fixture
def ten(admin):
    """ada, and ten people each with a chat with her; the first three are in a group with her too."""
    ada = admin.create_user(username=unique("ada"))
    others = [admin.create_user(username=unique(f"p{i}")) for i in range(10)]
    clients = [_client(u) for u in others]
    direct = [_direct(c, ada) for c in clients]
    for i, (c, cid) in enumerate(zip(clients, direct)):
        c.post(f"/chat/conversations/{cid}/messages", json={"text": f"first of {i}"})
    team = clients[0].post("/chat/conversations", json={
        "title": "Team", "people": [ada["id"], others[1]["id"], others[2]["id"]]}).json()["conversation"]["id"]
    clients[0].post(f"/chat/conversations/{team}/messages", json={"text": "hello team"})
    yield ada, others, clients, direct, team
    for u in [ada, *others]:
        admin.delete_user(u["id"])


@pytest.fixture
def asked(page: Page):
    """The chat's questions, as (method, path) without the address and the query."""
    seen = []
    page.on("request", lambda r: seen.append((r.method, r.url.split("?")[0].split("/", 3)[3]))
            if "/chat/conversations" in r.url or "/chat/messages" in r.url else None)
    return seen


def _still(page: Page, asked):
    """Until nothing more was asked for a second and a half."""
    while True:
        n = len(asked)
        page.wait_for_timeout(1500)
        if len(asked) == n:
            return


def _kinds(asked):
    return {"list": sum(1 for m, p in asked if m == "GET" and LIST.search("/" + p)),
            "one": [ONE.search("/" + p).group(1) for m, p in asked if m == "GET" and ONE.search("/" + p)],
            "messages": sum(1 for m, p in asked if m == "GET" and p.endswith("/messages"))}


def _ours(errors):
    """Without the one WebKit says of a list that is drawn while it is measured: it draws it the next time."""
    return [e for e in errors if "ResizeObserver loop" not in e]


def _item(page: Page, cid):
    return page.locator(f'.chat-item[data-conversation-id="{cid}"]')


def test_one_message_in_ten_chats_is_one_question(page: Page, ten, asked, errors):  # noqa: F811
    ada, others, clients, direct, team = ten
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    expect(page.locator(".chat-item")).to_have_count(11)
    _still(page, asked)
    before = int(page.locator("#nav-chats-count").inner_text())

    asked.clear()
    clients[4].post(f"/chat/conversations/{direct[4]}/messages", json={"text": "and another"})
    expect(_item(page, direct[4]).locator(".chat-item-preview")).to_contain_text("and another", timeout=10000)
    expect(_item(page, direct[4]).locator(".chat-item-count")).to_have_text("2")
    expect(page.locator("#nav-chats-count")).to_have_text(str(before + 1))
    expect(page.locator(".chat-item").first).to_have_attribute("data-conversation-id", direct[4])
    _still(page, asked)
    assert _kinds(asked) == {"list": 0, "one": [direct[4]], "messages": 0}

    # Deleted again before the page looks: the number and the last line go back.
    asked.clear()
    said = clients[5].post(f"/chat/conversations/{direct[5]}/messages", json={"text": "a slip"}).json()["message"]["id"]
    clients[5].post(f"/chat/messages/{said}/delete", json={"scope": "everyone"})
    expect(_item(page, direct[5]).locator(".chat-item-preview")).to_contain_text("deleted", timeout=10000)
    expect(_item(page, direct[5]).locator(".chat-item-count")).to_have_text("1")
    _still(page, asked)
    counted = _kinds(asked)
    assert counted["list"] == counted["messages"] == 0 and set(counted["one"]) == {direct[5]} and \
        len(counted["one"]) <= 2

    # The people of the group read it, one after the other: nothing is asked.
    asked.clear()
    for c in clients[1:3]:
        last = c.get(f"/chat/conversations/{team}").json()["conversation"]["last_seq"]
        c.post(f"/chat/conversations/{team}/read", json={"seq": last})
    _still(page, asked)
    assert asked == []
    read = page.evaluate("(id) => Chat._state.byId.get(id).members.map((p) => p.last_read_seq || 0)", team)
    assert sum(1 for seq in read if seq >= last) >= 3
    assert _ours(errors) == []


def test_the_open_chat_shows_what_is_said_at_once_and_seen_without_a_question(
        page: Page, ten, asked, errors):  # noqa: F811
    ada, others, clients, direct, team = ten
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    _item(page, team).click()
    expect(page.locator(".chat-main .chat-text", has_text="hello team")).to_be_visible()
    box = page.locator(".chat-main .chat-input")
    box.fill("from ada")
    box.press("Enter")
    expect(page.locator(".chat-main .chat-row.is-mine[data-message-id]", has_text="from ada")).to_be_visible()
    _still(page, asked)

    asked.clear()
    last = clients[1].get(f"/chat/conversations/{team}").json()["conversation"]["last_seq"]
    clients[1].post(f"/chat/conversations/{team}/read", json={"seq": last})
    receipt = page.locator(".chat-main .chat-row.is-mine .chat-receipt").last
    expect(receipt).to_have_text("Seen by 1", timeout=5000)
    clients[2].post(f"/chat/conversations/{team}/read", json={"seq": last})
    expect(receipt).to_have_text("Seen by 2", timeout=5000)
    assert asked == []

    said = clients[1].post(f"/chat/conversations/{team}/messages", json={"text": "back to you"}).json()["message"]["id"]
    expect(page.locator(".chat-main .chat-text", has_text="back to you")).to_be_visible(timeout=5000)
    expect(_item(page, team).locator(".chat-item-preview")).to_contain_text("back to you")
    _still(page, asked)
    counted = _kinds(asked)
    assert counted["list"] == 0 and counted["one"] == [] and counted["messages"] == 1

    asked.clear()
    clients[1].patch(f"/chat/messages/{said}", json={"text": "back to all"})
    expect(page.locator(".chat-main .chat-text", has_text="back to all")).to_be_visible(timeout=5000)
    expect(_item(page, team).locator(".chat-item-preview")).to_contain_text("back to all", timeout=5000)
    _still(page, asked)
    counted = _kinds(asked)
    assert counted["list"] == 0 and counted["one"] == [team] and counted["messages"] == 0
    assert _ours(errors) == []


def test_somebody_taken_out_of_a_group_loses_it_and_a_new_chat_is_in_the_list(
        page: Page, ten, asked, errors):  # noqa: F811
    ada, others, clients, direct, team = ten
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    expect(_item(page, team)).to_be_visible()
    clients[0].delete(f"/chat/conversations/{team}/members/{ada['id']}")
    expect(_item(page, team)).to_have_count(0, timeout=10000)
    made = clients[3].post("/chat/conversations", json={"title": "Another", "people": [ada["id"]]}).json()
    clients[3].post(f"/chat/conversations/{made['conversation']['id']}/messages", json={"text": "welcome"})
    new = _item(page, made["conversation"]["id"])
    expect(new.locator(".chat-item-preview")).to_contain_text("welcome", timeout=10000)
    expect(new.locator(".chat-item-count")).to_have_text("1")
    assert not [e for e in _ours(errors) if "404" not in e]


def test_what_comes_while_one_reads_further_up_is_new_until_one_goes_there(page: Page, ten, errors):  # noqa: F811
    """In the list, in the menu and in the tab's title, as the vault counts it, and after another chat was opened."""
    ada, others, clients, direct, _team = ten
    for i in range(12):
        clients[4].post(f"/chat/conversations/{direct[4]}/messages", json={"text": f"line {i} " + "words\n" * 14})
    me = _client(ada)

    def new():
        chats = me.get("/chat/conversations").json()["conversations"]
        return next(c["unread"] for c in chats if c["id"] == direct[4])

    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    _item(page, direct[4]).click()
    expect(page.locator("#chats-section .chat-bubble", has_text="line 11")).to_be_visible(timeout=10000)
    expect(_item(page, direct[4]).locator(".chat-item-count")).to_have_count(0)
    page.wait_for_timeout(1000)
    assert new() == 0
    others_new = int(page.locator("#nav-chats-count").inner_text())
    page.locator("#chats-section .chat-bubble", has_text="line 11").hover()
    page.mouse.wheel(0, -900)
    expect(page.locator("#chats-section .chat-jump")).to_be_visible()

    clients[4].post(f"/chat/conversations/{direct[4]}/messages", json={"text": "are you there?"})
    count = _item(page, direct[4]).locator(".chat-item-count")
    expect(count).to_have_text("1", timeout=10000)
    expect(page.locator("#nav-chats-count")).to_have_text(str(others_new + 1))
    _item(page, direct[5]).click()                                  # its one message is read
    expect(page.locator("#chats-section .chat-bubble", has_text="first of 5")).to_be_visible(timeout=10000)
    page.wait_for_timeout(1500)
    expect(count).to_have_text("1")
    expect(page.locator("#nav-chats-count")).to_have_text(str(others_new))
    assert page.title().startswith(f"({others_new}") and new() == 1

    _item(page, direct[4]).click()
    expect(page.locator("#chats-section .chat-bubble", has_text="are you there?")).to_be_visible(timeout=10000)
    expect(count).to_have_count(0)
    page.wait_for_timeout(1000)
    assert new() == 0 and _ours(errors) == []


def test_a_message_that_comes_as_another_chat_is_opened_is_counted(page: Page, ten, errors):  # noqa: F811
    """Ten times, a little later each time. The number is the vault's, whichever of the two came first."""
    ada, _others, clients, direct, _team = ten
    me = _client(ada)
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    wrong = []
    for i in range(10):
        _item(page, direct[4]).click()
        page.wait_for_timeout(700)
        clients[4].post(f"/chat/conversations/{direct[4]}/messages", json={"text": f"m{i}"})
        page.wait_for_timeout(i * 15)
        _item(page, direct[5]).click()
        page.wait_for_timeout(1500)
        here = page.evaluate("(id) => Chat._state.byId.get(id).unread", direct[4])
        there = next(c["unread"] for c in me.get("/chat/conversations").json()["conversations"] if c["id"] == direct[4])
        if here != there:
            wrong.append((i * 15, here, there))
    assert wrong == [] and _ours(errors) == []


def test_a_chat_that_shows_until_another_one_is_there_is_not_read(page: Page, ten, errors):  # noqa: F811
    """A notice is pressed on the dashboard: the Chats page shows the last chat until the list has come."""
    ada, _others, clients, direct, _team = ten
    me = _client(ada)
    last, wanted = direct[4], direct[5]
    for i in range(12):
        clients[4].post(f"/chat/conversations/{last}/messages", json={"text": f"line {i} " + "words\n" * 14})
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    _item(page, last).click()
    expect(page.locator("#chats-section .chat-bubble", has_text="line 11")).to_be_visible(timeout=10000)
    expect(_item(page, last).locator(".chat-item-count")).to_have_count(0)
    page.wait_for_timeout(1000)
    page.evaluate("() => navigateToSection('dashboard')")
    clients[4].post(f"/chat/conversations/{last}/messages", json={"text": "seen by nobody"})
    page.wait_for_function("(id) => Chat._state.byId.get(id).unread === 1", arg=last)
    page.wait_for_timeout(500)

    held, free = [], []
    page.route(LIST, lambda r: r.continue_() if free else held.append(r))
    page.evaluate("(id) => { Chat.want(id); navigateToSection('chats'); }", wanted)
    page.wait_for_timeout(1500)
    free.append(True)
    for r in held:
        r.continue_()
    expect(page.locator("#chats-section .chat-bubble", has_text="first of 5")).to_be_visible(timeout=10000)
    page.wait_for_timeout(1500)
    there = next(c["unread"] for c in me.get("/chat/conversations").json()["conversations"] if c["id"] == last)
    expect(_item(page, last).locator(".chat-item-count")).to_have_text("1")
    assert held and there == 1 and _ours(errors) == []


@pytest.mark.parametrize("how", ["another chat", "signed out"])
def test_what_was_read_last_is_told_as_the_chat_is_left(page: Page, ten, errors, how):  # noqa: F811
    """Several messages read one after another are told together after a pause (tests/test_chat_reads_together.py).
    Here it does not end by itself: whoever leaves has told what they read, before the session is over too."""
    ada, _others, clients, direct, _team = ten
    me = _client(ada)

    def told():
        return me.get(f"/chat/conversations/{direct[1]}").json()["conversation"]["last_read_seq"]
    page.add_init_script("""(() => { const real = window.setTimeout;
        window.setTimeout = (fn, ms, ...more) => real(fn, ms === 2000 ? 3600000 : ms, ...more); })()""")
    _login(page, ada["_username"], ada["_password"])
    _open_chats(page)
    with page.expect_response(re.compile(r"/read$")):
        _item(page, direct[1]).click()
    first = told()
    last = clients[1].post(f"/chat/conversations/{direct[1]}/messages", json={"text": "one more"}).json()["message"]["seq"]
    expect(page.locator("#chats-section .chat-bubble", has_text="one more")).to_be_visible(timeout=10000)
    page.wait_for_function("([id, seq]) => Chat._state.byId.get(id).last_read_seq === seq", arg=[direct[1], last])
    expect(_item(page, direct[1]).locator(".chat-item-count")).to_have_count(0)
    assert first < last and told() == first, "read here, and to be told with what comes next"
    if how == "another chat":
        with page.expect_response(re.compile(rf"/chat/conversations/{direct[1]}/read$")):
            _item(page, direct[2]).click()
    else:
        page.evaluate("() => { logout(SIGN_OUT_ASKED); }")
        expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
        for _ in range(50):                         # the sign-in shows before the vault has answered it
            if told() == last:
                break
            page.wait_for_timeout(100)
    assert told() == last and _ours(errors) == []
