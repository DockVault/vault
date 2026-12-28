"""UI: a question says what it is about, and its answer acts on what was seen (static/js/chat.js, static/js/rooms.js).

  * every question of the Chats page names its chat, group or person: another chat may stand behind it by the time it is
    answered;
  * "Delete chat for me" clears what was on the page as the question was asked, never a message that came meanwhile;
  * a room or a channel somebody renames while a question about it stands: asked again under the new name; and Enter in
    a rename that changed nothing renames nothing;
  * the warning about an overseer from outside goes by whom the room lets in at the press;
  * the table of every room: read again at a press in it and when its reader comes back; the search for whom to hand a
    room to shows the answer to what is in the field;
  * a long name of one word stays inside its question on a phone.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_half_written_message import _pick, _said, _two_chats
from test_ui_room_changes import _open, _ours
from test_ui_room_own_page import NAME, ROW, _admin_of, _answers, _tab, _wait_for
from test_ui_rooms import (_channel, _channel_bar_button, _domain, _ok, _signed_in_and_listening, _write, errors,
                           people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

ASK = "#confirm-modal"
ASKED = "#confirm-modal-message"
TITLE = "#confirm-modal-title"
YES = "#confirm-modal-confirm-btn"
TOAST = "#toast-container .toast"


# --------------------------------------------------------------------------- the Chats page

def _team(page, people, title="Alpha team"):
    """Bob, signed in on the Chats page with his own group open, in which Ada and Cy are; and a second one, Ada's."""
    ada, ada_u = people("ada")
    _cy, cy_u = people("cy")
    bob, bob_u = people("bob")
    team = _ok(bob.post("/chat/conversations", json={"title": title, "people": [ada_u["id"], cy_u["id"]]}))
    other = _ok(ada.post("/chat/conversations", json={"title": "Beta team", "people": [bob_u["id"], cy_u["id"]]}))
    team, other = team["conversation"]["id"], other["conversation"]["id"]
    _write(ada, team, "hello alpha")
    _write(ada, other, "hello beta")
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{team}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello alpha")).to_be_visible(timeout=8000)
    return ada, bob, ada_u, team, other


def _more(page, label):
    page.locator("#chat-main-head").get_by_role("button", name="More options").click()
    page.locator(".chat-menu .chat-menu-item", has_text=label).click()


def test_each_question_about_a_group_names_it(page: Page, people, errors):  # noqa: F811
    """Mutation: the name taken out of any one of them: caught."""
    _ada, _bob, ada_u, _team_id, _other = _team(page, people)
    for label, title in (("Rename group", 'Rename "Alpha team"'), ("Leave group", 'Leave "Alpha team"?'),
                         ("Delete chat for me", 'Delete "Alpha team" for you?')):
        _more(page, label)
        expect(page.locator(TITLE)).to_have_text(title)
        page.keyboard.press("Escape")
        expect(page.locator(ASK)).to_be_hidden()
    _more(page, "Add people")
    expect(page.locator(".modal.active").last).to_contain_text('Add people to "Alpha team"')
    page.keyboard.press("Escape")
    _more(page, "People in this group")
    page.get_by_role("button", name=f"Remove {ada_u['_username']}").click()
    expect(page.locator(TITLE)).to_have_text(f'Remove {ada_u["_username"]} from "Alpha team"?')
    page.keyboard.press("Escape")
    assert errors == []


def test_a_question_about_a_message_names_it_and_its_chat(page: Page, people, errors):  # noqa: F811
    """One of somebody else's, one of the person's own, and a long one by how it begins. Mutation: the name of the
    chat, or of the message, taken out: caught."""
    ada, ada_u = people("ada")
    _ada, _cy, bob, first, _second = _two_chats(page, people, ada)
    whose = f"your chat with {ada_u['_username']}"
    long = "the price we spoke about is 12 for each of the forty boxes, and the papers come on Monday"
    _write(bob, first, long)

    def ask(text):
        row = page.locator(".chat-main .chat-row", has_text=text)
        expect(row).to_be_visible(timeout=8000)
        row.click(button="right")
        page.locator(".chat-menu .chat-menu-item", has_text="Delete").click()
    ask("hello bob")
    expect(page.locator(TITLE)).to_have_text("Delete this message for you?")
    expect(page.locator(ASKED)).to_contain_text(f'"hello bob", in {whose}: removed from your view of it.')
    page.keyboard.press("Escape")
    ask("the price we spoke about")
    dialog = page.locator(".chat-delete-modal")
    expect(dialog.locator(".chat-delete-which")).to_have_text(f'"{long[:60].rstrip()}…", in {whose}')
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    _more(page, "Delete chat for me")
    expect(page.locator(TITLE)).to_have_text(f"Delete {whose} for you?")
    expect(page.locator(ASKED)).to_contain_text(f"{ada_u['_username']} keeps the chat as it is")


def test_another_chat_behind_a_question_changes_nothing_of_it(page: Page, people, errors):  # noqa: F811
    """A line about the second group is pressed while the question about the first one stands: it still says which one
    it is about, and acts on that one. Mutation: the group's name not in the question: caught."""
    ada, bob, _ada_u, team, other = _team(page, people)
    _more(page, "Leave group")
    _write(ada, other, "look here")
    line = page.locator("#toast-container .toast-news")
    expect(line).to_be_visible(timeout=8000)
    line.locator(".toast-open").click()
    expect(page.locator("#chat-main-head")).to_contain_text("Beta team", timeout=8000)
    expect(page.locator(TITLE)).to_have_text('Leave "Alpha team"?')
    page.click(YES)
    _wait_for(page, lambda: [c["id"] for c in _ok(bob.get("/chat/conversations"))["conversations"]] == [other])
    expect(page.locator("#chat-main-head")).to_contain_text("Beta team")


def test_enter_in_a_groups_rename_that_changed_nothing_renames_nothing(page: Page, people, errors):  # noqa: F811
    """Somebody else renamed it while the question stood. It was so before the questions named their group, and stays
    so. Mutation: compared with the name it has by then (renameGroup): caught."""
    _ada, bob, _ada_u, team, _other = _team(page, people)
    _more(page, "Rename group")
    expect(page.locator("#confirm-modal-input")).to_have_value("Alpha team")
    _ok(bob.patch(f"/chat/conversations/{team}", json={"title": "Gamma team"}))              # on their phone
    expect(page.locator("#chat-main-head")).to_contain_text("Gamma team", timeout=8000)
    page.keyboard.press("Enter")
    expect(page.locator(ASK)).to_be_hidden()
    page.wait_for_timeout(1000)
    assert _ok(bob.get(f"/chat/conversations/{team}"))["conversation"]["title"] == "Gamma team"


def test_deleting_a_chat_for_oneself_leaves_what_came_meanwhile(page: Page, people, errors):  # noqa: F811
    """Ada writes while Bob reads the question: he has not seen it, so it stays, unread, and so does the chat.
    Mutations: the page sends no number, or the last one at the answer (clearForMe), and the server clears up to its
    last message all the same (clear_for_me): each caught."""
    ada, _cy, bob, first, _second = _two_chats(page, people)
    _more(page, "Delete chat for me")
    expect(page.locator(ASK)).to_be_visible()
    _write(ada, first, "the new price is 9")
    expect(page.locator(".chat-main .chat-text", has_text="the new price is 9")).to_be_visible(timeout=8000)
    page.click(YES)
    _wait_for(page, lambda: _said(bob, first) == [("the new price is 9", [])])
    item = page.locator(f'.chat-item[data-conversation-id="{first}"]')
    expect(item).to_contain_text("the new price is 9", timeout=8000)
    item.click()
    expect(page.locator(".chat-main .chat-text")).to_have_text(["the new price is 9"], timeout=8000)
    assert [t for t, _f in _said(ada, first)] == ["hello bob", "the new price is 9"]
    assert errors == []


# --------------------------------------------------------------------------- rooms

def _in_plans(page, people, name="Teal deal"):
    ada, bob_u, room = _admin_of(people, name)
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, name)
    _pick(page, "Plans")
    return ada, bob_u, room, plans


def _channels(ada, room):
    return [c["title"] for c in _ok(ada.get(f"/rooms/{room['id']}/channels"))["channels"]]


@pytest.mark.parametrize("then", ["Delete", "Cancel"])
def test_a_channel_renamed_under_its_question_is_asked_about_again(page: Page, people, errors, then):  # noqa: F811
    """Mutations: the names not read again (sure), and the question not asked again: each caught."""
    ada, _bob_u, room, plans = _in_plans(page, people)
    _channel_bar_button(page, "Delete").click()
    expect(page.locator(ASKED)).to_have_text('Delete "Plans" from "Teal deal"? Its messages and its files go with it.')
    _ok(ada.patch(f"/rooms/{room['id']}/channels/{plans}", json={"name": "Board minutes"}))
    page.click(YES)
    expect(page.locator(ASKED)).to_have_text('Somebody changed the name meanwhile. Delete "Board minutes" from '
                                             '"Teal deal"? Its messages and its files go with it.', timeout=8000)
    expect(page.locator(ASK)).to_be_visible()
    assert "Board minutes" in _channels(ada, room)
    page.locator(ASK).get_by_role("button", name=then, exact=True).click()
    expect(page.locator(ASK)).to_be_hidden()
    if then == "Delete":
        _wait_for(page, lambda: "Board minutes" not in _channels(ada, room))
    else:
        page.wait_for_timeout(1000)
        assert "Board minutes" in _channels(ada, room)
    assert _ours(errors) == []


def test_a_room_renamed_under_close_and_erase(page: Page, people, errors):  # noqa: F811
    """Closing is asked again; the name to type for the erasure is the one it has. Mutation: as above: caught."""
    ada, bob_u, room = _admin_of(people, "Teal deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Teal deal")
    _tab(page, "Settings")
    page.get_by_role("button", name="Close the room").click()
    expect(page.locator(ASKED)).to_contain_text('Close "Teal deal"?')
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Merger two"}))
    page.click(YES)
    expect(page.locator(ASKED)).to_contain_text('Somebody changed the name meanwhile. Close "Merger two"?',
                                                timeout=8000)
    assert _ok(ada.get(f"/rooms/{room['id']}"))["state"] == "active"
    page.click(YES)
    _wait_for(page, lambda: _ok(ada.get(f"/rooms/{room['id']}"))["state"] == "closed")
    page.get_by_role("button", name="Delete the room now").click()
    expect(page.locator(ASKED)).to_contain_text('Erase "Merger two" now')
    page.fill("#confirm-modal-input", "Merger two")
    page.click(YES)
    expect(page.locator(".rooms-list, .rooms-head h2").first).to_be_visible(timeout=8000)
    _wait_for(page, lambda: ada.get(f"/rooms/{room['id']}").status_code == 404)


def test_a_question_after_a_rename_has_the_new_name_at_once(page: Page, people, errors):  # noqa: F811
    """The page followed the rename, and so do the controls drawn before it: one question, not two. Mutation: the room
    as it was drawn (latest): caught."""
    ada, _bob_u, room, _plans = _in_plans(page, people)
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Merger two"}))
    expect(page.locator(NAME)).to_have_text("Merger two", timeout=8000)
    _channel_bar_button(page, "Delete").click()
    expect(page.locator(ASKED)).to_have_text('Delete "Plans" from "Merger two"? Its messages and its files go with it.')
    page.click(YES)
    _wait_for(page, lambda: "Plans" not in _channels(ada, room))
    expect(page.locator(ASK)).to_be_hidden()


def test_a_question_whose_names_cannot_be_read_goes_on(page: Page, people, errors):  # noqa: F811
    """Mutation: a failed reading given up on (namesNow): caught."""
    ada, _bob_u, room, _plans = _in_plans(page, people)
    _channel_bar_button(page, "Delete").click()
    refused = []

    def answer(route):
        if route.request.method != "GET" or len(refused) > 1:
            return route.fallback()
        refused.append(route.request.url)
        return route.fulfill(status=503, json={"detail": "Try again."})
    _answers(page, rf"/rooms/{room['id']}(/channels)?$", answer)
    page.click(YES)
    _wait_for(page, lambda: "Plans" not in _channels(ada, room))
    assert len(refused) == 2


def test_enter_in_a_channels_rename_that_changed_nothing_renames_nothing(page: Page, people, errors):  # noqa: F811
    """Ada called it something else while Bob's question stood. Mutation: sent all the same (renameChannel): caught."""
    ada, _bob_u, room, plans = _in_plans(page, people)
    sent = []
    page.on("request", lambda r: sent.append(r.url) if r.method == "PATCH" else None)
    _channel_bar_button(page, "Rename").click()
    expect(page.locator("#confirm-modal-input")).to_have_value("Plans")
    _ok(ada.patch(f"/rooms/{room['id']}/channels/{plans}", json={"name": "Board minutes"}))
    page.wait_for_timeout(1200)
    page.keyboard.press("Enter")
    expect(page.locator(".rooms-channel-title")).to_have_text("Board minutes", timeout=8000)
    assert sent == [] and "Board minutes" in _channels(ada, room)
    _channel_bar_button(page, "Rename").click()
    page.fill("#confirm-modal-input", "Minutes")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: "Minutes" in _channels(ada, room))


def test_the_warning_about_an_overseer_goes_by_whom_the_room_lets_in_now(page: Page, people, errors):  # noqa: F811
    """A second company was let in a moment ago, of which nothing tells the page. Mutation: the list the page knows
    (listDomains): caught."""
    ada, bob_u, room = _admin_of(people, "Teal deal")
    dom, other = _domain(), _domain()
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": dom}))
    _eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "manager"}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Teal deal")
    _tab(page, "People")
    box = page.locator(ROW, has_text=eve_u["_username"]).get_by_label("Overseer")
    expect(box).to_be_visible(timeout=8000)
    page.wait_for_timeout(800)
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": other}))
    box.click()
    expect(page.locator(TITLE)).to_have_text('Make an overseer in "Teal deal"', timeout=8000)
    expect(page.locator(ASKED)).to_contain_text("this room lets in more than one company")

    def overseer():
        in_it = _ok(ada.get(f"/rooms/{room['id']}/members"))["members"]
        return [p["overseer"] for p in in_it if p["id"] == eve_u["id"]]
    page.locator(ASK).get_by_role("button", name="Cancel").click()
    expect(box).not_to_be_checked()
    assert overseer() == [False]
    box.click()
    page.click(YES)
    _wait_for(page, lambda: overseer() == [True])


# --------------------------------------------------------------------------- every room, for an administrator

def _every_room(page, people):
    """An administrator on the table of every room, in which Ada's is; they are not in it."""
    ada, _ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": "Yarrow deal"}))
    boss, boss_u = people("boss", role="admin")
    _signed_in_and_listening(page, boss_u)
    page.click("#nav-rooms")
    page.get_by_role("button", name="Every room").click()
    row = page.locator(f'.rooms-table tr[data-room="{room["id"]}"]')
    expect(row).to_be_visible(timeout=8000)
    return ada, room, boss_u, row


def _come_back(page):
    page.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")


def test_a_room_handed_over_has_the_name_it_has_now(page: Page, people, errors):  # noqa: F811
    """Renamed since the table was drawn: the picker and the question name it as it is, and the table follows, the
    keyboard on the same button. Mutations: the row as it was drawn (handOver), and the question without the room's
    name: each caught."""
    ada, room, _boss_u, row = _every_room(page, people)
    someone = {"id": "someone", "username": "maximiliane", "email": "maximiliane@example.com"}
    posted = []

    def answer(route):
        if route.request.method == "GET":
            return route.fulfill(json={"people": [someone], "who": "", "missing": []})
        posted.append(route.request.post_data_json)
        return route.fulfill(json={})
    _answers(page, rf"/admin/rooms/{room['id']}/hand-over", answer)
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Merger two"}))
    row.get_by_role("button", name="Hand Yarrow deal over").press("Enter")
    dialog = page.locator(".rooms-modal")
    expect(dialog).to_contain_text('Hand "Merger two" over', timeout=8000)
    expect(row).to_contain_text("Merger two")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    expect(row.get_by_role("button", name="Hand Merger two over")).to_be_focused()
    row.get_by_role("button", name="Hand Merger two over").click()
    page.locator(".rooms-pick .person-row", has_text="maximiliane").locator("input").check()
    dialog.get_by_role("button", name="Hand over", exact=True).click()
    expect(page.locator(ASKED)).to_contain_text('Hand "Merger two" over to maximiliane?')
    page.click(YES)
    _wait_for(page, lambda: posted == [{"user_id": "someone"}])
    assert _ours(errors) == []


def test_a_room_closed_since_is_not_handed_over(page: Page, people, errors):  # noqa: F811
    """Mutation: the dialog opened all the same (handOver): caught."""
    ada, room, _boss_u, row = _every_room(page, people)
    _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    row.get_by_role("button", name="Hand Yarrow deal over").click()
    expect(page.locator(TOAST)).to_contain_text('"Yarrow deal" is no longer open, so it cannot be handed over.')
    expect(row).to_contain_text("Closed")
    expect(row.get_by_role("button")).to_have_count(0)
    assert page.locator(".rooms-modal").count() == 0


@pytest.mark.parametrize("at", ["coming back", "a press"])
def test_the_table_of_every_room_follows_and_goes_with_the_right(page: Page, people, admin, errors, at):  # noqa: F811
    """Mutations: not read as its reader comes back (visibilitychange), and left standing once the server refuses it
    (followEvery): each caught."""
    ada, room, boss_u, row = _every_room(page, people)
    if at == "coming back":
        _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Merger two"}))
        _come_back(page)
        expect(row).to_contain_text("Merger two", timeout=8000)
    _ok(admin.patch(f"/users/{boss_u['id']}", json={"role": "user"}))
    if at == "coming back":
        _come_back(page)
    else:
        row.get_by_role("button", name="Hand Yarrow deal over").click()
    expect(page.locator("#rooms-status")).to_contain_text("Only administrators see every room.", timeout=8000)
    expect(page.locator(".rooms-table")).to_have_count(0)
    expect(page.locator(".rooms-list")).to_have_count(1)
    expect(page.get_by_role("button", name="Every room")).to_have_count(0)


def test_an_older_search_does_not_answer_the_newer_one(page: Page, people, errors):  # noqa: F811
    """Mutation: whichever answer comes last is shown (pickHandOver): caught."""
    _ada, room, _boss_u, row = _every_room(page, people)
    asked = {}

    def answer(route):
        q = re.search(r"q=([a-z]*)", route.request.url)[1]
        if not q:
            return route.fulfill(json={"people": [], "who": "", "missing": []})
        asked[q] = route
        return None
    _answers(page, rf"/admin/rooms/{room['id']}/hand-over", answer)
    row.get_by_role("button", name="Hand Yarrow deal over").click()
    search = page.locator(".rooms-modal input[type=search]")
    for q in ("ann", "bert"):
        search.fill(q)
        _wait_for(page, lambda: q in asked)
    for q in ("bert", "ann"):
        asked[q].fulfill(json={"people": [{"id": q, "username": q}], "who": "", "missing": []})
        page.wait_for_timeout(400)
    expect(page.locator(".rooms-pick .person-row")).to_have_count(1)
    expect(page.locator(".rooms-pick .person-row")).to_contain_text("bert")


# --------------------------------------------------------------------------- on a phone

# What of the open question's text stands to the right of its box.
OUT = """() => { const box = document.querySelector('#confirm-modal .modal-content').getBoundingClientRect();
  const walk = document.createTreeWalker(document.querySelector('#confirm-modal'), NodeFilter.SHOW_TEXT);
  const out = [];
  while (walk.nextNode()) { const r = document.createRange(); r.selectNodeContents(walk.currentNode);
    if ([...r.getClientRects()].some((q) => q.right > box.right - 8)) out.push(walk.currentNode.textContent); }
  const x = document.getElementById('confirm-modal-close-btn').getBoundingClientRect();
  if (x.right > box.right - 4) out.push('the cross');
  return out; }"""


def test_a_long_name_of_one_word_stays_inside_its_question(page: Page, people, errors):  # noqa: F811
    """In its text and in its title, at 360 pixels. Mutation: the words not broken (components.css): caught."""
    page.set_viewport_size({"width": 360, "height": 780})
    ada, bob_u, room = _admin_of(people, "2026_Falcon_SharePurchaseAgreement_Negotiation_Final_v3")
    _channel(ada, room["id"], "Vertragsverhandlungsunterlagen_Entwurf_Nr_12", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card").first.click()
    page.locator(".rooms-channel-item", has_text="Vertrag").click()
    for button in ("Delete", "Rename"):
        _channel_bar_button(page, button).click()
        expect(page.locator(ASK)).to_be_visible()
        page.wait_for_timeout(300)
        assert page.evaluate(OUT) == [], button
        page.keyboard.press("Escape")
        expect(page.locator(ASK)).to_be_hidden()
