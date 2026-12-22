"""UI: a press in a secure room acts on what the person saw, and says where it went (static/js/rooms.js, app.js).

  * from a pick (a tab, a channel, a room, a line about a message) until its page is there, the page being left takes
    no press and no key, what was picked is marked, and after a moment a small sign says that it is opening; when it
    cannot be opened the page works again, with what was written on it, and a line says so;
  * a question names its room or channel, and none opens over a page the person has gone on to;
  * an answer that comes late changes nothing on the page the person is on by then; it says which room it was about;
  * the files chosen in a picker go into the vault it was opened for, or nowhere.
"""

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_changes import LINE, _add, _open, _ours
from test_ui_room_own_page import NAME, ROW, _admin_of, _held, _role, _tab, _wait_for
from test_ui_rooms import (_channel, _channel_bar_button, _domain, _ok, _pair,
                           _signed_in_and_listening, _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

BOX = "#rooms-section .chat-input"
TITLE = ".rooms-channel-title"
SIGN = "#rooms-status .rooms-opening"
TOAST = "#toast-container .toast"
QUESTION = "#confirm-modal"


def _two(people, one="Yarrow deal", other="Xenon deal"):  # noqa: F811
    """(ada, bob's account, two rooms of ada's that bob is an admin of)."""
    ada, bob_u, here = _admin_of(people, one)
    there = _ok(ada.post("/rooms", json={"name": other}))
    _add(ada, there, bob_u, "admin")
    return ada, bob_u, here, there


def _go(held):
    while held:
        held.pop(0).continue_()


def _back(page):
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    expect(page.locator(".rooms-card").first).to_be_visible(timeout=8000)


def _card(page, name):
    page.locator(".rooms-card", has_text=name).click()
    expect(page.locator(NAME)).to_have_text(name, timeout=8000)


def _line_of(page, ada, room, name):
    _write(ada, room["general_id"])
    line = page.locator(LINE, has_text=name)
    expect(line).to_be_visible(timeout=8000)
    return line.locator(".toast-open")


def _quay_and_berths(page, people, name="Pintail deal", role="admin"):  # noqa: F811
    """(ada, bob's account, the room, its two channels): Quay is open, Berths is in the list beside it."""
    ada, _bob, bob_u, room = _pair(people, name)
    if role != "member":
        _role(ada, room, bob_u, role)
    quay, berths = (_channel(ada, room["id"], n, [bob_u["id"]]) for n in ("Quay", "Berths"))
    _signed_in_and_listening(page, bob_u)
    _open(page, name)
    page.locator(".rooms-channel-item", has_text="Quay").click()
    expect(page.locator(TITLE)).to_have_text("Quay")
    page.wait_for_timeout(500)
    return ada, bob_u, room, quay, berths


def _spot(locator):
    box = locator.bounding_box()
    return box["x"] + box["width"] / 2, box["y"] + box["height"] / 2


def _said(who, channel):
    got = _ok(who.get(f"/chat/conversations/{channel}/messages?limit=20"))["messages"]
    return [m["text"] for m in got if m["kind"] == "text"]


def test_every_question_names_its_room_or_channel(page: Page, people, errors):  # noqa: F811
    """Mutation: the name taken out of any of them: caught there."""
    ada, bob_u, room = _admin_of(people, "Teal deal")
    _cy, cy_u = people("cy")
    _add(ada, room, cy_u)
    dom, other = _domain(), _domain()
    for d in (dom, other):
        _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": d}))
    _eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "manager"}))
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Teal deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    expect(page.locator(TITLE)).to_have_text("Plans")

    def asks(words):
        dialog = page.locator(".modal.active, #confirm-modal.active").first
        expect(dialog).to_be_visible(timeout=8000)
        page.wait_for_timeout(150)
        text = dialog.inner_text()
        for word in words:
            assert word in text, (word, text)
        page.keyboard.press("Escape")
        expect(dialog).to_be_hidden()

    page.locator(".rooms-new-channel").click()
    asks(['New channel in "Teal deal"'])
    for name, words in {"Add people": ['Add people to "Plans"', "Teal deal"], "Rename": ["Plans", "Teal deal"],
                        "Make internal": ["Plans", "Teal deal"], "Delete": ["Plans", "Teal deal"],
                        "Leave": ['Leave "Plans" in "Teal deal"?']}.items():
        _channel_bar_button(page, name).click()
        asks(words)
    _tab(page, "People")
    page.get_by_role("button", name="Add someone from this vault").click()
    asks(["Teal deal"])
    page.get_by_role("button", name=f"Remove {cy_u['_username']}").click()
    asks([cy_u["_username"], "Teal deal"])
    page.locator(ROW, has_text=eve_u["_username"]).get_by_label("Overseer").click()
    asks([eve_u["_username"], "Teal deal"])
    page.get_by_role("button", name="Leave the room").click()
    asks(['Leave "Teal deal"?'])
    _tab(page, "Files")
    page.get_by_role("button", name="New room vault").click()
    asks(["Teal deal"])
    _tab(page, "Settings")
    page.get_by_label("Domain or address to let in").fill("gmail.com")
    page.get_by_role("button", name="Let in", exact=True).click()
    asks(["gmail.com", "Teal deal"])
    page.get_by_role("button", name="Close the room").click()
    asks(["Teal deal"])
    assert [e for e in _ours(errors) if "409" not in e] == []       # gmail.com: refused until the question is answered


@pytest.mark.parametrize("answer", [True, False])
def test_leave_a_channel_asks_first(page: Page, people, errors, answer):  # noqa: F811
    """Mutation: left without the question (leaveChannel): caught."""
    ada, bob_u, room, quay, _berths = _quay_and_berths(page, people, role="member")     # an admin is in every channel
    _channel_bar_button(page, "Leave").click()
    expect(page.locator(QUESTION)).to_contain_text('Leave "Quay" in "Pintail deal"?')
    if answer:
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator(".rooms-channel-item", has_text="Quay")).to_have_count(0, timeout=8000)
    else:
        page.keyboard.press("Escape")
        page.wait_for_timeout(600)
        expect(page.locator(TITLE)).to_have_text("Quay")
    there = [c for c in _ok(ada.get(f"/rooms/{room['id']}/channels"))["channels"] if c["id"] == quay]
    assert (bob_u["id"] in [p["id"] for p in there[0]["members"]]) is not answer
    assert _ours(errors) == []


def test_a_late_vault_does_not_come_under_an_open_picker(page: Page, people, errors):  # noqa: F811
    """Add files in Quay is slow; the files of Berths are opened instead, and its picker. Quay's answer came then, and
    the files chosen went into Quay's vault. Mutation: the order of the openings not looked at (openVault): caught."""
    ada, _bob_u, room, quay, berths = _quay_and_berths(page, people)
    vaults = {c: _ok(ada.post(f"/rooms/{room['id']}/channels/{c}/vault", json={}))["id"] for c in (quay, berths)}
    held = _held(page, rf"/vaults/{vaults[quay]}$")
    _channel_bar_button(page, "Files").click()
    _wait_for(page, lambda: held)
    page.evaluate("(id) => { openVault(id, { from: 'vaults' }); }", vaults[berths])
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    with page.expect_file_chooser() as chooser:
        page.click("#upload-file-btn")
    _go(held)
    page.wait_for_timeout(1500)
    chooser.value.set_files({"name": "terms.txt", "mimeType": "text/plain", "buffer": b"terms"})

    def names(vault):
        return [f["name"] for f in _ok(ada.get(f"/vaults/{vault}/files"))["items"]]
    _wait_for(page, lambda: names(vaults[berths]) == ["terms.txt"], 15)
    assert names(vaults[quay]) == []


def test_files_chosen_for_another_folder_are_not_added(page: Page, people, errors):  # noqa: F811
    """The picker was opened for one vault and another is open as the files are chosen: they go nowhere, and that is
    said. Mutation: the place not looked at as they are chosen: caught."""
    ada, _bob_u, room, quay, berths = _quay_and_berths(page, people)
    vaults = {c: _ok(ada.post(f"/rooms/{room['id']}/channels/{c}/vault", json={}))["id"] for c in (quay, berths)}
    page.evaluate("(id) => openVault(id)", vaults[quay])
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    with page.expect_file_chooser() as chooser:
        page.click("#upload-file-btn")
    page.evaluate("(id) => openVault(id)", vaults[berths])
    page.wait_for_function("(id) => state.currentVaultId === id && state.unlockedVaultId === id", arg=vaults[berths])
    chooser.value.set_files({"name": "terms.txt", "mimeType": "text/plain", "buffer": b"terms"})
    expect(page.locator(TOAST, has_text="Another folder is open now")).to_be_visible(timeout=5000)
    page.wait_for_timeout(1500)
    for vault in vaults.values():
        assert _ok(ada.get(f"/vaults/{vault}/files"))["items"] == []
