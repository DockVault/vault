"""UI: a note that only its owner can read, sent to somebody in the vault, through the real page and the real server, in
each browser engine: who can be sent one, what the server has of it, reading it, and keeping it either way.

The engines, the devices and the people are those of tests/test_ui_notes_encrypted.py.
"""
import json

import pytest
from playwright.sync_api import expect

import test_ui_notes_encrypted as base
from conftest import ApiClient, BASE_URL, unique
from test_ui_notes_encrypted import WORDS, chosen, kept
from test_ui_notes_encrypted import ann, device, engine  # noqa: F401  (fixtures)
from test_ui_person_card_places import set_what_people_see as change_settings

pytestmark = base.pytestmark
SEND, SHARE = "#note-send-modal", "#note-share-modal"
QUESTION = "Administrators will be able to read this note."
UNCHECKED = "This note could not be checked, so it is not shown."


@pytest.fixture
def people(admin, ann, engine):  # noqa: F811
    """Makes (a client, the name, a device where they are signed in) of somebody else in the vault."""
    made, devices = [], []

    def another(signed_in=True):
        user = admin.create_user(role="user")
        made.append(user["id"])
        client = ApiClient(BASE_URL)
        client.login(user["_username"], user["_password"])
        one = base.Device(engine, (client, user["_username"], user["_password"])) if signed_in else None
        if one:
            devices.append(one)
            one.key()
        return client, user["_username"], one, user["id"]
    yield another
    for one in devices:
        # WebKit calls a question that a page cut off as it closed refused by "access control checks".
        assert [e for e in one.failed if not e.endswith("due to access control checks.")] == []
        one.context.close()
    for user_id in made:
        admin.delete_user(user_id)


def written(one, title, body=f"{WORDS} for you"):
    one.new()
    one.saved(title=title, body=body)
    expect(one.card(title)).to_be_visible(timeout=10000)


def to_a_member(one, title):
    one.press(one.card(title).get_by_role("button", name="Share", exact=True))
    expect(one.page.locator(SHARE)).to_be_visible()


def sent(one, title, name):
    """The note goes to that person, as whoever sends it does it."""
    to_a_member(one, title)
    one.page.click("#note-share-internal")
    expect(one.page.locator("#note-send-who")).to_have_text("Only you and the person you choose can read this copy.")
    one.page.fill("#note-send-search", name)
    one.page.locator("#note-send-results .person-row", has_text=name).click()
    expect(one.page.locator("#note-send-chosen")).to_contain_text(f"Sending to: {name}")
    expect(one.page.locator("#note-send-chosen")).to_contain_text("Security code: ")
    one.page.click("#note-send-confirm")
    expect(one.page.locator(SEND)).to_be_hidden(timeout=20000)


def got(client):
    return client.get("/notes/received").json()["notes"]


def received(one):
    """The list of what others sent, on that person's Notes page."""
    one.page.click('[data-notes-tab="received"]')
    return one.page.locator("#notes-received-list .card")


def not_now(one):
    one.notes()
    expect(one.page.locator(base.ASK)).to_be_visible(timeout=15000)
    one.page.click(f"{base.ASK} button:has-text('Not now')")
    expect(one.page.locator(base.ASK)).to_be_hidden(timeout=10000)


def test_a_note_goes_to_somebody_who_reads_it_and_keeps_it_for_themselves(ann, device, people):  # noqa: F811
    client, name, _password = ann
    bobs, bob, his, _id = people()
    chosen(his)
    one = device()
    one.key()
    chosen(one)
    title = unique("sent")
    written(one, title)
    sent(one, title, bob)

    (row,) = got(bobs)
    assert row["encrypted"] and WORDS not in json.dumps(row) and title not in json.dumps(row)
    base.nothing_readable(client, one)
    said = bobs.get("/notifications").text
    assert f"{name} sent you a note" in said and title not in said and WORDS not in said

    # The notice in the bell opens the list where the note stands, from another page than Notes.
    his.page.click('.sidebar-item[data-section="dashboard"]')
    expect(his.page.locator("#dashboard-section")).to_be_visible()
    his.page.reload()
    expect(his.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    his.page.click("#notif-btn")
    his.page.locator("#notif-list .notif-item", has_text=f"{name} sent you a note").first.click()
    his.passphrase()
    card = his.page.locator("#notes-received-list .card")
    expect(card).to_be_visible(timeout=20000)
    expect(his.page.locator('[data-notes-tab="received"]')).to_have_class("tab-btn active")
    expect(card).to_contain_text(f"{WORDS} for you", timeout=20000)
    expect(card).to_contain_text(title)
    expect(card.locator(".note-sent-from")).to_contain_text(name)
    his.press(card.get_by_role("button", name="Add to my notes"))
    expect(received(his)).to_have_count(0, timeout=20000)
    his.page.click('[data-notes-tab="mine"]')
    expect(his.card(title)).to_contain_text(f"{WORDS} for you", timeout=10000)
    (mine,) = kept(bobs).values()
    assert mine["encrypted"] and mine["revision"] == 2 and mine["sealed"]["key"] != row["sealed"]["key"]
    base.nothing_readable(bobs, his)


def test_where_administrators_can_read_ones_notes_adding_it_asks_first(ann, device, people):  # noqa: F811
    bobs, bob, his, _id = people()
    not_now(his)
    one = device()
    one.key()
    chosen(one)
    title = unique("asked")
    written(one, title)
    sent(one, title, bob)

    his.page.reload()
    expect(his.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    his.notes()
    his.passphrase()
    card = received(his)
    expect(card).to_contain_text(f"{WORDS} for you", timeout=20000)
    his.press(card.get_by_role("button", name="Add to my notes"))
    expect(his.page.locator("#confirm-modal")).to_contain_text(QUESTION)
    his.page.click("#confirm-modal-cancel-btn")
    assert [n["encrypted"] for n in got(bobs)] == [True] and kept(bobs) == {}
    # Who does not want it can delete it as it is, with no need to make it readable first.
    his.press(card.get_by_role("button", name="Delete"))
    expect(his.page.locator("#confirm-modal")).to_contain_text(f'Delete the note "{title}"?')
    his.page.click("#confirm-modal-cancel-btn")
    his.press(card.get_by_role("button", name="Add to my notes"))
    expect(his.page.locator("#confirm-modal")).to_contain_text(QUESTION)
    his.page.click("#confirm-modal-confirm-btn")
    expect(received(his)).to_have_count(0, timeout=20000)
    (mine,) = kept(bobs).values()
    assert (mine["encrypted"], mine["title"], mine["body"]) == (False, title, f"{WORDS} for you")
    expect(his.page.locator("#notes-readable-again")).to_be_hidden()        # they wanted it so


def test_one_that_somebody_sent_can_be_deleted_as_it_is(ann, device, people):  # noqa: F811
    bobs, bob, his, _id = people()
    not_now(his)
    one = device()
    one.key()
    chosen(one)
    title = unique("unwanted")
    written(one, title)
    sent(one, title, bob)

    his.page.reload()
    expect(his.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    his.notes()
    his.passphrase()
    card = received(his)
    expect(card).to_contain_text(title, timeout=20000)
    his.press(card.get_by_role("button", name="Delete"))
    his.page.click("#confirm-modal-confirm-btn")
    expect(received(his)).to_have_count(0, timeout=20000)
    assert got(bobs) == [] and kept(bobs) == {}
    expect(one.card(title)).to_be_visible()         # the sender's own note stays


def test_who_has_no_key_is_shown_with_the_reason_before_the_press(admin, ann, device, people):  # noqa: F811
    client = ann[0]
    _cc, carol, _none, _id = people(signed_in=False)
    one = device()
    one.key()
    chosen(one)
    title = unique("nobody")
    written(one, title)
    to_a_member(one, title)
    one.page.click("#note-share-internal")
    one.page.fill("#note-send-search", carol)
    row = one.page.locator("#note-send-results .person-row")
    expect(row).to_have_count(1, timeout=10000)
    expect(row.locator(".person-row-name")).to_have_text(carol)
    expect(row.locator(".person-row-sub")).to_have_text(
        f'{carol} has not set up an encryption key yet. Ask them to do it in their menu, under "Encryption key". '
        "Until then, you can only send them notes that administrators can read.")
    expect(row).to_have_attribute("aria-disabled", "true")
    row.click(force=True)
    expect(one.page.locator("#note-send-chosen")).to_be_hidden()
    expect(one.page.locator("#note-send-confirm")).to_be_disabled()
    one.page.locator(f"{SEND} button:has-text('Cancel')").click()

    # And where the setting was turned off since, the way to a member is closed, and says why.
    try:
        change_settings(admin, notes_encryption="off")
        to_a_member(one, title)
        said = one.page.locator("#note-share-internal-disabled")
        expect(said).to_be_visible(timeout=10000)
        expect(said).to_contain_text("An administrator turned off notes that only you can read")
        expect(one.page.locator("#note-share-internal")).to_be_disabled()
    finally:
        change_settings(admin, notes_encryption="offer")
    base.nothing_readable(client, one)


def test_one_whose_sender_is_gone_cannot_be_checked_and_shows_nothing(admin, ann, device, people):  # noqa: F811
    """Their key went with the account: nothing is left that says who wrote it."""
    client, _name, _password = ann
    bobs, bob, his, _id = people()
    not_now(his)
    one = device()
    one.key()
    chosen(one)
    title = unique("gone")
    written(one, title)
    sent(one, title, bob)
    admin.delete_user(client.get("/users/me").json()["id"])
    assert len(got(bobs)) == 1
    his.page.reload()
    expect(his.page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    his.notes()
    his.passphrase()
    card = received(his)
    expect(card).to_contain_text(UNCHECKED, timeout=20000)
    expect(card).not_to_contain_text(WORDS)
    expect(card.locator(".note-sent-from")).to_have_count(0)
    expect(card.get_by_role("button", name="Add to my notes")).to_have_count(0)
    his.press(card.get_by_role("button", name="Delete"))
    his.page.click("#confirm-modal-confirm-btn")
    expect(received(his)).to_have_count(0, timeout=20000)
