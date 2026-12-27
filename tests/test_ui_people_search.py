"""The one search for people (static/js/people.js), in a browser on a page of its own: the row with the photo, the name
and what tells people apart; the keys (Up, Down, Enter, Escape, Alt+Enter), what a screen reader is told, a choice of
several with the photo on each chip, the finger's height on a phone, both skins and both themes. No vault is asked: the
page's own answers stand in for the server's. What each place shows is in the tests of that place.
"""
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

STATIC = Path(__file__).resolve().parents[1] / "static"
STYLES = ("theme.css", "components.css", "utilities.css", "redesign.css", "ui-v2.css", "people.css")
FIELD, LIST, ROW = "#who", "#found", "#found .person-row"

SETUP = r"""() => {
    window.asked = [];
    window.picked = [];
    window.cards = [];
    window.left = [];
    window.hold = 0;
    window.answer = (text) => {
        const people = [
            { id: 'p1', username: 'ada.lovelace', full_name: 'Ada Lovelace', photo: 'v1' },
            { id: 'p2', username: 'adam', full_name: 'Adam West' },
            { id: 'p3', username: 'adele' }];
        return people.filter((p) => p.username.startsWith(text.toLowerCase()));
    };
    window.ask = async (text) => {
        asked.push(text);
        const mine = window.hold;
        if (mine) await new Promise((r) => setTimeout(r, mine));
        const found = window.answer(text);
        if (found instanceof Error) throw found;
        return found;
    };
    // The photo as static/js/profile-photo.js puts it, without the request of its own.
    window.ProfilePhoto = { onto(avatar, person) {
        const img = document.createElement('img');
        img.className = 'person-photo';
        img.alt = '';
        img.src = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
        img.dataset.version = person.photo;
        avatar.appendChild(img);
    } };
    window.PersonCard = { open: (person, how) => cards.push([person.username, how.anchor.className]) };
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') left.push('Escape'); });
}"""

ONE = """() => { window.part = People.search(document.getElementById('who'), document.getElementById('found'),
    { ask, pick: (p) => picked.push(p.username), hint: 'Type two letters.', none: 'Nobody found.' }); }"""

SEVERAL = """() => {
    document.getElementById('one').remove();
    window.changes = [];
    window.choice = People.choice('who', { ask, label: 'People', room: 2, full: () => changes.push('full'),
                                           changed: (n) => changes.push(n) });
    document.body.prepend(choice.box);
}"""


def _built(page: Page, skin="v2", theme="light", width=900, start=ONE):
    page.set_viewport_size({"width": width, "height": 700})
    ui = f' data-ui="{skin}"' if skin else ""
    page.set_content(f'<!doctype html><html{ui} data-theme="{theme}"><head><title>people</title>'
                     '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
                     '<body style="margin:0;padding:20px"><form id="one" onsubmit="picked.push(\'sent\'); return false">'
                     '<input id="who" class="form-control" type="search"><div id="found"></div>'
                     '<button type="submit">Send</button></form></body></html>')
    for css in STYLES:
        page.add_style_tag(path=str(STATIC / "css" / css))
    page.evaluate(SETUP)
    page.add_script_tag(path=str(STATIC / "js" / "people.js"))
    page.evaluate(start)
    return page


def _names(page):
    return page.locator(f"{LIST} .person-row-name, #who-found .person-row-name").all_inner_texts()


def test_the_row_shows_the_photo_the_name_and_what_tells_people_apart(page: Page):
    _built(page)
    page.locator(FIELD).press_sequentially("ad", delay=20)
    expect(page.locator(ROW)).to_have_count(3)
    first, second, third = (page.locator(ROW).nth(n) for n in range(3))
    expect(first.locator("img.person-photo")).to_have_count(1)
    expect(second.locator("img.person-photo")).to_have_count(0)
    expect(second.locator(".person-avatar")).to_have_attribute("data-initials", "AD")
    expect(first.locator(".person-row-sub")).to_have_text("Ada Lovelace")
    expect(third.locator(".person-row-sub")).to_have_count(0)
    assert page.evaluate("() => asked") == ["ad"], "one question for the text typed, none for a row"
    heights = {round(page.locator(ROW).nth(n).bounding_box()["height"]) for n in range(3)}
    assert len(heights) == 1 and heights.pop() >= 44, "the same height with and without a second line"


def test_the_keys_move_through_the_people_and_say_so(page: Page):
    _built(page)
    field = page.locator(FIELD)
    expect(field).to_have_role("combobox")
    expect(field).to_have_attribute("aria-expanded", "false")
    field.press_sequentially("ad", delay=20)
    expect(page.get_by_role("option")).to_have_count(3)
    expect(field).to_have_attribute("aria-expanded", "true")
    expect(page.locator(LIST)).to_have_role("listbox")
    field.press("Enter")
    assert page.evaluate("() => picked") == [], "Enter chooses nobody before a row is on, and sends no form"
    field.press("ArrowDown")
    field.press("ArrowDown")
    on = page.locator(f"{ROW}.is-active")
    expect(on.locator(".person-row-name")).to_have_text("adam")
    assert field.get_attribute("aria-activedescendant") == on.get_attribute("id")
    expect(on).to_have_attribute("aria-selected", "true")
    field.press("ArrowUp")
    field.press("ArrowUp")
    field.press("ArrowUp")
    expect(page.locator(f"{ROW}.is-active .person-row-name")).to_have_text("ada.lovelace")
    field.press("Alt+Enter")
    assert page.evaluate("() => cards") == [["ada.lovelace", page.locator(
        f"{ROW} .person-row-name").first.get_attribute("class")]]
    field.press("Enter")
    assert page.evaluate("() => picked") == ["ada.lovelace"]
    expect(page.locator(ROW)).to_have_count(0)
    expect(field).to_have_value("")
    expect(field).to_be_focused()


def test_escape_puts_the_list_away_first_and_leaves_the_dialog_to_the_next_one(page: Page):
    _built(page)
    field = page.locator(FIELD)
    field.press_sequentially("ad", delay=20)
    expect(page.locator(ROW)).to_have_count(3)
    field.press("Escape")
    expect(page.locator(LIST)).to_be_hidden()
    expect(field).to_have_attribute("aria-expanded", "false")
    assert page.evaluate("() => left") == []
    field.press("ArrowDown")                                # put away, it opens again
    expect(page.locator(ROW)).to_have_count(3)
    field.press("Escape")
    field.press("Escape")
    assert page.evaluate("() => left") == ["Escape"]


def test_a_late_answer_never_takes_the_place_of_a_newer_one(page: Page):
    _built(page)
    field = page.locator(FIELD)
    page.evaluate("() => { window.hold = 900; }")
    field.press_sequentially("ad", delay=20)
    page.wait_for_function("() => asked.length === 1")
    page.evaluate("() => { window.hold = 0; }")
    field.press_sequentially("e", delay=20)
    expect(page.locator(ROW)).to_have_count(1)
    page.wait_for_timeout(1000)
    assert _names(page) == ["adele"]


def test_enter_never_chooses_somebody_of_the_list_before(page: Page):
    """A row was on, more was typed, and Enter came before the answer to it: nobody is chosen, and the row is no longer
    said to be on. Mutation: the row stays on while the new answer is on its way: caught."""
    _built(page)
    field = page.locator(FIELD)
    field.press_sequentially("ad", delay=20)
    expect(page.locator(ROW)).to_have_count(3)
    field.press("ArrowDown")
    page.evaluate("() => { window.hold = 400; }")
    field.press_sequentially("ele")
    field.press("Enter")
    assert page.evaluate("() => picked") == []
    expect(page.locator(f"{ROW}.is-active")).to_have_count(0)
    assert field.get_attribute("aria-activedescendant") is None
    expect(page.locator(ROW)).to_have_count(1)
    field.press("ArrowDown")
    field.press("Enter")
    assert page.evaluate("() => picked") == ["adele"]


def test_the_next_name_typed_never_takes_away_the_person_chosen_before(page: Page):
    """Where one letter is enough (a vault that finds people by the exact name): Enter right after the next name."""
    _built(page, start=SEVERAL.replace("{ ask,", "{ ask, least: 1,"))
    field = page.locator(FIELD)
    field.press_sequentially("ada.", delay=20)
    rows, names = page.locator("#who-found .person-row"), page.locator(".person-picked .person-name")
    expect(rows).to_have_count(1)
    field.press("ArrowDown")
    field.press("Enter")
    expect(names).to_have_text(["ada.lovelace"])
    field.press_sequentially("adele")
    field.press("Enter")
    expect(names).to_have_text(["ada.lovelace"])
    expect(rows.locator(".person-row-name")).to_have_text(["adele"])
    field.press("ArrowDown")
    field.press("Enter")
    expect(names).to_have_text(["ada.lovelace", "adele"])


def test_nobody_found_a_failure_and_too_few_letters_are_three_different_words(page: Page):
    _built(page)
    field, said = page.locator(FIELD), page.locator(".person-said")
    expect(said).to_have_role("status")
    field.press_sequentially("a", delay=20)
    expect(said).to_have_text("Type two letters.")
    field.press_sequentially("x", delay=20)
    expect(said).to_have_text("Nobody found.")
    page.evaluate("() => { const e = new Error('x'); e.status = 500; window.answer = () => e; }")
    field.press_sequentially("y", delay=20)
    again = said.get_by_role("button", name="Try again")
    expect(again).to_be_visible()
    page.evaluate("() => { window.answer = () => [{ id: 'q', username: 'quinn' }]; }")
    again.click()
    expect(page.locator(ROW)).to_have_count(1)
    expect(field).to_be_focused()
    expect(said).to_have_text("")


def test_several_people_are_chosen_with_their_photo_on_each_chip(page: Page):
    _built(page, start=SEVERAL)
    field = page.locator(FIELD)
    field.press_sequentially("ad", delay=20)
    rows = page.locator("#who-found .person-row")
    expect(rows).to_have_count(3)
    rows.nth(0).click()
    expect(rows.nth(0)).to_have_attribute("aria-selected", "true")
    expect(rows.nth(0).locator(".person-row-mark")).to_be_visible()
    expect(rows.nth(1).locator(".person-row-mark")).to_be_hidden()
    expect(field).to_be_focused()
    field.press("ArrowDown")
    field.press("Enter")
    chips = page.locator(".person-picked")
    expect(chips).to_have_count(2)
    expect(chips.nth(0).locator("img.person-photo")).to_have_count(1)
    assert [c.strip() for c in chips.all_inner_texts()] == ["ada.lovelace", "adam"]
    for n, chosen in enumerate(("true", "true", "false")):
        expect(rows.nth(n)).to_have_attribute("aria-selected", chosen)
    # The next name typed takes the place of this one.
    assert field.evaluate("(node) => [node.selectionStart, node.selectionEnd]") == [0, 2]
    expect(page.get_by_role("option", name="adam Adam West", exact=True)).to_have_count(1)   # the photo is not read out
    rows.nth(2).click()
    assert page.evaluate("() => changes") == [1, 2, "full"], "there is no place for a third"
    chips.nth(0).get_by_role("button", name="Remove ada.lovelace").focus()
    page.keyboard.press("Enter")
    expect(chips).to_have_count(1)
    expect(chips.nth(0).get_by_role("button")).to_be_focused()
    expect(rows.nth(0)).to_have_attribute("aria-selected", "false")
    page.keyboard.press("Enter")
    expect(chips).to_have_count(0)
    expect(field).to_be_focused()
    assert page.evaluate("() => choice.people()") == []


def test_a_chip_taken_away_hands_the_keys_to_the_one_after_it(page: Page):
    _built(page, start=SEVERAL.replace("room: 2", "room: 9"))
    page.locator(FIELD).press_sequentially("ad", delay=20)
    rows = page.locator("#who-found .person-row")
    expect(rows).to_have_count(3)
    for n in range(3):
        rows.nth(n).click()
    page.get_by_role("button", name="Remove adam").focus()
    page.keyboard.press("Enter")
    expect(page.get_by_role("button", name="Remove adele")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.get_by_role("button", name="Remove ada.lovelace")).to_be_focused()


def test_what_somebody_wrote_is_never_markup(page: Page):
    _built(page)
    page.evaluate("""() => { window.answer = () => [{ id: 'x', username: '<b id="hit">x</b>',
        full_name: '<img id="hit2" src="x" onerror="picked.push(1)">' }]; }""")
    page.locator(FIELD).press_sequentially("xx", delay=20)
    expect(page.locator(ROW)).to_have_count(1)
    expect(page.locator("#hit, #hit2")).to_have_count(0)
    expect(page.locator(".person-row-name")).to_have_text('<b id="hit">x</b>')
    assert page.evaluate("() => picked") == []


# The letters of a line as the eye meets them, from the left.
SEEN = """(line) => {
    const letters = [];
    const walk = document.createTreeWalker(line, NodeFilter.SHOW_TEXT);
    for (let node = walk.nextNode(); node; node = walk.nextNode()) {
        for (let i = 0; i < node.data.length; i += 1) {
            const range = document.createRange();
            range.setStart(node, i);
            range.setEnd(node, i + 1);
            letters.push([node.data[i], range.getBoundingClientRect().left]);
        }
    }
    return letters.sort((a, b) => a[1] - b[1]).map((one) => one[0]).join('');
}"""


def test_a_name_written_from_right_to_left_leaves_the_address_beside_it_as_it_is(page: Page):
    """Mutation: the name and the address in one run of text, where the first figures of the address go to the left of
    the name: caught."""
    _built(page)
    name = "\u05d7\u05e0\u05d4 \u05dc\u05d5\u05d9"
    page.evaluate("""(name) => { const list = document.getElementById('found'); list.hidden = false;
        list.append(People.row({ id: 'h', username: 'hana', full_name: name }, { say: '12hana@example.com' })); }""", name)
    line = page.locator(f"{ROW} .person-row-sub")
    expect(line).to_have_text(f"{name} \u00b7 12hana@example.com")
    assert line.evaluate(SEEN) == f"{name[::-1]} \u00b7 12hana@example.com"


def test_somebody_who_cannot_be_chosen_stays_in_the_list_with_the_reason(page: Page):
    """Mutation: the press, or Enter, chooses them all the same: each caught."""
    _built(page, start="""() => { People.search(document.getElementById('who'), document.getElementById('found'),
        { ask, pick: (p) => picked.push(p.username), say: () => 'Contact',
          whyNot: (p) => (p.id === 'p2' ? 'adam has no key yet.' : '') }); }""")
    page.fill(FIELD, "ada")
    row = page.locator(ROW, has_text="adam")
    expect(row).to_have_attribute("aria-disabled", "true")
    expect(row.locator(".person-row-sub")).to_have_text("Adam West \u00b7 adam has no key yet.")
    row.click(force=True)
    page.press(FIELD, "ArrowDown")
    page.press(FIELD, "ArrowDown")
    expect(page.locator(FIELD)).to_have_attribute("aria-activedescendant", "found-1")     # it is read out
    page.press(FIELD, "Enter")
    assert page.evaluate("picked") == []
    page.press(FIELD, "ArrowUp")
    page.press(FIELD, "Enter")
    assert page.evaluate("picked") == ["ada.lovelace"]


def test_fifty_people_are_one_question_and_the_list_scrolls_with_the_keys(page: Page):
    _built(page)
    page.evaluate("""() => { window.answer = () => Array.from({ length: 60 }, (_, n) =>
        ({ id: 'n' + n, username: 'nina' + n, full_name: 'Nina ' + n, photo: 'v' + n })); }""")
    field = page.locator(FIELD)
    field.press_sequentially("ni", delay=20)
    expect(page.locator(ROW)).to_have_count(50)
    assert page.evaluate("() => asked") == ["ni"]
    field.press("ArrowUp")
    last = page.locator(ROW).last
    expect(last).to_have_class("person-row is-active")
    outer, inner = page.locator(LIST).bounding_box(), last.bounding_box()
    assert inner["y"] >= outer["y"] and inner["y"] + inner["height"] <= outer["y"] + outer["height"] + 1


def test_a_list_with_boxes_moves_by_the_same_keys(page: Page):
    """A list to tick in (a vault's access, a department's people): Down goes into it, Enter ticks, Escape goes back."""
    _built(page, start="""() => {
        const list = document.getElementById('found');
        list.append(...answer('ad').map((p) => People.row(p, { box: 'checkbox', say: 'x@example.com' })));
        People.ticks(document.getElementById('who'), list);
    }""")
    boxes = page.locator(f"{ROW} > input")
    boxes.nth(0).evaluate("(box) => { box.disabled = true; }")
    page.locator(FIELD).press("ArrowDown")
    expect(boxes.nth(1)).to_be_focused()                     # one that cannot be ticked is passed by
    page.keyboard.press("Alt+Enter")                         # the person's card, which the page opens
    expect(boxes.nth(1)).not_to_be_checked()
    boxes.nth(0).evaluate("(box) => { box.disabled = false; }")
    page.keyboard.press("ArrowUp")
    expect(boxes.nth(0)).to_be_focused()
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    expect(boxes.nth(1)).to_be_checked()
    expect(boxes.nth(1)).to_be_focused()
    page.keyboard.press("Escape")
    expect(page.locator(FIELD)).to_be_focused()
    page.locator(ROW).nth(2).locator(".person-row-sub").click()
    expect(boxes.nth(2)).to_be_checked()
    assert page.evaluate("() => left") == []


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("skin", ["v2", ""], ids=["console", "classic"])
def test_a_phone_has_rows_a_finger_meets_and_nothing_runs_out_of_the_page(page: Page, skin, theme):
    _built(page, skin, theme, 390, SEVERAL)
    page.evaluate("""() => { window.answer = () => [
        { id: 'l1', username: 'a'.repeat(60), full_name: 'Maximiliane '.repeat(8), photo: 'v' },
        { id: 'l2', username: 'bo' }]; }""")
    page.locator(FIELD).press_sequentially("aa", delay=20)
    rows = page.locator("#who-found .person-row")
    expect(rows).to_have_count(2)
    rows.nth(0).click()
    for part in (rows.nth(0), rows.nth(1), page.locator(".person-picked")):
        box = part.bounding_box()
        assert box["height"] >= 44 and box["x"] >= 0 and box["x"] + box["width"] <= 390, box
    assert page.evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    faded, plain = page.evaluate("""() => {
        const rgb = (node, what) => getComputedStyle(node)[what].match(/[\\d.]+/g).slice(0, 3).map(Number);
        const light = (c) => { const [r, g, b] = c.map((v) => { const s = v / 255;
            return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; });
            return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
        const apart = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
        const back = light(rgb(document.getElementById('who-found'), 'backgroundColor'));
        return ['.person-row-sub', '.person-row-name'].map((s) =>
            apart(light(rgb(document.querySelector('#who-found ' + s), 'color')), back));
    }""")
    assert faded >= 4.5 and plain >= 4.5, (skin, theme, faded, plain)


def test_neither_a_late_failure_nor_an_answer_after_escape_changes_the_page(page: Page):
    """Mutations: a failure is said whatever was asked since, and Escape does not make the answer on its way late: both
    caught."""
    _built(page)
    field, said = page.locator(FIELD), page.locator(".person-said")
    page.evaluate("""() => { window.hold = 700; const good = window.answer;
        window.answer = (text) => (text === 'ad' ? Object.assign(new Error('x'), { status: 500 }) : good(text)); }""")
    field.press_sequentially("ad", delay=20)
    page.wait_for_function("() => asked.length === 1")
    page.evaluate("() => { window.hold = 0; }")
    field.press("e")
    expect(page.locator(ROW)).to_have_count(1)
    page.wait_for_timeout(800)
    assert _names(page) == ["adele"]
    expect(said).to_have_text("")
    page.evaluate("() => { window.hold = 400; }")
    field.press("l")
    page.wait_for_function("() => asked.length === 3")
    field.press("Escape")
    page.wait_for_timeout(500)
    expect(page.locator(LIST)).to_be_hidden()
    expect(page.locator(ROW)).to_have_count(0)


def test_a_refusal_is_said_in_its_own_words_and_not_tried_again(page: Page):
    _built(page)
    field, said = page.locator(FIELD), page.locator(".person-said")
    page.evaluate("""() => { window.answer = (text) => Object.assign(new Error('Ask your administrator.'),
        { status: text === 'ad' ? 403 : 429 }); }""")
    field.press_sequentially("ad", delay=20)
    expect(said).to_have_text("Ask your administrator.")
    field.press("a")
    expect(said).to_have_text("Too many searches for people just now: try again in a minute.")
    expect(said.get_by_role("button")).to_have_count(0)


def test_enter_with_nobody_on_gives_the_text_to_the_page_that_takes_it(page: Page):
    """The names beside the activity log: a text that is nobody's name filters too."""
    _built(page, start=ONE.replace("{ ask,", "{ ask, enter: (text) => picked.push('text ' + text),"))
    field = page.locator(FIELD)
    field.press_sequentially("ad", delay=20)
    expect(page.locator(ROW)).to_have_count(3)
    field.press("Enter")
    assert page.evaluate("() => picked") == ["text ad"]


def test_where_one_person_is_chosen_the_next_takes_their_place_and_nobody_is_offered_twice(page: Page):
    _built(page, start=SEVERAL.replace("{ ask,", "{ ask, closes: true,").replace("room: 2", "room: 1"))
    field, chips = page.locator(FIELD), page.locator(".person-picked .person-name")
    rows = page.locator("#who-found .person-row")
    field.press_sequentially("ad", delay=20)
    expect(rows).to_have_count(3)
    rows.nth(0).click()
    expect(chips).to_have_text(["ada.lovelace"])
    expect(rows).to_have_count(0)
    field.press_sequentially("ad", delay=20)
    expect(rows.locator(".person-row-name")).to_have_text(["adam", "adele"])
    rows.nth(0).click()
    expect(chips).to_have_text(["adam"])
    assert page.evaluate("() => changes") == [1, 1]
    field.press_sequentially("adam", delay=20)
    expect(page.locator(".person-said")).to_have_text("Everybody found is chosen already.")


def test_nothing_is_asked_with_nothing_typed_and_an_answer_to_the_text_before_is_never_drawn(page: Page):
    """Mutations: an empty field asks for everybody, and an answer that comes between typing and asking is drawn: both
    caught."""
    _built(page)
    field = page.locator(FIELD)
    drawn = page.evaluate("""async () => {
        const list = document.getElementById('found'), field = document.getElementById('who'), drawn = [];
        const type = (text) => { field.value = text; field.dispatchEvent(new Event('input', { bubbles: true })); };
        const until = async (that) => { while (!that()) await new Promise((r) => setTimeout(r, 5)); };
        new MutationObserver(() => drawn.push(list.children.length)).observe(list, { childList: true });
        window.hold = 100;
        type('ad');
        await until(() => asked.length === 1);
        type('ade');                                         // asked for in a quarter of a second
        await until(() => asked.length === 2);
        await until(() => list.children.length);
        return drawn;
    }""")
    assert drawn == [1]
    field.fill("")
    page.wait_for_timeout(400)
    assert page.evaluate("() => asked") == ["ad", "ade"]


def test_the_enter_of_an_input_method_chooses_nobody(page: Page):
    """Enter there takes the word being written (Japanese, say), and is no answer to the list."""
    _built(page)
    field = page.locator(FIELD)
    field.press_sequentially("ad", delay=20)
    expect(page.locator(ROW)).to_have_count(3)
    field.press("ArrowDown")
    field.evaluate("""(node) => node.dispatchEvent(new KeyboardEvent('keydown',
        { key: 'Enter', isComposing: true, bubbles: true, cancelable: true }))""")
    assert page.evaluate("() => picked") == []
    field.press("Enter")
    assert page.evaluate("() => picked") == ["ada.lovelace"]
