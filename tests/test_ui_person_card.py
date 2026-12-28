"""UI: the card with a person's details (static/js/person-card.js), in a page of its own (no vault needed).

The shipped people.js and person-card.js are loaded into an empty page with the shipped styles; the server's answers are
made up and every question to it is counted.

  * it opens after a rest of the pointer, with a press or a tap, and from the keyboard; not for a pointer passing by,
    and not for a name that was gone by then;
  * it closes with Escape, a press elsewhere, with the page or the list its name is on, or (opened by the pointer) when
    the pointer leaves; one is open at a time;
  * it never holds the keyboard: Tab leaves it at either end, Escape gives the focus back to the name, and it leaves
    the focus where somebody has gone on to before the answer came;
  * a name inside a button or a row keeps that control's own press; in a list to pick from the card stands beside the
    list, or only the keyboard opens it;
  * a press on a name closes an open menu, as any other press does;
  * the server is asked once per person, when a card opens, and never for a list of names; after it said that too much
    was asked, nothing is asked for some seconds, and after a change of the person it is asked again;
  * a field the server left out is not mentioned, a refusal says one thing whatever its reason, and what the server
    said is shown as text;
  * nobody's card opens in a temporary credential's session, and a sign-out forgets every answer.

What a card may show is the server's rule (tests/test_person_card.py); where names open it in the real pages is
tests/test_ui_person_card_places.py.
"""
import re
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui

STATIC = Path(__file__).resolve().parent.parent / "static"
CARD = ".person-card"
NAME = "#ada"
NOT_LOADED = "The details could not be loaded. Try again in a minute."
LATER = "(ms) => { const now = Date.now; Date.now = () => now() + ms; }"

SETUP = r"""() => {
    window.asked = [];
    window.answers = {
        a1: { id: 'a1', username: 'ada.l', full_name: 'Ada Lovelace', email: 'ada@example.com',
              phone: '+30 210 1234567', can: ['message', 'call'] },
        b2: { id: 'b2', username: 'bob' },
    };
    window.wait = 0;
    window.apiRequest = async (path) => {
        asked.push(path);
        if (window.wait) await new Promise((done) => setTimeout(done, window.wait));
        const id = decodeURIComponent(path.split('/')[2]);
        const answer = window.answers[id];
        if (answer && answer.status) throw Object.assign(new Error('Refused'), answer);
        if (!answer) throw Object.assign(new Error('Not found'), { status: 404 });
        return answer;
    };
    window.toasts = [];
    window.showToast = (text) => { toasts.push(text); };
    window.started = [];
    window.Chat = { callsOffered: () => window.calls !== false, presenceOf: (id) => (window.online || {})[id] || null,
                    messagePerson: async (id, name) => { started.push(['message', id, name]); },
                    callPerson: async (id, name) => { started.push(['call', id, name]); } };
    window.pressed = [];
}"""

PEOPLE = r"""() => {
    const row = (id, node) => {
        const li = document.createElement('li');
        li.id = 'row-' + id;
        li.style.cssText = 'padding:14px;float:left;margin:0 0 330px';     // no card covers another name
        li.addEventListener('click', () => pressed.push('row-' + id));
        li.appendChild(node);
        list.appendChild(li);
        return node;
    };
    const list = document.createElement('ul');
    document.body.appendChild(list);
    const named = (id, person, options) => { const n = People.chip(person, options); n.id = id; return row(id, n); };
    named('ada', { id: 'a1', username: 'ada.l' }, { small: true });
    named('bob', { id: 'b2', username: 'bob' }, { small: true });
    named('stranger', { id: 'c3', username: 'carol' }, { small: true });
    named('gone', { id: 'd4', username: 'dan', deleted: true }, { small: true });
    named('typed', { username: 'typed-name' }, { small: true });
    named('asked-only', { id: 'a1', username: 'ada.l' }, { small: true, card: false });
    const button = document.createElement('button');
    button.id = 'pick';
    button.textContent = 'Choose ';
    const name = People.card(document.createElement('span'), { id: 'a1', username: 'ada.l' });
    name.textContent = 'ada.l';
    button.appendChild(name);
    button.addEventListener('click', () => pressed.push('pick'));
    row('pick', button);
    const after = document.createElement('button');
    after.id = 'after';
    after.textContent = 'After';
    document.body.appendChild(after);
}"""


def _built(page: Page):
    page.set_content('<!doctype html><html data-ui="v2" data-theme="light"><head><title>people</title>'
                     '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
                     '<body style="margin:0;padding:40px"></body></html>')
    for css in ("theme.css", "components.css", "utilities.css", "redesign.css", "ui-v2.css", "people.css"):
        page.add_style_tag(path=str(STATIC / "css" / css))
    page.evaluate(SETUP)
    page.add_script_tag(path=str(STATIC / "js" / "people.js"))
    page.add_script_tag(path=str(STATIC / "js" / "person-card.js"))
    page.evaluate(PEOPLE)
    expect(page.locator(NAME)).to_have_attribute("role", "button")       # the names are ready
    page.mouse.move(700, 500)
    return page


@pytest.fixture
def people(page: Page):
    page.set_viewport_size({"width": 900, "height": 700})
    return _built(page)


def _asked(page):
    return page.evaluate("() => asked")


def _middle(page, selector):
    box = page.locator(selector).bounding_box()
    return box["x"] + box["width"] / 2, box["y"] + box["height"] / 2


def _rest_on(page, selector):
    page.mouse.move(*_middle(page, selector))


def _active(page):
    return page.evaluate("() => document.activeElement && (document.activeElement.id || "
                         "document.activeElement.dataset.action || document.activeElement.className)")


def test_a_rest_of_the_pointer_opens_it_and_leaving_closes_it(people):
    page = people
    _rest_on(page, NAME)
    page.wait_for_timeout(120)
    expect(page.locator(CARD)).to_have_count(0)                          # not at once
    assert _asked(page) == []
    card = page.locator(CARD)
    expect(card).to_be_visible(timeout=2000)
    expect(card.locator(".person-card-name")).to_have_text("Ada Lovelace")
    expect(card.locator(".person-card-username")).to_have_text("ada.l")
    expect(card.locator('[data-field="email"] .person-card-value')).to_have_text("ada@example.com")
    expect(card.locator('[data-field="phone"] .person-card-value')).to_have_text("+30 210 1234567")
    assert _asked(page) == ["/people/a1/card"]
    assert page.evaluate("() => document.activeElement === document.body"), "the pointer moves no focus"
    # The pointer may cross to the card and stay on it.
    page.mouse.move(*_middle(page, f"{CARD} .person-card-name"), steps=6)
    page.wait_for_timeout(600)
    expect(card).to_be_visible()
    page.mouse.move(850, 650, steps=6)
    expect(card).to_have_count(0, timeout=2000)


def test_a_pointer_passing_over_names_opens_nothing_and_asks_nothing(people):
    page = people
    x, _ = _middle(page, NAME)
    for _ in range(3):
        page.mouse.move(x, 30)
        page.mouse.move(x, 500, steps=20)
    page.mouse.move(850, 650)
    page.wait_for_timeout(700)
    expect(page.locator(CARD)).to_have_count(0)
    assert _asked(page) == []


def test_a_name_that_comes_under_a_pointer_lying_still_opens_with_its_next_move(people):
    page = people
    page.mouse.move(700, 600)
    page.evaluate("""() => { const n = People.chip({ id: 'a1', username: 'ada.l' });
        n.style.cssText = 'position:fixed;left:660px;top:585px'; document.body.appendChild(n); }""")
    page.wait_for_timeout(800)
    expect(page.locator(CARD)).to_have_count(0)
    page.mouse.move(702, 600)
    expect(page.locator(CARD)).to_be_visible(timeout=2000)


# What the page does with the list a name stands in, while a card for it is due or asked for.
GONE = {
    "drawn anew": """() => { const n = People.chip({ id: 'a1', username: 'ada.l' }, { small: true }); n.id = 'ada';
        document.getElementById('row-ada').replaceChildren(n); }""",
    "another person there": """() => { const n = People.chip({ id: 'b2', username: 'bob' }, { small: true });
        n.id = 'ada'; document.getElementById('row-ada').replaceChildren(n); }""",
    "the list gone": "() => { document.querySelector('ul').remove(); }",
    "the list hidden": "() => { document.querySelector('ul').style.display = 'none'; }",
}


@pytest.mark.parametrize("what", list(GONE))
@pytest.mark.parametrize("asked", [False, True], ids=["as the pointer rests", "as the answer is awaited"])
def test_the_pointer_opens_no_card_for_a_name_that_is_gone(people, asked, what):
    """A group chat draws its messages anew with every one that comes. A card for the old name would stand in the
    window's corner, over the page's own controls."""
    page = people
    if asked:
        page.evaluate("() => { window.wait = 200; }")
    x, y = _middle(page, NAME)
    page.mouse.move(x, y)
    if asked:
        page.wait_for_function("() => asked.length === 1")
    else:
        page.wait_for_timeout(120)
    page.evaluate(GONE[what])
    page.evaluate("""() => { window.cards = 0; new MutationObserver((all) => all.forEach((m) => m.addedNodes.forEach(
        (n) => { if (n.classList && n.classList.contains('person-card')) window.cards += 1; })))
        .observe(document.body, { childList: true }); }""")
    page.wait_for_timeout(900)
    assert page.evaluate("() => window.cards") == 0
    if not asked:
        assert _asked(page) == []
    # The name that stands there now has a card with the pointer's next move.
    if what in ("drawn anew", "another person there"):
        page.mouse.move(x + 1, y)
        expect(page.locator(f"{CARD} .person-card-name")).to_have_text(
            "Ada Lovelace" if what == "drawn anew" else "bob", timeout=2000)


def test_a_press_drops_a_card_the_pointer_asked_for(people):
    """A row pressed before the answer came opens what it opens, and no card over it."""
    page = people
    page.evaluate("() => { window.wait = 200; }")
    _rest_on(page, "#pick span")
    page.wait_for_function("() => asked.length === 1")
    page.mouse.down()
    page.mouse.up()
    assert page.evaluate("() => pressed") == ["pick", "row-pick"]
    page.wait_for_timeout(900)
    expect(page.locator(CARD)).to_have_count(0)
    # On the name itself the press is what opens it.
    page.mouse.move(850, 650)
    page.evaluate("() => PersonCard.forget()")
    _rest_on(page, NAME)
    page.wait_for_function("() => asked.length === 2")
    page.mouse.down()
    page.mouse.up()
    expect(page.locator(CARD)).to_have_class(re.compile("is-pinned"))
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace")
    assert len(_asked(page)) == 2


@pytest.mark.parametrize("wait", [200, 600], ids=["an answer soon", "a slow one, after Loading"])
def test_whoever_went_on_before_the_answer_came_keeps_the_focus(people, wait):
    page = people
    page.evaluate("""(wait) => { const i = document.createElement('input'); i.id = 'field';
        i.style.cssText = 'position:fixed;left:600px;top:20px'; document.body.appendChild(i); window.wait = wait; }""",
                  wait)
    name = page.locator(f"{CARD} .person-card-name")
    # From the keyboard: Enter on a name, then Tab to the next one.
    page.focus(NAME)
    page.keyboard.press("Enter")
    page.keyboard.press("Tab")
    assert _active(page) == "bob"
    expect(name).to_have_text("Ada Lovelace", timeout=3000)
    assert _active(page) == "bob"
    page.evaluate("() => PersonCard.reset()")
    # A name pressed, and then a field, with something typed there: the card that was pressed for still comes.
    page.click(NAME)
    page.evaluate("""() => { const i = document.getElementById('field');
        i.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true })); i.focus(); }""")
    page.keyboard.type("abcdefgh", delay=100)
    expect(name).to_have_text("Ada Lovelace", timeout=3000)
    assert (_active(page), page.input_value("#field")) == ("field", "abcdefgh")


def test_an_answer_is_kept_and_a_long_list_of_names_asks_nothing(people):
    page = people
    page.evaluate("""() => {
        const list = document.createElement('div');
        list.style.cssText = 'height:200px;overflow:auto';
        for (let i = 0; i < 500; i += 1) list.appendChild(People.chip({ id: 'p' + i, username: 'person' + i }));
        document.body.appendChild(list);
    }""")
    page.wait_for_timeout(700)
    assert page.locator("[data-card-ready]").count() >= 500
    assert _asked(page) == [], "a list drawn under a pointer lying still is not pointed at"
    expect(page.locator(CARD)).to_have_count(0)
    for _ in range(3):
        page.click(NAME)
        expect(page.locator(CARD)).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator(CARD)).to_have_count(0)
    # Another name of the same person is the same answer.
    _rest_on(page, "#pick span")
    expect(page.locator(CARD)).to_be_visible(timeout=2000)
    assert _asked(page) == ["/people/a1/card"]


def test_a_press_opens_it_and_is_not_the_rows(people):
    page = people
    page.click(NAME)
    card = page.locator(CARD)
    expect(card).to_be_visible()
    expect(card).to_have_class(re.compile("is-pinned"))
    expect(page.locator(NAME)).to_have_attribute("aria-expanded", "true")
    assert page.evaluate("() => pressed") == [], "the row under the name was pressed too"
    # The pointer moving away leaves it: it was asked for.
    page.mouse.move(850, 650)
    page.wait_for_timeout(700)
    expect(card).to_be_visible()
    # A press on another name closes this one and opens that: one at a time.
    page.click("#bob")
    expect(card).to_have_count(1)
    expect(card.locator(".person-card-name")).to_have_text("bob")
    expect(page.locator(NAME)).to_have_attribute("aria-expanded", "false")
    # A second press on the same name closes it, and a press elsewhere.
    page.click("#bob")
    expect(card).to_have_count(0)
    page.click("#bob")
    expect(card).to_be_visible()
    page.mouse.click(850, 650)
    expect(card).to_have_count(0)


def test_the_keyboard_opens_it_never_stays_in_it_and_comes_back(people):
    page = people
    page.focus(NAME)
    page.wait_for_timeout(500)
    expect(page.locator(CARD)).to_have_count(0)                          # the focus alone opens nothing
    page.keyboard.press("Enter")
    card = page.locator(CARD)
    expect(card).to_be_visible()
    expect(card).to_be_focused()
    page.keyboard.press("Enter")                                         # pressed twice: nothing on it was pressed
    expect(card).to_be_visible()
    assert page.evaluate("() => [toasts, started]") == [[], []]
    page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    expect(page.locator(NAME)).to_be_focused()
    # Every control is reached, and Tab past the last one goes on to what follows the name.
    page.keyboard.press("Space")
    expect(card).to_be_visible()
    expect(card).to_be_focused()
    page.keyboard.press("Tab")
    seen = []
    for _ in range(12):
        seen.append(page.evaluate(
            "() => document.activeElement.getAttribute('aria-label') || document.activeElement.textContent"))
        page.keyboard.press("Tab")
        if not card.count():
            break
    assert seen == ["Copy email address", "Copy phone number", "Message", "Call", "Close"]
    assert _active(page) == "bob", "Tab goes on from the name"
    # Shift+Tab before the first one goes back to the name itself.
    page.focus(NAME)
    page.keyboard.press("Enter")
    expect(card).to_be_focused()
    page.keyboard.press("Shift+Tab")
    expect(card).to_have_count(0)
    expect(page.locator(NAME)).to_be_focused()


def test_escape_keeps_a_card_closed_until_the_pointer_has_left_the_name(people):
    page = people
    _rest_on(page, NAME)
    expect(page.locator(CARD)).to_be_visible(timeout=2000)
    page.keyboard.press("Escape")
    expect(page.locator(CARD)).to_have_count(0)
    x, y = _middle(page, NAME)
    page.mouse.move(x + 2, y)
    page.wait_for_timeout(700)
    expect(page.locator(CARD)).to_have_count(0)
    # From the letters to the photo is still the same name.
    page.mouse.move(*_middle(page, f"{NAME} > :first-child"))
    page.wait_for_timeout(700)
    expect(page.locator(CARD)).to_have_count(0)
    page.mouse.move(850, 650)
    _rest_on(page, NAME)
    expect(page.locator(CARD)).to_be_visible(timeout=2000)


def test_a_card_that_was_pressed_open_gives_way_to_no_rest_of_the_pointer(people):
    page = people
    page.click(NAME)
    expect(page.locator(CARD)).to_be_visible()
    _rest_on(page, "#bob")
    page.wait_for_timeout(900)
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace")
    assert _asked(page) == ["/people/a1/card"]


def test_nothing_opens_while_something_is_dragged(people):
    page = people
    page.mouse.move(850, 650)
    page.mouse.down()
    x, y = _middle(page, NAME)
    page.mouse.move(x, y, steps=8)
    page.wait_for_timeout(900)
    expect(page.locator(CARD)).to_have_count(0)
    page.mouse.up()
    assert _asked(page) == []


def test_a_pointer_that_left_the_window_opens_nothing_when_the_answer_comes(people):
    page = people
    page.evaluate("() => { window.wait = 900; }")
    _rest_on(page, NAME)
    page.wait_for_function("() => asked.length === 1")
    page.evaluate("() => document.documentElement.dispatchEvent(new PointerEvent('pointerleave', "
                  "{ pointerType: 'mouse' }))")
    page.wait_for_timeout(1300)
    expect(page.locator(CARD)).to_have_count(0)


def test_the_page_or_the_list_under_it_goes_and_the_card_goes_with_it(people):
    page = people
    page.evaluate("""() => {
        const section = document.createElement('div');
        section.className = 'content-section active';
        section.id = 'section';
        section.style.cssText = 'position:fixed;left:40px;top:420px';
        section.innerHTML = '<div id="part"></div>';
        document.body.appendChild(section);
        const n = People.chip({ id: 'a1', username: 'ada.l' }); n.id = 'there';
        section.firstChild.appendChild(n);
        const words = People.name('ada.l', 'a1'); words.id = 'said';
        section.firstChild.append(' by ', words);
    }""")
    card = page.locator(CARD)
    for name in ("#there", "#said"):
        for hidden in ("#section", "#part"):
            page.click(name)
            expect(card).to_be_visible()
            page.evaluate("(hidden) => { document.querySelector(hidden).style.display = 'none'; }", hidden)
            expect(card).to_have_count(0, timeout=2000)
            page.evaluate("(hidden) => { document.querySelector(hidden).style.display = ''; }", hidden)
    # Drawn anew, the list leaves the card open; it still goes with its page.
    page.click("#there")
    page.evaluate("() => { document.getElementById('there').remove(); }")
    page.wait_for_timeout(200)
    expect(card).to_be_visible()
    page.evaluate("() => { document.getElementById('section').style.display = 'none'; }")
    expect(card).to_have_count(0, timeout=2000)
    # The browser's own Back.
    page.evaluate("() => history.pushState({}, '')")
    page.click(NAME)
    expect(card).to_be_visible()
    page.evaluate("() => history.back()")
    expect(card).to_have_count(0, timeout=2000)


def test_a_press_on_a_name_closes_an_open_menu_and_is_still_not_the_rows(people):
    """The page closes its menus when the document hears a press outside them (static/js/app.js, activity.js)."""
    page = people
    page.evaluate("""() => {
        window.menus = [];
        const menu = document.createElement('div');
        menu.id = 'menu';
        menu.appendChild(Object.assign(People.chip({ id: 'b2', username: 'bob' }), { id: 'in-menu' }));
        menu.style.cssText = 'position:fixed;left:40px;top:560px';
        document.body.appendChild(menu);
        document.addEventListener('click', (e) => { if (!menu.contains(e.target)) menus.push(e.target.id); });
    }""")
    page.click(NAME)
    expect(page.locator(CARD)).to_be_visible()
    assert page.evaluate("() => [menus, pressed]") == [["ada"], []]
    page.keyboard.press("Escape")
    page.focus(NAME)
    page.keyboard.press("Enter")
    expect(page.locator(CARD)).to_be_visible()
    assert page.evaluate("() => [menus, pressed]") == [["ada", "ada"], []]
    page.keyboard.press("Escape")
    # A name in the menu itself leaves it open.
    page.click("#in-menu")
    expect(page.locator(CARD)).to_be_visible()
    assert page.evaluate("() => menus") == ["ada", "ada"]


PICKER = """([left, width]) => {
    const list = document.createElement('div');
    list.id = 'picker';
    list.style.cssText = `position:fixed;left:${left}px;top:300px;width:${width}px;background:#fff`;
    for (const [id, username] of [['a1', 'ada.l'], ['b2', 'bob'], ['c3', 'carol'], ['d4', 'dan'], ['e5', 'eve']]) {
        const row = document.createElement('label');
        row.className = 'person-row';
        row.style.cssText = 'display:flex;height:32px';
        const tick = document.createElement('input');
        tick.type = 'checkbox';
        tick.id = 'tick-' + username.slice(0, 3);
        const name = People.card(document.createElement('span'), { id, username });
        name.id = 'pick-' + username.slice(0, 3);
        name.textContent = username;
        row.append(tick, name);
        list.appendChild(row);
    }
    document.body.appendChild(list);
}"""


@pytest.mark.parametrize("left,side", [(40, "right"), (560, "left")])
def test_in_a_list_to_pick_from_it_stands_beside_the_list(people, left, side):
    page = people
    page.evaluate(PICKER, [left, 300])
    _rest_on(page, "#pick-ada")
    card = page.locator(CARD)
    expect(card).to_be_visible(timeout=2000)
    box, rows = card.bounding_box(), page.locator("#picker").bounding_box()
    if side == "right":
        assert box["x"] >= rows["x"] + rows["width"]
    else:
        assert box["x"] + box["width"] <= rows["x"]
    assert box["x"] >= 0 and box["x"] + box["width"] <= 900
    # Along the row to the card: it stays open, and can be used.
    y = _middle(page, "#pick-ada")[1]
    edge = rows["x"] + (rows["width"] - 3 if side == "right" else 3)
    page.mouse.move(edge, y, steps=4)
    page.wait_for_timeout(500)
    expect(card).to_be_visible()
    page.mouse.move(box["x"] + 60, y + 6, steps=4)
    page.wait_for_timeout(500)
    expect(card).to_be_visible()
    # Down the list instead: the next name is there to be pressed, and its press is the row's.
    _rest_on(page, "#pick-ada")
    page.click("#pick-car")
    assert page.is_checked("#tick-car")
    page.mouse.move(850, 690)
    expect(card).to_have_count(0, timeout=2000)


def test_a_list_to_pick_from_with_no_room_beside_it_opens_a_card_from_the_keyboard_alone(people):
    page = people
    page.evaluate(PICKER, [250, 400])
    _rest_on(page, "#pick-ada")
    page.wait_for_timeout(900)
    expect(page.locator(CARD)).to_have_count(0)
    assert _asked(page) == []
    page.click("#pick-ada")
    assert page.is_checked("#tick-ada")
    page.keyboard.press("Alt+Enter")
    card = page.locator(CARD)
    expect(card).to_be_visible()
    box = card.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= 900
    page.keyboard.press("Escape")
    expect(page.locator("#tick-ada")).to_be_focused()


def test_a_list_of_rows_keeps_its_one_stop_for_tab(people):
    """A row of Activity takes the focus itself, a note's card has its title, a chat's message its place among the
    messages: a name in one is no stop of its own, and Alt+Enter on the row opens it."""
    page = people
    page.evaluate("""() => {
        const at = document.createElement('div');
        at.style.cssText = 'position:fixed;left:40px;top:420px';
        at.innerHTML = '<table><tbody><tr class="act-row" id="event" tabindex="0"><td>Signed in</td><td></td></tr>'
            + '</tbody></table><div class="note-card"><button class="note-open-title" id="note">A note</button><p></p>'
            + '</div><div class="chat-row" id="message" tabindex="-1"><p></p></div>';
        document.body.appendChild(at);
        const put = (into, id, options) => { const n = People.chip({ id: 'a1', username: 'ada.l' }, options);
            n.id = id; into.appendChild(n); };
        put(at.querySelector('.act-row').lastChild, 'event-name', { small: true, row: true });
        put(at.querySelector('.note-card p'), 'note-name', { small: true, row: true });
        put(at.querySelector('.chat-row p'), 'message-name');
        at.querySelector('.act-row').addEventListener('click', () => pressed.push('event'));
        at.querySelector('.act-row').addEventListener('keydown', (e) => {
            if (e.key === 'Enter') pressed.push('key'); });
        at.querySelector('.note-card').addEventListener('click', () => pressed.push('note'));
    }""")
    expect(page.locator("#message-name")).to_have_attribute("tabindex", "-1")
    card = page.locator(CARD)
    for row, name in (("#event", "#event-name"), ("#note", "#note-name"), ("#message", "#message-name")):
        expect(page.locator(row)).to_have_attribute("aria-keyshortcuts", "Alt+Enter")
        if row != "#message":
            assert page.locator(name).get_attribute("tabindex") is None
        page.focus(row)
        page.keyboard.press("Alt+Enter")
        expect(card).to_be_visible()
        page.keyboard.press("Escape")
        expect(card).to_have_count(0)
        expect(page.locator(row)).to_be_focused()
    assert page.evaluate("() => pressed.filter((p) => p === 'key').length") == 0
    # The press is the row's; a message has none, so there it opens the card.
    page.evaluate("() => { window.pressed = []; }")
    page.click("#event-name")
    page.click("#note-name")
    assert page.evaluate("() => window.pressed") == ["event", "note"]
    expect(card).to_have_count(0)
    page.click("#message-name")
    expect(card).to_be_visible()


def test_near_the_edges_it_is_whole_and_covers_no_name(people):
    page = people
    page.evaluate("""() => { const at = (id, css) => { const n = People.chip({ id: 'a1', username: 'ada.l' });
        n.id = id; n.style.cssText = 'position:fixed;' + css; document.body.appendChild(n); };
        at('low', 'left:300px;bottom:4px'); at('corner', 'right:2px;top:300px'); }""")
    for name in ("#low", "#corner"):
        page.click(name)
        expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace")
        card, at = page.locator(CARD).bounding_box(), page.locator(name).bounding_box()
        assert card["x"] >= 0 and card["x"] + card["width"] <= 900, name
        assert card["y"] >= 0 and card["y"] + card["height"] <= 700, name
        assert card["y"] + card["height"] <= at["y"] or card["y"] >= at["y"] + at["height"], f"it covers {name}"
        page.keyboard.press("Escape")


def test_a_finger_passing_over_a_name_opens_nothing(people):
    """A finger that scrolls a list is no pointer at rest: only a tap opens a card."""
    page = people
    page.evaluate("""() => { const n = document.querySelector('#ada'); const box = n.getBoundingClientRect();
        for (const kind of ['touch', 'pen']) n.dispatchEvent(new PointerEvent('pointerover', { bubbles: true,
            pointerType: kind, clientX: box.left + 4, clientY: box.top + 4 })); }""")
    page.wait_for_timeout(700)
    expect(page.locator(CARD)).to_have_count(0)
    assert _asked(page) == []


def test_a_name_inside_a_button_keeps_the_buttons_press_and_opens_with_alt_enter(people):
    page = people
    name = page.locator("#pick span")
    assert name.get_attribute("tabindex") is None and name.get_attribute("role") is None
    page.click("#pick")
    page.focus("#pick")
    page.keyboard.press("Enter")
    assert page.evaluate("() => pressed.filter((p) => p === 'pick').length") == 2
    expect(page.locator(CARD)).to_have_count(0)
    expect(page.locator("#pick")).to_have_attribute("aria-keyshortcuts", "Alt+Enter")
    page.keyboard.press("Alt+Enter")
    expect(page.locator(CARD)).to_be_visible()
    assert page.evaluate("() => pressed.filter((p) => p === 'pick').length") == 2
    page.keyboard.press("Escape")
    expect(page.locator("#pick")).to_be_focused()


@pytest.mark.parametrize("key", ["Enter", "Space"])
def test_a_key_held_down_opens_the_card_and_presses_nothing_on_it(people, key):
    """Also not where the focus is on what the page offers with the person when the held key repeats, as in the
    search."""
    page = people
    page.evaluate("""() => { const box = document.createElement('input'); box.id = 'box';
        document.body.appendChild(box);
        box.addEventListener('keydown', (e) => { if (e.repeat || PersonCard.isOpen()) return;
            e.preventDefault(); PersonCard.open({ id: 'a1', username: 'ada.l' }, { anchor: box, back: box,
                keyboard: true, can: ['message', 'call'] }); }); }""")
    page.focus("#box")
    page.keyboard.down(key)
    card = page.locator(CARD)
    expect(card).to_be_visible()
    expect(card.locator("[data-action=message]")).to_be_focused()
    page.evaluate("""() => { window.held = 0;
        document.querySelector('.person-card').addEventListener('click', () => { window.held += 1; }, true); }""")
    for _ in range(4):
        page.keyboard.down(key)
    assert page.evaluate("() => window.held") == 0
    page.keyboard.up(key)
    page.wait_for_timeout(200)
    assert page.evaluate("() => window.held") == 0
    expect(card).to_be_visible()
    page.keyboard.press("Enter")
    assert page.evaluate("() => window.held") == 1, "a press of its own is one"


def test_a_key_held_down_does_not_put_off_a_card_whose_answer_is_slow(people):
    page = people
    page.evaluate("() => { window.wait = 2000; }")
    page.focus(NAME)
    for _ in range(9):
        page.keyboard.down("Enter")
        page.wait_for_timeout(60)
    expect(page.locator(f"{CARD} .person-card-note")).to_have_text("Loading…", timeout=1)
    page.keyboard.up("Enter")
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace", timeout=4000)
    assert _asked(page) == ["/people/a1/card"]


def test_what_the_server_leaves_out_is_not_mentioned(people):
    page = people
    page.click("#bob")
    card = page.locator(CARD)
    expect(card.locator(".person-card-name")).to_have_text("bob")
    for part in ("lines", "username", "note", "actions"):
        assert card.locator(f".person-card-{part}").count() == 0, part
    said = card.inner_text().lower()
    assert "email" not in said and "phone" not in said and "message" not in said


def test_every_card_without_an_answer_says_one_thing_and_only_an_account_is_asked_about(people):
    page = people
    card = page.locator(CARD)
    page.click("#stranger")
    expect(card.locator(".person-card-note")).to_have_text("There is nothing more to show.")
    expect(card.locator(".person-card-name")).to_have_text("carol")
    page.click("#stranger")
    page.click("#stranger")
    expect(card).to_be_visible()
    assert _asked(page) == ["/people/c3/card"], "a refusal is kept too"
    page.click("#gone")
    expect(card.locator(".person-card-note")).to_have_text("This account was deleted.")
    page.click("#typed")
    expect(card.locator(".person-card-note")).to_have_text("This entry does not say which account it was.")
    assert _asked(page) == ["/people/c3/card"]
    assert card.locator("[data-action]").count() == 0
    # A name that opens no card is left as it is.
    only = page.locator("#asked-only")
    assert only.get_attribute("tabindex") is None and only.get_attribute("data-card-name") is None


def test_an_answer_that_did_not_come_is_said_and_asked_for_again(people):
    page = people
    page.evaluate("() => { window.kept = answers.a1; answers.a1 = { status: 500 }; }")
    page.click(NAME)
    note = page.locator(f"{CARD} .person-card-note")
    expect(note).to_have_text(NOT_LOADED)
    page.click(NAME)
    page.evaluate("() => { answers.a1 = window.kept; }")
    page.click(NAME)
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace")
    assert len(_asked(page)) == 2


@pytest.mark.parametrize("status", [429, 503])
def test_after_too_much_was_asked_nothing_is_asked_for_some_seconds(people, status):
    page = people
    page.click("#bob")                                                   # an answer kept from before
    page.evaluate("(status) => { window.kept = answers.a1; answers.a1 = { status }; }", status)
    page.click(NAME)
    note = page.locator(f"{CARD} .person-card-note")
    expect(note).to_have_text(NOT_LOADED)
    page.evaluate("() => { answers.a1 = window.kept; }")
    for name in (NAME, NAME, "#stranger"):                               # closed, and open again; anybody else's too
        page.click(name)
    expect(note).to_have_text(NOT_LOADED)
    page.click("#bob")
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("bob")
    expect(note).to_have_count(0)
    assert _asked(page) == ["/people/b2/card", "/people/a1/card"]
    page.evaluate(LATER, 11_000)
    page.click(NAME)
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace")
    assert len(_asked(page)) == 3


def test_an_answer_is_kept_for_a_minute_and_no_longer(people):
    page = people
    page.click(NAME)
    page.click(NAME)
    page.evaluate("() => { answers.a1 = { id: 'a1', username: 'ada.l', full_name: 'Ada King' }; }")
    page.evaluate(LATER, 50_000)
    page.click(NAME)
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace")
    page.click(NAME)
    page.evaluate(LATER, 11_000)
    page.click(NAME)
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada King")
    assert len(_asked(page)) == 2


@pytest.mark.parametrize("whose,again", [("a1", ["a1"]), (None, ["a1", "b2"])], ids=["one person's", "everybody's"])
def test_after_a_change_the_card_is_asked_for_again(people, whose, again):
    page = people
    name = page.locator(f"{CARD} .person-card-name")
    page.click(NAME)
    page.click("#bob")
    expect(name).to_have_text("bob")
    page.evaluate("""(id) => { answers.a1 = { id: 'a1', username: 'ada.l', full_name: 'Ada King' }; asked.length = 0;
        if (id) PersonCard.forget(id); else PersonCard.forget(); }""", whose)
    page.click(NAME)
    expect(name).to_have_text("Ada King")
    page.click("#bob")
    expect(name).to_have_text("bob")
    assert _asked(page) == [f"/people/{i}/card" for i in again]


@pytest.mark.parametrize("asked_by", ["the same card", "one opened after the change"])
def test_an_answer_from_before_a_change_is_neither_shown_nor_kept(people, asked_by):
    """The server had read the person before the change was saved, and its answer comes after it."""
    page = people
    page.evaluate("""() => { const now = apiRequest; let first = true;
        window.apiRequest = async (path) => {
            if (!first) return now(path);
            first = false;
            asked.push(path);
            const before = answers.a1;
            await new Promise((done) => { window.come = done; });
            return before;
        }; }""")
    name = page.locator(f"{CARD} .person-card-name")
    page.click(NAME)
    expect(name).to_have_text("ada.l")                                   # "Loading"
    page.evaluate("""() => { answers.a1 = { id: 'a1', username: 'ada.l', full_name: 'Ada King' };
        PersonCard.forget('a1'); }""")
    if asked_by == "one opened after the change":
        page.click("#bob")
        page.click(NAME)
        expect(name).to_have_text("Ada King")
    page.evaluate("""() => { window.said = []; new MutationObserver(() => {
        const n = document.querySelector('.person-card-name'); if (n) said.push(n.textContent); })
        .observe(document.body, { childList: true, subtree: true }); window.come(); }""")
    expect(name).to_have_text("Ada King")
    page.wait_for_timeout(200)
    page.keyboard.press("Escape")
    page.click(NAME)
    expect(name).to_have_text("Ada King")
    assert "Ada Lovelace" not in page.evaluate("() => window.said")
    assert _asked(page).count("/people/a1/card") == 2


def test_a_slow_answer_opens_with_the_name_and_fills_in_without_moving_the_focus(people):
    page = people
    page.evaluate("() => { window.wait = 1200; }")
    page.focus(NAME)
    page.keyboard.press("Enter")
    card = page.locator(CARD)
    expect(card.locator(".person-card-note")).to_have_text("Loading…", timeout=1000)
    expect(card.locator(".person-card-name")).to_have_text("ada.l")
    expect(card).to_have_attribute("aria-busy", "true")
    page.keyboard.press("Tab")                                           # Close, its only control yet
    page.keyboard.press("Tab")
    expect(card).to_have_count(0)
    page.focus(NAME)
    page.keyboard.press("Enter")
    expect(card.locator(".person-card-name")).to_have_text("Ada Lovelace", timeout=3000)
    assert page.evaluate("() => document.querySelector('.person-card').contains(document.activeElement)")
    assert _asked(page) == ["/people/a1/card"], "one question while its answer is on the way"


def test_what_the_server_said_is_text(people):
    page = people
    page.evaluate("""() => { answers.a1 = { id: 'a1', username: 'ada.l',
        full_name: '<img src=x onerror="window.hit=1">', email: '<b>a@b.example</b>', phone: '<i>1</i>',
        role: '<u>x</u>' }; }""")
    page.click(NAME)
    card = page.locator(CARD)
    expect(card.locator(".person-card-name")).to_have_text('<img src=x onerror="window.hit=1">')
    assert card.locator("img, b, i, u").count() == 0
    assert page.evaluate("() => window.hit") is None


def test_message_and_call_start_with_the_person_and_close_the_card(people):
    page = people
    page.click(NAME)
    page.click(f"{CARD} [data-action=message]")
    expect(page.locator(CARD)).to_have_count(0)
    page.click(NAME)
    page.click(f"{CARD} [data-action=call]")
    assert page.evaluate("() => started") == [["message", "a1", "ada.l"], ["call", "a1", "ada.l"]]
    page.evaluate("() => { window.calls = false; }")
    page.click(NAME)
    expect(page.locator(f"{CARD} [data-action=message]")).to_have_count(1)
    expect(page.locator(f"{CARD} [data-action=call]")).to_have_count(0)
    page.click(NAME)
    page.evaluate("() => { delete window.Chat; }")                       # chats are off
    page.click(NAME)
    expect(page.locator(CARD)).to_be_visible()
    assert page.locator(f"{CARD} [data-action]").count() == 0


def test_only_online_is_said_of_presence(people):
    page = people
    page.evaluate("() => { window.online = { a1: 'online', b2: 'away' }; }")
    page.click(NAME)
    expect(page.locator(f"{CARD} .person-card-tag")).to_have_text(["Online"])
    page.click("#bob")
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("bob")
    expect(page.locator(f"{CARD} .person-card-tag")).to_have_count(0)


def test_copy_takes_the_value_and_says_so(people):
    page = people
    page.evaluate("""() => { document.execCommand = (what) => { window.copied = [what, document.activeElement.value];
        return true; }; }""")
    page.click(NAME)
    page.click(f'{CARD} [aria-label="Copy phone number"]')
    expect(page.locator(f'{CARD} [aria-label="Copy phone number"]')).to_be_focused()
    assert page.evaluate("() => [window.copied, toasts]") == [["copy", "+30 210 1234567"], ["Phone number copied"]]
    assert page.locator(f"{CARD} textarea").count() == 0


def test_a_temporary_credentials_session_opens_nobodys_card(page: Page):
    page.set_viewport_size({"width": 900, "height": 700})
    page.set_content("<!doctype html><html><head><title>people</title></head><body></body></html>")
    page.evaluate(SETUP)
    page.evaluate("() => { window.sessionAccess = { is_temp_session: true }; }")
    page.add_script_tag(path=str(STATIC / "js" / "people.js"))
    page.add_script_tag(path=str(STATIC / "js" / "person-card.js"))
    page.evaluate(PEOPLE)
    page.wait_for_timeout(200)
    assert page.locator("[tabindex], [data-card-ready]").count() == 0
    page.click(NAME)
    assert page.evaluate("() => PersonCard.open({ id: 'a1', username: 'ada.l' }, {})") is False
    page.wait_for_timeout(400)
    expect(page.locator(CARD)).to_have_count(0)
    assert _asked(page) == []


def test_a_sign_out_closes_it_and_forgets_every_answer_and_one_on_its_way(people):
    page = people
    page.click(NAME)
    expect(page.locator(CARD)).to_be_visible()
    page.evaluate("() => PersonCard.reset()")
    expect(page.locator(CARD)).to_have_count(0)
    page.evaluate("() => { window.wait = 500; }")
    page.click(NAME)                                                     # asked again
    page.evaluate("() => PersonCard.reset()")
    page.wait_for_timeout(900)
    expect(page.locator(CARD)).to_have_count(0)
    page.evaluate("() => { window.wait = 0; }")
    page.click(NAME)
    expect(page.locator(CARD)).to_be_visible()
    assert len(_asked(page)) == 3, "the answer that came after the sign-out was kept"


def test_in_a_dialog_it_is_part_of_the_dialog(people):
    page = people
    page.evaluate("""() => {
        const modal = document.createElement('div');
        modal.className = 'modal active';
        modal.id = 'members';
        const box = document.createElement('div');
        box.className = 'modal-content';
        const name = People.chip({ id: 'a1', username: 'ada.l' });
        name.id = 'ada-there';
        box.appendChild(name);
        modal.appendChild(box);
        document.body.appendChild(modal);
        window.shut = 0;
        window.edits = false;
        window.Dialogs = { hasEdits: () => window.edits, top: () => document.querySelector('.modal.active'),
                           closeTop: () => { window.shut += 1; modal.classList.remove('active'); } };
        document.addEventListener('keydown', (e) => { if (e.key === 'Escape') window.escaped = true; });
    }""")
    page.click("#ada-there")
    card = page.locator(f"#members {CARD}")
    expect(card).to_be_visible()
    # Whole and beside the name, though the dialog's backdrop moves what is fixed inside it.
    name, box = page.locator("#ada-there").bounding_box(), card.bounding_box()
    assert abs(box["x"] - name["x"]) < 2 or box["x"] + box["width"] <= 900
    assert box["x"] >= 0 and box["y"] >= 0 and box["y"] + box["height"] <= 700
    page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    assert page.evaluate("() => window.escaped") is None, "Escape closed the dialog under it too"
    # Something typed in the dialog would be lost: no chat is offered from here.
    page.evaluate("() => { window.edits = true; }")
    page.click("#ada-there")
    expect(card).to_be_visible()
    assert card.locator("[data-action]").count() == 0
    page.keyboard.press("Escape")
    page.evaluate("() => { window.edits = false; }")
    page.click("#ada-there")
    card.locator("[data-action=message]").click()
    assert page.evaluate("() => [shut, started]") == [1, [["message", "a1", "ada.l"]]]


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_a_tap_opens_it_whole_on_a_small_screen_and_a_tap_elsewhere_closes_it(browser, theme):
    context = browser.new_context(viewport={"width": 375, "height": 812}, has_touch=True, is_mobile=True)
    try:
        page = context.new_page()
        _built(page)
        page.evaluate("(theme) => document.documentElement.setAttribute('data-theme', theme)", theme)
        page.evaluate("""() => { const last = document.getElementById('ada'); last.style.position = 'fixed';
            last.style.right = '4px'; last.style.bottom = '6px'; }""")
        page.locator(NAME).tap()
        card = page.locator(CARD)
        expect(card).to_be_visible()
        expect(card).to_have_class(re.compile("is-pinned"))
        page.wait_for_timeout(700)
        expect(card).to_be_visible()                                     # a finger lifted is no pointer that left
        box = card.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= 375, box
        assert box["y"] >= 0 and box["y"] + box["height"] <= 812, box
        sizes = card.locator("button").evaluate_all("(all) => all.map((b) => b.getBoundingClientRect().height)")
        assert min(sizes) >= 44, sizes
        page.touchscreen.tap(20, 20)
        expect(card).to_have_count(0)
        assert page.evaluate("() => pressed") == []
    finally:
        context.close()


def test_scrolled_away_it_closes_and_a_list_drawn_anew_keeps_it(people):
    page = people
    page.evaluate("() => { document.body.style.height = '3000px'; }")
    page.click(NAME)
    expect(page.locator(CARD)).to_be_visible()
    # The list behind it is drawn again (a page that refreshes itself): the card stays, and Escape finds the new name.
    page.evaluate("""() => { const li = document.getElementById('row-ada'); li.replaceChildren();
        const n = People.chip({ id: 'a1', username: 'ada.l' }, { small: true }); n.id = 'ada'; li.appendChild(n); }""")
    # The same person is named elsewhere too, before it: on a page not shown, and in the window's far corner.
    page.evaluate("""() => { for (const style of ['display:none', 'position:fixed;right:0;bottom:0']) {
        const other = document.createElement('div'); other.style.cssText = style;
        other.append(People.chip({ id: 'a1', username: 'ada.l' }, { small: true }));
        document.body.prepend(other); } }""")
    page.wait_for_timeout(200)
    expect(page.locator(CARD)).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator(NAME)).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator(CARD)).to_be_visible()
    page.mouse.move(700, 500)
    page.mouse.wheel(0, 1500)
    expect(page.locator(CARD)).to_have_count(0)


def test_a_list_drawn_anew_before_the_answer_still_shows_the_card_where_the_name_was(people):
    """A page that reads its list twice in a row draws the name anew right after the press."""
    page = people
    page.evaluate("""() => { window.wait = 100;
        window.again = () => { const li = document.getElementById('row-ada'), strong = document.createElement('strong');
            const n = People.chip({ id: 'a1', username: 'ada.l' }, { small: true });
            n.id = 'ada'; strong.appendChild(n); li.replaceChildren(strong); };
        again(); }""")
    expect(page.locator(NAME)).to_have_attribute("role", "button")
    was = page.locator(NAME).bounding_box()
    page.evaluate("() => { document.querySelector('#ada').click(); again(); }")
    card = page.locator(CARD)
    expect(card).to_be_visible()
    page.wait_for_timeout(200)
    expect(card).to_be_visible()
    box = card.bounding_box()
    assert abs(box["x"] - was["x"]) < 2 and 0 < box["y"] - was["y"] < 60, (box, was)
    page.keyboard.press("Escape")
    expect(page.locator(NAME)).to_be_focused()
