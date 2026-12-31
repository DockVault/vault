"""The Calendar page as a whole (static/js/calendar.js): the views, the event window and the desk against the calendar's
real routes, as one person's page. What the app gives the page (its requests, the key, who is signed in) is stood in for
here; everything else is the page's own.
"""
import json
import re
import uuid
from datetime import datetime

import pytest
from _calendar_page import _answer as page_files
from _calendar_page import at
from _calendar_people import ROOT, People, at_desks, plain, r, w, world  # noqa: F401
from _held_clock import hold
from playwright.sync_api import expect
from test_calendar_core import ASK, FILLED
from test_host_accounts import _rows as _rows_of
from test_ui_calendar_window import ANSWER, MORE, _names, _series

from app.core import calendar_format as cf
from app.core.config import settings

APP = """([name, id]) => {
    window.said = [];
    window.currentUser = { id, username: name };
    window.zkState = { privateKey: window.has[name] || null };
    window.apiRequest = (path, { method = 'GET', body, silent } = {}) => {
        if (!silent) throw new Error('The page says itself what failed.');
        return window.parts[name].api(method, path, body && JSON.parse(body));
    };
    window.eccLib = () => window.lib;
    window.zkKeyFingerprint = async () => 'AAAA BBBB';
    window.why = [];                                        // what stood over the passphrase's field
    window.zkEnsureUnlocked = async (why) => {
        window.why.push(why);
        if (window.refused) throw new Error(window.refused);
        window.has[name] = window.has[name] || kept;
        window.zkState.privateKey = window.has[name];
        window.Calendar.keyChanged();
    };
    // The side menu, whose own rules are tested on the whole page (test_ui_side_menu_stands_still.py).
    window.navShow = (section, on) => {
        document.getElementById(`nav-${section}`).style.display = on ? 'flex' : 'none';
    };
    window.navDecided = () => {};
    window.askAgainForSession = () => false;                // nothing here is answered "busy"
    window.showError = (text) => window.said.push(text);
    window.showToast = (text, type, stays) => {
        const box = document.createElement('div');
        box.className = `toast toast-${type}`;
        box.dataset.stays = stays;
        box.innerHTML = '<div class="toast-content"><div class="toast-message"></div></div>';
        box.querySelector('.toast-message').textContent = text;
        document.getElementById('toast-container').append(box);
        return box;
    };
    window.chimes = 0;
    window.Live = { chime() { window.chimes += 1; }, there: () => !window.idle, setCount(section, n) {
        const at = document.getElementById(`nav-${section}-count`);
        at.hidden = !n;
        at.textContent = n || '';
    } };
    window.navigateToSection = (where) => {                 // as the app does it: the section's page is opened with it
        window.said.push(`to ${where}`);
        window.Calendar.openPage();
    };
    let kept = null;                                        // what the passphrase opens again
    window.lock = () => {
        kept = window.has[name] || kept;
        window.has[name] = window.zkState.privateKey = null;
        window.Calendar.keyChanged();
    };
}"""
MARCH = {"when": [{"day": "2027-03-03", "clock": "14:00", "minutes": 90, "zone": "Europe/Athens"}]}


@pytest.fixture
def browser_context_args(browser_context_args):
    return {**browser_context_args, "timezone_id": "Europe/Athens", "locale": "en-GB"}


class Page:
    """The page of ``name``, on Monday 1 March 2027 at eight."""

    def __init__(self, people, name, started=True):
        self.people, self.page, self.name = people, people.page, name
        self.root = self.page.locator("#calendar-root")
        self.window = self.page.locator(".cal-window")
        self.beside = self.page.locator(".cal-beside")
        self.page.evaluate(APP, [name, people.id[name]])
        if started:
            self.page.evaluate("() => Calendar.start()")

    def open(self):
        self.page.evaluate("""() => {
            document.getElementById('calendar-section').classList.add('active');
            return Calendar.openPage();
        }""")
        expect(self.root.locator(".cal")).to_be_visible()
        return self.settled()

    def again(self):
        """Looks again, as the page does each minute and when it comes to the front."""
        self.page.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
        return self.settled()

    def settled(self):
        self.page.wait_for_function("() => !document.querySelector('.cal-main[aria-busy=\"true\"]')")
        self.page.wait_for_load_state("networkidle")
        return self

    def event(self, title):
        return self.root.locator(":is(.cal-ev, .cal-band):not(.cal-held)").filter(has_text=title)

    def titled(self, text):
        expect(self.window.locator(".modal-header h3")).to_have_text(text)

    def shut(self):
        self.page.keyboard.press("Escape")
        expect(self.window).to_have_count(0)

    def asked(self, start):
        """How often the page asked for what begins so, since the last call of this."""
        got = self.page.evaluate("() => window.asked.splice(0)")
        return [(path, body) for name, _, path, body in got if name == self.name and path.startswith(start)]


@pytest.fixture
def people(r, page, monkeypatch):  # noqa: F811
    _names(r)
    hold(monkeypatch, datetime(2027, 3, 1, 6), *ASK, *FILLED)                   # the server's clock is the page's
    page.set_viewport_size({"width": 1280, "height": 900})
    page.clock.set_fixed_time(at("2027-03-01", "08:00") / 1000)
    page.set_default_timeout(6000)
    here = at_desks(People(r, page), "https://calendar.test/", page_files)
    for script in (*MORE, "static/js/calendar.js"):
        page.add_script_tag(path=str(ROOT / script))
    return here


# ---- whether there is one ----

@pytest.mark.parametrize("ready", [True, False], ids=["saves events", "does not yet"])
def test_the_menu_names_the_calendar_only_where_events_are_saved(people, monkeypatch, ready):  # noqa: F811
    monkeypatch.setattr(cf, "READY", ready)
    Page(people, "ada")
    assert people.page.evaluate("() => document.getElementById('nav-calendar').style.display") == (
        "flex" if ready else "none")
    people.page.evaluate("() => Calendar.openPage()")
    if ready:
        expect(people.page.locator("#calendar-root .cal")).to_be_visible()
    else:
        expect(people.page.locator("#calendar-root")).to_have_text("There is no calendar here.")


@pytest.mark.parametrize("why", ["no answer", "too many questions"])
def test_a_calendar_whose_first_question_got_no_answer_is_asked_for_again(people, why):  # noqa: F811
    """It was gone from the menu until the page was loaded again, and with it the reminders' number."""
    page = Page(people, "ada", started=False)
    if why == "no answer":
        people.lose = "next"
    else:
        people.page.evaluate("""() => { const was = window.apiRequest; window.apiRequest = async () => {
            window.apiRequest = was;
            throw Object.assign(new Error('Too many requests.'), { status: 429, retryAfterMs: 20000 }); }; }""")
    people.page.evaluate("() => { const was = window.setTimeout; window.waits = [];"
                         " window.setTimeout = (work, ms) => (ms < 15000 ? was(work, ms) : waits.push([work, ms])); }")
    people.page.evaluate("() => Calendar.start()")
    nav = "() => document.getElementById('nav-calendar').style.display"
    assert people.page.evaluate(nav) == "none"
    # Whoever goes there all the same is told what is, and not that there is none.
    people.page.evaluate("""() => { document.getElementById('calendar-section').classList.add('active');
                            window.asking = window.apiRequest;
                            window.apiRequest = async () => { throw new Error('No answer came.'); };
                            return Calendar.openPage(); }""")
    expect(page.root).to_contain_text("No answer came.")
    expect(page.root.get_by_role("button", name="Try again")).to_be_visible()
    waits = people.page.evaluate("() => { window.apiRequest = window.asking; return waits.map(([, ms]) => ms); }")
    least = 30000 if why == "no answer" else 20000
    assert least <= waits[0] <= least + 6000
    people.page.evaluate("() => { waits[waits.length - 1][0](); }")
    expect(page.root.locator(".cal")).to_be_visible()
    assert people.page.evaluate(nav) == "flex"


def test_whoever_opens_one_event_under_another_number_sees_the_others_of_that_organiser_too(people):  # noqa: F811
    people.save("ada", people.new("ada", "bob", title="Lunch"))
    people.save("ada", people.new("ada", "bob", title="Dinner", when=[
        {"day": "2027-03-01", "clock": "19:00", "minutes": 60, "zone": "Europe/Athens"}]))
    people.new_key("ada")
    page = Page(people, "bob").open()
    closed = page.event("Cannot be opened")
    expect(closed).to_have_count(2)
    closed.first.click()
    page.window.get_by_role("button", name="Show it all the same").click()
    page.titled("Lunch")
    page.shut()
    expect(page.event("Dinner")).to_have_count(1)
    expect(closed).to_have_count(0)


def test_a_vault_that_never_answers_is_asked_ten_times_and_then_when_somebody_presses(people):  # noqa: F811
    page = Page(people, "ada", started=False)
    people.page.evaluate("""() => { window.was = window.apiRequest; window.asks = 0;
        window.apiRequest = async () => { window.asks += 1; throw new Error('No answer came.'); }; }""")
    people.page.clock.install()
    people.page.evaluate("() => { document.getElementById('calendar-section').classList.add('active');"
                         " return Calendar.start().then(() => Calendar.openPage()); }")
    people.page.clock.run_for(20 * 60000)
    asks = people.page.evaluate("() => window.asks")
    assert asks == 10, asks
    people.page.evaluate("() => { window.apiRequest = window.was; }")
    page.root.get_by_role("button", name="Try again").click()
    expect(page.root.locator(".cal")).to_be_visible()


def test_a_vault_that_has_no_calendar_is_not_asked_for_it_again(people):  # noqa: F811
    Page(people, "ada", started=False)
    people.page.evaluate("""() => { window.asks = 0; window.apiRequest = async () => { window.asks += 1;
        throw Object.assign(new Error('Not found'), { status: 404 }); }; }""")
    people.page.clock.install()
    people.page.evaluate("() => Calendar.start()")
    people.page.clock.run_for(120000)
    assert people.page.evaluate("() => window.asks") == 1


def test_an_account_without_a_calendar_is_told_why(people):  # noqa: F811
    people.change = lambda answer: {"available": False, "reason": "Your organisation has no calendar."}
    page = Page(people, "ada")
    people.page.evaluate("() => Calendar.openPage()")
    expect(page.root).to_have_text("Your organisation has no calendar.")
    assert people.page.evaluate("() => document.getElementById('nav-calendar').style.display") == "none"


def test_a_calendar_that_cannot_be_read_is_tried_again(people):  # noqa: F811
    page = Page(people, "ada")
    people.lose = "next"
    people.page.evaluate("() => Calendar.openPage()")
    page.root.get_by_role("button", name="Try again").click()
    expect(page.root.locator(".cal")).to_be_visible()


# ---- what is shown ----

def test_an_event_is_shown_opened_and_shown_as_it_is_after(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("09:00 to 10:00.*not answered yet"))
    page.event("Lunch").click()
    page.titled("Lunch")
    page.window.get_by_role("button", name="Yes", exact=True).click()
    page.settled()
    expect(page.event("Lunch")).not_to_have_attribute("aria-label", re.compile("not answered"))
    page.shut()
    expect(page.event("Lunch")).to_be_focused()
    assert people.read("bob", id_)["event"]["people"]


def test_only_what_is_new_is_read_again(people):  # noqa: F811
    one = people.save("ada", people.new("ada"))
    two = people.save("ada", people.new("ada", title="Dinner", **MARCH))
    page = Page(people, "ada").open()
    assert [sorted(body["ids"]) for _, body in page.asked("/calendar/read")] == [sorted([one, two])]
    page.again()
    assert page.asked("/calendar/read") == []
    people.save("ada", people.draft("ada", two, title="Supper"))
    page.asked("")
    page.again()
    assert [body["ids"] for _, body in page.asked("/calendar/read")] == [[two]]
    expect(page.event("Supper")).to_be_visible()
    people.do("ada", "desk.readOne(a).then((s) => desk.remove(s, b))", two)
    page.again()
    expect(page.event("Supper")).to_have_count(0)
    expect(page.event("Lunch")).to_be_visible()


@pytest.mark.parametrize("answer, says", [("no", "you said no"), ("maybe", "maybe"), ("yes", "you said yes")])
def test_an_answer_is_seen_in_the_week(people, answer, says):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": answer})
    page = Page(people, "bob").open()
    label = page.event("Lunch").get_attribute("aria-label")
    assert label.endswith(f", {says}")
    expect(page.event("Lunch")).to_have_class(re.compile("^(?!.*is-)" if answer == "yes" else f"is-{answer}"))


def test_a_cancelled_event_and_a_vote_are_seen_as_such(people):  # noqa: F811
    gone = people.save("ada", people.new("ada", "bob"))
    people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", gone)
    people.save("ada", people.new("ada", "bob", title="Which", state="vote", when=[
        {**MARCH["when"][0], "day": day} for day in ("2027-03-02", "2027-03-03")]))
    page = Page(people, "ada").open()
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("cancelled"))
    expect(page.event("Which")).to_have_count(2)
    for one in page.event("Which").all():
        expect(one).to_have_attribute("aria-label", re.compile("maybe"))
    page.event("Which").first.focus()
    people.page.keyboard.press("m")
    expect(page.root.locator(".cal-held")).to_have_count(0)            # its times are asked for, not moved


@pytest.mark.parametrize("readers, invited, only", [("nobody", (), True), ("server", (), False),
                                                    ("nobody", ("bob",), False)],
                         ids=["nobody else", "administrators", "somebody invited"])
def test_only_you_stands_where_nobody_else_can_read_it(people, readers, invited, only):  # noqa: F811
    """The padlock in the week, the words in the agenda and what is read out: administrators are somebody too."""
    people.save("ada", people.new("ada", *invited, readers=readers))
    page = Page(people, "ada").open()
    lock = page.event("Lunch").locator("use[href='#i-lock']")
    expect(lock).to_have_count(int(only))
    assert ("only you" in page.event("Lunch").get_attribute("aria-label")) == only
    page.root.get_by_role("button", name="Agenda", exact=True).click()
    row = page.root.locator(".cal-agenda-row").filter(has_text="Lunch")
    expect(row).to_be_visible()
    expect(row.locator("use[href='#i-lock']")).to_have_count(int(only))
    assert ("Only you" in row.inner_text()) == only
    row.locator(".cal-open").click()                        # and the event's own window says the same
    expect(page.window).to_contain_text({"server": "Administrators can read it."}.get(
        readers, "Only you can read it." if only else "Only the people invited can read it."))


def test_whole_days_stand_on_their_days_in_every_zone(people):  # noqa: F811
    people.save("ada", people.new("ada", title="Away", when=[{"day": "2027-03-02", "days": 2, "allDay": True}]))
    page = Page(people, "ada").open()
    expect(page.event("Away")).to_have_attribute("aria-label", re.compile("2 March.* to .*3 March.*all day"))


def test_what_cannot_be_opened_says_so(people):  # noqa: F811
    people.save("ada", people.new("ada", "bob"))
    people.new_key("bob")
    page = Page(people, "bob").open()
    expect(page.event("Cannot be opened")).to_be_visible()
    page.event("Cannot be opened").click()
    expect(page.window).to_be_visible()


def test_a_list_that_did_not_come_leaves_what_there_was_and_says_so(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    people.lose = "next"
    page.again()
    expect(page.event("Lunch")).to_be_visible()
    page.beside.get_by_role("button", name="Try again").click()
    expect(page.beside).to_be_empty()


def test_an_answer_that_comes_after_a_later_one_changes_nothing(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    people.save("ada", people.new("ada", title="Next week", when=[
        {"day": "2027-03-10", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}]))
    page = Page(people, "ada").open()
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        let first = true;
        window.parts.ada.api = async (...what) => {
            const late = first && what[1].startsWith('/calendar?');
            if (late) first = false;
            const got = await api(...what);
            if (late) { await new Promise((done) => { window.go = done; }); return { events: [] }; }
            return got;
        };
        document.dispatchEvent(new Event('visibilitychange'));
    }""")
    people.page.wait_for_function("() => window.go")
    page.again()
    people.page.evaluate("() => window.go()")
    page.settled()
    expect(page.event("Lunch")).to_be_visible()


# ---- the key ----

# The page as it stands, without its scripts: the names of the icons, "Lunch or coffee" among them, are in one.
WHOLE = """() => {
    const page = document.documentElement.cloneNode(true);
    page.querySelectorAll('script').forEach((one) => one.remove());
    return page.outerHTML;
}"""


def test_while_the_key_is_locked_nothing_of_an_event_is_on_the_page(people):  # noqa: F811
    people.save("ada", people.new("ada", text="The marked word", place="Pier 4", icon="lunch"))
    page = Page(people, "ada").open()
    expect(page.event("Lunch")).to_be_visible()
    page.event("Lunch").click()
    page.titled("Lunch")
    people.page.evaluate("() => window.lock()")
    page.settled()
    expect(page.window).to_have_count(0)
    expect(page.event("Busy")).to_be_visible()
    whole = people.page.evaluate(WHOLE)
    assert not [word for word in ("Lunch", "The marked word", "Pier 4", "cal-its-icon") if word in whole]
    page.beside.get_by_role("button", name="Unlock").click()
    expect(page.event("Lunch")).to_be_visible()
    expect(page.beside).to_be_empty()


@pytest.mark.parametrize("ends", ["window.lock()", "Calendar.reset()"])
def test_a_window_some_steps_deep_is_gone_as_a_whole(people, ends):  # noqa: F811
    """A locked key and a sign-out do not go back one step to where the words of the event stand."""
    people.save("ada", people.new("ada", text="The marked word"))
    page = Page(people, "ada").open()
    page.event("Lunch").click()
    page.titled("Lunch")
    page.window.get_by_role("button", name="Delete").click()
    page.titled("Delete this event?")
    people.page.evaluate(f"() => {ends}")
    expect(page.window).to_have_count(0)
    assert "The marked word" not in people.page.content()


def test_an_event_that_is_opened_while_the_key_is_locked_is_not_shown(people):  # noqa: F811
    people.save("ada", people.new("ada", text="The marked word"))
    page = Page(people, "ada").open()
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.parts.ada.api = async (...what) => {
            const got = await api(...what);
            if (!window.go) await new Promise((done) => { window.go = done; });
            return got;
        };
    }""")
    page.event("Lunch").click()
    people.page.wait_for_function("() => window.go")
    # What it was opened with stays in the hand of whoever is at it: the words may still come.
    people.page.evaluate("() => { window.lock(); window.zkState.privateKey = window.has.ada; window.go(); }")
    people.page.wait_for_function("() => !document.querySelector('.cal-window')")
    people.page.wait_for_timeout(100)
    expect(page.window).to_have_count(0)


def test_signing_out_does_not_ask_about_what_is_half_written(people):  # noqa: F811
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill("Half written")
    people.page.evaluate("() => Calendar.reset()")
    expect(page.window).to_have_count(0)


def test_a_key_that_stays_as_it_is_asks_for_nothing(people):  # noqa: F811
    """The app says it at every press of a key or the mouse."""
    page = Page(people, "ada").open()
    page.asked("")
    people.page.evaluate("() => { for (let n = 0; n < 5; n += 1) Calendar.keyChanged(); }")
    page.settled()
    assert page.asked("") == []


def test_a_key_that_is_locked_while_one_writes_does_not_take_the_words(people):  # noqa: F811
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill("Half written")
    people.page.evaluate("() => window.lock()")
    expect(page.window.get_by_label("Title")).to_have_value("Half written")


def _written(page, title="Dentist"):
    """Begins an event, writes in it, and the passphrase locks."""
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill(title)
    page.window.get_by_label("Place").fill("Room 4")
    page.page.evaluate("() => { window.lock(); window.why = []; }")


def _events(people):
    return sorted(str(row["id"]) for row in _rows_of(people.w, "calendar_events"))


def _press(page, name):
    page.window.get_by_role("button", name=name, exact=True).click()


def test_save_asks_for_the_passphrase_that_locked_meanwhile_and_saves_once(people):  # noqa: F811
    """The window said "Unlock it and try again", and nothing in it unlocked: what one had written could only be copied
    out by hand. Mutations: it is not asked for, what was pressed is not done then, done twice: each caught."""
    page = Page(people, "ada").open()
    _written(page)
    people.page.evaluate("() => { window.refused = 'Unlock cancelled.'; }")
    _press(page, "Save")
    expect(page.window.get_by_role("alert")).to_have_text("This needs your passphrase. Try again, and you are asked "
                                                          "for it.")
    assert people.page.evaluate("() => [window.why.length, window.said]") == [1, []]
    for label, words in (("Title", "Dentist"), ("Place", "Room 4")):
        expect(page.window.get_by_label(label)).to_have_value(words)
    assert _events(people) == []
    people.page.evaluate("() => { window.refused = null; }")
    _press(page, "Save")
    expect(page.window).to_have_count(0)
    expect(page.event("Dentist")).to_be_visible()
    assert len(_events(people)) == 1 and people.page.evaluate("() => window.why.length") == 2


@pytest.mark.parametrize("lost", ["after", "both"], ids=["looked for at once", "at the next press"])
def test_a_save_without_an_answer_and_a_passphrase_that_locked_make_one_event(people, lost):  # noqa: F811
    """The save is there, its answer was lost, and the passphrase locks before the next press."""
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill("Dentist")
    people.lose = lost
    if lost == "both":
        _press(page, "Save")
        expect(page.window.get_by_role("alert")).to_contain_text("No answer came")
    people.page.evaluate("() => window.lock()")
    _press(page, "Save")
    expect(page.window).to_have_count(0)
    expect(page.event("Dentist")).to_be_visible()
    assert len(_events(people)) == 1


@pytest.mark.parametrize("ended", ["before it is asked for", "while it is asked for"])
def test_a_window_that_ended_does_not_ask_and_does_not_save_any_more(people, ended):  # noqa: F811
    """A sign-out ends the window while its save is under way. The next person at this computer is asked for nothing,
    and nothing is written as either of them. Mutations: only the one or only the other is looked at: each caught."""
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill("Dentist")
    page.window.get_by_label("People", exact=True).fill("bob")
    page.window.locator(".person-row", has_text="bob").click()
    if ended == "before it is asked for":
        people.page.evaluate("""() => { const real = window.apiRequest; window.apiRequest = (path, options) =>
            (path !== '/calendar/public-keys' ? real(path, options)
                : new Promise((go) => { window.go = () => go(real(path, options)); })); }""")
    else:
        people.page.evaluate("""() => { window.lock(); const real = window.zkEnsureUnlocked;
            window.zkEnsureUnlocked = (why) => new Promise((go) => { window.go = () => go(real(why)); }); }""")
    _press(page, "Send invitations")
    people.page.wait_for_function("() => window.go")
    people.page.evaluate("""async () => { if (window.zkState.privateKey) window.lock();
        [window.why, window.asked] = [[], []]; Calendar.reset(); window.go();
        await new Promise((go) => setTimeout(go, 500)); }""")
    expect(page.window).to_have_count(0)
    assert len(people.page.evaluate("() => window.why")) == (ended == "while it is asked for"), "what was asked before"
    assert _events(people) == [] and people.page.evaluate(
        "() => window.asked.filter(([, , path]) => path.startsWith('/calendar/events'))") == []


def test_somebody_is_let_read_an_event_that_was_opened_while_it_was_locked(people):  # noqa: F811
    """bob has a new key since. The press asked for the passphrase, was given it, and said again and again that it needs
    it. Mutation: the event as it was read while locked is saved: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    people.new_key("bob")
    page = Page(people, "ada").open()
    page.page.evaluate("() => { window.lock(); window.why = []; }")
    page.root.locator(".cal-ev").first.click()
    _press(page, "Let them read it")
    page.titled("Is this bob?")
    _press(page, "Save")
    page.titled("Lunch")
    assert page.page.evaluate("() => window.why.length") == 1
    assert people.read("bob", id_)["words"]["title"] == "Lunch"


def test_what_was_said_yes_to_before_the_passphrase_locked_is_not_asked_again(people):  # noqa: F811
    """Whoever compares a number by telephone comes back to a locked page. Mutation: the questions begin anew:
    caught."""
    people.w.rule("choose_nobody")
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill("Dentist")
    page.window.get_by_label("People", exact=True).fill("bob")
    page.window.locator(".person-row", has_text="bob").click()
    _press(page, "Send invitations")
    page.titled("Is this bob?")
    page.window.get_by_role("checkbox", name="bob can read it").uncheck()
    people.page.evaluate("() => window.lock()")
    _press(page, "Save")
    expect(page.window).to_have_count(0)
    (id_,) = _events(people)
    assert people.read("bob", id_)["why"] == "no_key", "they had been left out"
    assert people.read("ada", id_)["words"]["title"] == "Dentist"


def test_an_event_changed_while_the_passphrase_was_locked_is_not_written_over_unsaid(people):  # noqa: F811
    """The refusal of the first press reads the event again, while nothing opens. Mutation: what was read then stands
    for good: caught."""
    id_ = people.save("ada", people.new("ada"))
    draft = people.draft("ada", id_, place="Room 9")
    page = Page(people, "ada").open()
    page.event("Lunch").click()
    _press(page, "Edit")
    page.window.get_by_label("Title").fill("Dinner")
    people.save("ada", draft)
    # It locks when the save is refused, before the event is read again.
    people.page.evaluate("""() => { const real = window.apiRequest; window.apiRequest = (path, options) =>
        real(path, options).catch((error) => { if (options.method === 'PUT') window.lock(); throw error; }); }""")
    _press(page, "Save")
    expect(page.window.get_by_role("alert")).to_contain_text("changed on another page of yours meanwhile")
    _press(page, "Save")
    expect(page.window).to_have_count(0)
    assert people.read("ada", id_)["words"]["title"] == "Dinner"


def test_a_suggested_day_is_taken_with_an_event_that_was_read_while_it_was_locked(people):  # noqa: F811
    """What bob suggested could not be read then either. Mutation: it is not read again: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    _suggests(people, "bob", id_, "2027-03-04")
    draft = people.draft("ada", id_, place="Room 9")
    page = Page(people, "ada").open()
    page.event("Lunch").click()
    _press(page, "Edit")
    page.window.locator("input[type=date]").first.fill("2027-03-04")
    people.save("ada", draft)
    people.page.evaluate("""() => { const real = window.apiRequest; window.apiRequest = (path, options) =>
        real(path, options).catch((error) => { if (options.method === 'PUT') window.lock(); throw error; }); }""")
    _press(page, "Save")
    expect(page.window.get_by_role("alert")).to_contain_text("changed on another page of yours meanwhile")
    _press(page, "Save")
    expect(page.window).to_have_count(0)
    [bob] = [one for one in people.read("ada", id_)["event"]["people"] if one["id"] == people.id["bob"]]
    assert [one["suggestion"] for one in bob["answers"]] == ["taken"]


def test_whoever_has_no_key_yet_is_taken_to_its_set_up_and_a_new_event_needs_one(people):  # noqa: F811
    """There is nothing to unlock. Once it is set up the window opens that they pressed for, without another press.
    Mutations: what went wrong is said; the week stands there and nothing opens; it opens for nine o'clock whatever was
    pressed; it opens in the calendar of whoever signs in next: caught."""
    page = Page(people, "ada").open()
    page.page.evaluate("""() => { window.opened = []; window.openKeySetUp = (how) => window.opened.push(how);
        window.lock();
        window.unlocks = window.zkEnsureUnlocked;
        window.zkEnsureUnlocked = async () => { throw Object.assign(new Error('No key.'),
            { code: 'zk_no_encryption_key' }); }; }""")
    page.root.get_by_role("button", name="New event").click()
    page.page.wait_for_function("() => window.opened.length === 1")
    how = page.page.evaluate("() => ({ ...window.opened[0], then: typeof window.opened[0].then })")
    assert how == {"back": "Go on to your new event", "then": "function",
                   "about": "It protects what you write in your calendar. It is the same one as for zero-knowledge "
                            "vaults."}
    expect(page.window).to_have_count(0)
    assert page.page.evaluate("() => window.said") == []
    grid = page.root.locator(".cal-day").nth(2).bounding_box()              # Wednesday the third
    first = page.root.locator(".cal-hours span", has_text=re.compile("^11")).bounding_box()
    page.page.mouse.click(grid["x"] + 40, first["y"] + first["height"] / 2 + 8)
    page.page.wait_for_function("() => window.opened.length === 2")
    page.page.evaluate("() => { window.zkEnsureUnlocked = window.unlocks; window.opened[1].then(); }")
    page.titled("New event")
    expect(page.window.get_by_label("Day", exact=True)).to_have_value("2027-03-03")
    expect(page.window.get_by_label("From", exact=True)).to_have_value("11:00")
    page.shut()
    page.page.evaluate("() => { Calendar.reset(); Calendar.start(); }")
    page.open().page.evaluate("() => window.opened[1].then()")
    page.page.wait_for_timeout(300)
    expect(page.window).to_have_count(0)


def test_whoever_closes_the_passphrase_window_is_told_no_error(people):  # noqa: F811
    """It said "Error: Unlock cancelled." to somebody who had just closed it themselves. What they press next opens."""
    page = Page(people, "ada")
    people.page.evaluate("() => { window.lock(); window.refused = 'Unlock cancelled.'; }")
    page.open()
    page.root.get_by_role("button", name="New event").click()
    page.page.wait_for_function("() => window.why.length === 1")
    page.page.wait_for_timeout(200)
    assert page.page.evaluate("() => window.said") == []
    expect(page.window).to_have_count(0)
    page.root.get_by_role("button", name="Calendar settings").click()
    page.titled("Calendar settings")


@pytest.mark.parametrize("answer", ["given", "closed"])
def test_no_other_window_opens_while_the_passphrase_is_asked_for(people, answer):  # noqa: F811
    """The key takes a moment to come. The settings that were pressed in it opened under the question. An event one came
    for from elsewhere waits instead. Mutations: the settings open; the event is lost: each caught."""
    event = people.save("ada", people.new("ada", "bob", **MARCH)) if answer == "closed" else None
    page = Page(people, "ada").open()
    page.page.evaluate("""() => { window.lock(); const real = window.zkEnsureUnlocked;
        window.zkEnsureUnlocked = (why) => new Promise((go, no) => {
            window.go = (yes) => (yes ? go(real(why)) : no(new Error('Unlock cancelled.'))); }); }""")
    page.root.get_by_role("button", name="New event").click()
    page.page.wait_for_function("() => window.go")
    page.root.get_by_role("button", name="Calendar settings").click()
    if event:
        page.page.evaluate("(id) => { Calendar.openEvent(id); }", event)
    page.page.wait_for_timeout(400)
    expect(page.window).to_have_count(0)
    page.page.evaluate("(yes) => window.go(yes)", answer == "given")
    if answer == "given":
        page.titled("New event")
    else:
        expect(page.window).to_have_count(1)
        expect(page.window).not_to_contain_text("Calendar settings")
        page.shut()
        page.root.get_by_role("button", name="Calendar settings").click()
        page.titled("Calendar settings")


def test_the_key_is_asked_for_before_one_writes_and_a_refusal_is_said(people):  # noqa: F811
    page = Page(people, "ada")
    people.page.evaluate("() => { window.lock(); window.refused = 'Wrong passphrase.'; }")
    page.open()
    page.root.get_by_role("button", name="New event").click()
    people.page.wait_for_function("() => window.said.length")
    assert people.page.evaluate("() => window.said") == ["Wrong passphrase."]
    assert people.page.evaluate("() => window.why") == ["Enter your passphrase to open your calendar."]
    expect(page.window).to_have_count(0)
    people.page.evaluate("() => { window.refused = null; }")
    page.root.get_by_role("button", name="New event").click()
    expect(page.window).to_be_visible()


def _with(id_, **changes):
    """The event ``id_`` in every answer, with ``changes``."""
    def change(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            if event["id"] == id_:
                event.update(changes)
        return answer
    return change


@pytest.mark.parametrize("times", [[[10 ** 13, 10 ** 13 + 60, 0]], [["soon", "later", 0]], [None]])
def test_an_event_that_cannot_be_drawn_takes_no_other_with_it(people, times):  # noqa: F811
    people.save("ada", people.new("ada"))
    id_ = people.save("ada", people.new("ada", title="Dinner"))
    # Of an event nobody can open, its times are whatever the server says.
    people.change = _with(id_, times=times, key=None)
    page = Page(people, "ada").open()
    expect(page.event("Lunch")).to_be_visible()
    expect(page.beside).to_contain_text("This page cannot read one event.")
    page.again()
    expect(page.event("Lunch")).to_be_visible()
    people.change = None
    people.page.evaluate("() => { window.lock(); window.zkEnsureUnlocked(); }")
    page.settled()
    expect(page.beside).not_to_contain_text("cannot read")


def test_of_an_event_with_more_times_than_a_page_writes_not_all_are_drawn(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    id_ = people.save("ada", people.new("ada", title="Dinner"))
    nine = at("2027-03-01", "09:00") // 1000
    # Many before the days shown, which must not take the place of those in them.
    times = [[nine - 90 * 86400 + n * 60, nine - 90 * 86400 + n * 60 + 60, 0] for n in range(500)]
    times += [[nine + n * 60, nine + n * 60 + 3600, 0] for n in range(500)]
    people.change = _with(id_, times=times, key=None)
    page = Page(people, "ada").open()
    expect(page.event("Lunch")).to_be_visible()
    expect(page.event("Cannot be opened")).to_have_count(400)


def test_an_event_that_tells_only_its_months_is_named_beside_while_it_cannot_be_read(people):  # noqa: F811
    people.save("ada", people.new("ada", months=[202703, 202703]))
    page = Page(people, "ada").open()
    expect(page.event("Lunch")).to_be_visible()
    people.page.evaluate("() => window.lock()")
    page.settled()
    expect(page.beside).to_contain_text("One event is not shown, because it cannot be opened now.")
    expect(page.root.locator(".cal-ev")).to_have_count(0)


# ---- writing ----

def test_a_new_event_begins_where_it_was_pressed(people):  # noqa: F811
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    expect(page.window.get_by_label("Day", exact=True)).to_have_value("2027-03-01")
    expect(page.window.get_by_label("From", exact=True)).to_have_value("09:00")
    page.window.get_by_label("Title").fill("Written here")
    page.window.get_by_role("button", name="Save", exact=True).click()
    expect(page.event("Written here")).to_be_visible()
    expect(page.window).to_have_count(0)


def _by_a_day(page, title):
    page.event(title).first.focus()
    for key in ("m", "ArrowRight", "Enter"):
        page.page.keyboard.press(key)


def test_an_event_of_one_s_own_alone_is_moved_at_once(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    _by_a_day(page, "Lunch")
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Tuesday 2 March, 09:00 to 10:00"))
    expect(page.window).to_have_count(0)
    expect(page.event("Lunch")).to_be_focused()
    assert people.read("ada", id_)["words"]["times"][0][0] * 1000 == at("2027-03-02", "09:00")


MOVED = re.compile("^Moved to Tue,? 2 Mar, 09:00$")            # each browser has its own commas


def _corner(page, text):
    """The word in the corner of the page, whole."""
    toast = page.page.locator(".toast")
    expect(toast.locator(".toast-message")).to_have_text(text)
    assert int(toast.get_attribute("data-stays")) >= 10000
    return toast


@pytest.mark.parametrize("by", ["the button", "the keys"])
def test_an_event_moved_at_once_is_said_and_goes_back_with_one_press(people, by):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    was = people.read("ada", id_)["words"]
    page = Page(people, "ada").open()
    _by_a_day(page, "Lunch")
    toast = _corner(page, MOVED)
    if by == "the button":
        toast.get_by_role("button", name="Undo", exact=True).press("Enter")
    else:
        expect(page.event("Lunch")).to_be_focused()
        page.page.keyboard.press("Control+Shift+z")             # this does a thing again and takes nothing back
        expect(toast).to_have_count(1)
        page.page.keyboard.press("Control+z")
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Monday 1 March, 09:00 to 10:00"))
    expect(toast).to_have_count(0)
    expect(page.root.get_by_role("status")).to_have_text("Moved back.")
    page.settled()
    expect(page.event("Lunch")).to_be_focused()                 # the button is gone: the focus is not lost with it
    page.page.keyboard.press("Control+z")                       # there is nothing more to take back
    page.settled()
    # As it was, but that whoever is invited was asked twice since.
    assert people.read("ada", id_)["words"] == {**was, "asked": 3}
    assert people.page.evaluate("() => window.said") == []


@pytest.mark.parametrize("field", ["<input aria-label=field>", "<textarea aria-label=field></textarea>",
                                   "<div contenteditable aria-label=field role=textbox></div>"])
def test_where_one_writes_the_keys_take_back_the_words_and_not_the_move(people, field):  # noqa: F811
    """No such field stands beside the calendar today. One that comes later is the browser's own from the first day."""
    people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    _by_a_day(page, "Lunch")
    toast = _corner(page, MOVED)
    page.settled()
    # Beside what the page draws, and not in it: the days are drawn anew whenever something is read.
    page.root.evaluate("(node, field) => node.insertAdjacentHTML('beforeend', field)", field)
    box = page.root.get_by_role("textbox", name="field")
    box.focus()
    page.page.keyboard.type("word")
    page.page.keyboard.press("Control+z")
    assert "word" not in box.evaluate("node => node.value ?? node.textContent")
    expect(toast).to_have_count(1)
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Tuesday 2 March, 09:00 to 10:00"))
    page.settled()
    expect(toast).to_have_count(1)


def test_whoever_has_gone_on_to_undo_is_not_called_back_to_the_event(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.parts.ada.api = async (...what) => {
            const got = await api(...what);
            if (what[1].startsWith('/calendar?')) await new Promise((done) => { window.go = done; });
            return got;
        };
    }""")
    _by_a_day(page, "Lunch")
    undo = _corner(page, MOVED).get_by_role("button", name="Undo", exact=True)
    people.page.wait_for_function("() => window.go")
    undo.focus()
    people.page.evaluate("() => window.go()")
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Tuesday 2 March, 09:00 to 10:00"))
    expect(undo).to_be_focused()


def test_an_event_changed_after_its_move_is_not_moved_back(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    _by_a_day(page, "Lunch")
    toast = _corner(page, MOVED)
    page.settled()
    # Another title is no reason not to: it stays, and only the time goes back.
    people.run("ada", "desk.readOne(a).then((s) => desk.save(desk.draftOf(s, { title: 'Dinner' })))", id_)
    toast.get_by_role("button", name="Undo").click()
    expect(page.event("Dinner")).to_have_attribute("aria-label", re.compile("Monday 1 March, 09:00"))
    page.settled()
    _by_a_day(page, "Dinner")
    toast = _corner(page, MOVED)
    page.settled()
    people.run("ada", "desk.readOne(a).then((s) => desk.save(desk.draftOf(s, { when: b })))", id_, MARCH["when"])
    toast.get_by_role("button", name="Undo").click()
    people.page.wait_for_function("() => window.said.length === 1")
    assert people.page.evaluate("() => window.said") == ["This event was changed again meanwhile. It stays as it is."]
    assert people.read("ada", id_)["words"]["when"] == MARCH["when"]


def test_a_move_with_others_in_it_offers_no_undo_because_it_asks_first(people):  # noqa: F811
    people.save("ada", people.new("ada", "bob"))
    page = Page(people, "ada").open()
    _by_a_day(page, "Lunch")
    expect(page.window).to_be_visible()
    expect(page.page.locator(".toast")).to_have_count(0)


# ---- something begins soon ----

def _reminds(page, id_, says="in 10 minutes", start=at("2027-03-01", "09:00") // 1000, once="a" * 16):
    page.page.evaluate("(frame) => Calendar.onEvent(frame)", {
        "type": "calendar", "event_id": id_, "starts_at": start, "says": says, "once": once,
        "owner_user_id": people_id(page)})


def _it_said(page, id_):
    """What the page has told the server since the last call that it showed."""
    page.page.wait_for_load_state("networkidle")
    return page.asked(f"/calendar/events/{id_}/reminded")


def people_id(page):
    return page.people.id[page.name]


@pytest.mark.parametrize("opened", [True, False], ids=["on the calendar", "elsewhere"])
def test_what_begins_soon_is_said_with_its_title_wherever_the_person_is(people, opened):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    if opened:
        page.open()
    _reminds(page, id_)
    toast = _corner(page, "Lunch, in 10 minutes")
    toast.get_by_role("button", name="Open", exact=True).click()
    page.titled("Lunch")
    expect(toast).to_have_count(0)
    assert people.page.evaluate("() => window.said") == ["to calendar"]


def test_a_reminder_that_comes_again_is_shown_once_also_after_the_page_was_loaded_anew(people):  # noqa: F811
    """And each time the page says that it was shown: its word may not have come through the time before. Another
    reminder is another one. Mutations: nothing kept, kept in the page alone, or a repeat not answered: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    start = at("2027-03-01", "09:00") // 1000
    corner = people.page.locator(".toast")
    for _ in range(2):
        _reminds(page, id_)
        _corner(page, "Lunch, in 10 minutes")
        assert [body for _path, body in _it_said(page, id_)] == [{"starts_at": start}]
        expect(corner).to_have_count(1)
    assert people.page.evaluate("() => window.chimes") == 1
    people.page.evaluate("() => { Calendar.reset(); document.querySelector('.toast').remove(); }")
    page = Page(people, "bob")
    _reminds(page, id_, says="in 9 minutes")
    assert len(_it_said(page, id_)) == 1
    expect(corner).to_have_count(0)
    _reminds(page, id_, says="in 5 minutes", once="b" * 16)
    _corner(page, "Lunch, in 5 minutes")
    assert people.page.evaluate("() => window.chimes") == 1


def test_only_the_last_reminders_that_were_shown_are_remembered_and_nothing_of_the_event(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    for n in range(52):
        _reminds(page, id_, once=f"{n:016x}")
        expect(people.page.locator(".toast")).to_have_count(n + 1)
    people.page.evaluate("() => Calendar.reset()")
    kept = people.page.evaluate("(place) => JSON.parse(localStorage.getItem(place))",
                                f"dv-calendar-seen:{people.id['bob']}")
    assert dict(kept)["said"].split(" ") == [f"{n:016x}" for n in range(2, 52)]


def test_a_page_nobody_is_at_shows_it_and_leaves_the_devices_to_be_told(people):  # noqa: F811
    """Where this browser is one of them it shows nothing: the person hears it from the notice, and once. With nobody
    there it comes up once and not each minute, and whoever is back is shown it again: only then does the server hear
    that it was. Mutations: the page answers though nobody is at it, shows what this browser's own notice says, takes
    what an empty desk was shown as seen, or shows it there each minute: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    people.page.evaluate("() => { window.idle = true; window.Push = { on: () => true }; }")
    _reminds(page, id_)
    assert _it_said(page, id_) == []
    expect(people.page.locator(".toast")).to_have_count(0)
    people.page.evaluate("() => { window.Push = { on: () => false }; }")
    corner = people.page.locator(".toast-message")
    for says in ("in 10 minutes", "in 9 minutes"):
        _reminds(page, id_, says=says)
        _corner(page, "Lunch, in 10 minutes")
        assert _it_said(page, id_) == []
    assert people.page.evaluate("() => window.chimes") == 1
    people.page.evaluate("() => { window.idle = false; }")
    for says in ("in 8 minutes", "in 7 minutes"):
        _reminds(page, id_, says=says)
        expect(corner).to_have_text(["Lunch, in 10 minutes", "Lunch, in 8 minutes"])
        assert len(_it_said(page, id_)) == 1
    assert people.page.evaluate("() => window.chimes") == 2


def test_what_somebody_sees_does_not_bring_another_one_to_an_empty_desk_again(people):  # noqa: F811
    """Two events; somebody is there for the first of them alone. Mutation: what is seen ends what is known of all that
    an empty desk was shown: caught."""
    lunch = people.save("ada", people.new("ada", "bob"))
    tea = people.save("ada", people.new("ada", "bob", title="Tea"))
    page = Page(people, "bob")
    corner, both = people.page.locator(".toast-message"), ["Lunch, in 10 minutes", "Tea, in 10 minutes"]
    people.page.evaluate("() => { window.idle = true; }")
    _reminds(page, lunch)
    _corner(page, both[0])
    _reminds(page, tea, once="b" * 16)
    expect(corner).to_have_text(both)
    people.page.evaluate("() => { window.idle = false; }")
    _reminds(page, lunch, says="in 9 minutes")
    expect(corner).to_have_text([*both, "Lunch, in 9 minutes"])
    people.page.evaluate("() => { window.idle = true; }")
    _reminds(page, tea, says="in 9 minutes", once="b" * 16)
    _reminds(page, lunch, says="in 8 minutes", once="c" * 16)         # comes up after it, had that come up
    expect(corner).to_have_text([*both, "Lunch, in 9 minutes", "Lunch, in 8 minutes"])
    assert people.page.evaluate("() => window.chimes") == 4


def test_what_an_empty_desk_was_shown_is_not_remembered_as_seen(people):  # noqa: F811
    """Not by a page that is loaded anew either. Mutation: it is kept in the browser: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    people.page.evaluate("() => { window.idle = true; }")
    _reminds(page, id_)
    _corner(page, "Lunch, in 10 minutes")
    people.page.evaluate("() => { Calendar.reset(); document.querySelector('.toast').remove(); }")
    page = Page(people, "bob")
    people.page.evaluate("() => { window.idle = false; }")
    _reminds(page, id_, says="in 9 minutes")
    _corner(page, "Lunch, in 9 minutes")
    assert len(_it_said(page, id_)) == 1


def test_a_line_in_the_bell_opens_its_event_where_that_is(people):  # noqa: F811
    """Weeks away, from another page of the app, and at the next of several times. What is gone is said to be gone."""
    id_ = people.save("ada", people.new("ada", "bob", when=[
        {"day": "2027-02-24", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens",
         "rule": {"every": "week", "step": 1, "days": [3], "weekStart": 1, "count": 5}}]))
    page = Page(people, "bob")
    people.page.evaluate("(id) => { Calendar.openEvent(id); }", id_)
    page.titled("Lunch")
    expect(page.window).to_contain_text("Wednesday 3 March")
    page.shut()
    later = people.save("ada", people.new("ada", "bob", title="Far away", when=[
        {"day": "2027-05-19", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}]))
    people.page.evaluate("(id) => { Calendar.openEvent(id); }", later)
    page.titled("Far away")
    page.shut()
    expect(page.event("Far away")).to_be_visible()
    people.page.evaluate("(id) => { Calendar.openEvent(id); }", str(uuid.uuid4()))
    expect(people.page.locator(".toast-message")).to_have_text("This event is gone, or you are no longer in it.")
    expect(page.window).to_have_count(0)


def test_what_begins_soon_may_come_before_the_page_knows_there_is_a_calendar(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob", started=False)
    _reminds(page, id_)
    _corner(page, "Lunch, in 10 minutes")


def test_with_the_key_locked_what_begins_soon_is_said_without_a_title(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    people.page.evaluate("() => window.lock()")
    _reminds(page, id_, says="tomorrow")
    _corner(page, "You have an event tomorrow")


def test_a_page_nobody_looks_at_says_nothing(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    people.page.evaluate("""() => Object.defineProperty(document, 'visibilityState',
        { configurable: true, get: () => window.away ? 'hidden' : 'visible' })""")
    people.page.evaluate("() => { window.away = true; }")
    _reminds(page, id_, says="in 1 hour")
    page.page.wait_for_timeout(300)
    people.page.evaluate("() => { window.away = false; }")
    _reminds(page, id_)
    _corner(page, "Lunch, in 10 minutes")


def test_somebody_who_signed_out_meanwhile_is_told_nothing_of_the_one_before(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    people.page.evaluate("""() => {
        const { api } = window.parts.bob;
        window.parts.bob.api = async (...what) => {
            const got = await api(...what);
            await new Promise((done) => { window.goOn = done; });
            return got;
        };
    }""")
    _reminds(page, id_)
    people.page.wait_for_function("() => window.goOn")
    people.page.evaluate("() => { Calendar.reset(); window.goOn(); }")
    people.page.wait_for_timeout(300)
    expect(page.page.locator(".toast")).to_have_count(0)


def test_a_moved_event_does_not_go_back_for_a_moment_while_the_page_asks(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.parts.ada.api = async (...what) => {
            const got = await api(...what);
            if (what[1].startsWith('/calendar?')) await new Promise((done) => setTimeout(done, 400));
            return got;
        };
    }""")
    _by_a_day(page, "Lunch")
    at_the_end = people.page.evaluate("""async () => {
        while (document.querySelector('.cal-held')) await new Promise(requestAnimationFrame);
        return document.querySelector('.cal-ev').getAttribute('aria-label');
    }""")
    assert "Tuesday 2 March" in at_the_end


def test_a_move_keeps_the_event_s_own_zone(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", when=[
        {"day": "2027-03-01", "clock": "10:00", "minutes": 60, "zone": "Europe/Berlin"}]))
    page = Page(people, "ada").open()
    _by_a_day(page, "Lunch")
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("2 March, 11:00 to 12:00"))
    [when] = people.read("ada", id_)["words"]["when"]
    assert (when["day"], when["clock"], when["zone"]) == ("2027-03-02", "10:00", "Europe/Berlin")


def test_whole_days_are_moved_as_whole_days(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", title="Away", when=[{"day": "2027-03-02", "days": 2, "allDay": True}]))
    page = Page(people, "ada").open()
    _by_a_day(page, "Away")
    expect(page.event("Away").first).to_have_attribute("aria-label", re.compile("3 March.* to .*4 March"))
    assert people.read("ada", id_)["words"]["when"] == [{"day": "2027-03-03", "days": 2, "allDay": True}]


@pytest.mark.parametrize("series", [False, True], ids=["with somebody", "one of a series"])
def test_a_move_that_others_or_a_series_are_in_is_seen_before_it_is_saved(people, series):  # noqa: F811
    id_ = _series(people) if series else people.save("ada", people.new("ada", "bob"))
    page = Page(people, "ada").open()
    before = people.read("ada", id_)["event"]["revision"]
    _by_a_day(page, "Every week" if series else "Lunch")
    expect(page.window).to_be_visible()
    page.titled(re.compile("^Move to Tue,? 2 Mar, 09:00\\?$"))
    assert people.read("ada", id_)["event"]["revision"] == before
    page.window.get_by_role("button", name="Move", exact=True).click()
    expect(page.event("Every week" if series else "Lunch")).to_have_attribute(
        "aria-label", re.compile("Tuesday 2 March"))
    assert people.read("ada", id_)["event"]["revision"] > before


@pytest.mark.parametrize("wide, high", [(360, 760), (1366, 768)])
def test_the_form_is_narrow_and_everything_in_it_fits(people, wide, high):  # noqa: F811
    people.save("ada", people.new("ada", "bob"))
    page = Page(people, "ada").open()
    page.page.set_viewport_size({"width": wide, "height": high})
    page.root.get_by_role("button", name="New event").click()
    content = page.window.locator(".modal-content")
    assert content.bounding_box()["width"] == min(wide, 600)
    body = page.window.locator(".modal-body")
    page.window.get_by_label("Repeat", exact=True).select_option("month-weekday")
    whole, repeat, to = [page.window.get_by_label(name, exact=True).bounding_box()
                         for name in ("Whole days", "Repeat", "To")]
    assert repeat["y"] >= to["y"] + to["height"] + 4 and repeat["width"] <= 260, "below the times, at the right"
    assert abs(repeat["x"] + repeat["width"] - (content.bounding_box()["x"] + content.bounding_box()["width"])) < 40
    assert whole["y"] + whole["height"] > repeat["y"]
    page.window.get_by_role("button", name="More options").click()
    assert body.evaluate("(one) => one.scrollWidth <= one.clientWidth")
    page.window.get_by_label("Repeat", exact=True).select_option("")
    page.page.keyboard.press("Escape")
    page.window.get_by_role("button", name="Leave", exact=True).click()
    # The three buttons of a move: as high as every other, and long words of another language below each other.
    _by_a_day(page, "Lunch")
    foot = page.window.locator(".modal-footer")
    buttons = foot.locator(".btn")
    expect(buttons).to_have_text(["Go back", "More changes", "Move"])

    def boxes():
        page.page.wait_for_function("() => document.getAnimations().every((one) => one.playState !== 'running')")
        return [{name: round(value) for name, value in one.bounding_box().items()} for one in buttons.all()]
    assert len({box["y"] for box in boxes()}) == 1
    assert all(box["height"] >= (44 if wide < 641 else 30) for box in boxes())
    foot.evaluate("""(one) => { const words = ['Zur\u00fcckgehen', 'Weitere \u00c4nderungen vornehmen',
        '\u039c\u03b5\u03c4\u03b1\u03ba\u03af\u03bd\u03b7\u03c3\u03b7'];
        [...one.querySelectorAll('.btn')].forEach((button, n) => { button.textContent = words[n]; }); }""")
    edge = content.bounding_box()
    assert all(box["x"] >= edge["x"] and box["x"] + box["width"] <= edge["x"] + edge["width"] for box in boxes())
    assert buttons.evaluate_all("(all) => all.every((one) => one.scrollWidth <= one.clientWidth + 1)")
    assert wide > 640 or len({box["y"] for box in boxes()}) > 1


def test_a_move_the_server_did_not_take_is_said_in_the_window(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    people.lose = "before"
    _by_a_day(page, "Lunch")
    expect(page.window).to_be_visible()
    expect(page.window.locator("[role=alert], .cal-error").first).not_to_be_empty()
    page.shut()
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Monday 1 March"))


def test_another_s_event_is_not_picked_up(people):  # noqa: F811
    people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    page.event("Lunch").focus()
    people.page.keyboard.press("m")
    expect(page.root.locator(".cal-held")).to_have_count(0)
    _by_a_day(page, "Lunch")
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Monday 1 March"))


def test_the_settings_change_the_page_at_once(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="Calendar settings").click()
    page.window.get_by_label("Time zone").select_option("Europe/London")
    page.window.get_by_role("button", name="Save", exact=True).click()
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("07:00 to 08:00"))


def test_what_the_server_says_changed_is_read(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    people.page.evaluate("() => { Calendar.onEvent(); Calendar.onEvent(); }")
    expect(page.event("Dinner")).to_be_visible()


def test_what_somebody_did_themselves_is_looked_at_once(people):  # noqa: F811
    """The server tells every page of theirs, this one too, and mostly before it answers."""
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    people.page.evaluate("""() => {
        const { api } = window.parts.bob;
        window.parts.bob.api = async (method, path, ...more) => {
            const got = await api(method, path, ...more);
            if (method !== 'GET' && /answer/.test(path)) Calendar.onEvent();
            return got;
        };
    }""")
    page.event("Lunch").click()
    page.titled("Lunch")
    page.asked("")
    page.window.get_by_role("button", name="Yes", exact=True).click()
    expect(page.window.get_by_role("button", name="Yes", exact=True)).to_have_attribute("aria-pressed", "true")
    people.page.wait_for_timeout(1200)                          # longer than a word of the server waits for the next
    assert len(page.asked("/calendar?")) == 1
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    people.page.evaluate("() => Calendar.onEvent()")
    page.titled("Dinner")


@pytest.mark.parametrize("how", ["told", "back in front", "the connection stands again"])
def test_the_open_window_of_an_event_follows_it(people, how):  # noqa: F811
    """As told by the server, and a phone that slept when it is looked at again."""
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    page.event("Lunch").click()
    page.titled("Lunch")
    page.window.get_by_role("button", name="Add a note").click()
    note = page.window.get_by_label("A note for the organiser (optional)")
    note.fill("Ten minutes late")
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    people.page.evaluate({
        "told": "() => Calendar.onEvent()",
        "back in front": "() => document.dispatchEvent(new Event('visibilitychange'))",
        "the connection stands again":
            "() => window.dispatchEvent(new CustomEvent('dockvault:socket', { detail: { state: 'open' } }))"}[how])
    page.titled("Dinner")
    expect(page.window.locator(".cal-news")).to_have_text("ada changed the title.")
    expect(note).to_have_value("Ten minutes late")
    page.settled()
    page.asked("/calendar/read")
    page.again()                                                # nothing is new: nothing is read of it
    assert page.asked("/calendar/read") == []


def test_the_window_over_another_page_follows_too(people):  # noqa: F811
    """A reminder opens it wherever the person is."""
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    page.event("Lunch").click()
    page.titled("Lunch")
    people.page.evaluate("() => document.getElementById('calendar-root').closest('.content-section')"
                         ".classList.remove('active')")
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    people.page.evaluate("() => Calendar.onEvent()")
    page.titled("Dinner")


# ---- where one is after saving ----

def _new(page, title, day, clock="10:00", *invited):
    page.root.get_by_role("button", name="New event").first.click()
    page.window.get_by_label("Title").fill(title)
    page.window.get_by_label("Day", exact=True).fill(day)
    page.window.get_by_label("From", exact=True).fill(clock)
    for name in invited:
        page.window.get_by_label("People", exact=True).fill(name)
        page.window.locator(".person-row", has_text=name).click()
    page.window.get_by_role("button", name="Send invitations" if invited else "Save", exact=True).click()
    expect(page.window).to_have_count(0)


def test_after_saving_the_calendar_shows_the_event_and_it_has_the_focus(people):  # noqa: F811
    """A meeting for the week after next was sent, and nothing on the page had become another one.
    Mutations: the days stay where they are, no focus, a day that is not a working day is gone to and not shown, one
    that is in sight already moves the days: caught."""
    page = Page(people, "ada").open()
    heading = page.root.locator(".cal-bar h2")
    here = heading.inner_text()
    _new(page, "This week", "2027-03-04")
    expect(page.event("This week")).to_be_focused()
    assert heading.inner_text() == here
    _new(page, "Later", "2027-03-17", "10:00", "bob")
    expect(page.event("Later")).to_be_focused()
    assert heading.inner_text() != here
    view = lambda name: page.root.get_by_role("button", name=name, exact=True)  # noqa: E731
    expect(view("Work week")).to_have_attribute("aria-pressed", "true")
    _new(page, "Race", "2027-03-20")                            # a Saturday, in the work week
    expect(page.event("Race")).to_be_focused()
    expect(view("Week")).to_have_attribute("aria-pressed", "true")
    view("Month").click()
    here = heading.inner_text()
    _new(page, "Early in April", "2027-04-02")                  # in sight below March, so it stays March
    expect(page.root.get_by_role("button", name=re.compile("^Early in April,"))).to_be_focused()
    assert heading.inner_text() == here
    view("Agenda").click()
    _new(page, "Far away", "2027-09-14")
    expect(page.root.get_by_role("button", name=re.compile("^Far away,"))).to_be_focused()


def test_one_week_of_a_series_that_was_moved_has_the_focus(people):  # noqa: F811
    _series(people, "bob")
    page = Page(people, "ada").open()
    page.event("Every week").click()
    page.window.get_by_role("button", name="Edit", exact=True).click()
    page.window.get_by_role("button", name="Go on", exact=True).click()
    page.window.get_by_label("Day", exact=True).fill("2027-03-25")
    page.window.get_by_role("button", name="Save", exact=True).click()
    page.titled("Is this bob?")
    page.window.get_by_role("button", name="Save", exact=True).click()
    expect(page.window).to_have_count(0)
    at_ = page.root.locator(".cal-ev:focus")
    expect(at_).to_contain_text("Every week")
    assert at_.get_attribute("data-at") == "2027-03-25"


def test_the_pages_messages_stand_low_while_no_window_is_open(people):  # noqa: F811
    """At the upper edge they lay over New event and the way to other days, at the lower one over a window's buttons."""
    page = Page(people, "ada").open()
    where = "() => { const r = document.querySelector('.toast').getBoundingClientRect(); return [r.top, r.bottom]; }"
    for wide in (1280, 390):
        people.page.set_viewport_size({"width": wide, "height": 800})
        _new(page, f"At {wide}", "2027-03-04", "10:00", "bob")
        expect(page.page.locator(".toast")).to_have_count(1)
        assert page.page.locator(".toast").get_attribute("data-stays") == "undefined", "a word that something is done"
        assert people.page.evaluate(where)[0] > 600
        page.event(f"At {wide}").first.click()
        page.titled(f"At {wide}")
        assert people.page.evaluate(where)[1] < 300
        page.shut()
        people.page.evaluate("() => document.querySelector('.toast').remove()")


# ---- what waits for an answer ----

def _suggests(people, name, id_, day):
    people.do(name, ANSWER, id_, {"answer": "no", "text": "", "proposes": [
        at(day, "09:00") // 1000, at(day, "10:00") // 1000]})


def _in_the_menu(page):
    return page.page.locator("#nav-calendar-count")


def _line(page):
    return page.root.locator(".cal-waits")


def test_an_invitation_is_said_above_the_days_and_in_the_menu_until_it_is_answered(people):  # noqa: F811
    """It was seen only by whoever happened to look at its week. Pressed, the calendar goes there and it opens.
    Mutations: nothing is asked for on other pages, the days stay where they are, the answer leaves the line: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[{"day": "2027-03-24", "clock": "09:00", "minutes": 60,
                                                            "zone": "Europe/Athens"}]))
    page = Page(people, "bob")
    expect(_in_the_menu(page)).to_have_text("1")
    assert page.asked("/calendar/read") == [], "no text is read for a number"
    page.open()
    expect(page.event("Lunch")).to_have_count(0)
    line = _line(page).get_by_role("button", name="1 invitation waits for your answer")
    line.click()
    page.titled("Lunch")
    expect(page.event("Lunch")).to_be_visible()
    page.window.get_by_role("button", name="Yes", exact=True).click()
    expect(_line(page)).to_be_hidden()
    expect(_in_the_menu(page)).to_be_hidden()
    page.shut()
    expect(page.event("Lunch")).to_be_focused()
    assert people.read("bob", id_)["event"]["people"]


def test_another_time_that_somebody_suggests_is_said_to_the_organiser(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", "dan", title="Budget meeting"))
    page = Page(people, "ada").open()
    expect(_line(page)).to_be_hidden()
    _suggests(people, "dan", id_, "2027-03-02")
    people.page.evaluate("() => Calendar.onEvent()")
    expect(_line(page).get_by_role("button")).to_have_text("dan suggests another time for Budget meeting")
    _suggests(people, "bob", id_, "2027-03-03")
    page.again()
    expect(_line(page).get_by_role("button")).to_have_text("bob and dan suggest another time for Budget meeting")
    _line(page).get_by_role("button").click()
    page.window.locator(".cal-suggested > li", has_text="dan").get_by_role("button", name="Take this time").click()
    page.window.get_by_role("button", name="Take this time", exact=True).last.click()
    expect(_line(page)).to_be_hidden()


# ---- who is named ----

@pytest.fixture(params=["found by a search", "not found"])
def shown(request, people, monkeypatch):  # noqa: F811
    """The words that stand for somebody whom the vault's rule on who can be found names to the others, or does not. The
    app's own title for one it does not name is taken along."""
    found = request.param == "found by a search"
    monkeypatch.setattr(settings, "directory_discovery", "prefix" if found else "exact_username")
    script = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    begins = script.index("function notNamedTitle(id)")
    people.page.add_script_tag(content=script[begins:script.index("\n}\n", begins) + 2])
    return lambda name: name if found else f"Name not shown ({people.id[name][:8]})"


def _rows(page):
    """Read in one go: the list is drawn anew when the notes are there."""
    expect(page.window.locator(".cal-person").first).to_be_visible()
    return page.page.evaluate("""() => [...document.querySelectorAll('.cal-window .cal-who')]
        .map((one) => one.textContent)""")


def test_whoever_invites_somebody_shows_themselves_and_the_others_by_the_vault_s_rule(people, shown):
    """The page called the organiser a deleted account where only a full name finds somebody. Mutation: the others in
    the event are one still: caught."""
    people.save("ada", people.new("ada", "bob", "cyd", title="Budget meeting", people_visible=True, **MARCH))
    page, cyd = Page(people, "bob").open(), shown("cyd")
    page.event("Budget meeting").click()
    assert _rows(page) == ["ada Organiser", "bob (you)", cyd]
    title = page.window.locator(".cal-person", has_text=cyd).locator("span[title]")
    if cyd == "cyd":
        expect(title).to_have_attribute("title", "cyd")
    else:
        expect(title).to_have_attribute("title", "Not named: you can't find this person in a search and they are not "
                                                 f"your contact. Account id: {people.id['cyd']}")
    page.window.get_by_role("button", name="Leave").click()
    page.window.get_by_label("Also remove all other events from ada").check()


def test_the_organiser_reads_of_nobody_as_deleted_who_has_an_account(people, shown):
    """Where only a full name finds somebody, everybody invited was a deleted account for them, and "null" where a time
    is looked for. Mutations: each of the places alone as it was: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", title="Budget meeting", **MARCH))
    _suggests(people, "cyd", id_, "2027-03-04")
    bob, cyd = shown("bob"), shown("cyd")
    page = Page(people, "ada").open()
    expect(_line(page).get_by_role("button")).to_have_text(f"{cyd} suggests another time for Budget meeting")
    page.event("Budget meeting").click()
    rows = _rows(page)
    assert (rows[0], sorted(rows[1:])) == ("ada (you) Organiser", sorted([bob, cyd]))
    page.window.get_by_role("button", name="Edit").first.click()
    expect(page.window.get_by_role("button", name=f"Take {bob} out")).to_be_visible()
    assert sorted(_rows(page)) == sorted(["ada", bob, cyd])
    page.window.get_by_role("button", name="Find a time when everybody can").click()
    who = page.window.locator(".cal-find-who b")
    expect(who).to_have_count(3)
    assert sorted(who.all_inner_texts()) == sorted(["ada", bob, cyd])
    lanes = [one.get_attribute("aria-label").split(": ")[0] for one in page.window.locator(".cal-find-lane").all()]
    assert sorted(lanes) == sorted(["ada", bob, cyd])
    page.window.get_by_role("button", name="Go back").click()
    page.window.get_by_role("button", name=f"Take {bob} out").click()
    expect(page.window.get_by_text(f"{bob} is not invited any more.")).to_be_visible()
    assert "deleted account" not in page.page.locator("body").inner_text().lower()


def test_the_sentences_of_the_window_call_nobody_deleted_who_has_an_account(people, shown):
    """The list of the people has words of its own. Mutation: only that list knows whose name is not shown: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", title="Budget meeting", **MARCH))
    people.run("bob", "desk.leave(a)", id_)
    page = Page(people, "ada").open()
    page.event("Budget meeting").click()
    expect(page.window).to_contain_text(f"{shown('bob')} has left this event.")
    expect(page.window).not_to_contain_text("deleted account")


def test_a_vote_names_people_as_the_event_does(people, shown):
    when = [{"day": day, "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"} for day in ("2027-03-02",
                                                                                              "2027-03-04")]
    id_ = people.save("ada", people.new("ada", "bob", "cyd", title="Which day", state="vote", when=when))
    for name in ("bob", "cyd"):
        people.do(name, ANSWER, id_, {"answer": "yes", "time": at("2027-03-02", "09:00") // 1000})
    page = Page(people, "ada").open()
    page.event("Which day").first.click()
    expect(page.window.locator(".cal-vote")).to_be_visible()
    page.window.locator(".cal-vote summary").first.click()
    said = page.window.locator(".cal-vote").inner_text()
    assert all(shown(name) in said for name in ("bob", "cyd")) and "Somebody" not in said


def test_several_open_a_short_list_the_soonest_first(people):  # noqa: F811
    for day, title in (("2027-03-09", "Second"), ("2027-04-07", "Third"), ("2027-03-02", "First")):
        people.save("ada", people.new("ada", "bob", title=title, when=[
            {"day": day, "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}]))
    page = Page(people, "bob").open()
    button = _line(page).get_by_role("button", name="3 invitations wait for your answer")
    rows = _line(page).get_by_role("list").get_by_role("button")
    expect(rows).to_have_count(0)
    button.press("Enter")
    expect(button).to_have_attribute("aria-expanded", "true")
    expect(rows).to_have_text([re.compile(f"^{title}") for title in ("First", "Second", "Third")])
    expect(_line(page).locator("li")).to_have_text([re.compile("from ada$")] * 3)
    expect(rows.nth(1)).to_contain_text(re.compile("Tue,? 9 Mar, 09:00"))
    page.page.keyboard.press("Tab")
    expect(rows.first).to_be_focused()
    rows.nth(2).click()
    page.titled("Third")
    page.window.get_by_role("button", name="Maybe", exact=True).click()
    expect(_line(page).get_by_role("button", name="2 invitations wait for your answer")).to_be_visible()
    page.shut()
    expect(_line(page).get_by_role("button", name="2 invitations wait for your answer")).to_be_visible()
    expect(rows).to_have_count(2)                               # it stays open for the next one


def _reads_wait(people, page):
    """The page is opened, and the events themselves do not come until `window.come(ok)`. Its line is there."""
    people.page.evaluate("""() => { const real = window.apiRequest;
        const held = new Promise((go, stop) => {
            window.come = (ok) => (ok ? go() : stop(new Error('No answer came.'))); });
        held.catch(() => {});
        window.apiRequest = async (path, ...more) => {
            if (path === '/calendar/read') await held;
            return real(path, ...more); };
        document.getElementById('calendar-section').classList.add('active');
        Calendar.openPage(); }""")
    expect(_line(page).get_by_role("button")).to_have_count(1)


def test_a_press_on_the_line_is_not_lost_while_its_events_are_read(people):  # noqa: F811
    """The line stands there before its events do, and somebody quick had to press twice. One key goes down before they
    come and up after it. Mutations: it cannot be pressed while they are read, a new button for each drawing: caught."""
    for title in ("First", "Second"):
        people.save("ada", people.new("ada", "bob", title=title))
    page = Page(people, "bob")
    _reads_wait(people, page)
    button = _line(page).get_by_role("button", name="2 invitations wait for your answer")
    rows = _line(page).get_by_role("list").get_by_role("button")
    button.press("Enter")
    expect(button).to_have_attribute("aria-expanded", "true")
    expect(rows).to_have_count(0)
    button.press("Enter")
    page.page.keyboard.down("Space")
    people.page.evaluate("() => window.come(true)")
    expect(_line(page).locator("li")).to_have_count(2)
    page.page.keyboard.up("Space")
    expect(button).to_have_attribute("aria-expanded", "true")
    expect(button).to_be_focused()
    expect(rows).to_have_count(2)


@pytest.mark.parametrize("stays", [True, False])
def test_a_single_invitation_pressed_early_opens_when_it_is_there(people, stays):  # noqa: F811
    """Unless the person has gone elsewhere meanwhile. Mutations: the press is forgotten, it opens wherever they are:
    caught."""
    people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    _reads_wait(people, page)
    button = _line(page).get_by_role("button", name="1 invitation waits for your answer")
    button.click()
    if not stays:
        page.root.get_by_role("button", name="New event").first.focus()
    people.page.evaluate("() => window.come(true)")
    if stays:
        page.titled("Lunch")
        return
    page.settled()
    expect(page.event("Lunch")).to_be_visible()
    expect(page.window).to_have_count(0)
    button.click()                                              # the next press opens it at once
    page.titled("Lunch")


def test_the_line_cannot_be_opened_when_its_events_did_not_come(people):  # noqa: F811
    """Mutation: it stays as if they were still on their way: caught."""
    people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob")
    _reads_wait(people, page)
    button = _line(page).get_by_role("button", name="1 invitation waits for your answer")
    expect(button).to_be_enabled()
    people.page.evaluate("() => window.come(false)")
    expect(button).to_be_disabled()


def test_while_the_key_is_locked_the_line_names_who_and_not_what(people):  # noqa: F811
    for title in ("Lunch", "Dinner"):
        people.save("ada", people.new("ada", "bob", title=title))
    page = Page(people, "bob").open()
    _line(page).get_by_role("button").click()
    expect(_line(page).get_by_role("list")).to_contain_text("Dinner")
    people.page.evaluate("() => window.lock()")
    rows = _line(page).get_by_role("list").get_by_role("button")
    expect(rows).to_have_text([re.compile("^An invitation")] * 2)
    expect(_line(page).locator("li")).to_have_text([re.compile("from ada$")] * 2)
    expect(page.root).not_to_contain_text("Dinner")


def test_what_waits_is_not_said_to_be_nothing_while_it_is_not_known(people):  # noqa: F811
    """No answer comes: what was known stays, and where nothing was, nothing is said."""
    people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    expect(_in_the_menu(page)).to_have_text("1")
    people.page.evaluate("() => { const real = window.apiRequest; window.apiRequest = async (path, ...more) => {"
                         " if (path === '/calendar/waiting') throw new Error('No.'); return real(path, ...more); }; }")
    page.again()
    expect(_in_the_menu(page)).to_have_text("1")
    expect(_line(page).get_by_role("button")).to_have_count(1)
    assert people.page.evaluate("() => window.said") == []


def test_an_event_changed_many_times_over_makes_no_page_look_as_often(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    page = Page(people, "bob").open()
    page.asked("/calendar?")
    people.page.evaluate("() => Calendar.onEvent()")
    people.page.wait_for_function("() => window.asked.some(([, , path]) => path.startsWith('/calendar?'))")
    page.settled()
    page.asked("/calendar?")
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    for _ in range(4):
        people.page.evaluate("() => Calendar.onEvent()")
        people.page.wait_for_timeout(400)
    assert page.asked("/calendar?") == []
    expect(page.event("Dinner")).to_be_visible(timeout=9000)    # the last change is read, a moment later
    assert len(page.asked("/calendar?")) == 1


# ---- what is remembered, and signing out ----

def test_signing_out_leaves_nothing_on_the_page_and_no_word_in_the_browser(people):  # noqa: F811
    people.save("ada", people.new("ada", "bob", text="The marked word", icon="lunch"))
    page = Page(people, "ada").open()
    page.event("Lunch").click()
    page.titled("Lunch")
    people.page.evaluate("() => Calendar.reset()")
    expect(page.window).to_have_count(0)
    expect(page.root).to_be_empty()
    assert people.page.evaluate("() => document.getElementById('nav-calendar').style.display") == "none"
    whole = people.page.evaluate(WHOLE)
    assert not [word for word in ("Lunch", "The marked word", "cal-its-icon") if word in whole]
    kept = people.page.evaluate("() => ({ ...localStorage })")
    assert list(kept) == [f"dv-calendar-seen:{people.id['ada']}"]
    uuid, mark = r"[0-9a-f-]{36}", "[0-9a-f]{32}"
    rows = json.loads(*kept.values())
    assert rows
    for name, value in rows:
        assert re.fullmatch(f"(event|list) {uuid}( {uuid})*|(key|from) {uuid} {uuid}|own {uuid}", name), name
        if isinstance(value, list):
            assert re.fullmatch(mark, value[1]) and value[2:] == ([0] if name.startswith("event ") else []), value
        else:
            assert all(re.fullmatch("[0-9a-f]{96}|", one) for hashes in value.values()
                       for one in (hashes if isinstance(hashes, list) else [hashes])), value


def test_a_later_sign_in_still_knows_whose_key_was_taken(people):  # noqa: F811
    people.w.rule("nobody")
    page = Page(people, "ada").open()

    def write(title):
        page.root.get_by_role("button", name="New event").click()
        page.window.get_by_label("Title").fill(title)
        page.window.get_by_label("People", exact=True).fill("bob")
        page.window.locator(".person-row", has_text="bob").click()
        page.window.get_by_role("button", name="Send invitations").click()
    write("First")
    page.titled("Is this bob?")
    page.window.get_by_role("button", name="Save", exact=True).click()
    expect(page.event("First")).to_be_visible()
    expect(page.window).to_have_count(0)
    people.page.evaluate("() => Calendar.reset()")
    page = Page(people, "ada").open()
    write("Second")
    expect(page.event("Second")).to_be_visible()                        # and nothing was asked again


def test_two_pages_of_one_person_do_not_take_back_what_the_other_saw(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    expect(Page(people, "ada").open().event("Lunch")).to_be_visible()
    people.page.evaluate("() => Calendar.reset()")
    place = f"dv-calendar-seen:{people.id['ada']}"
    rows = dict(people.page.evaluate("(place) => JSON.parse(localStorage.getItem(place))", place))
    [name] = [name for name in rows if name.startswith("event") and id_ in name]
    page = Page(people, "ada").open()
    # The other page has seen the ninth state of it, and somebody's key.
    rows[name], rows["key a b"] = [9, "f" * 32], {"yes": ""}
    people.page.evaluate("([place, rows]) => localStorage.setItem(place, JSON.stringify(rows))",
                         [place, [list(one) for one in rows.items()]])
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    page.again()
    expect(page.event("Dinner")).to_be_visible()
    people.page.evaluate("() => Calendar.reset()")
    after = dict(people.page.evaluate("(place) => JSON.parse(localStorage.getItem(place))", place))
    assert (after[name], after["key a b"]) == ([9, "f" * 32], {"yes": ""})
    Page(people, "ada").open().event("Dinner").click()
    expect(people.page.locator(".cal-window")).to_contain_text("older")


def test_what_was_just_seen_is_kept_and_the_oldest_goes(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    place = f"dv-calendar-seen:{people.id['ada']}"
    people.page.evaluate("""([place]) => localStorage.setItem(place, JSON.stringify(
        Array.from({ length: 4000 }, (_, n) => [`event a ${n}`, [1, 'f'.repeat(32)]])))""", [place])
    Page(people, "ada")
    rows = people.page.evaluate("""async (place) => {
        Calendar.openPage();
        while (!document.querySelector('.cal-ev')) await new Promise(requestAnimationFrame);
        Calendar.reset();                                       // at once: nothing waits for a timer
        return JSON.parse(localStorage.getItem(place)).map(([name]) => name);
    }""", place)
    assert len(rows) == 4000 and any(id_ in name for name in rows[-3:])
    assert "event a 0" not in rows and "event a 3999" in rows


def test_where_the_browser_keeps_nothing_the_page_works(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    people.page.evaluate("""() => {
        const no = () => { throw new Error('No storage here.'); };
        Object.defineProperty(window, 'localStorage', { value: { getItem: no, setItem: no } });
    }""")
    page = Page(people, "ada").open()
    expect(page.event("Lunch")).to_be_visible()
    people.page.evaluate("() => Calendar.reset()")
    expect(page.root).to_be_empty()


@pytest.mark.parametrize("what", ["Calendar.start", "Calendar.openPage"])
def test_an_answer_that_comes_after_signing_out_draws_nothing(people, what):  # noqa: F811
    wrong = []
    people.page.on("pageerror", lambda error: wrong.append(str(error)))
    Page(people, "ada")
    if what == "Calendar.start":
        people.page.evaluate("() => Calendar.reset()")
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.parts.ada.api = async (...what) => {
            const got = await api(...what);
            await new Promise((done) => { window.go = done; });
            return got;
        };
    }""")
    people.page.evaluate(f"() => {{ {what}(); }}")
    people.page.wait_for_function("() => window.go")
    people.page.evaluate("() => { Calendar.reset(); window.go(); }")
    people.page.wait_for_timeout(100)
    expect(people.page.locator("#calendar-root")).to_be_empty()
    assert people.page.evaluate("() => document.getElementById('nav-calendar').style.display") == "none"
    assert wrong == []
