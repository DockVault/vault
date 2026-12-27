"""A person's own kinds of events (static/js/calendar_kinds.js, kinds() and keepKinds() of calendar_desk.js): a name and
a colour that only they see, in the event's window, in the settings and on the page.
"""
import base64
import re

import pytest
from _calendar_people import plain, r, w, world  # noqa: F401
from playwright.sync_api import expect
from test_ui_calendar_page import Page, browser_context_args, people  # noqa: F401
from test_ui_calendar_window import _series

ADD = "desk.keepKinds(CalendarKinds.added(a), b)"
GIVE = "desk.keepKinds(CalendarKinds.given(a, b))"
WORK, HOME = {"name": "Interviews", "colour": "plum"}, {"name": "Home", "colour": "amber"}


def _kinds(people, name):  # noqa: F811
    return people.run(name, "desk.kinds()")


def _why(people, name, work, *args):  # noqa: F811
    from _calendar_people import Failed
    with pytest.raises(Failed) as failed:
        people.run(name, work, *args)
    return failed.value.why


# ---- the desk ----

def test_kinds_are_kept_encrypted_and_for_their_person_alone(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    assert _kinds(people, "ada")["words"] == {"kinds": [], "of": {}}
    people.run("ada", ADD, [WORK, HOME])
    sheet = people.run("ada", GIVE, id_, "b")
    assert sheet["words"] == {"kinds": [{"id": "a", **WORK}, {"id": "b", **HOME}], "of": {id_: "b"}}
    again = _kinds(people, "ada")
    assert (sheet["book"]["revision"], sheet["book"]["text_sha384"]) == (2, sheet["sha384"])
    assert (again["words"], again["book"]["revision"], again["doubts"]) == (sheet["words"], 2, [])
    assert again["sha384"] == again["book"]["text_sha384"] == sheet["sha384"]
    assert _kinds(people, "bob")["words"] == {"kinds": [], "of": {}}
    sent = [body for _, method, path, body in people.page.evaluate("() => window.asked")
            if (method, path) == ("PUT", "/calendar/book")]
    assert len(sent) == 2 and "Interviews" not in str(sent) and id_ not in str(sent)


def test_a_change_is_made_of_what_another_page_saved_meanwhile(people):  # noqa: F811
    people.run("ada", ADD, [WORK])
    # The other page saves between this one's reading and saving.
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        let first = true;
        window.parts.ada.api = async (method, path, body) => {
            if (first && method === 'PUT') {
                first = false;
                await window.other.keepKinds(CalendarKinds.added([{ name: 'Home', colour: 'amber' }]));
            }
            return api(method, path, body);
        };
        const { api: _, ...rest } = window.parts.ada;
        window.other = CalendarDesk.make({ ...rest, api });
        window.desks.ada = CalendarDesk.make({ ...rest, api: (...what) => window.parts.ada.api(...what) });
    }""")
    people.run("ada", ADD, [{"name": "Third", "colour": "rose"}])
    assert [(one["id"], one["name"]) for one in _kinds(people, "ada")["words"]["kinds"]] == [
        ("a", "Interviews"), ("b", "Home"), ("c", "Third")]


def test_a_kind_that_is_gone_is_given_to_nothing(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    people.run("ada", ADD, [WORK])
    assert people.run("ada", GIVE, id_, "z")["words"]["of"] == {}
    people.run("ada", GIVE, id_, "a")
    assert people.run("ada", GIVE, id_, "")["words"]["of"] == {}


def test_an_event_that_is_gone_goes_with_a_later_save_and_not_when_nobody_answers(people):  # noqa: F811
    stays, goes = (people.save("ada", people.new("ada")) for _ in range(2))
    people.run("ada", ADD, [WORK])
    people.run("ada", GIVE, stays, "a")
    people.run("ada", GIVE, goes, "a")
    people.do("ada", "desk.readOne(a).then((s) => desk.remove(s, b))", goes)
    people.page.evaluate("""() => {
        const { api, ...rest } = window.parts.ada;
        window.deaf = CalendarDesk.make({ ...rest, api: async (method, path, body) => {
            if (path === '/calendar/read') throw new Error('No answer came.');
            return api(method, path, body);
        } });
    }""")
    people.run("ada", "window.deaf.keepKinds(CalendarKinds.added(a))", [HOME])
    assert set(_kinds(people, "ada")["words"]["of"]) == {stays, goes}
    people.run("ada", ADD, [HOME])
    assert set(_kinds(people, "ada")["words"]["of"]) == {stays}


def test_kinds_that_cannot_be_opened_are_not_written_over_unasked(people):  # noqa: F811
    people.run("ada", ADD, [WORK])
    people.new_key("ada")
    assert _kinds(people, "ada")["why"] == "no_key"
    assert _why(people, "ada", ADD, [HOME]) == "kinds"
    assert people.run("ada", ADD, [HOME], True)["words"]["kinds"] == [{"id": "a", **HOME}]
    people.page.evaluate("() => { window.spare = window.has.ada; window.has.ada = null; }")
    assert _kinds(people, "ada")["why"] == "locked"
    assert _why(people, "ada", ADD, [HOME], True) == "locked"


@pytest.mark.parametrize("empty", [False, True], ids=["an older text", "none at all"])
def test_an_older_state_of_them_is_seen_and_not_written_over_unasked(people, empty):  # noqa: F811
    old = _kinds(people, "ada")["book"]
    people.run("ada", ADD, [WORK])
    if not empty:
        old = _kinds(people, "ada")["book"]
        people.run("ada", ADD, [HOME])
    people.change = lambda answer: old if isinstance(answer, dict) and "work_from" in answer else answer
    assert [one["what"] for one in _kinds(people, "ada")["doubts"]] == ["older"]
    assert _why(people, "ada", ADD, [HOME]) == "kinds"


def test_a_save_without_an_answer_is_looked_for(people):  # noqa: F811
    people.page.evaluate("""() => {
        const { api, ...rest } = window.parts.ada;
        window.lose = null;
        window.desks.ada = CalendarDesk.make({ ...rest, api: async (method, path, body) => {
            if (method !== 'PUT' || !window.lose) return api(method, path, body);
            if (window.lose === 'after') await api(method, path, body);
            throw new Error('No answer came.');
        } });
    }""")
    people.page.evaluate("() => { window.lose = 'after'; }")
    people.run("ada", ADD, [WORK])
    people.page.evaluate("() => { window.lose = 'before'; }")
    from _calendar_people import Failed
    with pytest.raises(Failed):
        people.run("ada", ADD, [HOME])
    assert len(_kinds(people, "ada")["words"]["kinds"]) == 1


# ---- on the page ----

def _is(page, title, colour):
    expect(page.event(title).first).to_have_class(re.compile(f"cal-k-{colour}"))


def test_a_kind_is_made_in_the_event_s_window_and_seen_in_the_week(people):  # noqa: F811
    people.save("bob", people.new("bob", "ada"))
    page = Page(people, "ada").open()
    _is(page, "Lunch", "teal")
    page.event("Lunch").click()
    kind = page.window.get_by_label("Category", exact=True)
    kind.select_option("+")
    page.titled("New category")
    page.window.get_by_role("button", name="Add", exact=True).click()
    expect(page.window).to_contain_text("Give it a name.")
    page.window.get_by_label("Name of the category").fill("Interviews")
    page.window.get_by_label("Colour").select_option("plum")
    page.window.get_by_role("button", name="Add", exact=True).click()
    page.titled("Lunch")
    expect(kind).to_have_value("a")
    expect(page.window).to_contain_text("Saved.")
    page.shut()
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Interviews"))
    _is(page, "Lunch", "plum")
    assert _kinds(people, "bob")["words"]["kinds"] == []
    page.event("Lunch").click()
    kind.select_option("")
    expect(page.window).to_contain_text("Saved.")
    page.shut()
    _is(page, "Lunch", "teal")


def test_going_back_from_another_kind_changes_nothing(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    page.event("Lunch").click()
    kind = page.window.get_by_label("Category", exact=True)
    kind.select_option("+")
    page.page.keyboard.press("Escape")
    page.titled("Lunch")
    expect(kind).to_have_value("")
    assert _kinds(people, "ada")["book"]["revision"] == 0


def test_a_new_event_gets_its_kind_with_it(people):  # noqa: F811
    people.run("ada", ADD, [WORK, HOME])
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill("At home")
    page.window.get_by_role("button", name="More options").click()
    page.window.get_by_label("Category", exact=True).select_option("Home")
    page.window.get_by_role("button", name="Save", exact=True).click()
    expect(page.event("At home")).to_have_class(re.compile("cal-k-amber"))


def test_the_category_goes_with_an_event_whose_passphrase_locked_meanwhile(people):  # noqa: F811
    """The categories are not on the page any more then, and are read again only after the save. Mutation: they are
    asked for the moment it is saved: caught."""
    people.run("ada", ADD, [WORK])
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_label("Title").fill("Dentist")
    page.window.get_by_role("button", name="More options").click()
    page.window.get_by_label("Category", exact=True).select_option("Interviews")
    people.page.evaluate("""() => { window.lock(); const real = window.apiRequest;
        window.apiRequest = (path, options) => (path === '/calendar/book' && options.method === 'GET' && !window.late
            ? new Promise((go) => { window.late = () => go(real(path, options)); }) : real(path, options)); }""")
    page.window.get_by_role("button", name="Save", exact=True).click()
    expect(page.window).to_have_count(0)
    people.page.evaluate("() => window.late()")
    expect(page.event("Dentist")).to_have_attribute("aria-label", re.compile("Interviews"))


def test_a_second_category_made_in_one_form_is_offered_another_colour(people):  # noqa: F811
    """Mutation: the form goes by the categories there were when it was opened: caught."""
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="New event").click()
    page.window.get_by_role("button", name="More options").click()
    colours = []
    for name in ("Interviews", "Home"):
        page.window.get_by_label("Category", exact=True).select_option("+")
        page.titled("New category")
        colours.append(page.window.get_by_label("Colour").input_value())
        page.window.get_by_label("Name of the category").fill(name)
        page.window.get_by_role("button", name="Add", exact=True).click()
        page.titled("New event")
    assert len(set(colours)) == 2


def test_one_time_of_a_series_goes_by_the_series(people):  # noqa: F811
    people.run("ada", ADD, [WORK, HOME])
    id_ = _series(people)
    people.run("ada", GIVE, id_, "a")
    page = Page(people, "ada").open()
    page.event("Every week").focus()
    for key in ("m", "ArrowRight", "Enter"):
        people.page.keyboard.press(key)
    page.window.get_by_role("button", name="More changes").click()
    expect(page.window.get_by_label("Category", exact=True)).to_have_value("a")
    expect(page.window.get_by_label("Category", exact=True)).to_be_visible()       # what is set is not hidden
    page.window.get_by_role("button", name="Save", exact=True).click()
    expect(page.event("Every week")).to_have_attribute("aria-label", re.compile("Tuesday 2 March"))
    _is(page, "Every week", "plum")
    assert _kinds(people, "ada")["words"]["of"] == {id_: "a"}
    page.event("Every week").click()
    page.window.get_by_label("Category", exact=True).select_option("Home")
    expect(page.window).to_contain_text("Saved.")
    assert _kinds(people, "ada")["words"]["of"] == {id_: "b"}


def _settings(page):
    page.root.get_by_role("button", name="Calendar settings").click()
    page.titled("Calendar settings")
    expect(page.window.get_by_text("Your categories")).to_be_visible()
    return page.window


def test_the_settings_change_take_out_and_add_kinds(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    page = Page(people, "ada").open()
    people.run("ada", ADD, [WORK, HOME])
    people.run("ada", GIVE, id_, "a")
    page.again()
    _is(page, "Lunch", "plum")
    box = _settings(page)
    names, save = box.get_by_label("Name of the category"), box.get_by_role("button", name="Save", exact=True)
    names.nth(0).fill("Talks")
    box.get_by_label("Colour").nth(0).select_option("rose")
    box.get_by_role("button", name="Remove Home").click()
    expect(names).to_have_count(1)
    expect(names).to_be_focused()
    box.get_by_role("button", name="Add a category").click()
    expect(names.nth(1)).to_be_focused()
    save.click()
    expect(box).to_contain_text("Give each category a name.")
    names.nth(1).fill("Travel")
    save.click()
    expect(page.window).to_have_count(0)
    _is(page, "Lunch", "rose")
    words = _kinds(people, "ada")["words"]
    assert [(one["id"], one["name"], one["colour"]) for one in words["kinds"]] == [
        ("a", "Talks", "rose"), ("b", "Travel", "blue")]
    box = _settings(page)
    box.get_by_role("button", name="Remove Talks").click()
    save.click()
    expect(page.window).to_have_count(0)
    assert _kinds(people, "ada")["words"]["of"] == {}
    _is(page, "Lunch", "teal")


def test_a_name_and_a_colour_are_changed_each_alone(people):  # noqa: F811
    people.run("ada", ADD, [WORK, HOME])
    page = Page(people, "ada").open()
    box = _settings(page)
    box.get_by_label("Name of the category").nth(0).fill("Talks")
    box.get_by_label("Colour").nth(1).select_option("rose")
    box.get_by_role("button", name="Save", exact=True).click()
    expect(page.window).to_have_count(0)
    assert [(one["name"], one["colour"]) for one in _kinds(people, "ada")["words"]["kinds"]] == [
        ("Talks", "plum"), ("Home", "rose")]


def test_settings_that_leave_the_kinds_alone_save_none(people):  # noqa: F811
    people.run("ada", ADD, [WORK])
    page = Page(people, "ada").open()
    _settings(page).get_by_role("button", name="Save", exact=True).click()
    expect(page.window).to_have_count(0)
    assert _kinds(people, "ada")["book"]["revision"] == 1


def test_there_are_twelve_at_most(people):  # noqa: F811
    people.run("ada", ADD, [{"name": f"Kind {n}", "colour": "blue"} for n in range(11)])
    page = Page(people, "ada").open()
    box = _settings(page)
    more = box.get_by_role("button", name="Add a category")
    more.click()
    expect(more).to_be_hidden()
    box.get_by_role("button", name="Remove Kind 3").click()
    expect(more).to_be_visible()


def test_locked_kinds_are_unlocked_in_the_settings(people):  # noqa: F811
    people.run("ada", ADD, [WORK])
    page = Page(people, "ada")
    people.page.evaluate("() => { window.lock(); window.spare = window.has.ada; window.has.ada = null; }")
    page.open()
    box = _settings(page)
    expect(box.get_by_label("Name of the category")).to_have_count(0)
    people.page.evaluate("() => { window.has.ada = window.spare; }")
    box.get_by_role("button", name="Unlock").click()
    expect(box.get_by_label("Name of the category")).to_have_value("Interviews")


def test_kinds_that_cannot_be_opened_are_begun_anew_only_by_saying_so(people):  # noqa: F811
    people.run("ada", ADD, [WORK])
    people.new_key("ada")
    page = Page(people, "ada").open()
    box = _settings(page)
    expect(box).to_contain_text("They cannot be opened here.")
    box.get_by_role("button", name="Save", exact=True).click()
    expect(page.window).to_have_count(0)
    assert _kinds(people, "ada")["why"] == "no_key"
    box = _settings(page)
    box.get_by_role("button", name="Begin anew").click()
    expect(box).to_contain_text("the ones there were are lost")
    box.get_by_role("button", name="Add a category").click()
    box.get_by_label("Name of the category").fill("Home")
    box.get_by_role("button", name="Save", exact=True).click()
    expect(page.window).to_have_count(0)
    assert [one["name"] for one in _kinds(people, "ada")["words"]["kinds"]] == ["Home"]


def test_kinds_a_newer_page_wrote_are_not_offered_to_be_begun_anew(people):  # noqa: F811
    people.run("ada", ADD, [WORK])

    def newer(answer):
        if isinstance(answer, dict) and "working_days" in answer and answer.get("key"):
            raw = base64.b64decode(answer["key"])
            answer.update(key=base64.b64encode(raw[:7] + b"\x82" + raw[8:]).decode(), key_sha384="ab" * 48)
        return answer
    people.change = newer
    box = _settings(Page(people, "ada").open())
    expect(box).to_contain_text("They were written by a newer version of this page. Reload the page.")
    expect(box.get_by_role("button", name="Begin anew")).to_have_count(0)


def test_an_older_state_is_shown_as_one_in_the_settings_and_chosen_nowhere(people):  # noqa: F811
    people.save("ada", people.new("ada"))
    people.run("ada", ADD, [WORK])
    old = _kinds(people, "ada")["book"]
    people.run("ada", ADD, [HOME])
    page = Page(people, "ada").open()
    people.page.evaluate("""([old]) => {
        const { api } = window.parts.ada;
        window.parts.ada.api = async (method, path, body) => (
            method === 'GET' && path === '/calendar/book' ? old : api(method, path, body));
    }""", [old])
    page.again()
    page.event("Lunch").click()
    page.titled("Lunch")
    expect(page.window.get_by_label("Others see me as")).to_be_visible()
    expect(page.window.get_by_label("Category", exact=True)).to_have_count(0)
    page.shut()
    box = _settings(page)
    expect(box).to_contain_text("The vault shows an older state of them")
    box.get_by_role("button", name="Go on with this state").click()
    expect(box.get_by_label("Name of the category")).to_have_value("Interviews")
    assert page.window.evaluate("box => box.contains(document.activeElement)"), "the pressed button is gone"


def test_an_answer_that_comes_late_does_not_bring_back_other_kinds(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    people.run("ada", ADD, [WORK, HOME])
    people.run("ada", GIVE, id_, "a")
    page = Page(people, "ada").open()
    _is(page, "Lunch", "plum")
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        let first = true;
        window.parts.ada.api = async (method, path, body) => {
            const got = await api(method, path, body);
            if (first && path === '/calendar/book') {
                first = false;
                await new Promise((done) => { window.go = done; });
            }
            return got;
        };
        Calendar.onEvent();
    }""")
    people.page.wait_for_function("() => window.go")
    people.run("ada", GIVE, id_, "b")
    page.again()
    _is(page, "Lunch", "amber")
    people.page.evaluate("() => window.go()")
    people.page.wait_for_timeout(200)
    _is(page, "Lunch", "amber")


def test_locked_while_nobody_answers_no_kind_is_shown(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    people.run("ada", ADD, [WORK])
    people.run("ada", GIVE, id_, "a")
    page = Page(people, "ada").open()
    _is(page, "Lunch", "plum")
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.parts.ada.api = async (method, path, body) => {
            if (path === '/calendar/book') throw new Error('No answer came.');
            return api(method, path, body);
        };
        window.has.ada = null;
        window.lock();
    }""")
    page.event("Busy").click()
    expect(page.window.get_by_label("Others see me as")).to_be_visible()
    assert "Interviews" not in people.page.content()


def test_nothing_of_the_kinds_stays_on_the_page_when_the_key_is_locked(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    people.run("ada", ADD, [WORK])
    people.run("ada", GIVE, id_, "a")
    page = Page(people, "ada").open()
    expect(page.event("Lunch")).to_have_attribute("aria-label", re.compile("Interviews"))
    people.page.evaluate("() => { window.has.ada = null; window.lock(); }")
    expect(page.event("Busy")).to_be_visible()
    page.settled()
    assert "Interviews" not in people.page.content()
