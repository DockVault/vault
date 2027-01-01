"""Calendars in a compliance case, in a real browser (static/js/compliance.js): the auditor finds a person's calendar
beside their vaults and asks for it; the approver reads whose calendar it is; the auditor reads a month of it in the
workspace, an event that only its people can open too, and what was written with an answer, and exports the calendar;
the person sees on Access to my vaults that it was read and exported. Then a phone, one screen at a time, and a narrowing.

The events are written into the stack's database as a page and the server would leave them, their texts sealed here.
Waits are on state, never on time (the timing rules of the browser tests).
"""
import base64
import io
import json
import os
import re
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Browser, expect

import calendar_reference as ref
from _account_change_helpers import in_api_container, psql
from _auditor_helpers import forget_grants, grant_right, new_auditor_account, two_admins
from _owner_notice_helpers import approved_case, forget_cases, owner_with_vault
from conftest import BASE_URL, new_codes_from_the_host, personal
from test_ui_compliance import (
    JUSTIFICATION, NOTE, PHONE, _close, _compliance, _confirm_dialog, _errors, _fits, _login, _page, _step_up, _tab)

pytestmark = pytest.mark.ui

# Where the person signs in, also while BASE_URL is the administration's address (conftest.OWN_BROWSER_CONTEXT).
WEB_ADDRESS = BASE_URL

NOW = datetime.now(timezone.utc)
HERE = NOW.replace(day=10, hour=9, minute=0, second=0, microsecond=0)
NEXT = (HERE.replace(day=1) + timedelta(days=40)).replace(day=10, hour=0)
WORDS = dict(title="", text="", place="", icon="", when=[], times=[], months=None, all_day=False, people_visible=True,
             may_propose=True, state="planned", vote_ends=None, people=None, series=None, replaces=None, asked=1,
             along=None, beside=[])

SEED = """
import base64, json, uuid
from datetime import datetime, timedelta
from app.core import models as m
from app.core.database import SessionLocal
from app.core.security import seal_item_key
given = json.loads({given!r})
db = SessionLocal()
moment = lambda s: datetime(1970, 1, 1) + timedelta(seconds=s)
def copy(kind, id_, text, key):
    db.add(m.ItemKeyCopy(kind=kind, item_id=id_, number=1, holder="server", sealed_key=seal_item_key(
        base64.b64decode(key), text, kind=kind, item_id=id_, number=1, holder="server")))
for e in given["events"]:
    id_, by, text = uuid.UUID(e["id"]), uuid.UUID(e["by"]), base64.b64decode(e["text"])
    start, end = moment(e["times"][0][0]), moment(e["times"][-1][1])
    db.add(m.CalendarEvent(id=id_, organiser_id=by, made_by=by, revision=1, readers=e["readers"], sealed_text=text,
                           text_sha384="0" * 96, month_from=start.year * 100 + start.month,
                           month_to=end.year * 100 + end.month, changed_at=datetime.utcnow(), all_day=e["all_day"],
                           people_visible=e["visible"]))
    db.flush()
    db.add_all([m.CalendarTime(event_id=id_, starts_at=moment(a), ends_at=moment(b), what=w)
                for a, b, w in e["times"] if e["told"]])
    db.add_all([m.CalendarPerson(event_id=id_, user_id=uuid.UUID(who), added_at=datetime.utcnow())
                for who in e["people"]])
    if e["readers"] == "server":
        copy("event", id_, text, e["key"])
db.flush()
for a in given["answers"]:
    id_, note = uuid.UUID(a["id"]), base64.b64decode(a["text"])
    db.add(m.CalendarAnswer(id=id_, event_id=uuid.UUID(a["event"]), user_id=uuid.UUID(a["by"]), answer=a["answer"],
                            revision=a["revision"], number=1, time_at=moment(-1), readers="server", sealed_note=note,
                            sealed_organiser_key="k", organiser_key_sha384="0", sealed_own_key="k",
                            own_key_sha384="0", sender_key="s"))
    copy("answer", id_, note, a["key"])
db.commit()
"""


def _sealed(kind, words, by, thing, copies, number=1):
    key = os.urandom(32)
    block = ref.make_block(kind, ref.spell(words), copies=copies, saved_at=0)
    text = ref.seal_text(key, block, by, thing, number, blob_id=os.urandom(16), nonce=os.urandom(12))
    return {"text": base64.b64encode(text).decode(), "key": base64.b64encode(key).decode()}


def _event(by, *people, at, long=timedelta(hours=1), readers="server", told=True, **words):
    """``told``: the vault knows its times, and not its months alone."""
    id_, start = str(uuid.uuid4()), int(at.timestamp())
    said = {**WORDS, "times": [[start, start + int(long.total_seconds()), 0]], **words}
    return {"id": id_, "by": by, "people": [by, *people], "times": said["times"], "readers": readers,
            "all_day": said["all_day"], "visible": said["people_visible"], "told": told,
            **_sealed("event", said, by, id_, 1 if readers == "server" else 0)}


def _answer(event, by, answer, text, revision=1):
    id_ = str(uuid.uuid4())
    words = dict(answer=answer, time=-1, revision=revision, to=None, text=text, proposes=None)
    return {"id": id_, "event": event["id"], "by": by, "answer": answer, "revision": revision,
            **_sealed("note", words, by, event["id"], 1)}


@pytest.fixture(scope="module")
def world(admin):
    with two_admins(admin) as admins:
        uma, uma_c, codes = new_auditor_account(admin)
        grant_right(admins, uma["id"])
        olga, olga_c, vid = owner_with_vault(admin)
        otto = admin.create_user()
        made = []
        budget = _event(otto["id"], olga["id"], at=HERE, title="Budget", text="Bring the figures", place="Room 4")
        closed = _event(otto["id"], olga["id"], at=HERE + timedelta(days=1), readers="nobody", title="Not for you")
        quiet = _event(otto["id"], olga["id"], at=HERE + timedelta(days=2), title="Farewell", people_visible=False)
        away = _event(olga["id"], at=NEXT, long=timedelta(days=2), title="Away", all_day=True)
        given = {"events": [budget, closed, quiet, away],
                 "answers": [_answer(budget, olga["id"], "maybe", "I may be late")]}
        try:
            in_api_container(SEED.format(given=json.dumps(given)))
            yield {"admins": admins, "uma": uma, "uma_c": uma_c, "codes": codes, "olga": olga, "otto": otto,
                   "vid": vid, "budget": budget, "closed": closed, "quiet": quiet, "away": away, "cases": made}
        finally:
            forget_cases(made, [vid])
            forget_grants(uma["id"])
            for u in (olga, otto):
                try:
                    admin.delete_user(u["id"])
                except Exception:  # noqa: BLE001 -- best-effort cleanup
                    pass


@pytest.fixture(autouse=True)
def _codes_for_one_more_test(world):
    """The accounts of ``world`` give one of ten codes for each step. On a personal vault each of their sign-ins at the
    administration takes one more, so there those who have few left get new ones from the host, in the same list."""
    if not personal():
        return
    (ada, _c, ada_codes), (bob, _d, bob_codes) = world["admins"]["ada"], world["admins"]["bob"]
    for account, codes in ((ada, ada_codes), (bob, bob_codes), (world["uma"], world["codes"])):
        if len(codes) < 6:
            codes[:] = new_codes_from_the_host(account["_username"])


def _row(page, event):
    return page.locator(f'.cmp-calendar-event[data-event-id="{event["id"]}"]')


def test_a_calendar_is_asked_for_approved_and_read(browser: Browser, world):
    uma, codes, olga, otto = world["uma"], world["codes"], world["olga"], world["otto"]
    bob, _bob_c, bob_codes = world["admins"]["bob"]
    # West of UTC, where a whole day begins on the day before.
    u, b, o = (_page(browser, "v2", at=at, timezone_id="America/New_York")
               for at in (BASE_URL, BASE_URL, WEB_ADDRESS))
    try:
        # Asked for: by itself it is read, never held; the preview says what the person will be told.
        _login(u, uma, codes)
        _compliance(u)
        u.locator(".cmp-new-case").click()
        sheet = u.locator("#cmp-new-case.active")
        sheet.locator("select").nth(0).select_option("internal_investigation")
        sheet.locator("select").nth(1).select_option("legal_obligation")
        sheet.locator("textarea").nth(0).fill(JUSTIFICATION)
        sheet.locator("textarea").nth(1).fill(NOTE)
        sheet.locator(".cmp-pick-row input").fill(olga["_username"])
        sheet.locator(".cmp-pick").click()
        calendar = sheet.locator(f'.cmp-vault-picker input[data-picks="person_events:{olga["id"]}"]')
        expect(calendar).to_be_visible(timeout=15000)
        expect(sheet.locator(".cmp-check", has_text="Their calendar")).to_contain_text("4 events")
        calendar.check()
        hold = sheet.locator(".cmp-check", has_text="Place a legal hold").locator("input")
        expect(hold).to_be_disabled()
        expect(sheet.locator(".cmp-new-summary")).to_contain_text(
            f"asks to read the calendar of {olga['_username']} for")
        expect(sheet.locator(".cmp-preview")).to_contain_text("Each time a calendar is read it is listed")
        sheet.locator(f'.cmp-picked-row[data-picked="person_events:{olga["id"]}"] button').click()
        expect(calendar).not_to_be_checked()
        calendar.check()
        sheet.locator(f'.cmp-vault-picker input[data-vault-id="{world["vid"]}"]').check()
        sheet.locator(".cmp-check", has_text="Allow exports").locator("input").check()
        expect(sheet.locator(".cmp-preview")).to_contain_text("Every file opened, and each time a calendar is read,")
        sheet.locator(".cmp-send").scroll_into_view_if_needed()
        sheet.locator(".cmp-send").click()
        _step_up(u, uma, codes)
        head = u.locator(".cmp-case .cmp-case-head .cmp-status")
        expect(head).to_have_attribute("data-status", "pending", timeout=15000)
        case_id = u.locator(".cmp-case").get_attribute("data-case-id")
        world["cases"].append(case_id)

        # bob reads whose calendar, and approves.
        _login(b, bob, bob_codes)
        _compliance(b)
        b.locator(f'.cmp-case-row[data-case-id="{case_id}"]').click()
        expect(b.locator(".cmp-case-calendars")).to_contain_text(olga["_username"], timeout=15000)
        expect(b.locator(".cmp-summary-line")).to_contain_text(
            "to read and export the calendar of " + olga["_username"])
        b.locator(".cmp-approve").click()
        whose = olga["_username"]
        expect(b.locator("#confirm-modal.active")).to_contain_text(
            f"open the files in 1 vault of {whose}, and can read the calendar of {whose}.")
        _confirm_dialog(b)
        _step_up(b, bob, bob_codes)
        expect(b.locator(".cmp-case-head .cmp-status")).to_have_attribute("data-status", "active", timeout=15000)

        # uma reads this month of it.
        _compliance(u)
        u.locator(f'.cmp-case-row[data-case-id="{case_id}"]').click()
        u.locator(".cmp-open-ws").click()
        u.locator('.cmp-ws-tab[data-tab="calendars"]').click()
        u.locator(f'.cmp-calendar-item[data-person-id="{olga["id"]}"]').click()
        budget = _row(u, world["budget"])
        expect(budget).to_contain_text("Bring the figures", timeout=15000)
        for text in ("Budget", "Room 4", otto["_username"], olga["_username"] + " (maybe)"):
            expect(budget).to_contain_text(text)
        closed = _row(u, world["closed"])
        expect(closed).to_contain_text("An event that only its people can read")
        expect(closed).to_contain_text(olga["_username"] + " (no answer)")
        expect(closed).not_to_contain_text("Not for you")
        expect(_row(u, world["quiet"])).to_contain_text("Who else is invited is shown to the organiser only")
        expect(_row(u, world["quiet"])).not_to_contain_text(olga["_username"])
        expect(u.locator(".cmp-ws-calendars .cmp-watermark")).to_contain_text(uma["_username"])
        budget.locator(".cmp-calendar-notes-open").click()
        expect(budget.locator(".cmp-calendar-note")).to_contain_text("I may be late")

        # The month after, by its button: whole days are the days they were written as.
        expect(u.locator(".cmp-calendar-before")).to_be_disabled()
        u.locator(".cmp-calendar-after").click()
        away = _row(u, world["away"])
        expect(away).to_contain_text("Away")
        expect(away.locator(".cmp-calendar-time")).to_have_text(
            f"{NEXT:%b} 10, {NEXT:%Y} to {NEXT:%b} 11, {NEXT:%Y}, all day")
        expect(budget).to_have_count(0)
        expect(u.locator(".cmp-calendar-after")).to_be_disabled()

        # The calendar open now is what the export takes, unless all are chosen.
        u.locator(".cmp-ws-export").click()
        sheet = u.locator("#cmp-export-sheet.active")
        now = sheet.locator(".cmp-check", has_text="The calendar open now").locator("input")
        every = sheet.locator(".cmp-check", has_text="Every calendar of the case").locator("input")
        nothing = sheet.locator(".cmp-check", has_text="No files").locator("input")
        expect(now).to_be_checked()
        expect(nothing).to_be_checked()
        every.check()
        expect(now).not_to_be_checked()
        every.uncheck()
        sheet.locator(".cmp-export-go").click()
        expect(sheet).to_contain_text("Choose what to export.")
        now.check()
        sheet.locator(".cmp-export-go").click()
        with u.expect_download(timeout=60000) as got:
            _step_up(u, uma, codes)
        with open(got.value.path(), "rb") as fh:
            archive = zipfile.ZipFile(io.BytesIO(fh.read()))
        names = sorted(archive.namelist())
        assert [n.rpartition(".")[2] for n in names if n.startswith("calendars/")] == ["ics", "json", "txt"], names
        assert not [n for n in names if n.startswith("files/")], names
        ics, whole, text = (archive.read(n).decode() for n in names if n.startswith("calendars/"))
        assert [e["title"] for e in json.loads(whole)["events"]] == ["Budget", None, "Farewell", "Away"]
        assert '] "Budget"' in text and "SUMMARY:Budget" in ics and "Not for you" not in ics + whole + text
        assert "cannot be opened by administrators" in text and "I may be late" in text

        # olga sees each reading on her page.
        _login(o, olga)
        o.evaluate("() => openMyAccess()")
        card = o.locator(f'#my-access-modal .my-access-case[data-case-id="{case_id}"]')
        expect(card.locator(".my-access-calendar-covers")).to_contain_text("It covers the events you are in",
                                                                            timeout=15000)
        reads = card.locator(".my-access-calendar-read")
        expect(reads).to_have_count(4)
        expect(reads.nth(0)).to_contain_text("4 events exported")
        expect(reads.nth(1)).to_contain_text("1 event read")
        expect(reads.nth(2)).to_contain_text("what was written with the answers to 1 event read")
        expect(reads.nth(3)).to_contain_text("3 events read")
        for p in (u, b, o):
            assert _errors(p) == [], _errors(p)
    finally:
        for p in (u, b, o):
            _close(p)


CHANGES = """
import json, uuid
from datetime import datetime, timedelta
from app.core import models as m
from app.core.database import SessionLocal
given = json.loads({given!r})
db = SessionLocal()
for change in given:
    event = db.get(m.CalendarEvent, uuid.UUID(change["id"]))
    if change["does"] == "delete":
        db.delete(event)
    else:
        event.revision, event.changed_at = event.revision + 1, datetime.utcnow()
        event.sealed_text, event.readers = b"another text", "nobody"
        db.flush()
        if change["days"]:
            for row in db.query(m.CalendarTime).filter_by(event_id=event.id).all():
                row.starts_at += timedelta(days=change["days"])
                row.ends_at += timedelta(days=change["days"])
            moved = datetime.utcnow() + timedelta(days=change["days"])
            event.month_from = event.month_to = moved.year * 100 + moved.month
db.commit()
"""


def _answers(page, event, moved) -> list:
    """The calendars of the case as the server might answer: with changes of which it is not known when the events
    were, and a month that is busy at first and then comes in two pages, where ``moved`` leaves out the first of the
    times it now has. What was sent as ``after``, by request."""
    asked = []

    def answer(route):
        url = urlparse(route.request.url)
        month = parse_qs(url.query).get("month")
        if month is None and not url.path.endswith("/calendars"):
            return route.continue_()
        if month is None:
            got = route.fetch()
            out = got.json()
            out["calendars"][0]["unknown"] = 2
            return route.fulfill(response=got, json=out)
        asked.append(parse_qs(url.query).get("after", [None])[0])
        if len(asked) == 1:
            return route.fulfill(status=503, headers={"Retry-After": "1"}, json={"detail": "Busy"})
        got = route.fetch(url=route.request.url.split("&after=")[0])
        out = got.json()
        events = [{**e, "changed_since": "2027-01-05T10:00:00Z"} for e in out["events"] if e["id"] == event["id"]]
        for e in (e for e in out["events"] if e["id"] == moved["id"]):
            start, end, takes_place = e["moved"]["times"][0]
            left_out = [start - 730 * 86400, end - 730 * 86400, 1]
            events.append({**e, "moved": {**e["moved"], "times": [left_out, [start, end, takes_place]]}})
        out = ({**out, "events": [], "more": "on from here", "gone": 1, "outside": 0} if asked[-1] is None
               else {**out, "events": events, "more": None, "gone": 1, "outside": 2})
        return route.fulfill(response=got, json=out)
    page.route("**/compliance/cases/*/calendars**", answer)
    return asked


def test_what_became_of_an_event_after_the_approval_is_said(browser: Browser, world, admin):
    """Moved out of the case's dates: in the list still, with when it was, when it was moved and when it is now, and
    nothing it says. Closed to administrators: with the date. Deleted: counted."""
    otto = world["otto"]
    anna = admin.create_user()
    moved, closed, same, gone = (_event(otto["id"], anna["id"], at=HERE + timedelta(days=n), title=f"Number {n}")
                                 for n in range(4))
    in_api_container(SEED.format(given=json.dumps({"events": [moved, closed, same, gone], "answers": []})))
    page = _page(browser, "v2", PHONE, at=BASE_URL, timezone_id="UTC")
    try:
        day = "%Y-%m-%dT%H:%M:%SZ"
        case = approved_case(world["admins"], (world["uma"], world["uma_c"], world["codes"]), [], hold=False,
                             scope=[{"kind": "person_events", "target_id": anna["id"]}],
                             files_from=HERE.replace(day=1).strftime(day),
                             files_to=HERE.replace(day=28).strftime(day))
        world["cases"].append(case["id"])
        in_api_container(CHANGES.format(given=json.dumps([
            {"id": moved["id"], "does": "save", "days": 3650}, {"id": closed["id"], "does": "save", "days": 0},
            {"id": gone["id"], "does": "delete"}])))
        _login(page, world["uma"], world["codes"])
        _compliance(page, drawer=True)
        page.locator(f'.cmp-case-row[data-case-id="{case["id"]}"]').click()
        expect(page.locator(".cmp-summary-line")).to_contain_text("(days in UTC)", timeout=15000)
        page.locator(".cmp-open-ws").click()
        item = page.locator(f'.cmp-calendar-item[data-person-id="{anna["id"]}"]')
        expect(item).to_contain_text("3 events · 1 moved since · 1 deleted since", timeout=15000)
        item.click()
        row = _row(page, moved)
        expect(row).to_contain_text("An event that was moved out of the case's dates", timeout=15000)
        expect(row).to_contain_text(f"{HERE:%b} 10, {HERE:%Y}")
        expect(row).to_contain_text(f"{HERE + timedelta(days=3650):%Y}")
        expect(row).to_contain_text("What it says now is outside the case, so it is not shown.")
        expect(row.locator(".cmp-calendar-notes-open")).to_have_count(0)
        expect(_row(page, closed)).to_contain_text("closed to administrators on")
        expect(_row(page, same)).to_contain_text("Number 2")
        expect(_row(page, gone)).to_have_count(0)
        expect(page.locator(".cmp-calendar-read")).to_contain_text("One event was deleted.")
        for word in ("Number 0", "Number 1", "Number 3"):
            expect(page.locator(".cmp-calendar-read")).not_to_contain_text(word)
        _fits(page)

        # What only happens while others write, or when many read: said by the server's answers here.
        page.locator(".cmp-ws .cmp-back, .cmp-ws-head button").first.click()
        asked = _answers(page, same, moved)
        page.locator(".cmp-open-ws").click()
        expect(item).to_contain_text("2 changed or deleted, not known when they were", timeout=15000)
        item.click()
        left, read = page.locator(".cmp-calendar-left"), page.locator(".cmp-calendar-read")
        expect(left).to_contain_text("1 event changed or went while this was read", timeout=15000)
        expect(read).to_contain_text("2 events were changed or deleted, and it is not known whether they took place")
        expect(read).not_to_contain_text("No events in this month.")          # there is more of it
        page.locator(".cmp-calendar-more").click()
        expect(left).to_contain_text("2 events changed or went while this was read")
        expect(left).to_contain_text("2 events in this month take place outside the case's dates, and are not shown.")
        expect(_row(page, same)).to_contain_text(", after the case began")
        expect(row).to_contain_text(f"{HERE + timedelta(days=3650):%Y}")
        expect(row).not_to_contain_text("other time")
        assert [a for a in asked if a] == ["on from here"], asked
        assert len(asked) == 3, "a busy answer is waited for"
        _fits(page)
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)
        admin.delete_user(anna["id"])


@pytest.mark.parametrize("ui", ["v2", "v1"])
def test_a_case_of_calendars_alone_on_a_phone(browser: Browser, world, ui):
    olga, otto = world["olga"], world["otto"]
    case = approved_case(world["admins"], (world["uma"], world["uma_c"], world["codes"]), [], hold=False,
                         scope=[{"kind": "person_events", "target_id": who["id"]} for who in (olga, otto)])
    world["cases"].append(case["id"])
    page = _page(browser, ui, PHONE, at=BASE_URL)
    try:
        _login(page, world["uma"], world["codes"])
        _compliance(page, drawer=True)
        row = page.locator(f'.cmp-case-row[data-case-id="{case["id"]}"]')
        for who in (olga, otto):
            expect(row.locator('[data-label="About"]')).to_contain_text(who["_username"])
        # A text of two lines goes on under itself, not under the name of its column.
        begins = row.locator('[data-label="About"]').evaluate("""(cell) => { const words = document.createRange();
            words.selectNodeContents(cell.lastChild); return [...words.getClientRects()].map((r) => r.left); }""")
        assert len(begins) > 1 and max(begins) - min(begins) < 1, begins
        row.click()
        expect(page.locator(".cmp-case-calendars")).to_be_visible(timeout=15000)
        expect(page.locator(".cmp-case .cmp-vaults")).to_have_count(0)
        _fits(page)
        page.locator(".cmp-open-ws").click()
        expect(page.locator(".cmp-ws-calendars .cmp-chat-list")).to_be_visible(timeout=15000)
        expect(page.locator('.cmp-ws-tab[data-tab="files"]')).to_have_count(0)
        page.locator(f'.cmp-calendar-item[data-person-id="{olga["id"]}"]').click()
        expect(_row(page, world["budget"])).to_contain_text("Budget", timeout=15000)
        expect(page.locator(".cmp-ws-calendars .cmp-chat-list")).to_be_hidden()
        _fits(page)
        page.locator(".cmp-ws-calendars .cmp-chat-back").click()
        expect(page.locator(".cmp-ws-calendars .cmp-chat-list")).to_be_visible()
        expect(page.locator(".cmp-calendar-read")).to_be_hidden()

        # Narrowed to otto's: olga's is read no more.
        page.locator(".cmp-ws .cmp-back, .cmp-ws-head button").first.click()
        page.locator(".cmp-narrow").click()
        sheet = page.locator("#cmp-narrow-sheet.active")
        sheet.locator(f'input[data-calendar-of="{olga["id"]}"]').uncheck()
        _fits(page)
        sheet.get_by_role("button", name="Narrow", exact=True).click()
        expect(sheet).to_have_count(0, timeout=15000)
        expect(page.locator(".cmp-case-calendars dt")).to_have_text([otto["_username"]], timeout=15000)
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)


def test_a_hold_placed_on_its_own_can_keep_a_calendar(browser: Browser, world):
    """The hold sheet offers a person's calendar beside their vaults and chats; the hold's card names it, and the
    person reads on their page that a legal hold keeps what is deleted or changed there (and that nothing is read)."""
    ada, _ada_c, codes = world["admins"]["ada"]
    olga = world["olga"]
    page, o = _page(browser, "v2", at=BASE_URL), _page(browser, "v2", at=WEB_ADDRESS)
    try:
        _login(page, ada, codes)
        _compliance(page)
        _tab(page, "holds")
        expect(page.locator(".cmp-toolbar")).not_to_contain_text("does not cover calendars")
        page.locator(".cmp-place-hold").click()
        sheet = page.locator("#cmp-hold-sheet.active")
        sheet.locator("textarea").nth(0).fill(JUSTIFICATION)
        sheet.locator("textarea").nth(1).fill(NOTE)
        sheet.locator(".cmp-pick-row input").fill(olga["_username"])
        sheet.get_by_role("button", name="Find vaults").click()
        sheet.locator(f'input[data-picks="person_events:{olga["id"]}"]').check()
        sheet.locator(f'input[data-vault-id="{world["vid"]}"]').check()
        sheet.locator(".cmp-hold-go").click()
        _step_up(page, ada, codes)
        card = page.locator('.cmp-hold:has(.cmp-status[data-status="hold_only"])',
                            has_text="the calendar of " + olga["_username"])
        expect(card).to_be_visible(timeout=15000)
        case_id = card.get_attribute("data-case-id")
        world["cases"].append(case_id)

        _login(o, olga)
        o.evaluate("() => openMyAccess()")
        mine = o.locator(f'#my-access-modal .my-access-case[data-case-id="{case_id}"]')
        expect(mine.locator(".my-access-calendar-covers")).to_contain_text(
            "a legal hold keeps what is deleted or changed", timeout=15000)
        expect(mine.locator(".my-access-calendar-read")).to_have_count(0)
        expect(mine).not_to_contain_text("No events read or exported so far.")
        for p in (page, o):
            assert _errors(p) == [], _errors(p)
    finally:
        for p in (page, o):
            _close(p)


# Somebody leaves one, then each event is saved again, deleted or moved as the vault does it: the row's revision goes up
# before its times are written anew and its key's copy replaced, so the triggers that keep what a legal hold covers see
# what stood.
AFTER = """
import base64, json, uuid
from datetime import datetime, timedelta
from app.core import models as m
from app.core.database import SessionLocal
from app.core.security import seal_item_key
given = json.loads({given!r})
db = SessionLocal()
moment = lambda s: datetime(1970, 1, 1) + timedelta(seconds=s)
for id_, who in given["left"]:
    db.add(m.CalendarPastPerson(event_id=uuid.UUID(id_), user_id=uuid.UUID(who), answer_no=0, left_with=uuid.UUID(id_),
                                since=datetime.utcnow()))
    db.flush()
    for table in (m.CalendarPerson, m.CalendarAnswer):
        db.query(table).filter_by(event_id=uuid.UUID(id_), user_id=uuid.UUID(who)).delete()
db.commit()
for e in given["saved"]:
    id_, text = uuid.UUID(e["id"]), base64.b64decode(e["text"])
    event = db.get(m.CalendarEvent, id_)
    event.revision, event.sealed_text, event.changed_at = e["number"], text, datetime.utcnow()
    start, end = moment(e["times"][0][0]), moment(e["times"][-1][1])
    event.month_from, event.month_to = start.year * 100 + start.month, end.year * 100 + end.month
    db.flush()
    db.query(m.CalendarTime).filter_by(event_id=id_).delete()
    db.add_all([m.CalendarTime(event_id=id_, starts_at=moment(a), ends_at=moment(b), what=w)
                for a, b, w in e["times"] if e["told"]])
    db.query(m.ItemKeyCopy).filter_by(kind="event", item_id=id_).delete()
    db.add(m.ItemKeyCopy(kind="event", item_id=id_, number=e["number"], holder="server", sealed_key=seal_item_key(
        base64.b64decode(e["key"]), text, kind="event", item_id=id_, number=e["number"], holder="server")))
    db.commit()
for id_ in given["deleted"]:
    db.query(m.CalendarEvent).filter_by(id=uuid.UUID(id_)).delete()
db.commit()
"""


def _again(event, *, at=None, number=2, **words):
    """``event`` as saved again: its words and times, its text sealed as revision ``number``."""
    start = int(at.timestamp()) if at else event["times"][0][0]
    times = [[start, start + 3600, 0]]
    said = {**WORDS, "times": times, "people_visible": event["visible"], **words}
    return {"id": event["id"], "times": times, "number": number, "told": event["told"],
            **_sealed("event", said, event["by"], event["id"], 1, number=number)}


def _forget(case, events, *answers):
    """The hold released, and nothing left of ``events`` nor of what it kept of them."""
    ids = ", ".join(f"'{e['id']}'" for e in events)
    also = "".join(f", '{a['id']}'" for a in answers)
    psql(f"UPDATE legal_hold_vaults SET released_at = now() WHERE case_id = '{case['id']}' AND released_at IS NULL")
    psql(f"DELETE FROM calendar_events WHERE id IN ({ids})")
    psql(f"DELETE FROM item_key_copies WHERE item_id IN ({ids}{also})")
    psql(f"DELETE FROM held_calendar_events WHERE id IN ({ids})")
    for table in ("held_calendar_times", "held_calendar_people", "held_calendar_past_people",
                  "held_calendar_answers", "held_item_key_copies"):
        psql(f"DELETE FROM {table} WHERE event_id IN ({ids})")


def test_what_a_legal_hold_kept_of_a_calendar_is_read_on_the_page(browser: Browser, admin, world):
    """Under the case's hold an event saved again shows its earlier version on request, one deleted is shown as it
    was with when it went, and one moved out of the case's dates is shown as it was within them with only where it
    went and when; none of the last two offers today's notes. One changed after she had left it is shown as she saw it
    and says so; who had left the deleted one stands in its organiser's calendar alone."""
    olga, otto, bob = world["olga"], world["otto"], world["admins"]["bob"][0]
    # An auditor of its own: the tests before this one use up the ten recovery codes of the file's.
    uma, uma_c, codes = new_auditor_account(admin)
    grant_right(world["admins"], uma["id"])
    soon = HERE + timedelta(days=3)
    plans = _event(otto["id"], olga["id"], at=soon, title="Plans", place="Room 1")
    gone = _event(otto["id"], olga["id"], bob["id"], at=soon + timedelta(hours=2), title="Offsite")
    lunch = _event(otto["id"], olga["id"], at=soon + timedelta(hours=6), title="Lunch")
    trip = _event(otto["id"], olga["id"], at=soon + timedelta(hours=4), title="Trip", text="Bring the tickets")
    mine, said = [plans, gone, trip, lunch], _answer(gone, olga["id"], "yes", "Count me in")
    late = _answer(lunch, olga["id"], "maybe", "Keep me a seat")
    in_api_container(SEED.format(given=json.dumps({"events": mine, "answers": [said, late]})))
    first = HERE.replace(day=1, hour=0)
    last = (first + timedelta(days=32)).replace(day=1) - timedelta(seconds=1)
    case = approved_case(world["admins"], (uma, uma_c, codes), [], hold=True,
                         files_from=first.replace(tzinfo=None).isoformat(),
                         files_to=last.replace(tzinfo=None).isoformat(),
                         scope=[{"kind": "person_events", "target_id": olga["id"]},
                                {"kind": "person_events", "target_id": otto["id"]},
                                {"kind": "vault", "target_id": world["vid"]}])
    world["cases"].append(case["id"])
    page = _page(browser, "v2", at=BASE_URL)
    try:
        in_api_container(AFTER.format(given=json.dumps({
            "left": [[lunch["id"], olga["id"]], [gone["id"], bob["id"]]],
            "saved": [_again(plans, title="Plans, moved rooms", place="Room 2"),
                      _again(trip, at=NEXT + timedelta(days=5, hours=9), title="Trip, later", text="Somewhere else"),
                      _again(lunch, title="Lunch, without her")],
            "deleted": [gone["id"]]})))
        _login(page, uma, codes)
        _compliance(page)
        page.locator(f'.cmp-case-row[data-case-id="{case["id"]}"]').click()
        page.locator(".cmp-open-ws").click()
        page.locator('.cmp-ws-tab[data-tab="calendars"]').click()
        page.locator(f'.cmp-calendar-item[data-person-id="{olga["id"]}"]').click()

        changed = _row(page, plans)
        expect(changed).to_contain_text("Plans, moved rooms", timeout=15000)
        expect(changed).not_to_contain_text("Room 1")
        changed.locator(".cmp-calendar-earlier-open").click()
        version = changed.locator('.cmp-calendar-version[data-revision="1"]')
        expect(version).to_contain_text("Plans", timeout=15000)
        expect(version).to_contain_text("Room 1")
        expect(changed).to_contain_text("Organised by")
        expect(version).not_to_contain_text("Organised by")         # the event itself says it
        expect(changed.locator(".cmp-calendar-earlier-open")).to_be_hidden()

        deleted = _row(page, gone)
        expect(deleted).to_contain_text("Offsite")
        expect(deleted.locator(".cmp-chat-mark")).to_contain_text("deleted")
        expect(deleted.locator(".cmp-calendar-kept")).to_have_text(re.compile(
            r"^Deleted .*20\d\d.*\. Shown as the legal hold last kept it\.$"))
        expect(deleted).to_contain_text(olga["_username"] + " (yes)")
        expect(deleted.locator(".cmp-calendar-notes-open")).to_have_count(0)
        deleted.locator(".cmp-calendar-earlier-open").click()
        expect(deleted.locator(".cmp-calendar-kept-note")).to_contain_text("Count me in", timeout=15000)

        moved = _row(page, trip)
        expect(moved).to_contain_text("Bring the tickets")
        expect(moved.locator(".cmp-chat-mark")).to_contain_text("moved out of the case's dates")
        expect(moved.locator(".cmp-calendar-kept")).to_have_text(re.compile(
            r"^Moved out of the case's dates .*, to .*20\d\d.*\. Shown as the legal hold last kept it within them\.$"))
        expect(moved).not_to_contain_text("Somewhere else")
        expect(moved).not_to_contain_text("Trip, later")
        expect(moved.locator(".cmp-calendar-notes-open")).to_have_count(0)

        left = _row(page, lunch)
        expect(left.locator(".cmp-chat-mark")).to_have_text(re.compile(
            olga["_username"] + r" was in it until .*20\d\d.* · changed since: .*20\d\d"))
        expect(left.locator(".cmp-calendar-kept")).to_have_text(
            f"Shown as the last version that {olga['_username']} saw and the legal hold kept.")
        expect(left).not_to_contain_text("without her")
        # What she wrote with her answer went with her, and the case has it still.
        left.locator(".cmp-calendar-earlier-open").click()
        expect(left.locator(".cmp-calendar-kept-note")).to_have_text(re.compile(
            olga["_username"] + r" \(maybe, deleted .*20\d\d.*, was in it until .*20\d\d.*\): Keep me a seat"),
            timeout=15000)
        expect(deleted).not_to_contain_text("Had left it")
        page.locator(f'.cmp-calendar-item[data-person-id="{otto["id"]}"]').click()
        expect(_row(page, lunch)).to_contain_text("Lunch, without her", timeout=15000)
        expect(_row(page, gone)).to_contain_text("Had left it")
        expect(_row(page, gone)).to_contain_text(re.compile(bob["_username"] + r" \(.*20\d\d.*\)"))
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)
        forget_grants(uma["id"])
        _forget(case, mine, said, late)


def test_an_event_given_another_time_outside_the_dates_names_the_versions_kept_of_it(browser: Browser, admin, world):
    """The vault was told only its month, of which the case covers some days: its text says that it takes place on
    another. Under a hold it stays in the list with that and how many earlier versions were kept, and with nothing it
    says; opened, the one within the dates is told with the note written to it, and the other one and its note are not.
    Of one she had left it says so of the last version she saw. Where nothing was kept it is counted. One that only its
    people can open, of which the vault knows the month alone, says that the vault was not told when."""
    olga, otto = world["olga"], world["otto"]
    uma, uma_c, codes = new_auditor_account(admin)
    grant_right(world["admins"], uma["id"])
    later = HERE.replace(day=20)
    plans, gone, never, lunch = (_event(otto["id"], olga["id"], at=at, told=False, title=title) for at, title in (
        (HERE, "Plans"), (HERE + timedelta(days=1), "Offsite"), (later, "Never within"), (HERE, "Lunch")))
    closed = _event(otto["id"], olga["id"], at=HERE, told=False, readers="nobody", title="For us alone")
    mine, said = [plans, gone, never, lunch, closed], _answer(plans, olga["id"], "yes", "Count me in")
    after = _answer(plans, olga["id"], "no", "Not on that day", revision=2)
    in_api_container(SEED.format(given=json.dumps({"events": mine, "answers": [said]})))
    case = approved_case(world["admins"], (uma, uma_c, codes), [], hold=True,
                         files_from=HERE.replace(day=5, hour=0, tzinfo=None).isoformat(),
                         files_to=HERE.replace(day=15, hour=0, tzinfo=None).isoformat(),
                         scope=[{"kind": "person_events", "target_id": olga["id"]},
                                {"kind": "vault", "target_id": world["vid"]}])
    world["cases"].append(case["id"])
    page = _page(browser, "v2", at=BASE_URL)
    try:
        in_api_container(AFTER.format(given=json.dumps({"left": [], "deleted": [gone["id"]], "saved": [
            _again(plans, at=later, title="Plans, later"),
            _again(gone, at=later, title="Offsite, later"),
            _again(lunch, at=later, title="Lunch, later")]})))
        psql(f"DELETE FROM calendar_answers WHERE id = '{said['id']}'")
        in_api_container(SEED.format(given=json.dumps({"events": [], "answers": [after]})))
        psql(f"DELETE FROM calendar_answers WHERE id = '{after['id']}'")
        in_api_container(AFTER.format(given=json.dumps({"left": [[lunch["id"], olga["id"]]], "deleted": [], "saved": [
            _again(plans, at=later + timedelta(days=2), number=3, title="Plans, later still", place="Room 9"),
            _again(lunch, at=later, number=3, title="Lunch, without her")]})))
        _login(page, uma, codes)
        _compliance(page)
        page.locator(f'.cmp-case-row[data-case-id="{case["id"]}"]').click()
        page.locator(".cmp-open-ws").click()
        page.locator('.cmp-ws-tab[data-tab="calendars"]').click()
        page.locator(f'.cmp-calendar-item[data-person-id="{olga["id"]}"]').click()

        row = _row(page, plans)
        expect(row.locator(".cmp-chat-who strong")).to_have_text("An event outside the case's dates", timeout=15000)
        expect(row.locator(".cmp-calendar-kept")).to_have_text(
            "It now takes place outside the case's dates, so what it says, who is in it and what was written with the "
            "answers are not shown. A legal hold kept 2 earlier versions of it that may lie within the dates, and 2 "
            "notes written to them: open them to see.")
        expect(row.locator(".cmp-calendar-months")).to_have_text(f"In {HERE:%B} {HERE:%Y}.")
        for word in ("Plans", "Room 9", otto["_username"], olga["_username"], "Organised by"):
            expect(row).not_to_contain_text(word)
        expect(row.locator(".cmp-calendar-why, .cmp-calendar-notes-open")).to_have_count(0)     # said once, above
        row.locator(".cmp-calendar-earlier-open").click()
        first, second = (row.locator(f'.cmp-calendar-version[data-revision="{n}"]') for n in (1, 2))
        expect(first.locator("strong").first).to_have_text("Plans", timeout=15000)
        expect(first).to_contain_text(f"{HERE:%b} 10, {HERE:%Y}")
        for word in ("Organised by", otto["_username"], olga["_username"]):
            expect(first).to_contain_text(word)
        expect(second.locator("strong").first).to_have_text("An earlier version, not shown")
        expect(second.locator(".cmp-chat-mark")).to_have_text(re.compile(r"^ · it stood until .*20\d\d"))
        expect(second).to_contain_text("It took place outside the case's dates, so what it says is not shown.")
        for word in ("later", "Organised by", "In it"):
            expect(second).not_to_contain_text(word)
        row.get_by_role("button", name="More").click()
        notes = row.locator(".cmp-calendar-kept-note")
        expect(notes).to_have_count(2, timeout=15000)
        expect(notes.nth(0)).to_contain_text("Count me in")
        expect(notes.nth(1)).to_have_text(re.compile(
            r"^A note, not shown \(deleted .*20\d\d.*\): it was written to a version that took place outside the case's "
            r"dates\.$"))
        expect(row).not_to_contain_text("Not on that day")

        left = _row(page, lunch)
        expect(left.locator(".cmp-calendar-kept")).to_have_text(re.compile(
            f"^The last version that {olga['_username']} saw and a legal hold kept took place outside the case's dates, "
            r"so .* are not shown\. A legal hold kept one earlier version of it that may lie within the dates: open it "
            r"to see\.$"))
        alone = _row(page, closed)
        expect(alone.locator(".cmp-chat-who strong")).to_have_text("An event that only its people can read")
        expect(alone.locator(".cmp-calendar-months")).to_have_text(
            f"In {HERE:%B} {HERE:%Y}. The vault was not told when.")

        deleted = _row(page, gone)
        expect(deleted.locator(".cmp-calendar-kept")).to_have_text(re.compile(
            r"^Deleted .*20\d\d.*\. The last version that a legal hold kept took place outside the case's dates, so .* "
            r"are not shown\. A legal hold kept one earlier version of it that may lie within the dates: open it to "
            r"see\.$"))
        expect(_row(page, never)).to_have_count(0)
        expect(page.locator(".cmp-calendar-left")).to_have_text(
            "1 event in this month takes place outside the case's dates, and is not shown.")
        page.set_viewport_size(PHONE)
        expect(row).to_be_visible()
        _fits(page)
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)
        forget_grants(uma["id"])
        _forget(case, mine, said, after)
