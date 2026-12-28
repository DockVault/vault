"""A page with the calendar's views on it and invented events: the vault's own index.html and styles, without its
scripts and without a server. Every address is answered from the files here, so a test needs a browser and nothing else.
"""
import json
import mimetypes
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
ZONE = "Europe/Athens"
NOW = "2027-01-20T11:22"                # a Wednesday
SCRIPTS = ("people.js", "calendar_time.js", "calendar_icons.js", "calendar_views.js", "calendar_find.js",
           "calendar_vote.js")


def at(day: str, clock: str, zone: str = ZONE) -> int:
    return int(datetime.fromisoformat(f"{day}T{clock}").replace(tzinfo=ZoneInfo(zone)).astimezone(timezone.utc)
               .timestamp() * 1000)


def event(day: str, start: str, end: str, title, kind="teal", **more) -> dict:
    return {"id": f"{title} {day}", "from": at(day, start), "to": at(more.pop("until", day), end), "title": title,
            "kind": kind, **more}


def whole(first: str, last: str, title, kind="grey", **more) -> dict:
    return {"id": f"{title} {first}", "allDay": True, "first": first, "last": last, "title": title, "kind": kind,
            **more}


def week() -> list:
    """The week of Monday 18 January 2027, with one of everything a view shows."""
    d = "2027-01-{}".format
    starts = [event(d(n), "09:00", "09:25", "Team start", call=True, pause=5) for n in (*range(11, 16), *range(18, 23))]
    return starts + [
        event(d(18), "11:00", "11:55", "Supplier terms", "blue", place="Room 2"),
        event(d(18), "14:00", "14:50", "Interview, designer", "plum", private=True, call=True, pause=5),
        event(d(19), "10:00", "11:25", "Contract, second reading", "blue", room="Merger"),
        event(d(19), "13:00", "14:00", "Lunch with Elif", "amber", place="Corner café", own=True),
        event(d(19), "15:00", "15:50", "Budget, first draft", gone=True),
        event(d(20), "11:30", "12:25", "Design talk", call=True, join=True, pause=5, own=True),
        event(d(20), "14:00", "15:30", "Write the report", "grey", private=True, own=True),
        event(d(20), "16:00", "16:25", "One to one, Ben", "plum", call=True, pause=5),
        event(d(21), "10:30", "12:00", "Visit, harbour office", "blue", place="Pier 4"),
        event(d(21), "13:00", "13:50", "Security training", "rose", call=True, answer="ask"),
        event(d(21), "13:15", "14:15", "Hiring, next steps", "plum", answer="maybe"),
        event(d(21), "15:30", "16:25", "Release steps", call=True, pause=5),
        event(d(21), "23:00", "01:30", "Moving the servers", "amber", until=d(22), own=True),
        event(d(22), "11:00", "11:50", "Everybody together", call=True, pause=5),
        event(d(22), "15:00", "15:45", "Week's news", "plum", answer="ask"),
        event(d(24), "10:00", "12:00", "Race in the park", "amber", place="North gate"),
        whole(d(19), d(21), "Elif is away"), whole(d(22), d(22), "Invoices due", "rose", own=True),
        whole(d(30), "2027-02-02", "Office move", "blue")]


def _page(skin: str, theme: str) -> str:
    text = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    text = re.sub(r"<script\b.*?</script>", "", text, flags=re.S)
    text = re.sub(r' integrity="[^"]*"', "", text)
    # The page after signing in, with the calendar in front: what the scripts would have shown.
    text = text.replace('class="screen active"', 'class="screen"')
    text = text.replace('id="dashboard-screen" class="screen"', 'id="dashboard-screen" class="screen active"')
    text = text.replace('id="dashboard-section" class="content-section active"',
                        'id="dashboard-section" class="content-section"')
    shut = 'id="calendar-section" class="content-section"'
    assert text.count(shut) == 1, "index.html has no calendar section any more"
    text = text.replace(shut, 'id="calendar-section" class="content-section active"')
    look = f'data-theme="{theme}"' + (' data-ui="v2"' if skin == "v2" else "")
    text = text.replace('<html lang="en">', f'<html lang="en" {look}>', 1)
    if skin == "v1":
        text = text.replace('id="skin-v1" disabled', 'id="skin-v1"').replace('id="skin-v2"', 'id="skin-v2" disabled')
    return text.replace("</body>", "".join(f'<script src="/static/js/{s}"></script>' for s in SCRIPTS) + "</body>", 1)


def _answer(route):
    asked = urlparse(route.request.url)
    if asked.path == "/":
        skin, theme = (asked.query.split("&") + ["v2", "light"])[:2] if asked.query else ("v2", "light")
        route.fulfill(body=_page(skin, theme), content_type="text/html")
        return
    file = ROOT / asked.path.lstrip("/")
    if not file.is_file():
        route.fulfill(status=404, body="")
        return
    route.fulfill(body=file.read_bytes(), content_type=mimetypes.guess_type(file.name)[0] or "application/octet-stream")


def _open(page, skin: str, theme: str) -> None:
    page.route("**/*", _answer)
    page.goto(f"http://calendar.test/?{skin}&{theme}")
    missing = page.evaluate("""() => [...document.querySelectorAll('link[rel="stylesheet"]')]
        .filter((one) => !one.disabled && !(one.sheet && one.sheet.cssRules.length))
        .map((one) => one.getAttribute('href'))""")
    assert missing == [], f"the page stands there without {missing}"


def show(page, items=None, now: str = NOW, skin: str = "v2", theme: str = "light", **options):
    """Opens the calendar on ``page``. What a person does is written down in ``window.told``: [name, ...]."""
    _open(page, skin, theme)
    page.wait_for_function("() => window.CalendarViews")
    page.evaluate("""([items, now, options]) => {
        window.now = now;
        window.told = [];
        window.items = items;
        const tell = (name, pick = (x) => x) => (...a) => { window.told.push([name, ...a.map(pick)]); };
        const id = (x) => (x instanceof Node ? 'node' : x && x.id ? x.id : x);
        window.views = CalendarViews.mount(document.getElementById('calendar-root'), {
            now: () => window.now, open: tell('open', id), create: tell('create'), join: tell('join', id),
            answer: tell('answer', id), settings: tell('settings'), seen: tell('seen'), range: tell('range'),
            move: async (item, when) => {
                window.told.push(['move', item.id, when]);
                await new Promise((done) => setTimeout(done, window.answerIn || 40));   // as a server's
                if (window.refuse) return;
                const minutes = when.minutes || 0;
                window.items = window.items.map((i) => { if (i.id !== item.id) return i;
                    if (i.allDay) return { ...i, first: when.day,
                        last: CalendarTime.addDays(when.day, CalendarTime.daysBetween(i.first, i.last)) };
                    const from = CalendarTime.moment(when.day, when.clock, options.zone);
                    return { ...i, from, to: from + minutes * 60000 }; });
                window.views.set(window.items);
            },
            ...options });
        window.views.set(items);
    }""", [week() if items is None else items, at(*now.split("T")), {"zone": ZONE, **options}])


def show_find(page, people: list, answers: dict, now: str = NOW, skin: str = "v2", theme: str = "light", **options):
    """Opens the search for a time, for whoever's events end five minutes early. ``answers``: what the server says of
    each id, or a sentence it refuses with."""
    _open(page, skin, theme)
    page.wait_for_function("() => window.CalendarFind")
    page.evaluate("""([people, answers, now, options]) => {
        window.now = now;
        window.told = [];
        window.answers = answers;
        window.find = CalendarFind.mount(document.getElementById('calendar-root'), {
            people, now: () => window.now,
            ask: async (what) => {
                window.told.push(['ask', what]);
                const got = window.answers;
                await new Promise((done) => setTimeout(done, window.answerIn || 5));
                if (typeof got === 'string') throw new Error(got);
                return what.people.map((id) => ({ id, ...got[id] }));
            },
            take: (what) => window.told.push(['take', what]),
            vote: (what) => window.told.push(['vote', what]),
            ...options });
    }""", [people, answers, at(*now.split("T")), {"zone": ZONE, "me": "ana", "day": "2027-01-21", "minutes": 55,
                                                    "lengths": [25, 55, 120], **options}])


def show_vote(page, event: dict, now: str = NOW, skin: str = "v2", theme: str = "light", **options):
    """Opens a vote. ``event``: as POST /calendar/read gives it. ``window.refuse`` makes the next save fail."""
    _open(page, skin, theme)
    page.wait_for_function("() => window.CalendarVote")
    page.evaluate("""([event, now, options]) => {
        window.told = [];
        const save = (name) => async (...what) => {
            window.told.push([name, ...what]);
            await new Promise((done) => setTimeout(done, window.answerIn || 5));
            if (window.refuse) throw new Error(window.refuse);
        };
        window.vote = CalendarVote.mount(document.getElementById('calendar-root'), {
            event, now: () => now, vote: save('vote'), take: save('take'), ...options });
    }""", [event, at(*now.split("T")), {"zone": ZONE, "me": "ana", **options}])


def told(page, name: str) -> list:
    return [t[1:] for t in json.loads(page.evaluate("() => JSON.stringify(window.told)")) if t[0] == name]
