"""Several people's calendar pages against the calendar's real routes: one browser page holds a desk
(static/js/calendar_desk.js) for each of them, every request is answered by the app itself in this process, and the
texts are the ones the pages write, under keys the vault's own library wraps for each of them.

``people`` is the fixture. ``people.run("ada", "desk.read([a])", id_)`` runs an expression as somebody's page, with
the other arguments as a, b, c and d. ``people.lose`` cuts the next write off: "before" it arrives, or its answer
"after" it did, or with "both" also the answer to what is asked next. ``people.change`` is what a server that does not
tell the truth makes of an answer.
"""
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _calendar_page import ROOT, at  # noqa: E402
from _held_clock import hold, hold_page  # noqa: E402
from test_calendar_core import ASK, FILLED, NOW  # noqa: E402
from test_calendar_routes import r  # noqa: E402,F401
from test_host_accounts import _insert, _person, world  # noqa: E402,F401

from app.core import calendar_format as cf  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry  # noqa: E402
from app.core.config import settings  # noqa: E402

NAMES = ("ada", "bob", "cyd", "dan")            # each has an encryption key; eve has none
SCRIPTS = ("static/js/crypto_suites.js", "static/js/crypto_providers.js", "static/js/ecc_crypto.js",
           "static/js/calendar_time.js", "static/js/calendar_text.js", "static/js/calendar_keys.js",
           "static/js/calendar_desk.js")
PAGE = """async ([people]) => {
    window.asked = [];
    window.desks = {};
    window.parts = {};                      // what each desk is made of
    window.has = {};
    window.kept = {};
    const url = (raw) => btoa(String.fromCharCode(...raw)).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
    const hex = (text) => Uint8Array.from(text.match(/../g), (b) => parseInt(b, 16));
    const curve = { name: 'ECDH', namedCurve: 'P-384' };
    window.makeKey = async (name, { scalar, point }) => {
        const raw = hex(point);
        const jwk = { kty: 'EC', crv: 'P-384', x: url(raw.slice(1, 49)), y: url(raw.slice(49)) };
        // As the app has it: from the text of a private key, and it cannot be taken out again.
        const whole = await crypto.subtle.importKey('jwk', { ...jwk, d: url(hex(scalar)) }, curve, true,
            ['deriveBits']);
        window.has[name] = await window.lib.importPrivateKeyPEM(await window.lib.exportPrivateKeyPEM(whole), false);
    };
    window.lib = new ECCCryptoLibrary();
    const print = async (pem) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
        new TextEncoder().encode(pem.trim())))).map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 32)
        .replace(/(.{4})/g, '$1 ').trim().toUpperCase();
    for (const [name, one] of Object.entries(people)) {
        if (one.scalar) await window.makeKey(name, one);
        window.kept[name] = new Map();
        const api = async (method, path, body) => {
            window.asked.push([name, method, path, body]);
            let got;
            try {
                got = await fetch(`https://${name}.ask.test${path}`, { method, body: body && JSON.stringify(body) });
            } catch (error) {
                throw new Error('No answer came.');
            }
            const answer = await got.json();
            if (got.ok) return answer;
            const error = new Error(typeof answer.detail === 'string' ? answer.detail : JSON.stringify(answer.detail));
            throw Object.assign(error, { status: got.status, reason: answer.reason, people: answer.people });
        };
        const keys = CalendarKeys.make({ lib: window.lib, me: one.id, privateKey: () => window.has[name] || null,
            fingerprint: print });
        const kept = window.kept[name];
        window.parts[name] = { api, keys, me: one.id,
            remember: { get: (k) => kept.get(k), set: (k, v) => kept.set(k, v) } };
        window.desks[name] = CalendarDesk.make(window.parts[name]);
    }
}"""
RUN = """async ([name, work, args]) => {
    const [a, b, c, d] = args;
    const desk = window.desks[name];
    try {
        return { got: await (new Function('desk', 'a', 'b', 'c', 'd', `return (async () => (${work}))()`))(
            desk, a, b, c, d) };
    } catch (error) {
        return { failed: { why: error.why, reason: error.reason, status: error.status, message: error.message } };
    }
}"""


def pair():
    """(PEM, what a page makes the pair from, SHA-384 of the point)."""
    key = ec.generate_private_key(ec.SECP384R1())
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    point = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return pem, {"scalar": key.private_numbers().private_value.to_bytes(48, "big").hex(), "point": point.hex()}, \
        hashlib.sha384(point).hexdigest()


class Failed(Exception):
    """What a desk failed with: ``why``, or the server's ``reason``."""

    def __init__(self, failed):
        super().__init__(failed)
        self.why, self.reason, self.status = failed.get("why"), failed.get("reason"), failed.get("status")


class People:
    def __init__(self, world_, page):
        self.w, self.page, self.lose, self.change, self.answers = world_, page, None, None, []
        self.files = None                       # answers what is no request of a desk: the page's own files
        self.id = {name: str(getattr(world_, name)) for name in (*NAMES, "eve")}

    def _answer(self, route):
        host, _, rest = route.request.url.removeprefix("https://").partition("/")
        name = host.partition(".")[0]
        if not host.endswith(".ask.test"):
            if self.files:
                self.files(route)
            else:
                route.fulfill(body="<!DOCTYPE html><html><body></body></html>", content_type="text/html")
            return
        raw = route.request.post_data
        write = route.request.method != "GET" and rest.startswith("calendar/events")
        # What a page asks beside its work is not what a test loses.
        if self.lose == "next" and rest != "calendar/waiting" or (self.lose == "before" and write):
            self.lose = None
            route.abort()
            return
        status, answer = self.w.ask(getattr(self.w, name), route.request.method, f"/{rest}", raw and json.loads(raw))
        self.answers.append((name, route.request.method, f"/{rest}", status))
        if self.lose in ("after", "both") and write:
            self.lose = "next" if self.lose == "both" else None
            route.abort()
            return
        route.fulfill(status=status, body=json.dumps(self.change(answer) if self.change else answer),
                      content_type="application/json", headers={"access-control-allow-origin": "*"})

    def run(self, name, work, *args):
        got = self.page.evaluate(RUN, [name, work, [*args, *[None] * (4 - len(args))]])
        if "failed" in got:
            raise Failed(got["failed"])
        return got.get("got")

    def new(self, name, *invited, **more):
        """The draft of an event of an hour on 1 March 2027 at nine in Athens."""
        return {"id": self.run(name, "desk.newId()"), "title": "Lunch", "text": "", "place": "", "icon": "",
                "state": "planned", "when": [{"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}],
                "vote_ends": None, "people_visible": True, "may_propose": True, "readers": "nobody",
                "people": [self.id[one] for one in invited], **more}

    def yes(self, asks, **more):
        """What a person says who says yes to everything that is asked."""
        said = dict(more)
        for ask in asks:
            if ask["what"] == "keys":
                said["keys"] = {**said.get("keys", {}), **{one["id"]: one["sha384"] for one in ask["people"]}}
            elif ask["what"] in ("out", "left"):
                said["out"] = [*said.get("out", []), *ask["people"]]
            elif ask["what"] == "organiser":
                said["organiser"] = ask["key"]["sha384"]
            else:
                said[{"shown": "seen", "hidden": "seen"}.get(ask["what"], ask["what"])] = True
        return said

    def do(self, name, work, *args, asked=None):
        """Runs ``work``, which ends in ``said``, until nothing is asked any more. ``asked`` collects the questions."""
        said = {}
        for _ in range(6):
            got = self.run(name, work, *args, said)
            if "asks" not in got:
                return got
            if asked is not None:
                asked.extend(got["asks"])
            said = self.yes(got["asks"], **said)
        raise AssertionError(got)

    def save(self, name, draft, asked=None):
        return self.do(name, "desk.save(a, b)", draft, asked=asked)["id"]

    def read(self, name, id_):
        return self.run(name, "desk.readOne(a)", id_)

    def draft(self, name, id_, **changes):
        return self.run(name, "desk.readOne(a).then((s) => desk.draftOf(s, b))", id_, changes)

    def new_key(self, name):
        """``name`` sets up another encryption key, which their page then has open."""
        pem, made, _sha = pair()
        with self.w.factory() as db:
            db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == getattr(self.w, name)).delete()
            db.commit()
        _insert(self.w, "user_keypairs", user_id=getattr(self.w, name), public_key=pem, fingerprint=_sha[:64])
        self.page.evaluate("([name, made]) => window.makeKey(name, made)", [name, made])


@pytest.fixture
def plain(world, monkeypatch):  # noqa: F811
    """The accounts and their keys, with the texts the pages write instead of a test's own."""
    hold(monkeypatch, NOW, *ASK, *FILLED)
    monkeypatch.setattr(cf, "READY", True)
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    world.key, world.made = {}, {}
    for name in NAMES:
        pem, made, sha = pair()
        setattr(world, name, _person(world, name))
        _insert(world, "user_keypairs", user_id=getattr(world, name), public_key=pem, fingerprint=sha[:64])
        world.key[getattr(world, name)], world.made[name] = sha, made
    world.eve = _person(world, "eve")

    def rule(value):
        settings_registry._cache.rows = {**settings_registry._cache.rows, "calendar_readers": (value, 1)}
    world.rule = rule
    return world


@pytest.fixture
def w(plain):
    """In the place of the one tests/test_calendar_core.py has, for the routes' fixture ``r``."""
    return plain


@pytest.fixture
def people(r, page):  # noqa: F811
    hold_page(page, at(*NOW.isoformat().split("T"), "UTC"))
    return at_desks(People(r, page), "https://calendar.test/")


def at_desks(here, address, files=None):
    """Opens ``address`` and puts everybody's desk on it. ``files`` answers what that page asks for."""
    page, r, here.files = here.page, here.w, files  # noqa: F811
    page.route("**/*", here._answer)
    page.goto(address)
    for script in SCRIPTS:
        page.add_script_tag(path=str(ROOT / script))
    page.evaluate(PAGE, [{name: {"id": here.id[name], **r.made.get(name, {})} for name in (*NAMES, "eve")}])
    return here


__all__ = ["Failed", "People", "at", "at_desks", "people", "plain", "r", "w", "world"]
