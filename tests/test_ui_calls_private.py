"""UI: whether a call between two people is really encrypted, asked from outside the pages: two people, each in a
browser of their own, with a known sound and a known picture, and somebody hostile in between (tests/_call_watch.py).

  * what leaves each browser is read off its packets: neither the browser's own decoders nor a look at the bytes find
    the sound or the picture in it, while the other person hears and sees both; the same look finds both where a frame
    worker is put in that seals nothing; no packet says how loud it is;
  * a vault that puts keys of its own between the two hears the call, and the two numbers read aloud differ;
  * a vault that changes a key, a certificate or a line on the way gets not one packet of sound or pictures.
"""
import os
import re
import time
from pathlib import Path

import pytest

import _call_watch as cw
import call_keys_reference as keys
from _call_page import BEFORE, WORKER
from conftest import ApiClient
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_ui_calls import _conversation, _of_the_page, pair  # noqa: F401

pytestmark = pytest.mark.ui


@pytest.fixture(scope="session")
def sources(tmp_path_factory):
    return cw.Sources(tmp_path_factory.mktemp("sources"))


@pytest.fixture(params=["chromium", "firefox"])
def engine(request, playwright):
    for one in request.param.split(" to "):
        if not Path(getattr(playwright, one).executable_path).exists():
            pytest.skip(f"{one} is not installed for Playwright on this machine")
    return request.param


between_all = pytest.mark.parametrize(
    "engine", ["chromium", "firefox", "chromium to firefox", "firefox to chromium"], indirect=True)


@pytest.fixture
def people(playwright, engine, sources, tmp_path, pair):  # noqa: F811
    ada, bob = pair
    it = cw.People(playwright, engine, sources, tmp_path, {"ada": ada, "bob": bob}, _conversation(bob, ada))
    yield it
    it.close()


@pytest.fixture
def bench(playwright):
    it = cw.Bench(playwright)
    yield it
    it.close()


def _errors(people) -> list:
    """The pages' own errors. A browser that sees the machine's networks change (other tests start and stop containers)
    drops what it was fetching."""
    return [e for e in _of_the_page(people.errors) if "ERR_NETWORK_CHANGED" not in e]


def _enough(people, a, b, sound=150, pictures=40):
    """Until that much has left each browser."""
    def there():
        for one in (a, b):
            packets, names = people.packets(one, a, b)
            if len(cw.sounds(packets, names, out=True)) < sound or (
                    pictures and len(cw.pictures(packets, names, out=True)) < pictures):
                return False
        return True
    cw.until(a.page, there, 40, "too little left the browsers to say anything about it")


def _what_left(people, bench, a, b):
    """For each person: what a listener on the line makes of their sound and their pictures."""
    for one in (a, b):
        all_of_them, names = people.packets(one, a, b)
        sound = [f for _, f in cw.sounds(all_of_them, names, out=True)]
        pictures = [f for _, f in cw.pictures(all_of_them, names, out=True)]
        yield (one.who, sound, pictures, bench.sound(sound, one.who), bench.picture(pictures, one.who),
               cw.strangers(all_of_them, names))


def _open_worker() -> str:
    whole = WORKER.read_text(encoding="utf-8")
    for name, instead in (("seal", "return data;"), ("open", """
            const source = stream.media === 'audio' ? 0 : 1;
            if (stream.shows !== source) {
                stream.shows = source;
                this.post({ op: 'opened', stream: stream.id, source: SOURCE_NAMES[source] });
            }
            return data;""")):
        head = f"        async {name}(stream, data, ask) {{"
        assert whole.count(head) == 1
        whole = whole.replace(head, f"{head}\n            {instead}")
    return whole


OPEN_WORKER = _open_worker()


@between_all
def test_a_listener_on_the_line_finds_neither_the_sound_nor_the_picture(people, bench):
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b, "video", "accept-video")
    cw.hears(a, b, seconds=40)
    for one, other in ((a, "bob"), (b, "ada")):
        cw.until(one.page, lambda: cw.seen_by(one.page, other) > 0.9, 20, f"{one.who} does not see {other}")
    _enough(people, a, b)
    for who, sound, pictures, heard, seen, strange in _what_left(people, bench, a, b):
        print(who, len(sound), len(pictures), heard, seen, {len(f) for f in sound})
        assert not strange
        assert heard["share"] < 0.05, heard
        assert seen["best"] < 0.6, seen
        # Every frame since the first is sealed, with the key of its source, and no number comes twice.
        for number, frames in ((0, cw.seals(sound)), (1, cw.seals(pictures, picture=True))):
            assert {key for key, _ in frames} == {number}
            assert frames[0][1] < 3 and len({count for _, count in frames}) == len(frames)
    assert _errors(people) == [], people.errors


def test_the_same_look_finds_both_when_the_worker_seals_nothing(people, bench):
    """The control of the test above: the vault's own pages with a frame worker that hands everything on as it came."""
    a, b = people.open("ada", worker=OPEN_WORKER), people.open("bob", worker=OPEN_WORKER)
    people.call(a, b, "video", "accept-video")
    cw.hears(a, b, seconds=40)
    _enough(people, a, b)
    for who, sound, pictures, heard, seen, strange in _what_left(people, bench, a, b):
        print(who, len(sound), len(pictures), heard, seen, {len(f) for f in sound})
        assert heard["share"] > 0.5, heard
        assert seen["best"] > 0.9, seen


LOUDNESS = ("urn:ietf:params:rtp-hdrext:ssrc-audio-level", "urn:ietf:params:rtp-hdrext:csrc-audio-level")


@between_all
def test_no_packet_says_how_loud_the_sound_is(people):
    """How loud each moment is shows who speaks and when, and stands outside every seal."""
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b)
    cw.hears(a, b, seconds=40)
    _enough(people, a, b, sound=60, pictures=0)
    for one in (a, b):
        all_of_them, names = people.packets(one, a, b)
        called = cw.beside_names(*a.texts())       # an answer keeps to the offer's numbers
        sound = [p for p in all_of_them if p.out and p.payload and names.get(p.type) == "opus"]
        loud = [p.beside[n] for p in sound for n in p.beside if called.get(n) in LOUDNESS]
        print(one.who, len(sound), len(loud), {called.get(n, n) for p in sound for n in p.beside})
        assert sound and not loud, f"{len(loud)} of {len(sound)} packets of {one.who}"
        assert set(LOUDNESS[:1]) < set(called.values()), "the browsers do not even know such a header"


# ---- Somebody in the middle -----------------------------------------------------------------------------------------

@pytest.fixture
def middle(playwright, people):
    made = []

    def between(a, b, **how):
        ids = {who: user["id"] for who, user in people.users.items()}
        made.append(cw.Middle(playwright, a, b, ids, **how))
        return made[-1]
    yield between
    for one in made:
        one.close()


def _panel(page) -> str:
    """The state of the panel with the numbers; None while it is not there to be seen."""
    return page.evaluate("""() => {
        const panel = document.getElementById('call-check-panel');
        return panel && panel.getClientRects().length ? panel.dataset.state : null;
    }""")


def _words(page) -> str:
    """What the page tells the person beside the call itself."""
    return page.evaluate("""() => Array.from(document.querySelectorAll(
        '#toast-container .toast, .call-ended, #call-cannot'), (n) => n.textContent).join(' | ')""")


def _numbers(page) -> tuple:
    """(what this person reads aloud, what the other one should read), as they stand on the page."""
    return tuple(page.locator(f"#call-check-{one}").inner_text() for one in ("own", "theirs"))


def _press(page, button):
    """As a person presses: once the button takes it."""
    page.wait_for_function("(id) => !document.getElementById(id).disabled", arg=button, timeout=10000)
    page.locator(f"#{button}").click()


RED = "Somebody may be listening. Leave this call and do not use it for anything private."


@between_all
def test_a_vault_in_the_middle_hears_the_call_and_the_numbers_show_it(people, middle, bench):
    a, b = people.open("ada"), people.open("bob")
    between = middle(a, b)
    people.call(a, b)
    for one in (a, b):
        between.until(one.page, one.heard, 40, f"{one.who} hears nothing through the middle")
        assert one.page.locator("#call-sign").get_attribute("data-state") == "encrypted"
        assert one.page.locator("#call-checked").get_attribute("data-state") == "not-checked"
    # It is really in the middle: what came is not sound to it before it opens it, and is after.
    between.until(a.page, lambda: min(len(between.kept(who)[1]) for who in ("ada", "bob")) > 100, 20)
    for who in ("ada", "bob"):
        raw, plain = between.kept(who)
        came, opened = bench.sound(raw, who), bench.sound(plain, who)
        print(who, came, opened)
        assert came["share"] < 0.05 < 0.5 < opened["share"]

    a.page.locator("#call-check").click()
    for one in (a, b):
        between.until(one.page, lambda: _panel(one.page) == "numbers", 15, f"{one.who} is shown no number")
    (ada_reads, ada_expects), (bob_reads, bob_expects) = _numbers(a.page), _numbers(b.page)
    print(ada_reads, ada_expects, bob_reads, bob_expects)
    assert (ada_reads, ada_expects) == between.expects("ada") and (bob_reads, bob_expects) == between.expects("bob")
    assert ada_reads != bob_expects and bob_reads != ada_expects

    _press(b.page, "call-check-different")
    between.until(b.page, lambda: b.page.locator("#call-check-note").get_attribute("data-say") == "again", 5)
    assert b.page.locator("#call-checked").get_attribute("data-state") == "not-checked"
    _press(b.page, "call-check-different")
    checked = b.page.locator("#call-checked")
    between.until(b.page, lambda: checked.get_attribute("data-state") == "wrong", 5)
    assert checked.inner_text() == RED
    assert a.page.locator("#call-checked").get_attribute("data-state") == "not-checked"
    # Another round, and "Same" to it: it stays.
    before = b.page.locator("#call-check-panel").get_attribute("data-round")
    b.page.locator("#call-check-again").click()
    between.until(b.page, lambda: _panel(b.page) == "numbers"
                  and b.page.locator("#call-check-panel").get_attribute("data-round") != before, 15)
    _press(b.page, "call-check-same")
    b.page.wait_for_timeout(1000)
    assert checked.get_attribute("data-state") == "wrong" and checked.inner_text() == RED
    assert b.page.locator("#call-was-wrong").inner_text() == "A number was different earlier in this call."


def test_a_middle_that_passes_the_check_on_gets_no_number_shown(people, middle):
    """It passes on what the other page really said, hoping for the same numbers on both sides."""
    a, b = people.open("ada"), people.open("bob")
    between = middle(a, b, passes_on=True)
    people.call(a, b)
    for one in (a, b):
        between.until(one.page, one.heard, 40, f"{one.who} hears nothing through the middle")
    a.page.locator("#call-check").click()
    for one in (a, b):
        between.until(one.page, lambda: _panel(one.page) == "failed", 15, f"{one.who}: the round did not end")
        assert one.page.locator("#call-check-note").get_attribute("data-say") == "did-not-fit"
        assert _numbers(one.page) == ("", "")
        assert one.page.locator("#call-checked").get_attribute("data-state") == "not-checked"


@between_all
def test_without_anybody_in_between_the_numbers_are_the_same(people):
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b)
    cw.hears(a, b, seconds=40)
    a.page.locator("#call-check").click()
    for one in (a, b):
        cw.until(one.page, lambda: _panel(one.page) == "numbers", 15, f"{one.who} is shown no number")
    assert _numbers(a.page) == _numbers(b.page)[::-1]
    assert _numbers(a.page)[0] != _numbers(a.page)[1]
    assert re.fullmatch(r"\d{4} \d{4}", _numbers(a.page)[0])


# ---- What a vault may change on the way -----------------------------------------------------------------------------

def _why(person) -> list:
    """The reason this page gives for the end of the call."""
    return person.page.locator(".call-ended[data-why]").evaluate_all("(all) => all.map((n) => n.dataset.why)")


def _parts(sdp: str) -> list:
    return re.split(r"(?=^m=)", sdp, flags=re.M)


def _line_added(sdp: str) -> str:
    top, *parts = _parts(sdp)
    more = re.sub(r"^a=mid:.*$", "a=mid:more\r", re.sub(r"^a=ssrc.*\n", "", parts[0], flags=re.M), flags=re.M)
    more = more.replace("\r\r", "\r")
    top = re.sub(r"^(a=group:BUNDLE [^\r\n]*)", r"\1 more", top, flags=re.M)
    return "".join([top, *parts, more])


def _line_first(sdp: str) -> str:
    """The picture's line before the sound's: the number of lines is right, their order is not."""
    top, sound, picture, *rest = _parts(sdp)
    return "".join([top, picture, sound, *rest])


def _codec_added(sdp: str) -> str:
    """Sound as the telephone has it, under the number that needs no name."""
    return re.sub(r"^(m=audio [^\r\n]*)", r"\1 0", sdp, count=1, flags=re.M)


def _certificate(sdp: str) -> str:
    return re.sub(r"(a=fingerprint:sha-256 )[0-9A-F:]+", lambda m: m[1] + ":".join(["AB"] * 32), sdp)


def _certificate_of_pictures(sdp: str) -> str:
    """Only the line of pictures is told another one. (Firefox says its own once for all lines, at the top.)"""
    top, sound, picture, *rest = _parts(sdp)
    other = _certificate(picture)
    if other == picture:
        other = picture + "a=fingerprint:sha-256 " + ":".join(["AB"] * 32) + "\r\n"
    return "".join([top, sound, other, *rest])


SPOILS = {"a line more": _line_added, "the lines in another order": _line_first, "another codec": _codec_added,
          "another certificate": _certificate, "another certificate for the pictures": _certificate_of_pictures}


@between_all
@pytest.mark.parametrize("kind", ["offer", "answer"])
@pytest.mark.parametrize("what", [*SPOILS, "another key"])
def test_what_a_vault_changes_on_the_way_ends_the_call_and_nothing_leaves(people, what, kind):
    a, b = people.open("ada"), people.open("bob")
    told = b if kind == "offer" else a
    changed = []

    def spoil(event):
        signal, about = event.get("signal") or {}, event.get("about_keys") or {}
        if what == "another key":
            other = keys.b64(keys.key_from_seed(os.urandom(32)).public_key)
            if kind == "offer" and signal.get("type") == "offer":
                changed.append(signal.update(key=other))
            elif kind == "answer" and event["call_event"] == "answered" and about.get("key"):
                changed.append(about.update(key=other))
        elif signal.get("type") == kind:
            was = signal["sdp"]
            signal["sdp"] = SPOILS[what](was)
            assert signal["sdp"] != was
            changed.append(signal["sdp"])
        return [event]
    told.vault.change = spoil
    people.call(a, b, "video", "accept-video")
    ended = "() => !window.Calls.inCall()"
    for one in (a, b):
        one.page.wait_for_function(ended, timeout=30000)
    assert changed
    said = [_why(one) for one in (a, b)]
    print(what, kind, said)
    assert "changed" in said[0] + said[1], said
    for one in (a, b):
        # Neither page may say so of a connection that never came up.
        assert "encrypted" not in [is_ for _, is_ in one.signs()], one.signs()
        assert not one.heard()
        all_of_them, _ = people.packets(one, a, b)
        left = [p for p in all_of_them if p.out and p.payload]
        assert not left, f"{len(left)} packets left {one.who}'s browser"


@pytest.mark.parametrize("where, what", [("offer", "key"), ("offer", "half"), ("answer", "half"), ("answered", "key")])
def test_a_vault_that_takes_the_keys_out_gets_no_call(people, where, what):
    a, b = people.open("ada"), people.open("bob")
    took = []

    def strip(event):
        about = event.get("about_keys") if where == "answered" else event.get("signal")
        if _is(event, where) and about and what in about:
            took.append(about.pop(what))
            if where == "answered":
                event["about_keys"] = about or None
        return [event]
    (b if where == "offer" else a).vault.change = strip
    people.call(a, b, "video", "accept-video")
    if where == "answered":
        # The vault is asked for it once more and says it: a message that was lost looks the same.
        cw.hears(a, b, seconds=40)
        sealed = True
    else:
        for one in (a, b):
            one.page.wait_for_function("() => !window.Calls.inCall()", timeout=30000)
        assert "no-keys" in _why(a) + _why(b)
        sealed = False
    assert took
    for one in (a, b):
        packets, names = people.packets(one, a, b)
        left = [f for _, f in cw.sounds(packets, names, out=True)]
        assert bool(left) == sealed and all(key == 0 for key, _ in cw.seals(left))
        assert sealed or not [p for p in packets if p.out and p.payload]


@pytest.mark.parametrize("what", ["a line more", "another codec", "another certificate", "another key"])
def test_a_change_during_a_call_lets_nothing_readable_out(people, bench, what):
    """The vault asks the caller for a new offer, as the other page would after a break, and changes it on the way."""
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b)
    cw.hears(a, b, seconds=40)
    a.page.wait_for_timeout(1500)
    changed = []

    def spoil(event):
        signal = event.get("signal") or {}
        if signal.get("type") == "offer":
            if what == "another key":
                signal["key"] = keys.b64(keys.key_from_seed(os.urandom(32)).public_key)
            else:
                signal["sdp"] = SPOILS[what](signal["sdp"])
            changed.append(signal)
        return [event]
    b.vault.change = spoil
    last = next(e for _, e in reversed(a.vault.told) if e.get("signal"))
    a.vault.tell({**last, "signal": {"type": "restart"}})
    cw.until(a.page, lambda: changed, 10, "ada offered nothing")
    a.page.wait_for_timeout(8000)
    going = [one.page.evaluate("() => window.Calls.inCall()") for one in (a, b)]
    print(what, "goes on", going, _why(a), _why(b))
    assert going[0] == going[1]
    if going[0]:
        cw.hears(a, b, seconds=5)           # as if that text had never come
        assert what in ("another certificate", "another key")
    else:
        assert "changed" in _why(a) + _why(b)
    for one in (a, b):
        packets, names = people.packets(one, a, b)
        sound = [f for _, f in cw.sounds(packets, names, out=True)]
        assert bench.sound(sound, one.who)["share"] < 0.05
        assert {key for key, _ in cw.seals(sound)} == {0} and not cw.strangers(packets, names)


# ---- Nothing before there is a secret -------------------------------------------------------------------------------

def _is(event, kind) -> bool:
    """Whether this is the message that is meant: 'answered', a signal by its type, or a step of the check."""
    return kind in (event["call_event"], (event.get("signal") or {}).get("type"), (event.get("about_keys") or {}).get(
        "kind"))


def _late(person, kind, seconds):
    """The first such message to this person comes that much later: what does it is to be called while waiting."""
    held = []

    def change(event):
        if _is(event, kind) and not held:
            held.append((time.monotonic() + seconds, event))
            return []
        return [event]

    def give():
        if held and held[0] and time.monotonic() > held[0][0]:
            person.vault.tell(held[0][1])
            held[0] = ()
        return bool(held) and not held[0]
    person.vault.change = change
    return give


@pytest.mark.parametrize("late", [None, "answered", "offer", "answer"])
def test_nothing_leaves_before_there_is_a_secret(people, late):
    a, b = people.open("ada"), people.open("bob")
    to = b if late == "offer" else a
    # The caller has the secret with the answer, the other one with the offer.
    give = _late(to, late, 5.0) if late else (lambda: True)
    rung, _ = people.call(a, b, "video", "accept-video")
    cw.until(a.page, give, 20)
    cw.hears(a, b, seconds=40)
    _enough(people, a, b)
    for one, needs in ((a, "answer"), (b, "offer")):
        had = next(at for at, event in one.vault.told if (event.get("signal") or {}).get("type") == needs)
        all_of_them, names = people.packets(one, a, b)
        out = [p for p in all_of_them if p.out and p.payload]
        sound = [f for _, f in cw.sounds(all_of_them, names, out=True)]
        said = next(at for at, is_ in one.signs() if is_ == "encrypted")
        print(late, one.who, "secret", round(had - rung, 2), "sign", round(said - rung, 2),
              "first packet", round(out[0].at - rung, 2), "first number", cw.seals(sound)[0])
        assert out[0].at > had
        # The first frame of all is the first one sealed: none went before it.
        assert cw.seals(sound)[0] == (0, 0)


# ---- Messages that are lost, or come twice --------------------------------------------------------------------------

def _both_or_neither(people, a, b, seconds):
    """Both hear each other, or the call is over on both sides with a reason to read. How it ended, and after how
    long."""
    since = time.time()

    def there():
        if all([t for t in one.heard() if t > since] for one in (a, b)):
            return "up"
        if not any(one.page.evaluate("() => window.Calls.inCall()") for one in (a, b)):
            return "over"
        return ""
    how = cw.until(a.page, there, seconds, "one side goes on and does not hear the other")
    return how, time.time() - since, [_words(one.page) for one in (a, b)]


@pytest.mark.parametrize("how", ["lost", "twice"])
@pytest.mark.parametrize("kind", ["answered", "offer", "answer"])
def test_a_message_that_is_lost_or_comes_twice_leaves_nobody_in_silence(people, kind, how):
    a, b = people.open("ada"), people.open("bob")
    done = []

    def change(event):
        if not _is(event, kind) or done:
            return [event]
        done.append(event)
        return [] if how == "lost" else [event, event]
    (b if kind == "offer" else a).vault.change = change
    # A message that comes twice meets the first one at another moment each time.
    for more in range(1 if how == "lost" else 3):
        if more:
            a.page.locator('.call-btn[data-key="leave"]').click()
            for one in (a, b):
                one.page.wait_for_function("() => !window.Calls.inCall()", timeout=15000)
            a.page.wait_for_timeout(1500)
            done.clear()
        since = time.time()
        people.call(a, b, "video", "accept-video")
        ended, took, words = _both_or_neither(people, a, b, 40)
        print(kind, how, ended, round(took, 1), a.signs(), b.signs(), words)
        assert done
        if ended == "over":
            break
    # That the call was answered the vault says again when it is asked, so there the call comes up all the same.
    if how == "lost" and kind != "answered" and ended == "over":
        # Never silence on one side: both are told, at the same time.
        assert all("could not be connected" in one or "not connected" in one for one in words), words
        return
    assert ended == "up"
    # And once: a second number would be a second connection.
    numbers = {e["signal"].get("gen") for at, e in b.vault.told
               if at > since and (e.get("signal") or {}).get("type") == "offer"}
    assert len(numbers) == 1, numbers
    # It lasts: a second connection that comes up late must not take the first one's place in silence.
    a.page.wait_for_timeout(6000)
    cw.hears(a, b, seconds=5)
    for one in (a, b):
        all_of_them, names = people.packets(one, a, b)
        assert {key for key, _ in cw.seals([f for _, f in cw.sounds(all_of_them, names, out=True)])} == {0}


@pytest.mark.parametrize("how", ["lost", "twice"])
@pytest.mark.parametrize("kind", ["round", "promise", "value"])
def test_a_step_of_the_check_that_is_lost_or_comes_twice(people, kind, how):
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b)
    cw.hears(a, b, seconds=40)
    done = []

    def change(event):
        if not _is(event, kind) or done:
            return [event]
        done.append(event)
        return [] if how == "lost" else [event, event]
    b.vault.change = change
    a.page.locator("#call-check").click()
    want = {"numbers"} if how == "twice" else {"numbers", "failed"}
    for one in (a, b):
        cw.until(one.page, lambda: _panel(one.page) in want | ({None} if one is b and kind == "round" else set()), 30,
                 f"{one.who}'s check hangs")
    print(kind, how, [(_panel(one.page), _numbers(one.page)) for one in (a, b)])
    assert done
    if _panel(a.page) == _panel(b.page) == "numbers":
        assert _numbers(a.page) == _numbers(b.page)[::-1]
    # Whoever has no number is told so, and nobody is called checked.
    for one in (a, b):
        assert one.page.locator("#call-checked").get_attribute("data-state") == "not-checked"
    a.vault.change = b.vault.change = lambda event: [event]
    cw.hears(a, b, seconds=5)


# ---- The check, as people do it -------------------------------------------------------------------------------------

def _say(page):
    return page.locator("#call-check-note").get_attribute("data-say")


def _checked(page):
    return page.locator("#call-checked").get_attribute("data-state")


def _round(page):
    return page.locator("#call-check-panel").get_attribute("data-round")


@pytest.fixture
def numbers(people):
    """A call in which both have the two numbers before them."""
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b)
    cw.hears(a, b, seconds=40)
    a.page.locator("#call-check").click()
    for one in (a, b):
        cw.until(one.page, lambda: _panel(one.page) == "numbers", 15, f"{one.who} is shown no number")
    return a, b


def test_same_on_both_sides_is_checked_on_both(numbers):
    for one in numbers:
        assert _checked(one.page) == "not-checked"
        _press(one.page, "call-check-same")
        cw.until(one.page, lambda: _checked(one.page) == "checked", 5)
    numbers[0].page.wait_for_timeout(1000)
    assert [_checked(one.page) for one in numbers] == ["checked", "checked"]


def test_one_wrong_press_asks_to_listen_again(numbers):
    a, b = numbers
    _press(b.page, "call-check-different")
    cw.until(b.page, lambda: _say(b.page) == "again", 5)
    b.page.wait_for_timeout(1500)
    assert _checked(b.page) == _checked(a.page) == "not-checked"
    _press(b.page, "call-check-same")
    cw.until(b.page, lambda: _checked(b.page) == "checked", 5)
    assert b.page.locator("#call-was-wrong").count() == 0


def test_two_quick_presses_are_one_answer(numbers):
    a, b = numbers
    b.page.wait_for_function("() => !document.getElementById('call-check-different').disabled", timeout=10000)
    spot = b.page.locator("#call-check-different").bounding_box()
    where = (spot["x"] + spot["width"] / 2, spot["y"] + spot["height"] / 2)
    b.page.mouse.dblclick(*where)
    b.page.wait_for_timeout(200)
    b.page.mouse.click(*where)
    b.page.wait_for_timeout(1000)
    assert _checked(b.page) == "not-checked" and _say(b.page) == "again"


@pytest.mark.parametrize("button", ["same", "different"])
def test_a_press_as_new_numbers_come_is_not_for_them(numbers, button):
    """The other person begins again while this one is about to press: what they press they meant for the old number."""
    a, b = numbers
    before = _round(a.page)
    a.page.wait_for_function("() => !document.getElementById('call-check-same').disabled", timeout=10000)
    # The press itself, at the moment the new number stands there, as a finger on its way would.
    a.page.evaluate("""(id) => {
        const own = document.getElementById('call-check-own'), was = own.textContent;
        window.__pressed = 0;
        const press = () => {
            const now = document.getElementById('call-check-own').textContent;
            if (now && now !== was) { document.getElementById(id).click(); window.__pressed += 1; }
            if (window.__pressed < 5) setTimeout(press, window.__pressed ? 100 : 5);
        };
        press();
    }""", f"call-check-{button}")
    _press(b.page, "call-check-same")
    b.page.locator("#call-check-again").click()
    cw.until(a.page, lambda: a.page.evaluate("() => window.__pressed") >= 5, 15, "no new number came")
    assert _round(a.page) != before
    assert _checked(a.page) == "not-checked" and _say(a.page) == "new"
    # And for the new one they can still answer.
    _press(a.page, "call-check-same")
    cw.until(a.page, lambda: _checked(a.page) == "checked", 5)


# ---- Two windows, a screen, a break in the line ---------------------------------------------------------------------

def test_a_second_window_stops_ringing_and_never_has_the_call(people):
    a, b, other = people.open("ada"), people.open("bob"), people.open("bob")
    people.call(a, b)
    ring = other.page.locator(".call-incoming")
    cw.until(other.page, lambda: any(e["call_event"] == "ring" for _, e in other.vault.told), 10)
    cw.until(other.page, lambda: ring.count() == 0, 5, "it goes on ringing")
    cw.hears(a, b, seconds=40)
    other.page.wait_for_timeout(3000)
    assert not other.page.evaluate("() => window.Calls.inCall()")
    assert other.signs() == [] and not other.heard()
    # It got none of the call's keys, and said none.
    assert not [path for _, path, _ in other.said if path in ("answer", "signal", "keys", "alive")], other.said
    cw.hears(a, b, seconds=5)


@pytest.mark.parametrize("kind", ["audio", "video"])
def test_a_screen_comes_as_a_screen_and_the_camera_after_it(people, kind):
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b, kind, "accept" if kind == "audio" else "accept-video")
    cw.hears(a, b, seconds=40)
    theirs = b.page.locator("#call-remote-video")
    if kind == "video":
        cw.until(b.page, lambda: cw.seen_by(b.page, "ada") > 0.9, 20)
        assert "is-screen" not in theirs.get_attribute("class").split()
    shown = time.time()                     # before the press: a click comes back late on a busy machine
    a.page.locator('.call-btn[data-key="screen"]').click()
    cw.until(b.page, lambda: cw.seen_by(b.page, "screen") > 0.9, 20, "bob does not see the screen")
    print(kind, "screen seen after", round(time.time() - shown, 1))
    assert "is-screen" in theirs.get_attribute("class").split()
    a.page.wait_for_timeout(2000)
    stopped = time.time()
    a.page.locator('.call-btn[data-key="screen"]').click()
    cw.until(b.page, lambda: "is-screen" not in (theirs.get_attribute("class") or "").split(), 10)
    if kind == "video":
        cw.until(b.page, lambda: cw.seen_by(b.page, "ada") > 0.9, 20, "the camera does not come back")
    all_of_them, names = people.packets(a, a, b)
    by_source = {}
    for at, frame in cw.pictures(all_of_them, names, out=True):
        by_source.setdefault(cw.seals([frame], picture=True)[0][0], []).append(at)
    print({n: (len(at), round(min(at) - shown, 2), round(max(at) - stopped, 2)) for n, at in by_source.items()})
    assert set(by_source) == ({2} if kind == "audio" else {1, 2})
    assert min(by_source[2]) > shown and max(by_source[2]) < stopped + 1.5
    cw.hears(a, b, seconds=5)


@pytest.fixture
def cable(people):
    made = []
    yield lambda a, b: made.append(cw.Cable(a, b)) or made[-1]
    for one in made:
        one.close()


@between_all
@pytest.mark.parametrize("seconds", [4, 15])
def test_a_break_in_the_line_and_back(people, cable, seconds):
    a, b = people.open("ada"), people.open("bob")
    line = cable(a, b)
    people.call(a, b)
    cw.hears(a, b, seconds=40)
    a.page.locator("#call-check").click()
    for one in (a, b):
        _press(one.page, "call-check-same")
    for one in (a, b):
        cw.until(one.page, lambda: _checked(one.page) == "checked", 5)
        one.page.evaluate("() => (document.getElementById('call-check-close') || { click() {} }).click()")
        cw.until(one.page, lambda: _panel(one.page) is None, 5)
    rounds = len([1 for _, path, _ in a.said + b.said if path == "keys"])
    before = {one.who: len(one.signs()) for one in (a, b)}
    line.pulled = True
    a.page.wait_for_timeout(seconds * 1000)
    for one in (a, b):
        assert not [t for t in one.heard() if t > time.time() - 2], "the line was not cut"
    line.pulled = False
    back = time.time()
    assert line.passed > 100, "the call does not go through the cable"
    cw.hears(a, b, seconds=40)
    after = {one.who: round(next(t for t in one.heard() if t > back) - back, 2) for one in (a, b)}
    print("sound back after", after)
    a.page.wait_for_timeout(3000)
    for one in (a, b):
        assert _checked(one.page) == "checked"
        assert _panel(one.page) is None and one.page.evaluate("() => window.Calls.inCall()")
        assert "plain" not in [is_ for _, is_ in one.signs()[before[one.who]:]]
        # Still sealed, and still no number under one key twice: a new connection has a new source and new keys.
        all_of_them, names = people.packets(one, a, b)
        by_source = {}
        for p in all_of_them:
            if p.out and p.payload and names.get(p.type) == "opus":
                by_source.setdefault(p.source, []).append(p.payload)
        for frames in by_source.values():
            seals = cw.seals(frames)
            assert {key for key, _ in seals} == {0} and len(set(seals)) == len(seals)
        print(one.who, {s: (len(f), cw.seals(f)[0], cw.seals(f)[-1]) for s, f in by_source.items()})
    assert len([1 for _, path, _ in a.said + b.said if path == "keys"]) == rounds
    cw.hears(a, b, seconds=5)


# ---- A worker that is slow at first ---------------------------------------------------------------------------------

# From the secret on it takes three seconds to answer about a line, longer than the page waits; after four it is quick.
SLOW_AT_FIRST = """{
    const say = self.postMessage.bind(self), late = new Set();
    let from = 0;
    self.addEventListener('message', ({ data }) => {
        if (data.op === 'secret') from = from || Date.now();
        if (data.op !== 'stream' || data.side !== 'send' || data.media !== '%s') return;
        if (from && Date.now() - from < 4000) late.add(data.id);
    });
    self.postMessage = (what, ...more) => {
        if (late.delete(what && what.id)) setTimeout(() => say(what, ...more), 3000);
        else say(what, ...more);
    };
}
"""


@pytest.mark.parametrize("media", ["audio", "video"])
def test_late_answers_of_the_worker_leave_nobody_unheard_or_unseen(people, media):
    whole = (Path(__file__).resolve().parents[1] / "static/js/call_frames.worker.js").read_text(encoding="utf-8")
    a, b = people.open("ada", worker=SLOW_AT_FIRST % media + whole), people.open("bob")
    people.call(a, b, "video", "accept-video")
    began = time.time()
    cw.hears(a, b, seconds=20)
    cw.until(b.page, lambda: cw.seen_by(b.page, "ada") > 0.9, 20, "bob does not see ada")
    print(media, "all there after", round(time.time() - began, 1))
    a.page.wait_for_timeout(4000)
    cw.hears(a, b, seconds=5)


# ---- A page from before the update, or a browser that cannot --------------------------------------------------------

NO_TRANSFORM = "delete RTCRtpSender.prototype.transform; delete RTCRtpReceiver.prototype.transform;"


@pytest.mark.parametrize("without", ["ada", "bob", "bob's browser"])
def test_a_page_with_keys_and_one_without_make_no_call(people, without):
    a = people.open("ada", init=[BEFORE] if without == "ada" else [])
    b = people.open("bob", init={"bob": [BEFORE], "bob's browser": [NO_TRANSFORM]}.get(without, []))
    a.page.evaluate("([id, kind]) => { window.Calls.start(id, kind); }", [people.conversation, "audio"])
    if without == "ada":
        cw.until(a.page, lambda: "before the update" in _words(a.page), 10, "ada pressed and is not told why")
    else:
        b.page.locator(".call-incoming").wait_for(state="visible", timeout=20000)
    if without == "bob's browser":
        assert b.page.locator(".call-incoming [data-key=accept]").count() == 0
        assert "can't take encrypted calls" in b.page.locator(".call-incoming-cannot").inner_text()
        a.page.locator("#call-cannot").wait_for(state="visible", timeout=5000)
    elif without == "bob":
        b.page.locator(".call-incoming [data-key=accept]").click()
        # Why comes with the answer to the press, a moment after the word that the call is over.
        cw.until(b.page, lambda: "before the update" in _words(b.page), 10, "bob pressed and is not told why")
        print(without, "bob is told:", _words(b.page), "ada is told:", _words(a.page))
    b.page.wait_for_timeout(5000)
    for one in (a, b):
        packets, _ = people.packets(one, a, b)
        assert not [p for p in packets if p.out and p.payload] and not one.heard()
    # The chat goes on.
    c = ApiClient(cw.BASE_URL)
    c.login(people.users["ada"]["_username"], people.users["ada"]["_password"])
    assert c.post(f"/chat/conversations/{people.conversation}/messages", json={"text": "hello"}).status_code == 200
    assert not b.page.evaluate("() => window.Calls.inCall()")
    if without == "ada":
        assert b.page.locator(".call-incoming").count() == 0, "it rings for a call that was refused"
    elif without == "bob":
        # And the caller learns that it was taken in vain, and why.
        cw.until(a.page, lambda: "update" in _words(a.page).lower(), 5, "ada goes on ringing and is told nothing")
