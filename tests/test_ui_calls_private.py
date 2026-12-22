"""UI: whether a call between two people is really encrypted, asked from outside the pages: two people, each in a
browser of their own, with a known sound and a known picture, and somebody hostile in between (tests/_call_watch.py).

  * what leaves each browser is read off its packets: neither the browser's own decoders nor a look at the bytes find
    the sound or the picture in it, while the other person hears and sees both; the same look finds both in a call
    without keys of its own; no packet says how loud it is;
  * a vault that puts keys of its own between the two hears the call, and the two numbers read aloud differ;
  * a vault that changes a key, a certificate or a line on the way gets not one packet of sound or pictures.
"""
import os
import re
from pathlib import Path

import pytest

import _call_watch as cw
import call_keys_reference as keys
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_ui_calls import _conversation, _of_the_page, pair  # noqa: F401

pytestmark = pytest.mark.ui


@pytest.fixture(scope="session")
def sources(tmp_path_factory):
    return cw.Sources(tmp_path_factory.mktemp("sources"))


@pytest.fixture(params=["chromium", "firefox"])
def engine(request, playwright):
    if not Path(getattr(playwright, request.param).executable_path).exists():
        pytest.skip(f"{request.param} is not installed for Playwright on this machine")
    return request.param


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


def test_the_same_look_finds_both_in_a_call_without_keys(people, bench):
    a, b = people.open("ada", primitives=False), people.open("bob", primitives=False)
    people.call(a, b, "video", "accept-video")
    cw.hears(a, b, seconds=40)
    _enough(people, a, b)
    for who, sound, pictures, heard, seen, strange in _what_left(people, bench, a, b):
        print(who, len(sound), len(pictures), heard, seen, {len(f) for f in sound})
        assert heard["share"] > 0.5, heard
        assert seen["best"] > 0.9, seen


LOUDNESS = ("urn:ietf:params:rtp-hdrext:ssrc-audio-level", "urn:ietf:params:rtp-hdrext:csrc-audio-level")


def test_no_packet_says_how_loud_the_sound_is(people):
    """How loud each moment is shows who speaks and when, and stands outside every seal."""
    a, b = people.open("ada"), people.open("bob")
    people.call(a, b)
    cw.hears(a, b, seconds=40)
    _enough(people, a, b, sound=60, pictures=0)
    for one in (a, b):
        all_of_them, names = people.packets(one, a, b)
        called = cw.beside_names(*a.texts(), *b.texts())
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
    return page.evaluate("() => (document.getElementById('call-check-panel') || { dataset: {} }).dataset.state")


def _numbers(page) -> tuple:
    """(what this person reads aloud, what the other one should read), as they stand on the page."""
    return tuple(page.locator(f"#call-check-{one}").inner_text() for one in ("own", "theirs"))


def _press(page, button):
    """As a person presses: once the button takes it."""
    page.wait_for_function("(id) => !document.getElementById(id).disabled", arg=button, timeout=10000)
    page.locator(f"#{button}").click()


RED = "Somebody may be listening. Leave this call and do not use it for anything private."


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
    """Only the second line is told another one."""
    top, sound, picture, *rest = _parts(sdp)
    return "".join([top, sound, _certificate(picture), *rest])


SPOILS = {"a line more": _line_added, "the lines in another order": _line_first, "another codec": _codec_added,
          "another certificate": _certificate, "another certificate for the pictures": _certificate_of_pictures}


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
    said = [one.page.locator(".call-ended[data-why]").evaluate_all("(all) => all.map((n) => n.dataset.why)")
            for one in (a, b)]
    print(what, kind, said)
    assert "changed" in said[0] + said[1], said
    assert "encrypted" not in [is_ for _, is_ in told.signs()], told.signs()
    for one in (a, b):
        assert not one.heard()
        all_of_them, _ = people.packets(one, a, b)
        left = [p for p in all_of_them if p.out and p.payload]
        assert not left, f"{len(left)} packets left {one.who}'s browser"
