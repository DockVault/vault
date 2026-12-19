"""UI: how a call's connections are doing, read from synthetic statistics (static/js/call_quality.js).

The file is loaded into a blank page (no vault needed) and given made-up readings, as getStats would give them:

  * one reading turns into the numbers that matter: the time there and back, packets lost either way (counted since
    the reading before), jitter, pictures frozen since the reading before, what holds back the picture sent, and the
    room on the way out;
  * the numbers grade the connection good, fair or poor;
  * the level shown is held steady: worse after two readings in a row, better after three, never flickering on one;
  * what a page sends is lowered a step once its upload or processor held it back two readings in a row, at most
    two steps, and raised a step after four readings with nothing holding it back (slow there and back, some of what
    is sent lost or little room on the way out do not, as none of them lowers it), twice as many each time a raise is
    undone on trial or in the readings it is watched after (the limit back a few readings, or well over a minute,
    after it), and half as many each time one holds through both; a camera gets smaller and slower, a screen only
    slower;
  * what holds back what this side sends is held as the level shown is: it does not come and go with each reading,
    nor while a raise is tried, nor change with each reading's reason, so the words a person is told about it stay
    put; and it is let go once nothing has held the picture back for a while, lowered or not, so they never stay for
    the rest of a call;
  * a connection followed from its first reading: the first two only start the counts (a connection starting is
    still finding how much it can send), then poor readings show poor and lower what is sent, and good ones undo it;
  * what a person is told about their own side, and only when it is theirs;
  * the sign on each person: bars and a word (not colour alone), with a plain tooltip.
"""
from pathlib import Path

import pytest

pytestmark = pytest.mark.ui

SCRIPT = Path(__file__).resolve().parent.parent / "static" / "js" / "call_quality.js"


@pytest.fixture
def q(page):
    page.set_content("<!doctype html><html><head><title>quality</title></head><body></body></html>")
    page.add_script_tag(path=str(SCRIPT))
    assert page.evaluate("() => typeof window.CallQuality.read") == "function"
    return page


def _pair(rtt=0.05, outgoing=2_000_000):
    return [
        {"id": "T1", "type": "transport", "selectedCandidatePairId": "CP2"},
        {"id": "CP1", "type": "candidate-pair", "state": "succeeded", "nominated": True, "currentRoundTripTime": 9.0},
        {"id": "CP2", "type": "candidate-pair", "state": "succeeded", "nominated": True, "currentRoundTripTime": rtt,
         "availableOutgoingBitrate": outgoing},
    ]


def _reading(rtt=0.05, out_loss=0.0, lost=0, received=1000, jitter=0.005, freezes=0, why="none", outgoing=2_000_000,
             video=True):
    entries = _pair(rtt, outgoing) + [
        {"id": "RI1", "type": "remote-inbound-rtp", "kind": "audio", "fractionLost": out_loss, "roundTripTime": rtt},
        {"id": "IA", "type": "inbound-rtp", "kind": "audio", "packetsLost": lost, "packetsReceived": received,
         "jitter": jitter},
        {"id": "IV", "type": "inbound-rtp", "kind": "video", "packetsLost": 0, "packetsReceived": 0, "jitter": 0,
         "freezeCount": freezes},
    ]
    if video:
        entries.append({"id": "OV", "type": "outbound-rtp", "kind": "video", "framesSent": 300, "bytesSent": 90000,
                        "qualityLimitationReason": why})
    return entries


READ = "([now, before]) => { const C = window.CallQuality; return C.read(now, before ? C.read(before, null) : null); }"


def test_a_reading_turns_into_the_numbers_that_matter(q):
    first = _reading(lost=10, received=1000, freezes=1)
    later = _reading(rtt=0.3, out_loss=0.04, lost=40, received=1270, jitter=0.02, freezes=3, why="bandwidth",
                     outgoing=150_000)
    m = q.evaluate(READ, [later, first])
    assert m["rtt"] == 0.3                                     # the pair the transport selected, not another
    assert m["outgoing"] == 150_000
    assert m["outLoss"] == 0.04
    assert m["inLoss"] == pytest.approx(30 / 300)              # since the reading before: 30 lost, 270 received
    assert m["loss"] == pytest.approx(0.1)
    assert m["jitter"] == 0.02
    assert m["freezes"] == 2
    assert m["limited"] == "bandwidth" and m["sendingVideo"] is True
    assert m["totals"] == {"lost": 40, "received": 1270, "frozen": 3}
    # The first reading: packets counted from the start, no frozen picture counted yet.
    m = q.evaluate(READ, [first, None])
    assert m["inLoss"] == pytest.approx(10 / 1010) and m["freezes"] == 0
    # Too few packets since the reading before say nothing about the share lost.
    m = q.evaluate(READ, [_reading(lost=15, received=1003), first])
    assert m["inLoss"] == 0
    # The processor holding the picture back is said over the upload; a report as a map reads the same.
    two = _reading(why="bandwidth") + [{"id": "OV2", "type": "outbound-rtp", "kind": "video", "framesSent": 5,
                                        "qualityLimitationReason": "cpu"}]
    assert q.evaluate("(e) => window.CallQuality.read(new Map(e.map((s) => [s.id, s])), null).limited", two) == "cpu"
    # No pair chosen yet: the time there and back the other side measured.
    alone = [s for s in _reading(rtt=0.2) if s["type"] not in ("transport", "candidate-pair")]
    assert q.evaluate(READ, [alone, None])["rtt"] == 0.2
    # Sound only: no picture sent, nothing holding one back.
    m = q.evaluate(READ, [_reading(video=False), None])
    assert m["sendingVideo"] is False and m["limited"] == ""


GRADE = "(m) => window.CallQuality.grade(Object.assign({rtt: 0.05, loss: 0, outLoss: 0, inLoss: 0, jitter: 0.005, " \
        "freezes: 0, limited: '', outgoing: 2000000, sendingVideo: true}, m))"


@pytest.mark.parametrize("numbers, level", [
    ({}, "good"),
    ({"rtt": 0.24, "loss": 0.019, "jitter": 0.029}, "good"),
    ({"rtt": 0.3}, "fair"),
    ({"loss": 0.03}, "fair"),
    ({"jitter": 0.04}, "fair"),
    ({"freezes": 1}, "fair"),
    ({"limited": "bandwidth"}, "fair"),
    ({"limited": "cpu"}, "fair"),
    ({"outgoing": 80_000}, "fair"),
    ({"outgoing": 80_000, "sendingVideo": False}, "good"),     # sound alone needs little room
    ({"rtt": 0.6}, "poor"),
    ({"loss": 0.1}, "poor"),
    ({"jitter": 0.12}, "poor"),
    ({"freezes": 2}, "poor"),
])
def test_the_numbers_grade_the_connection(q, numbers, level):
    assert q.evaluate(GRADE, numbers) == level


HOLD = """(levels) => {
    let s = null;
    return levels.map((l) => { s = window.CallQuality.hold(s, l); return s.shown; });
}"""


def test_the_level_shown_is_held_steady(q):
    # Worse after two readings in a row, never after one.
    assert q.evaluate(HOLD, ["poor", "good", "poor", "good"]) == ["good"] * 4
    assert q.evaluate(HOLD, ["poor", "poor"]) == ["good", "poor"]
    # To the least bad of the readings that moved it.
    assert q.evaluate(HOLD, ["poor", "fair"]) == ["good", "fair"]
    # Better after three in a row, to the least good of them; one reading at the level shown starts again.
    assert q.evaluate(HOLD, ["poor", "poor", "good", "good", "poor", "good", "fair", "good"]) == \
        ["good", "poor", "poor", "poor", "poor", "poor", "poor", "fair"]


ADAPT = """(readings) => {
    let s = null;
    return readings.map(([limited, outLoss, level]) => {
        s = window.CallQuality.adapt(s, { limited, outLoss }, level);
        return s.step;
    });
}"""
# (The level is passed as a page passed it before what is sent was raised on what holds it back alone.)


def test_what_is_sent_is_lowered_on_a_strained_connection_and_raised_when_good(q):
    held = ["bandwidth", 0, "fair"]
    good = ["", 0, "good"]
    # Two readings held back lower it a step, two more another, and no further.
    assert q.evaluate(ADAPT, [held] * 6) == [0, 1, 1, 2, 2, 2]
    # One held reading between others does nothing.
    assert q.evaluate(ADAPT, [held, good, held, good]) == [0, 0, 0, 0]
    # Much of what it sends lost on the way counts as held back; the processor too.
    assert q.evaluate(ADAPT, [["", 0.1, "poor"], ["", 0.1, "poor"]]) == [0, 1]
    assert q.evaluate(ADAPT, [["cpu", 0, "fair"], ["cpu", 0, "fair"]]) == [0, 1]
    # Raised a step after four readings with nothing holding it back, fair ones too (slow there and back, say), and
    # ones with some of what is sent lost on the way (under 8 %); one held back starts the count again.
    fair, lossy = ["", 0, "fair"], ["", 0.03, "fair"]
    assert q.evaluate(ADAPT, [held] * 4 + [good, fair, good, lossy, good] + [good, held] + [good] * 4) == \
        [0, 1, 1, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 0]


def test_a_camera_is_made_smaller_and_slower_a_screen_only_slower(q):
    lowered = "([kind, step, base]) => window.CallQuality.lowered(kind, step, base)"
    camera = {"maxBitrate": 250000, "maxFramerate": 15, "scaleResolutionDownBy": 1}
    assert q.evaluate(lowered, ["camera", 0, camera]) == camera
    assert q.evaluate(lowered, ["camera", 1, camera]) == {"maxBitrate": 125000, "maxFramerate": 8,
                                                          "scaleResolutionDownBy": 2}
    assert q.evaluate(lowered, ["camera", 2, camera]) == {"maxBitrate": 62500, "maxFramerate": 5,
                                                          "scaleResolutionDownBy": 4}
    screen = {"maxBitrate": 500000, "maxFramerate": 5, "scaleResolutionDownBy": 1}
    assert q.evaluate(lowered, ["screen", 1, screen]) == dict(screen, maxFramerate=3)
    assert q.evaluate(lowered, ["screen", 2, screen]) == dict(screen, maxFramerate=1)
    # With no limits of the page's own (a call between two): from the browser's usual ones.
    assert q.evaluate(lowered, ["camera", 1, {}]) == {"maxFramerate": 15, "scaleResolutionDownBy": 2}
    assert q.evaluate(lowered, ["screen", 2, {}]) == {"maxFramerate": 4}


FOLLOW = """(readings) => {
    let s = null;
    return readings.map((r) => {
        s = window.CallQuality.follow(s, r);
        return [s.shown, s.step, s.strained];
    });
}"""


def test_a_connection_is_followed_from_its_first_reading(q):
    poor = _reading(rtt=0.8, out_loss=0.1, why="bandwidth")
    good = _reading()
    seen = q.evaluate(FOLLOW, [poor] * 6 + [good] * 20)
    assert seen == [
        ["good", 0, ""], ["good", 0, ""],                           # starting: only counted
        ["good", 0, ""], ["poor", 1, "bandwidth"], ["poor", 1, "bandwidth"], ["poor", 2, "bandwidth"],
        ["poor", 2, "bandwidth"], ["poor", 2, "bandwidth"],
        ["good", 2, "bandwidth"],                                   # shown better after three good readings
        ["good", 1, "bandwidth"],                                   # a step back after four
        ["good", 1, "bandwidth"], ["good", 1, "bandwidth"], ["good", 1, "bandwidth"], ["good", 0, "bandwidth"],
    ] + [["good", 0, "bandwidth"]] * 11 + [
        ["good", 0, ""],                                            # let go once nothing held it back for as long as
    ]                                                               # a raise waits and is tried, and 8 more (4 + 8 + 8)
    # Packets are counted from one reading to the next, the first two included.
    assert q.evaluate("""(r) => { let s = null; r.forEach((x) => { s = window.CallQuality.follow(s, x); });
                                  return s.m.totals; }""",
                      [_reading(lost=0, received=100), _reading(lost=50, received=150)]) == \
        {"lost": 50, "received": 150, "frozen": 0}


# A connection followed, and what its person is told at each reading (sending a camera).
TOLD = """(readings) => {
    const C = window.CallQuality;
    let s = null;
    return readings.map((r) => {
        s = C.follow(s, r);
        return [s.step, C.hint([{ shown: s.shown, limited: s.strained }], { camera: true })];
    });
}"""


def _changes(told):
    return sum(1 for a, b in zip(told, told[1:]) if a[1] != b[1])


def test_what_a_person_is_told_stays_put_while_the_reason_comes_and_goes(q):
    """Lowered once (two readings held back), the browser then says the upload holds back the picture at every other
    reading only: what is sent stays lowered, and the words, told once, are not taken back and told again each time."""
    good, held = _reading(), _reading(why="bandwidth")
    told = q.evaluate(TOLD, [good, good, held, held] + [good, held] * 10)
    assert [step for step, _ in told[3:]] == [1] * 21
    assert told[3][1] == "Your connection is struggling: turning video off will help."
    assert _changes(told) == 1


# A connection whose upload carries the lowered picture but not the full one: held back at step 0, fine above it.
CEILING = """(n) => {
    const C = window.CallQuality;
    let s = null;
    const out = [];
    for (let i = 0; i < n; i++) {
        const lowered = s ? s.step > 0 : false;
        s = C.adapt(s, { limited: lowered ? '' : 'bandwidth', outLoss: 0 }, lowered ? 'good' : 'fair');
        out.push([s.step, s.why]);
    }
    return out;
}"""


def _gaps(steps):
    """The readings from each lowering to the raise after it."""
    lowers = [i for i in range(1, len(steps)) if steps[i] > steps[i - 1]]
    raises = [i for i in range(1, len(steps)) if steps[i] < steps[i - 1]]
    return [r - lw for lw, r in zip(lowers, raises)]


def test_a_raise_soon_undone_waits_longer_the_next_time_and_the_reason_is_held_through_it(q):
    """Each raise is tried after twice as many good readings as the one before, when the last was undone at once (at
    most 32), rather than every four; and what holds the picture back is not let go while a raise is tried."""
    seen = q.evaluate(CEILING, 100)
    assert _gaps([step for step, _ in seen]) == [4, 8, 16, 32]
    assert {why for _, why in seen[1:]} == {"bandwidth"}
    # A raise that holds through its trial and the readings it is watched after halves the wait: after the longest,
    # each time back in full for that long (32 + 32 readings) and then held back again, it is raised after 16
    # readings, then 8, then 4, and never fewer.
    waited = q.evaluate("""() => {
        const C = window.CallQuality;
        let s = null;
        const r = (limited) => { s = C.adapt(s, { limited, outLoss: 0 }, limited ? 'fair' : 'good'); return s.step; };
        for (let i = 0; i < 70; i++) r(s && s.step > 0 ? '' : 'bandwidth');
        const out = [];
        for (let round = 0; round < 4; round++) {
            for (let i = 0; i < 100 && s.step > 0; i++) r('');
            for (let i = 0; i < 64; i++) r('');
            r('bandwidth'); r('bandwidth');
            let n = 0;
            for (; n < 100 && s.step > 0; n++) r('');
            out.push(n);
        }
        return out;
    }""")
    assert waited == [16, 8, 4, 4]


# A connection whose limit comes back the ``k``-th reading after each raise (while lowered, nothing holds it back),
# and what its person is told at each reading (sending a camera).
RETURNS = """([k, n, held, clear]) => {
    const C = window.CallQuality;
    let s = null;
    let after = null;
    const out = [];
    for (let i = 0; i < n; i++) {
        const before = s ? s.step : 0;
        s = C.follow(s, before === 0 && (after === null || after >= k) ? held : clear);
        if (s.step < before) after = 1; else if (s.step > before) after = null; else if (after !== null) after += 1;
        out.push([s.step, C.hint([{ shown: s.shown, limited: s.strained }], { camera: true })]);
    }
    return out;
}"""


@pytest.mark.parametrize("k", [4, 6, 9, 10])
def test_a_limit_that_comes_back_a_few_readings_after_each_raise_backs_off_too_and_the_words_stay(q, k):
    """The upload carries the full picture for a few readings after each raise (as the rate climbs back), then holds
    it back again: that raise was undone on trial, or while watched after it, so each one waits twice as long, and
    the words, told once, stay."""
    told = q.evaluate(RETURNS, [k, 150, _reading(why="bandwidth"), _reading()])
    assert _gaps([step for step, _ in told]) == [4, 8, 16, 32, 32]
    assert told[3][1] == "Your connection is struggling: turning video off will help."
    assert _changes(told) == 1


def test_a_limit_that_comes_back_long_after_each_raise_backs_off_too_and_the_words_stay_once_it_waits_longest(q):
    """The limit back 30 readings (75 s) after each raise, well after its trial: still within the readings a raise
    is watched after, so each raise waits twice as long. The words may be taken back while the wait is short (the
    raise held its trial, and 8 readings more), but from the fourth lowering, the wait the longest, they stay."""
    told = q.evaluate(RETURNS, [30, 300, _reading(why="bandwidth"), _reading()])
    steps = [step for step, _ in told]
    assert _gaps(steps) == [4, 8, 16, 32, 32, 32]
    lowered = [i for i in range(1, len(steps)) if steps[i] > steps[i - 1]]
    assert told[lowered[3]][1] == "Your connection is struggling: turning video off will help."
    assert _changes(told[lowered[3]:]) == 0


# Raises undone at once until the wait is the longest (32 readings), then nothing holds the picture back but one
# reading in 20 is fair (jitter): what the page sends and says, reading by reading.
STUCK = """([held, clear, fair]) => {
    const C = window.CallQuality;
    let s = null;
    let lowers = 0;
    for (let i = 0; i < 200 && lowers < 5; i++) {
        const before = s ? s.step : 0;
        s = C.follow(s, before === 0 ? held : clear);
        if (s.step > before) lowers += 1;
    }
    const out = [];
    for (let i = 1; i <= 120; i++) {
        s = C.follow(s, i % 20 === 0 ? fair : clear);
        out.push([s.step, C.hint([{ shown: s.shown, limited: s.strained }], { camera: true })]);
    }
    return out;
}"""


def test_after_the_longest_wait_a_fair_reading_now_and_then_neither_keeps_the_picture_lowered_nor_the_words(q):
    told = q.evaluate(STUCK, [_reading(why="bandwidth"), _reading(), _reading(jitter=0.05)])
    assert told[0] == [1, "Your connection is struggling: turning video off will help."]
    assert [step for step, _ in told].index(0) == 31                  # raised after the 32 readings it waits
    assert [said for _, said in told].index("") == 71                 # let go once that raise held its trial, and
    assert {step for step, _ in told[31:]} == {0} and {said for _, said in told[71:]} == {""}    # 8 readings more


# A connection followed, and at each reading: the level shown, the step, and what its person is told (a camera).
SERIES = """(readings) => {
    const C = window.CallQuality;
    let s = null;
    return readings.map((r) => {
        s = C.follow(s, r);
        return [s.shown, s.step, C.hint([{ shown: s.shown, limited: s.strained }], { camera: true })];
    });
}"""


def test_a_connection_always_slow_there_and_back_is_raised_after_a_dip_and_the_words_go(q):
    """A long way to the other side (0.3 s there and back, always fair) and one dip of the upload: the picture is
    lowered for it, raised again once the upload carries it, and the words go, while the level shown stays fair."""
    dip = _reading(rtt=0.3, why="bandwidth")
    seen = q.evaluate(SERIES, [_reading(), _reading(), dip, dip] + [_reading(rtt=0.3)] * 30)
    assert seen[3] == ["fair", 1, "Your connection is struggling: turning video off will help."]
    assert [step for _, step, _ in seen].index(0, 4) == 7
    assert [said for _, _, said in seen].index("", 4) == 23
    assert seen[-1] == ["fair", 0, ""]


@pytest.mark.parametrize("tight", [{"out_loss": 0.03}, {"outgoing": 80_000}], ids=["some-lost", "little-room"])
def test_a_connection_that_always_loses_a_little_or_has_little_room_is_raised_after_a_dip(q, tight):
    """Some of what is sent lost on the way throughout (3 %), or little room on the way out: neither lowers what is
    sent, so the picture goes full from the start. One dip of the upload lowers it; it is raised again four readings
    after, as before the dip, and stays full; the words go, while the level shown stays fair."""
    steady, dip = _reading(**tight), _reading(why="bandwidth", **tight)
    seen = q.evaluate(SERIES, [_reading(), _reading(), steady, steady, dip, dip] + [steady] * 40)
    assert [step for _, step, _ in seen[:5]] == [0] * 5
    assert seen[5] == ["fair", 1, "Your connection is struggling: turning video off will help."]
    assert [step for _, step, _ in seen].index(0, 6) == 9
    assert {step for _, step, _ in seen[9:]} == {0}
    assert seen[-1] == ["fair", 0, ""]


def test_the_words_do_not_change_with_each_readings_reason_at_the_lowest_step(q):
    """Lowered as far as it goes, the browser then gives the processor and the upload as the reason in turn: the words
    told when it was lowered stay, rather than changing at every reading."""
    held = _reading(why="bandwidth")
    seen = q.evaluate(SERIES, [_reading(), _reading()] + [held] * 4 + [_reading(why="cpu"), held] * 10)
    assert [step for _, step, _ in seen[5:]] == [2] * 21
    assert {said for _, _, said in seen[3:]} == {"Your connection is struggling: turning video off will help."}


HINT = "([list, what]) => window.CallQuality.hint(list, what)"


def test_a_person_is_told_about_their_own_side_only(q):
    held = {"shown": "fair", "limited": "bandwidth"}
    fine = {"shown": "good", "limited": ""}
    poor = {"shown": "poor", "limited": ""}
    assert q.evaluate(HINT, [[], {}]) == ""
    assert q.evaluate(HINT, [[held], {"camera": True}]) == "Your connection is struggling: turning video off will help."
    assert q.evaluate(HINT, [[held, held, fine], {"camera": True, "screen": True}]) == \
        "Your connection is struggling: stopping the screen you show will help."
    assert q.evaluate(HINT, [[{"shown": "fair", "limited": "cpu"}], {"camera": True}]) == \
        "Your device is struggling: turning video off will help."
    # Sending no picture: the reason held is the picture's, and says nothing about the sound.
    assert q.evaluate(HINT, [[held], {}]) == ""
    assert q.evaluate(HINT, [[{"shown": "fair", "limited": "cpu"}, held], {}]) == ""
    # Every connection poor: what they share is this side.
    assert q.evaluate(HINT, [[poor, poor, poor], {"camera": True}]).startswith("Your connection is struggling")
    assert q.evaluate(HINT, [[poor, poor], {}]) == "Your connection is struggling: the sound may break up."
    # One poor connection among good ones is the other person's; one poor connection alone could be either side's.
    assert q.evaluate(HINT, [[poor, fine, fine], {"camera": True}]) == ""
    assert q.evaluate(HINT, [[poor], {"camera": True}]) == ""
    assert q.evaluate(HINT, [[held, fine, fine], {"camera": True}]) == ""


# A connection followed, and what its person is told at each reading, given what they send then.
SENDING = """(readings) => {
    const C = window.CallQuality;
    let s = null;
    return readings.map(([r, what]) => {
        s = C.follow(s, r);
        return C.hint([{ shown: s.shown, limited: s.strained }], what);
    });
}"""


@pytest.mark.parametrize("what, words", [
    ({"camera": True}, "Your connection is struggling: turning video off will help."),
    ({"screen": True}, "Your connection is struggling: stopping the screen you show will help."),
], ids=["camera", "screen"])
def test_doing_as_told_takes_the_words_back(q, what, words):
    """Lowered for the upload while sending a camera (or a screen), the person is told what will help. They turn it
    off: from the next reading nothing is said, rather than that the sound may break up (what held the picture back
    is held for a while yet, and says nothing about the sound)."""
    held = _reading(why="bandwidth")
    told = q.evaluate(SENDING, [[_reading(), what]] * 2 + [[held, what]] * 4 + [[_reading(video=False), {}]] * 30)
    assert told[3] == words and told[5] == words
    assert told[6:] == [""] * 30


MARK = """([level, name]) => {
    const m = window.CallQuality.mark(level, name);
    document.body.replaceChildren(m);
    return { level: m.dataset.level, title: m.title, text: m.textContent,
             on: m.querySelectorAll('rect.is-on').length, bars: m.querySelectorAll('rect').length,
             hidden: m.querySelector('svg').getAttribute('aria-hidden') };
}"""


@pytest.mark.parametrize("level, on, word", [("good", 3, "Good"), ("fair", 2, "Fair"), ("poor", 1, "Poor")])
def test_the_sign_on_a_person_is_bars_and_a_word_with_a_plain_tooltip(q, level, on, word):
    m = q.evaluate(MARK, [level, "ada"])
    assert m["level"] == level and m["bars"] == 3 and m["on"] == on and m["hidden"] == "true"
    assert m["text"] == f"{word} connection with ada"
    assert m["title"].startswith(f"Connection with ada: {level}")
    # Kept up to date in place.
    assert q.evaluate("""() => {
        const m = document.querySelector('.call-signal');
        window.CallQuality.setMark(m, 'poor', 'ada');
        return [m.dataset.level, m.querySelectorAll('rect.is-on').length];
    }""") == ["poor", 1]
