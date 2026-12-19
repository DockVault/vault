"""UI: how a call's connections are doing, read from synthetic statistics (static/js/call_quality.js).

The file is loaded into a blank page (no vault needed) and given made-up readings, as getStats would give them:

  * one reading turns into the numbers that matter: the time there and back, packets lost either way (counted since
    the reading before), jitter, pictures frozen since the reading before, what holds back the picture sent, and the
    room on the way out;
  * the numbers grade the connection good, fair or poor;
  * the level shown is held steady: worse after two readings in a row, better after three, never flickering on one;
  * what a page sends is lowered a step once its upload or processor held it back two readings in a row, at most
    two steps, and raised a step after four good readings, twice as many each time a raise is soon undone; a camera
    gets smaller and slower, a screen only slower;
  * what holds back what this side sends is held as the level shown is: it does not come and go with each reading,
    nor while a raise is tried, so the words a person is told about it stay put;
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
    # Raised a step after four good readings with nothing holding it back; a fair one starts the count again.
    assert q.evaluate(ADAPT, [held, held, held, held] + [good] * 3 + [["", 0, "fair"]] + [good] * 8) == \
        [0, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 0]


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
    seen = q.evaluate(FOLLOW, [poor] * 6 + [good] * 11)
    assert seen == [
        ["good", 0, ""], ["good", 0, ""],                           # starting: only counted
        ["good", 0, ""], ["poor", 1, "bandwidth"], ["poor", 1, "bandwidth"], ["poor", 2, "bandwidth"],
        ["poor", 2, "bandwidth"], ["poor", 2, "bandwidth"],
        ["good", 2, "bandwidth"],                                   # shown better after three good readings
        ["good", 1, "bandwidth"],                                   # a step back after four
        ["good", 1, "bandwidth"], ["good", 1, "bandwidth"], ["good", 1, "bandwidth"], ["good", 0, "bandwidth"],
        ["good", 0, "bandwidth"], ["good", 0, "bandwidth"],
        ["good", 0, ""],                                            # let go three readings after it is back in full
    ]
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


def test_a_raise_soon_undone_waits_longer_the_next_time_and_the_reason_is_held_through_it(q):
    """Each raise is tried after twice as many good readings as the one before, when the last was undone at once (at
    most 32), rather than every four; and what holds the picture back is not let go while a raise is tried."""
    seen = q.evaluate(CEILING, 100)
    lowers = [i for i in range(1, len(seen)) if seen[i][0] > seen[i - 1][0]]
    raises = [i for i in range(1, len(seen)) if seen[i][0] < seen[i - 1][0]]
    assert [r - lw for lw, r in zip(lowers, raises)] == [4, 8, 16, 32]
    assert len(lowers) == 5
    assert {why for _, why in seen[1:]} == {"bandwidth"}
    # A raise that holds starts the count over: back in full and good, then held back again, it is raised after four.
    again = q.evaluate("""() => {
        const C = window.CallQuality;
        let s = null;
        const r = (limited, level) => { s = C.adapt(s, { limited, outLoss: 0 }, level); return s.step; };
        for (let i = 0; i < 40; i++) r(s && s.step > 0 ? '' : 'bandwidth', s && s.step > 0 ? 'good' : 'fair');
        while (s.step > 0) r('', 'good');
        for (let i = 0; i < 6; i++) r('', 'good');
        r('bandwidth', 'fair'); r('bandwidth', 'fair');
        let waited = 0;
        while (s.step > 0) { r('', 'good'); waited += 1; }
        return [waited, s.why];
    }""")
    assert again == [4, "bandwidth"]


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
    assert q.evaluate(HINT, [[held], {}]) == "Your connection is struggling: the sound may break up."
    # Every connection poor: what they share is this side.
    assert q.evaluate(HINT, [[poor, poor, poor], {"camera": True}]).startswith("Your connection is struggling")
    # One poor connection among good ones is the other person's; one poor connection alone could be either side's.
    assert q.evaluate(HINT, [[poor, fine, fine], {"camera": True}]) == ""
    assert q.evaluate(HINT, [[poor], {"camera": True}]) == ""
    assert q.evaluate(HINT, [[held, fine, fine], {"camera": True}]) == ""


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
