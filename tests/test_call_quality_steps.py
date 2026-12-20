"""How far a call lowers the picture it sends, and raises it again, offline (static/js/call_quality.js run in Node).

The browser says the picture sent is held back for bandwidth whenever its encoder has fewer bits than the picture
wants, and the bits it has are the lower of the room it sees on the way out and the rate the page lets the picture
carry. A picture hard to compress (a noisy camera, much movement) is held back so at every step, each lower one more
than the one above it. Counted against the connection, that lowered a call between two on a connection with room to
spare to its lowest step and kept it there for the rest of the call, as no reading then counted toward a raise.

So a reading whose picture is held back for bandwidth with room on the way out for all the rate the page gives it
counts as nothing holding the picture back: such a picture is not lowered, and one lowered while the upload had too
little room is raised again once it has room, though the browser goes on saying bandwidth. With less room than that
rate it is lowered as before; given no rate, or with no room read, the browser's word is taken as before; a processor
that cannot keep up lowers the picture as before.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from test_ui_call_quality import _reading

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PRELUDE = r"""
const fs = require('fs');
const vm = require('vm');
globalThis.window = globalThis;
vm.runInThisContext(fs.readFileSync('static/js/call_quality.js', 'utf8'), { filename: 'call_quality.js' });
const Q = window.CallQuality;
// A laptop's camera as a call between two sends it (static/js/calls.js, cameraLimits), and the rate it may carry at
// each step.
const CAMERA = { maxBitrate: 1500000, maxFramerate: 30, scaleResolutionDownBy: 1 };
const rateAt = (step) => Q.lowered('camera', step, CAMERA).maxBitrate;
// A reading with this much room on the way out (bits a second).
const withRoom = (reading, bps) => reading.map((s) => (s.type === 'candidate-pair' && 'availableOutgoingBitrate' in s
    ? { ...s, availableOutgoingBitrate: bps } : s));
// Follows a connection reading by reading, as the page does: each reading with the rate in force at its step, unless
// `rated` is false. `next(step)`: the reading at that step. Returns the steps, the levels shown and what was said to
// hold the picture back.
const follow = (n, next, rated = true) => {
    let s = null;
    const steps = [];
    const shown = [];
    const why = [];
    for (let i = 0; i < n; i += 1) {
        const step = s ? s.step : 0;
        s = rated ? Q.follow(s, next(step), rateAt(step)) : Q.follow(s, next(step));
        steps.push(s.step);
        shown.push(s.shown);
        why.push(s.strained);
    }
    return { steps, shown, why, state: s };
};
const out = (o) => console.log(JSON.stringify(o));
"""


def _node(body: str, **readings) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    given = "".join(f"const {name} = {json.dumps(value)};\n" for name, value in readings.items())
    done = subprocess.run([node, "-"], input=PRELUDE + given + body, capture_output=True, text=True, encoding="utf-8",
                          timeout=60, cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


HELD = _reading(why="bandwidth")
CPU = _reading(why="cpu")


def test_a_picture_held_back_only_by_its_own_rate_is_not_lowered():
    """The browser says bandwidth in every reading, with room on the way out for the rate the page gives the picture
    and more (as when the picture fills that rate and the browser's estimate follows it): the picture stays at its
    full step, shown good, with nothing said about this side. Given no rate, the browser's word is taken: lowered to
    the lowest step and kept there, as was measured on calls with room to spare."""
    out = _node("""
const roomy = (step) => withRoom(HELD, Math.round(rateAt(step) * 1.5));
const rated = follow(40, roomy);
const unrated = follow(40, roomy, false);
const once = (xs) => [...new Set(xs)];
out({ rated: { steps: once(rated.steps), shown: once(rated.shown.slice(2)), why: once(rated.why) },
      unrated: { last: unrated.steps.slice(-30) } });
""", HELD=HELD)
    assert out["rated"] == {"steps": [0], "shown": ["good"], "why": [""]}, out
    assert out["unrated"]["last"] == [2] * 30, out


@pytest.mark.parametrize("ratio", [1.0, 1.5, 4.0])
def test_a_picture_lowered_while_the_upload_had_little_room_comes_back_once_it_has_room(ratio):
    """Lowered to the lowest step while the room on the way out is less than any step's rate; then the room grows to
    the rate in force (or past it) at each step while the browser still says bandwidth: the picture is raised a step
    after four readings, and to its full step after four more, and stays there; what was said to hold it back is let
    go after it as before."""
    out = _node(f"""
const tight = () => withRoom(HELD, 200000);
const lifted = (step) => withRoom(HELD, Math.round(rateAt(step) * {ratio}));
let s = null;
const steps = [];
const why = [];
for (let i = 0; i < 12; i += 1) {{ const step = s ? s.step : 0; s = Q.follow(s, tight(), rateAt(step)); }}
const lowered = s.step;
for (let i = 0; i < 60; i += 1) {{
    const step = s.step;
    s = Q.follow(s, lifted(step), rateAt(step));
    steps.push(s.step);
    why.push(s.strained);
}}
out({{ lowered, firstUp: steps.indexOf(1), full: steps.indexOf(0), after: [...new Set(steps.slice(steps.indexOf(0)))],
       whyAtEnd: why[why.length - 1] }});
""", HELD=HELD)
    assert out == {"lowered": 2, "firstUp": 3, "full": 7, "after": [0], "whyAtEnd": ""}, out


@pytest.mark.parametrize("room", ["Math.round(rateAt(step) * 0.9)", "null"])
def test_a_picture_with_less_room_than_its_rate_or_none_read_stays_lowered(room):
    """Less room on the way out than the rate in force, or no room read at all: the browser's word is taken, and the
    picture is lowered and stays lowered."""
    out = _node(f"""
const r = follow(40, (step) => withRoom(HELD, {room}));
out({{ last: r.steps.slice(-30), why: r.why[r.why.length - 1] }});
""", HELD=HELD)
    assert out == {"last": [2] * 30, "why": "bandwidth"}, out


def test_a_processor_that_cannot_keep_up_lowers_the_picture_with_room_to_spare():
    out = _node("""
const r = follow(40, (step) => withRoom(CPU, rateAt(step) * 4));
out({ last: r.steps.slice(-30), why: r.why[r.why.length - 1] });
""", CPU=CPU)
    assert out == {"last": [2] * 30, "why": "cpu"}, out
