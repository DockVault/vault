"""A vote on several times (static/js/calendar_vote.js): whose answer counts, and which time is the best."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _run(expression: str, given):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not here")
    script = f"""
        global.window = {{}};
        require('./static/js/calendar_time.js');
        require('./static/js/calendar_vote.js');
        const V = window.CalendarVote, given = JSON.parse(require('fs').readFileSync(0, 'utf8'));
        console.log(JSON.stringify({expression}));"""
    done = subprocess.run([node, "-e", script], input=json.dumps(given), cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def _event(people: dict, times=3, asked=2):
    """``people``: what each said, to the times by their place (-1: to all)."""
    return {"organiser": "ana", "asked_revision": asked,
            "times": [[n * 7200, n * 7200 + 3600, 0] for n in range(times)],
            "people": [{"id": "ana", "answers": []}] + [
                {"id": id_, "answers": [{"time": t * 7200 if t >= 0 else -1, "answer": word, "revision": rev}
                                        for t, word, rev in said]}
                for id_, said in people.items()]}


def _said(event) -> list:
    return [[time["start"] // 7200, *("".join(id_[0] for id_ in time[name]) for name in ("yes", "maybe", "no", "open"))]
            for time in _run("V.counts(given)", event)]


def test_an_answer_to_one_time_goes_before_the_answer_to_all_and_an_old_one_is_none():
    got = _said(_event({"ben": [(-1, "yes", 2), (1, "no", 3)], "cyd": [(0, "maybe", 2), (2, "yes", 1)], "dan": []}))
    assert got == [[0, "ab", "c", "", "d"], [1, "a", "", "b", "cd"], [2, "ab", "", "", "cd"]]


def test_an_answer_stays_with_its_time_when_another_goes_away():
    """A time goes by when it begins: by its place in the list, the answer to the second would now be to the third."""
    event = _event({"ben": [(1, "yes", 2)]})
    del event["times"][0]
    got = _run("V.counts(given)", event)
    assert [(time["start"], time["from"], time["to"], time["yes"]) for time in got] == [
        (7200, 7_200_000, 10_800_000, ["ana", "ben"]), (14400, 14_400_000, 18_000_000, ["ana"])]


def test_the_best_time_is_the_one_most_can_come_to():
    def best(*people):
        return _run("V.best(V.counts(given))", _event({f"p{n}": [(t, word, 2) for t, word in enumerate(words)]
                                                       for n, words in enumerate(people)}))
    assert best(("no", "yes", "yes"), ("yes", "yes", "no")) == 7200
    assert best(("yes", "yes", "yes"), ("no", "maybe", "no")) == 7200       # as many can, and one more perhaps
    assert best(("yes", "yes", "yes")) == 0                                 # alike: the first
    # Nobody but the organiser can: none is offered as the best.
    assert best(("no", "maybe", "no")) is None and best() is None
