"""The dashboard's page asks one question for its numbers and lanes, GET /api/dashboard/mine, and loads none of the lists
behind them (static/js/app.js loadDashboardStats, showDashboardCounts). A number that could not be read is said to be not
known, never shown as 0; one that is not this person's keeps its dash. Run in Node.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

JS = Path(__file__).resolve().parents[1] / "static" / "js"
APP = (JS / "app.js").read_text(encoding="utf-8")
ACTIONS = (JS / "dashboard-actions.js").read_text(encoding="utf-8")


def _js_function(name: str) -> str:
    start = re.search(r"\n(?:async )?function " + name + r"\(", APP).start() + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def _runs(code):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


CARDS = ("vaults-count", "storage", "temp-creds-count", "users-count")


def _shown(mine):
    return _runs(r"""
const cards = {};
global.document = { getElementById: (id) => (cards[id.replace('dashboard-', '')]
    = cards[id.replace('dashboard-', '')] || { textContent: 'as it was', title: 'as it was' }) };
const formatBytes = (n) => n + ' bytes';
""" + _js_function("showDashboardCounts") + "showDashboardCounts(" + json.dumps(mine) + r""");
console.log(JSON.stringify(cards));
""")


def test_each_number_is_shown_as_the_answer_says():
    shown = _shown({"vaults": {"count": 3, "bytes": 0, "favourites": [], "recent": []},
                    "temporary_credentials_active": 0, "users": 7})
    assert [shown[card]["textContent"] for card in CARDS] == ["3", "0 bytes", "0", "7"]
    assert all(shown[card]["title"] == "" for card in CARDS)


def test_a_number_that_could_not_be_read_is_said_to_be_not_known_and_is_never_a_nought():
    shown = _shown({"vaults": None, "temporary_credentials_active": None, "users": None})
    for card in CARDS:
        assert shown[card]["textContent"] == "-" and shown[card]["title"].startswith("Not known"), (card, shown)


def test_a_number_that_is_not_this_persons_keeps_its_dash_without_a_word():
    shown = _shown({})
    assert all(shown[card] == {"textContent": "-", "title": ""} for card in CARDS), shown


def test_the_page_draws_its_dashboard_from_the_one_answer():
    """Nothing but it, the administrators' feed, their checklist and the health of the vault is asked for."""
    asked = re.findall(r"(?:apiRequest|wholeList|quiet|post)\('([^']+)'", _js_function("loadDashboardStats") + ACTIONS)
    assert sorted(set(asked)) == ["/admin/get-started", "/api/dashboard/mine"], asked
