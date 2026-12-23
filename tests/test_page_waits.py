"""No browser test waits with ``page.wait_for_function`` for an async function: that wait is over at once, whatever the
function answers, so the test goes on too early and the wait can never fail. tests/_page_wait.py has the one for it."""
import ast
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

TESTS = Path(__file__).resolve().parent


def _waits_for_nothing(source: str) -> list:
    """The lines on which a wait is given an async function, written there or in a constant of the file."""
    tree = ast.parse(source)
    named = {t.id: ast.unparse(n.value) for n in ast.walk(tree) if isinstance(n, ast.Assign)
             for t in n.targets if isinstance(t, ast.Name)}
    lines = []
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "wait_for_function"):
            continue
        given = call.args[:1] + [k.value for k in call.keywords if k.arg == "expression"]
        text = " ".join(ast.unparse(g) for g in given)
        text += " ".join(named.get(n.id, "") for g in given for n in ast.walk(g) if isinstance(n, ast.Name))
        if re.search(r"""^f?['"\s(\\n]*async\b|\basync (function|\()""", text):
            lines.append(call.lineno)
    return lines


@pytest.mark.parametrize("source, found", [
    ("page.wait_for_function('async () => false')", [1]),
    ("page.wait_for_function('''\n  async (kind) => { return false; }''', arg=1)", [1]),
    ("page.wait_for_function(expression='async x => x')", [1]),
    ("FLOWS = 'async () => false'\npage.wait_for_function(FLOWS, timeout=5)", [2]),
    ("page.wait_for_function(f'() => ({FLOWS})()')\nFLOWS = 'async () => 1'", [1]),
    ("page.wait_for_function('() => window.asyncDone')", []),
    ("page.evaluate('async () => false')", []),
])
def test_the_search_knows_such_a_wait(source, found):
    assert _waits_for_nothing(source) == found


def test_no_wait_is_over_before_its_question_is_answered():
    files = sorted(TESTS.glob("*.py"))
    waits = sum(f.read_text(encoding="utf-8").count("wait_for_function(") for f in files)
    assert waits > 100, "the search reads the wrong files"
    found = {f.name: lines for f in files if (lines := _waits_for_nothing(f.read_text(encoding="utf-8")))}
    assert found == {}, "ask with wait_until_true (tests/_page_wait.py)"
