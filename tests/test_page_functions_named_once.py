"""Two functions of one name in one script: the browser keeps the later one for every call, and says nothing. The room's
name in a line about a new message was lost that way."""
import re
from collections import Counter
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

JS = sorted((Path(__file__).resolve().parents[1] / "static" / "js").glob("*.js"))


def _twice(text, indent):
    names = re.findall(rf"^{indent}(?:async )?function\*? (\w+)", text, re.M)
    return sorted(name for name, n in Counter(names).items() if n > 1)


@pytest.mark.parametrize("path", JS, ids=lambda p: p.name)
def test_a_script_names_each_of_its_functions_once(path):
    text = path.read_text(encoding="utf-8")
    assert _twice(text, "") == []
    # A script wrapped in one function keeps its own four spaces in (app.js is not one: its inner ones may repeat).
    if path.name != "app.js":
        assert _twice(text, "    ") == []


def test_the_scan_sees_a_second_one():
    assert _twice("    function a() {}\n    async function a() {}\n    function b() {}\n", "    ") == ["a"]
