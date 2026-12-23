"""No class and no object of the pages' own code says one name twice: the second takes the first one's place without a
word, and nothing but the feature it belonged to tells. ``node --check`` and a page that loads do not."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_JS = Path(__file__).resolve().parents[1] / "static" / "js"
_TOLD = re.compile(r"^( +)(?:static )?(?:async )?(?:(get|set) )?\*?(\w+)(?:\(.*\) \{| ?: |,$)", re.M)
_WORDS = {"if", "for", "while", "switch", "catch", "function", "return", "default", "with"}


def _twice(code: str) -> list:
    """Names said twice between an opening brace and its end, by the indentation all of the code has."""
    found = []
    blocks: dict = {}
    for number, line in enumerate(code.split("\n"), 1):
        depth = len(line) - len(line.lstrip(" "))
        if line.strip():
            blocks = {at: names for at, names in blocks.items() if at <= depth}
        told = _TOLD.match(line)
        if told and told[3] not in _WORDS and depth in blocks:
            what, name = told[2] or "is", told[3]
            had = blocks[depth].setdefault(name, set())
            if had and (what in had or "is" in had or what == "is"):
                found.append((number, name))
            had.add(what)
        if re.search(r"(?:class \w+(?: extends [\w.]+)?|return|=|\() ?\{$", line):
            blocks[depth + 4] = {}
    return found


def test_the_look_itself_finds_a_name_said_twice():
    in_class = "    class A {\n        get lost() { return 1; }\n\n        lost(live) {\n        }\n    }\n"
    assert _twice(in_class) == [(4, "lost")]
    in_object = "        return {\n            async open(peer) {\n            },\n            open: (track) => 1,\n        };\n"
    assert _twice(in_object) == [(4, "open")]
    assert _twice("    class A {\n        get way() { return 1; }\n        set way(to) {\n        }\n    }\n") == []


def test_no_name_is_said_twice_in_the_pages_own_code():
    files = [p for p in sorted(_JS.glob("*.js")) if ".min." not in p.name]
    assert len(files) > 30
    assert {p.name: twice for p in files if (twice := _twice(p.read_text(encoding="utf-8")))} == {}
