"""A name is defined once in a file.

Where two branches each bring a function of the same name into one file, git joins them without a conflict, and the later
definition quietly takes the place of the earlier one: its callers then get another function, and a test of that name
never runs. Ruff's F811 says nothing where the first one was used in between. So each file is read for itself here, the
server's, the tests' and the page's scripts.
"""
import ast
import re
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PYTHON = sorted(p for folder in ("app", "tests", "scripts", ".github/scripts") for p in (ROOT / folder).rglob("*.py")) \
    + sorted(ROOT.glob("*.py"))
SCRIPTS = sorted(p for p in (ROOT / "static").rglob("*.js") if "vendor" not in p.parts and not p.name.endswith(".min.js"))
# A property's setter, an overload and a further case of a singledispatch are meant to follow an earlier definition.
_MEANT = re.compile(r"\.(setter|getter|deleter|register)$|(^|\.)overload$")
# A method of an object or a class: `name(...) {`, `name: function`, `name: (...) =>`. A getter and its setter are two.
_METHOD = re.compile(r"    (?:static )?(?:async )?((?:[gs]et )?)\*?([A-Za-z_$#][\w$]*)"
                     r"(?:\((?:[^()]|\([^()]*\))*\) \{|: (?:async )?(?:function\b|\([^)]*\) =>|\w+ =>))")
_NO_METHOD = {"if", "for", "while", "switch", "catch", "with", "function"}


def _is_meant(decorator):
    """By the decorator's own name; what it is given (a test's cases) says nothing."""
    return bool(_MEANT.search(ast.unparse(decorator.func if isinstance(decorator, ast.Call) else decorator)))


def _twice_in(body, where=""):
    """The names that one body of statements defines more than once, those in its classes too. Only what stands
    directly in the body: the two halves of an ``if`` or a ``try`` define one name on purpose."""
    names = Counter()
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not any(_is_meant(d) for d in node.decorator_list):
                names[node.name] += 1
            if isinstance(node, ast.ClassDef):
                yield from _twice_in(node.body, f"{where}{node.name}.")
    yield from (where + name for name, count in names.items() if count > 1 and name != "_")


def _functions_of_a_script(text):
    """The functions a script declares at its outermost level, and the functions and methods directly inside each block
    that begins there (a whole script may stand in one function, a part of the page in one object), counted for each
    block by itself."""
    names, block = Counter(), 0
    for number, line in enumerate(text.splitlines(), 1):
        found = re.match(r"(    )?(?:async )?function\*? ?([A-Za-z_$][\w$]*)\(", line)
        if found:
            names[(block if found[1] else 0, found[2])] += 1
        elif (found := _METHOD.match(line)) and found[2] not in _NO_METHOD:
            names[(block, found[1] + found[2])] += 1
        if line and not line[0].isspace() and line[0] not in "})]":
            block = number
    return Counter({name: count for (_, name), count in names.items() if count > 1})


@pytest.mark.unit
def test_no_python_file_defines_a_name_twice():
    assert len(PYTHON) > 500, "the files are found"
    twice = {str(p.relative_to(ROOT)): found for p in PYTHON
             if (found := sorted(_twice_in(ast.parse(p.read_text(encoding="utf-8")).body)))}
    assert twice == {}


@pytest.mark.unit
def test_no_script_of_the_page_declares_a_function_twice():
    assert len(SCRIPTS) > 30, "the files are found"
    twice = {str(p.relative_to(ROOT)): found for p in SCRIPTS
             if (found := sorted(_functions_of_a_script(p.read_text(encoding="utf-8"))))}
    assert twice == {}


@pytest.mark.unit
def test_the_reading_finds_what_it_is_for():
    source = ("def a(x):\n    return x\n\nasync def b():\n    return a(1)\n\ndef a(request, x):\n    return x\n\n"
              "class C:\n    @property\n    def p(self):\n        return 1\n\n    @p.setter\n    def p(self, v):\n        pass\n\n"
              "    def m(self):\n        pass\n\n    def m(self):\n        pass\n\n"
              "@pytest.mark.parametrize('u', ['/k.register'])\ndef test_u(u):\n    pass\n\ndef test_u():\n    pass\n\n"
              "try:\n    def t():\n        pass\nexcept ImportError:\n    def t():\n        pass\n")
    assert sorted(_twice_in(ast.parse(source).body)) == ["C.m", "a", "test_u"]
    script = ("function one() {\n    function in_one() {}\n}\nasync function two() {\n    function in_one() {}\n}\nfunction one(a) {}\n"
              "(function () {\n    function three() {}\n        function deep() {}\n        function deep() {}\n"
              "    async function three() {}\n})();\n"
              "const part = {\n    four(a) {\n    },\n    get five() {\n    },\n    set five(v) {\n    },\n"
              "    six: (a) => a,\n    async four() {\n        if (a) {\n        }\n    },\n    six: function () {\n    },\n};\n"
              "const other = {\n    four() {\n    },\n};\n"
              "(function () {\n    load(1).then(function (a) {\n    });\n"
              "    load(2).then(function () {\n    });\n})();\n")
    assert sorted(_functions_of_a_script(script)) == ["four", "one", "six", "three"]
