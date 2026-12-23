"""Every pattern of the server takes time in proportion to what it reads.

A query, a name or a message is as long as its sender likes, and while a pattern looks through it nothing else of the
server runs, whichever thread it is in. One that looks along a long text from each of its characters to the end takes
four times as long for twice the text, and one request could stop the vault for everybody.

- Every pattern of app/ is timed on texts made of the pattern itself (tests/_regex_costs.py): those a module holds, and
  those written where they are used.
- One that is not in proportion is mended, or it is in ONLY_SHORT or ONLY_CLEAN with what it reads and why that is
  safe. So a new one asks for a look.
- One put together inside a function cannot be timed here. It is in PUT_TOGETHER with what it is made of.
"""
import ast
import collections
import functools
import importlib
import re
import time
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _regex_costs as costs  # noqa: E402

pytestmark = pytest.mark.unit

APP = Path(__file__).resolve().parent.parent / "app"
_ASKED = ("compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer")
AT_THE_START = ("match", "fullmatch")

# Not in proportion, and read only from a text of the server's own that is this long at most: (file, pattern).
ONLY_SHORT = {
    ("core/compliance_retention.py", r"\bthe legal holds of cases .+ stand"): 2_000,   # a reason the server stored
    ("core/compliance_retention.py", r"\bcases C-.+ are open"): 2_000,
}
# Not in proportion, and read only from what the sanitizer wrote, where each "<" begins a tag that ends: timed on such
# texts in tests/test_a_message_costs_its_length.py.
ONLY_CLEAN = {("core/email_sanitize.py", name) for name in (
    "_SET_APART_RE", "_IMG_TAG_RE", "_EMPTY_LINK_RE", r"<[^>]+>")}
# Asked with fullmatch alone, in a list the source does not say it of.
ASKED_WHOLE = {("core/tripwire.py", r"/(?:.+/)?\.ssh/.+")}
# Put together inside a function: (file, function).
PUT_TOGETHER = {
    ("core/host_operator.py", "_without_what_was_typed"): "the refusals it knows, asked of a refusal of its own",
    ("core/log_redaction.py", "_subs"): "the addresses of links, timed as LOG_PATH_SECRET_SUBS of the module",
    ("core/body_limit.py", "_compile"): "a route's address, each part up to the next slash",
    ("core/response_tripwire.py", "_compile"): "a route's address, each part up to the next slash",
    ("core/person_erase.py", "_word"): "a name as it is, between two signs that are looked at alone",
}


def _files() -> list:
    return sorted(p.relative_to(APP).as_posix() for p in APP.rglob("*.py")
                  if re.search(r"\bre\.(?:%s)\(" % "|".join(_ASKED), p.read_text(encoding="utf-8")))


def _held(module) -> dict:
    """{name: pattern} of each pattern a module holds, one in a list or a table under the pattern's own text."""
    found = {}

    def look(value, name, deep):
        if isinstance(value, re.Pattern):
            found[name if deep == 0 else value.pattern] = value
        elif deep < 3 and isinstance(value, (tuple, list, set, frozenset)):
            for one in value:
                look(one, name, deep + 1)
        elif deep < 3 and isinstance(value, dict):
            for one in (*value.keys(), *value.values()):
                look(one, name, deep + 1)
    for name, value in vars(module).items():
        look(value, name, 0)
    return found


def _written(tree) -> tuple:
    """([(pattern, asked at the start)], [name], [function]) of a file: the patterns written inside its functions or
    used where they are written, the names of the module's that are used so, and the functions that put one together."""
    literal, named, put_together = [], [], []

    def look(node, function):
        for child in ast.iter_child_nodes(node):
            inside = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else function
            if (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.args
                    and isinstance(child.func.value, ast.Name) and child.func.value.id in ("re", "_re")
                    and child.func.attr in _ASKED):
                first, asked = child.args[0], child.func.attr
                if isinstance(first, ast.Name) and first.id.isupper():
                    named.append(first.id)
                elif not isinstance(first, ast.Constant):
                    if inside is not None:
                        put_together.append(inside)
                elif inside is not None or asked != "compile":
                    flags = [n.attr for part in (*child.args[1:], *(k.value for k in child.keywords))
                             for n in ast.walk(part) if isinstance(n, ast.Attribute)
                             and isinstance(n.value, ast.Name) and n.value.id in ("re", "_re") and n.attr.isupper()]
                    number = re.RegexFlag(0)
                    for flag in flags:
                        number |= getattr(re, flag)
                    literal.append((re.compile(first.value, number), asked in AT_THE_START))
            look(child, inside)
    look(tree, None)
    return literal, named, put_together


@functools.cache
def _uses() -> dict:
    """{name: {what is asked of it}} of every name in capitals that app/ reads, alone or as another module's: "match"
    for ``_ID_RE.match(...)``, None for any other use, an import by its name among them."""
    uses = collections.defaultdict(set)
    for file in APP.rglob("*.py"):
        tree = ast.parse(file.read_text(encoding="utf-8"))
        asked = {id(node.value): node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                uses[getattr(node, "id", None) or node.attr].add(asked.get(id(node)))
            elif isinstance(node, ast.ImportFrom):
                for one in node.names:
                    uses[one.name].add(None)
    return uses


def _asked_at_the_start(name: str) -> bool:
    """Whether a module's pattern is used with match and fullmatch alone, wherever its name is read."""
    return name.isidentifier() and bool(_uses()[name]) and _uses()[name] <= {*AT_THE_START}


@pytest.mark.parametrize("file", _files())
def test_every_pattern_is_in_proportion(file):
    """Mutations: the one pattern a query was asked with; a signed token looked for from every "eyJ"; two runs of
    spaces side by side in a message's patterns; a new pattern of that kind in any file: caught."""
    source = (APP / file).read_text(encoding="utf-8")
    module = importlib.import_module("app." + file[:-3].replace("/", ".").removesuffix(".__init__"))
    literal, named, put_together = _written(ast.parse(source))
    unknown = {name for name in put_together if (file, name) not in PUT_TOGETHER}
    assert not unknown, f"put together in {sorted(unknown)} of {file}: say in PUT_TOGETHER of what"
    asked = [(name, pattern, _asked_at_the_start(name)) for name, pattern in _held(module).items()]
    asked += [(name, re.compile(getattr(module, name)), False) for name in named]
    asked += [(pattern.pattern, pattern, start) for pattern, start in literal]
    for name, pattern, start in asked:
        if (file, name) in ONLY_CLEAN:
            continue
        longest = ONLY_SHORT.get((file, pattern.pattern))
        for later in (0, 1, 3):             # on a crowded machine one measure says little: what is slow stays so
            time.sleep(later)
            cost = costs.worst(pattern, start or (file, pattern.pattern) in ASKED_WHOLE, longest or costs.LONG)
            if cost.seconds < 0.05 if longest else cost.in_proportion:
                break
        if longest:
            assert cost.seconds < 0.05, f"{file}: {pattern.pattern!r} on {cost}"
        else:
            assert cost.in_proportion, f"{file}: {pattern.pattern!r} is not in proportion to a text of {cost}"


@pytest.mark.parametrize("pattern, start", [
    # What a query and a line were asked with, and a message.
    (r"(?i)[?&](?:invite|reset|[^=&#\s]*(?:password|passcode|secret|token)[^=&#\s]*)=[^&#\s\"']+", False),
    (r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", False), (r"<\s*/?\s*script\b", False),
    (r"<img\b[^>]*>", False), (r"[a-z]+@", False), (r"(?:a|b)*?c", False), (r"(a+)+$", True), (r"(a|aa)+$", True),
    (r"\s*,?\s*$", True)])
def test_a_pattern_that_is_not_is_found(pattern, start):
    cost = costs.worst(re.compile(pattern), start)
    assert not cost.in_proportion, cost


@pytest.mark.parametrize("pattern, start", [
    (r"[a-z]+@", True), (r"(?<![a-z])[a-z]++@", False), (r"token|secret", False), (r"<[^<>]{0,300}>", False),
    (r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", False), (r"[^&]+", False)])
def test_a_pattern_that_is_in_proportion_is_not_accused(pattern, start):
    cost = costs.worst(re.compile(pattern), start)
    assert cost.in_proportion, cost


def test_what_is_listed_is_there():
    """A mended or removed pattern leaves the list. Mutation: one name too many: caught."""
    for file, name in {*ONLY_SHORT, *ONLY_CLEAN, *ASKED_WHOLE}:
        source = (APP / file).read_text(encoding="utf-8")
        assert name in source, (file, name)
    for file, function in PUT_TOGETHER:
        assert function in _written(ast.parse((APP / file).read_text(encoding="utf-8")))[2], (file, function)
