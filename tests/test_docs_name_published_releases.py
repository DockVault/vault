"""The documents name the release a change reached people in. A release the upgrade matrix says was not published
(0.34.1: tagged, but its build stopped, and 0.34.2 is the same release) is never given as when a change came: the
design note on downloads said 0.34.1 for the plain-bytes answer, which people got in 0.34.2."""
import ast
import json
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _unpublished():
    versions = json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))["versions"]
    return sorted(v for v, entry in versions.items() if str(entry.get("notes") or "").startswith("Not published."))


def test_the_matrix_still_says_which_releases_were_not_published():
    assert "0.34.1" in _unpublished()


# A mention may name the release to say it was not published, when that is said beside it: in its own sentence and
# within a few words of it. Elsewhere on the line it is about something else, and the mention gives the release as one
# people had ("0.38.0 or later ... a step that was never published").
SAYS_NOT_PUBLISHED = re.compile(r"\b(not|never) published\b|\btagged\b", re.IGNORECASE)
NEAR = 40  # characters either side of the version, within its sentence
SENTENCE_END = re.compile(r"(?<!\d)[.;!?](?=\s|$)")


def _beside(line: str, start: int, end: int) -> str:
    """The words around a mention, within NEAR characters and not past the end of its sentence."""
    left = line[max(0, start - NEAR):start]
    cut = [m.end() for m in SENTENCE_END.finditer(left)]
    left = left[cut[-1]:] if cut else left
    right = line[end:end + NEAR]
    stop = SENTENCE_END.search(right)
    right = right[:stop.start()] if stop else right
    return left + line[start:end] + right


def _gives_as_when(version: str, line: str) -> bool:
    named = re.compile(r"(?<![\d.])" + re.escape(version) + r"(?![\d])")
    return any(not SAYS_NOT_PUBLISHED.search(_beside(line, m.start(), m.end())) for m in named.finditer(line))


def test_a_line_saying_the_release_was_not_published_may_name_it():
    assert _gives_as_when("0.34.1", "The plain-bytes answer came in 0.34.1.")
    assert _gives_as_when("0.34.1", "Upgrade to 0.34.1 or later.")
    assert not _gives_as_when("0.34.1", "0.34.1 was tagged but never published; 0.34.2 is the same release.")
    assert not _gives_as_when("0.34.1", "0.34.2 is the same release as 0.34.1 (tagged, not published).")
    assert not _gives_as_when("0.34.1", "The plain-bytes answer came in 0.34.2.")
    assert not _gives_as_when("0.34.1", "0.34.10 changed it.")
    # Said elsewhere on the line, about something else: the mention still gives it as a release people had.
    assert _gives_as_when("0.34.1", "Upgrade to 0.34.1 or later. The old step was never published.")
    assert _gives_as_when("0.34.1", "Upgrade to 0.34.1 or later, and keep the backups the tool made before every step"
                                    " it tagged.")
    # Named twice, once with the words beside it and once without: the second mention counts.
    assert _gives_as_when("0.34.1", "0.34.1 was not published. Upgrade to 0.34.1 or later.")


def test_no_document_gives_an_unpublished_release_as_when_a_change_came():
    pages = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md")), *sorted((ROOT / ".github").rglob("*.md"))]
    found = []
    for version in _unpublished():
        for page in pages:
            for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
                if _gives_as_when(version, line):
                    found.append(f"{page.relative_to(ROOT)}:{number}: {line.strip()}")
    assert not found, "\n".join(found)


def _strings_in(path: Path):
    """Every string the code holds, with its line, but its docstrings: what the tool prints. A docstring is for
    whoever reads the code, and uses versions as examples."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docstrings.add(id(first.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            for offset, line in enumerate(node.value.splitlines()):
                yield node.lineno + offset, line


def test_the_host_tool_gives_no_unpublished_release_as_when_a_change_came():
    """dockvault.py says releases to the operator ("needs 0.38.1 or later"): the same rule holds for its strings."""
    found = []
    for version in _unpublished():
        for number, line in _strings_in(ROOT / "dockvault.py"):
            if _gives_as_when(version, line):
                found.append(f"dockvault.py:{number}: {line.strip()}")
    assert not found, "\n".join(found)
