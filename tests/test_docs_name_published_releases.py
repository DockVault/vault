"""The documents name the release a change reached people in. A release the upgrade matrix says was not published
(0.34.1: tagged, but its build stopped, and 0.34.2 is the same release) is never given as when a change came: the
design note on downloads said 0.34.1 for the plain-bytes answer, which people got in 0.34.2."""
import json
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _unpublished():
    versions = json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))["versions"]
    return sorted(v for v, entry in versions.items() if str(entry.get("notes") or "").startswith("Not published"))


def test_the_matrix_still_says_which_releases_were_not_published():
    assert "0.34.1" in _unpublished()


# A line may name the release to say it was not published; any other mention gives it as a release people had.
SAYS_NOT_PUBLISHED = re.compile(r"\b(not|never) published\b|\btagged\b", re.IGNORECASE)


def _gives_as_when(version: str, line: str) -> bool:
    named = re.compile(r"(?<![\d.])" + re.escape(version) + r"(?![\d])")
    return bool(named.search(line)) and not SAYS_NOT_PUBLISHED.search(line)


def test_a_line_saying_the_release_was_not_published_may_name_it():
    assert _gives_as_when("0.34.1", "The plain-bytes answer came in 0.34.1.")
    assert _gives_as_when("0.34.1", "Upgrade to 0.34.1 or later.")
    assert not _gives_as_when("0.34.1", "0.34.1 was tagged but never published; 0.34.2 is the same release.")
    assert not _gives_as_when("0.34.1", "The plain-bytes answer came in 0.34.2.")
    assert not _gives_as_when("0.34.1", "0.34.10 changed it.")


def test_no_document_gives_an_unpublished_release_as_when_a_change_came():
    pages = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md")), *sorted((ROOT / ".github").rglob("*.md"))]
    found = []
    for version in _unpublished():
        for page in pages:
            for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
                if _gives_as_when(version, line):
                    found.append(f"{page.relative_to(ROOT)}:{number}: {line.strip()}")
    assert not found, "\n".join(found)
