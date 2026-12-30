"""What an entry of static/whats-new.json may be: the texts of What's new, one entry for each version (newest first),
which the page draws (static/js/whats-new.js) and app/core/whats_new.py chooses from.

The names, titles and sentences are short enough for the window on a phone, plain, and never markup. Every feature an
entry names is one the server reports, every version is a released one of docs/upgrade-matrix.json or the one being
prepared, and a date is the matrix's: the release commit, which writes the date into the matrix, is told here to write
it into the file too.
"""
import json
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import settings_registry as registry, whats_new  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "static" / "whats-new.json"
RAW = FILE.read_text(encoding="utf-8")
TOLD = json.loads(RAW)["versions"]
MATRIX = json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))["versions"]
RUNNING = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
HIGHLIGHTS = [(v["version"], h) for v in TOLD for h in v["highlights"]]
IDS = [f"{version}-{h.get('id')}" for version, h in HIGHLIGHTS]
NOTES = {v: (ROOT / "docs" / "release-notes" / f"{v}.md") for v in (entry["version"] for entry in TOLD)}

number = registry.parse_version


def date_problem(version: str, date, matrix: dict, running: str):
    """What is wrong with the date the file gives ``version``, or None."""
    if version in matrix:
        released = matrix[version].get("released")
        return None if date == released else (
            f"{version} is released: write \"date\": \"{released}\" into static/whats-new.json, as "
            "docs/upgrade-matrix.json has it")
    if number(version) <= number(running) and version != running:
        return f"{version} is not a released version of docs/upgrade-matrix.json"
    return None if date is None else (f'{version} has no date yet: leave "date" out until docs/upgrade-matrix.json '
                                      "has one")


def test_the_versions_are_released_ones_or_the_one_being_prepared_newest_first():
    listed = [entry["version"] for entry in TOLD]
    assert listed == sorted(set(listed), key=number, reverse=True)
    assert [v for v in listed if number(v) is None] == []
    for version, notes in NOTES.items():
        assert version in MATRIX or notes.is_file(), f"{version} is neither released nor has release notes"
    unreleased = [v for v in listed if v not in MATRIX]
    assert len(unreleased) <= 2, "one version is prepared at a time, and the next one beside it while it waits"
    assert not any(str(MATRIX.get(v, {}).get("notes", "")).startswith("Not published.") for v in listed)


def test_the_running_line_is_told_of():
    """An update nobody wrote a word for shows nobody anything. A maintenance release may do so; a line may not."""
    assert number(RUNNING)[:2] in {number(v)[:2] for v in NOTES}


@pytest.mark.parametrize("entry", TOLD, ids=lambda e: e["version"])
def test_a_version_has_its_name_its_highlights_and_the_date_of_the_matrix(entry):
    assert set(entry) <= {"version", "name", "name_says", "plain_name", "date", "highlights"}
    for name in ("name", *(["plain_name"] if "plain_name" in entry else [])):
        assert 3 <= len(entry[name]) <= 34, "the name stands on one line beside its number on a phone"
    assert 1 <= len(entry["highlights"]) <= 14
    assert date_problem(entry["version"], entry.get("date"), MATRIX, RUNNING) is None


# What a name may speak of that is not there for everybody, and the feature it is then.
SPOKEN_OF = {"calendar": "calendar", "notes": "notes-encryption", "chats": "chats", "rooms": "rooms", "calls": "calls"}


@pytest.mark.parametrize("entry", TOLD, ids=lambda e: e["version"])
def test_a_name_names_no_feature_to_somebody_who_does_not_have_it(entry):
    """``name_says``: the highlights the name speaks of. The page takes ``plain_name`` where one is not shown."""
    needs = {h["id"]: h.get("needs", []) for h in entry["highlights"]}
    says = entry.get("name_says", [])
    assert ("plain_name" in entry) == bool(says) and set(says) <= set(needs)
    spoken = {SPOKEN_OF[word] for word in re.findall(r"[a-z]+", entry["name"].lower()) if word in SPOKEN_OF}
    assert spoken == {feature for one in says for feature in needs[one]}
    assert not set(re.findall(r"[a-z]+", entry.get("plain_name", "").lower())) & set(SPOKEN_OF)


def test_a_date_that_is_not_known_yet_is_left_out_and_written_with_the_release():
    matrix = {"1.0.0": {"released": "2026-01-02"}}
    assert date_problem("1.0.0", "2026-01-02", matrix, "1.0.0") is None
    assert "write \"date\": \"2026-01-02\"" in date_problem("1.0.0", None, matrix, "1.0.0")
    assert date_problem("1.0.0", "2026-01-03", matrix, "1.0.0")
    assert date_problem("1.1.0", None, matrix, "1.0.0") is None
    assert "leave \"date\" out" in date_problem("1.1.0", "2026-02-01", matrix, "1.0.0")
    assert "not a released version" in date_problem("0.9.0", None, matrix, "1.0.0")


def test_no_highlight_is_named_twice():
    names = [h["id"] for _v, h in HIGHLIGHTS]
    assert len(names) == len(set(names))


# Who each highlight is for and what this vault must have for it to be told: read beside the texts, so that nobody is
# told of what they cannot find. A new highlight gets its line here.
EVERYONE, ADMINISTRATORS = whats_new.EVERYONE, whats_new.ADMINISTRATORS
MEANT = {
    "calendar": (EVERYONE, ["calendar"]), "event-readers": (EVERYONE, ["calendar-choice"]),
    "free-time": (EVERYONE, ["calendar"]), "calendar-file": (EVERYONE, ["calendar"]),
    "own-notes": (EVERYONE, ["notes-encryption"]), "calendar-rule": (ADMINISTRATORS, ["calendar-readers"]),
    "notes-rule": (ADMINISTRATORS, ["notes-encryption-choice"]), "calendar-case": (ADMINISTRATORS, ["calendar"]),
    "calls-encrypted": (EVERYONE, ["calls"]), "files-between-vaults": (EVERYONE, ["zero-knowledge", "vault-groups"]),
    "one-touch": (EVERYONE, ["passkey-offer"]), "large-folders": (EVERYONE, []), "stay-signed-in": (EVERYONE, []),
    "page-stands-still": (EVERYONE, []),
    "profile-photo": (EVERYONE, ["photos"]), "person-card": (EVERYONE, ["directory"]),
    "vault-groups": (EVERYONE, ["vault-groups"]), "shows-by-itself": (EVERYONE, []),
    "call-comes-back": (EVERYONE, ["calls"]), "links-terminal": (EVERYONE, ["links"]), "ssh-keys": (EVERYONE, ["sftp"]),
    "encryption-key": (EVERYONE, ["post-quantum-key"]), "session-cookie": (EVERYONE, []),
    "people-see": (ADMINISTRATORS, ["directory", "person-card-choice"]),
    "step-up-groups": (ADMINISTRATORS, []), "tell-people": (ADMINISTRATORS, []),
    "chats": (EVERYONE, ["chats"]), "rooms": (EVERYONE, ["rooms"]), "calls": (EVERYONE, ["calls"]),
    "group-calls": (EVERYONE, ["group-calls"]), "device-notices": (EVERYONE, ["push"]),
    "integrity": (EVERYONE, []), "web-file-list": (EVERYONE, []), "own-device": (EVERYONE, []),
    "temporary-administrators": (ADMINISTRATORS, ["administration-on-demand"]), "leak-detection": (ADMINISTRATORS, []),
}


def test_each_highlight_is_told_to_the_people_it_is_about():
    assert {h["id"]: (h["for"], h.get("needs", [])) for _version, h in HIGHLIGHTS} == MEANT


@pytest.mark.parametrize("version, h", HIGHLIGHTS, ids=IDS)
def test_a_highlight_is_short_plain_and_whole(version, h):
    assert set(h) <= {"id", "short", "title", "text", "picture", "for", "needs", "target", "tag", "by_itself"}
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", h["id"])
    assert h["for"] in (whats_new.EVERYONE, whats_new.ADMINISTRATORS)
    assert set(h.get("needs", ())) <= set(whats_new.FEATURES), "a feature the server does not report"
    assert h.get("needs", ["x"]) != [], "leave needs out where it needs nothing"
    assert h.get("tag") in (None, "Experimental", "Preview")
    assert h.get("by_itself", True) is True and not ("by_itself" in h and "target" in h), \
        "by_itself says that there is nothing to set up, so there is nothing to show either"
    # Lengths that fit the window at 390 pixels: a title of two lines, a text of six, a word on the card.
    assert 8 <= len(h["title"]) <= 56, len(h["title"])
    assert 30 <= len(h["text"]) <= 215, len(h["text"])
    assert 4 <= len(h["short"]) <= 36 and not h["short"].endswith("."), len(h["short"])
    assert h["text"].endswith(".") and not h["title"].endswith(".")
    assert max(len(word) for word in f"{h['title']} {h['text']}".split()) <= 22, "a word that would not wrap"


def test_the_words_are_text_and_plain():
    names = [name for e in TOLD for name in (e["name"], e.get("plain_name", ""))]
    for _version, h in [*HIGHLIGHTS, *[("", {"title": name, "text": "", "short": ""}) for name in names]]:
        words = " ".join((h["title"], h["text"], h["short"]))
        assert not re.search(r"[<>&{}\u2013\u2014]|--", words), words
        assert not re.search(r"\b(endpoint|API|backend|cutting-edge|seamless|powerful)\b", words,
                             re.I)
        assert "http" not in words, "the page links to the release notes by itself"


def test_the_file_is_written_as_the_repository_writes_its_own():
    assert RAW.isascii() and RAW.endswith("}\n") and "\r" not in RAW
