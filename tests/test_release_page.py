"""The release page's text when a release has much to tell (.github/scripts/release_notes.py).

GitHub takes 125,000 characters for a release, and the action that makes the release cuts a longer text off at the
end without a word, after the image is out. So a notes file that is long is shown in part, with a link to the whole
file at the tag, and a text that is too long all the same is refused before anything is built. The first test here
does that for the notes in this tree, so that it is known when they are written and not on the day of a release.
"""
from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("release_page_notes", ROOT / ".github" / "scripts" / "release_notes.py")
NOTES = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(NOTES)

FILES = sorted((ROOT / NOTES.NOTES_DIR).glob("*.md"), key=lambda p: [int(n) for n in p.stem.split(".")])
LINK = "https://github.com/DockVault/vault/blob/v9.9.9/docs/release-notes/9.9.9.md"
SECTIONS = ("### In short", "### Before you upgrade", "### Going back")
FILLER = ("### A long story\n\n" + "It goes on and on.\n" * 4000).strip()
OPENING = "## DockVault vault 9.9.9\n\n**Upgrade from 9.9.8.** Then go on."


def long_notes(short="- One.", before="- Two.", back="Three.", between=FILLER):
    return (f"{OPENING}\n\n{SECTIONS[0]}\n\n{short}\n\n{SECTIONS[1]}\n\n{before}\n\n{between}\n\n"
            f"{SECTIONS[2]}\n\n{back}\n")


def page(notes, **given):
    return NOTES.page(notes, version="9.9.9", **{"repository_slug": "DockVault/vault", **given})


def units(text):
    """As JavaScript counts: a character outside the basic plane is two."""
    return sum(2 if ord(c) > 0xFFFF else 1 for c in text)


@pytest.mark.parametrize("file", FILES, ids=lambda p: p.stem)
def test_the_notes_in_this_tree_make_a_page_that_github_shows_to_its_end(file):
    """If this is red, the notes were just made too long, or lost a section that the page of a long file needs."""
    notes = file.read_text(encoding="utf-8")
    text = NOTES.page(notes, version=file.stem, preamble="Maintenance release of the 99.99 line. " * 5,
                      previous_tag="v999.999.999", repository_slug="DockVault/vault", web_files=True)
    assert units(text) <= 120_000
    assert text.endswith(f"/compare/v999.999.999...v{file.stem}\n")
    if units(notes) <= 60_000:
        assert notes.strip() in text and "Full release notes" not in text
        return
    for heading in SECTIONS:
        _before, _found, rest = notes.partition(f"\n{heading}\n")
        assert (heading + "\n" + rest.split("\n### ")[0].rstrip()) in text, heading
    assert notes.split("\n### ")[0].strip() in text
    assert text.count(f"/blob/v{file.stem}/docs/release-notes/{file.name}") == 2


def test_the_tree_has_the_notes_this_was_written_for():
    assert [f.stem for f in FILES][:2] == ["0.39.1", "0.40.0"] and len(FILES) >= 3


def test_a_long_file_is_shown_in_part_with_a_link_to_the_whole():
    text = page(long_notes(), previous_tag="v9.9.8", web_files=True, preamble="First line.")
    assert text == "\n\n".join([
        "First line.", OPENING,
        f"This page has the parts to read before an update. Everything else is in the [full release notes]({LINK}): "
        "sections named here that you do not find on this page are there.",
        f"{SECTIONS[0]}\n\n- One.", f"{SECTIONS[1]}\n\n- Two.", f"{SECTIONS[2]}\n\nThree.",
        NOTES.WEB_FILES.format(version="9.9.9"), f"**Full release notes**: {LINK}",
        "**Full changelog**: https://github.com/DockVault/vault/compare/v9.9.8...v9.9.9"]) + "\n"


def test_a_file_is_shown_whole_up_to_its_length_and_in_part_from_there():
    notes = long_notes(between="### Else\n\n")
    whole = notes.replace("### Else\n", "### Else\n\n" + "x" * (60_000 - units(notes) - 1))
    assert units(whole) == 60_000
    assert page(whole) == whole.strip() + "\n"
    longer = whole.replace("xx", "xxx", 1)
    assert units(longer) == 60_001 and "### Else" not in page(longer) and LINK in page(longer)
    # Counted as the action counts: the same number of characters, one of them two units.
    assert "### Else" not in page(whole.replace("x", "\U0001F511", 1))


@pytest.mark.parametrize("heading", SECTIONS)
def test_a_long_file_without_one_of_its_three_sections_is_refused(heading):
    for broken in (long_notes().replace(heading, "### Something else"),
                   long_notes().replace(heading, heading[1:]),                       # another level of heading
                   long_notes().replace(heading, f"```\n{heading}\n```"),            # only quoted
                   long_notes() + f"\n{heading}\n\nOnce more.\n"):                    # twice: which one counts?
        with pytest.raises(NOTES.ReleaseNotesError, match=heading):
            page(broken)


def test_a_heading_inside_a_code_block_ends_no_section():
    back = ("Do this:\n\n````\n```\n### a comment\n```\n# another\n````\n\n"
            "And this:\n\n~~~ sh\n### more\n~~~\n\nThe end.")
    assert f"{SECTIONS[2]}\n\n{back}\n\n**Full release notes**" in page(long_notes(back=back))


def test_a_line_that_starts_with_code_between_backticks_opens_no_block():
    text = page(long_notes(before="```x``` is a command.\n\n- Two."))
    assert "```x``` is a command.\n\n- Two.\n\n### Going back\n\nThree." in text


@pytest.mark.parametrize("indent, heading", [(1, True), (3, True), (4, False)])
def test_a_heading_may_stand_up_to_three_spaces_in(indent, heading):
    text = page(long_notes(before="- Two.\n\n" + " " * indent + "### Else\n\nNot asked for."))
    assert ("Not asked for." in text) is not heading


def test_a_heading_of_a_higher_level_ends_a_section_and_a_lower_one_does_not():
    text = page(long_notes(before="#### Smaller\n\n- Two.\n\n## Larger\n\nNot on the page."))
    assert "#### Smaller\n\n- Two.\n\n### Going back" in text and "Not on the page." not in text


def test_a_long_file_needs_a_repository_to_link_to():
    with pytest.raises(NOTES.ReleaseNotesError, match="no repository"):
        page(long_notes(), repository_slug="")


def test_a_text_above_the_limit_is_refused_after_everything_is_put_together():
    given = {"previous_tag": "v9.9.8", "web_files": True, "preamble": "First line."}
    room = 120_000 - units(page(long_notes(before="- x"), **given))
    fits = long_notes(before="- x" + "x" * room)
    assert units(page(fits, **given)) == 120_000
    with pytest.raises(NOTES.ReleaseNotesError, match="120,001 characters"):
        page(fits.replace("xx", "xxx", 1), **given)
    with pytest.raises(NOTES.ReleaseNotesError, match="120,001 characters"):
        page(fits.replace("x", "\U0001F511", 1), **given)
    page(fits.replace("xx", "xxx", 1), **{**given, "web_files": False})
    # The page of a release with no notes file is held to it too: the first line alone may be too long.
    with pytest.raises(NOTES.ReleaseNotesError):
        page("", preamble="x" * 120_000)


def test_the_limit_leaves_room_below_what_github_takes():
    assert NOTES.WHOLE_UP_TO < NOTES.LONGEST <= 124_999


def _commit(folder, notes):
    def git(*args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=folder,
                              check=True, capture_output=True, text=True, timeout=60).stdout.strip()
    (folder / "docs" / "release-notes").mkdir(parents=True)
    (folder / "docs" / "release-notes" / "9.9.9.md").write_text(notes, encoding="utf-8", newline="\n")
    git("init", "-q", ".")
    git("add", "-A")
    git("commit", "-q", "--no-gpg-sign", "-m", "notes")
    return git("rev-parse", "HEAD")


def test_a_refusal_stops_the_step_with_its_reason_and_writes_nothing(tmp_path, capsys):
    folder, out = tmp_path / "repo", tmp_path / "body.md"
    sha = _commit(folder, long_notes(before="x" * 120_000))
    asked = ["--repository", str(folder), "--sha", sha, "--version", "9.9.9", "--out", str(out),
             "--repository-slug", "DockVault/vault"]
    assert NOTES.main(asked) == 1
    said = capsys.readouterr().out
    assert said.startswith("::error::the text of the release page has 120,") and said.count("\n") == 1
    assert "docs/release-notes/9.9.9.md" in said and not out.exists()


def test_the_text_is_asked_before_the_suites_and_again_before_the_login():
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))["jobs"]
    names = {job: [step.get("name") for step in jobs[job]["steps"]] for job in ("validate", "publish", "practice")}
    at = names["validate"].index("Refuse a release text that is too long")
    assert names["validate"][at - 1] == "Validate tag, version, commit, and ancestry"
    early = jobs["validate"]["steps"][at]
    late = jobs["publish"]["steps"][names["publish"].index("Write the release text")]
    assert early["run"] == late["run"] and set(early) == {"name", "env", "run"}      # no `if`: a practice run asks too
    assert early["env"] == {
        "RELEASE_SHA": "${{ steps.gate.outputs.sha }}", "RELEASE_VERSION": "${{ steps.gate.outputs.version }}",
        "NOTES_PREAMBLE": "${{ steps.gate.outputs.notes_preamble }}",
        "PREVIOUS_TAG": "${{ steps.gate.outputs.previous_tag }}"}
    assert set(early["env"]) == set(late["env"])
    for job in ("tests", "setup", "build"):
        assert "validate" in jobs[job]["needs"]
    assert names["publish"].index("Write the release text") < names["publish"].index("Log in to GHCR")
