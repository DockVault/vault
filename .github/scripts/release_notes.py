"""The text of a release's GitHub page, written from the tagged commit.

GitHub's generated notes compare the tag with the one before it and list its pull requests and
commits; for a release cut as one commit, or rebuilt with one dependency moved, that list said almost
nothing, and every release's text was replaced by hand. The text is now the release's own:

- `docs/release-notes/<version>.md` at the tagged commit, when the release commit carries one (a
  file, not empty, in UTF-8; an empty one or one in another encoding is passed over with a warning on the
  run's page): the full notes, as written;
- otherwise the upgrade matrix's `notes` for the version, at the same commit, without the sentence
  that sends the reader to this page for the full notes.

Both are read from the tagged commit's tree (`git cat-file blob <sha>:<path>`), never from a branch
or the working tree, so the page says what the tag holds. A maintenance release's first line (the gate's
preamble) comes first, and a link comparing with the previous release last. A release with neither
file nor notes is still published, with the first line and the link.

A file longer than WHOLE_UP_TO characters is not shown whole. The page then has what stands before the
file's first heading, the sections PAGE_SECTIONS, and a link to the whole file at the tag, near the top
and again at the end.

Two things refuse a release here, before its image is built: a file too long to be shown whole that lacks
one of those sections, and a text longer than LONGEST once everything is put together. GitHub takes 125,000
characters, and the action that makes the release cuts a longer text off at the end, without a word.

With `--web-files` (the release workflow passes it), a paragraph naming the signed list of web files and
the signed status file comes after the notes and before the link, so every release page says which of its
files the DockVault Verify browser extension reads.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path


_VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", re.ASCII)
_TAG_RE = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", re.ASCII)
_SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", re.ASCII)
_SLUG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", re.ASCII)
NOTES_DIR = "docs/release-notes"
# The matrix's notes end with this when the release page holds more; on that page it would point at itself.
SELF_REFERENCE = " The release page on GitHub has the full notes."
MATRIX = "docs/upgrade-matrix.json"
WEB_FILES = ("The web files this release serves are listed with their SHA-384 hashes in "
             "`dockvault-v{version}-webfiles.json`, signed in `dockvault-v{version}-webfiles.json.sig`. "
             "The DockVault Verify browser extension checks a vault's pages against that list. "
             "`dockvault-verify-status.json` (signed in `dockvault-verify-status.json.sig`) names the "
             "releases that are not secure.")
# Characters as the action that makes the release counts them (JavaScript's, so UTF-16 units).
WHOLE_UP_TO = 60_000
LONGEST = 120_000
PAGE_SECTIONS = ("In short", "Before you upgrade", "Going back")
IN_PARTS = ("This page has the parts to read before an update. Everything else is in the "
            "[full release notes]({url}): sections named here that you do not find on this page are there.")
WHOLE_FILE = "**Full release notes**: {url}"
_FENCE_RE = re.compile(r" {0,3}(`{3,}(?=[^`]*$)|~{3,})")
_HEADING_RE = re.compile(r" {0,3}(#{1,3}) +(.*?)[ #]*")


class ReleaseNotesError(RuntimeError):
    pass


def _at_commit(repository: Path, sha: str, path: str) -> str | None:
    """The file `path` in the tree of commit `sha`, or None when that tree has no such file."""
    spec = f"{sha}:{path}"
    exists = subprocess.run(["git", "cat-file", "-e", spec], cwd=repository, capture_output=True,
                            timeout=30)
    if exists.returncode != 0:
        return None
    kind = subprocess.run(["git", "cat-file", "-t", spec], cwd=repository, capture_output=True,
                          text=True, timeout=30, check=True).stdout.strip()
    if kind != "blob":
        return None
    shown = subprocess.run(["git", "cat-file", "blob", spec], cwd=repository, capture_output=True,
                           timeout=30, check=True)
    try:
        return shown.stdout.decode("utf-8-sig")
    except UnicodeDecodeError:
        # Not UTF-8 (a file saved as UTF-16, say): passed over with a warning on the run's page rather than
        # failing the release after its image is published.
        print(f"::warning::{path} at {sha} is not UTF-8, so the release page does not use it")
        return None


def length(text: str) -> int:
    """The length of `text` as JavaScript counts it, which is how the action that makes the release does."""
    return len(text.encode("utf-16-le")) // 2


def _sections(notes: str) -> tuple[str, list[tuple[str, str]]]:
    """What stands before the first `### ` heading of `notes`, and each section from there on: its heading, as
    "### Title", and its text, heading included. A line inside a fenced block is no heading."""
    opening: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    fence = ""
    for line in notes.replace("\r\n", "\n").split("\n"):
        marks = _FENCE_RE.match(line)
        if marks and not fence:
            fence = marks[1]
        elif marks and marks[1].startswith(fence) and not line.strip().strip(fence[0]):
            fence = ""
        heading = None if fence or marks else _HEADING_RE.fullmatch(line)
        if heading and (sections or len(heading[1]) == 3):
            sections.append((f"{heading[1]} {heading[2]}", []))
        (sections[-1][1] if sections else opening).append(line)
    return "\n".join(opening).strip(), [(name, "\n".join(lines).strip()) for name, lines in sections]


def page_parts(notes: str, *, version: str, repository_slug: str) -> tuple[list[str], str]:
    """The paragraphs of the page that come from the notes file, and the line that links to the whole file:
    empty when the page shows it whole."""
    if length(notes) <= WHOLE_UP_TO:
        return [notes.strip()], ""
    name = f"{NOTES_DIR}/{version}.md"
    if not repository_slug:
        raise ReleaseNotesError(f"{name} is too long to be shown whole, and no repository was given to link to")
    opening, sections = _sections(notes)
    for wanted in PAGE_SECTIONS:
        found = sum(heading == f"### {wanted}" for heading, _text in sections)
        if found != 1:
            raise ReleaseNotesError(f"{name} is longer than {WHOLE_UP_TO:,} characters, so the release page shows a "
                                    f'part of it, and the section "### {wanted}" has to be in it once. It is there '
                                    f"{found} times.")
    url = f"https://github.com/{repository_slug}/blob/v{version}/{name}"
    text = dict(sections)
    return ([opening] if opening else []) + [IN_PARTS.format(url=url)] + [text[f"### {w}"] for w in PAGE_SECTIONS], (
        WHOLE_FILE.format(url=url))


def release_body(repository: Path, *, sha: str, version: str, preamble: str = "",
                 previous_tag: str = "", repository_slug: str = "",
                 web_files: bool = False) -> tuple[str, str]:
    """The page's text for `version` tagged at `sha`, and where its middle came from: "file",
    "matrix" or "none"."""
    if not _SHA_RE.fullmatch(sha):
        raise ReleaseNotesError(f"not a commit id: {sha!r}")
    if not _VERSION_RE.fullmatch(version):
        raise ReleaseNotesError(f"not a version: {version!r}")
    if previous_tag and not _TAG_RE.fullmatch(previous_tag):
        raise ReleaseNotesError(f"not a release tag: {previous_tag!r}")
    if repository_slug and not _SLUG_RE.fullmatch(repository_slug):
        raise ReleaseNotesError(f"not a repository: {repository_slug!r}")

    middle, source = _at_commit(repository, sha, f"{NOTES_DIR}/{version}.md"), "file"
    if middle is not None and not middle.strip():
        print(f"::warning::{NOTES_DIR}/{version}.md at {sha} is empty, so the release page does not use it")
    if middle is None or not middle.strip():
        source = "none"
        matrix = _at_commit(repository, sha, MATRIX)
        if matrix is not None:
            entry = json.loads(matrix).get("versions", {}).get(version) or {}
            notes = entry.get("notes") if isinstance(entry, dict) else None
            if isinstance(notes, str) and notes.strip():
                middle, source = notes.replace(SELF_REFERENCE, ""), "matrix"
    return page(middle if source != "none" else "", version=version, preamble=preamble, previous_tag=previous_tag,
                repository_slug=repository_slug, web_files=web_files), source


def page(notes: str, *, version: str, preamble: str = "", previous_tag: str = "", repository_slug: str = "",
         web_files: bool = False) -> str:
    """The whole text of the page from the release's `notes`. Refuses one that GitHub's page would not hold."""
    parts = [preamble.strip()] if preamble.strip() else []
    whole_file = ""
    if notes.strip():
        shown, whole_file = page_parts(notes, version=version, repository_slug=repository_slug)
        parts += shown
    if web_files:
        parts.append(WEB_FILES.format(version=version))
    if whole_file:
        parts.append(whole_file)
    if previous_tag and repository_slug:
        parts.append(f"**Full changelog**: https://github.com/{repository_slug}/compare/"
                     f"{previous_tag}...v{version}")
    if not parts:
        parts.append(f"DockVault vault {version}.")
    text = "\n\n".join(parts) + "\n"
    if length(text) > LONGEST:
        raise ReleaseNotesError(f"the text of the release page has {length(text):,} characters, and {LONGEST:,} is the "
                                "most this takes: GitHub's page ends at 125,000, and what is longer is cut off without "
                                f"a word. Shorten {NOTES_DIR}/{version}.md")
    return text


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", type=Path, default=Path("."))
    parser.add_argument("--sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--preamble", default="")
    parser.add_argument("--previous-tag", default="")
    parser.add_argument("--repository-slug", default="")
    parser.add_argument("--web-files", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        body, source = release_body(args.repository, sha=args.sha, version=args.version,
                                    preamble=args.preamble, previous_tag=args.previous_tag,
                                    repository_slug=args.repository_slug, web_files=args.web_files)
    except ReleaseNotesError as error:
        print(f"::error::{error}")
        return 1
    args.out.write_text(body, encoding="utf-8", newline="\n")
    print(f"release text for v{args.version}, {length(body):,} characters: "
          + {"file": f"from {NOTES_DIR}/{args.version}.md", "matrix": "from the upgrade matrix's notes",
             "none": "no notes found, so only what the workflow adds to them"}[source])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
