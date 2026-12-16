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
file nor notes is still published, with the first line and the link: this never refuses a release.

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
    parts = [preamble.strip()] if preamble.strip() else []
    if source != "none":
        parts.append(middle.strip())
    if web_files:
        parts.append(WEB_FILES.format(version=version))
    if previous_tag and repository_slug:
        parts.append(f"**Full changelog**: https://github.com/{repository_slug}/compare/"
                     f"{previous_tag}...v{version}")
    if not parts:
        parts.append(f"DockVault vault {version}.")
    return "\n\n".join(parts) + "\n", source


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
    body, source = release_body(args.repository, sha=args.sha, version=args.version,
                                preamble=args.preamble, previous_tag=args.previous_tag,
                                repository_slug=args.repository_slug, web_files=args.web_files)
    args.out.write_text(body, encoding="utf-8", newline="\n")
    print(f"release text for v{args.version}: "
          + {"file": f"from {NOTES_DIR}/{args.version}.md", "matrix": "from the upgrade matrix's notes",
             "none": "no notes found, so only what the workflow adds to them"}[source])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
