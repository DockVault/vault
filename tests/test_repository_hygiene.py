"""Byte-level guards for the repository's tracked text and binary contract."""

import json
import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit


ROOT = Path(__file__).resolve().parent.parent
TEXT_SUFFIXES = {
    ".css",
    ".html",
    ".ini",
    ".js",
    ".json",
    ".md",
    ".ps1",
    ".py",
    ".sh",
    ".txt",
    ".yaml",
    ".yml",
}
TEXT_NAMES = {
    ".dockerignore",
    ".editorconfig",
    ".env.example",
    ".gitattributes",
    ".gitignore",
    "Dockerfile",
    "LICENSE",
    "VERSION",
}
BINARY_SUFFIXES = {".png", ".woff2"}
BOMS = (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")
SEMVER_LF = re.compile(
    rb"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\n"
)



def test_semgrep_plugin_state_is_never_committed():
    """The Semgrep editor plugin writes its OAuth access and refresh tokens into .semgrep/ once
    someone signs in, so the directory must stay ignored and untracked."""
    ignored = subprocess.run(
        ["git", "check-ignore", "-q", ".semgrep/guardian.yml"], cwd=ROOT, check=False
    )
    assert ignored.returncode == 0
    assert not any(path.parts[0] == ".semgrep" for path in _tracked_relative_paths())


def _tracked_relative_paths() -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    return [
        Path(raw.decode("utf-8"))
        for raw in result.stdout.split(b"\0")
        if raw
    ]


def _is_contract_text(path: Path) -> bool:
    return (
        path.name in TEXT_NAMES
        or path.name.startswith("Dockerfile.")
        or path.suffix.lower() in TEXT_SUFFIXES
    )


def _attributes(paths: list[Path], *names: str) -> dict[Path, dict[str, str]]:
    # The paths go through stdin: on Windows a command line holds at most 32,767 characters, which the
    # tracked files' names together pass.
    result = subprocess.run(
        ["git", "check-attr", "--stdin", "-z", *names],
        cwd=ROOT,
        check=True,
        capture_output=True,
        input="".join(path.as_posix() + "\0" for path in paths).encode("utf-8"),
    )
    fields = result.stdout.decode("utf-8").split("\0")
    if fields and not fields[-1]:
        fields.pop()
    assert len(fields) % 3 == 0, f"unexpected git check-attr output: {fields!r}"
    values: dict[Path, dict[str, str]] = {}
    for index in range(0, len(fields), 3):
        path, name, value = fields[index:index + 3]
        values.setdefault(Path(path), {})[name] = value
    return values


def test_tracked_text_contract_is_explicit_and_bytes_are_clean():
    errors = []
    paths = [path for path in _tracked_relative_paths() if _is_contract_text(path)]
    attributes = _attributes(paths, "text", "eol")

    for path in paths:
        attrs = attributes.get(path, {})
        if attrs.get("text") != "set" or attrs.get("eol") != "lf":
            errors.append(f"{path}: expected explicit text/eol=lf attributes, got {attrs}")

        data = (ROOT / path).read_bytes()
        if data.startswith(BOMS):
            errors.append(f"{path}: byte-order mark is forbidden")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{path}: not strict UTF-8 ({exc})")
        if path.suffix.lower() == ".ps1" and not data.isascii():
            errors.append(f"{path}: PowerShell scripts must remain ASCII")
        if b"\r" in data:
            errors.append(f"{path}: CR or CRLF line ending found")
        # A vendored third-party file (tests/vendor/) is kept byte for byte as its release ships it, its hash
        # pinned by its own test; it may end without a newline. Every other rule above holds for it.
        if data and not data.endswith(b"\n") and Path("tests/vendor") not in path.parents:
            errors.append(f"{path}: final LF is required")

    assert not errors, "\n".join(errors)


def test_a_library_put_into_the_source_brings_no_list_of_its_authors_tools():
    """Its package.json is there so that a bill of materials names it (docs/supply-chain-controls.md). With the lists of
    dependencies left in, GitHub and image scanners read the tools its authors work with as parts of this vault."""
    manifests = [path for path in _tracked_relative_paths()
                 if path.name == "package.json" and path.parts[:2] == ("docs", "third-party")]
    assert len(manifests) >= 13
    for path in manifests:
        manifest = json.loads((ROOT / path).read_text(encoding="utf-8"))
        assert {"name", "version", "license"} <= set(manifest), path
        assert set(manifest) <= {"name", "version", "description", "author", "authors", "license", "homepage",
                                 "repository"}, path


def test_version_is_exact_ascii_semver_with_one_lf():
    data = (ROOT / "VERSION").read_bytes()
    assert SEMVER_LF.fullmatch(data), (
        "VERSION must contain only canonical ASCII X.Y.Z followed by one LF; "
        f"got {data!r}"
    )


def test_tracked_binary_assets_are_explicitly_non_text():
    paths = [
        path
        for path in _tracked_relative_paths()
        if path.suffix.lower() in BINARY_SUFFIXES
    ]
    assert paths, "binary asset inventory unexpectedly empty"
    attributes = _attributes(paths, "text")
    errors = [
        f"{path}: expected binary/-text attribute, got {attributes.get(path, {})}"
        for path in paths
        if attributes.get(path, {}).get("text") != "unset"
    ]
    assert not errors, "\n".join(errors)


# --- what the README says about migrations ------------------------------------------------------
#
# A security product must not understate what it does to an operator's database. The README used to
# say the app "does not yet alter existing columns automatically" while it was altering them
# extensively -- adding columns and indexes, tightening constraints, converting types, and rewriting
# data -- and to promise that "a release that changes the schema will call out the migration step in
# its notes", which nothing produced or enforced. Both are retired; these keep them retired.

RETIRED_README_CLAIMS = (
    "does **not** yet alter",
    "will call out the migration step",
)


def test_the_readme_no_longer_understates_what_boot_does_to_the_database():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    still_there = [claim for claim in RETIRED_README_CLAIMS if claim in readme]
    assert not still_there, (
        "the README has gone back to claiming %s. The app does alter existing columns on boot, and "
        "the release notes do not describe the migration -- docs/upgrade-matrix.json does, and the "
        "release gate enforces it." % still_there)


def test_the_readme_describes_the_machinery_that_replaced_those_claims():
    """The other half. Deleting a false claim and saying nothing is not the same as being honest.

    Each of these corresponds to something enforced elsewhere in the suite: the health state, the
    forward-only contract, the descriptor, and the tool that reads it.
    """
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for promised in ("forward-only", "upgrade-matrix.json", "dockvault.py update", "503"):
        assert promised in readme, (
            "the README no longer mentions %r. If that machinery has been removed, the claims it "
            "replaced need revisiting too; if it is only the wording, restore it." % promised)


def test_the_contributor_rules_require_a_schema_change_to_declare_itself():
    """The rule that keeps the descriptor honest, next to the existing config-sync rule.

    The release gate refuses an undeclared version, so this is not what makes it happen -- it is
    what stops the description being written weeks later from memory, at release time.
    """
    guide = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    assert "docs/upgrade-matrix.json" in guide, (
        "CLAUDE.md no longer tells a contributor to declare a schema change; the release gate will "
        "catch it, but only after the fact")
    assert "ADD COLUMN IF NOT EXISTS` is a no-op" in guide or "no-op where the column already" in guide, (
        "the note about ADD COLUMN not tightening an existing column is gone. That is the mistake "
        "that put two columns out of step for several releases")


# --- what the public documents say about release lines -------------------------------------------
#
# Once a second line is supported, the published texts are what an operator acts on: which image
# tag follows their line, which lines get fixes, and what a rollback is protected from. Each claim
# below is enforced elsewhere: the tags by the release gate and workflow, the rollback mark by the
# data-requirements check, the approval rule by the credential-change code.

def _public(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _line_key(line: str) -> tuple:
    return tuple(int(part) for part in line.split("."))


def test_the_security_policy_states_the_lines_the_tags_and_the_support_rule():
    policy = _public(".github/SECURITY.md")
    flat = " ".join(policy.split())        # what a reader sees, however the lines are wrapped
    # The table is the upgrade matrix's `lines`, newest first: the newest line is the latest, each line before it
    # has one row with the last day the matrix gives it, and nothing else is in it.
    matrix = json.loads(_public("docs/upgrade-matrix.json"))
    lines = matrix["lines"]
    newest = max(lines, key=_line_key)
    older = sorted((line for line in lines if line != newest), key=_line_key, reverse=True)
    table = policy[policy.index("| Release line | Supported |"):].split("\n\n", 1)[0].splitlines()
    # From 0.37 on (NEWEST_ONLY_FROM in .github/scripts/upgrade_matrix.py), a line ended the day the next line
    # shipped, and its row says so. The lines 0.36.0 followed keep the day it gave them: until a release ships after
    # that day they are supported, and from then on the policy says that they ended.
    ordered = sorted(lines, key=_line_key)

    def first_shipped(line):
        # A line ships with its first published release: one tagged but never published (0.38.0, whose release run
        # stopped) is declared "Not published." in the matrix, and the next patch number shipped the line.
        return min((version for version, entry in matrix["versions"].items()
                    if version.startswith(line + ".") and not entry["notes"].startswith("Not published.")),
                   key=_line_key)

    def ended(line):
        return lines[line]["security_fixes_until"] < matrix["versions"][first_shipped(newest)]["released"]

    def row(line):
        until = lines[line]["security_fixes_until"]
        following = ordered[ordered.index(line) + 1]
        if _line_key(following) >= (0, 37):
            return f"| {line}.x | No. Ended on {until}, when {first_shipped(following)} shipped. |"
        return f"| {line}.x | No. Ended on {until}. |" if ended(line) else f"| {line}.x | Yes, until {until} |"
    assert table == (["| Release line | Supported |", "|---|---|", f"| {newest}.x, the latest line | Yes |"]
                     + [row(line) for line in older]
                     + ["| 0.32.x and earlier | No. Upgrade to the latest release. |"])
    # The row it replaces read "The minor line before the latest, 0.33.x and later lines only".
    assert "0.33.x and later lines only" not in policy
    # One sentence states the rule; the matrix's dates, the validator and the host tool follow it.
    assert ("Until 1.0, only the newest release is supported: when a new release ships, earlier ones receive no "
            "more fixes from that day. Longer support periods start after 1.0.") in flat
    assert "30 more days" not in flat
    assert "This replaces the six months of security fixes each line from 0.33 on was given before." in flat
    assert "until six months after the next minor release" not in flat
    assert flat.count("reach their end") + flat.count("reached their end") == 1
    if _line_key(newest) >= (0, 36):       # ONE_LINE_FROM in .github/scripts/upgrade_matrix.py
        # From the release of 0.36.0, every line before it ends on one day, which the paragraph names as the table
        # does, and no fix is promised to an older line.
        (ends,) = {lines[line]["security_fixes_until"] for line in older if _line_key(line) < (0, 36)}
        reach = "reached" if ended("0.35") else "reach"
        assert (f"0.33.x, 0.34.x and 0.35.x, which were supported side by side, all {reach} their end on {ends}, 30 "
                "days after 0.36.0 shipped, instead of 2027-05-09 (0.33.x) and 2027-05-17 (0.34.x).") in flat
        assert "Low findings are fixed in the next regular release. We will keep you informed" in flat
        assert "release window" not in flat
    else:
        # Until 0.36.0 ships, the lines before it keep what they were promised: their end is announced without its
        # day, and a Low finding is still fixed on them.
        assert ("0.33.x, 0.34.x and 0.35.x, which are supported side by side, all reach their end 30 days after "
                "0.36.0 ships, instead of 2027-05-09 (0.33.x) and 2027-05-17 (0.34.x).") in flat
        assert ("Low findings are fixed in the next regular release, and in the supported previous lines in the "
                "same release window.") in flat
    assert "`ghcr.io/dockvault/vault:vX.Y.Z`, which never changes" in policy
    assert "tagged `:vX.Y` (for example `:v0.33`)" in policy
    assert "so a patch release of an older line never moves them" in policy
    assert "A line that has reached its end keeps its\nimages and tags: nothing is removed" in policy
    assert "](../docs/guides/maintenance-releases.md)" in policy


def test_the_readme_and_the_maintenance_guide_state_the_support_rule_once():
    # The README states the rule in one sentence beside its pointer to the security policy, and the guide only
    # points there, so a change of the rule is one sentence each in the policy, the README and the host tool.
    readme = _public("README.md")
    guide = _public("docs/guides/maintenance-releases.md")
    assert ("Until\n1.0, only the newest release is supported: when a new release ships, earlier ones receive no more\n"
            "fixes from that day. Longer support periods start after 1.0.") in readme
    assert "30 more days" not in readme and "30 days" not in guide.split("## Release lines", 1)[0]
    assert "six months" not in readme and "six months" not in guide
    assert "security fixes" not in guide.split("## Release lines", 1)[0]
    assert "is set by [SECURITY.md](../../.github/SECURITY.md)" in guide
    # A fix on a line that is no longer the newest is released where the policy promises one, and nowhere else:
    # neither text says it is made for every supported line, so the rule's sentence alone decides which lines.
    flat_guide, flat_readme = " ".join(guide.split()), " ".join(readme.split())
    for promise in ("each supported line", "fixes for the older line come from", "each older line as"):
        assert promise not in flat_guide, promise
    assert "a fix that SECURITY.md promises to the older line comes from a branch named `release/0.33`" in flat_guide
    assert "Prepare a candidate for each line the fix affects that receives security fixes (SECURITY.md)" in flat_guide
    assert "where SECURITY.md promises one, as they did for the 0.33 and 0.34 lines" in flat_guide
    assert ("Where `.github/SECURITY.md` promises a fix to a line that is no longer the newest, "
            "[`docs/guides/maintenance-releases.md`](docs/guides/maintenance-releases.md) describes how it is "
            "released.") in flat_readme
    assert "How a fix is released on a line that is no longer the newest" not in flat_readme


def test_the_security_policy_and_readme_publish_the_accepted_approval_residual():
    policy, readme = " ".join(_public(".github/SECURITY.md").split()), " ".join(_public("README.md").split())
    for text in (policy, readme):
        assert "creates several administrator accounts and waits 14 days can approve their own changes through them" in text
        assert "current password someone else set can still approve" not in text, "refused since 0.34.0"
    # The three other ways round, each named, with what stops them and who is told.
    for said in ("Four ways remain in which one administrator can be both people of an approval by two",
                 "Someone who changes how another administrator signs in, keeps that account for 14 days and then acts "
                 "as both.",
                 "Someone who changes the vault's mail settings decides through which server the vault's emails go",
                 "Someone who changes another administrator's email address receives, 14 days later, what the vault sends",
                 "The last two need the other administrator to have no second factor, or one the single sign-on provider "
                 "vouches for,",
                 "when an administrator is created or promoted, and when the mail settings or a single sign-on provider "
                 "are changed"):
        assert said in policy, said
    assert ("so can someone who keeps another administrator's account for 14 days, or who changes the mail settings, or "
            "another administrator's email address, where that administrator has no second factor") in readme
    # And what is no residual: an approver whose sign-in someone else changed lately, or who changed the asker's, made
    # their account or made them an administrator; or who could have been one of those.
    assert ("An administrator whose sign-in details someone else changed cannot approve anything until 14 days after "
            "that") in policy
    assert ("who made such a change in the 14 days before that person asked for something, made their account or made "
            "them an administrator in that time, or set the password they used then, cannot approve what they asked for; "
            "nor can anybody who could have signed in as one of those, also when the account in between has been deleted "
            "since.") in policy
    assert ("Nor can whoever changed how the one who asked signs in, made their account or made them an administrator in "
            "the 14 days before they asked, or set the password they used then; nor whoever could have signed in as one "
            "of those.") in readme
    assert ("For 14 days after they replaced such a password, or after someone else changed any of their sign-in "
            "details, they cannot approve either.") in readme


def test_the_readme_names_the_line_tags_and_separates_end_of_life_from_support():
    readme = _public("README.md")
    assert "The newest release of each\nrelease line is also `:vX.Y`" in readme
    assert "(plus `:latest`)" not in readme
    # The policy calls a line end-of-life once its support ends; the matrix's mark of that name is another thing,
    # which such a line's releases do not get by that alone.
    flat = " ".join(readme.split())
    assert "The matrix's end-of-life mark is not the end of security support." in flat
    assert "[`.github/SECURITY.md`](.github/SECURITY.md); it calls a line end-of-life once its support ends." in flat
    assert "whose period has ended keeps `eol: false` all the same" in flat
    assert "End-of-life is not the end of security support." not in flat
    assert "](.github/SECURITY.md)" in readme
    assert "](docs/guides/maintenance-releases.md)" in readme


def test_the_readme_says_which_rollbacks_the_data_mark_protects():
    readme = _public("README.md")
    assert "From 0.33.1 on, an image also refuses to start on data a newer release has changed" in readme
    assert "0.33.0 and earlier do not read the mark, so a\nrollback to one of them is not protected" in readme
    assert "`ALLOW_START_ON_NEWER_DATA=true`" in readme


def test_the_readme_says_what_a_standard_vaults_files_are_encrypted_under():
    """A standard vault's files are encrypted under a key per file, derived from ENCRYPTION_KEY
    (app/core/security.py); the key a vault is created with is read by no content path, a vault password only
    decides who may open it, and the keys volume holds the SFTP host key and the audit chain head. The README
    said each vault had its own key, which led an operator to think a vault password changes the encryption."""
    readme = " ".join(_public("README.md").split())
    for retired in ("per-vault keys", "each vault has its own key", "per-vault key material"):
        assert retired not in readme, retired
    assert "derived from the deployment" in readme
    assert ("A vault password decides who may open a vault. The files are encrypted the same way with or without one."
            in readme)
    # What the first lines say of the whole product holds for every vault: only some can be opened by their members
    # alone, so it is not called end-to-end encrypted.
    first = readme.split("## Features")[0]
    assert "end-to-end" not in first
    assert "In a **standard** vault your server opens files for the people you let in" in first
    assert "In a **zero-knowledge** vault only its members can open them." in first
    assert "`vault_keys` (the SFTP server's host key and the audit log's chain head)" in readme


def test_the_supply_chain_document_describes_the_moving_tags_and_the_codeql_workflow():
    evidence = _public("docs/supply-chain-controls.md")
    assert "Both release tags must resolve to one registry digest" not in evidence
    assert "`:latest` only for\n  the highest version released" in evidence
    assert "No CodeQL workflow exists in source" not in evidence
    assert "(`.github/workflows/codeql.yml`)" in evidence and (ROOT / ".github/workflows/codeql.yml").is_file()


def test_the_maintenance_release_guide_exists_and_stays_public():
    guide = _public("docs/guides/maintenance-releases.md")
    for heading in ("## Release lines", "## Image tags", "## For an install on an older line",
                    "### What the release gate accepts", "### A fix on several lines",
                    "### After each release"):
        assert heading in guide
    assert "git cat-file -t vX.Y.Z" in guide and "git tag -a vX.Y.Z" in guide
    # Every script the guide tells a maintainer to run exists.
    for script in re.findall(r"\.github/scripts/[a-z_]+\.py", guide):
        assert (ROOT / script).is_file(), script
    # Written for anyone: no local paths (a Windows drive, or a drive as a shell mounts it), and no
    # short work-item codes (one or two capitals and a number).
    leak = re.search(r"[A-Z]:[\\/]|(?<![\w.])/[a-z]/|\b[A-Z]{1,2}[0-9]{1,2}[a-z]?\b", guide)
    assert leak is None, leak.group(0)


def test_every_test_file_a_docstring_names_exists():
    """A docstring that says another test file proves something live sends a reader to look for it.
    If that file was never written, or was renamed, the claim is empty and nothing says so."""
    import ast

    tests = ROOT / "tests"
    present = {p.name for p in tests.glob("*.py")}
    missing = []
    for path in sorted(tests.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        nodes = [tree] + [n for n in ast.walk(tree)
                          if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        for node in nodes:
            for name in re.findall(r"\btest_\w+\.py\b", ast.get_docstring(node) or ""):
                if name not in present:
                    missing.append(f"{path.name} names {name}")
    assert not missing, missing
