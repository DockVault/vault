#!/usr/bin/env python3
"""Audit the locked dependencies against the vulnerability database, and write down that they passed, and when.

    python .github/scripts/dependency_audit.py

runs pip-audit over requirements.lock as the Preflight job does (.github/workflows/preflight.yml), and asks the OSV
database (osv.dev), which pip-audit does not ask about JavaScript, for the packages of the web app's bundled libraries.
Those are named by every vendor.json below docs/third-party, whichever there are: a library added later is asked about
too. When nothing is reported, what was asked, when, of which files and with which result goes into
`.dependency-audit.json`, in the root of the checkout. The release gate (release_gate.py) refuses a release without such
a record for its own files from the last 24 hours: the database changes by the hour, a candidate that was clean in the
evening has had an advisory by night, and a tag that is already pushed cannot be moved to a commit with the pin
replaced.

pip-audit's exit status alone is not taken for a pass. It also ends with 0 when it looked at nothing: an empty lock
file, a package the database does not know, one that a marker leaves out on this system, a database that answers
without its advisories. So its answer has to name every package the lock file pins, each with no advisory, and the same
command has to find the published advisories of a release known to have some (KNOWN). The OSV database says the same of
a package it knows nothing against and of one that does not exist, so for the bundled libraries the npm registry has to
have each version, as the very file vendor.json names, and here too a release has to be found that is known to have an
advisory (KNOWN_NPM). The same is asked for each bundled package itself (KNOWN_BUNDLED), except those no release of
which ever had one (NEVER_ONE): these are named each time the audit runs, and one that is in neither list fails it.

It needs pip-audit, which tests/requirements-test.lock pins. The record is a reminder that cannot be forgotten, not a
proof: whoever can write the file can write what they like into it. It is not committed.

Exit status 0 when the audit passed and the record is written; otherwise pip-audit's own, or 1 where that was 0, and no
record is left.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import json
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

FORMAT = "dockvault-dependency-audit/4"
LOCK = "requirements.lock"
#: pip-audit's arguments, the lock file last. --strict: a package that could not be looked up fails the audit.
ASK = ("--strict", "--require-hashes", "--disable-pip", "--format", "json", "-r")
#: What the record says was asked.
ASKED = " ".join(("python -m pip_audit", *ASK, LOCK))
#: A release with published advisories. Nothing is installed: pip-audit only looks up the name and the version, so the
#: hash, which it wants to see, is not that of a file.
KNOWN = "jinja2==2.10"
#: Where each of the web app's bundled libraries has a folder, and the file in it that says what the library was made
#: from (scripts/vendor_noble.py and scripts/vendor_livekit.py write them).
THIRD_PARTY = "docs/third-party/"
VENDORED = "vendor.json"
OSV = "https://api.osv.dev/v1/query"
NPM = "https://registry.npmjs.org"
#: An npm release with a published advisory. Its name has a scope, as many of the bundled packages' have.
KNOWN_NPM = ("@babel/traverse", "7.23.0")
#: Of the bundled packages, by name: a release with a published advisory, which shows that the database answers for that
#: very package.
KNOWN_BUNDLED = {"jose": "4.15.4"}
#: The bundled packages of which that cannot be shown: asked about all their releases on 23 December 2026, the database
#: named no advisory of any. A name it does not know gets the same answer, so for these a clean one rests on KNOWN_NPM
#: and on the npm registry having the package under this name. One that gets an advisory moves up to KNOWN_BUNDLED.
NEVER_ONE = frozenset((
    "@bufbuild/protobuf", "@livekit/mutex", "@livekit/protocol", "@noble/curves", "@noble/hashes",
    "@noble/post-quantum", "events", "livekit-client", "loglevel", "machina", "sdp", "sdp-transform",
    "webrtc-adapter"))
RECORD = ".dependency-audit.json"
COMMAND = "python .github/scripts/dependency_audit.py"
MAX_AGE = datetime.timedelta(hours=24)
#: How far ahead of this clock a record's time may be: two machines' clocks are never quite the same.
CLOCK_SKEW = datetime.timedelta(minutes=5)


def lock_hash(raw: bytes) -> str:
    """The SHA-256 of a lock file's text, whichever line endings the checkout gave it."""
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _name(name: str) -> str:
    """A package's name as Python's index compares it: case, `-`, `_` and `.` make no difference."""
    return re.sub(r"[-_.]+", "-", name).lower()


def pinned(raw: bytes) -> set[tuple[str, str]]:
    """The packages a lock file pins, as (name, version). ValueError for a line in any other form than name==version
    with its hashes, and for a file that pins nothing."""
    pins = set()
    for line in raw.decode("utf-8").replace("\r\n", "\n").replace("\\\n", " ").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        pin = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;]+)(?=[\s;]|$)", line)
        if pin is None:
            raise ValueError(f"it holds a line this audit does not read: {line[:80]!r}")
        pins.add((_name(pin[1]), pin[2]))
    if not pins:
        raise ValueError("it pins no package")
    return pins


def _looked_up(printed: bytes | None) -> dict[tuple[str, str], list[str]]:
    """What pip-audit's answer says of each package it looked up, by (name, version): a line for each advisory. One it
    skipped is not in it. ValueError when this is no answer of pip-audit."""
    packages: dict[tuple[str, str], list[str]] = {}
    try:
        for package in json.loads(printed or b"")["dependencies"]:
            if "skip_reason" in package:
                continue
            pin, advisories = (_name(package["name"]), package["version"]), package["vulns"]
            if not isinstance(advisories, list):
                raise TypeError
            packages.setdefault(pin, []).extend(
                f"{package['name']} {package['version']}: {' '.join((advisory['id'], *advisory['aliases']))}, "
                f"fixed in {', '.join(advisory['fix_versions']) or 'no version yet'}" for advisory in advisories)
    except (ValueError, LookupError, TypeError, AttributeError, RecursionError) as exc:
        raise ValueError(f"no answer that can be read ({type(exc).__name__})") from None
    return packages


def ask_osv(name: str, version: str) -> dict:
    """What the OSV database says of one version of an npm package: {} when it knows nothing against it."""
    question = json.dumps({"package": {"ecosystem": "npm", "name": name}, "version": version}).encode("ascii")
    request = urllib.request.Request(OSV, data=question, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as answer:
        return json.load(answer)


def ask_npm(name: str, version: str) -> dict:
    """What the npm registry publishes of one version of a package. An OSError when it has no such version."""
    address = f"{NPM}/{urllib.parse.quote(name, safe='@')}/{urllib.parse.quote(version, safe='')}"
    with urllib.request.urlopen(address, timeout=30) as answer:
        return json.load(answer)


#: What reading an answer that is none, or none of that form, ends in.
_NO_ANSWER = (OSError, http.client.HTTPException, ValueError, LookupError, TypeError, AttributeError)


def _advisories(answer: dict) -> list[str]:
    """The advisories an answer of the OSV database names. One of `_NO_ANSWER` when it is no whole list of them."""
    if not answer.keys() <= {"vulns"}:      # a list with more pages (next_page_token), or an error
        raise ValueError("not the whole list")
    return [one["id"] for one in answer.get("vulns", []) if not one.get("withdrawn")]


def vendored_files(names: Iterable[str]) -> tuple[list[str], list[str]]:
    """Of the paths `names`, relative to the repository and a folder's with a slash at its end: each vendor.json below
    `THIRD_PARTY`, and what is wrong there. A library's folder without one would otherwise be passed over in silence."""
    below = [name for name in names if name.startswith(THIRD_PARTY) and name != THIRD_PARTY]
    files = sorted(name for name in below if name.rsplit("/", 1)[1] == VENDORED)
    folders = sorted({name[:name.index("/", len(THIRD_PARTY)) + 1] for name in below if "/" in name[len(THIRD_PARTY):]})
    wrong = [f"{folder} has no {VENDORED}" for folder in folders if folder + VENDORED not in files]
    return files, wrong or ([] if files else [f"there is no {VENDORED} below {THIRD_PARTY}"])


def _bundled(where: str, raw: bytes) -> list[tuple[str, str, str]]:
    """The packages `raw`, the vendor.json at `where`, names, as (name, version, integrity). ValueError when it does not
    name any, or cannot be read."""
    try:
        packages = [(p["name"], p["version"], p["integrity"]) for p in json.loads(raw)["packages"]]
    except (ValueError, LookupError, TypeError) as exc:
        raise ValueError(f"{where} cannot be read ({type(exc).__name__})") from None
    if not packages:
        raise ValueError(f"{where} names no package")
    return packages


def vendored_problems(where: str, raw: bytes, ask: Callable[[str, str], dict],
                      published: Callable[[str, str], dict]) -> list[str]:
    """What stands against the packages `raw`, the vendor.json at `where`, names: an advisory of one of their versions,
    or no proof that one was looked up. A list that cannot be had is no clean list."""
    try:
        packages = _bundled(where, raw)
    except ValueError as exc:
        return [str(exc)]
    said = []
    for name, version, integrity in packages:
        try:
            theirs = published(name, version)
            same = integrity and (theirs["name"], theirs["version"], theirs["dist"]["integrity"]) == (
                name, version, integrity)
            known = _advisories(ask(name, version))
        except _NO_ANSWER as exc:
            said.append(f"{name} {version}: no answer that can be read ({type(exc).__name__})")
            continue
        if not same:
            said.append(f"{name} {version}: the npm registry has another file than {where} names")
        if known:
            said.append(f"{name} {version}: {', '.join(known)}")
        if name in KNOWN_BUNDLED:
            said.extend(_not_named(name, KNOWN_BUNDLED[name], ask))
        elif name not in NEVER_ONE:
            said.append(f"{name}: nothing shows that the OSV database answers for it. Name a release of it with an "
                        "advisory in KNOWN_BUNDLED (dependency_audit.py), or put it in NEVER_ONE when it never had one")
    return said


def _not_named(name: str, version: str, ask: Callable[[str, str], dict]) -> list[str]:
    """Nothing when the OSV database names an advisory of this release, which is known to have one."""
    try:
        found = _advisories(ask(name, version))
    except _NO_ANSWER:
        found = []
    return [] if found else [f"the OSV database did not name the published advisory of {name} {version}, so that it "
                             "names none says nothing; run this again"]


def audit(repository: Path, record: Path, *, runner: Callable = subprocess.run,
          now: Callable[[], datetime.datetime] = utc_now, ask: Callable[[str, str], dict] = ask_osv,
          published: Callable[[str, str], dict] = ask_npm) -> int:
    """Run pip-audit over the lock file in `repository`, then ask about the bundled libraries' packages; write `record`
    when both pass. 0 then and only then; otherwise pip-audit's own exit status, or 1 where that was 0."""
    record.unlink(missing_ok=True)      # an earlier pass says nothing about what this run finds

    def pip_audit(lock: str) -> tuple[int, bytes | None]:
        done = runner([sys.executable, "-m", "pip_audit", *ASK, lock], cwd=repository, stdout=subprocess.PIPE)
        return done.returncode, done.stdout

    def refuse(why: str, status: int = 1) -> int:
        print(f"error: {why}", file=sys.stderr, flush=True)
        return status or 1

    # The time before the run: what the database learned while it ran may not be in the answer.
    began, before = now(), (repository / LOCK).read_bytes()
    third_party = sorted((repository / THIRD_PARTY).rglob("*"))
    files, wrong = vendored_files(path.relative_to(repository).as_posix() + "/" * path.is_dir() for path in third_party)
    if wrong:
        return refuse("the web app's bundled libraries:\n  " + "\n  ".join(wrong))
    vendored = {name: (repository / name).read_bytes() for name in files}
    try:
        pins = pinned(before)
    except ValueError as exc:
        return refuse(f"{LOCK} cannot be audited: {exc}")
    status, printed = pip_audit(LOCK)
    try:
        packages = _looked_up(printed)
    except ValueError as exc:
        return refuse(f"pip-audit ended with {status} and {exc}", status)
    if found := [line for lines in packages.values() for line in lines]:
        return refuse("the audit found:\n  " + "\n  ".join(found), status)
    if status != 0:
        return refuse(f"pip-audit ended with {status}", status)
    if missing := sorted(" ".join(pin) for pin in pins - packages.keys()):
        return refuse(f"pip-audit did not look up {', '.join(missing)}")
    if lock_hash((repository / LOCK).read_bytes()) != lock_hash(before):
        return refuse(f"{LOCK} changed while it was audited; run this again")
    # Finding nothing is worth something only from a database that names what it knows.
    print(f"Asking about {KNOWN} too: its advisories have to be found.", file=sys.stderr, flush=True)
    with tempfile.TemporaryDirectory(prefix="dependency-audit-") as work:
        known = Path(work) / "known.lock"
        known.write_text(f"{KNOWN} --hash=sha256:{'0' * 64}\n", encoding="ascii")
        status, printed = pip_audit(str(known))
    try:
        named = any(_looked_up(printed).values())
    except ValueError:
        named = False
    if status != 1 or not named:
        return refuse(f"pip-audit did not find the published advisories of {KNOWN}, so that it found none in {LOCK} "
                      "says nothing; run this again", status)
    print(f"Asking {OSV} about the packages in {', '.join(vendored)}.", file=sys.stderr, flush=True)
    against = [line for name, raw in vendored.items() for line in vendored_problems(name, raw, ask, published)]
    if against := against + _not_named(*KNOWN_NPM, ask):
        return refuse("the web app's bundled libraries:\n  " + "\n  ".join(against))
    bundled = [package for name, raw in vendored.items() for package, _, _ in _bundled(name, raw)]
    if unproven := sorted(NEVER_ONE.intersection(bundled)):
        print(f"Of {', '.join(unproven)} no release is known to have had an advisory, so that the database answers for "
              "them by name is not shown.", file=sys.stderr, flush=True)
    record.write_text(json.dumps({"format": FORMAT, "asked": ASKED, "lock": LOCK, "lock_sha256": lock_hash(before),
                                  "vendored_asked": OSV,
                                  "vendored": {name: lock_hash(raw) for name, raw in vendored.items()},
                                  "audited_at": began.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                  "result": {"packages": len(pins), "vendored": len(bundled), "advisories": 0}},
                                 indent=2) + "\n",
                      encoding="ascii", newline="\n")
    return 0


def problem(record: Path, expected_hash: str, expected_vendored: dict[str, str],
            now: datetime.datetime) -> str | None:
    """Why `record` is no audit, from the last 24 hours, of the lock file with this hash and of just these vendor.json
    files, by name, with theirs; None when it is one."""
    try:
        doc = json.loads(record.read_text(encoding="utf-8"))
        audited = datetime.datetime.strptime(doc["audited_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
        known = (doc["format"], doc["lock"], doc["asked"], doc["vendored_asked"]) == (FORMAT, LOCK, ASKED, OSV)
        digest, vendored = doc["lock_sha256"], dict(doc["vendored"] if known else {})
        packages, bundled, advisories = (doc["result"][part] for part in ("packages", "vendored", "advisories"))
    except FileNotFoundError:
        return f"there is no record of one ({record.name})"
    except (OSError, ValueError, LookupError, TypeError) as exc:
        return f"{record.name} cannot be read as the record of one ({type(exc).__name__})"
    if not known:
        return f"{record.name} is not the record of one in a form this gate knows"
    if any(type(n) is not int or n < 1 for n in (packages, bundled)) or type(advisories) is not int or advisories != 0:
        return (f"the one in {record.name} did not pass: {packages!r} packages, {bundled!r} of the bundled libraries, "
                f"{advisories!r} advisories")
    if digest != expected_hash:
        return f"the one in {record.name} was of another {LOCK}"
    if missing := sorted(expected_vendored.keys() - vendored.keys()):
        return f"the one in {record.name} did not ask about {', '.join(missing)}"
    if vendored != expected_vendored:
        other = sorted(name for name in vendored if vendored[name] != expected_vendored.get(name))
        return f"the one in {record.name} was of another {', '.join(other)}"
    if audited > now + CLOCK_SKEW:
        return f"the one in {record.name} is dated {doc['audited_at']}, which is still to come"
    if now - audited > MAX_AGE:
        return f"the last one was at {doc['audited_at']}"
    return None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repository", type=Path, default=Path("."), help="the checkout (default: here)")
    parser.add_argument("--record", type=Path, help=f"where to write the record (default: {RECORD} in the checkout)")
    args = parser.parse_args(argv)
    record = args.record or args.repository / RECORD
    status = audit(args.repository, record)
    if status == 0:
        result = json.loads(record.read_text(encoding="ascii"))["result"]
        print(f"The audit found nothing in {result['packages']} packages and the {result['vendored']} of the web app's "
              f"bundled libraries. Written to {record}: the release gate accepts it for 24 hours.")
    else:
        print(f"error: the audit did not pass, so {record} is not written. If it names an advisory, move that pin in "
              f"{LOCK} and tests/requirements-test.lock, or make the bundled library from a fixed version "
              "(scripts/vendor_noble.py, scripts/vendor_livekit.py); if pip-audit is missing, install "
              "tests/requirements-test.lock.",
              file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
