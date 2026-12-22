#!/usr/bin/env python3
"""Audit the locked dependencies against the vulnerability database, and write down that they passed, and when.

    python .github/scripts/dependency_audit.py

runs pip-audit over requirements.lock as the Preflight job does (.github/workflows/preflight.yml). When it reports
nothing, what was asked, when, of which lock file and with which result goes into `.dependency-audit.json`, in the root
of the checkout. The release gate (release_gate.py) refuses a release without such a record for its own lock file from
the last 24 hours: the database changes by the hour, a candidate that was clean in the evening has had an advisory by
night, and a tag that is already pushed cannot be moved to a commit with the pin replaced.

pip-audit's exit status alone is not taken for a pass. It also ends with 0 when it looked at nothing: an empty lock
file, a package the database does not know, one that a marker leaves out on this system, a database that answers
without its advisories. So its answer has to name every package the lock file pins, each with no advisory, and the same
command has to find the published advisories of a release known to have some (KNOWN).

It needs pip-audit, which tests/requirements-test.lock pins. The record is a reminder that cannot be forgotten, not a
proof: whoever can write the file can write what they like into it. It is not committed.

Exit status 0 when the audit passed and the record is written; otherwise pip-audit's own, or 1 where that was 0, and no
record is left.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

FORMAT = "dockvault-dependency-audit/2"
LOCK = "requirements.lock"
#: pip-audit's arguments, the lock file last. --strict: a package that could not be looked up fails the audit.
ASK = ("--strict", "--require-hashes", "--disable-pip", "--format", "json", "-r")
#: What the record says was asked.
ASKED = " ".join(("python -m pip_audit", *ASK, LOCK))
#: A release with published advisories. Nothing is installed: pip-audit only looks up the name and the version, so the
#: hash, which it wants to see, is not that of a file.
KNOWN = "jinja2==2.10"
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


def audit(repository: Path, record: Path, *, runner: Callable = subprocess.run,
          now: Callable[[], datetime.datetime] = utc_now) -> int:
    """Run pip-audit over the lock file in `repository`; write `record` when it passes. 0 then and only then; otherwise
    pip-audit's own exit status, or 1 where that was 0."""
    record.unlink(missing_ok=True)      # an earlier pass says nothing about what this run finds

    def ask(lock: str) -> tuple[int, bytes | None]:
        done = runner([sys.executable, "-m", "pip_audit", *ASK, lock], cwd=repository, stdout=subprocess.PIPE)
        return done.returncode, done.stdout

    def refuse(why: str, status: int = 1) -> int:
        print(f"error: {why}", file=sys.stderr, flush=True)
        return status or 1

    # The time before the run: what the database learned while it ran may not be in the answer.
    began, before = now(), (repository / LOCK).read_bytes()
    try:
        pins = pinned(before)
    except ValueError as exc:
        return refuse(f"{LOCK} cannot be audited: {exc}")
    status, printed = ask(LOCK)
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
        status, printed = ask(str(known))
    try:
        named = any(_looked_up(printed).values())
    except ValueError:
        named = False
    if status != 1 or not named:
        return refuse(f"pip-audit did not find the published advisories of {KNOWN}, so that it found none in {LOCK} "
                      "says nothing; run this again", status)
    record.write_text(json.dumps({"format": FORMAT, "asked": ASKED, "lock": LOCK, "lock_sha256": lock_hash(before),
                                  "audited_at": began.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                  "result": {"packages": len(pins), "advisories": 0}}, indent=2) + "\n",
                      encoding="ascii", newline="\n")
    return 0


def problem(record: Path, expected_hash: str, now: datetime.datetime) -> str | None:
    """Why `record` is no audit of the lock file with `expected_hash` from the last 24 hours; None when it is one."""
    try:
        doc = json.loads(record.read_text(encoding="utf-8"))
        audited = datetime.datetime.strptime(doc["audited_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
        known = doc["format"] == FORMAT and doc["lock"] == LOCK and doc["asked"] == ASKED
        digest, packages, advisories = doc["lock_sha256"], doc["result"]["packages"], doc["result"]["advisories"]
    except FileNotFoundError:
        return f"there is no record of one ({record.name})"
    except (OSError, ValueError, LookupError, TypeError) as exc:
        return f"{record.name} cannot be read as the record of one ({type(exc).__name__})"
    if not known:
        return f"{record.name} is not the record of one in a form this gate knows"
    if type(packages) is not int or packages < 1 or type(advisories) is not int or advisories != 0:
        return f"the one in {record.name} did not pass: {packages!r} packages, {advisories!r} advisories"
    if digest != expected_hash:
        return f"the one in {record.name} was of another {LOCK}"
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
        packages = json.loads(record.read_text(encoding="ascii"))["result"]["packages"]
        print(f"The audit found nothing in {packages} packages. Written to {record}: the release gate accepts it for "
              "24 hours.")
    else:
        print(f"error: the audit did not pass, so {record} is not written. If it names an advisory, move that pin in "
              f"{LOCK} and tests/requirements-test.lock; if pip-audit is missing, install "
              "tests/requirements-test.lock.", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
