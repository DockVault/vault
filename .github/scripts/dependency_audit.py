#!/usr/bin/env python3
"""Audit the locked dependencies against the vulnerability database, and write down that they passed, and when.

    python .github/scripts/dependency_audit.py

runs pip-audit over requirements.lock as the Preflight job does (.github/workflows/preflight.yml). When it reports
nothing, the lock file's hash and the time go into `.dependency-audit.json`, in the root of the checkout. The release
gate (release_gate.py) refuses a release without such a record for its own lock file from the last 24 hours: the
database changes by the hour, a candidate that was clean in the evening has had an advisory by night, and a tag that
is already pushed cannot be moved to a commit with the pin replaced.

It needs pip-audit, which tests/requirements-test.lock pins. The record is a reminder that cannot be forgotten, not a
proof: whoever can write the file can write what they like into it. It is not committed.

Exit status 0 when the audit passed and the record is written; otherwise pip-audit's own, and no record is left.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

FORMAT = "dockvault-dependency-audit/1"
LOCK = "requirements.lock"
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


def audit(repository: Path, record: Path, *, runner: Callable = subprocess.run,
          now: Callable[[], datetime.datetime] = utc_now) -> int:
    """Run pip-audit over the lock file in `repository`; write `record` when it passes. pip-audit's exit status."""
    record.unlink(missing_ok=True)      # an earlier pass says nothing about what this run finds
    # The time before the run: what the database learned while it ran may not be in the answer.
    began, before = now(), lock_hash((repository / LOCK).read_bytes())
    done = runner([sys.executable, "-m", "pip_audit", "--require-hashes", "--disable-pip", "-r", LOCK], cwd=repository)
    if done.returncode != 0:
        return done.returncode
    if lock_hash((repository / LOCK).read_bytes()) != before:
        print(f"error: {LOCK} changed while it was audited; run this again", file=sys.stderr)
        return 1
    record.write_text(json.dumps({"format": FORMAT, "lock": LOCK, "lock_sha256": before,
                                  "audited_at": began.strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=2) + "\n",
                      encoding="ascii", newline="\n")
    return 0


def problem(record: Path, expected_hash: str, now: datetime.datetime) -> str | None:
    """Why `record` is no audit of the lock file with `expected_hash` from the last 24 hours; None when it is one."""
    try:
        doc = json.loads(record.read_text(encoding="utf-8"))
        audited = datetime.datetime.strptime(doc["audited_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
        known, digest = doc["format"] == FORMAT and doc["lock"] == LOCK, doc["lock_sha256"]
    except FileNotFoundError:
        return f"there is no record of one ({record.name})"
    except (OSError, ValueError, LookupError, TypeError) as exc:
        return f"{record.name} cannot be read as the record of one ({type(exc).__name__})"
    if not known:
        return f"{record.name} is not the record of one in a form this gate knows"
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
        print(f"The audit found nothing. Written to {record}: the release gate accepts it for 24 hours.")
    else:
        print(f"error: the audit did not pass, so {record} is not written. If it names an advisory, move that pin in "
              f"{LOCK} and tests/requirements-test.lock; if pip-audit is missing, install "
              "tests/requirements-test.lock.", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
