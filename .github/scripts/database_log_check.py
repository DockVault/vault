#!/usr/bin/env python3
"""Check the log of a stack's database after its tests: no statement named a table, column, function, database or
role that is not there.

Such a statement fails, but the code that sent it may catch the error and go on (a background job says "the next
pass tries again"), so every test can pass over it. The database's log has it all the same. So each line of the
log that says something "does not exist", as an error or a refused connection, fails the check, with the statement
that asked where the log has it: the shipped compose files leave the statements out, for the values in them. One is
excused: the vault's first start asks whether the database is ready before it has made any table. It is known by its
exact message and statement, and in a log without any statement by its message and its place: the first thing in it
that failed.

A test that takes something away on purpose tells its own database not to log errors meanwhile (ALTER DATABASE ...
SET log_min_messages), so nothing of it is in the log and nothing has to be excused here.

A log without the line that says the database started is refused too: it is empty, or its beginning is gone, and
what it does not hold cannot be checked.

Usage:
  docker compose logs --no-color --no-log-prefix vault-db | python .github/scripts/database_log_check.py
"""
from __future__ import annotations

import re
import sys
from collections import Counter

STARTED = "database system is ready to accept connections"
FIRST_START_MESSAGE = 'relation "system_settings" does not exist'
FIRST_START_STATEMENT = "SELECT value FROM system_settings WHERE key = 'schema_ready'"

_LINE = re.compile(r"\[(?P<pid>\d+)\] (?P<kind>[A-Z]+):  (?P<text>.*)$")
_PLACE = re.compile(r" at character \d+$")
_FAILURES = ("ERROR", "FATAL", "PANIC")


def problems(log: str) -> list:
    """What is wrong in the database's log, a line each, the same problem once with its count; empty when nothing."""
    found = []          # [message, statement], in the log's order
    waiting = {}        # the last error of each process, until its statement comes
    started = statements = False
    first = None        # the first thing that failed
    for line in log.splitlines():
        match = _LINE.search(line)
        if not match:
            continue
        pid, kind, said = match["pid"], match["kind"], match["text"].strip()
        if kind in _FAILURES:
            entry = [_PLACE.sub("", said), ""]
            waiting[pid] = entry
            first = first or entry
            if "does not exist" in said:
                found.append(entry)
        elif kind == "STATEMENT":
            statements = True
            if pid in waiting:
                waiting.pop(pid)[1] = said
        elif kind == "LOG" and said == STARTED:
            started = True
    if not statements and first is not None and first[0] == FIRST_START_MESSAGE:
        first[1] = FIRST_START_STATEMENT
    counted = Counter((message, statement) for message, statement in found
                      if (message, statement) != (FIRST_START_MESSAGE, FIRST_START_STATEMENT))
    out = [f"{count} x {message} -- {statement or 'no statement logged'}"
           for (message, statement), count in counted.items()]
    if not started:
        out.append("the log does not hold the database's start: it is empty or its beginning is gone, so it proves "
                   "nothing")
    return out


def main() -> int:
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    found = problems(sys.stdin.read())
    for problem in found:
        print(f"::error::{problem}")
    if not found:
        print("The database's log names nothing that is not there.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
