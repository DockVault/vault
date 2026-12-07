#!/usr/bin/env python3
"""Which release lines are still supported, read from the upgrade matrix's `lines`.

Prints two GitHub Actions outputs, each a JSON list of "X.Y" strings:

- `maintenance`: the older lines that are still supported, one `release/X.Y` branch each. The
  nightly checks run the suites on these branches.
- `published`: every supported line, the newest included. The weekly scan checks each line's
  published `:vX.Y` image.

A line is supported while its `security_fixes_until` is unset (the newest line) or not yet past, in
UTC. The newest line is the one with no date; it is released from `main`, not from a branch. A line
the next line follows under the rule that only the newest release is supported (the next line is
NEWEST_ONLY_FROM, in .github/scripts/upgrade_matrix.py, or later) is not supported at all: it ended
the day that line's first release shipped, its date, so it gets no branch, no checks and no scan,
even on that day.

Usage: supported_lines.py [--matrix docs/upgrade-matrix.json] [--today YYYY-MM-DD]
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path


def _key(line: str) -> tuple[int, ...]:
    return tuple(int(part) for part in line.split("."))


def _newest_only_from() -> str:
    """The validator's NEWEST_ONLY_FROM, read from upgrade_matrix.py beside this file."""
    path = Path(__file__).resolve().parent / "upgrade_matrix.py"
    spec = importlib.util.spec_from_file_location("dockvault_upgrade_matrix_for_lines", path)
    if spec is None or spec.loader is None:  # pragma: no cover - a broken checkout
        raise ValueError(f"cannot load the upgrade-matrix validator at {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.NEWEST_ONLY_FROM


def supported(lines: dict, today: dt.date) -> tuple[list[str], list[str]]:
    """Return (maintenance, published) for the matrix's `lines` on `today`."""
    if not isinstance(lines, dict) or not lines:
        raise ValueError("the matrix has no `lines`")
    newest_only = _key(_newest_only_from())
    ordered = sorted(lines, key=_key)
    maintenance, published = [], []
    for line, entry in lines.items():
        until = (entry or {}).get("security_fixes_until")
        if until is None:
            published.append(line)
            continue
        following = ordered[ordered.index(line) + 1:]
        if following and _key(following[0]) >= newest_only:
            continue                     # ended the day the next line shipped: never a maintenance line
        if dt.date.fromisoformat(until) >= today:
            published.append(line)
            maintenance.append(line)
    newest = [line for line, entry in lines.items() if (entry or {}).get("security_fixes_until") is None]
    if len(newest) != 1:
        raise ValueError(f"exactly one line must have no end date, found {newest}")
    return sorted(maintenance, key=_key), sorted(published, key=_key)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--matrix", default="docs/upgrade-matrix.json")
    parser.add_argument("--today", default=None, help="UTC date to judge by (default: today)")
    args = parser.parse_args(argv)
    today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.timezone.utc).date()
    data = json.loads(Path(args.matrix).read_text(encoding="utf-8"))
    maintenance, published = supported(data.get("lines"), today)
    print(f"maintenance={json.dumps(maintenance)}")
    print(f"published={json.dumps(published)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
