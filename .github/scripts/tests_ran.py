"""Say whether every test of the named files ran and passed, from the report pytest wrote.

A step that changes a setting in order to run the tests an ordinary deployment skips proves nothing when they are
skipped there too: pytest calls that a success. Each file named here must have tests in the report, and none of
them skipped but those named with --may-skip (a test for the opposite setting, say, in the same file); a name given
there that was not skipped is refused as well, so the list cannot outlive its reason.

    python .github/scripts/tests_ran.py report.xml tests/test_a.py tests/test_b.py [--may-skip test_name ...]
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def problems(report: Path, files: list[str], may_skip: list[str]) -> tuple[list[str], list[str]]:
    """(what is wrong, what to print) for the report of a step that ran ``files``."""
    try:
        cases = list(ET.parse(report).getroot().iter("testcase"))
    except (OSError, ET.ParseError) as exc:
        return [f"no usable pytest report ({exc})"], []
    wrong, said, skipped_by_name = [], [], set()
    for file in files:
        module = Path(file).stem
        ran, skipped = 0, 0
        for case in (c for c in cases if module in c.get("classname", "").split(".")):
            name = case.get("name", "")
            if case.find("failure") is not None or case.find("error") is not None:
                wrong.append(f"{file}: {name} did not pass")
            elif case.find("skipped") is None:
                ran += 1
            else:
                skipped += 1
                skipped_by_name.add(name.split("[")[0])
                why = case.find("skipped").get("message", "")
                said.append(f"  skipped: {name}: {why}")
                if name.split("[")[0] not in may_skip:
                    wrong.append(f"{file}: {name} was skipped: {why}")
        said.append(f"{file}: {ran} ran, {skipped} skipped")
        if not ran:
            wrong.append(f"{file}: none of its tests ran")
    wrong += [f"{name} is named with --may-skip and was not skipped"
              for name in may_skip if name not in skipped_by_name]
    return wrong, said


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("report", type=Path)
    parser.add_argument("files", nargs="+")
    parser.add_argument("--may-skip", nargs="+", default=[], metavar="TEST")
    args = parser.parse_args(argv)
    wrong, said = problems(args.report, args.files, args.may_skip)
    print("\n".join(said))
    for line in wrong:
        print(f"::error::{line}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
