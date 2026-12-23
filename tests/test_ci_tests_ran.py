"""The check a step makes of its own report: every test of the files it named ran and passed
(.github/scripts/tests_ran.py)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_SCRIPT = Path(__file__).parents[1] / ".github" / "scripts" / "tests_ran.py"

_PASSED = '<testcase classname="tests.{0}" name="{1}"/>'
_SKIPPED = '<testcase classname="tests.{0}" name="{1}"><skipped message="off here"/></testcase>'
_FAILED = '<testcase classname="tests.{0}" name="{1}"><failure message="no"/></testcase>'
_BROKEN = '<testcase classname="tests.{0}" name="{1}"><error message="no"/></testcase>'


def _check(tmp_path, cases, *args):
    report = tmp_path / "report.xml"
    report.write_text("<testsuites><testsuite>" + "".join(kind.format(module, name) for kind, module, name in cases)
                      + "</testsuite></testsuites>", encoding="utf-8")
    return subprocess.run([sys.executable, str(_SCRIPT), str(report), *args], capture_output=True, text=True,
                          timeout=60)


def test_it_passes_when_every_test_of_every_file_ran(tmp_path):
    done = _check(tmp_path, [(_PASSED, "test_a", "test_one"), (_PASSED, "test_a.TestIt", "test_two[1]"),
                             (_PASSED, "test_b", "test_three"), (_SKIPPED, "test_other", "test_four")],
                  "tests/test_a.py", "tests/test_b.py")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "tests/test_a.py: 2 ran, 0 skipped" in done.stdout and "::error::" not in done.stdout


@pytest.mark.parametrize("cases, says", [
    ([], "none of its tests ran"),
    ([(_PASSED, "test_a_longer_name", "test_one")], "none of its tests ran"),
    ([(_PASSED, "test_a", "test_one"), (_SKIPPED, "test_a", "test_two")], "test_two was skipped: off here"),
    ([(_PASSED, "test_a", "test_one"), (_FAILED, "test_a", "test_two")], "test_two did not pass"),
    ([(_PASSED, "test_a", "test_one"), (_BROKEN, "test_a", "test_two")], "test_two did not pass"),
])
def test_it_fails_and_says_which(tmp_path, cases, says):
    done = _check(tmp_path, cases, "tests/test_a.py")
    assert done.returncode == 1 and f"::error::tests/test_a.py: {says}" in done.stdout, done.stdout + done.stderr


def test_a_skip_named_beforehand_passes_and_a_name_that_ran_does_not(tmp_path):
    cases = [(_PASSED, "test_a", "test_one"), (_SKIPPED, "test_a", "test_two[x]")]
    assert _check(tmp_path, cases, "tests/test_a.py", "--may-skip", "test_two").returncode == 0
    stale = _check(tmp_path, cases, "tests/test_a.py", "--may-skip", "test_two", "test_one")
    assert stale.returncode == 1 and "::error::test_one is named with --may-skip and was not skipped" in stale.stdout
    # A file whose every test may be skipped has run nothing.
    only = _check(tmp_path, cases[1:], "tests/test_a.py", "--may-skip", "test_two")
    assert only.returncode == 1 and "none of its tests ran" in only.stdout


def test_a_report_that_is_missing_or_cut_short_fails(tmp_path):
    (tmp_path / "cut.xml").write_text("<testsuites><testsuite>", encoding="utf-8")
    for name in ("missing.xml", "cut.xml"):
        done = subprocess.run([sys.executable, str(_SCRIPT), str(tmp_path / name), "tests/test_a.py"],
                              capture_output=True, text=True, timeout=60)
        assert done.returncode == 1 and "no usable pytest report" in done.stdout, done.stdout + done.stderr
