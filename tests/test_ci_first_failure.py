"""A lane's first failure ends it in every worker (tests/_first_failure.py), run for real with pytest-xdist."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

import _first_failure

pytestmark = pytest.mark.unit

_TESTS = """
import os, time
import pytest


@pytest.mark.parametrize("n", range(400))
def test_n(n):
    time.sleep(0.05)
    if n == 0:
        {what}
"""


def _lane(tmp_path, what, *options):
    (tmp_path / "test_many.py").write_text(_TESTS.format(what=what), encoding="utf-8")
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(Path(_first_failure.__file__).parent), "PYTHONDONTWRITEBYTECODE": "1"}
    for name in [name for name in env if name.startswith("PYTEST_")]:
        del env[name]                               # this run's own worker, and its options
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "_first_failure", "-n", "2", "--dist",
                           "worksteal", f"--basetemp={tmp_path / 'temp'}", *options],
                          cwd=tmp_path, env=env, capture_output=True, text=True, timeout=240)
    said = done.stdout + done.stderr
    counted = {word: int(number) for number, word in re.findall(r"(\d+) (passed|failed|error)", said.splitlines()[-1])}
    return done.returncode, counted, said


@pytest.mark.parametrize("what", ["assert False", "os._exit(3)"], ids=["fails", "its worker dies"])
def test_every_worker_stops_at_the_first_failure(tmp_path, what):
    status, counted, said = _lane(tmp_path, what, "--maxfail=1")
    assert status != 0 and counted.get("failed") == 1, said[-1500:]
    # Without the mark the other worker runs its half, 200 tests, to the end.
    assert counted.get("passed", 0) < 150, said[-1500:]


def test_a_lane_that_does_not_stop_at_its_first_failure_runs_them_all(tmp_path):
    status, counted, said = _lane(tmp_path, "assert False")
    assert (status, counted) == (1, {"failed": 1, "passed": 399}), said[-1500:]


def test_this_run_has_it(request):
    assert request.config.pluginmanager.is_registered(_first_failure)
