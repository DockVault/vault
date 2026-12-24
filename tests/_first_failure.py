"""A lane that ends at its first failure ends there in all of its workers.

With pytest-xdist `--maxfail=1` lets every worker finish the tests it has. With `--dist worksteal` those are all of its
share from the start: a lane whose first failure came after two minutes ran for more than an hour. Here a failure leaves
a mark in the run's temporary directory, and a worker that finds it stops after the test it is in.

A plugin: tests/conftest.py registers it."""
from pathlib import Path

_run = {"session": None, "mark": None}


def pytest_sessionstart(session):
    config = session.config
    _run.update(session=session, mark=None)
    if config.getoption("maxfail", 0) != 1:
        return
    if hasattr(config, "workerinput"):              # a worker: its temporary directory is in that of the run
        _run["mark"] = Path(config.option.basetemp).parent / "a-test-failed"
    elif getattr(config.option, "numprocesses", None):      # it hears of a worker that died, which left no mark
        _run["mark"] = config._tmp_path_factory.getbasetemp() / "a-test-failed"


def pytest_runtest_logreport(report):
    if _run["mark"] is not None and report.failed:
        _run["mark"].touch()


def pytest_runtest_logfinish():
    if _run["mark"] is not None and hasattr(_run["session"].config, "workerinput") and _run["mark"].exists():
        _run["session"].shouldstop = "a test failed, in this worker or in another"
