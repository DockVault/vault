"""The dependency audit's record (.github/scripts/dependency_audit.py) and the release gate that asks for it.

A release tag cannot be moved, and its run audits the locked dependencies: an advisory published between a candidate's
audit and the tag has spent a version number before. So the gate, which is run before the tag is pushed, refuses
without a passed audit of the release's own lock file from the last 24 hours. pip-audit itself is stood in for here.
"""
import datetime
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from test_release_workflow_contract import _GATE, _WORKFLOW, _History, _git

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "dependency_audit_under_test", ROOT / ".github" / "scripts" / "dependency_audit.py")
da = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = da
_spec.loader.exec_module(da)

NOW = datetime.datetime(2026, 12, 22, 20, 0, 30, tzinfo=datetime.timezone.utc)
LOCK = b"fastapi==0.165.2 \\\n    --hash=sha256:aa\n"


class _PipAudit:
    """Stands in for the pip-audit command: its exit status, and what it does to the checkout meanwhile."""

    def __init__(self, status=0, meanwhile=None):
        self.status, self.meanwhile, self.calls = status, meanwhile, []

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        if self.meanwhile:
            self.meanwhile()
        return subprocess.CompletedProcess(command, self.status)


@pytest.fixture
def checkout(tmp_path):
    (tmp_path / "requirements.lock").write_bytes(LOCK)
    return tmp_path


def _audit(checkout, tool, at=NOW):
    return da.audit(checkout, checkout / da.RECORD, runner=tool, now=lambda: at)


def test_a_passed_audit_writes_the_lock_files_hash_and_the_time(checkout):
    tool = _PipAudit()
    assert _audit(checkout, tool) == 0
    assert json.loads((checkout / da.RECORD).read_text()) == {
        "format": "dockvault-dependency-audit/1", "lock": "requirements.lock",
        "lock_sha256": da.lock_hash(LOCK), "audited_at": "2026-12-22T20:00:30Z"}
    (command, kwargs), = tool.calls
    assert command[1:] == ["-m", "pip_audit", "--require-hashes", "--disable-pip", "-r", "requirements.lock"]
    assert kwargs["cwd"] == checkout


@pytest.mark.parametrize("status", [1, 2, -9])
def test_an_audit_that_does_not_pass_leaves_no_record_not_even_an_older_one(checkout, status):
    assert _audit(checkout, _PipAudit()) == 0
    assert _audit(checkout, _PipAudit(status)) == status
    assert not (checkout / da.RECORD).exists()


def test_a_lock_file_that_changed_under_the_audit_is_not_recorded(checkout, capsys):
    lock = checkout / "requirements.lock"
    assert _audit(checkout, _PipAudit(meanwhile=lambda: lock.write_bytes(LOCK + b"idna==3.12\n"))) != 0
    assert not (checkout / da.RECORD).exists() and "changed while it was audited" in capsys.readouterr().err


def test_the_record_is_dated_from_before_the_audit_not_after(checkout):
    """An advisory published while it ran may not be in its answer."""
    times = [NOW, NOW + datetime.timedelta(hours=1)]
    assert da.audit(checkout, checkout / da.RECORD, runner=_PipAudit(), now=lambda: times.pop(0)) == 0
    assert json.loads((checkout / da.RECORD).read_text())["audited_at"] == "2026-12-22T20:00:30Z"


def test_the_audit_is_the_one_the_tests_run(checkout):
    """The gate's audit must not pass what the release run's own audit then fails: the same command, and the pinned
    tool."""
    tool = _PipAudit()
    _audit(checkout, tool)
    steps = yaml.safe_load((ROOT / ".github/workflows/preflight.yml").read_text(encoding="utf-8"))["jobs"]
    run = next(s["run"] for job in steps.values() for s in job["steps"]
               if s.get("name") == "Verify and audit the production lock")
    theirs = re.search(r"python (-m pip_audit(?:.|\n)*)", run).group(1).replace("\\\n", " ").split()
    assert tool.calls[0][0][1:] == theirs


@pytest.mark.parametrize("record, now, words", [
    ({}, NOW, None),
    ({}, NOW + datetime.timedelta(hours=24), None),
    ({}, NOW + datetime.timedelta(hours=24, seconds=1), "the last one was at 2026-12-22T20:00:30Z"),
    ({}, NOW - datetime.timedelta(minutes=5), None),
    ({}, NOW - datetime.timedelta(minutes=6), "still to come"),
    ({"lock_sha256": da.lock_hash(LOCK + b"x")}, NOW, "was of another requirements.lock"),
    ({"lock_sha256": None}, NOW, "was of another requirements.lock"),
    ({"lock": "tests/requirements-test.lock"}, NOW, "not the record of one in a form"),
    ({"format": "dockvault-dependency-audit/2"}, NOW, "not the record of one in a form"),
    ({"audited_at": "yesterday"}, NOW, "cannot be read"),
    ({"audited_at": 7}, NOW, "cannot be read"),
])
def test_what_the_gate_takes_for_an_audit(checkout, record, now, words):
    _audit(checkout, _PipAudit())
    path = checkout / da.RECORD
    path.write_text(json.dumps({**json.loads(path.read_text()), **record}))
    said = da.problem(path, da.lock_hash(LOCK), now)
    assert (said is None) if words is None else words in said, said


def test_a_record_that_is_missing_or_no_record_is_said(checkout):
    path = checkout / da.RECORD
    assert "there is no record of one" in da.problem(path, "x", NOW)
    for raw in (b"", b"[]", b"{}", b"\xff"):
        path.write_bytes(raw)
        assert "cannot be read" in da.problem(path, "x", NOW), raw


def test_a_checkout_with_windows_line_endings_has_the_same_hash():
    assert da.lock_hash(LOCK.replace(b"\n", b"\r\n")) == da.lock_hash(LOCK)
    assert da.lock_hash(LOCK.replace(b"aa", b"ab")) != da.lock_hash(LOCK)


# --- the gate ------------------------------------------------------------------------------------------------------

@pytest.fixture
def tagged(tmp_path):
    """A repository whose checked-out commit is the release v0.8.0 and carries a lock file; returns what runs the
    gate's command on it."""
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    (history.path / "requirements.lock").write_bytes(LOCK)
    _git(history.path, "add", "requirements.lock")
    sha = history.commit("0.8.0")
    history.push()
    output = tmp_path / "output"

    def gate(*args):
        output.write_text("")
        status = _GATE.main(["--repository", str(history.path), "--ref", "refs/tags/v0.8.0", "--event-sha", sha,
                             "--repository-owner", "DockVault", "--github-output", str(output), *args])
        return status, output.read_text()
    gate.path = history.path
    return gate


def _record(path, at, lock=LOCK):
    path.write_text(json.dumps({"format": da.FORMAT, "lock": da.LOCK, "lock_sha256": da.lock_hash(lock),
                                "audited_at": at.strftime("%Y-%m-%dT%H:%M:%SZ")}))


def test_the_gate_refuses_without_a_fresh_audit_and_says_how_to_make_one(tagged, capsys):
    now, record = da.utc_now(), tagged.path / da.RECORD
    status, output = tagged()
    said = capsys.readouterr().out
    assert status == 1 and output == "", "nothing is handed on that a later job could release"
    assert "::error::" in said and "there is no record of one" in said
    assert "python .github/scripts/dependency_audit.py" in said and "move the pin before anything is tagged" in said
    assert "run all of its jobs again (gh run rerun <run id>), not only the failed ones" in said
    _record(record, now - datetime.timedelta(hours=25))
    assert tagged()[0] == 1 and "the last one was at" in capsys.readouterr().out
    _record(record, now, LOCK + b"idna==3.12\n")
    assert tagged()[0] == 1 and "another requirements.lock" in capsys.readouterr().out
    _record(record, now - datetime.timedelta(hours=23))
    status, output = tagged()
    assert status == 0 and "tag=v0.8.0\n" in output


def test_the_gate_judges_the_lock_file_of_the_commit_not_of_the_working_tree(tagged):
    edited = LOCK + b"idna==3.12\n"
    (tagged.path / "requirements.lock").write_bytes(edited)
    _record(tagged.path / da.RECORD, da.utc_now(), edited)
    assert tagged()[0] == 1
    _record(tagged.path / da.RECORD, da.utc_now())
    assert tagged()[0] == 0


def test_the_record_may_lie_elsewhere_and_a_later_job_takes_the_first_ones_word(tagged, tmp_path):
    elsewhere = tmp_path / "record.json"
    assert tagged("--dependency-audit", str(elsewhere))[0] == 1
    _record(elsewhere, da.utc_now())
    assert tagged("--dependency-audit", str(elsewhere))[0] == 0
    elsewhere.unlink()
    assert tagged("--dependency-audit-checked")[0] == 0
    with pytest.raises(SystemExit):
        tagged("--dependency-audit-checked", "--dependency-audit", str(elsewhere))


def test_a_release_run_audits_first_and_only_its_later_gates_take_that_for_granted():
    jobs = yaml.safe_load(_WORKFLOW)["jobs"]
    runs = {name: "\n".join(step.get("run", "") for step in job["steps"]) for name, job in jobs.items()
            if "steps" in job}
    assert "dependency_audit.py" in runs["audit"] and "needs" not in jobs["audit"]
    assert jobs["audit"].get("permissions", {"contents": "read"}) == {"contents": "read"}
    assert "outputs" not in jobs["audit"] and "secrets." not in json.dumps(jobs["audit"])
    assert jobs["validate"]["needs"] == "audit"
    assert "--dependency-audit " in runs["validate"] and "--dependency-audit-checked" not in runs["validate"]
    # The record is the one the first job hands over.
    kept = next(s["with"] for s in jobs["audit"]["steps"] if "upload-artifact@" in s.get("uses", ""))
    fetched = next(s["with"] for s in jobs["validate"]["steps"] if "download-artifact@" in s.get("uses", ""))
    assert kept["name"] == fetched["name"] and kept["path"] == "${{ runner.temp }}/dependency-audit.json"
    assert kept["overwrite"] is True, "all jobs run again make a new record, in the place of the old one"
    assert '--record "$RUNNER_TEMP/dependency-audit.json"' in runs["audit"]
    assert fetched["path"] == "${{ runner.temp }}/dependency-audit"
    assert '--dependency-audit "$RUNNER_TEMP/dependency-audit/dependency-audit.json"' in runs["validate"]
    for name in ("build", "publish", "practice"):
        assert runs[name].count("release_gate.py") == runs[name].count("--dependency-audit-checked") == 1, name


def test_the_record_is_neither_committed_nor_built_into_an_image():
    assert "/.dependency-audit.json" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".dependency-audit.json" in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert da.RECORD == ".dependency-audit.json"
