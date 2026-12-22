"""The dependency audit's record (.github/scripts/dependency_audit.py) and the release gate that asks for it.

A release tag cannot be moved, and its run audits the locked dependencies: an advisory published between a candidate's
audit and the tag has spent a version number before. So the gate, which is run before the tag is pushed, refuses
without a passed audit of the release's own lock file from the last 24 hours. pip-audit itself is stood in for here:
its answers and exit statuses are those of the pinned 2.10.1.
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
LOCK = (b"#\n# made by pip-compile\n#\n"
        b"fastapi==0.165.2 \\\n    --hash=sha256:aa \\\n    --hash=sha256:ab\n    # via -r requirements.txt\n"
        b"Typing_Extensions==4.16.0 --hash=sha256:ac\n")
ASKED = "python -m pip_audit --strict --require-hashes --disable-pip --format json -r requirements.lock"
ADVISORY = {"id": "PYSEC-2026-9", "aliases": ["CVE-2026-9"], "fix_versions": ["0.166.0"]}


def _package(name, version, *advisories):
    return {"name": name, "version": version, "vulns": list(advisories)}


def _said(*packages):
    return json.dumps({"dependencies": list(packages), "fixes": []}).encode() + b"\n"


CLEAN = _said(_package("fastapi", "0.165.2"), _package("typing-extensions", "4.16.0"))
FOUND = _said(_package("fastapi", "0.165.2", ADVISORY), _package("typing-extensions", "4.16.0"))
KNOWN = _said(_package("jinja2", "2.10", {**ADVISORY, "id": "PYSEC-2019-217"}))


class _PipAudit:
    """Stands in for the pip-audit command: its exit status and what it prints about the lock file, then about the
    release with advisories, and what it does to the checkout meanwhile."""

    def __init__(self, status=0, printed=CLEAN, known=(1, KNOWN), meanwhile=None):
        self.answers, self.meanwhile, self.calls, self.locks = [(status, printed), known], meanwhile, [], []

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        self.locks.append((kwargs["cwd"] / command[-1]).read_text())
        if self.meanwhile:
            self.meanwhile()
        status, printed = self.answers[len(self.calls) - 1]
        return subprocess.CompletedProcess(command, status, printed)


@pytest.fixture
def checkout(tmp_path):
    (tmp_path / "requirements.lock").write_bytes(LOCK)
    return tmp_path


def _audit(checkout, tool, at=NOW):
    return da.audit(checkout, checkout / da.RECORD, runner=tool, now=lambda: at)


def test_a_passed_audit_writes_what_was_asked_when_of_which_lock_file_and_with_which_result(checkout):
    tool = _PipAudit()
    assert _audit(checkout, tool) == 0
    assert json.loads((checkout / da.RECORD).read_text()) == {
        "format": "dockvault-dependency-audit/2", "asked": ASKED, "lock": "requirements.lock",
        "lock_sha256": da.lock_hash(LOCK), "audited_at": "2026-12-22T20:00:30Z",
        "result": {"packages": 2, "advisories": 0}}
    (command, kwargs), (control, _) = tool.calls
    assert ["python", *command[1:]] == ASKED.split()
    assert kwargs["cwd"] == checkout
    assert control[:-1] == command[:-1] and tool.locks[1].startswith("jinja2==2.10 --hash=sha256:")


@pytest.mark.parametrize("answer, known, status, words", [
    # It failed: an advisory, no network, no pip-audit, stopped from outside.
    ((1, FOUND), (1, KNOWN), 1, "fastapi 0.165.2: PYSEC-2026-9 CVE-2026-9, fixed in 0.166.0"),
    ((1, b""), (1, KNOWN), 1, "pip-audit ended with 1 and no answer that can be read"),
    ((2, None), (1, KNOWN), 2, "pip-audit ended with 2 and no answer that can be read"),
    ((-9, b""), (1, KNOWN), -9, "pip-audit ended with -9 and no answer that can be read"),
    ((1, CLEAN), (1, KNOWN), 1, "pip-audit ended with 1"),
    # It ended with 0, and that is not true: advisories, nothing said, a broken answer, a package left out.
    ((0, FOUND), (1, KNOWN), 1, "PYSEC-2026-9"),
    ((0, _said(_package("fastapi", "0.165.2", ADVISORY), _package("FastAPI", "0.165.2"),
               _package("typing-extensions", "4.16.0"))), (1, KNOWN), 1, "PYSEC-2026-9"),
    ((0, b""), (1, KNOWN), 1, "pip-audit ended with 0 and no answer that can be read"),
    ((0, None), (1, KNOWN), 1, "pip-audit ended with 0 and no answer that can be read"),
    ((0, CLEAN[:40]), (1, KNOWN), 1, "no answer that can be read"),
    ((0, b"[]"), (1, KNOWN), 1, "no answer that can be read"),
    ((0, b"{}"), (1, KNOWN), 1, "no answer that can be read"),
    ((0, b'{"dependencies": null}'), (1, KNOWN), 1, "no answer that can be read"),
    ((0, _said({"name": "fastapi", "version": "0.165.2"})), (1, KNOWN), 1, "no answer that can be read"),
    ((0, _said({"name": "fastapi", "version": "0.165.2", "vulns": ""})), (1, KNOWN), 1, "no answer that can be read"),
    ((0, _said({"name": "fastapi", "version": "0.165.2", "vulns": [{}]})), (1, KNOWN), 1,
     "no answer that can be read"),
    ((0, _said()), (1, KNOWN), 1, "did not look up fastapi 0.165.2, typing-extensions 4.16.0"),
    ((0, _said(_package("fastapi", "0.165.2"))), (1, KNOWN), 1, "did not look up typing-extensions 4.16.0"),
    ((0, _said(_package("fastapi", "0.165.1"), _package("typing-extensions", "4.16.0"))), (1, KNOWN), 1,
     "did not look up fastapi 0.165.2"),
    ((0, _said({"name": "fastapi", "skip_reason": "Dependency not found on PyPI and could not be audited"},
               _package("typing-extensions", "4.16.0"))), (1, KNOWN), 1, "did not look up fastapi 0.165.2"),
    # The database says nothing of a release that has advisories.
    ((0, CLEAN), (0, _said(_package("jinja2", "2.10"))), 1, "did not find the published advisories of jinja2==2.10"),
    ((0, CLEAN), (1, _said(_package("jinja2", "2.10"))), 1, "did not find the published advisories of jinja2==2.10"),
    ((0, CLEAN), (0, KNOWN), 1, "did not find the published advisories of jinja2==2.10"),
    ((0, CLEAN), (1, b""), 1, "did not find the published advisories of jinja2==2.10"),
    ((0, CLEAN), (3, b""), 3, "did not find the published advisories of jinja2==2.10"),
])
def test_an_audit_that_failed_found_something_or_did_not_look_never_ends_with_0(checkout, capsys, answer, known,
                                                                                status, words):
    """And it leaves no record, not even an older one."""
    assert _audit(checkout, _PipAudit()) == 0
    capsys.readouterr()
    assert _audit(checkout, _PipAudit(*answer, known=known)) == status
    assert not (checkout / da.RECORD).exists()
    assert words in capsys.readouterr().err


@pytest.mark.parametrize("lock, words", [
    (b"", "it pins no package"),
    (b"# only a comment\n\n", "it pins no package"),
    (b"\xff\xfe", "cannot be audited"),
    (LOCK + b"-r other.lock\n", "a line this audit does not read: '-r other.lock'"),
    (LOCK + b"idna>=3.0 --hash=sha256:ad\n", "a line this audit does not read: 'idna>=3.0"),
    (LOCK + b"idna @ https://example.org/idna.whl\n", "a line this audit does not read: 'idna @"),
])
def test_a_lock_file_that_names_nothing_or_names_it_otherwise_is_no_pass(checkout, capsys, lock, words):
    (checkout / "requirements.lock").write_bytes(lock)
    tool = _PipAudit()
    assert _audit(checkout, tool) == 1 and tool.calls == []
    assert words in capsys.readouterr().err and not (checkout / da.RECORD).exists()


def test_a_package_for_another_system_only_is_missed_because_pip_audit_leaves_it_out(checkout, capsys):
    (checkout / "requirements.lock").write_bytes(
        LOCK.replace(b"\n", b"\r\n") + b'colorama[x]==0.4.6 ; sys_platform == "win32" --hash=sha256:ad\r\n')
    assert _audit(checkout, _PipAudit()) == 1
    assert "did not look up colorama 0.4.6\n" in capsys.readouterr().err


def test_the_lock_file_a_release_carries_is_read_whole():
    raw = (ROOT / "requirements.lock").read_bytes()
    assert len(da.pinned(raw)) == len(re.findall(rb"(?m)^[A-Za-z0-9]\S*==", raw)) > 40


def _command(tmp_path, tool, *args):
    """The command itself in a process of its own, on a checkout where `python -m pip_audit` finds `tool`."""
    (tmp_path / "requirements.lock").write_bytes(LOCK)
    (tmp_path / "pip_audit.py").write_text(tool)
    command = [sys.executable, ROOT / ".github/scripts/dependency_audit.py", "--repository", tmp_path, *args]
    return subprocess.run(command, capture_output=True, text=True, timeout=60)


#: pip-audit as the command starts it: finds nothing in the lock file, and what there is in the other one.
_WORKS = (f"import sys\nknown = sys.argv[-1] != 'requirements.lock'\n"
          f"print(({CLEAN.decode()!r}, {KNOWN.decode()!r})[known])\nsys.exit(int(known))\n")


@pytest.mark.parametrize("tool, status", [
    ("import sys\nsys.exit(1)\n", 1),
    ("import sys\nsys.exit(7)\n", 7),
    ("raise ConnectionError('no network')\n", 1),
    ("", 1),
    ("print('No known vulnerabilities found')\n", 1),
    (_WORKS.replace("sys.exit(int(known))", "sys.exit(0)"), 1),
])
def test_the_commands_own_exit_status_is_0_for_a_passed_audit_only(tmp_path, tool, status):
    passed = _command(tmp_path, _WORKS)
    assert passed.returncode == 0 and "found nothing in 2 packages" in passed.stdout, passed.stderr
    assert (tmp_path / da.RECORD).exists()
    failed = _command(tmp_path, tool)
    assert failed.returncode == status, failed.stderr
    assert "the audit did not pass" in failed.stderr and "found nothing" not in failed.stdout
    assert not (tmp_path / da.RECORD).exists()


def test_the_record_is_written_where_it_is_asked_for_and_nowhere_else(tmp_path):
    checkout, elsewhere = tmp_path / "checkout", tmp_path / "elsewhere.json"
    checkout.mkdir()
    done = _command(checkout, _WORKS, "--record", elsewhere)
    assert done.returncode == 0 and str(elsewhere) in done.stdout, done.stderr
    record = json.loads(elsewhere.read_text())
    assert record["asked"] == ASKED and record["result"] == {"packages": 2, "advisories": 0}
    assert da.problem(elsewhere, da.lock_hash(LOCK), da.utc_now()) is None
    assert not (checkout / da.RECORD).exists()
    # Nor is an older one left there when the next audit fails.
    assert _command(checkout, "", "--record", elsewhere).returncode == 1 and not elsewhere.exists()


#: The lock files of the repository that the release's audit does not ask about, and why none of it needs to.
NOT_AUDITED = {
    "tests/requirements-test.lock": "the test tools: installed on the runners, never in the image",
    "package-lock.json": "one npm package, the TypeScript compiler, which only checks the npm packages' types",
}


def test_every_lock_file_is_audited_or_said_to_need_none():
    """A second kind of dependency would otherwise come in with nobody asking about it: pip-audit knows Python's."""
    names = re.compile(r"(?:.*\.lock|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|go\.sum|.*\.lockb)")
    files = _git(ROOT, "ls-files").splitlines()
    assert {name for name in files if names.fullmatch(name.rsplit("/", 1)[-1])} == {da.LOCK, *NOT_AUDITED}
    npm = json.loads((ROOT / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    fetched = {where: package.get("dev", False) for where, package in npm.items() if "resolved" in package
               and not package.get("link")}
    assert fetched == {"node_modules/typescript": True}
    assert "package-lock.json" in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()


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
    """The gate's audit must not pass what the release run's own audit then fails: the same command, which here also
    has to answer in a form that can be read, and the pinned tool."""
    tool = _PipAudit()
    _audit(checkout, tool)
    steps = yaml.safe_load((ROOT / ".github/workflows/preflight.yml").read_text(encoding="utf-8"))["jobs"]
    run = next(s["run"] for job in steps.values() for s in job["steps"]
               if s.get("name") == "Verify and audit the production lock")
    theirs = re.search(r"python (-m pip_audit(?:.|\n)*)", run).group(1).replace("\\\n", " ").split()
    assert " ".join(tool.calls[0][0][1:]).replace(" --format json", "") == " ".join(theirs)


@pytest.mark.parametrize("record, now, words", [
    ({}, NOW, None),
    ({}, NOW + datetime.timedelta(hours=24), None),
    ({}, NOW + datetime.timedelta(hours=24, seconds=1), "the last one was at 2026-12-22T20:00:30Z"),
    ({}, NOW - datetime.timedelta(minutes=5), None),
    ({}, NOW - datetime.timedelta(minutes=6), "still to come"),
    ({"lock_sha256": da.lock_hash(LOCK + b"x")}, NOW, "was of another requirements.lock"),
    ({"lock_sha256": None}, NOW, "was of another requirements.lock"),
    ({"lock": "tests/requirements-test.lock"}, NOW, "not the record of one in a form"),
    ({"format": "dockvault-dependency-audit/1"}, NOW, "not the record of one in a form"),
    ({"asked": ASKED.replace("--strict ", "")}, NOW, "not the record of one in a form"),
    ({"result": {"packages": 2, "advisories": 1}}, NOW, "did not pass: 2 packages, 1 advisories"),
    ({"result": {"packages": 2, "advisories": False}}, NOW, "did not pass"),
    ({"result": {"packages": 0, "advisories": 0}}, NOW, "did not pass"),
    ({"result": {"packages": True, "advisories": 0}}, NOW, "did not pass"),
    ({"result": {"packages": 2}}, NOW, "cannot be read"),
    ({"result": "passed"}, NOW, "cannot be read"),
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


def _record(path, at, lock=LOCK, advisories=0):
    path.write_text(json.dumps({"format": da.FORMAT, "asked": da.ASKED, "lock": da.LOCK,
                                "lock_sha256": da.lock_hash(lock), "audited_at": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "result": {"packages": 2, "advisories": advisories}}))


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
    _record(record, now, advisories=1)
    assert tagged()[0] == 1 and "did not pass: 2 packages, 1 advisories" in capsys.readouterr().out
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
    # The one that was asked for is missing: one that lies in the checkout does not stand in for it.
    _record(tagged.path / da.RECORD, da.utc_now())
    assert tagged()[0] == 0
    assert tagged("--dependency-audit", str(elsewhere)) == (1, "")
    (tagged.path / da.RECORD).unlink()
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
    assert kept["if-no-files-found"] == "error", "a run without a record ends here"
    # A step of its own, whose status is the audit's (tests/test_release_failures_are_heeded.py holds the rest).
    assert [step["run"] for step in jobs["audit"]["steps"] if "dependency_audit.py" in step.get("run", "")] == [
        'python .github/scripts/dependency_audit.py --record "$RUNNER_TEMP/dependency-audit.json"']
    assert fetched["path"] == "${{ runner.temp }}/dependency-audit"
    assert '--dependency-audit "$RUNNER_TEMP/dependency-audit/dependency-audit.json"' in runs["validate"]
    for name in ("build", "publish", "practice"):
        assert runs[name].count("release_gate.py") == runs[name].count("--dependency-audit-checked") == 1, name


def test_the_record_is_neither_committed_nor_built_into_an_image():
    assert "/.dependency-audit.json" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".dependency-audit.json" in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert da.RECORD == ".dependency-audit.json"
