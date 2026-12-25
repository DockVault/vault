"""Every browser engine is asked about the vault's encryption before a release (.github/workflows/browser-engines.yml).

The suite's browser tests run in Chromium. The one test that asks the other engines skips an engine that is not
installed, which is right on a developer's machine and is how WebKit refused every zero-knowledge vault through three
releases with nobody told. So these jobs have to be there, on every run of the Tests workflow, and an engine that was
not asked fails them. A release waits for them because its `tests` job calls that whole workflow
(tests/test_release_workflow_contract.py).
"""
import ast
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from _dependabot_runs import NOT_DEPENDABOTS

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_WORKFLOWS = ROOT / ".github" / "workflows"
_ENGINES = yaml.safe_load((_WORKFLOWS / "browser-engines.yml").read_text(encoding="utf-8"))
TEST = "tests/test_ui_crypto_engines.py"
PRESS = "tests/test_ui_press_words.py"


def _commands(job: dict) -> list[list[str]]:
    """The commands of a job, each as its words."""
    lines = "\n".join(step.get("run", "") for step in job["steps"]).replace("\\\n", " ").splitlines()
    return [shlex.split(line, comments=True) for line in lines if line.strip()]


def _command(job: dict, *words: str) -> list[str]:
    (found,) = [command for command in _commands(job) if set(words) <= set(command)]
    return found


def test_the_tests_workflow_asks_the_engines_on_every_run():
    """Nothing but Dependabot's own run lets the job be left out: a job that is skipped counts as passed."""
    tests = yaml.safe_load((_WORKFLOWS / "tests.yml").read_text(encoding="utf-8"))
    assert tests["jobs"]["browser-engines"] == {
        "if": NOT_DEPENDABOTS,
        "uses": "./.github/workflows/browser-engines.yml",
        "with": {"expected_sha": "${{ inputs.expected_sha }}"},
        "permissions": {"contents": "read"},
    }
    assert set(_ENGINES["jobs"]) == {"playwright", "safari"}
    assert _ENGINES["permissions"] == {"contents": "read"}
    for name, job in _ENGINES["jobs"].items():
        assert not {"if", "needs", "continue-on-error", "permissions", "strategy"} & set(job), name
        assert job["timeout-minutes"] <= 15 and "secrets" not in str(job), name
        # It asks about the commit it was given, and proves that this is the one it has.
        first, second = job["steps"][:2]
        assert first["with"]["ref"] == "${{ inputs.expected_sha || github.sha }}", name
        assert first["with"]["persist-credentials"] is False, name
        assert second["env"] == {"EXPECTED_SHA": "${{ inputs.expected_sha }}"}, name
        assert second["run"] == 'test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"', name
        # The conditions of its steps: which commit it is, and the report of a run that failed.
        assert [step["if"] for step in job["steps"] if "if" in step] in (
            ["${{ inputs.expected_sha != '' }}"], ["${{ inputs.expected_sha != '' }}", "always()"]), name


def _engines_of_the_test() -> list[str]:
    tree = ast.parse((ROOT / TEST).read_text(encoding="utf-8"))
    (test,) = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    (marked,) = test.decorator_list
    assert ast.unparse(marked.func) == "pytest.mark.parametrize" and ast.literal_eval(marked.args[0]) == "engine"
    return ast.literal_eval(marked.args[1])


def test_the_three_engines_are_installed_and_each_is_asked():
    job = _ENGINES["jobs"]["playwright"]
    engines = _engines_of_the_test()
    assert engines == ["chromium", "firefox", "webkit"]
    installs = [command for command in _commands(job) if command[:4] == ["python", "-m", "playwright", "install"]]
    assert [command[4:] for command in installs] == [["--dry-run", *engines], engines]
    # WebKit's system libraries: a try that failed is followed by another, and the last one by the end of the job.
    (libraries,) = [step["run"] for step in job["steps"] if "install-deps webkit" in step.get("run", "")]
    assert re.search(r"^for try in 1 2 3; do\n.*^done\necho [^\n]+\nexit 1\n?\Z", libraries, re.M | re.S), libraries
    # The lock pins Playwright, and Playwright the build of each engine.
    assert _command(job, "pip", "install") == ["python", "-m", "pip", "install", "-r", "tests/requirements-test.lock"]
    assert re.search(r"^playwright==\d+\.\d+\.\d+$",
                     (ROOT / "tests/requirements-test.lock").read_text(encoding="utf-8"), re.M)
    # With the suite's conftest.py the tests would skip: no vault runs there.
    assert _command(job, TEST) == ["python", "-m", "pytest", TEST, "--noconftest", "--junitxml=browser-engines.xml"]


def test_webkit_is_asked_about_every_test_of_a_press():
    """It alone gives no click where the words under the pointer were written again, and no other lane runs it."""
    job = _ENGINES["jobs"]["playwright"]
    assert _command(job, PRESS) == ["python", "-m", "pytest", PRESS, "--noconftest", "--browser", "webkit",
                                    "--junitxml=webkit-press.xml"]
    tree = ast.parse((ROOT / PRESS).read_text(encoding="utf-8"))
    tests = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    assert not [node.name for node in tests if node.decorator_list], "count what such a test makes"
    assert _command(job, "webkit-press.xml") == [
        "python", ".github/scripts/pytest_result_audit.py", "webkit-press.xml",
        "--expected-total", str(len(tests)), "--max-skip-ratio", "0"]
    (kept,) = [step["with"]["path"] for step in job["steps"] if "upload-artifact" in step.get("uses", "")]
    assert kept.split() == ["browser-engines.xml", "webkit-press.xml"]


def test_safari_is_asked_the_page_that_was_just_written():
    """What the program that asks makes of each answer is in tests/test_ask_safari.py."""
    job = _ENGINES["jobs"]["safari"]
    assert job["runs-on"] == "macos-15"         # the image its Safari was tried on; GitHub started no macos-14 or -26
    page = "tests/crypto_engine_page.py"
    assert _commands(job)[-4:] == [
        ["python", "-m", "pip", "install", "--constraint", "tests/requirements-test.lock", "cryptography"],
        ["python", page, "$RUNNER_TEMP/engine-page"],
        ["sudo", "safaridriver", "--enable"],
        ["python", ".github/scripts/ask_safari.py", "$RUNNER_TEMP/engine-page"]]
    assert (ROOT / page).is_file(), "the page Safari is asked with is not in this tree"
    assert re.search(r"^cryptography==", (ROOT / "tests/requirements-test.lock").read_text(encoding="utf-8"), re.M)


def _report(path: Path, tests: int, skipped: int = 0, failures: int = 0) -> None:
    path.write_text(f'<testsuites><testsuite name="pytest" tests="{tests}" skipped="{skipped}" failures="{failures}" '
                    'errors="0"/></testsuites>', encoding="utf-8")


@pytest.mark.parametrize("report, status", [
    ({"tests": 3}, 0),
    ({"tests": 3, "skipped": 1}, 1),        # an engine that is not installed
    ({"tests": 3, "skipped": 3}, 1),
    ({"tests": 3, "failures": 1}, 1),
    ({"tests": 2}, 1),                      # an engine taken off the test's list
    ({"tests": 0}, 1),
    (None, 1),
])
def test_an_engine_that_was_not_asked_fails_the_job(tmp_path, report, status):
    """The job's own command, on a report of each kind."""
    python, *command = _command(_ENGINES["jobs"]["playwright"], ".github/scripts/pytest_result_audit.py", "3")
    assert python == "python" and command[1] == "browser-engines.xml"
    if report is not None:
        _report(tmp_path / "browser-engines.xml", **report)
    done = subprocess.run([sys.executable, ROOT / command[0], *command[1:]], cwd=tmp_path, capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == status, done.stdout + done.stderr
