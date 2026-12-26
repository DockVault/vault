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
        assert job["timeout-minutes"] <= {"playwright": 60, "safari": 15}[name] and "secrets" not in str(job), name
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
    assert _command(job, "pip", "tests/requirements-test.lock") == [
        "python", "-m", "pip", "install", "-r", "tests/requirements-test.lock"]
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
    assert kept.split() == ["browser-engines.xml", "webkit-press.xml", "encrypted-notes.xml"]


def test_encrypted_notes_are_asked_of_the_two_engines_the_shards_do_not_have():
    """Through the whole app on a vault of this commit, and as many as the file has: a test that was skipped, or an
    engine taken off its list, fails the job. The shards run the same file in Chromium."""
    job, path = _ENGINES["jobs"]["playwright"], "tests/test_ui_notes_encrypted.py"
    names = [step.get("name", "") for step in job["steps"]]
    assert names.index("Start a vault for the encrypted notes") > names.index("Refuse an engine that was not asked")
    (step,) = [step for step in job["steps"] if path in step.get("run", "")]
    assert step["timeout-minutes"] == 35, "both engines take about ten minutes each, more on a slow day"
    # A YAML fold makes one line of the command, so its words are the shell's.
    asked = _command(job, path)
    assert asked[:6] == ["python", "-m", "pytest", path, "-k", "firefox or webkit"]
    assert "--junitxml=encrypted-notes.xml" in asked and "--noconftest" not in asked
    audit = _command(job, "encrypted-notes.xml")
    assert audit[-2:] == ["--max-skip-ratio", "0"]
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    count = 0
    for test in tree.body:
        if isinstance(test, ast.FunctionDef) and test.name.startswith("test_"):
            cases = 1
            for mark in test.decorator_list:
                assert ast.unparse(mark.func) == "pytest.mark.parametrize", test.name
                cases *= len(mark.args[1].elts)
            count += cases
    engines = [node for node in ast.walk(tree) if isinstance(node, ast.keyword) and node.arg == "params"]
    assert [ast.literal_eval(node.value) for node in engines] == [["chromium", "firefox", "webkit"]]
    assert audit[audit.index("--expected-total") + 1] == str(2 * count)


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


def _is_marked_ui(test: str) -> bool:
    return any(isinstance(one, ast.Attribute) and one.attr == "ui" and ast.unparse(one.value) == "pytest.mark"
               for one in ast.walk(ast.parse(test)))


def _names_firefox(node: ast.AST) -> bool:
    """Whether the code asks for Firefox itself. A test that only looks which browser it was given does not."""
    looks = set()
    for one in ast.walk(node):
        if isinstance(one, ast.Compare):
            looks |= {id(inner) for inner in ast.walk(one)}
    return any(isinstance(one, ast.Constant) and isinstance(one.value, str) and id(one) not in looks
               and "firefox" in one.value and re.fullmatch(r"[a-z][a-z -]*", one.value)
               or isinstance(one, ast.Attribute) and one.attr == "firefox" for one in ast.walk(node))


def _uses(node: ast.AST) -> set[str]:
    """The names a function or a value is made with. What a fixture takes is another fixture; what any other function
    takes is its own."""
    used = {one.id for one in ast.walk(node) if isinstance(one, ast.Name)}
    if not isinstance(node, ast.FunctionDef):
        return used
    takes = {one.arg for one in ast.walk(node.args) if isinstance(one, ast.arg)}
    return used | takes if any("fixture" in ast.unparse(one) for one in node.decorator_list) else used - takes


def _handed_on(helper: str) -> set[str]:
    """The names of a helper through which a test comes to ask for Firefox: its lists of browsers, and what uses them.
    What opens the browser it is told to (``launch``) is not one: the test tells it."""
    top = {}
    for node in ast.parse(helper).body:
        if isinstance(node, ast.FunctionDef):
            top[node.name] = node
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            top[node.targets[0].id] = node
    names = {name for name, node in top.items()
             if any(_names_firefox(part) for part in (getattr(node, "decorator_list", None) or
                                                      ([node] if isinstance(node, ast.Assign) else [])))}
    while True:
        more = {name for name, node in top.items() if name not in names and names & _uses(node)}
        if not more:
            return names
        names |= more


def _asks_for_firefox(test: str, helpers: dict[str, set[str]]) -> bool:
    tree = ast.parse(test)
    if _names_firefox(tree):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and helpers.get(node.module, set()) & {one.name for one in node.names}:
            return True
        for one in node.names if isinstance(node, ast.Import) else ():
            used = {it.attr for it in ast.walk(tree) if isinstance(it, ast.Attribute)
                    and isinstance(it.value, ast.Name) and it.value.id == (one.asname or one.name)}
            if helpers.get(one.name, set()) & used:
                return True
    return False


def _run_with_firefox(job: dict) -> tuple[set[str], set[str]]:
    """(the test files a job runs once it has installed Firefox, those of them a run that skipped one fails for)."""
    has, runs, minded, reports = False, set(), set(), {}
    for command in _commands({"steps": [step for step in job.get("steps", ()) if "run" in step]}):
        if command[:4] == ["python", "-m", "playwright", "install"] and "--dry-run" not in command:
            has = has or "firefox" in command
        files = {word for word in command if re.fullmatch(r"tests/test_\w+\.py", word)}
        if has and "pytest" in command and "||" not in command:
            runs |= files
            reports |= {word.partition("=")[2]: files for word in command if word.startswith("--junitxml=")}
        elif has and command[:1] == ["python"] and command[1:2] == [".github/scripts/tests_ran.py"]:
            minded |= files & reports.get(command[2], set())
        elif has and command[1:2] == [".github/scripts/pytest_result_audit.py"] and command[-1] == "0":
            minded |= reports.get(command[2], set())
    return runs, minded


def test_a_test_that_asks_for_firefox_runs_where_firefox_is():
    """The suite's shards install Chromium alone, and there such a test is skipped: right on a developer's machine, and
    nobody is told. So a job that has Firefox runs its file, and fails where a test of it was skipped."""
    helpers = {path.stem: _handed_on(path.read_text(encoding="utf-8"))
               for path in (ROOT / "tests").glob("*.py") if not path.name.startswith("test_")}
    assert {"PAIRS", "engine", "every_pair", "browser_of", "two"} <= helpers["_call_page"]
    assert "launch" not in helpers["_call_page"]
    # Without the mark it is no browser test: others have the word for a job of a workflow.
    tests = {f"tests/{path.name}": path.read_text(encoding="utf-8") for path in (ROOT / "tests").glob("test_*.py")}
    asking = {name for name, test in tests.items() if name != f"tests/{Path(__file__).name}"
              and _is_marked_ui(test) and _asks_for_firefox(test, helpers)}
    assert {TEST, "tests/test_ui_calls_encrypted.py", "tests/test_ui_group_calls_encrypted.py"} <= asking
    runs, minded = set(), set()
    for name in ("tests.yml", "browser-engines.yml"):
        for job in yaml.safe_load((_WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"].values():
            of_job = _run_with_firefox(job)
            runs, minded = runs | of_job[0], minded | of_job[1]
    assert not asking - runs, "put these into the job `firefox` of tests.yml, which installs it"
    assert not asking - minded, "a run in which these are skipped passes: name them to tests_ran.py too"


@pytest.mark.parametrize("test, asks", [
    ('@pytest.mark.parametrize("engine", ["chromium", "firefox"])\ndef test_x(engine): pass', True),
    ('def test_x(crew): crew("chromium", "firefox")', True),
    ('def test_x(playwright): playwright.firefox.launch()', True),
    ('PAIRS = ["firefox to chromium"]', True),
    ('from _helper import engine\ndef test_x(engine): pass', True),
    ('import _helper as h\nevery = pytest.mark.parametrize("engine", list(h.PAIRS))', True),
    ('"""In Firefox a click counts."""\ndef test_x(page): pass', False),
    ('def test_x(browser_name): assert browser_name != "firefox"', False),
    ('import _helper as h\ndef test_x(playwright): h.launch(playwright, "chromium")', False),
])
def test_what_counts_as_asking_for_firefox(test, asks):
    helper = '''
PAIRS = {"chromium": ("chromium", "chromium"), "both": ("chromium", "firefox")}
def launch(playwright, engine):
    return playwright.firefox.launch() if engine == "firefox" else playwright.chromium.launch()
@pytest.fixture(params=["chromium", "firefox"])
def engine(request): return request.param
'''
    assert _asks_for_firefox(test, {"_helper": _handed_on(helper)}) is asks


@pytest.mark.parametrize("steps, found", [
    (["python -m playwright install firefox", "python -m pytest tests/test_a.py --junitxml=a.xml",
      "python .github/scripts/tests_ran.py a.xml tests/test_a.py"], (True, True)),
    (["python -m playwright install firefox", "python -m pytest tests/test_a.py --junitxml=a.xml"], (True, False)),
    (["python -m playwright install firefox", "python -m pytest tests/test_a.py --junitxml=a.xml",
      "python .github/scripts/tests_ran.py b.xml tests/test_a.py"], (True, False)),
    (["python -m pytest tests/test_a.py --junitxml=a.xml", "python -m playwright install firefox",
      "python .github/scripts/tests_ran.py a.xml tests/test_a.py"], (False, False)),
    (["python -m playwright install chromium", "python -m pytest tests/test_a.py --junitxml=a.xml"], (False, False)),
])
def test_what_counts_as_running_with_firefox(steps, found):
    runs, minded = _run_with_firefox({"steps": [{"run": step} for step in steps]})
    assert (bool(runs), bool(minded)) == found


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
    python, *command = _command(_ENGINES["jobs"]["playwright"], ".github/scripts/pytest_result_audit.py",
                                "browser-engines.xml")
    assert python == "python" and command[1] == "browser-engines.xml"
    if report is not None:
        _report(tmp_path / "browser-engines.xml", **report)
    done = subprocess.run([sys.executable, ROOT / command[0], *command[1:]], cwd=tmp_path, capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == status, done.stdout + done.stderr
