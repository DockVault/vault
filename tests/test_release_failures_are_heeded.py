"""No failure on a release's way is passed over: what reads every workflow and script a release run uses.

A release is held by the exit status of each step, and a shell or a workflow file has a few words that throw one away:
`|| true`, `set +e`, a pipe without `pipefail`, `continue-on-error`, an `if:` that lets a job or a step run after a
failed one. Some are meant (a clean-up, a command that has to fail). Those stand in MEANT with their reason. Any other
one fails here, and so does an entry whose place is gone.
"""
import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

RELEASE, TESTS, SETUP = "release.yml", "tests.yml", "setup-matrix.yml"
HELPERS = ".github/scripts/on_demand_helpers.sh"
_GREETING = "no greeting is an empty text, which the loop asks for again and in the end refuses"
_HAS_TO_FAIL = "this setup has to be refused: its status is kept, and 0 fails the step"
_MUST_NOT_MATCH = "finding the text ends the step as failed; not finding it is what is wanted"
_LOOKS = "looks at a deployment for a person, after a failure; the job has failed already"
_REPORT = "keeps a report for a person to read, of a failed run too; the job stays failed"
_CLEANS = "removes what the job started, after a failure too; the job stays failed"

#: The places where a failure is meant to be passed over: the file, a part of the job's and step's names, a part of the
#: line, and why. Each entry is one place.
MEANT = [
    (RELEASE, "build (the job)", "needs.validate.result == 'success'",
     "a practice run leaves out the two suites, and a release needs success() of all three"),
    (RELEASE, "practice (the job)", "needs.build.result == 'success'",
     "a practice run leaves out the two suites, so success() would never let it start; it publishes nothing"),

    (TESTS, "suite-report (the job)", "always()",
     "says which lane's tests failed or never ran; the lane's own job has failed, and so has the workflow"),
    (TESTS, "suite-report / Keep the joined report", "always()", _REPORT),
    (TESTS, "suite-report / Check that the tests changed", "always()",
     "can only add a failure of its own to that of the join before it"),
    (TESTS, "integration / Keep the shard's report", "always()", _REPORT),
    (TESTS, "integration / Check the database's log", "success() || failure()",
     "can only add a failure of its own to that of the tests before it"),
    (TESTS, "integration / Keep the picture", "failure()", _REPORT),
    (TESTS, "integration / Container logs", "failure() || cancelled()", _LOOKS),
    (TESTS, "integration / Tear the stack down", "always()", _CLEANS),
    (TESTS, "scenarios / Keep the picture", "failure()", _REPORT),
    (TESTS, "scenarios / Container logs", "failure() || cancelled()", _LOOKS),
    (TESTS, "scenarios / Tear the stack down", "always()", _CLEANS),
    (TESTS, "firefox / Keep the picture", "failure()", _REPORT),
    (TESTS, "firefox / Container logs", "failure() || cancelled()", _LOOKS),
    (TESTS, "firefox / Tear the stack down", "always()", _CLEANS),
    (TESTS, "general API fail-open", "|| echo unknown",
     "a container that is not there is not healthy: asked again, and refused at the end"),
    (TESTS, "device-sync pre-flight", "|| echo unknown",
     "a container that is not there is not healthy: asked again, and refused at the end"),

    ("preflight.yml", "Report available lock refreshes", "continue-on-error: true",
     "news of newer packages, which must not fail a run; the lock file is judged in the step before"),
    ("preflight.yml", "Keep the offline lane's report", "always()", _REPORT),
    ("fast-tests.yml", "Keep the lane's report", "always()", _REPORT),
    ("fast-tests.yml", "Parse the PowerShell setup shim", "shell: pwsh",
     "it runs no program, and a mistake in the file is thrown, which ends the step"),
    ("proxy-matrix.yml", "Keep the results", "always()", _REPORT),
    ("proxy-matrix.yml", "Remove anything the matrix left behind", "always()", _CLEANS),
    ("browser-engines.yml", "Keep the engines' report", "always()", _REPORT),

    (SETUP, "Scenario A2 ", 'banner="$(timeout 5', _GREETING),
    (SETUP, "combined to split", 'banner="$(timeout 5', _GREETING),
    (SETUP, "split to combined", 'banner="$(timeout 5', _GREETING),
    (SETUP, "Scenario A2b ", "trap 'sig -CONT || true' EXIT",
     "wakes the process on the way out of the step, where it may be gone; the step's status stays"),
    (SETUP, "Scenario B ", "false-warned about its own web port", _MUST_NOT_MATCH),
    (SETUP, "Scenario C ", "false-warned about its own web port", _MUST_NOT_MATCH),
    (SETUP, "Scenario D ", "reset left the data volume behind", _MUST_NOT_MATCH),
    (SETUP, "Scenario I2 ", "pinned an image that was never published", _MUST_NOT_MATCH),
    (SETUP, "Scenario E ", "down --remove-orphans", "nothing may be running; the scenario makes what it needs"),
    (SETUP, "Scenario E ", "set +e",
     "this setup has to be refused: its own words and the containers are read, in the lines after"),
    (SETUP, "Scenario K2 ", "set +e", _HAS_TO_FAIL),
    (SETUP, "Scenario H ", "set +e", _HAS_TO_FAIL),
    (SETUP, "Scenario J ", "set +e", "this limit has to be refused: its status is kept, and 0 fails the step"),
    (SETUP, "Scenario K2 ", '= "$running_before" ]', "a container that is gone is another text than the one kept"),
    (SETUP, "Scenario K3 ", "docker port vault 8001/tcp", "docker fails for a port that is not published, as wanted"),
    (SETUP, "Scenario F ", 'left="$(docker volume ls', "grep fails when no volume is left, as wanted"),
    (SETUP, "Scenario G ", "docker ps --format", "grep fails when no container runs, as wanted"),
    (SETUP, "Scenario H ", "|| echo missing", "a container that is gone is not `true`, which fails the step"),
    (SETUP, "Scenario J ", "grep '^MAX_STORAGE_GB' .env || true", "shows the line on the way to `exit 1`"),
    (SETUP, "Scenario I ", "grep '^DOCKVAULT_IMAGE=' .env || true", "shows the line on the way to `exit 1`"),
    (SETUP, "Scenario I ", "releases?per_page=100", "asked five times; no answer in the end fails the step"),
    (SETUP, "Scenario I ", "pick_published_release.py", "asked five times; no release in the end fails the step"),
    (SETUP, "Deployment logs", "if: failure()", _LOOKS),
    (SETUP, "Deployment logs", "docker ps -a || true", _LOOKS),
    (SETUP, "Deployment logs", "logs --no-color --tail=300 || true", _LOOKS),
    (SETUP, "Tear down", "if: always()", _CLEANS),
    (SETUP, "Tear down", "dockvault.py reset", _CLEANS),
    (SETUP, "Tear down", "down -v --remove-orphans", _CLEANS),
    (SETUP, "Tear down", "xargs -r docker volume rm", _CLEANS),

    (HELPERS, "", '"$ADMIN_AT/health"', "curl prints 000 when nothing answers, and the caller compares the number"),
    (HELPERS, "", "https://localhost:$2/health", "curl prints 000 when nothing answers, and the caller compares it"),
    ("Dockerfile", "", 'rundeps="$(apk info', "an empty list fails in the line after, which looks for a name in it"),
    ("Dockerfile", "", "grep -qx 'so:libsqlite3", "printf only passes the list on; grep is what is asked"),
    ("Dockerfile", "", "grep -vx 'so:libsqlite3", "printf only passes the list on, which was looked at before"),
]


# --- reading shell -------------------------------------------------------------------------------------------------

_HEREDOC = re.compile(r"<<-?\s*(?P<q>['\"]?)(?P<word>\w+)(?P=q)")


def _code(text: str) -> str:
    """The text with everything that is no shell command made blank, character for character: comments, quoted text,
    here-documents. A command substitution inside double quotes stays, and a line that goes on is one line."""
    out = [c if c == "\n" else " " for c in text]
    inside, heredocs, i = ["("], [], 0        # ends with '"' in a quoted text, with "(" in a command
    while i < len(text):
        c = text[i]
        if c == "\\":
            if text[i + 1:i + 2] == "\n":
                out[i + 1] = " "
            i += 2
        elif text.startswith("$(", i):
            out[i:i + 2] = "$("
            inside.append("(")
            i += 2
        elif c == "`":
            out[i] = c
            i += 1
        elif c == '"':
            if inside[-1] == '"':
                inside.pop()
            else:
                inside.append('"')
            i += 1
        elif inside[-1] == '"':
            i += 1
        elif c == "'":
            i = text.index("'", i + 1) + 1
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;("):
            i = (text + "\n").index("\n", i)
        elif text.startswith("<<<", i):
            i += 3
        elif doc := _HEREDOC.match(text, i):
            heredocs.append(doc["word"])
            i = doc.end()
        elif c == "\n" and heredocs:
            for word in heredocs:             # to the line that holds the word alone
                i = re.compile(rf"\n[ \t]*{word}[ \t]*(?=\n|\Z)").search(text, i).end()
            heredocs = []
        else:
            out[i] = c
            if c == "(":
                inside.append("(")
            elif c == ")" and len(inside) > 1:
                inside.pop()
            i += 1
    return "".join(out)


_NOTHING = r"\|\|\s*(?:true|:)(?![\w:-])"
#: What may stand after `||`: something that ends the step as failed.
_ENDS = re.compile(r"\s*(?:\{[^{}]*\b(?:exit|return) +[1-9][^{}]*\}|(?:exit|return) +[1-9]|false\b)")
#: The beginning of a condition that is still open: what fails in it is asked for, not passed over.
_CONDITION = re.compile(r"(?:^|[;&|({]|\b(?:then|do|else))\s*(?:if|elif|while|until)\b(?!.*\b(?:then|do)\b)")


def _thrown_away(script: str, pipefail: bool) -> dict[int, str]:
    """{line number: what} for the places where a shell script goes on after a command that failed. `pipefail`: whether
    the shell is started with it."""
    code, found = _code(script), {}

    def note(line: int, what: str) -> None:
        found[line] = f"{found[line]}, {what}" if line in found else what

    for number, line in enumerate(script.split("\n")):
        if not line.lstrip().startswith("#"):
            # Read in quoted text too: a command can stand in a trap, or in `bash -c`.
            for hit in re.finditer(_NOTHING + r"|\bset +\+(?:\w*e\w*|o +(?:errexit|pipefail))\b", line):
                note(number, " ".join(hit[0].split()))
    for hit in re.finditer(r"\|\|", code):
        before = code[code.rfind("\n", 0, hit.start()) + 1:hit.start()]
        if not (re.match(_NOTHING, code[hit.start():]) or _ENDS.match(code, hit.end()) or _CONDITION.search(before)):
            note(script.count("\n", 0, hit.start()), "||")
    for hit in re.finditer(r"(?<![|>])\|(?!\|)", code):
        if not pipefail and not re.search(r"\bset -\w*o pipefail\b", code[:hit.start()]):
            note(script.count("\n", 0, hit.start()), "a pipe without pipefail")
    for hit in re.finditer("`", code):
        note(script.count("\n", 0, hit.start()), "a command in backticks, which is not read here: write $( )")
    return found


@pytest.mark.parametrize("script, whats", [
    ("a || true", ["|| true"]),
    ("a ||:", ["||:"]),
    ("a || true # why", ["|| true"]),
    ("a \\\n  || true\nb", [None, "|| true"]),
    ("trap 'a || true' EXIT", ["|| true"]),
    ("# a || true\na || { echo no; exit 1; }", []),
    ("a || exit 1\nb || return 2\nc || false", []),
    ("a || exit 0", ["||"]),
    ("a || { echo no; }", ["||"]),
    ("a || {\n  echo no\n  exit 1; }", []),
    ("a || truely", ["||"]),
    ("x=\"$(a || echo none)\"", ["||"]),
    ("echo 'a || b' \"c || d\"", []),
    ("if a || b; then c; fi", []),
    ("while ! a || b; do c; done", []),
    ("if a; then b || c; fi", ["||"]),
    ("set +e", ["set +e"]),
    ("set -e\nset +eu\nset +o pipefail", [None, "set +eu", "set +o pipefail"]),
    ("set +x", []),
    ("a | b", ["a pipe without pipefail"]),
    ("a |& b", ["a pipe without pipefail"]),
    ("set -euo pipefail\na | b", []),
    ("a | b\nset -o pipefail", ["a pipe without pipefail"]),
    ("x=\"${y#z} $(a \"b | c\" | d)\"", ["a pipe without pipefail"]),
    ("echo 'a | b' \"c | d\" # e | f", []),
    ("python - <<'PY'\nx = 1 | 2\nPY\na | b", [None, None, None, "a pipe without pipefail"]),
    ("a <<<\"$b\" | c", ["a pipe without pipefail"]),
    ("a >| b", []),
    ("echo \"`a | b`\"", ["a command in backticks, which is not read here: write $( ), "
                          "a command in backticks, which is not read here: write $( )"]),
])
def test_the_shell_is_read_as_a_shell_reads_it(script, whats):
    assert _thrown_away(script, pipefail=False) == {n: what for n, what in enumerate(whats) if what}


# --- a release's way -----------------------------------------------------------------------------------------------

def _way(root: Path) -> dict[str, dict]:
    """The workflows of a release run: release.yml and each one that it, or one it calls, calls."""
    way, todo = {}, [RELEASE]
    while todo:
        name = todo.pop()
        if name in way:
            continue
        way[name] = yaml.safe_load((root / ".github/workflows" / name).read_text(encoding="utf-8"))
        for job in way[name]["jobs"].values():
            if "uses" in job:
                called = re.fullmatch(r"\./\.github/workflows/([\w-]+\.yml)", job["uses"])
                assert called, f"{name} calls {job['uses']}, which is not read here"
                todo.append(called[1])
    return way


def _passed_over(root: Path) -> list[tuple[str, str, str, str]]:
    """(file, job and step, line, what) for each place on a release's way where a failure is passed over."""
    found, named = [], {}

    def conditions(name: str, where: str, holder: dict) -> None:
        if holder.get("continue-on-error", False) is not False:
            found.append((name, where, f"continue-on-error: {holder['continue-on-error']}".replace("True", "true"),
                          "continue-on-error"))
        when = str(holder.get("if", ""))
        if re.search(r"\b(?:always|failure|cancelled)\s*\(|\.\s*(?:result|outcome|conclusion)\b", when):
            found.append((name, where, f"if: {' '.join(when.split())}", "runs after a failure"))

    def shell(name: str, where: str, text: str, pipefail: bool) -> None:
        lines = [line.strip() for line in text.split("\n")]
        for number, what in sorted(_thrown_away(text, pipefail).items()):
            line = lines[number]
            if line.startswith("|") and number:         # the command stands in the line before
                line = f"{lines[number - 1]} {line}"
            found.append((name, where, line, what))

    for name, workflow in _way(root).items():
        assert "defaults" not in workflow, f"{name}: a default shell is not read here"
        for job_name, job in workflow["jobs"].items():
            assert "defaults" not in job, f"{name}, {job_name}: a default shell is not read here"
            conditions(name, f"{job_name} (the job)", job)
            for step in job.get("steps", ()):
                where = f"{job_name} / {step.get('name') or step['uses']}"
                conditions(name, where, step)
                if str((step.get("with") or {}).get("fail-build", True)).lower() != "true":
                    found.append((name, where, f"fail-build: {step['with']['fail-build']}", "a scan that never fails"))
                if "run" not in step:
                    continue
                run, chosen = step["run"].strip(), step.get("shell")
                # Without a shell named, Windows runs PowerShell, where only the last command's status counts.
                if chosen not in (None, "bash") or (
                        chosen is None and "\n" in run and not job["runs-on"].startswith("ubuntu-")):
                    found.append((name, where, f"shell: {chosen or 'none named, for Windows too'}",
                                  "not Bash with -e"))
                    continue
                shell(name, where, run, pipefail=chosen == "bash")
                options = chosen == "bash" or "pipefail" in _code(run)
                for script in re.finditer(r"(?<![\w./-])(?:\./)?((?:[\w.-]+/)*[\w-]+\.(?:sh|py))\b", run):
                    if (root / script[1]).is_file() and not script[1].startswith("tests/"):
                        before = run[:script.start()].split()
                        named.setdefault(script[1], []).append((before[-1] if before else "", options))
    for script, uses in sorted(named.items()):
        text = (root / script).read_text(encoding="utf-8")
        if script.endswith(".py"):
            for line in text.splitlines():
                if re.search(_NOTHING + r"|\bset \+e\b", line):
                    found.append((script, "", line.strip(), "a shell's words for passing a failure over"))
            continue
        # A script that is read into the step runs with the step's options; one that is started has only its own.
        sourced = all(how in (".", "source") for how, _ in uses)
        shell(script, "", text, pipefail=sourced and all(options for _, options in uses))
        if not sourced and not re.search(r"^set -\w*e", _code(text), re.M):
            found.append((script, "", script, "started without set -e"))
    # The image's build: each RUN is a shell of its own, joined with &&.
    runs = re.findall(r"^RUN +((?:.*\\\n)*.*)$", re.sub(r"(?m)^\s*#.*\n", "", (root / "Dockerfile").read_text("utf-8")),
                      re.M)
    for run in runs:
        shell("Dockerfile", "", run, pipefail=False)
    for script, text in json.loads((root / "package.json").read_text(encoding="utf-8"))["scripts"].items():
        shell("package.json", script, text, pipefail=False)
    return found


def _not_meant(root: Path) -> list[tuple[str, str, str, str]]:
    return [place for place in _passed_over(root) if not _entries(place)]


def _entries(place) -> list[tuple]:
    file, where, line, _ = place
    return [entry for entry in MEANT if entry[0] == file and entry[1] in where and entry[2] in line]


def test_every_place_that_passes_a_failure_over_is_meant_and_says_why():
    found = _passed_over(ROOT)
    assert _not_meant(ROOT) == [], "take it out, or say in MEANT why the failure may be passed over"
    for place in found:
        assert len(_entries(place)) == 1, (place, _entries(place))
    for entry in MEANT:
        places = [place for place in found if entry in _entries(place)]
        assert len(places) == 1, (entry, places)
        assert len(entry[3]) > 20


def test_the_way_is_followed_into_every_workflow_a_release_calls():
    assert set(_way(ROOT)) == {
        "release.yml", "tests.yml", "setup-matrix.yml", "preflight.yml", "fast-tests.yml", "proxy-matrix.yml",
        "browser-engines.yml", "image-scan-pr.yml", "pinned-images-scan.yml"}


_AUDIT = 'python .github/scripts/dependency_audit.py --record "$RUNNER_TEMP/dependency-audit.json"'
_AUDIT_STEP = f"        run: {_AUDIT}\n"
_VALIDATE = "    needs: audit\n"


@pytest.mark.parametrize("file, old, new", [
    (RELEASE, _AUDIT, _AUDIT + " || true"),
    (RELEASE, _AUDIT_STEP, f"        run: |\n          {_AUDIT} || :\n"),
    (RELEASE, _AUDIT, _AUDIT + " || echo failed"),
    (RELEASE, _AUDIT, _AUDIT + " | tee audit.log"),
    (RELEASE, _AUDIT_STEP, f"        run: |\n          set +e\n          {_AUDIT}\n          echo $?\n"),
    (RELEASE, _AUDIT_STEP, "        continue-on-error: true\n" + _AUDIT_STEP),
    (RELEASE, _AUDIT_STEP, "        shell: bash {0}\n" + _AUDIT_STEP),
    (RELEASE, _VALIDATE, _VALIDATE + "    if: ${{ always() }}\n"),
    (RELEASE, _VALIDATE, _VALIDATE + "    if: ${{ !cancelled() }}\n"),
    (RELEASE, _VALIDATE, _VALIDATE + "    if: ${{ needs.audit.result != 'skipped' && !failure() }}\n"),
    (RELEASE, _VALIDATE, _VALIDATE + "    continue-on-error: true\n"),
    (RELEASE, "          fail-build: true\n", "          fail-build: false\n"),
    ("preflight.yml", "            -r requirements.lock\n\n", "            -r requirements.lock || true\n\n"),
    ("image-scan-pr.yml", "          fail-build: true\n", "          fail-build: false\n"),
    ("fast-tests.yml", "        shell: bash\n        run: |\n", "        run: |\n"),
])
def test_a_failure_that_is_newly_passed_over_is_found(tmp_path, file, old, new):
    """The audit first: its status is what a release starts on. Then the same words elsewhere on the way."""
    root = _copy(tmp_path)
    path = root / ".github" / "workflows" / file
    text = path.read_text(encoding="utf-8")
    assert old in text, old
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    assert {place[0] for place in _not_meant(root)} == {file}


def test_a_script_that_a_step_starts_is_read_too(tmp_path):
    root = _copy(tmp_path)
    script = root / ".github" / "scripts" / "practice_release.sh"
    text = script.read_text(encoding="utf-8")
    script.write_text(text.replace("set -euo pipefail", "set -u", 1), encoding="utf-8")
    assert (".github/scripts/practice_release.sh", "started without set -e") in {(p[0], p[3]) for p in _not_meant(root)}
    script.write_text(text + "\ngit fetch || true\n", encoding="utf-8")
    assert [p[2] for p in _not_meant(root)] == ["git fetch || true"]


def _copy(tmp_path: Path) -> Path:
    for name in (".github/workflows", ".github/scripts", "packages"):
        shutil.copytree(ROOT / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("Dockerfile", "package.json", "dockvault.py", "setup-secure.sh"):
        shutil.copy(ROOT / name, tmp_path / name)
    assert _not_meant(tmp_path) == []
    return tmp_path
