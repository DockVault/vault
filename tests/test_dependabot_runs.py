"""What runs for Dependabot, and what for everybody else, and how the setup check reads GitHub's list of releases.

Dependabot opens several pull requests in the same minute, and each took the whole suite, so that a person's run waited
for the runners behind them. Its runs now take the light lane, in a group of their own. The conditions are worked out
here as GitHub would, for each kind of run: a mistake in one is a release published with its suite skipped, because a
skipped job counts as passed."""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest
import yaml

from _dependabot_runs import DEPENDABOTS, NOT_DEPENDABOTS

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPT = ROOT / ".github" / "scripts" / "with_api_token.py"
BOT = "dependabot[bot]"

# (event, who triggered it, ref): what `github` says in each kind of run.
BY_DEPENDABOT = ("pull_request", BOT, "refs/pull/7/merge")
RUNS = {
    "a person's pull request": ("pull_request", "ada", "refs/pull/8/merge"),
    "Dependabot's pull request, started again by a person": ("pull_request", "ada", "refs/pull/7/merge"),
    "a push to main": ("push", "ada", "refs/heads/main"),
    "a push to main of what Dependabot merged": ("push", BOT, "refs/heads/main"),
    "a candidate's manual run": ("workflow_dispatch", "ada", "refs/heads/candidate/1.2.3"),
    "a release's tag": ("push", "ada", "refs/tags/v1.2.3"),
    "a release's tag, whoever pushed it": ("push", BOT, "refs/tags/v1.2.3"),
    "the nightly run": ("schedule", BOT, "refs/heads/main"),
}


def _workflow(name):
    return yaml.safe_load((WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8"))


def _asked(expression, run, name="Tests"):
    """The value of a GitHub expression that uses only what the conditions here use."""
    event, actor, ref = run
    text = expression.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    for part, value in (("github.event_name", event), ("github.triggering_actor", actor), ("github.ref", ref),
                        ("github.workflow", name)):
        text = re.sub(re.escape(part) + r"\b", lambda _match, value=value: repr(value), text)
    text = text.replace("always()", "True").replace("startsWith(", "_starts(")
    text = re.sub(r"!(?!=)", " not ", text.replace("&&", " and ").replace("||", " or "))
    assert "github." not in text and "${{" not in text, f"an expression this reading does not know: {expression}"
    return eval(text.strip(), {"__builtins__": {}, "_starts": str.startswith})  # noqa: S307 -- the repository's own workflows


def _group(name, run):
    workflow = _workflow(name)
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: str(_asked(m.group(1), run, workflow["name"])),
                  workflow["concurrency"]["group"], flags=re.DOTALL)


def _jobs_run(name, run):
    """The jobs of a workflow that run: those whose condition holds and that wait for no job that was skipped."""
    jobs = _workflow(name)["jobs"]
    ran = {job for job, body in jobs.items() if "if" not in body or _asked(body["if"], run)}
    for job, body in jobs.items():
        needs = body.get("needs") or []
        if "always()" not in body.get("if", "") and set([needs] if isinstance(needs, str) else needs) - ran:
            ran.discard(job)
    return ran


def test_dependabots_own_run_takes_the_light_lane_only():
    assert _jobs_run("tests", BY_DEPENDABOT) == {"preflight"}
    for name in ("fast-tests", "setup-matrix", "proxy-matrix"):
        assert _jobs_run(name, BY_DEPENDABOT) == set(), name


@pytest.mark.parametrize("kind", RUNS)
def test_every_other_run_leaves_out_nothing_for_it(kind):
    """What ran before runs still, on a release's tag above all."""
    run = RUNS[kind]
    by_hand_or_released = run[0] == "workflow_dispatch" or run[2].startswith("refs/tags/")
    expected = {"browser-engines", "preflight", "integration", "scenarios", "firefox", "suite-report"}
    if run[0] != "pull_request":
        expected.add("image-scan")
        if not run[2].startswith("refs/tags/"):
            expected.add("pinned-images")
    if by_hand_or_released:
        expected |= {"fast", "proxy-matrix"}
    assert _jobs_run("tests", run) == expected
    for name in ("fast-tests", "setup-matrix", "proxy-matrix"):
        assert _jobs_run(name, run) == set(_workflow(name)["jobs"]), name


def test_no_other_workflow_asks_who_started_it():
    """The condition is one text, in these places and no other."""
    found = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        named = {job for job, body in workflow["jobs"].items() if "dependabot" in str(body)}
        if path.stem == "preflight":        # runs for everybody; one step of it is for Dependabot's runs
            assert named == {"preflight"} and "if" not in workflow["jobs"]["preflight"]
            continue
        for job in named:
            assert workflow["jobs"][job]["if"] in (NOT_DEPENDABOTS, "${{ always() && (%s) }}" % NOT_DEPENDABOTS)
        if named:
            found[path.stem] = named
        assert "pull_request_target" not in workflow[True], path.name
    assert found == {"tests": {"browser-engines", "integration", "scenarios", "firefox", "suite-report"},
                     "fast-tests": {"fast"}, "proxy-matrix": {"proxy-matrix"},
                     "setup-matrix": {"preflight", "scenarios"}}


def test_its_run_says_in_its_summary_that_it_was_not_a_full_one():
    """A skipped job is shown as passed, so without a word the green result reads as the whole suite's."""
    steps = _workflow("preflight")["jobs"]["preflight"]["steps"]
    (told,) = [step for step in steps if "dependabot" in str(step)]
    assert steps[0] is told and told["if"] == DEPENDABOTS, "first, so that a later step's failure does not leave it out"
    assert _asked(told["if"], BY_DEPENDABOT) is True
    assert not any(_asked(told["if"], run) for run in RUNS.values())
    assert '>> "$GITHUB_STEP_SUMMARY" <<\'TEXT\'\n' in told["run"]
    text = told["run"].split("<<'TEXT'\n", 1)[1]
    assert text.rstrip().endswith("\nTEXT"), "the text's end stands at the line's start, or the shell never finds it"
    assert "not a full run" in text and "only the preflight ran" in text and "Re-run all jobs" in text


def test_its_runs_share_a_group_and_nobody_elses_run_is_in_it():
    other = ("pull_request", BOT, "refs/pull/9/merge")
    assert _group("tests", BY_DEPENDABOT) == _group("tests", other) == "tests-Tests-dependabot"
    assert _workflow("tests")["concurrency"]["cancel-in-progress"] is True
    groups = {_group("tests", run) for run in RUNS.values()}
    assert groups == {f"tests-Tests-{run[2]}" for run in RUNS.values()}, "every other run has its ref's group, as before"


# --- the setup check's read of the list of releases -------------------------------------------------------------------

def test_both_setups_from_a_release_read_the_list_with_the_jobs_token():
    steps = {step.get("name", ""): step for step in _workflow("setup-matrix")["jobs"]["scenarios"]["steps"]}
    asked = [step for step in steps.values() if "--image-source release" in step.get("run", "")]
    assert len(asked) == 2
    for step in asked:
        assert step["env"] == {"GH_API_TOKEN": "${{ secrets.GITHUB_TOKEN }}"}
        joined = step["run"].replace("\\\n", " ")
        (setup,) = [line for line in joined.splitlines() if "--image-source release" in line]
        assert setup.split()[:3] == ["python3", ".github/scripts/with_api_token.py", "dockvault.py"]
    assert _workflow("setup-matrix")["permissions"] == {"contents": "read"}
    assert _workflow("setup-matrix")["jobs"]["preflight"]["permissions"] == {"contents": "read"}
    assert "permissions" not in _workflow("setup-matrix")["jobs"]["scenarios"]


# A program that asks as dockvault.py does; every https answer is made here, the first one sending it elsewhere.
PROGRAM = r"""
import email.message, io, json, os, sys, urllib.request, urllib.response
import neighbour
asked = []
def answer(self, request):
    asked.append([request.host, request.get_header("Authorization")])
    headers = email.message.Message()
    moved = request.full_url.endswith("/moved")
    if moved:
        headers["Location"] = "https://elsewhere.example/list"
    done = urllib.response.addinfourl(io.BytesIO(b"[]"), headers, request.full_url, 302 if moved else 200)
    done.msg = "Found" if moved else "OK"
    return done
urllib.request.HTTPSHandler.https_open = answer
for url in ("https://api.github.com/list", "https://raw.githubusercontent.com/file", "https://api.github.com/moved"):
    urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "a-tool"}), timeout=10).read()
print(json.dumps({"asked": asked, "argv": sys.argv[1:], "file": __file__, "name": __name__,
                  "left": [k for k, v in os.environ.items() if v == "the-token"]}))
"""


@pytest.mark.parametrize("token", ["the-token", ""])
def test_the_token_goes_to_the_api_and_nowhere_else(tmp_path, token):
    program = tmp_path / "program.py"
    program.write_text(PROGRAM, encoding="utf-8")
    (tmp_path / "neighbour.py").write_text("", encoding="utf-8")
    done = subprocess.run([sys.executable, str(SCRIPT), "program.py", "setup", "--one"], cwd=tmp_path, timeout=60,
                          capture_output=True, text=True, env={**os.environ, "GH_API_TOKEN": token})
    assert done.returncode == 0, done.stderr[-2000:]
    said = json.loads(done.stdout)
    signed = f"Bearer {token}" if token else None
    assert said["asked"] == [["api.github.com", signed], ["raw.githubusercontent.com", None],
                             ["api.github.com", signed], ["elsewhere.example", None]]
    assert said["left"] == [], "the program and what it starts do not have the token"
    assert (said["argv"], said["name"]) == (["setup", "--one"], "__main__")
    assert Path(said["file"]) == program


def test_the_setup_tools_own_read_is_signed(monkeypatch):
    """dockvault.py asks through urllib.request.urlopen, which uses the opener the script installs."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("with_api_token_under_test", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    import dockvault
    seen = []

    class Answers(urllib.request.HTTPSHandler):
        def https_open(self, request):
            seen.append((request.full_url, request.get_header("Authorization")))
            answer = urllib.request.addinfourl(io.BytesIO(b'[{"tag_name": "v1.2.3"}]'), {}, request.full_url, 200)
            answer.msg = "OK"
            return answer
    monkeypatch.setattr(urllib.request, "_opener",
                        urllib.request.build_opener(Answers(), script.SignForTheApi("the-token")))
    assert dockvault.fetch_release_tags() == ["v1.2.3"]
    assert seen == [(dockvault.RELEASES_URL, "Bearer the-token")]
