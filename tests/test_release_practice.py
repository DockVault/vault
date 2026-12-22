"""The practice run of the release workflow (release.yml started by hand).

It goes through a release's own steps on a commit that is not tagged yet: the gate, the build and the scans are the
release's own jobs, and the job `practice` then signs with a key it makes and throws away, and copies the image to a
registry that ends with the job. It reads no secret, may write nowhere, and no job that signs or publishes for real
starts. Its steps are the release's own word for word, which is what makes the practice worth anything.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from test_release_workflow_contract import _GATE, _History, _WORKFLOW, _bash, _git, _matrix

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
RELEASE = yaml.safe_load(_WORKFLOW)
JOBS = RELEASE["jobs"]
PRACTICE = JOBS["practice"]
STAND_IN = ROOT / ".github" / "scripts" / "practice_release.sh"
BY_HAND = "${{ github.event_name == 'workflow_dispatch' }}"


def _step(job, name):
    (step,) = [s for s in JOBS[job]["steps"] if s.get("name") == name]
    return step


# --- which jobs run ---------------------------------------------------------------------------------------------


def _runs(event, outcomes=None, npm_packages=""):
    """The jobs that run for an event, each job's `if` worked out as GitHub does it. `outcomes` gives the jobs that
    end otherwise than well. success() is false when any job before this one, however far back, did not end well,
    a skipped one included; an `if` that names no status function has success() added to it. `npm_packages` is the
    repository variable of that name, nothing when it is not set."""
    results, ran = {}, []

    def before(name):
        needs = JOBS[name].get("needs", [])
        direct = [needs] if isinstance(needs, str) else needs
        return {n for d in direct for n in {d} | before(d)}

    for name, job in JOBS.items():
        said = re.sub(r"^\$\{\{(.*)\}\}$", r"\1", str(job.get("if", "success()")).strip()).strip()
        if not re.search(r"\b(success|always|cancelled|failure)\(\)", said):
            said = f"success() && ({said})"
        ends = {n: results[n] for n in before(name)}
        python = re.sub(r"needs\.([\w-]+)\.result", lambda m: repr(ends[m[1]]), said)
        python = (python.replace("github.event_name", repr(event)).replace("vars.NPM_PACKAGES", repr(npm_packages))
                  .replace("&&", " and ").replace("||", " or ")
                  .replace("!cancelled()", repr("cancelled" not in ends.values()))
                  .replace("success()", repr(all(e == "success" for e in ends.values()))))
        assert "!" not in python.replace("!=", ""), said
        if eval(python, {"__builtins__": {}}):  # noqa: S307 - this repository's own workflow
            ran.append(name)
            results[name] = (outcomes or {}).get(name, "success")
        else:
            results[name] = "skipped"
    return ran


def test_a_tag_runs_the_release_and_a_run_by_hand_only_the_practice():
    assert _runs("push") == ["audit", "validate", "tests", "setup", "build", "sign-web-files", "publish"]
    assert _runs("workflow_dispatch") == ["audit", "validate", "build", "practice"]


@pytest.mark.parametrize("variable, by_tag, by_hand", [
    ("", [], []), ("off", [], []), ("true", [], []), ("build", ["packages"], ["packages"]),
    ("publish", ["packages", "publish-packages"], ["packages"])])
def test_the_npm_packages_run_as_their_variable_says_and_beside_the_release(variable, by_tag, by_hand):
    ours = {"packages", "publish-packages"}
    for event, expected in (("push", by_tag), ("workflow_dispatch", by_hand)):
        ran = _runs(event, npm_packages=variable)
        assert [name for name in ran if name in ours] == expected
        assert [name for name in ran if name not in ours] == _runs(event)
    # A package that does not build stops nothing but itself, and one goes out only with a finished release.
    failed = _runs("push", {"packages": "failure"}, variable)
    assert "publish" in failed and "publish-packages" not in failed
    assert "publish-packages" not in _runs("push", {"publish": "failure"}, variable)


@pytest.mark.parametrize("failing", ["audit", "validate", "tests", "setup", "build", "sign-web-files"])
@pytest.mark.parametrize("how", ["failure", "cancelled", "skipped"])
def test_a_release_still_stops_at_the_first_job_that_does_not_pass(failing, how):
    """A practice run goes on without the two test jobs. A release never does."""
    ran = _runs("push", {failing: how})
    assert "publish" not in ran
    if failing in ("audit", "validate", "tests", "setup"):
        assert "build" not in ran and "sign-web-files" not in ran


@pytest.mark.parametrize("failing, stops", [
    ("audit", {"validate", "build", "practice"}), ("validate", {"build", "practice"}), ("build", {"practice"})])
@pytest.mark.parametrize("how", ["failure", "cancelled"])
def test_a_practice_run_stops_there_too(failing, stops, how):
    assert not stops & set(_runs("workflow_dispatch", {failing: how}))


def test_a_practice_run_does_not_hold_up_a_release():
    group = RELEASE["concurrency"]["group"]
    assert group == ("release-publication-${{ github.repository }}"
                     "${{ github.event_name == 'workflow_dispatch' && '-practice' || '' }}")


# --- what the job may do ----------------------------------------------------------------------------------------


def test_the_practice_job_holds_no_secret_and_may_write_nowhere():
    """Nothing a practice run does may reach the registry, the releases or the signing environment."""
    assert PRACTICE["permissions"] == {"contents": "read"}
    assert "environment" not in PRACTICE
    text = _WORKFLOW.split("\n  practice:\n", 1)[1]
    assert not re.search(r"secrets\.|github\.token|docker/login-action|actions/attest|action-gh-release|\bgh ", text)
    assert PRACTICE["env"]["IMAGE"] == "localhost:5000/dockvault/vault"
    assert "ghcr.io" not in text and "needs.validate.outputs.image" not in text
    assert PRACTICE["services"]["practice-registry"]["image"] == (
        JOBS["build"]["services"]["staging-registry"]["image"])
    uses = [s["uses"].split("@") for s in PRACTICE["steps"] if "uses" in s]
    assert {name for name, _ in uses} == {"actions/checkout", "actions/download-artifact"}
    assert all(re.fullmatch("[0-9a-f]{40}", sha) for _, sha in uses)
    assert list(JOBS)[-1] == "practice"


@pytest.mark.parametrize("job, name", [
    ("sign-web-files", "Fetch the list of web files"),
    ("sign-web-files", "Write the status file"),
    ("sign-web-files", "Refuse a list that is not this release's"),
    ("publish", "Fetch the scanned image"),
    ("publish", "Fetch the SBOMs"),
    ("publish", "Take the release's files by name"),
    ("publish", "Refuse an image the signed list does not name"),
    ("publish", "Refresh release refs immediately before authentication"),
    ("publish", "Revalidate immediately before authentication"),
    ("publish", "Write the release text"),
])
def test_the_practice_takes_the_releases_own_steps(job, name):
    assert _step("practice", name) == _step(job, name)


@pytest.mark.parametrize("real, practised", [
    ("Copy the scanned index to GHCR and resolve its digest", "Copy the scanned index to the practice registry"),
    ("Verify every published platform is anonymously pullable", "Verify every copied platform is pullable"),
])
def test_the_copy_is_the_releases_own_into_another_registry(real, practised):
    published, copied = _step("publish", real), _step("practice", practised)
    assert copied["run"] == published["run"]
    assert copied.get("id") == published.get("id")
    expected = {k: v for k, v in published["env"].items() if k != "IMAGE"}     # the job's own IMAGE: localhost
    assert copied["env"] == expected
    assert PRACTICE["env"]["PLATFORMS"] == JOBS["publish"]["env"]["PLATFORMS"]


def test_the_practice_goes_in_the_releases_order():
    names = [s.get("name") for s in PRACTICE["steps"]]
    order = [names.index(n) for n in (
        "Fetch the list of web files", "Write the status file", "Refuse a list that is not this release's",
        "Sign with a key made here and thrown away", "Check the signatures with that key's public half",
        "Take the release's files by name", "Refuse an image the signed list does not name",
        "Refresh release refs immediately before authentication", "Stand in for the release tag",
        "Revalidate immediately before authentication", "Write the release text", "Show the release text",
        "Copy the scanned index to the practice registry",
        "Verify every copied platform is pullable")]
    assert order == sorted(order)


def test_the_practice_shows_the_text_the_release_page_would_have():
    written = re.search(r'--out "([^"]+)"', _step("practice", "Write the release text")["run"]).group(1)
    assert _step("practice", "Show the release text")["run"] == f'cat "{written}" >> "$GITHUB_STEP_SUMMARY"'


# --- the stand-in for the tag -----------------------------------------------------------------------------------


def test_the_tag_is_stood_in_for_only_in_a_run_by_hand_and_just_before_each_gate():
    for job, gate in (("validate", "Validate tag, version, commit, and ancestry"),
                      ("build", "Validate publication inputs before build"),
                      ("practice", "Revalidate immediately before authentication")):
        steps = JOBS[job]["steps"]
        at = [s.get("name") for s in steps].index("Stand in for the release tag")
        assert steps[at + 1]["name"] == gate, job
        assert "git fetch" in steps[at - 1]["run"], job       # a later fetch would take the stand-ins away
        assert steps[at]["run"] == 'bash .github/scripts/practice_release.sh "$GITHUB_OUTPUT"'
        assert steps[at].get("if") == (None if job == "practice" else BY_HAND), job
    assert _step("validate", "Validate tag, version, commit, and ancestry")["env"]["RELEASE_REF"] == (
        "${{ steps.stand_in.outputs.ref || github.ref }}")
    for job in ("publish", "sign-web-files"):
        assert "practice_release" not in json.dumps(JOBS[job])


def _candidate(tmp_path):
    """A repository as a checkout of a candidate sees it: main's last release, and one commit on top, not tagged."""
    repo = _History(tmp_path / "repo")
    released = repo.commit("0.38.2")
    _git(repo.path, "update-ref", "refs/remotes/origin/main", released)
    candidate = repo.commit("0.39.0", tag=False)
    return repo, released, candidate


def _stand_in(repo, tmp_path, event="workflow_dispatch"):
    bash = _bash()
    if bash is None:
        if os.environ.get("CI"):
            pytest.fail("no bash to run the stand-in with; this check would silently not run")
        pytest.skip("no bash on this machine")
    output = tmp_path / "output"
    output.write_text("", encoding="utf-8")
    run = subprocess.run([bash, STAND_IN.as_posix(), output.as_posix()], cwd=repo.path, capture_output=True, text=True,
                         timeout=60, env={**os.environ, "GITHUB_EVENT_NAME": event})
    return run, output.read_text(encoding="utf-8")


def _gate(repo, sha):
    return _GATE.validate_release(repo.path, ref="refs/tags/v0.39.0", event_sha=sha,
                                  main_ref="refs/remotes/origin/main", repository_owner="DockVault")


def test_the_real_gate_passes_a_candidate_as_the_release_it_will_be(tmp_path):
    repo, _, candidate = _candidate(tmp_path)
    with pytest.raises(_GATE.ReleaseGateError):
        _gate(repo, candidate)
    run, output = _stand_in(repo, tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert output == "ref=refs/tags/v0.39.0\n"
    found = _gate(repo, candidate)
    assert (found.tag, found.sha, found.floating_tags) == ("v0.39.0", candidate, ("latest", "v0.39"))
    assert _git(repo.path, "cat-file", "-t", "v0.39.0") == "tag"


def test_the_real_gate_still_refuses_what_a_release_would_fail_on(tmp_path):
    """The practice is worth its time only if the gate is not made easier: here the matrix misses a release."""
    repo = _History(tmp_path / "repo")
    released = repo.commit("0.38.2")
    _git(repo.path, "update-ref", "refs/remotes/origin/main", released)
    candidate = repo.commit("0.39.0", tag=False, matrix=_matrix({"0.39.0": "2026-01-02"}))
    assert _stand_in(repo, tmp_path)[0].returncode == 0
    with pytest.raises(_GATE.ReleaseGateError, match="0.38.2"):
        _gate(repo, candidate)


def test_a_version_already_released_is_not_practised(tmp_path):
    repo, _, _ = _candidate(tmp_path)
    repo.tag("0.39.0")
    run, output = _stand_in(repo, tmp_path)
    assert run.returncode != 0 and "v0.39.0 is already tagged" in run.stdout and output == ""


def test_a_candidate_that_main_has_moved_past_is_not_practised(tmp_path):
    """main is fast-forwarded to the candidate at a release, which needs main to be behind it."""
    repo, released, _ = _candidate(tmp_path)
    _git(repo.path, "checkout", "-q", "--detach", released)
    _git(repo.path, "commit", "-q", "--allow-empty", "-m", "main moved on")
    _git(repo.path, "update-ref", "refs/remotes/origin/main", "HEAD")
    _git(repo.path, "checkout", "-q", "main")
    run, output = _stand_in(repo, tmp_path)
    assert run.returncode != 0 and "origin/main" in run.stdout and output == ""
    assert _git(repo.path, "tag", "--list", "v0.39.0") == ""


def test_the_stand_in_does_nothing_in_a_release(tmp_path):
    repo, released, _ = _candidate(tmp_path)
    run, output = _stand_in(repo, tmp_path, event="push")
    assert run.returncode != 0 and output == ""
    assert _git(repo.path, "tag", "--list", "v0.39.0") == ""
    assert _git(repo.path, "rev-parse", "refs/remotes/origin/main") == released


# --- the signature ----------------------------------------------------------------------------------------------


def test_the_practice_signs_with_the_releases_own_commands():
    run = _step("practice", "Sign with a key made here and thrown away")["run"].splitlines()
    real = _step("sign-web-files", "Sign the list of web files")["run"].splitlines()
    assert run[0] == real[0] and run[-2:] == real[-2:]
    assert not re.search(r"GITHUB_(ENV|OUTPUT)|upload|set -x", "\n".join(run))


def _practise_signing(tmp_path, between=""):
    """The two steps run one after the other in a copy of what they need, `between` run between them."""
    bash = _bash()
    if bash is None or shutil.which("openssl") is None:
        if os.environ.get("CI"):
            pytest.fail("no bash or openssl to sign with; this check would silently not run")
        pytest.skip("no bash or openssl on this machine")
    work = tmp_path / "work"
    (work / ".github" / "scripts").mkdir(parents=True)
    (work / "security").mkdir()
    shutil.copy(ROOT / ".github" / "scripts" / "sign_web_manifest.py", work / ".github" / "scripts")
    shutil.copy(ROOT / "security" / "web-files-keys.json", work / "security")
    (work / "list.json").write_bytes(b'{"format": "dockvault-verify/1"}\n')
    (work / "status.json").write_bytes(b'{"format": "dockvault-verify-status/1"}\n')
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "python3").write_text(f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
                                   encoding="utf-8", newline="\n")
    (stubs / "python3").chmod(0o755)
    sign = _step("practice", "Sign with a key made here and thrown away")
    check = _step("practice", "Check the signatures with that key's public half")
    assert set(sign["env"]) == set(check["env"]) == {"LIST", "STATUS"}
    script = f"( {sign['run']}\n) && {{ {between or ':'}\n}} && ( {check['run']}\n)\n"
    (tmp_path / "steps.sh").write_text(script, encoding="utf-8", newline="\n")
    env = {k: v for k, v in os.environ.items() if k != "WEB_FILES_SIGNING_KEY"}
    env.update(LIST="list.json", STATUS="status.json", STUB_BIN=str(stubs), RUNNER_TEMP=tmp_path.as_posix())
    run = subprocess.run([bash, "-c", 'PATH="$( (cygpath -u "$STUB_BIN") 2>/dev/null || printf %s "$STUB_BIN")'
                                      ':$PATH"; . "$1"', "steps", (tmp_path / "steps.sh").as_posix()],
                         cwd=work, env=env, capture_output=True, text=True, timeout=60)
    return run, work


def test_the_throwaway_key_signs_both_files_and_is_shown_nowhere(tmp_path):
    run, work = _practise_signing(tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    (key,) = json.loads((work / "security" / "web-files-keys.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(base64.b64decode(key["spki"])).hexdigest() == key["keyid"]
    real = {k["keyid"] for k in json.loads((ROOT / "security" / "web-files-keys.json").read_text(encoding="utf-8"))}
    assert key["keyid"] not in real
    for name in ("list.json.sig", "status.json.sig"):
        assert json.loads((work / name).read_text())["keyid"] == key["keyid"]
    left = [p for p in tmp_path.rglob("*") if p.is_file() and p.name != "steps.sh" and b"PRIVATE KEY" in p.read_bytes()]
    assert not left and "PRIVATE KEY" not in run.stdout + run.stderr


@pytest.mark.parametrize("between", [
    "printf ' ' >> list.json", "printf ' ' >> status.json", "cp status.json.sig list.json.sig",
    "rm status.json.sig"])
def test_a_file_changed_after_it_was_signed_fails_the_practice(tmp_path, between):
    run, _ = _practise_signing(tmp_path, between)
    assert run.returncode != 0


def test_the_guide_says_how_to_practise_a_release():
    guide = " ".join((ROOT / "docs" / "guides" / "maintenance-releases.md").read_text(encoding="utf-8").split())
    assert "gh workflow run release.yml --ref" in guide
    assert "It does not run the test suites" in guide
