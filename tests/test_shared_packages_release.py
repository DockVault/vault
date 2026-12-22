"""How the release workflow builds and stages the npm packages (docs/design/shared-packages.md, "Publishing"): switched
off until a repository variable says otherwise, beside the vault's own release, and with no npm token."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def release():
    import yaml
    return yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))["jobs"]


def test_the_packages_are_off_until_the_repository_says_otherwise(release):
    """A variable that is not set reads as nothing, so neither job runs; `build` never reaches npm."""
    assert release["packages"]["if"] == "${{ vars.NPM_PACKAGES == 'build' || vars.NPM_PACKAGES == 'publish' }}"
    assert release["publish-packages"]["if"] == (
        "${{ github.event_name == 'push' && success() && vars.NPM_PACKAGES == 'publish' }}")


def test_the_vaults_own_release_never_waits_for_a_package(release):
    ours = {"packages", "publish-packages"}
    assert [name for name, job in release.items() if name not in ours and ours & set(job.get("needs", []))] == []
    assert set(release["publish-packages"]["needs"]) == {"validate", "publish", "packages"}


def test_only_the_job_that_stages_may_speak_for_the_repository_at_npm(release):
    build, stage = release["packages"], release["publish-packages"]
    assert build["permissions"] == {"contents": "read"}
    assert stage["permissions"] == {"contents": "read", "id-token": "write"}
    assert build["runs-on"] == stage["runs-on"] == "ubuntu-latest", "npm trusts GitHub's own runners only"
    text = json.dumps([build, stage])
    assert "secrets." not in text and "NODE_AUTH_TOKEN" not in text and "NPM_TOKEN" not in text
    runs = "\n".join(step.get("run", "") for step in stage["steps"])
    assert "npm stage publish " in runs and "npm publish" not in runs
    # It holds the identity, so it runs nothing of the repository's: no checkout, no install, no build.
    assert not re.search(r"npm (ci|install|run)|python|node ", runs)
    assert [step["uses"].split("@")[0] for step in stage["steps"] if "uses" in step] == [
        "actions/setup-node", "actions/download-artifact"]


def test_what_is_packed_was_type_checked_and_held_to_the_vectors(release):
    steps = release["packages"]["steps"]
    runs = [step.get("run", "") for step in steps]
    at = {what: next((i for i, run in enumerate(runs) if what in run), None) for what in (
        "npm run build", "npm run typecheck", "python packages/run_vectors.py packages/crypto/dist/index.js",
        "tests/test_shared_packages.py tests/test_ui_shared_packages.py", "npm pack ./packages/crypto/dist")}
    assert None not in at.values(), at
    assert max(at.values()) == at["npm pack ./packages/crypto/dist"]
    keep = steps[-1]["with"]
    # A run that is run again puts its packages in the place of the first ones.
    assert keep["name"] == "npm-packages" and keep["overwrite"] is True


def test_the_npm_tag_follows_what_the_release_says_of_itself(release):
    """A name mistyped on the way reads as nothing, and the step then refuses; it must never read as `true`."""
    assert release["publish"]["outputs"] == {"make_latest": "${{ steps.auth_gate.outputs.make_latest }}"}
    gate = next(step for step in release["publish"]["steps"] if step.get("id") == "auth_gate")
    code = gate["run"] + "".join((ROOT / file).read_text(encoding="utf-8")
                                 for file in re.findall(r"\.github/scripts/[\w.]+\.py", gate["run"]))
    assert "make_latest" in code
    step = next(step for step in release["publish-packages"]["steps"] if step["name"] == "Stage the package")
    assert step["env"]["IS_LATEST"] == "${{ needs.publish.outputs.make_latest }}"
    assert step["env"]["VERSION"] == "${{ needs.validate.outputs.version }}"


@pytest.mark.parametrize("latest, tag", [("true", "latest"), ("false", "release-0.40"), ("", None)])
def test_an_older_line_does_not_take_the_latest_tag(release, tmp_path, latest, tag):
    bash = shutil.which("bash")
    if not bash or os.name == "nt":
        pytest.skip("needs a POSIX shell")
    step = next(step for step in release["publish-packages"]["steps"] if step["name"] == "Stage the package")
    npm = tmp_path / "npm"
    npm.write_text('#!/bin/sh\necho "$@" > "$RUNNER_TEMP/asked"\n', encoding="utf-8", newline="\n")
    npm.chmod(0o755)
    done = subprocess.run([bash, "-c", step["run"]], capture_output=True, text=True, env={
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path), "PACKAGE": "crypto",
        "VERSION": "0.40.2", "IS_LATEST": latest, "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")})
    if tag is None:
        assert done.returncode != 0 and not (tmp_path / "asked").exists()
    else:
        assert (tmp_path / "asked").read_text(encoding="utf-8").split() == [
            "stage", "publish", f"{tmp_path}/npm/dockvault-crypto-0.40.2.tgz", "--ignore-scripts", "--tag", tag]


def test_the_actions_are_pinned_as_the_rest_of_the_workflow_pins_them(release):
    """One commit for each action in the whole workflow, so a mistyped pin shows here and not at a release."""
    pins = {}
    for job in release.values():
        for step in job.get("steps", []):
            if "uses" in step:
                action, commit = step["uses"].split("@")
                assert re.fullmatch(r"[0-9a-f]{40}", commit), step["uses"]
                pins.setdefault(action, set()).add(commit)
    assert {action: commits for action, commits in pins.items() if len(commits) > 1} == {}
