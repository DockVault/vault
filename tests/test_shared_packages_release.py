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
