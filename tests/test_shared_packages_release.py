"""How the release workflow builds and stages the npm packages (docs/design/shared-packages.md, "Publishing"): switched
off until a repository variable says otherwise, beside the vault's own release, and with no npm token. The steps run
here as the workflow has them, with a stand-in for each program that would install, test or send something."""
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

import pytest

from test_release_workflow_contract import _bash

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
VERSION = "0.40.2"
FILES = {name: f"dockvault-{name}-{VERSION}.tgz" for name in ("crypto", "api")}
# Runs a step's script with the folder of stand-ins first on PATH, after a look that each of them is what is found.
WITH_STAND_INS = """
posix() { cygpath -u "$1" 2>/dev/null || printf %s "$1"; }
stubs="$(posix "$STUBS")"; RUNNER_TEMP="$(posix "$RUNNER_TEMP")"; PATH="$stubs:$PATH"
for one in $(find "$stubs" -type f); do
  [ "$(command -v "${one##*/}")" = "$one" ] || { echo "not the stand-in: ${one##*/}" >&2; exit 99; }
done
set -e
. "$1"
"""


@pytest.fixture(scope="module")
def release():
    import yaml
    return yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))["jobs"]


def _step(job, name):
    (step,) = [step for step in job["steps"] if step.get("name") == name]
    return step


def _run(step, folder, stand_ins, **env):
    bash = _bash()
    if bash is None:
        if os.environ.get("CI"):
            pytest.fail("no bash to run the step with; this check would silently not run")
        pytest.skip("no bash on this machine")
    stubs = folder / "stubs"
    stubs.mkdir()
    for name, text in stand_ins.items():
        (stubs / name).write_text(f"#!/bin/sh\n{text}\n", encoding="utf-8", newline="\n")
        (stubs / name).chmod(0o755)
    (folder / "step.sh").write_text(step["run"], encoding="utf-8", newline="\n")
    env = {**os.environ, "STUBS": stubs.as_posix(), "RUNNER_TEMP": folder.as_posix(), "VERSION": VERSION,
           "GITHUB_OUTPUT": (folder / "output").as_posix(), "GITHUB_STEP_SUMMARY": (folder / "summary").as_posix(),
           **env}
    done = subprocess.run([bash, "-c", WITH_STAND_INS, "step", (folder / "step.sh").as_posix()], cwd=folder,
                          env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode != 99, done.stderr
    return done


def _sha256(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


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


def test_only_a_release_the_owner_let_through_may_stage(release):
    """npm asks which workflow file and which environment a job runs in, and never which branch. The environment's own
    rules, at GitHub, are what keeps a branch out."""
    assert release["publish-packages"]["environment"] == "npm-packages"
    assert [name for name, job in release.items() if job.get("environment") == "npm-packages"] == ["publish-packages"]


def test_the_document_has_the_environment_made_before_npm_trusts_it():
    """GitHub makes an environment that a workflow names and nobody made, with no rules at all."""
    text = (ROOT / "docs" / "design" / "shared-packages.md").read_text(encoding="utf-8")
    steps = re.findall(r"^\d+\. .*(?:\n   .*)*", text[text.index("### Switching it on"):], re.M)
    at = {what: next((i for i, step in enumerate(steps) if what in " ".join(step.split())), None) for what in (
        "create the environment `npm-packages`", "Set the repository variable `NPM_PACKAGES` to `build`",
        "add a trusted publisher")}
    assert at == {"create the environment `npm-packages`": 0,
                  "Set the repository variable `NPM_PACKAGES` to `build`": 1, "add a trusted publisher": 3}
    made, trusted = " ".join(steps[0].split()), " ".join(steps[3].split())
    assert "`v*`" in made and "required reviewer" in made
    assert "environment `npm-packages`" in trusted


def test_nothing_without_a_hash_is_installed_before_the_packages_are_kept(release):
    """What is published is built with what the lock files name by hash. The test tools have none, so by the time they
    are installed the packages are packed, their hashes taken and the files out of reach."""
    steps = release["packages"]["steps"]
    keep = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/upload-artifact@"))
    before = [line.strip() for step in steps[:keep] for line in step.get("run", "").splitlines()]
    fetches = re.compile(r"(?:^|\s)(?:pip|npm|npx|playwright|curl|wget|apt|apt-get)\s")
    installs = [line for line in before if fetches.search(line)]
    assert installs == [
        "python -m pip install --require-hashes -r requirements.lock",
        "npm ci --ignore-scripts --no-audit --no-fund",
        "npm run build",
        "npm run typecheck",
        'npm pack ./packages/crypto/dist ./packages/api/dist --ignore-scripts --pack-destination "$RUNNER_TEMP/npm"',
    ]
    assert not any("pytest" in line or "run_vectors" in line for line in before)
    kept = steps[keep]["with"]
    # A run that is run again puts its packages in the place of the first ones.
    assert kept["name"] == "npm-packages" and kept["overwrite"] is True
    assert kept["path"] == "${{ runner.temp }}/npm/*.tgz" and kept["if-no-files-found"] == "error"
    after = [step["name"] for step in steps[keep + 1:]]
    assert after == ["Install the test tools", "Test the packed files in Node and in Chromium"]


def test_the_build_can_read_who_wrote_the_files(release):
    """The check of the authors (packages/authors.mjs) reads the history, which a checkout leaves out by default."""
    (checkout,) = [step for step in release["packages"]["steps"]
                   if step.get("uses", "").startswith("actions/checkout@")]
    assert checkout["with"]["fetch-depth"] == 0
    scripts = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["scripts"]
    assert scripts["build"] == "node packages/authors.mjs && npm run build --workspaces"


def test_the_hashes_leave_the_job_that_packs(release, tmp_path):
    job = release["packages"]
    step = _step(job, "Pack both and take their hashes")
    assert step["id"] == "pack"
    assert job["outputs"] == {f"{name}_sha256": f"${{{{ steps.pack.outputs.{name}_sha256 }}}}" for name in FILES}
    npm = "\n".join(f'printf %s "{name}" > "$RUNNER_TEMP/npm/{file}"' for name, file in FILES.items())
    done = _run(step, tmp_path, {"npm": npm})
    assert done.returncode == 0, done.stderr
    sums = {name: _sha256(tmp_path / "npm" / file) for name, file in FILES.items()}
    assert (tmp_path / "output").read_text(encoding="utf-8").split() == [
        f"{name}_sha256={sums[name]}" for name in FILES]
    summary = (tmp_path / "summary").read_text(encoding="utf-8")
    assert all(f"{sums[name]}  {file}" in summary for name, file in FILES.items())


def test_a_package_that_was_not_packed_stops_the_job(release, tmp_path):
    step = _step(release["packages"], "Pack both and take their hashes")
    done = _run(step, tmp_path, {"npm": f'printf x > "$RUNNER_TEMP/npm/{FILES["crypto"]}"'})
    assert done.returncode != 0


@pytest.mark.parametrize("changed", [None, "crypto", "api"])
def test_the_tests_run_on_the_files_that_were_packed(release, tmp_path, changed):
    """On what was packed, unpacked, and not at all on a file changed since."""
    step = _step(release["packages"], "Test the packed files in Node and in Chromium")
    (tmp_path / "npm").mkdir()
    for name, file in FILES.items():
        with tarfile.open(tmp_path / "npm" / file, "w:gz") as made:
            entry = tarfile.TarInfo("package/index.js")
            entry.size = len(name)
            made.addfile(entry, io.BytesIO(name.encode("ascii")))
    assert step["env"]["DOCKVAULT_PACKED"] == "${{ runner.temp }}/packed"
    env = {f"{name.upper()}_SHA256": _sha256(tmp_path / "npm" / file) for name, file in FILES.items()}
    for name in FILES:
        assert step["env"][f"{name.upper()}_SHA256"] == f"${{{{ steps.pack.outputs.{name}_sha256 }}}}"
    if changed:
        with open(tmp_path / "npm" / FILES[changed], "ab") as file:
            file.write(b"x")
    done = _run(step, tmp_path, {"python": 'echo "$@" >> "$RUNNER_TEMP/asked"'},
                DOCKVAULT_PACKED=(tmp_path / "packed").as_posix(), **env)
    if changed:
        assert done.returncode != 0 and not (tmp_path / "asked").exists() and not (tmp_path / "packed").exists()
        return
    assert done.returncode == 0, done.stderr
    asked = (tmp_path / "asked").read_text(encoding="utf-8").splitlines()
    assert asked[0] == f"packages/run_vectors.py {(tmp_path / 'packed').as_posix()}/crypto/index.js"
    assert asked[1].startswith("-m pytest tests/test_shared_packages.py tests/test_ui_shared_packages.py ")
    assert asked[2].startswith("- ") and len(asked) == 3, "the look at what was skipped"
    assert {name: (tmp_path / "packed" / name / "index.js").read_text() for name in FILES} == {
        "crypto": "crypto", "api": "api"}


@pytest.mark.parametrize("given, taken", [("right", True), ("other", False), ("", False), ("short", False)])
def test_a_package_that_is_not_the_tested_one_is_not_staged(release, tmp_path, given, taken):
    """The hash comes as the output of the job that packed; the file as an artifact, which any job of the run can put
    another one in the place of. An output that is missing reads as nothing, and must not pass for a hash."""
    job = release["publish-packages"]
    step = _step(job, "Refuse a package that is not the tested one")
    names = [one.get("name") for one in job["steps"]]
    assert names.index("Fetch the tested packages") < names.index(step["name"]) < names.index("Stage the package")
    assert step["env"] == {
        "FILE": "${{ runner.temp }}/npm/dockvault-${{ matrix.package }}-${{ needs.validate.outputs.version }}.tgz",
        "SHA256": "${{ needs.packages.outputs[format('{0}_sha256', matrix.package)] }}"}
    assert "if" not in step and "continue-on-error" not in step
    file = tmp_path / FILES["crypto"]
    file.write_bytes(b"a package")
    right = _sha256(file)
    sums = {"right": right, "other": hashlib.sha256(b"another").hexdigest(), "": "", "short": right[:40]}
    done = _run(step, tmp_path, {}, FILE=file.as_posix(), SHA256=sums[given])
    assert (done.returncode == 0) is taken, done.stdout + done.stderr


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


@pytest.mark.parametrize("latest, tag", [("true", []), ("false", ["--tag", "release-0.40"]), ("", None)])
def test_an_older_line_does_not_take_the_latest_tag(release, tmp_path, latest, tag):
    """The highest version names no tag: npm then uses `latest`, and refuses it when a higher one is published. The
    provenance is asked for, so that it cannot be left out in silence."""
    step = _step(release["publish-packages"], "Stage the package")
    done = _run(step, tmp_path, {"npm": 'echo "$@" > "$RUNNER_TEMP/asked"'}, PACKAGE="crypto", IS_LATEST=latest)
    if tag is None:
        assert done.returncode != 0 and not (tmp_path / "asked").exists()
        return
    assert done.returncode == 0, done.stderr
    words = (tmp_path / "asked").read_text(encoding="utf-8").split()
    assert words[:2] == ["stage", "publish"] and words[2].endswith(f"/npm/{FILES['crypto']}")
    assert words[3:] == ["--ignore-scripts", "--provenance", *tag]
    summary = (tmp_path / "summary").read_text(encoding="utf-8")
    assert f"is staged under {tag[1] if tag else 'latest'}:" in summary


def test_the_npm_that_holds_the_identity_is_an_exact_one(release):
    """`npm stage` needs npm 11.15, which Node 24 has from its 24.18 on. A range would change it unseen."""
    (node,) = [step for step in release["publish-packages"]["steps"]
               if step.get("uses", "").startswith("actions/setup-node@")]
    exact = re.fullmatch(r"24\.(\d+)\.\d+", node["with"]["node-version"])
    assert exact and int(exact.group(1)) >= 18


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
