"""The release builds, signs and attaches its list of web files (release.yml, the build, sign-web-files and publish
jobs).

The list is built from each platform's own image (its /app/static), the two compared, and signed with the secret
WEB_FILES_SIGNING_KEY, all before authentication to the registry, so a release whose list cannot be built or signed
stops before anything is published; it is attested, attached with its signature, and named in the release text.
The key is an environment's secret, and every step of a job can reach its job's secrets, so the list is signed in a
job of its own, which runs only GitHub's own actions and the signer. The image goes from the job that built and
scanned it to the one that publishes it as an OCI layout, and is published only if the signed list names it.
The digests of the staged index and of each platform's image are read once, right after the build, and every later
step names an image by its digest: a tag can be pointed elsewhere between two steps, a digest cannot.
The same job signs the status file (status_file.py), which it makes itself from the tested commit's upgrade matrix.
The steps run here as the workflow runs them: the build against a stand-in `docker` that answers what the staging
registry and the images would, with the real list builder; the signature with a throwaway key and the real signer.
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

from test_release_workflow_contract import _WORKFLOW, _bash

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JOBS = yaml.safe_load(_WORKFLOW)["jobs"]
BUILD, SIGN, PUBLISH = (JOBS[name]["steps"] for name in ("build", "sign-web-files", "publish"))
STEPS = BUILD + SIGN + PUBLISH                     # in the order they run: each job waits for the one before it
NAMES = [s.get("name") for s in STEPS]
LISTED = "dockvault-${{ needs.validate.outputs.tag }}-webfiles.json"
STATUS = "dockvault-verify-status.json"
INDEX = "sha256:" + "a" * 64
AMD64 = "sha256:" + "b" * 64
ARM64 = "sha256:" + "c" * 64
ENV = {"IMAGE": "ghcr.io/dockvault/vault", "TAG": "v0.39.0", "VERSION": "0.39.0", "SOURCE_REVISION": "d" * 40,
       "STAGING_IMAGE": "localhost:5000/dockvault/vault"}


def _step(name):
    (step,) = [s for s in STEPS if s.get("name") == name]
    return step


def test_the_list_is_built_and_signed_after_the_scans_and_before_authentication():
    order = [NAMES.index(n) for n in (
        "Scan the exact staged image (arm64)",
        "Build the list of web files from each platform's image",
        "Write the scanned image as an OCI layout",
        "Sign the list of web files",
        "Refuse an image the signed list does not name",
        "Refresh release refs immediately before authentication",
        "Log in to GHCR",
        "Attest the SBOM (arm64)",
        "Attest the list of web files",
        "Create GitHub Release")]
    assert order == sorted(order)


def test_one_job_of_every_workflow_runs_in_the_signing_environment():
    """The key is a secret of the environment web-files-signing, which GitHub gives to a job that names it, the whole
    job, and only on a release tag. One job names it, of all the workflows, and one step reads the key. The only other
    environment is that of the job that stages the npm packages, and it holds no secret."""
    naming = {}
    for path in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        naming |= {(path.name, name): job["environment"] for name, job in yaml.safe_load(text)["jobs"].items()
                   if "environment" in job}
        assert text.count("secrets.WEB_FILES_SIGNING_KEY") == (path.name == "release.yml"), path.name
        assert "secrets: inherit" not in text and "toJSON(secrets" not in text, path.name
    assert naming == {("release.yml", "sign-web-files"): "web-files-signing",
                      ("release.yml", "publish-packages"): "npm-packages"}


def test_the_job_that_can_read_the_key_runs_nothing_but_githubs_own_actions_and_the_signer():
    """Every step of a job can reach the job's secrets, whatever its ``env`` says, so this job holds no action but
    GitHub's own, pinned, starts no container, installs nothing, and may only read the repository. The list comes
    from a job that runs other tools: it lands outside the checkout, where it cannot replace the signer."""
    job = JOBS["sign-web-files"]
    assert job["permissions"] == {"contents": "read"}
    assert not {"services", "container", "env", "strategy"} & set(job)
    uses = [s["uses"] for s in SIGN if "uses" in s]
    assert [u.split("@")[0] for u in uses] == ["actions/checkout", "actions/download-artifact",
                                               "actions/upload-artifact"]
    assert all(len(u.split("@")[1]) == 40 for u in uses)
    (checkout,) = [s for s in SIGN if s.get("uses", "").startswith("actions/checkout@")]
    assert checkout["with"] == {"ref": "${{ needs.validate.outputs.sha }}", "persist-credentials": False}
    fetched = _step("Fetch the list of web files")
    assert fetched["with"] == {"name": "release-web-files", "path": "${{ runner.temp }}/web-files"}
    runs = [s["run"] for s in SIGN if "run" in s]
    assert len(runs) == 4 and not re.search(r"\b(pip|curl|wget|docker|apt|apt-get|npm)\b", "\n".join(runs))


def test_only_the_signing_step_is_given_the_key():
    sign = _step("Sign the list of web files")
    assert sign["env"] == {"LIST": "${{ runner.temp }}/web-files/" + LISTED,
                           "STATUS": "${{ runner.temp }}/web-files/" + STATUS,
                           "WEB_FILES_SIGNING_KEY": "${{ secrets.WEB_FILES_SIGNING_KEY }}"}
    assert sign["run"].splitlines() == [
        "set -euo pipefail",
        'python3 .github/scripts/sign_web_manifest.py "$LIST" --output "${LIST}.sig"',
        'python3 .github/scripts/sign_web_manifest.py "$STATUS" --output "${STATUS}.sig"']
    assert sign in SIGN


def test_each_job_waits_for_the_one_before_it_and_hands_on_by_name():
    assert JOBS["build"]["needs"] == ["validate", "tests", "setup"]
    assert JOBS["sign-web-files"]["needs"] == ["validate", "build"]
    assert JOBS["publish"]["needs"] == ["validate", "tests", "setup", "build", "sign-web-files"]
    kept = {s["with"]["name"]: s["with"] for s in BUILD + SIGN if s.get("uses", "").startswith("actions/upload-")}
    assert set(kept) == {"release-image", "release-sboms", "release-web-files", "release-web-files-signed"}
    for name, given in kept.items():                          # a re-run of one job finds what the others kept
        assert given["if-no-files-found"] == "error" and given["overwrite"] is True, name
        assert given["retention-days"] == 30, name
    assert kept["release-web-files"] in [s.get("with") for s in BUILD]
    fetched = {s["with"]["name"]: s["with"]["path"] for s in PUBLISH
               if s.get("uses", "").startswith("actions/download-artifact@")}
    # Outside the checkout: what another job wrote cannot replace a script this one runs. The unsigned list is
    # not fetched: the one published is the one that was signed.
    assert fetched == {"release-image": "${{ runner.temp }}/release-image",
                       "release-sboms": "${{ runner.temp }}/release-files",
                       "release-web-files-signed": "${{ runner.temp }}/release-files"}
    assert JOBS["build"]["outputs"] == {"index": "${{ steps.digests.outputs.index }}"}


def test_the_list_and_its_signature_are_attested_attached_and_named_in_the_release_text():
    attest = _step("Attest the list of web files")
    assert attest["uses"].startswith("actions/attest@") and len(attest["uses"].split("@")[1].split()[0]) == 40
    assert attest["with"]["subject-path"].splitlines() == [LISTED, STATUS]
    release = _step("Create GitHub Release")["with"]
    assert release["files"].splitlines()[-4:] == [LISTED, LISTED + ".sig", STATUS, STATUS + ".sig"]
    assert release["fail_on_unmatched_files"] is True
    # The page's text is the file the step "Write the release text" writes from the tagged commit; asked for with
    # --web-files, it names both signed files, by the names this step attaches them under (the paragraph's place
    # in the text is pinned in tests/test_release_workflow_contract.py).
    assert "body" not in release and release["body_path"] == "${{ runner.temp }}/release-body.md"
    assert "--web-files" in _step("Write the release text")["run"].split()
    from test_release_workflow_contract import _NOTES
    paragraph = _NOTES.WEB_FILES.format(version=ENV["VERSION"])
    listed = LISTED.replace("${{ needs.validate.outputs.tag }}", ENV["TAG"])
    assert f"listed with their SHA-384 hashes in `{listed}`, signed in `{listed}.sig`" in paragraph
    assert f"`{STATUS}` (signed in `{STATUS}.sig`) names the releases that are not secure" in paragraph


_DOCKER = r'''#!/usr/bin/env bash
# A stand-in for docker: the staged index and its platform digests, answered for that index's digest only, and two
# images whose /app/static is a fixture folder each, created by their platform digest only. An image's id is its
# platform's name; RETAGGED is a platform whose local tag was pointed at another image.
echo "docker $*" >> "$STUB_LOG"
case "$1" in
  buildx)
    [ "$4" = "${STAGING_IMAGE}@${STAGED}" ] || exit 1
    case "$*" in
      *'"amd64"'*) printf '%s\n' "$AMD64_DIGEST" ;;
      *'"arm64"'*) if [ -z "$NO_ARM64" ]; then printf '%s\n' "$ARM64_DIGEST"; fi ;;
      *) exit 1 ;;
    esac ;;
  image)
    case "${!#}" in
      "${IMAGE}:${TAG}-${RETAGGED}") echo another-image ;;
      *-amd64|*"@${AMD64_DIGEST}") echo id-amd64 ;;
      *-arm64|*"@${ARM64_DIGEST}") echo id-arm64 ;;
      *) exit 1 ;;
    esac ;;
  create)
    case "$*" in
      "create --platform linux/amd64 ${STAGING_IMAGE}@${AMD64_DIGEST}") echo c-amd64 ;;
      "create --platform linux/arm64 ${STAGING_IMAGE}@${ARM64_DIGEST}") echo c-arm64 ;;
      *) exit 1 ;;
    esac ;;
  cp) src="${2%%:*}"; [ "${2#*:}" = /app/static ] || exit 1; cp -r "$FIXTURES/${src#c-}" "$3" ;;
  rm) exit 0 ;;
  *) exit 1 ;;
esac
'''


def _static(folder: Path, app_js=b"var app = 1;\n"):
    (folder / "js").mkdir(parents=True)
    (folder / "js" / "app.js").write_bytes(app_js)
    (folder / "js" / "download-sw.js").write_bytes(b"self.addEventListener('fetch', () => {});\n")
    integrity = b"sha384-" + base64.b64encode(hashlib.sha384(app_js).digest())
    for page in ("index.html", "note-link.html", "public-link.html", "upload-link.html", "recording.html"):
        (folder / page).write_bytes(b'<!doctype html><script src="/static/js/app.js?v=1" integrity="' + integrity
                                    + b'"></script>\n')


def _run_build(tmp_path, name="Build the list of web files from each platform's image", step_env=None, **extra):
    bash = _bash()
    if bash is None:
        if os.environ.get("CI"):
            pytest.fail("no bash to run the publish step with; this check would silently not run")
        pytest.skip("no bash on this machine")
    step = _step(name)
    given = {**ENV, "INDEX": INDEX, "AMD64": AMD64, "ARM64": ARM64, **(step_env or {})}
    # What the step is given, and nothing this run gives it that the workflow would not.
    assert set(step["env"]) | {"STAGING_IMAGE"} <= set(given), step["env"]
    given = {k: v for k, v in given.items() if k in step["env"] or k == "STAGING_IMAGE"}
    work = tmp_path / "work"
    (work / ".github" / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / ".github" / "scripts" / "web_manifest.py", work / ".github" / "scripts")
    fixtures = tmp_path / "fixtures"
    _static(fixtures / "amd64")
    _static(fixtures / "arm64", **({"app_js": extra.pop("arm64_app_js")} if "arm64_app_js" in extra else {}))
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "docker").write_text(_DOCKER, encoding="utf-8", newline="\n")
    (stubs / "python3").write_text(f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
                                   encoding="utf-8", newline="\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    (tmp_path / "step.sh").write_text(step["run"], encoding="utf-8", newline="\n")
    (tmp_path / "output").write_text("", encoding="utf-8")
    (tmp_path / "temp").mkdir()
    (tmp_path / "docker.log").write_text("", encoding="utf-8")
    env = {**os.environ, "STAGED": INDEX, "AMD64_DIGEST": AMD64, "ARM64_DIGEST": ARM64, "RETAGGED": "none",
           **given, "STUB_BIN": str(stubs), "STUB_LOG": str(tmp_path / "docker.log"),
           "FIXTURES": str(fixtures), "RUNNER_TEMP": str(tmp_path / "temp"),
           "GITHUB_OUTPUT": str(tmp_path / "output"), "MSYS_NO_PATHCONV": "1", **extra}
    run = subprocess.run(
        # The stubs go on PATH in the shell's own form; paths a Windows python also reads stay C:/... there.
        [bash, "-c", 'to_unix() { (cygpath -u "$1") 2>/dev/null || printf %s "$1"; }; '
                     'to_mixed() { (cygpath -m "$1") 2>/dev/null || printf %s "$1"; }; '
                     'PATH="$(to_unix "$STUB_BIN"):$PATH"; FIXTURES="$(to_mixed "$FIXTURES")"; '
                     'RUNNER_TEMP="$(to_mixed "$RUNNER_TEMP")"; . "$1"', "build-step", str(tmp_path / "step.sh")],
        cwd=work, env=env, capture_output=True, text=True, timeout=120)
    return run, (tmp_path / "output").read_text(encoding="utf-8"), work / "dockvault-v0.39.0-webfiles.json", fixtures


def test_the_list_is_built_from_each_images_own_files_with_the_staged_digests(tmp_path):
    run, output, written, fixtures = _run_build(tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert output == "list=dockvault-v0.39.0-webfiles.json\n"
    expected = subprocess.run(
        [sys.executable, str(ROOT / ".github" / "scripts" / "web_manifest.py"), str(fixtures / "amd64"),
         "--version", "0.39.0", "--source-revision", "d" * 40, "--image-repository", "ghcr.io/dockvault/vault",
         "--index-digest", INDEX, "--platform", f"linux/amd64={AMD64}", "--platform", f"linux/arm64={ARM64}"],
        capture_output=True, check=True).stdout
    assert written.read_bytes() == expected
    doc = json.loads(expected)
    assert doc["image"] == {"repository": "ghcr.io/dockvault/vault", "index_digest": INDEX,
                            "platforms": {"linux/amd64": AMD64, "linux/arm64": ARM64}}
    assert doc["files"]["/static/js/app.js"]["sha384"] == base64.b64encode(
        hashlib.sha384(b"var app = 1;\n").digest()).decode()


def test_two_platforms_with_different_web_files_stop_the_release(tmp_path):
    run, output, written, _ = _run_build(tmp_path, arm64_app_js=b"var app = 2;\n")
    assert run.returncode != 0 and "the amd64 and arm64 images hold different web files" in run.stdout
    assert output == "" and not written.exists()


def test_the_list_is_read_from_the_images_the_digests_name_and_no_tag_is_followed(tmp_path):
    """Every image the step reads is named by its digest; the two tags it looks at are the scanned ones, compared
    with those digests."""
    run, _output, _written, _ = _run_build(tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    calls = (tmp_path / "docker.log").read_text(encoding="utf-8").splitlines()
    assert [c for c in calls if " create " in c] == [
        f"docker create --platform linux/amd64 {ENV['STAGING_IMAGE']}@{AMD64}",
        f"docker create --platform linux/arm64 {ENV['STAGING_IMAGE']}@{ARM64}"]
    assert not [c for c in calls if " buildx " in c], "the digests were read once, after the build"


@pytest.mark.parametrize("platform", ["amd64", "arm64"])
def test_a_scanned_tag_pointed_at_another_image_stops_the_release(tmp_path, platform):
    run, output, written, _ = _run_build(tmp_path, RETAGGED=platform)
    assert run.returncode != 0 and f"the scanned {platform} image is not the one the build staged" in run.stdout
    assert output == "" and not written.exists()


DIGESTS = "Record the digests every later step names"


def test_the_digests_are_recorded_once_from_the_index_the_build_reported(tmp_path):
    assert _step(DIGESTS)["env"] == {"INDEX": "${{ steps.build.outputs.digest }}"}
    assert NAMES.index(DIGESTS) == NAMES.index("Build every platform into the staging registry") + 1
    run, output, _, _ = _run_build(tmp_path, name=DIGESTS)
    assert run.returncode == 0, run.stdout + run.stderr
    assert output == f"index={INDEX}\namd64={AMD64}\narm64={ARM64}\n"


@pytest.mark.parametrize("wrong, said", [
    ({"step_env": {"INDEX": ""}}, "the build reported no digest for the staged index"),
    ({"NO_ARM64": "1"}, "the staged index has no arm64 manifest")])
def test_a_staged_index_that_cannot_be_read_stops_the_release(tmp_path, wrong, said):
    run, output, _, _ = _run_build(tmp_path, name=DIGESTS, **wrong)
    assert run.returncode != 0 and said in run.stdout and output == ""


def test_no_step_after_the_build_names_the_staged_image_by_its_tag():
    for step in BUILD[NAMES.index(DIGESTS):]:
        assert "${STAGING_IMAGE}:" not in step.get("run", ""), step["name"]
        if "STAGING_IMAGE" in step.get("run", ""):
            assert "steps.digests.outputs." in json.dumps(step["env"]) or step["name"] == DIGESTS, step["name"]


# ---- the image handed from the job that scanned it to the one that publishes it ------------------------------------

_LAYOUT_DOCKER = r'''#!/usr/bin/env bash
# A stand-in for docker: an OCI layout whose tag names $IN_LAYOUT.
echo "docker $*" >> "$STUB_LOG"
case "$1 $2 $3" in
  "buildx imagetools create") exit 0 ;;
  "buildx imagetools inspect") [ "$4" = "oci-layout://${LAYOUT}:${TAG}" ] || exit 1; printf '"%s"\n' "$IN_LAYOUT" ;;
  *) exit 1 ;;
esac
'''


def _run_with_stubs(tmp_path, step, env, docker=_LAYOUT_DOCKER):
    """One step run as the workflow runs it, with a stand-in docker and this python as python3."""
    bash = _bash()
    if bash is None:
        if os.environ.get("CI"):
            pytest.fail("no bash to run the step with; this check would silently not run")
        pytest.skip("no bash on this machine")
    stubs = tmp_path / "bin"
    stubs.mkdir(exist_ok=True)
    (stubs / "docker").write_text(docker, encoding="utf-8", newline="\n")
    (stubs / "python3").write_text(f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
                                   encoding="utf-8", newline="\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    (tmp_path / "step.sh").write_text(step["run"], encoding="utf-8", newline="\n")
    (tmp_path / "docker.log").write_text("", encoding="utf-8")
    run = subprocess.run(
        [bash, "-c", 'PATH="$( (cygpath -u "$STUB_BIN") 2>/dev/null || printf %s "$STUB_BIN"):$PATH"; . "$1"',
         "step", str(tmp_path / "step.sh")],
        cwd=tmp_path, env={**os.environ, "STUB_BIN": str(stubs), "STUB_LOG": str(tmp_path / "docker.log"),
                           "MSYS_NO_PATHCONV": "1", **env}, capture_output=True, text=True, timeout=60)
    return run, (tmp_path / "docker.log").read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize("in_layout, stops", [(INDEX, False), ("sha256:" + "e" * 64, True)])
def test_the_scanned_index_is_written_as_a_layout_under_the_same_digest(tmp_path, in_layout, stops):
    step = _step("Write the scanned image as an OCI layout")
    assert step in BUILD
    assert step["env"] == {"TAG": "${{ steps.publish_gate.outputs.tag }}", "INDEX": "${{ steps.digests.outputs.index }}",
                           "LAYOUT": "${{ runner.temp }}/release-image"}
    layout = (tmp_path / "release-image").as_posix()
    run, calls = _run_with_stubs(tmp_path, step, {"TAG": "v0.39.0", "INDEX": INDEX, "LAYOUT": layout,
                                                  "STAGING_IMAGE": ENV["STAGING_IMAGE"], "IN_LAYOUT": in_layout})
    assert calls[0] == (f"docker buildx imagetools create --tag oci-layout://{layout}:v0.39.0 "
                        f"{ENV['STAGING_IMAGE']}@{INDEX}")
    assert (run.returncode != 0) is stops, run.stdout + run.stderr


@pytest.mark.parametrize("built, listed, in_layout, said", [
    (INDEX, INDEX, INDEX, None),
    (INDEX, AMD64, INDEX, f"the signed list names {AMD64}, not the built {INDEX}"),
    (AMD64, INDEX, INDEX, f"the signed list names {INDEX}, not the built {AMD64}"),
    (INDEX, INDEX, AMD64, f"the image handed over is {AMD64}, not the {INDEX} the signed list names")])
def test_an_image_the_signed_list_does_not_name_is_not_published(tmp_path, built, listed, in_layout, said):
    step = _step("Refuse an image the signed list does not name")
    assert step in PUBLISH
    assert step["env"] == {"TAG": "${{ needs.validate.outputs.tag }}", "INDEX": "${{ needs.build.outputs.index }}",
                           "LIST": LISTED, "LAYOUT": "${{ runner.temp }}/release-image"}
    (tmp_path / "list.json").write_text(json.dumps({"image": {"index_digest": listed}}), encoding="utf-8")
    run, _calls = _run_with_stubs(tmp_path, step, {"TAG": "v0.39.0", "INDEX": built, "LIST": "list.json",
                                                   "LAYOUT": "/layout", "IN_LAYOUT": in_layout})
    if said is None:
        assert run.returncode == 0, run.stdout + run.stderr
    else:
        assert run.returncode != 0 and said in run.stdout, run.stdout + run.stderr


@pytest.mark.parametrize("wrong", [None, {"tag": "v0.38.2"}, {"version": "0.38.2"}, {"source_revision": "e" * 40},
                                   {"source_revision": None}, {"image": {"index_digest": AMD64}}])
def test_only_the_list_of_this_release_is_signed(tmp_path, wrong):
    """The key signs a list of this release's tag, commit and image, whatever it is handed: never one that names an
    older release, whose vaults a list signed today would also be checked against."""
    step = _step("Refuse a list that is not this release's")
    assert SIGN.index(step) + 1 == SIGN.index(_step("Sign the list of web files"))
    assert step["env"] == {"LIST": "${{ runner.temp }}/web-files/" + LISTED,
                           "TAG": "${{ needs.validate.outputs.tag }}", "SOURCE_REVISION": "${{ needs.validate.outputs.sha }}",
                           "INDEX": "${{ needs.build.outputs.index }}"}
    doc = {"format": "dockvault-verify/1", "tag": "v0.39.0", "version": "0.39.0", "source_revision": "d" * 40,
           "image": {"index_digest": INDEX}}
    (tmp_path / "list.json").write_text(json.dumps({**doc, **(wrong or {})}), encoding="utf-8")
    run, _calls = _run_with_stubs(tmp_path, step, {"LIST": "list.json", "TAG": "v0.39.0", "SOURCE_REVISION": "d" * 40,
                                                   "INDEX": INDEX})
    if wrong is None:
        assert run.returncode == 0, run.stdout + run.stderr
    else:
        assert run.returncode != 0 and f"not this release's {next(iter(wrong))}" in run.stdout, run.stdout + run.stderr


def test_the_release_takes_its_files_by_name(tmp_path):
    """What other jobs wrote reaches the checkout only under the names the release attaches."""
    step = _step("Take the release's files by name")
    assert step["env"] == {"TAG": "${{ needs.validate.outputs.tag }}", "FILES": "${{ runner.temp }}/release-files"}
    files = tmp_path / "files"
    files.mkdir()
    names = ["dockvault-v0.39.0-amd64.spdx.json", "dockvault-v0.39.0-arm64.spdx.json",
             "dockvault-v0.39.0-webfiles.json", "dockvault-v0.39.0-webfiles.json.sig", STATUS, STATUS + ".sig"]
    for name in [*names, "extra.py"]:
        (files / name).write_text(name, encoding="utf-8")
    run, _calls = _run_with_stubs(tmp_path, step, {"TAG": "v0.39.0", "FILES": files.as_posix()})
    assert run.returncode == 0, run.stdout + run.stderr
    assert sorted(p.name for p in tmp_path.glob("dockvault-*")) == sorted(names)
    assert not (tmp_path / "extra.py").exists()
    for name in (names[3], names[5]):
        (files / name).rename(tmp_path / "away")
        run, _calls = _run_with_stubs(tmp_path, step, {"TAG": "v0.39.0", "FILES": files.as_posix()})
        assert run.returncode != 0, name
        (tmp_path / "away").rename(files / name)


def test_the_signing_job_makes_the_status_file_from_the_tested_commit_alone(tmp_path):
    """Its releases and its time come from the checked-out commit, so a run of the same tag on another day writes the
    same bytes: the extension refuses a second file of the same number that says something else."""
    step = _step("Write the status file")
    # After the download into the same folder, so that nothing the build job hands over can take its place.
    assert SIGN.index(_step("Fetch the list of web files")) < SIGN.index(step) < SIGN.index(_step("Sign the list of web files"))
    assert step["env"] == {"VERSION": "${{ needs.validate.outputs.version }}",
                           "STATUS": "${{ runner.temp }}/web-files/" + STATUS}
    assert "date " not in step["run"] and "github." not in step["run"]
    work = tmp_path / "work"
    for name in (".github/scripts/status_file.py", "docs/upgrade-matrix.json"):
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, work / name)
    git = ["git", "-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", "-C", str(work)]
    when = {**os.environ, "GIT_COMMITTER_DATE": "2026-12-16T01:30:00+02:00", "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z"}
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "--no-verify", "-m", "release"]):
        subprocess.run([*git, *args], check=True, env=when, capture_output=True)
    matrix = json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))
    version = [v for v, entry in matrix["versions"].items() if entry["support"]["secure"]][-1]
    out = tmp_path / "out"
    out.mkdir()
    (out / STATUS).write_text("from the build job", encoding="utf-8")
    run, _calls = _run_with_stubs(work, step, {"VERSION": version, "STATUS": (out / STATUS).as_posix()})
    assert run.returncode == 0, run.stdout + run.stderr
    doc = json.loads((out / STATUS).read_text(encoding="ascii"))
    assert doc["issued_at"] == "2026-12-15T23:30:00Z"
    assert doc["revoked_keys"] == [] and "0.33.0" in doc["not_secure"] and version not in doc["not_secure"]


def test_both_signed_files_are_kept_with_their_signatures():
    (kept,) = [s["with"] for s in SIGN if s.get("uses", "").startswith("actions/upload-artifact@")]
    folder = "${{ runner.temp }}/web-files/"
    assert kept["path"].splitlines() == [folder + name for name in (LISTED, LISTED + ".sig", STATUS, STATUS + ".sig")]


def _run_sign(tmp_path, key_pem):
    if shutil.which("openssl") is None:
        pytest.skip("the signer runs openssl")
    step = _step("Sign the list of web files")
    work = tmp_path / "work"
    (work / ".github" / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / ".github" / "scripts" / "sign_web_manifest.py", work / ".github" / "scripts")
    listed = work / "dockvault-v0.39.0-webfiles.json"
    listed.write_bytes(b'{"format": "dockvault-verify/1"}\n')
    (work / STATUS).write_bytes(b'{"format": "dockvault-verify-status/1"}\n')
    return work, listed, step


def test_the_signing_step_signs_with_the_secret_and_refuses_without_it(tmp_path):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    bash = _bash()
    if bash is None:
        pytest.skip("no bash on this machine")
    if shutil.which("openssl") is None:
        pytest.skip("the signer runs openssl")
    pem = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
                         capture_output=True, check=True).stdout.decode()
    private = serialization.load_pem_private_key(pem.encode(), password=None)
    spki = private.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
    work, listed, step = _run_sign(tmp_path, pem)
    (work / "security").mkdir()
    (work / "security" / "web-files-keys.json").write_text(json.dumps(
        [{"keyid": hashlib.sha256(spki).hexdigest(), "spki": base64.b64encode(spki).decode(), "note": "TEST"}]),
        encoding="utf-8")
    (tmp_path / "step.sh").write_text(step["run"], encoding="utf-8", newline="\n")
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "python3").write_text(f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
                                   encoding="utf-8", newline="\n")
    (stubs / "python3").chmod(0o755)

    def run(key):
        env = {k: v for k, v in os.environ.items() if k != "WEB_FILES_SIGNING_KEY"}
        env.update(LIST=listed.name, STATUS=STATUS, STUB_BIN=str(stubs), MSYS_NO_PATHCONV="1")
        if key is not None:
            env["WEB_FILES_SIGNING_KEY"] = key
        return subprocess.run([bash, "-c", 'PATH="$( (cygpath -u "$STUB_BIN") 2>/dev/null || printf %s "$STUB_BIN")'
                                           ':$PATH"; . "$1"', "sign-step", str(tmp_path / "step.sh")],
                              cwd=work, env=env, capture_output=True, text=True, timeout=60)
    # The signer reads the trusted keys beside itself (security/ at the root of the checkout).
    done = run(pem)
    assert done.returncode == 0, done.stdout + done.stderr
    for signed in (listed, work / STATUS):
        signature = work / (signed.name + ".sig")
        raw = base64.b64decode(json.loads(signature.read_text())["sig"])
        private.public_key().verify(
            encode_dss_signature(int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big")),
            signed.read_bytes(), ec.ECDSA(hashes.SHA384()))
        signature.unlink()
    done = run(None)
    assert done.returncode != 0 and "never publishes an unsigned list" in done.stdout
    assert not list(work.glob("*.sig"))


def test_the_documents_say_what_the_release_and_the_check_do():
    """Who may read the key, what the list says of the image and the pages, and what a check cannot tell."""
    docs = {name: " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())
            for name in ("supply-chain-controls.md", "guides/hardening.md", "guides/maintenance-releases.md")}
    signing = [name for name, job in JOBS.items() if job.get("environment") == "web-files-signing"]
    assert signing == ["sign-web-files"]
    for name in ("supply-chain-controls.md", "guides/maintenance-releases.md"):
        assert "`sign-web-files`" in docs[name], name
        assert "publication job" not in docs[name] and "empty one" not in docs[name], name
    controls = docs["supply-chain-controls.md"]
    assert "scans that exact local image" not in controls
    for said in ("`\"documents\": \"listed-only\"`", "`\"sri\": \"required\"`", "`\"sinks\"`"):
        assert said in controls, said
    for name in ("supply-chain-controls.md", "guides/maintenance-releases.md"):
        assert f"`{STATUS}`" in docs[name], name
    assert "It never revokes a key." in docs["guides/maintenance-releases.md"]
    hardening = docs["guides/hardening.md"]
    assert "an older release's web files with their own signed list" in hardening
    assert "It checks code, not data" in hardening
    assert "does not yet publish" not in hardening and "names the releases known not to be secure" in hardening
