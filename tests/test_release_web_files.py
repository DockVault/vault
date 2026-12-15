"""The release builds, signs and attaches its list of web files (release.yml, the publish job).

The list is built from each platform's own image (its /app/static), the two compared, and signed with the secret
WEB_FILES_SIGNING_KEY, all before authentication to the registry, so a release whose list cannot be built or signed
stops before anything is published; it is attested, attached with its signature, and named in the release text.
The digests of the staged index and of each platform's image are read once, right after the build, and every later
step names an image by its digest: a tag can be pointed elsewhere between two steps, a digest cannot.
The steps run here as the workflow runs them: the build against a stand-in `docker` that answers what the staging
registry and the images would, with the real list builder; the signature with a throwaway key and the real signer.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from test_release_workflow_contract import _WORKFLOW, _bash

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
STEPS = yaml.safe_load(_WORKFLOW)["jobs"]["publish"]["steps"]
NAMES = [s.get("name") for s in STEPS]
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
        "Sign the list of web files",
        "Refresh release refs immediately before authentication",
        "Log in to GHCR",
        "Attest the SBOM (arm64)",
        "Attest the list of web files",
        "Create GitHub Release")]
    assert order == sorted(order)


def test_the_publication_job_alone_runs_in_the_signing_environment():
    """The key is a secret of the environment web-files-signing, which GitHub gives only to a job that names it and
    only on a release tag: the publication job, where the list is signed, and no other job. A job outside it is given
    an empty key, and the signer then refuses (test_the_signing_step_signs_with_the_secret_and_refuses_without_it)."""
    jobs = yaml.safe_load(_WORKFLOW)["jobs"]
    assert jobs["publish"]["environment"] == "web-files-signing"
    assert {name for name, job in jobs.items() if "environment" in job} == {"publish"}
    assert any(s.get("name") == "Sign the list of web files" for s in jobs["publish"]["steps"])


def test_only_the_signing_step_is_given_the_key():
    sign = _step("Sign the list of web files")
    assert sign["env"]["WEB_FILES_SIGNING_KEY"] == "${{ secrets.WEB_FILES_SIGNING_KEY }}"
    assert sign["env"]["LIST"] == "${{ steps.web_files.outputs.list }}"
    assert sign["run"] == 'python3 .github/scripts/sign_web_manifest.py "$LIST" --output "${LIST}.sig"'
    assert _WORKFLOW.count("secrets.WEB_FILES_SIGNING_KEY") == 1
    assert "WEB_FILES_SIGNING_KEY" not in json.dumps(yaml.safe_load(_WORKFLOW)["jobs"]["publish"].get("env", {}))


def test_the_list_and_its_signature_are_attested_attached_and_named_in_the_release_text():
    attest = _step("Attest the list of web files")
    assert attest["uses"].startswith("actions/attest@") and len(attest["uses"].split("@")[1].split()[0]) == 40
    assert attest["with"] == {"subject-path": "${{ steps.web_files.outputs.list }}"}
    release = _step("Create GitHub Release")["with"]
    assert release["files"].splitlines()[-2:] == ["${{ steps.web_files.outputs.list }}",
                                                  "${{ steps.web_files.outputs.list }}.sig"]
    assert release["fail_on_unmatched_files"] is True
    body = release["body"]
    assert body.startswith("${{ steps.auth_gate.outputs.notes_preamble }}\n")
    assert ("listed with their SHA-384 hashes in `${{ steps.web_files.outputs.list }}`, signed in "
            "`${{ steps.web_files.outputs.list }}.sig`") in body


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
    for page in ("index.html", "note-link.html", "public-link.html", "upload-link.html", "recording.html"):
        (folder / page).write_bytes(b'<!doctype html><script src="/static/js/app.js?v=1"></script>\n')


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
    for step in STEPS[NAMES.index(DIGESTS):]:
        assert "${STAGING_IMAGE}:" not in step.get("run", ""), step["name"]
        if "STAGING_IMAGE" in step.get("run", ""):
            assert "steps.digests.outputs." in json.dumps(step["env"]) or step["name"] == DIGESTS, step["name"]


def _run_sign(tmp_path, key_pem):
    if shutil.which("openssl") is None:
        pytest.skip("the signer runs openssl")
    step = _step("Sign the list of web files")
    work = tmp_path / "work"
    (work / ".github" / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / ".github" / "scripts" / "sign_web_manifest.py", work / ".github" / "scripts")
    listed = work / "dockvault-v0.39.0-webfiles.json"
    listed.write_bytes(b'{"format": "dockvault-verify/1"}\n')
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
        env.update(LIST=listed.name, STUB_BIN=str(stubs), MSYS_NO_PATHCONV="1")
        if key is not None:
            env["WEB_FILES_SIGNING_KEY"] = key
        return subprocess.run([bash, "-c", 'PATH="$( (cygpath -u "$STUB_BIN") 2>/dev/null || printf %s "$STUB_BIN")'
                                           ':$PATH"; . "$1"', "sign-step", str(tmp_path / "step.sh")],
                              cwd=work, env=env, capture_output=True, text=True, timeout=60)
    # The signer reads the trusted keys beside itself (security/ at the root of the checkout).
    done = run(pem)
    signature = work / (listed.name + ".sig")
    assert done.returncode == 0, done.stdout + done.stderr
    raw = base64.b64decode(json.loads(signature.read_text())["sig"])
    private.public_key().verify(encode_dss_signature(int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big")),
                                listed.read_bytes(), ec.ECDSA(hashes.SHA384()))
    signature.unlink()
    done = run(None)
    assert done.returncode != 0 and "never publishes an unsigned list" in done.stdout and not signature.exists()
