"""The signed status file a release attaches (.github/scripts/status_file.py): which releases are not secure.

The browser extension that checks a vault's web files reads it, and takes no file with a lower number than the one it
has, nor another file with the same number. So the number comes from the release's version and the file from the
tagged commit alone: a release that is run again writes the same bytes.
"""
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from test_release_workflow_contract import _bash

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "status_file.py"
_SPEC = importlib.util.spec_from_file_location("status_file", SCRIPT)
SF = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = SF
_SPEC.loader.exec_module(SF)

ISSUED = "2026-12-16T10:00:00Z"


def _matrix(**secure):
    """A matrix of releases, named v0_39_0=True for a secure 0.39.0."""
    return {"versions": {name[1:].replace("_", "."): {"released": "2026-12-16", "support": {"eol": False, "secure": value}}
                         for name, value in secure.items()}}


def test_it_names_every_release_the_matrix_says_is_not_secure():
    doc = SF.build(_matrix(v0_9_0=False, v0_38_2=True, v0_10_0=False, v0_39_0=True), version="0.39.0", issued_at=ISSUED)
    assert doc == {"format": "dockvault-verify-status/1", "sequence": 39_000, "issued_at": ISSUED, "revoked_keys": [],
                   "not_secure": ["0.9.0", "0.10.0"]}


def test_a_release_the_matrix_says_is_not_secure_names_itself():
    """A release may fix one problem while another is open: it is published, and its own status file says so."""
    doc = SF.build(_matrix(v0_38_2=True, v0_39_0=False), version="0.39.0", issued_at=ISSUED)
    assert doc["not_secure"] == ["0.39.0"]


@pytest.mark.parametrize("version, number", [("0.39.0", 39_000), ("0.39.12", 39_012), ("1.0.0", 1_000_000),
                                             ("12.999.999", 12_999_999)])
def test_its_number_is_the_releases_version(version, number):
    assert SF.sequence(version) == number


def test_a_later_release_has_a_higher_number():
    order = ["0.39.0", "0.39.1", "0.40.0", "0.999.999", "1.0.0", "1.0.1", "1.1.0", "2.0.0"]
    assert [SF.sequence(v) for v in order] == sorted({SF.sequence(v) for v in order})


@pytest.mark.parametrize("version", ["0.1000.0", "0.39.1000", "0.0.0", "v0.39.0", "0.39", "0.39.0-rc1", "", "0.39.0\n"])
def test_a_version_that_gives_no_number_of_its_own_is_refused(version):
    with pytest.raises(SF.StatusError):
        SF.sequence(version)


@pytest.mark.parametrize("matrix, said", [
    (_matrix(v0_38_2=True), "does not name 0.39.0"),
    ({"versions": {"0.39.0": {"support": {"eol": False}}}}, "whether 0.39.0 is secure"),
    ({"versions": {"0.39.0": {"support": {"secure": True}}, "0.38.0": {"support": {"secure": "no"}}}},
     "whether 0.38.0 is secure"),
    ({"versions": {"0.39.0": {"support": {"secure": True}}, "0.38": {"support": {"secure": False}}}}, "'0.38'"),
    ({}, "versions"), ([], "versions")])
def test_a_matrix_that_does_not_say_stops_the_release(matrix, said):
    with pytest.raises(SF.StatusError, match=re.escape(said)):
        SF.build(matrix, version="0.39.0", issued_at=ISSUED)


@pytest.mark.parametrize("issued_at", ["", "2026-12-16", "2026-12-16T10:00:00+02:00", "2026-13-16T10:00:00Z"])
def test_the_time_is_given_in_utc(issued_at):
    with pytest.raises(SF.StatusError, match="issued"):
        SF.build(_matrix(v0_39_0=True), version="0.39.0", issued_at=issued_at)


def _run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True, timeout=60,
                          check=False)


def test_the_command_writes_the_same_bytes_each_time_and_nothing_when_it_refuses(tmp_path):
    (tmp_path / "matrix.json").write_text(json.dumps(_matrix(v0_38_0=False, v0_39_0=True)), encoding="utf-8")
    args = (tmp_path / "matrix.json", "--version", "0.39.0", "--issued-at", ISSUED, "--output")
    for name in ("one.json", "two.json"):
        done = _run(*args, tmp_path / name)
        assert done.returncode == 0, done.stdout + done.stderr
    written = (tmp_path / "one.json").read_bytes()
    assert written == (tmp_path / "two.json").read_bytes() and written.endswith(b"\n") and b"\r" not in written
    assert json.loads(written)["not_secure"] == ["0.38.0"]
    done = _run(tmp_path / "matrix.json", "--version", "0.40.0", "--issued-at", ISSUED, "--output", tmp_path / "no.json")
    assert done.returncode == 1 and done.stdout.startswith("::error::") and not (tmp_path / "no.json").exists()


def test_the_shipped_matrix_gives_a_file():
    matrix = json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))
    newest = max((v for v, e in matrix["versions"].items() if e["support"]["secure"]), key=SF.sequence)
    doc = SF.build(matrix, version=newest, issued_at=ISSUED)
    assert set(doc["not_secure"]) == {v for v, e in matrix["versions"].items() if not e["support"]["secure"]}
    assert doc["not_secure"] == sorted(doc["not_secure"], key=SF.sequence) and len(doc["not_secure"]) > 20


# --- the file that revokes the release key ----------------------------------------------------------------------


def _written(tmp_path, *more):
    matrix, out = tmp_path / "matrix.json", tmp_path / "status.json"
    matrix.write_text(json.dumps(_matrix(v0_38_2=False, v0_39_0=True)), encoding="utf-8")
    out.unlink(missing_ok=True)
    code = SF.main([str(matrix), "--version", "0.39.0", "--issued-at", ISSUED, "--output", str(out), *more])
    return code, json.loads(out.read_text(encoding="utf-8")) if out.exists() else None


def test_the_file_that_revokes_the_release_key_names_it_and_the_releases_as_ever(tmp_path):
    key_a = json.loads((ROOT / "security" / "web-files-keys.json").read_text(encoding="utf-8"))[0]["keyid"]
    code, doc = _written(tmp_path, "--revoke", key_a)
    assert code == 0
    assert doc == {**_written(tmp_path)[1], "revoked_keys": [key_a]} and doc["not_secure"] == ["0.38.2"]


def test_no_other_key_can_be_revoked(tmp_path, capsys):
    """Not the backup key, which signs the file: the extension would refuse it, and nobody would know until it is needed."""
    key_b = json.loads((ROOT / "security" / "web-files-keys.json").read_text(encoding="utf-8"))[1]["keyid"]
    for wrong in (key_b, "", "0" * 64, "A"):
        assert _written(tmp_path, "--revoke", wrong) == (1, None), wrong
        assert "only the release key can be revoked" in capsys.readouterr().out


@pytest.mark.parametrize("keys", ["[]", "{}", "[1]", '[{"id": "A"}]', "[", "null"])
def test_a_keys_file_that_names_no_release_key_is_refused_in_words(tmp_path, capsys, monkeypatch, keys):
    broken = tmp_path / "keys.json"
    broken.write_text(keys, encoding="utf-8")
    monkeypatch.setattr(SF.release_key, "__defaults__", (broken,))
    assert _written(tmp_path, "--revoke", "A") == (1, None)
    assert "::error::the status file: " in capsys.readouterr().out


def test_no_workflow_revokes_a_key():
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        assert "--revoke" not in path.read_text(encoding="utf-8"), path.name


def test_the_guides_commands_make_files_the_signer_takes(tmp_path):
    """The commands of "If key A is revoked", as the guide has them, with a key made here as the backup key."""
    bash = _bash()
    if bash is None or shutil.which("openssl") is None:
        assert not os.environ.get("CI"), "no bash or openssl in CI: this check would silently not run"
        pytest.skip("no bash or openssl on this machine")
    guide = (ROOT / "docs" / "guides" / "maintenance-releases.md").read_text(encoding="utf-8")
    commands = re.search(r"\*\*If key A is revoked\*\*.*?^```bash\n(.*?)^```", guide, re.S | re.M).group(1)
    for path in (".github/scripts/status_file.py", ".github/scripts/sign_web_manifest.py", "docs/upgrade-matrix.json", "VERSION",
                 "security/web-files-keys.json"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_bytes((ROOT / path).read_bytes())
    key = tmp_path / "key-b.pem"
    made = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
                          capture_output=True, check=True).stdout
    key.write_bytes(made)
    spki = subprocess.run(["openssl", "pkey", "-pubout", "-outform", "DER"], input=made, capture_output=True,
                          check=True).stdout
    trusted = tmp_path / "security" / "web-files-keys.json"
    keys = json.loads(trusted.read_text(encoding="utf-8"))
    keys[1] = {"keyid": hashlib.sha256(spki).hexdigest(), "spki": base64.b64encode(spki).decode(), "note": "test"}
    trusted.write_text(json.dumps(keys), encoding="utf-8")
    # The clone, at the commit of its own release, whose tag names it.
    version = (tmp_path / "VERSION").read_text(encoding="utf-8").strip()

    def git(*args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c",
                               "commit.gpgsign=false", "-c", "core.autocrlf=false", *args], cwd=tmp_path, check=True,
                              capture_output=True, text=True, env={
                                  **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
                                  "GIT_COMMITTER_DATE": "2026-01-02T03:04:05+02:00"}).stdout.strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "the release")
    git("tag", "v" + version)
    commit = git("rev-parse", "HEAD")
    listed = tmp_path / "verify" / "lists" / f"dockvault-v{version}-webfiles.json"
    listed.parent.mkdir(parents=True)
    right = {"tag": "v" + version, "version": version, "source_revision": commit}
    script = tmp_path / "commands.sh"
    signature = Path(f"{listed}.sig")
    python = Path(sys.executable).as_posix()
    script.write_text(commands.replace("/path/to/key-b.pem", "key-b.pem").replace(
        "python3", f'"{python}"'), encoding="utf-8", newline="\n")
    # With no list, nothing is made: a status file that revokes the key, published alone, leaves every vault unchecked.
    stopped = subprocess.run([bash, "commands.sh"], cwd=tmp_path, capture_output=True, text=True)
    assert stopped.returncode != 0 and not (tmp_path / "verify" / "status.json").exists()
    # A list that is not its release's stops it too, before anything is signed: another release's under this name, one
    # whose tag and version differ, a release newer than this commit, one made from another commit, one that says
    # nothing.
    major, minor, patch = (int(part) for part in version.split("."))
    newer = f"{major}.{minor}.{patch + 1}"
    git("tag", "v" + newer)
    git("tag", "v0.0.1")
    for wrong, name in (({**right, "version": "0.0.1", "tag": "v0.0.1"}, listed.name),
                        ({**right, "version": "0.0.1"}, listed.name),
                        ({**right, "version": "0.0.2", "tag": "v0.0.2"}, "dockvault-v0.0.2-webfiles.json"),
                        ({**right, "version": newer, "tag": "v" + newer}, f"dockvault-v{newer}-webfiles.json"),
                        ({**right, "source_revision": "0" * 40}, listed.name), ({}, listed.name)):
        (listed.parent / name).write_text(json.dumps(wrong), encoding="utf-8")
        stopped = subprocess.run([bash, "commands.sh"], cwd=tmp_path, capture_output=True, text=True)
        assert stopped.returncode != 0 and name in stopped.stderr, (wrong, stopped.stdout, stopped.stderr)
        assert "Traceback" not in stopped.stderr, stopped.stderr
        assert ("has no tag v0.0.2" in stopped.stderr) == (wrong.get("version") == "0.0.2"), stopped.stderr
        assert sorted(p.name for p in (tmp_path / "verify").rglob("*") if p.is_file()) == [name], wrong
        (listed.parent / name).unlink()
    listed.write_text(json.dumps(right), encoding="utf-8")
    done = subprocess.run([bash, "commands.sh"], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    status = (tmp_path / "verify" / "status.json").read_bytes()
    doc = json.loads(status)
    assert doc["revoked_keys"] == [keys[0]["keyid"]]
    # The commit's own time, so a second run gives the same file: two files with one number cannot both be taken.
    assert doc["issued_at"] == "2026-01-02T01:04:05Z" and signature.exists()
    again = subprocess.run([bash, "commands.sh"], cwd=tmp_path, capture_output=True, text=True)
    assert again.returncode == 0, again.stdout + again.stderr
    assert (tmp_path / "verify" / "status.json").read_bytes() == status
    for signed in (tmp_path / "verify" / "status.json", listed):
        assert json.loads(Path(f"{signed}.sig").read_text(encoding="utf-8"))["keyid"] == keys[1]["keyid"], signed.name


def test_what_the_site_serves_after_a_revocation_is_not_in_the_image():
    assert "verify/" in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
