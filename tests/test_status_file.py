"""The signed status file a release attaches (.github/scripts/status_file.py): which releases are not secure.

The browser extension that checks a vault's web files reads it, and takes no file with a lower number than the one it
has, nor another file with the same number. So the number comes from the release's version and the file from the
tagged commit alone: a release that is run again writes the same bytes.
"""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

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
