"""The authenticator the setup check writes down for its run (.github/scripts/deployment_state.py): where the file is,
and who may read it."""
import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "deployment_state.py"


def _script(monkeypatch, **env):
    for name in ("MATRIX_AUTHENTICATOR", "RUNNER_TEMP"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, str(value))
    spec = importlib.util.spec_from_file_location("deployment_state_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_file_is_in_the_jobs_own_folder_unless_another_is_named(tmp_path, monkeypatch):
    assert Path(_script(monkeypatch, RUNNER_TEMP=tmp_path).AUTHENTICATOR) == tmp_path / "matrix-authenticator.json"
    named = _script(monkeypatch, RUNNER_TEMP=tmp_path, MATRIX_AUTHENTICATOR=tmp_path / "other.json")
    assert Path(named.AUTHENTICATOR) == tmp_path / "other.json"
    assert Path(_script(monkeypatch).AUTHENTICATOR).name == "matrix-authenticator.json"


def test_what_is_written_down_is_read_back_and_a_shorter_record_leaves_nothing_of_the_longer(tmp_path, monkeypatch):
    script = _script(monkeypatch, RUNNER_TEMP=tmp_path)
    assert script._written_down() is None
    script._write_down("a-long-name-of-an-administrator", "S" * 64, 10)
    script._write_down("root", "ABC", 11)
    assert script._written_down() == {"user": "root", "secret": "ABC", "last_step": 11}


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_a_file_already_there_with_a_wider_mode_is_closed_to_others_before_the_secret_is_in_it(tmp_path, monkeypatch):
    script = _script(monkeypatch, RUNNER_TEMP=tmp_path)
    held = tmp_path / "matrix-authenticator.json"
    held.write_text("{}", encoding="utf-8")
    held.chmod(0o644)
    seen = []
    real = json.dump

    def dump(value, stream):
        seen.append(stat.S_IMODE(held.stat().st_mode))
        real(value, stream)
    monkeypatch.setattr(script.json, "dump", dump)
    script._write_down("root", "ABC", 1)
    assert seen == [0o600] and stat.S_IMODE(held.stat().st_mode) == 0o600
