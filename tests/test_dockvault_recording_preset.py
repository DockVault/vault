"""dockvault.py setup asks what the audit log may record of personal data, and writes the AUDIT_MAX_* limits.

Three presets: full (the app's default, so nothing is written), standard (fingerprints of names, IP addresses
shortened) and minimal (none of these). Locking adds audit_levels to SETTINGS_LOCKED_KEYS, so each limit is
also the level. The .env it writes is one the app reads with no unreadable limit.
"""
import argparse
import importlib.util
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import audit_privacy as ap  # noqa: E402
from app.core.config import Settings  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_recording", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)


def _env(cfg):
    base = dv.new_set_config({}, "prefix-1", "dep-1")
    base.update(cfg)
    base["server_name"] = "localhost"
    return dv.parse_env("\n".join(dv.build_env_lines(base)))


EXPECTED = {
    "full": {},
    "standard": {"AUDIT_MAX_NAMES": "fingerprint", "AUDIT_MAX_SIGNIN_NAMES": "fingerprint", "AUDIT_MAX_IP": "shortened"},
    "minimal": {name: "none" for name in ap.ENV_NAMES.values()},
}


@pytest.mark.parametrize("preset", sorted(EXPECTED))
def test_each_preset_writes_only_the_limits_it_lowers_and_the_app_reads_them(preset):
    env = _env(dv.recording_preset_config(preset))
    written = {k: v for k, v in env.items() if k.startswith("AUDIT_MAX_")}
    assert written == EXPECTED[preset]
    assert "SETTINGS_LOCKED_KEYS" not in env
    settings = Settings(**{k.lower(): v for k, v in written.items()})
    assert ap.env_problems(settings) == []
    limits = ap.env_limits(settings)
    for key, name in ap.ENV_NAMES.items():
        assert limits[key] == written.get(name, "full")


def test_the_presets_match_the_panels_within_full_limits():
    from app.api.recording_levels_router import PRESETS
    for name, levels in PRESETS.items():
        assert {ap.ENV_NAMES[k].lower(): v for k, v in levels.items()} == dv.RECORDING_PRESETS[name]


def test_locking_adds_the_levels_group_and_keeps_what_was_locked():
    assert dv.recording_preset_config("minimal", True)["settings_locked_keys"] == "audit_levels"
    assert dv.recording_preset_config("full", True, "rate_limits")["settings_locked_keys"] == "rate_limits,audit_levels"
    assert dv.recording_preset_config("full", True, "audit_levels")["settings_locked_keys"] == "audit_levels"
    assert dv.recording_preset_config("full", False, "rate_limits")["settings_locked_keys"] == "rate_limits"
    env = _env(dv.recording_preset_config("standard", True))
    assert env["SETTINGS_LOCKED_KEYS"] == "audit_levels"
    with pytest.raises(ValueError):
        dv.recording_preset_config("everything")


def _tool(tmp_path, monkeypatch):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(tool, "_resolve_setup_image", lambda *a, **k: "dockvault-vault:latest")
    return tool


def test_the_flags_answer_setup_without_a_prompt(tmp_path, monkeypatch):
    args = argparse.Namespace(non_interactive=True, server_name="vault.example.com",
                              admin_password="Strong-Pass-1234", recording_preset="standard",
                              lock_recording_levels=True)
    got = _tool(tmp_path, monkeypatch)._collect_setup_config(args)
    assert got["audit_max_ip"] == "shortened" and got["settings_locked_keys"] == "audit_levels"
    plain = _tool(tmp_path, monkeypatch)._collect_setup_config(argparse.Namespace(
        non_interactive=True, server_name="vault.example.com", admin_password="Strong-Pass-1234"))
    assert plain["audit_max_ip"] == "full" and plain["settings_locked_keys"] is None
    parsed = dv.build_parser().parse_args(["setup", "--recording-preset", "minimal", "--lock-recording-levels"])
    assert (parsed.recording_preset, parsed.lock_recording_levels) == ("minimal", True)


@pytest.mark.parametrize("lock", [False, True])
def test_setup_asks_until_it_gets_a_preset_then_whether_to_lock(tmp_path, monkeypatch, lock):
    # After the names, how much memory (7: as shipped). The last answers the free space the storage volume keeps, asked
    # after the preset: blank, the default.
    answers = iter(["vault.example.com", "admin", "admin@example.com", "7", "everything", "Minimal", ""])
    asked, confirmed = [], []

    def ask(prompt, pal, default=None):
        asked.append(prompt)
        return next(answers)

    def confirm(prompt, pal, default=True):
        confirmed.append(prompt)
        return lock if "no one can record less" in prompt else False

    monkeypatch.setattr(dv, "ask", ask)
    monkeypatch.setattr(dv, "ask_secret", lambda prompt, pal: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", confirm)
    monkeypatch.setattr(dv, "prompt_free_port", lambda pal, label, default: default)
    got = _tool(tmp_path, monkeypatch)._collect_setup_config(argparse.Namespace(non_interactive=False))
    assert [p for p in asked if p.startswith("Recording preset")] == ["Recording preset (full / standard / minimal)"] * 2
    assert len([p for p in confirmed if "no one can record less" in p]) == 1
    assert asked[-1].startswith("Free space the storage volume keeps") and next(answers, None) is None
    assert got["min_free_space_gb"] is None
    assert got["audit_max_names"] == "none"
    assert got["settings_locked_keys"] == ("audit_levels" if lock else None)


def test_a_vault_that_keeps_no_addresses_is_asked_for_and_written(tmp_path, monkeypatch):
    # Default: nothing is written, and the .env is the one setup always wrote.
    assert "KEEP_NO_ADDRESSES" not in _env(dv.recording_preset_config("full"))
    args = argparse.Namespace(non_interactive=True, server_name="vault.example.com",
                              admin_password="Strong-Pass-1234", keep_no_addresses=True)
    got = _tool(tmp_path, monkeypatch)._collect_setup_config(args)
    assert got["keep_no_addresses"] == "true"
    env = _env({"keep_no_addresses": got["keep_no_addresses"]})
    assert env["KEEP_NO_ADDRESSES"] == "true"
    # Kept when a .env is written again over a fresh set of volumes.
    assert dv.new_set_config(env, "prefix-2", "dep-2")["keep_no_addresses"] == "true"
    parsed = dv.build_parser().parse_args(["setup", "--keep-no-addresses"])
    assert parsed.keep_no_addresses is True and dv.build_parser().parse_args(["setup"]).keep_no_addresses is None


@pytest.mark.parametrize("answer", [False, True])
def test_setup_explains_keeping_no_addresses_and_asks_with_no_as_the_default(tmp_path, monkeypatch, capsys, answer):
    answers = iter(["vault.example.com", "admin", "admin@example.com", "7", "full", ""])
    asked = []

    def confirm(prompt, pal, default=True):
        if "KEEP_NO_ADDRESSES" in prompt:
            asked.append(default)
            return answer
        return False

    monkeypatch.setattr(dv, "ask", lambda prompt, pal, default=None: next(answers))
    monkeypatch.setattr(dv, "ask_secret", lambda prompt, pal: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", confirm)
    monkeypatch.setattr(dv, "prompt_free_port", lambda pal, label, default: default)
    got = _tool(tmp_path, monkeypatch)._collect_setup_config(argparse.Namespace(non_interactive=False))
    assert asked == [False] and got["keep_no_addresses"] == ("true" if answer else None)
    assert "no record says which network" in capsys.readouterr().out


@pytest.mark.parametrize("line,named", [
    ("KEEP_NO_ADRESSES=true", "KEEP_NO_ADRESSES"), ("KEEP_NO_ADDRESS=true", "KEEP_NO_ADDRESS"),
    ("KEEPS_NO_ADDRESSES=true", "KEEPS_NO_ADDRESSES"), ("KEEP-NO-ADDRESSES=true", "KEEP-NO-ADDRESSES"),
    ("NO_ADDRESSES=true", "NO_ADDRESSES"), ("export KEEP_NO_IP_ADDRESSES=1", "KEEP_NO_IP_ADDRESSES"),
    ("keep_no_addresses=true", "keep_no_addresses"), ("Keep_No_Adresses = true", "Keep_No_Adresses"),
    ("KEEP_NO_ADRESSES: true", "KEEP_NO_ADRESSES"),
])
def test_a_line_of_env_nearly_named_so_is_told_of_at_every_start(tmp_path, capsys, line, named):
    """The vault ignores a name it does not know, in silence: this one would leave the addresses it was to keep out."""
    assert dv.nearly_keep_no_addresses("A=1\n%s\n" % line) == [named]
    (tmp_path / ".env").write_text("A=1\n%s\n" % line, encoding="utf-8")
    dv.DockVault(dv.Palette(False), root=str(tmp_path))._note_a_misspelt_no_addresses()
    said = " ".join(capsys.readouterr().out.split())
    assert "WARNING: .env has a line %s: " % named in said
    if named == "keep_no_addresses":
        assert said.endswith("write it in capitals, as .env.example does.")
    else:
        assert "KEEP_NO_ADDRESSES=true. As it stands it keeps them" in said


def test_no_other_settings_name_is_taken_for_it(tmp_path, capsys):
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    set_out = "\n".join(line.lstrip("# ") for line in example.splitlines())
    assert "KEEP_NO_ADDRESSES=" in set_out and dv.nearly_keep_no_addresses(set_out) == []
    (tmp_path / ".env").write_text("KEEP_NO_ADDRESSES=true\nKEEP_NO_ADRESSES=true\n# KEEP_NO_ADDRESS=1\n",
                                   encoding="utf-8")
    dv.DockVault(dv.Palette(False), root=str(tmp_path))._note_a_misspelt_no_addresses()
    said = " ".join(capsys.readouterr().out.split())
    assert said.count("WARNING") == 1 and "another line says so already" in said


def test_a_start_and_a_restart_both_look():
    import inspect
    recreate = inspect.getsource(dv.DockVault._recreate_stack)
    assert "self._note_a_misspelt_no_addresses()" in recreate
    callers = [name for name, f in vars(dv.DockVault).items()
               if callable(f) and "self._recreate_stack(" in inspect.getsource(f)]
    assert callers, "nothing starts the stack through _recreate_stack any more"
