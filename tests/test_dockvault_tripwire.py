"""`dockvault.py tripwire test`: each detector's self-test, run through the detection tool inside the deployment's web
container (python -m app.core.host_tripwire test).

Offline: the container is replaced by a stand-in that records what it was asked and answers as the tool does. What
must hold: the menu and the command exist; a detector's id is checked before the container is asked anything; each
output of each self-test is printed with what became of it; an output that failed, a refusal or no answer ends with
status 1; text from the server cannot act on the terminal; the tool runs in the web service of either layout.
test_host_tripwire.py covers the tool itself.
"""
import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_tripwire_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

OUTPUTS = ("stderr", "audit_row", "alert", "signal", "email")


def _result(detector="heartbeat", label="A server process stopped beating", **states):
    outputs = dict.fromkeys(OUTPUTS, "done")
    outputs.update(states)
    return {"detector": detector, "label": label, "outputs": outputs, "alert_new": True, "emails": 2,
            "row_id": "0d0c6f4e-6a5e-4f1e-9d4c-0a1b2c3d4e5f", "alert_id": "5b3c2a1d-0e9f-4a8b-9c7d-6e5f4a3b2c1d"}


def _answer(*results, reached=True):
    return {"ok": True, "reached": reached, "outputs": list(OUTPUTS), "detectors": list(results)}


class _Tool:
    """Stands in for the detection tool in the container: records each call, answers what it was given."""

    def __init__(self, answer):
        self.calls = []
        self.answer = answer

    def __call__(self, *tool_args):
        self.calls.append(list(tool_args))
        return self.answer


class _Proc:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@pytest.fixture
def app():
    return dv.DockVault(dv.Palette(False))


def _args(*argv):
    return dv.build_parser().parse_args(["tripwire", *argv])


def test_the_menu_and_the_command_exist():
    assert dv.MENU[-1][0] == "tripwire"
    assert all(ord(ch) < 128 for ch in dict(dv.MENU)["tripwire"]), "menu labels stay ASCII"
    args = _args("test", "--detector", "heartbeat", "--non-interactive")
    assert (args.tripwire_action, args.detector, args.non_interactive) == ("test", "heartbeat", True)
    assert _args().tripwire_action is None
    assert [key for key, _ in dv.TRIPWIRE_OUTPUTS] == list(OUTPUTS)


def test_each_output_of_each_self_test_is_printed(app, monkeypatch, capsys):
    tool = _Tool(_answer(_result(), _result("test_detector", "A test detector", alert="done")))
    monkeypatch.setattr(app, "_run_tripwire_tool", tool)

    app.tripwire(_args("test", "--non-interactive"))

    assert tool.calls == [["test"]]
    out = capsys.readouterr().out
    assert "A server process stopped beating (heartbeat)" in out and "A test detector (test_detector)" in out
    for _key, what in dv.TRIPWIRE_OUTPUTS:
        assert len([line for line in out.splitlines() if line.startswith("    " + what + " ")]) == 2, what
    assert out.count("done (2 sent)") == 2
    assert "audit row 0d0c6f4e-6a5e-4f1e-9d4c-0a1b2c3d4e5f; alert 5b3c2a1d-0e9f-4a8b-9c7d-6e5f4a3b2c1d" in out
    assert "Every output was reached" in out


def test_one_detector_is_named_to_the_tool(app, monkeypatch, capsys):
    tool = _Tool(_answer(_result()))
    monkeypatch.setattr(app, "_run_tripwire_tool", tool)
    app.tripwire(_args("test", "--detector", "heartbeat", "--non-interactive"))
    assert tool.calls == [["test", "--detector", "heartbeat"]]


@pytest.mark.parametrize("detector", ["Heartbeat", "a", "heart beat", "--help", "x" * 41, "heartbeat;id"])
def test_a_detector_id_out_of_form_is_refused_before_the_container_is_asked(app, monkeypatch, detector):
    tool = _Tool(_answer(_result()))
    monkeypatch.setattr(app, "_run_tripwire_tool", tool)
    with pytest.raises(SystemExit) as stopped:
        app.tripwire(_args("test", "--detector=" + detector, "--non-interactive"))
    assert stopped.value.code == 1 and tool.calls == []


def test_an_output_that_failed_is_marked_and_ends_with_status_1(app, monkeypatch, capsys):
    tool = _Tool(_answer(_result(alert="failed", signal="skipped"), reached=False))
    monkeypatch.setattr(app, "_run_tripwire_tool", tool)
    with pytest.raises(SystemExit) as stopped:
        app.tripwire(_args("test", "--non-interactive"))
    assert stopped.value.code == 1
    out = capsys.readouterr().out
    assert "the security alerts" in out and "FAILED" in out and "skipped" in out
    assert "Every output was reached" not in out and "an output of a self-test failed" in out


def test_an_answer_that_does_not_say_every_output_was_reached_is_not_taken_as_reached(app, monkeypatch, capsys):
    answer = _answer(_result())
    del answer["reached"]
    monkeypatch.setattr(app, "_run_tripwire_tool", _Tool(answer))
    with pytest.raises(SystemExit) as stopped:
        app.tripwire(_args("test", "--non-interactive"))
    assert stopped.value.code == 1


def test_an_email_no_one_took_is_said_and_is_not_a_failure(app, monkeypatch, capsys):
    result = dict(_result(email="skipped"), emails=0)
    monkeypatch.setattr(app, "_run_tripwire_tool", _Tool(_answer(result)))
    app.tripwire(_args("test", "--non-interactive"))
    out = capsys.readouterr().out
    assert "not sent: no active administrator with an address took it (is mail set up?)" in out
    assert "Every output was reached" in out


def test_a_repeat_alert_is_said_to_be_counted_on_the_one_open(app, monkeypatch, capsys):
    result = dict(_result(), alert_new=False)
    monkeypatch.setattr(app, "_run_tripwire_tool", _Tool(_answer(result)))
    app.tripwire(_args("test", "--non-interactive"))
    assert "done (counted on its alert already open)" in capsys.readouterr().out


def test_a_refusal_stops_with_its_reason(app, monkeypatch, capsys):
    tool = _Tool({"ok": False, "error": "No detector has the id nope. The detectors: heartbeat. Nothing was sent."})
    monkeypatch.setattr(app, "_run_tripwire_tool", tool)
    with pytest.raises(SystemExit) as stopped:
        app.tripwire(_args("test", "--detector", "nope", "--non-interactive"))
    assert stopped.value.code == 1
    assert "No detector has the id nope" in capsys.readouterr().out


def test_nothing_to_do_is_asked_for_without_a_terminal(app, monkeypatch):
    tool = _Tool(_answer(_result()))
    monkeypatch.setattr(app, "_run_tripwire_tool", tool)
    with pytest.raises(SystemExit):
        app.tripwire(_args("--non-interactive"))
    assert tool.calls == []


def test_the_menu_runs_the_test_or_leaves_it(app, monkeypatch, capsys):
    tool = _Tool(_answer(_result()))
    monkeypatch.setattr(app, "_run_tripwire_tool", tool)
    monkeypatch.setattr("builtins.input", lambda *a: "q")
    app.tripwire(None)
    assert tool.calls == [] and "Nothing was sent" in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda *a: "1")
    app.tripwire(None)
    assert tool.calls == [["test"]]


def test_text_from_the_server_cannot_act_on_the_terminal(app, monkeypatch, capsys):
    result = _result(label="Stopped\x1b]0;owned\x07 \x1b[31mbeating")
    monkeypatch.setattr(app, "_run_tripwire_tool", _Tool(_answer(result)))
    app.tripwire(_args("test", "--non-interactive"))
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "Stopped" in out


def test_the_tool_runs_in_the_web_service_of_either_layout(app, monkeypatch):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    asked = []

    def run_dc(*argv, **kw):
        asked.append(argv)
        if argv[2] == "vault":
            return _Proc(1, "", "service \"vault\" is not running")
        return _Proc(0, "noise\n{\"ok\": true, \"reached\": true, \"detectors\": []}\n")

    monkeypatch.setattr(app, "_run_dc", run_dc)
    assert app._run_tripwire_tool("test") == {"ok": True, "reached": True, "detectors": []}
    assert [a[2] for a in asked] == ["vault", "vault-api"]
    assert asked[0][3:] == ("python", "-m", "app.core.host_tripwire", "test")


def test_no_answer_from_either_layout_stops_with_status_1(app, monkeypatch, capsys):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    monkeypatch.setattr(app, "_run_dc", lambda *argv, **kw: _Proc(1, "", "No module named app.core.host_tripwire"))
    with pytest.raises(SystemExit) as stopped:
        app._run_tripwire_tool("test")
    assert stopped.value.code == 1 and "0.38.0 or later" in capsys.readouterr().out


def test_the_data_inventory_says_what_the_command_prints_and_records():
    text = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    assert "**`python dockvault.py tripwire test`**" in text
    assert "`tripwire_self_test`" in text
