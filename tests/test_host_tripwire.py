"""The detection tool the host runs in the web container (python -m app.core.host_tripwire test).

It sends each detector's self-test (or the one named) out every way a detection goes and answers, as one JSON line,
what became of each output. The self-tests run through the harness of test_tripwire.py (a file-backed SQLite
database of the tables they write); dockvault.py's side is in test_dockvault_tripwire.py.
"""
import json

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import email_actions, host_tripwire, tripwire  # noqa: E402
from app.core.host_operator import STILL_STARTING, _Answer  # noqa: E402
from app.core.models import AuditLog, SecurityAlert  # noqa: E402
from test_tripwire import DETECTOR, _rows, db_factory, wired  # noqa: E402,F401

pytestmark = pytest.mark.unit

TESTED = DETECTOR._replace(self_test={"event": "test_detector_self_test", "decoy_id": "self-test-decoy"})


@pytest.fixture
def tested(wired, monkeypatch):
    """The harness with the test detector given a self-test, beside the app's own detectors, and a mail server that
    takes every email."""
    monkeypatch.setitem(tripwire.DETECTORS, TESTED.id, TESTED)
    tripwire.load_detectors()

    def accepted(db, key, *, recipient, action_context=None, **kw):
        wired["sent"]["emails"].append((key, recipient, action_context))
        return True
    monkeypatch.setattr(email_actions, "send_action_email", accepted)
    return wired


def test_each_detector_is_tested_once_and_each_output_reported(tested):
    answer = host_tripwire.test()

    assert answer["ok"] is True and answer["reached"] is True
    assert answer["outputs"] == list(tripwire.OUTPUTS)
    ids = [r["detector"] for r in answer["detectors"]]
    assert ids == sorted(tripwire.DETECTORS) and {"heartbeat", TESTED.id} <= set(ids)
    rows, alerts = _rows(tested["db"], AuditLog), _rows(tested["db"], SecurityAlert)
    assert sorted(r.resource_id for r in rows) == ids and {r.action for r in rows} == {tripwire.SELF_TEST}
    for result in answer["detectors"]:
        assert result["outputs"] == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE), result
        assert result["label"] == tripwire.DETECTORS[result["detector"]].label
        assert result["alert_new"] is True and result["emails"] == 1
        assert result["row_id"] in {str(r.id) for r in rows} and result["alert_id"] in {str(a.id) for a in alerts}
    # One email for each detector, to the one active administrator with an address.
    assert [key for key, _, _ in tested["sent"]["emails"]] == [tripwire.EMAIL_ACTION] * len(ids)
    assert json.loads(json.dumps(answer)) == answer


def test_one_detector_named_is_the_only_one_tested(tested):
    answer = host_tripwire.test("heartbeat")
    assert [r["detector"] for r in answer["detectors"]] == ["heartbeat"]
    assert [r.resource_id for r in _rows(tested["db"], AuditLog)] == ["heartbeat"]


def test_an_unknown_detector_is_refused_and_nothing_is_sent(tested):
    with pytest.raises(_Answer) as refused:
        host_tripwire.test("no_such_detector")
    assert refused.value.code == 2 and refused.value.obj["ok"] is False
    assert "no_such_detector" in refused.value.obj["error"] and "heartbeat" in refused.value.obj["error"]
    assert _rows(tested["db"], AuditLog) == [] and tested["sent"]["emails"] == []


def test_an_output_that_failed_is_reported_and_the_run_is_not_reached(tested, monkeypatch):
    def down(*args, **kwargs):
        raise RuntimeError("down")
    monkeypatch.setattr(tripwire, "_raise_alert", down)

    answer = host_tripwire.test()

    assert answer["ok"] is True and answer["reached"] is False
    for result in answer["detectors"]:
        assert result["outputs"]["alert"] == tripwire.FAILED
        assert result["outputs"]["audit_row"] == result["outputs"]["email"] == tripwire.DONE


def test_an_email_no_one_took_is_reported_and_does_not_fail_the_run(tested, monkeypatch):
    monkeypatch.setattr(email_actions, "send_action_email", lambda db, key, **kw: False)
    answer = host_tripwire.test(TESTED.id)
    (result,) = answer["detectors"]
    assert result["outputs"]["email"] == tripwire.SKIPPED and result["emails"] == 0
    assert answer["reached"] is True


def test_a_detector_without_a_self_test_is_reported_failed_and_the_others_still_run(tested, monkeypatch):
    monkeypatch.setitem(tripwire.DETECTORS, "plain_detector", DETECTOR._replace(id="plain_detector"))
    answer = host_tripwire.test()
    by_id = {r["detector"]: r for r in answer["detectors"]}
    assert by_id["plain_detector"]["error"] == "it has no self-test"
    assert by_id["plain_detector"]["outputs"] == dict.fromkeys(tripwire.OUTPUTS, tripwire.FAILED)
    assert by_id[TESTED.id]["outputs"] == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    assert answer["reached"] is False


# --------------------------------------------------------------------------- the tool's run

def test_nothing_is_sent_while_the_vault_is_still_starting(monkeypatch):
    import contextlib
    from app.core import database
    sent = []
    monkeypatch.setattr(host_tripwire, "load_the_stored_settings", lambda: None)
    monkeypatch.setattr(host_tripwire, "schema_ready", lambda db: False)
    monkeypatch.setattr(database, "get_db_context", lambda: contextlib.nullcontext(object()))
    monkeypatch.setattr(host_tripwire, "test", lambda detector_id=None: sent.append(detector_id))

    with pytest.raises(_Answer) as refused:
        host_tripwire._run(host_tripwire.build_parser().parse_args(["test"]))

    assert refused.value.code == 2 and refused.value.obj == {"ok": False, "starting": True, "error": STILL_STARTING}
    assert sent == []


def test_the_run_tests_once_the_start_is_done(monkeypatch):
    import contextlib
    from app.core import database
    asked = []
    monkeypatch.setattr(host_tripwire, "load_the_stored_settings", lambda: asked.append("settings"))
    monkeypatch.setattr(host_tripwire, "schema_ready", lambda db: True)
    monkeypatch.setattr(database, "get_db_context", lambda: contextlib.nullcontext(object()))
    monkeypatch.setattr(host_tripwire, "test", lambda detector_id=None: {"ok": True, "detector": detector_id})

    with pytest.raises(_Answer) as done:
        host_tripwire._run(host_tripwire.build_parser().parse_args(["test", "--detector", "heartbeat"]))

    assert done.value.code == 0 and done.value.obj == {"ok": True, "detector": "heartbeat"}
    assert asked == ["settings"]


def _last_line(capsys):
    out = capsys.readouterr().out
    return json.loads([line for line in out.splitlines() if line.strip()][-1])


def test_the_answer_is_the_last_line_whatever_happens(monkeypatch, capsys):
    monkeypatch.setattr(host_tripwire, "_wait_for_background_work", lambda started: None)

    def answered(args):
        print("something the app printed")           # goes to standard error
        raise _Answer({"ok": True, "reached": True, "detectors": []}, 0)
    monkeypatch.setattr(host_tripwire, "_run", answered)
    assert host_tripwire.run(["test"]) == 0
    out = capsys.readouterr()
    assert out.out.strip() == json.dumps({"ok": True, "reached": True, "detectors": []})
    assert "something the app printed" in out.err

    def broken(args):
        raise RuntimeError("the database is out of reach")
    monkeypatch.setattr(host_tripwire, "_run", broken)
    assert host_tripwire.run(["test"]) == 1
    assert _last_line(capsys) == {"ok": False, "error": "The detection tool stopped before it could answer."}


def test_arguments_that_do_not_read_are_refused_in_words(capsys):
    assert host_tripwire.run(["send"]) == 2
    answer = _last_line(capsys)
    assert answer["ok"] is False and answer["error"].startswith("The arguments do not read")
    assert host_tripwire.run(["--help"]) == 0
    assert _last_line(capsys) == {"ok": True}
