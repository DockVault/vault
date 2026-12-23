"""Each detector's self-test from the host, outside the web app.

Run inside the web container by ``dockvault.py tripwire test`` (docker compose exec), never over the network::

    python -m app.core.host_tripwire test                      every detector, one after the other
    python -m app.core.host_tripwire test --detector <id>      the one detector named

A self-test (app/core/tripwire.py, ``self_test``) sends the evidence the detector carries for it, made for the test
and never a real value, out every way a detection goes: the line on the error output, an audit row
(``tripwire_self_test``, so it shows on the Activity page), an alert of its own (info), the Activity page's live
signal for the row, and the locked email to every active administrator, sent before the answer. It is recorded as a
test, never as a detection, and neither an entry marked expected nor the email's cool-down holds it back.

This tool runs beside the server (docker compose exec), so its error output is its own: the container's log
(``docker logs``) never holds its lines. dockvault.py prints the tool's ``[tripwire]`` lines on the host's terminal.

The answer is one JSON object on standard output, its last line: for each detector, what became of each output
(``done``, ``skipped`` or ``failed``), whether its alert is new or was counted on the one already open, how many
emails the mail server took, and the ids of its audit row and alert; ``reached`` is true when no output of any
self-test failed. The exit status is 0 when the self-tests ran (whatever became of their outputs), 2 when it was
refused (an unknown detector, or a vault whose start is not done for this version: the answer's ``error`` says why),
and 1 when something unexpected stopped it (the answer says it stopped; what happened is on standard error).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys

from app.core.host_operator import (STILL_STARTING, _Answer, _answer, _refuse, _wait_for_background_work,
                                    load_the_stored_settings, schema_ready)

ACTIONS = ("test",)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _Answer({"ok": False, "error": f"The arguments do not read: {message}. Nothing was sent."}, 2)


def build_parser():
    p = _Parser(prog="python -m app.core.host_tripwire")
    p.add_argument("action", choices=ACTIONS)
    p.add_argument("--detector", help="test: the one detector to test, by its id (every detector by default)")
    from app.core import host_process
    p.add_argument("--anyway", action="store_true", help=host_process.ANYWAY_HELP)
    return p


def reported(result) -> dict:
    """What the answer says of one self-test (tripwire.SelfTested)."""
    return {"detector": result.detector, "label": result.label, "outputs": dict(result.outputs),
            "alert_new": result.alert_new, "emails": result.emails, "row_id": result.row_id,
            "alert_id": result.alert_id}


def test(detector_id=None) -> dict:
    """Each detector's self-test, or the one named; the answer. Refused (_refuse) for a detector that is not
    registered."""
    from app.core import tripwire
    detectors = tripwire.load_detectors()
    if detector_id is not None and detector_id not in detectors:
        _refuse(f"No detector has the id {tripwire._shown_key(detector_id)}. The detectors: "
                f"{', '.join(sorted(detectors))}. Nothing was sent.")
    results = []
    for one in ([detector_id] if detector_id is not None else sorted(detectors)):
        try:
            results.append(reported(tripwire.self_test(one)))
        except LookupError:
            # A detector with no self-test (a test of the app fails for one): said, and counted as not reached.
            detector = detectors[one]
            results.append({"detector": detector.id, "label": detector.label,
                            "outputs": dict.fromkeys(tripwire.OUTPUTS, tripwire.FAILED), "alert_new": None,
                            "emails": 0, "row_id": None, "alert_id": None, "error": "it has no self-test"})
    reached = all(state != tripwire.FAILED for r in results for state in r["outputs"].values())
    return {"ok": True, "reached": reached, "outputs": list(tripwire.OUTPUTS), "detectors": results}


def _run(args) -> None:
    from app.core import audit_privacy
    audit_privacy.require()
    load_the_stored_settings()
    from app.core.database import get_db_context
    with get_db_context() as db:
        if not schema_ready(db):
            _answer({"ok": False, "starting": True, "error": STILL_STARTING}, 2)
    _answer(test(args.detector))


def run(argv=None) -> int:
    """Do what was asked and print the answer as the last line on standard output; everything the web app
    prints on its way goes to standard error."""
    import threading
    answer = {"ok": False, "error": "The detection tool stopped before it could answer."}
    code = 1
    with contextlib.redirect_stdout(sys.stderr):
        try:
            args = None
            try:
                args = build_parser().parse_args(argv)
            except _Answer as refused:
                answer, code = refused.obj, refused.code
            except SystemExit as done:              # --help, said on standard error
                code = done.code if isinstance(done.code, int) else 2
                answer = {"ok": True} if code == 0 else {"ok": False, "error": "The arguments do not read."}
            from app.core import host_process
            refusal = host_process.no_room(args.anyway) if args is not None else None
            if refusal is not None:
                answer, code = refusal, host_process.NOT_ENOUGH_MEMORY_EXIT
            elif args is not None:
                # Sets up the configuration, the database and the cache, as the server does.
                import app.api.api_server as api  # noqa: F401
                started_before = set(threading.enumerate())
                try:
                    _run(args)
                except _Answer as done:
                    answer, code = done.obj, done.code
                finally:
                    # The Activity page's signals of the rows written, and anything else this run started.
                    _wait_for_background_work(started_before)
        except (Exception, SystemExit):  # noqa: BLE001 - whatever stopped it, the caller still gets one answer
            # Something nothing here expected (the database out of reach, say, or a start-up that refused this
            # container's configuration and exited): the answer above says the tool stopped, with exit status 1,
            # and what happened goes to standard error, never into it. As the account tool does (host_operator).
            import traceback
            traceback.print_exc()
    sys.stdout.write(json.dumps(answer) + "\n")
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    from app.core import host_process
    host_process.goes_first()
    sys.exit(run())
