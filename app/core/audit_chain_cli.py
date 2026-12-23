"""The host's command line for the audit chain: ``python -m app.core.audit_integrity <command>``, which
``dockvault.py audit`` runs in the web container (the ``accounts`` pattern).

    verify [--from H] [--to H] [--anchor dvchain1:...] [--no-key] [--json] [--old-key-file F]
    head
    acknowledge (--seqs ... | --failures | --rows ... | --late-rows H) (--read | --expect dvstate1:...)
    rekey [--old-key-file F | --old-key-stdin] [--accept-unverified-history] [--confirm-return]
          (--read | --expect dvstate1:... | --now)
    after-record [--discard [--from SEQ]] [--old-key-file F] [--confirm-unverified] (--read | --expect)
    accept-database-head [--old-key-file F] [--confirm NAME ...] [--no-reseal] (--read | --expect)
    accept-restore [--no-reseal] (--read | --expect)
    acknowledge-removed-before T --retention-days N (--read | --expect)
    unarchive [--from DAY] [--to DAY] (--read | --expect)
    compact
    retention [--set NAME=VALUE ...]

Every command but verify and head answers with one JSON line on standard output (dockvault.py reads it):
``{"ok": true, ...}`` or ``{"ok": false, "error": ...}``; what the app prints while it starts goes to standard
error. Exit codes: verify 0 clean, 1 failures or warnings, 2 cannot run; the others 0 done (or read), 2 refused; each
3 when the container has too little memory free for it and nothing was done, which ``--anyway`` passes over
(app/core/host_process.py).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys
from typing import Callable, Optional

from app.core.host_process import ANYWAY_HELP, NOT_ENOUGH_MEMORY_EXIT, no_room


def _ai():
    from app.core import audit_integrity
    return audit_integrity


class _NoRoom(Exception):
    """There is too little memory for the command; its answer."""


def _server(args):
    """Load the app's configuration and database as the server has them; the chain state of this process (the
    host tool, a separate process from the web server)."""
    refusal = no_room(args.anyway)
    if refusal is not None:
        raise _NoRoom(refusal)
    import app.api.api_server  # noqa: F401
    from app.core.database import _require_engine
    ai = _ai()
    st = ai.ChainState()
    st.process_kind = "host"
    return _require_engine(), st


def _old_key(args) -> Optional[bytes]:
    """The old chain key given to the host tool (--old-key-file or --old-key-stdin), as the key derived from
    the text, or None. Never put on a command line or into an environment."""
    from app.core import audit_chain_format as fmt
    text = None
    if getattr(args, "old_key_file", None):
        with open(args.old_key_file, "r", encoding="utf-8") as fh:
            text = fh.read()
    elif getattr(args, "old_key_stdin", False):
        text = sys.stdin.read()
    if text is None:
        return None
    text = text.strip()
    if not text:
        raise ValueError("the old key given is empty")
    return fmt.chain_key(text)


def _answer(run: Callable[[], dict]) -> int:
    """Run a host command; write its JSON answer."""
    out = sys.stdout
    try:
        with contextlib.redirect_stdout(sys.stderr):
            from app.core import audit_chain_host as host
            ai = _ai()
            try:
                done = run()
            except host.Refused as why:
                out.write(json.dumps({"ok": False, "error": str(why)}) + "\n")
                return 2
            except _NoRoom as why:
                out.write(json.dumps(why.args[0]) + "\n")
                return NOT_ENOUGH_MEMORY_EXIT
            except ai.ChainStopped as stop:
                out.write(json.dumps({"ok": False, "error": f"{stop.kind}: {stop}"}) + "\n")
                return 2
            except ai.ChainBusy:
                out.write(json.dumps({"ok": False, "error": "busy: the server is writing a seal; try again"}) + "\n")
                return 2
    except Exception as exc:  # noqa: BLE001
        out.write(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}) + "\n")
        return 2
    out.write(json.dumps({"ok": True, **done}, default=str) + "\n")
    return 0


def _phase(p) -> None:
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--read", action="store_true", help="read and say what would be written, with the state seen")
    g.add_argument("--expect", help="write, if the state is still the one the read printed (dvstate1:...)")


def _acknowledge(args) -> int:
    from app.core import audit_chain_format as fmt

    def run():
        from app.core import audit_chain_host as host
        engine, st = _server(args)
        if args.late_rows:
            return host.seal_late_rows(engine, st, fmt.parse_time_text(args.late_rows), expect=args.expect,
                                       read=args.read)
        try:
            seqs = [int(s) for s in (args.seqs or "").split(",") if s.strip()]
        except ValueError:
            raise host.Refused("--seqs takes seal numbers")
        rows = [row.strip() for row in (args.rows or "").split(",") if row.strip()]
        return host.acknowledge(engine, st, seqs=seqs, failures=args.failures, rows=rows, expect=args.expect,
                                read=args.read)
    return _answer(run)


def _rekey(args) -> int:
    def run():
        from app.core import audit_chain_recovery as recovery
        engine, st = _server(args)
        old = _old_key(args)
        return recovery.rekey(engine, st, old_key=old, accept_unverified=args.accept_unverified_history,
                              confirm_return=args.confirm_return, expect=args.expect, read=args.read,
                              one_step=args.now)
    return _answer(run)


def _after_record(args) -> int:
    def run():
        from app.core import audit_chain_recovery as recovery
        engine, st = _server(args)
        return recovery.after_record(engine, st, discard=args.discard, discard_from=args.from_seq,
                                     old_key=_old_key(args), confirm_unverified=args.confirm_unverified,
                                     expect=args.expect, read=args.read)
    return _answer(run)


def _accept_database_head(args) -> int:
    def run():
        from app.core import audit_chain_restore as restore
        engine, st = _server(args)
        return restore.accept_database_head(engine, st, old_key=_old_key(args), confirm=args.confirm or [],
                                             reseal=not args.no_reseal, expect=args.expect, read=args.read)
    return _answer(run)


def _accept_restore(args) -> int:
    def run():
        from app.core import audit_chain_restore as restore
        engine, st = _server(args)
        return restore.accept_restore(engine, st, reseal=not args.no_reseal, expect=args.expect, read=args.read)
    return _answer(run)


def _removed_before(args) -> int:
    from app.core import audit_chain_format as fmt

    def run():
        from app.core import audit_chain_external as external
        engine, st = _server(args)
        return external.acknowledge_removed_before(engine, st, fmt.parse_time_text(args.before),
                                                   retention_days=args.retention_days, expect=args.expect,
                                                   read=args.read)
    return _answer(run)


def _unarchive(args) -> int:
    def run():
        from app.core import audit_archive
        engine, st = _server(args)
        try:
            first = audit_archive._parse_day(args.from_day)
            last = audit_archive._parse_day(args.to_day)
        except ValueError:
            from app.core import audit_chain_host as host
            raise host.Refused("--from and --to take a day (YYYY-MM-DD)")
        try:
            return audit_archive.unarchive(engine, st, first, last, expect=args.expect, read=args.read)
        except audit_archive.NotVerified as nv:
            from app.core import audit_chain_host as host
            raise host.Refused(f"{nv.kind}: {nv}")
    return _answer(run)


def _compact(args) -> int:
    def run():
        from app.core import audit_archive
        engine, _st = _server(args)
        return audit_archive.compact(engine)
    return _answer(run)


def _retention(args) -> int:
    def run():
        from app.core import retention_report
        from app.core import settings_registry as registry
        from app.core.database import SessionLocal
        engine, st = _server(args)
        try:
            proposed = retention_report.parse_lines(args.set or [])
        except retention_report.Refused as why:
            from app.core import audit_chain_host as host
            raise host.Refused(str(why))
        registry.refresh(SessionLocal)
        ai = _ai()
        try:
            try:
                # Read under the chain lock, in one snapshot, as a host command's read phase does; nothing is
                # written.
                with ai.ChainWriter(engine, st, wait=30, writer="host", snapshot=True) as w:
                    out = retention_report.report(w.db, w.st, w.st.view, w.record or w.st.known_record(),
                                                  w.st.clock(), proposed)
            except (ai.ChainStopped, ai.ChainBusy) as why:
                # Sealing stopped, or the chain busy: the settings as the registry has them, and why.
                db = SessionLocal()
                try:
                    out = retention_report.report(db, ai.ChainState(), ai.View(), None, None, proposed)
                finally:
                    db.close()
                out["chain_unreadable"] = f"{type(why).__name__}: {why}"
        except retention_report.Refused as why:
            # A value of the wrong kind, found with the chain read or without it.
            from app.core import audit_chain_host as host
            raise host.Refused(str(why))
        return out
    return _answer(run)


def _verify(args) -> int:
    from app.core import audit_chain_format as fmt
    from app.core import audit_chain_verify as v
    out = sys.stdout
    refusal = no_room(args.anyway)
    if refusal is not None:
        # A report as JSON is read by a program, the head and the report as text by a person.
        print(json.dumps(refusal) if getattr(args, "json", False) else refusal["error"],
              file=out if getattr(args, "json", False) else sys.stderr)
        return NOT_ENOUGH_MEMORY_EXIT
    try:
        with contextlib.redirect_stdout(sys.stderr):
            import app.api.api_server  # noqa: F401 -- the configuration and the database, as the server has them
            from app.core.database import SessionLocal
            ai = _ai()
            st = ai.ChainState()
            db = SessionLocal()
            try:
                record = None
                if args.action == "head" or not getattr(args, "no_key", False):
                    # The head record that goes with the check's snapshot: both taken under the chain lock, which
                    # the server holds from each commit through its record write, so a seal it commits meanwhile
                    # is in both or in neither.
                    record = v.one_state_and_record(db, st)
                if args.action == "head":
                    report = v.verify(db, record=record, check_rows=False)
                elif getattr(args, "no_key", False):
                    # As an auditor off the server sees it: no key and no head record. With --anchor, the seals up
                    # to it are authenticated by their links, and a later change to an hour it covered is a warning.
                    report = v.verify(db, record=None, held={}, anchor=args.anchor,
                                      from_hour=fmt.parse_time_text(args.from_) if args.from_ else None,
                                      to_hour=fmt.parse_time_text(args.to) if args.to else None)
                else:
                    held = {k: c.key for k, c in st.keys_held().items()}
                    old = _old_key(args)
                    if old is not None:
                        held[fmt.key_id(old)] = old
                    report = v.verify(db, record=record, held=held, current_key_id=st.current_key().key_id,
                                      anchor=args.anchor,
                                      from_hour=fmt.parse_time_text(args.from_) if args.from_ else None,
                                      to_hour=fmt.parse_time_text(args.to) if args.to else None,
                                      key_shared=st.current_key().source == "encryption")
                    if record is None and report.seals:
                        report.add(v.FAILURE, "head-record-missing", f"no head record at {st.head_store().path}")
                    for kind, e in ai.open_failures(record).items():
                        if kind not in report.kinds(v.FAILURE):
                            report.add(v.FAILURE, kind, f"{e.get('message', '')} (first seen {e.get('first_seen')}, "
                                                        "not acknowledged)")
                    for kind, e in ai.open_warnings(record).items():
                        if kind not in report.kinds(v.WARNING):
                            report.add(v.WARNING, kind, f"{e.get('message', '')} (first seen {e.get('first_seen')}, "
                                                        "not acknowledged)")
                    mark = st.restore_mark()
                    if mark is not None and "restore-pending" not in report.kinds(v.WARNING):
                        report.add(v.WARNING, "restore-pending", "a restore of a backup is not finished: "
                                                                 + st.restore_step(report.key_id))
            finally:
                db.close()
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"cannot verify: {type(exc).__name__}: {exc}\n")
        if getattr(args, "json", False):
            out.write(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}) + "\n")
        return 2
    if getattr(args, "json", False):
        out.write(json.dumps({"ok": True, "head": report.head, "head_at": report.head_at, "key_id": report.key_id,
                              "seals": report.seals, "exit_code": report.exit_code,
                              "findings": [f.as_dict() for f in report.findings]}) + "\n")
    elif args.action == "head":
        out.write((report.head or "no seal yet") + "\n")
        return 0
    else:
        v._print_report(report, out)
    return report.exit_code


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.core.audit_integrity")
    sub = p.add_subparsers(dest="action")
    v = sub.add_parser("verify", help="verify the audit log's integrity chain and print the head")
    v.add_argument("--from", dest="from_", help="first hour to rebuild from its rows (YYYY-MM-DDTHH:00:00Z)")
    v.add_argument("--to", dest="to", help="hour to stop before")
    v.add_argument("--anchor", help="a head kept elsewhere (dvchain1:...)")
    v.add_argument("--no-key", dest="no_key", action="store_true",
                   help="check as an auditor holding no key and no head record would (with --anchor)")
    v.add_argument("--json", action="store_true", help="print the report as JSON")
    v.add_argument("--old-key-file", help="a file holding an earlier AUDIT_CHAIN_KEY, to check seals under it")
    v.add_argument("--old-key-stdin", action="store_true", help=argparse.SUPPRESS)
    sub.add_parser("head", help="print the head to keep elsewhere")
    a = sub.add_parser("acknowledge", help="acknowledge warnings (by seal), failures, rows, or late rows, as the host")
    a.add_argument("--seqs", default="", help="the warning seals to acknowledge, comma-separated")
    a.add_argument("--failures", action="store_true",
                   help="acknowledge every failure, and every warning kept by kind, not yet acknowledged")
    a.add_argument("--rows", default="", help="rows holding a value no release writes, by id, comma-separated")
    a.add_argument("--late-rows", help="seal the rows added to this sealed hour (YYYY-MM-DDTHH:00:00Z)")
    _phase(a)
    rk = sub.add_parser("rekey", help="move the chain to the current key, or accept its history without the old one")
    k = rk.add_mutually_exclusive_group()
    k.add_argument("--old-key-file", help="a file holding the AUDIT_CHAIN_KEY the chain is under")
    k.add_argument("--old-key-stdin", action="store_true", help="read that key from standard input")
    rk.add_argument("--accept-unverified-history", action="store_true",
                   help="write the key seal without the old key's proof (the old key is lost)")
    rk.add_argument("--confirm-return", action="store_true", help="return to a key the chain had left")
    g = rk.add_mutually_exclusive_group(required=True)
    g.add_argument("--read", action="store_true")
    g.add_argument("--expect")
    g.add_argument("--now", action="store_true",
                   help="write at once, forward with the old key's proof only (dockvault.py's own key change)")
    ar = sub.add_parser("after-record", help="accept, or discard, the seals after the head record")
    ar.add_argument("--discard", action="store_true", help="delete the seals no writer accepted")
    ar.add_argument("--from", dest="from_seq", type=int, help="the first seal to discard")
    ar.add_argument("--old-key-file", help="a file holding the key those seals are under")
    ar.add_argument("--old-key-stdin", action="store_true", help=argparse.SUPPRESS)
    ar.add_argument("--confirm-unverified", action="store_true",
                    help="accept a key seal written without its proof, which the operator wrote")
    _phase(ar)
    dh = sub.add_parser("accept-database-head", help="accept a database that lost seals, or a lost head record")
    dh.add_argument("--old-key-file", help="a file holding the key the database's chain ends under")
    dh.add_argument("--old-key-stdin", action="store_true", help=argparse.SUPPRESS)
    dh.add_argument("--confirm", action="append", help="confirm, by name, what the read phase asks to confirm")
    dh.add_argument("--no-reseal", action="store_true", help="do not seal again the cancels and values lost")
    _phase(dh)
    rs = sub.add_parser("accept-restore", help="finish a restore of a backup (dockvault.py restore)")
    rs.add_argument("--no-reseal", action="store_true", help="do not seal again the cancels and values lost")
    _phase(rs)
    rb = sub.add_parser("acknowledge-removed-before",
                        help="seal over rows a release without the chain removed by age (a rollback)")
    rb.add_argument("before", help="the removal's cutoff time (YYYY-MM-DDTHH:MM:SSZ)")
    rb.add_argument("--retention-days", type=int, required=True,
                    help="the AUDIT_LOG_RETENTION_DAYS the older release ran with")
    _phase(rb)
    ua = sub.add_parser("unarchive", help="restore archived days as rows")
    ua.add_argument("--from", dest="from_day", help="the first day (YYYY-MM-DD); the oldest by default")
    ua.add_argument("--to", dest="to_day", help="the last day (YYYY-MM-DD); the newest by default")
    _phase(ua)
    sub.add_parser("compact", help="VACUUM FULL of the audit tables (blocks audit writes while it runs)")
    rt = sub.add_parser("retention", help="how long records are kept, and a check of .env lines that change it")
    rt.add_argument("--set", action="append", metavar="NAME=VALUE",
                    help="a .env line to check (written by the host tool, never here)")
    for command in sub.choices.values():
        command.add_argument("--anyway", action="store_true", help=ANYWAY_HELP)
    args = p.parse_args(argv)
    handlers = {"acknowledge": _acknowledge, "rekey": _rekey, "after-record": _after_record,
                "accept-database-head": _accept_database_head, "accept-restore": _accept_restore,
                "acknowledge-removed-before": _removed_before, "unarchive": _unarchive, "compact": _compact,
                "retention": _retention}
    if args.action in handlers:
        return handlers[args.action](args)
    if args.action not in ("verify", "head"):
        p.print_help()
        return 2
    return _verify(args)
