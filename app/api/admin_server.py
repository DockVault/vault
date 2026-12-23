"""The administration's own process, where a deployment serves the administration on demand only
(ADMIN_SURFACE=on_demand).

The vault's launcher (run_combined.py) starts it when the server's operator asks for it from the host (python -m
app.core.host_operator admin-surface start --minutes N), with the run's id and its end in its environment, and stops it
when asked or when its time is up (app/core/admin_on_demand.py). It serves every route of the web app, the
administration's included, on ADMIN_API_PORT, on every address of the container (a port the host publishes on its
loopback arrives at the container's network address, never at its loopback), to the networks ADMIN_ALLOWED_NETWORKS
lists only. The client address is the socket's peer: the launcher clears TRUSTED_PROXIES for it, so no X-Forwarded-For
stands in for the peer here.

It stops by itself at the run's end, with a kernel alarm behind that should it be wedged, and when its launcher says
so on its standard input (or its input ends). Its start and its end are app/api/api_server.py's lifespan for the
administration on demand: no start's database work, no background loop, the run's record opened before the port is
bound (app/core/admin_run.py).

Exit status: 0 once it served and stopped, or when it was stopped before it served; 2 when it refused to start (run by
hand, or a deployment that does not serve the administration on demand); 3 when its start failed before it served.
"""
import sys
import threading
import time

# The address the administration listens on inside the container.
LISTEN_HOST = "0.0.0.0"
# How long past the run's end the kernel's alarm lets it live, for a stop that closes its record.
ALARM_GRACE_SECONDS = 90
# How long uvicorn lets requests that are still open finish once it stops.
GRACEFUL_SECONDS = 5


def _refuse(message: str) -> int:
    print(f"The administration on demand did not start: {message}.", file=sys.stderr, flush=True)
    return 2


def _arm_alarm(run) -> None:
    """The kernel ends the process a while after the run's end, whatever the process is doing (where there is one)."""
    import signal
    alarm = getattr(signal, "alarm", None)
    if alarm is None:
        return
    alarm(max(1, int(run.until.timestamp() - time.time()) + ALARM_GRACE_SECONDS))


def _read_stops(stdin=None) -> threading.Thread:
    """The launcher's stop arrives on standard input ("stop <reason>"); the end of the input stops it too. Read from
    the process's first moment, before the web app is loaded, so a stop sent while it still starts is noted at once
    (admin_run.note_stop): the watcher then ends the server, and a start that has not opened the run's record opens
    nothing (admin_run.open_unless_stopped)."""
    from app.core import admin_on_demand, admin_run
    stdin = sys.stdin if stdin is None else stdin

    def read():
        try:
            for line in stdin:
                reason = admin_on_demand.stop_reason_of(line)
                if reason:
                    admin_run.note_stop(reason)
                    return
        except Exception:  # noqa: BLE001 -- an input that cannot be read is an input that ended
            pass
        admin_run.note_stop(admin_run.EXITED)

    thread = threading.Thread(target=read, name="admin-stop", daemon=True)
    thread.start()
    return thread


async def _watch(server, run, *, every: float = 0.5) -> None:
    """While the server runs: say it serves once its port is bound, note the run's end when it comes, and end the
    server as soon as a reason to stop was said (the launcher's word, the end of its input, the run's end, or its
    record found closed by a beat)."""
    import asyncio
    from app.core import admin_on_demand, admin_run
    said = False
    while not server.should_exit:
        if server.started and not said:
            said = admin_on_demand.write_serving(run.id, run.run_dir)
        if time.time() >= run.until.timestamp():
            admin_run.note_stop(admin_run.TIME_UP)
        if admin_run.stop_asked():
            server.should_exit = True
            return
        await asyncio.sleep(every)


async def _serve(server, run) -> None:
    import asyncio
    watcher = asyncio.ensure_future(_watch(server, run))
    try:
        await server.serve()
    finally:
        watcher.cancel()


STOPPED_BEFORE_SERVING = "The administration was stopped before it served: nothing was opened."


def main(argv=None) -> int:
    # Declared before the web app is imported: the app takes off, as it is imported, every route the process's surface
    # does not serve, and this process serves the administration.
    from app.core import surfaces
    surfaces.serve_as(surfaces.ADMIN)
    from app.core import admin_on_demand, admin_run
    run, why = admin_run.from_environment()
    if run is None:
        return _refuse(why)
    problem = admin_on_demand.run_dir_problem(run.run_dir)
    if problem:
        return _refuse(f"its run directory is not safe to use ({problem})")
    admin_run.serve(run)
    _read_stops()
    _arm_alarm(run)
    # The process's database pool at its least: it carries no transfers of its own beyond what an administrator does.
    # Never interactive: its standard input is the launcher's, so with an encrypted credential store and no way to
    # unlock it, the start fails at once and says so in its log, instead of waiting for a password.
    from app.core.config import bootstrap_entrypoint
    bootstrap_entrypoint("ADMIN", interactive=False)
    import app.api.api_server as api
    from app.core.config import settings
    problem = admin_run.start_problem(settings)
    if problem:
        return _refuse(problem.rstrip("."))
    if admin_run.stop_asked():
        print(STOPPED_BEFORE_SERVING, flush=True)
        return 0
    import asyncio
    import uvicorn
    from app.core import request_guard
    for warning in api._admin_access.warnings():
        print(f"WARNING: {warning}", flush=True)
    config = uvicorn.Config(api.app, lifespan="on", timeout_graceful_shutdown=GRACEFUL_SECONDS,
                            **api.uvicorn_options(host=LISTEN_HOST, port=settings.admin_api_port))
    server = uvicorn.Server(config)
    asyncio.run(_serve(server, run), loop_factory=request_guard.new_asyncio_loop)
    return 0 if server.started else 3


if __name__ == "__main__":
    sys.exit(main())
