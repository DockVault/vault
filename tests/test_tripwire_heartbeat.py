"""Each server process's detection heartbeat, and what /health makes of it (app/core/tripwire_heartbeat.py).

Redis is a stand-in that keeps each key's expiry on the test's own clock, so a key written with a lifetime lapses
when the clock passes it, as Redis would remove it. /health runs as the endpoint itself, with its subsystems'
checks replaced, and its body is compared byte for byte with what it answered before the heartbeat existed.
"""
import ast
import json
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()
from _async_run import run_coroutine  # noqa: E402 - the one loop helper; see tests/_async_run.py

from app.core import audit_catalog, audit_signal, email_actions, tripwire  # noqa: E402
from app.core import tripwire_heartbeat as hb  # noqa: E402
from app.core.admin_on_demand import BOOT_ENV  # noqa: E402
from app.core.models import AuditLog, RoleEnum, SecurityAlert, TripwireExpected, User  # noqa: E402
from app.services.security_monitor import SecurityMonitor  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

# What /health answered before the heartbeat existed, captured from that code: byte for byte the same now.
ALL_WELL = ('{"status":"healthy","database":"connected","redis":"connected","sftp":"disabled",'
            '"storage":"writable","schema":"complete"}')
ALL_WELL_SFTP = ('{"status":"healthy","database":"connected","redis":"connected","sftp":"listening",'
                 '"storage":"writable","schema":"complete"}')
REDIS_DOWN = ('{"status":"degraded","database":"connected","redis":"disconnected","sftp":"disabled",'
              '"storage":"writable","schema":"complete"}')

BOOT = "0123456789abcdef0123456789abcdef"     # the combined launcher's start id, as it writes one
SFTP_ID = hb.instance_for(hb.SFTP, {BOOT_ENV: BOOT})
# What the split profile's compose files set on the web container: its SFTP server runs in a container of its own.
MARK = "DOCKVAULT_SFTP_CONTAINER"
WEB_KEY = hb.key(hb.WEB, hb.INSTANCE)
SFTP_KEY = hb.key(hb.SFTP, SFTP_ID)


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class FakeRedis:
    """Keys with an expiry on the test's clock; ``down`` makes every command fail as an unreachable server's."""

    def __init__(self, clock):
        self.clock = clock
        self.store = {}
        self.writes = []
        self.reads = 0
        self.down = False

    def _live(self, name):
        item = self.store.get(name)
        if item is None:
            return None
        value, expires = item
        if expires is not None and self.clock() >= expires:
            del self.store[name]
            return None
        return value

    def set(self, name, value, ex=None):
        if self.down:
            raise ConnectionError("Redis is down")
        self.writes.append((name, value, ex))
        self.store[name] = (value, None if ex is None else self.clock() + ex)
        return True

    def exists(self, name):
        return 1 if self._live(name) is not None else 0

    def pipeline(self, transaction=True):
        return _Pipeline(self)

    def flushall(self):
        self.store.clear()


class _Pipeline:
    def __init__(self, redis):
        self.redis = redis
        self.names = []

    def exists(self, name):
        self.names.append(name)
        return self

    def execute(self):
        self.redis.reads += 1
        if self.redis.down:
            raise ConnectionError("Redis is down")
        return [self.redis.exists(name) for name in self.names]


class Untouchable:
    """A client that must not be used: what was asked of it is kept (the code under test swallows the error)."""

    def __init__(self):
        self.touched = []

    def __getattr__(self, name):
        self.touched.append(name)
        raise AssertionError(f"Redis was used ({name}) where nothing may be read or written")


@pytest.fixture
def beat_env(monkeypatch):
    """This process beating as the web server, under a clock of the test's, its reading started afresh, and each
    alert recorded where it would go out (tripwire.emit) instead of sent."""
    clock = Clock()
    monkeypatch.setattr(hb, "time", SimpleNamespace(time=clock, monotonic=clock))
    monkeypatch.setattr(hb, "WATCH", hb.Watch())
    monkeypatch.setattr(hb, "_web_beater", hb.Beater(hb.WEB, hb.INSTANCE))
    monkeypatch.setattr(hb, "_in_background", lambda fn: fn())
    alerts = []
    monkeypatch.setattr(tripwire, "emit", lambda detector, severity, evidence=None: alerts.append(
        (detector, severity, dict(evidence or {}))))
    monkeypatch.setenv(BOOT_ENV, BOOT)
    monkeypatch.delenv(MARK, raising=False)
    return SimpleNamespace(clock=clock, redis=FakeRedis(clock), alerts=alerts)


def _health(monkeypatch, probe, *, sftp="disabled", redis_up=True, within=60):
    """/health's body, as the bytes it would send, with every subsystem well but what the arguments say. ``within``: the
    seconds it waits for its reading of the heartbeats. The alerts go out inside that reading here, not on a thread of
    their own, and a busy machine may need longer for one than the second a server gives."""
    import app.api.api_server as S
    import app.core.health as H
    from app.core import database
    monkeypatch.setattr(S, "_HEALTH_HEARTBEAT_TIMEOUT", within)
    monkeypatch.setattr(S, "check_db_connection", lambda: True)
    monkeypatch.setattr(S, "redis_circuit_open", lambda: not redis_up)
    monkeypatch.setattr(S, "redis_probe_ping", lambda timeout: None)
    monkeypatch.setattr(H, "check_sftp_status", lambda: sftp)
    monkeypatch.setattr(H, "check_storage_status", lambda: "writable")
    monkeypatch.setattr(H, "check_schema_state", lambda: "complete")
    monkeypatch.setattr(database, "redis_probe_client", lambda: probe)
    return json.dumps(run_coroutine(S.health_check()), separators=(",", ":"))


def _degraded(body):
    return body.replace('"status":"healthy"', '"status":"degraded"', 1)


# --------------------------------------------------------------------------- a fresh heartbeat

@pytest.mark.parametrize("sftp, frozen", [("disabled", ALL_WELL), ("external", ALL_WELL.replace(
    '"disabled"', '"external"')), ("listening", ALL_WELL_SFTP)])
def test_a_fresh_heartbeat_changes_nothing(beat_env, monkeypatch, sftp, frozen):
    r = beat_env.redis
    for _ in range(6):      # six hours of beats and readings: every reading finds each heartbeat there
        assert hb.beat(hb.WEB, hb.INSTANCE, redis=r) and hb.beat(hb.SFTP, SFTP_ID, redis=r)
        for _ in range(4):
            assert _health(monkeypatch, r, sftp=sftp) == frozen
            beat_env.clock.advance(hb.BEAT_SECONDS / 4)
    assert beat_env.alerts == []
    assert r.reads == 24


def test_with_no_heartbeat_ever_written_health_still_answers_as_before_until_one_is_missing(beat_env, monkeypatch):
    # A process still starting has written nothing yet: it is waited for, not reported.
    assert _health(monkeypatch, beat_env.redis) == ALL_WELL
    beat_env.clock.advance(hb.GRACE_SECONDS - 1)
    assert _health(monkeypatch, beat_env.redis) == ALL_WELL
    assert beat_env.alerts == []


# --------------------------------------------------------------------------- a missing heartbeat

def test_a_missing_heartbeat_degrades_health_and_raises_one_alert(beat_env, monkeypatch):
    r, clock = beat_env.redis, beat_env.clock
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)        # the last beat: the thread that writes them stops here
    clock.advance(hb.TTL_SECONDS - 1)
    assert _health(monkeypatch, r) == ALL_WELL           # its key still lives
    clock.advance(2)
    assert r.exists(WEB_KEY) == 0                        # Redis removed it
    assert _health(monkeypatch, r) == ALL_WELL           # found absent once: not yet missing
    clock.advance(hb.GRACE_SECONDS - 1)
    assert _health(monkeypatch, r) == ALL_WELL
    clock.advance(1)
    assert _health(monkeypatch, r) == _degraded(ALL_WELL)
    for _ in range(20):                                  # every request after it: degraded, and no other alert
        clock.advance(30)
        assert _health(monkeypatch, r) == _degraded(ALL_WELL)
    assert beat_env.alerts == [("heartbeat", "warning", {"event": "web_heartbeat_missing"})]

    # It beats again: well again. It stops again: a second time, a second alert.
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert _health(monkeypatch, r) == ALL_WELL
    clock.advance(hb.TTL_SECONDS + 1)
    assert _health(monkeypatch, r) == ALL_WELL
    clock.advance(hb.GRACE_SECONDS)
    assert _health(monkeypatch, r) == _degraded(ALL_WELL)
    assert len(beat_env.alerts) == 2


def test_the_readme_says_how_long_after_its_last_beat_a_heartbeat_counts_as_missing():
    """The key lapses TTL_SECONDS after the last beat, and must then stay absent for GRACE_SECONDS: the README's
    split-layout paragraph gives both and their sum, not the lapse alone."""
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert (hb.TTL_SECONDS, hb.GRACE_SECONDS) == (70 * 60, 70 * 60)
    assert ("its heartbeat lapses 70 minutes after its last beat and counts as missing once it has stayed absent "
            "for 70 minutes more, about two hours and twenty minutes after that beat") in readme
    assert "stopped beating for longer than about 70 minutes" not in readme


def _at(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_health_names_no_reason_and_the_administrators_status_names_it_and_since_when(beat_env, monkeypatch):
    """/health is unauthenticated: it says degraded and nothing of why. The signed-in administrators' status says
    which server's heartbeat is missing, when it was last found and since when it is missing."""
    r, clock = beat_env.redis, beat_env.clock
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert _health(monkeypatch, r) == ALL_WELL
    seen = clock()
    assert hb.status("disabled", redis=r) == [{"server": "web", "state": "fresh", "last_seen": _at(seen),
                                               "missing_since": None}]
    clock.advance(hb.TTL_SECONDS + 1)
    assert _health(monkeypatch, r) == ALL_WELL
    assert hb.status("disabled", redis=r)[0]["state"] == "waiting"
    clock.advance(hb.GRACE_SECONDS)
    missing = clock()
    body = _health(monkeypatch, r)
    assert body == _degraded(ALL_WELL)
    assert sorted(json.loads(body)) == ["database", "redis", "schema", "sftp", "status", "storage"]
    assert not any(word in body for word in ("detection", "heartbeat", "web", "missing", "since"))
    clock.advance(600)
    assert hb.status("disabled", redis=r) == [{"server": "web", "state": "missing", "last_seen": _at(seen),
                                               "missing_since": _at(missing)}]
    # Asking the status is a reading like /health's: still one alert.
    assert beat_env.alerts == [("heartbeat", "warning", {"event": "web_heartbeat_missing"})]
    # Found again: fresh, and nothing missing.
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert hb.status("disabled", redis=r) == [{"server": "web", "state": "fresh", "last_seen": _at(clock()),
                                               "missing_since": None}]


def test_the_status_says_unknown_when_redis_cannot_be_read_and_nothing_where_nothing_is_read(beat_env, monkeypatch):
    r = beat_env.redis
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert hb.status("disabled", redis=r)[0]["state"] == "fresh"
    r.down = True
    assert hb.status("disabled", redis=r) == [{"server": "web", "state": "unknown", "last_seen": _at(beat_env.clock()),
                                               "missing_since": None}]
    assert hb.status("disabled", redis=None)[0]["state"] == "unknown"
    # A process that does not beat as the web server reads nothing, and says so.
    monkeypatch.setattr(hb, "_web_beater", None)
    assert hb.status("disabled", redis=r) == []


def test_the_status_route_is_for_an_interactive_administrator_and_says_whether_this_process_reads(beat_env,
                                                                                                monkeypatch):
    import inspect
    from app.api import tripwire_router as routes
    from app.api.user_management_api import require_interactive_admin
    route = next(rt for rt in routes.router.routes if getattr(rt, "path", "") == "/detection/status")
    assert route.methods == {"GET"}
    assert inspect.signature(routes.detection_status).parameters["current_user"].default.dependency is \
        require_interactive_admin
    import app.core.health as H
    monkeypatch.setattr(H, "check_sftp_status", lambda: "disabled")
    monkeypatch.setattr(hb, "status", lambda sftp, **kw: [{"server": "web", "state": "missing"}] if sftp == "disabled"
                        else None)
    assert routes.detection_status(current_user=None) == {"watched": True,
                                                         "heartbeats": [{"server": "web", "state": "missing"}]}
    monkeypatch.setattr(hb, "_web_beater", None)
    assert routes.detection_status(current_user=None)["watched"] is False


def test_the_sftp_servers_heartbeat_missing_beside_the_web_server_degrades_health_naming_it(beat_env, monkeypatch):
    r, clock = beat_env.redis, beat_env.clock
    for _ in range(2):
        assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)     # the web server beats on; the SFTP server never did
        assert _health(monkeypatch, r, sftp="listening") == ALL_WELL_SFTP
        clock.advance(hb.GRACE_SECONDS / 2)
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert _health(monkeypatch, r, sftp="listening") == _degraded(ALL_WELL_SFTP)
    assert beat_env.alerts == [("heartbeat", "warning", {"event": "sftp_heartbeat_missing"})]
    # Another container's SFTP server, or none: not this server's to answer for.
    assert _health(monkeypatch, r, sftp="external") == ALL_WELL.replace('"disabled"', '"external"')
    assert _health(monkeypatch, r, sftp="disabled") == ALL_WELL


def test_the_alert_goes_out_every_way_once(monkeypatch, capsys):
    """Through the real emit, against a database of the tables it writes: one audit row, one security alert, one
    email, however many requests find the heartbeat missing."""
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'heartbeat.db'}")
        try:
            for model in (User, AuditLog, SecurityAlert, TripwireExpected):
                model.__table__.create(engine)
            factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
            s = factory()
            s.add(User(username="admin1", password_hash="x", role=RoleEnum.ADMIN, is_active=True,
                       email="admin1@example.com"))
            s.commit()
            s.close()
            clock = Clock()
            monkeypatch.setattr(hb, "time", SimpleNamespace(time=clock, monotonic=clock))
            monkeypatch.setattr(hb, "WATCH", hb.Watch())
            monkeypatch.setattr(hb, "_web_beater", hb.Beater(hb.WEB, hb.INSTANCE))
            monkeypatch.setattr(hb, "_in_background", lambda fn: fn())
            monkeypatch.setattr(tripwire, "_session", factory)
            monkeypatch.setattr(tripwire, "_in_background", lambda fn: fn())
            monkeypatch.setattr(tripwire, "_last_email", {})
            emails, signals = [], []
            monkeypatch.setattr(audit_signal, "enqueue", lambda row_id, category: signals.append(category))
            monkeypatch.setattr(email_actions, "send_action_email",
                                lambda db, key, *, recipient, action_context=None, **kw: emails.append(
                                    (key, recipient["email"], action_context["change"])))
            monkeypatch.setattr(SecurityMonitor, "_broadcast_alert", lambda self, alert: None)
            r = FakeRedis(clock)
            capsys.readouterr()

            _health(monkeypatch, r)
            clock.advance(hb.GRACE_SECONDS)
            for _ in range(10):
                assert _health(monkeypatch, r) == _degraded(ALL_WELL)
                clock.advance(30)

            s = factory()
            rows = s.query(AuditLog).all()
            alerts = s.query(SecurityAlert).all()
            s.close()
        finally:
            engine.dispose()
    assert [(row.action, row.resource_id, row.details) for row in rows] == [
        (tripwire.HEARTBEAT_MISSING, "heartbeat",
         {"detector": "heartbeat", "severity": "warning", "event": "web_heartbeat_missing"})]
    assert [(a.event_type, a.severity) for a in alerts] == [("tripwire_heartbeat", "warning")]
    assert hb.DETECTOR.meaning in alerts[0].message
    assert signals == ["security"]
    assert [(key, to) for key, to, _ in emails] == [(tripwire.EMAIL_ACTION, "admin1@example.com")]
    assert "web_heartbeat_missing" in emails[0][2]
    lines = [line for line in capsys.readouterr().err.splitlines() if line.startswith(tripwire.LINE_PREFIX)]
    (record,) = [json.loads(line[len(tripwire.LINE_PREFIX):]) for line in lines]
    assert (record["detector"], record["action"], record["evidence"], record["refused"]) == (
        "heartbeat", tripwire.HEARTBEAT_MISSING, {"event": "web_heartbeat_missing"}, 0)


# --------------------------------------------------------------------------- what is not a missing heartbeat

def test_a_process_that_keeps_beating_is_never_missing_whatever_redis_does(beat_env):
    """Hourly beats for six hours, a reading every minute; Redis restarts empty twice (once just before a beat is
    due) and a beat fails once, its write tried again a minute later."""
    r, clock = beat_env.redis, beat_env.clock
    beater = hb.Beater(hb.WEB, hb.INSTANCE, redis=r)
    next_beat = 0
    for minute in range(6 * 60):
        if minute in (30, 4 * 60 - 1):
            r.flushall()
        if minute >= next_beat:
            r.down = minute == 2 * 60
            ok = beater.turn()
            r.down = False
            next_beat = minute + beater.wait_after(ok) // 60
        assert hb.watch("listening", redis=r) is False, minute
        if minute % 60 == 0:
            assert hb.beat(hb.SFTP, SFTP_ID, redis=r)
        clock.advance(60)
    assert beat_env.alerts == []
    assert beater.beats == 6


def test_redis_down_is_handled(beat_env, monkeypatch):
    r = beat_env.redis
    untouched = Untouchable()
    # The breaker is open: /health answers as it always did, and touches no Redis, for a reading or anything else.
    assert _health(monkeypatch, untouched, redis_up=False) == REDIS_DOWN
    # The probe answered but the reading fails: a reading that could not be made is not a finding.
    r.down = True
    assert _health(monkeypatch, r) == ALL_WELL
    r.down = False
    # No probe client at all: the same, and the server's own client is not asked instead.
    monkeypatch.setattr(hb, "_main_client", lambda: untouched)
    assert _health(monkeypatch, None) == ALL_WELL
    # With the breaker open and no client given, nothing raises and nothing is written or read.
    monkeypatch.setattr(hb, "_breaker_open", lambda: True)
    assert hb.beat(hb.WEB, hb.INSTANCE) is False
    assert hb.watch("listening") is False
    assert untouched.touched == [] and r.reads == 1 and r.writes == []
    # A client that fails on every command: a beat says so, and nothing reaches the caller.
    monkeypatch.setattr(hb, "_breaker_open", lambda: False)
    r.down = True
    monkeypatch.setattr(hb, "_main_client", lambda: r)
    assert hb.beat(hb.WEB, hb.INSTANCE) is False
    assert hb.watch("listening") is False
    assert beat_env.alerts == []


def test_an_outage_starts_the_wait_over_and_never_alerts_twice(beat_env, monkeypatch):
    r, clock = beat_env.redis, beat_env.clock
    _health(monkeypatch, r)                                       # absent from here on
    clock.advance(hb.GRACE_SECONDS - 60)
    assert _health(monkeypatch, r, redis_up=False) == REDIS_DOWN  # Redis goes away (it may lose every key)...
    clock.advance(60)
    assert _health(monkeypatch, r) == ALL_WELL                    # ...so the wait starts over when it is back
    clock.advance(hb.GRACE_SECONDS - 1)
    assert _health(monkeypatch, r) == ALL_WELL
    clock.advance(1)
    assert _health(monkeypatch, r) == _degraded(ALL_WELL)
    assert len(beat_env.alerts) == 1
    # Missing, then an outage, then still missing: waited for again, and not alerted again.
    assert _health(monkeypatch, r, redis_up=False) == REDIS_DOWN
    clock.advance(hb.GRACE_SECONDS)
    assert _health(monkeypatch, r) == ALL_WELL
    clock.advance(hb.GRACE_SECONDS)
    assert _health(monkeypatch, r) == _degraded(ALL_WELL)
    assert len(beat_env.alerts) == 1


def test_a_reading_that_runs_long_does_not_hold_health(beat_env, monkeypatch):
    import app.api.api_server as S
    release = threading.Event()

    class Slow(FakeRedis):
        def pipeline(self, transaction=True):
            release.wait(60)
            return super().pipeline(transaction)

    # The reading is held until health has answered (a minute at most): health that waited for it would wait that
    # long. The wait health gives the reading is read as it gives it; the clock only catches health held some other
    # way, with seconds to spare on a host as loaded as a full test run.
    assert S._HEALTH_HEARTBEAT_TIMEOUT == 1.0       # what a server gives it (api_server.py: the budget of /health)
    waits = []
    real_wait_for = S.asyncio.wait_for

    def wait_for(awaitable, timeout):
        waits.append(timeout)
        return real_wait_for(awaitable, timeout)

    monkeypatch.setattr(S, "asyncio", SimpleNamespace(**{**vars(S.asyncio), "wait_for": wait_for}))
    started = time.monotonic()
    try:
        assert _health(monkeypatch, Slow(beat_env.clock), within=0.2) == ALL_WELL
        took = time.monotonic() - started
    finally:
        release.set()
    assert waits == [0.2], waits
    assert took < 20, took


def test_a_process_that_does_not_beat_as_the_web_server_reads_no_heartbeat(beat_env, monkeypatch):
    # The administration's own process on demand serves /health too, and starts no heartbeat: it answers as before.
    monkeypatch.setattr(hb, "_web_beater", None)
    untouched = Untouchable()
    monkeypatch.setattr(hb, "_main_client", lambda: untouched)
    assert _health(monkeypatch, untouched) == ALL_WELL
    assert _health(monkeypatch, untouched, sftp="listening") == ALL_WELL_SFTP
    beat_env.clock.advance(10 * hb.GRACE_SECONDS)
    assert _health(monkeypatch, untouched) == ALL_WELL
    assert hb.watch("listening") is False
    assert hb.expected("listening") == [] and beat_env.alerts == [] and untouched.touched == []


def test_the_container_healthcheck_still_passes_a_vault_degraded_by_a_missing_heartbeat():
    """Restarting the container is not what a missing heartbeat asks for: only an incomplete schema and a stopped
    SFTP half fail the image's healthcheck, as before."""
    from app.core import healthcheck

    for body in (_degraded(ALL_WELL), _degraded(ALL_WELL_SFTP)):
        assert healthcheck.main(lambda https, port, b=body: (200, b.encode("utf-8"))) == 0


# --------------------------------------------------------------------------- the beat

def test_a_heartbeat_lives_its_lifetime_and_no_longer(beat_env):
    r, clock = beat_env.redis, beat_env.clock
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert r.writes == [(WEB_KEY, str(int(clock())), hb.TTL_SECONDS)]
    clock.advance(hb.TTL_SECONDS - 1)
    assert r.exists(WEB_KEY) == 1
    clock.advance(1)
    assert r.exists(WEB_KEY) == 0
    # One beat's lifetime outlives the wait for the next one and a retried write; the wait before calling one
    # missing outlives a restart of Redis (every key lost) until each process's next write.
    assert hb.TTL_SECONDS > hb.BEAT_SECONDS + hb.RETRY_SECONDS
    assert hb.GRACE_SECONDS >= hb.BEAT_SECONDS + hb.RETRY_SECONDS
    assert hb.BEAT_SECONDS == 3600


def test_the_beater_beats_now_then_hourly_and_sooner_after_a_write_that_failed(beat_env):
    r = beat_env.redis
    readings = []
    beater = hb.Beater(hb.WEB, hb.INSTANCE, redis=r, after=lambda: readings.append(1))
    waits = []

    class Stop:
        def wait(self, seconds):
            waits.append(seconds)
            r.down = len(waits) == 1          # the second write fails
            return len(waits) == 3

    beater._stop = Stop()
    beater._run()
    assert waits == [hb.BEAT_SECONDS, hb.RETRY_SECONDS, hb.BEAT_SECONDS]
    assert beater.beats == 2 and len(readings) == 3

    # A reading after a beat that raises stops nothing.
    def broken():
        raise RuntimeError("no reading")
    assert hb.Beater(hb.WEB, hb.INSTANCE, redis=FakeRedis(beat_env.clock), after=broken).turn() is True


def test_a_beater_runs_on_a_thread_of_its_own_until_stopped(monkeypatch):
    r = FakeRedis(time.monotonic)
    beater = hb.Beater(hb.SFTP, SFTP_ID, redis=r, interval=0.01).start()
    deadline = time.monotonic() + 5
    while beater.beats < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    beater.stop()
    beater.thread.join(30)
    assert beater.beats >= 3 and not beater.thread.is_alive() and beater.thread.daemon
    assert {name for name, _value, _ex in r.writes} == {SFTP_KEY}


def test_starting_the_web_servers_heartbeat_makes_it_the_one_that_reads(monkeypatch):
    monkeypatch.setattr(hb, "_web_beater", None)
    monkeypatch.setattr(hb, "beat", lambda *a, **k: False)
    monkeypatch.setattr(hb, "_web_reading", lambda: None)
    assert not hb.beating()
    beater = hb.start_web()
    try:
        assert hb.beating() and beater.server == hb.WEB and beater.instance == hb.INSTANCE
    finally:
        beater.stop()
    assert not hb.beating()


def test_the_web_servers_own_reading_after_a_beat_alerts_with_no_one_asking_health(beat_env, monkeypatch):
    import app.core.health as H
    r, clock = beat_env.redis, beat_env.clock
    monkeypatch.setattr(H, "check_sftp_status", lambda: "listening")
    monkeypatch.setattr(hb, "_breaker_open", lambda: False)
    monkeypatch.setattr(hb, "_main_client", lambda: r)
    beater = hb.Beater(hb.WEB, hb.INSTANCE, after=hb._web_reading)
    for _ in range(3):                    # hourly turns; the SFTP server never beats
        assert beater.turn()
        clock.advance(hb.BEAT_SECONDS)
    assert beat_env.alerts == [("heartbeat", "warning", {"event": "sftp_heartbeat_missing"})]


def test_the_sftp_server_beside_the_web_server_writes_the_key_the_web_server_reads(beat_env, monkeypatch):
    assert hb.instance_for(hb.SFTP) == SFTP_ID and hb.Beater(hb.SFTP).instance == SFTP_ID
    # Made from the start id, the same each time, and not the start id itself (the administration's records keep it).
    assert len(SFTP_ID) == 32 and BOOT not in SFTP_ID and SFTP_ID != hb.INSTANCE
    assert hb.instance_for(hb.SFTP, {BOOT_ENV: BOOT.upper() + " "}) == SFTP_ID
    assert hb.instance_for(hb.SFTP, {BOOT_ENV: "f" * 32}) not in (SFTP_ID, hb.INSTANCE)
    assert hb.instance_for(hb.WEB) == hb.INSTANCE
    for status in ("listening", "unresponsive", "unreachable"):
        assert hb.expected(status) == [(hb.WEB, hb.INSTANCE), (hb.SFTP, SFTP_ID)]
    for status in ("disabled", "external"):
        assert hb.expected(status) == [(hb.WEB, hb.INSTANCE)]
    # Started some other way (no start id, or not one the launcher writes): the split container's fixed key, which a
    # web server in its own container reads only when its compose file says SFTP is in a container of its own; never
    # in this container's place, so the web server beside it reads nothing it cannot match.
    for boot in ("", "not-a-start-id", "x" * 70):
        monkeypatch.setenv(BOOT_ENV, boot)
        assert hb.instance_for(hb.SFTP) == "split" and hb.Beater(hb.SFTP).instance == "split"
        assert hb.expected("listening") == [(hb.WEB, hb.INSTANCE)]
        monkeypatch.setenv(MARK, "split")
        assert hb.expected("listening") == [(hb.WEB, hb.INSTANCE)]
        monkeypatch.delenv(MARK)


def test_a_web_server_whose_sftp_server_is_in_a_container_of_its_own_watches_it(beat_env, monkeypatch):
    """The split profile: the SFTP container's server writes under a fixed key, and the web container, marked by its
    compose file, reads it, whatever RUN_SFTP says (the profile starts the SFTP container either way)."""
    monkeypatch.delenv(BOOT_ENV)
    assert hb.key(hb.SFTP, hb.Beater(hb.SFTP).instance) == "tripwire:heartbeat:sftp:split"
    for status in ("disabled", "external"):
        assert hb.expected(status) == [(hb.WEB, hb.INSTANCE)]
    for mark in ("split", " Split "):
        monkeypatch.setenv(MARK, mark)
        for status in ("disabled", "external"):
            assert hb.expected(status) == [(hb.WEB, hb.INSTANCE), (hb.SFTP, "split")]
    for mark in ("", "combined", "1", "true", "splits"):
        monkeypatch.setenv(MARK, mark)
        assert hb.expected("external") == [(hb.WEB, hb.INSTANCE)], mark
    # A process that does not beat as the web server reads nothing, marked or not.
    monkeypatch.setenv(MARK, "split")
    monkeypatch.setattr(hb, "_web_beater", None)
    assert hb.expected("external") == []


def test_the_split_sftp_containers_heartbeat_missing_degrades_health_and_the_status_names_it(beat_env, monkeypatch):
    """The same rule as for the web server's own: /health says only degraded, the administrators' status says which
    server and since when, one alert, and the SFTP container's next beat puts it right."""
    import app.core.health as H
    monkeypatch.delenv(BOOT_ENV)
    monkeypatch.setenv(MARK, "split")
    monkeypatch.setattr(H, "check_sftp_status", lambda: "external")
    r, clock = beat_env.redis, beat_env.clock
    external = ALL_WELL.replace('"disabled"', '"external"')
    for _ in range(2):
        assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
        assert _health(monkeypatch, r, sftp="external") == external
        clock.advance(hb.GRACE_SECONDS / 2)
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert _health(monkeypatch, r, sftp="external") == _degraded(external)
    assert beat_env.alerts == [("heartbeat", "warning", {"event": "sftp_heartbeat_missing"})]
    shown = hb.status("external", redis=r)
    assert [(row["server"], row["state"]) for row in shown] == [("web", hb.FRESH), ("sftp", hb.MISSING)]
    assert shown[1]["missing_since"] is not None and shown[1]["last_seen"] is None
    # The SFTP container beats, under its fixed key: well again, and no second alert.
    assert hb.Beater(hb.SFTP, redis=r).turn()
    assert _health(monkeypatch, r, sftp="external") == external
    assert len(beat_env.alerts) == 1
    # Unmarked (the combined layout's web container, or a compose file of the operator's without the mark): not read.
    monkeypatch.delenv(MARK)
    clock.advance(hb.GRACE_SECONDS * 2)
    assert hb.beat(hb.WEB, hb.INSTANCE, redis=r)
    assert _health(monkeypatch, r, sftp="external") == external


def test_the_shipped_compose_files_mark_the_split_web_container_and_nothing_else():
    """The web container of each layout whose SFTP server runs in a container of its own carries the mark, set by the
    compose file (never an operator's setting in .env); the combined container and the SFTP container do not.
    dockvault.py runs the root secure file, which includes the deploy file that carries it."""
    import yaml
    for rel, split_web in (("deploy/docker-compose.yml", "vault-api"), ("deploy/docker-compose.secure.yml",
                                                                         "vault-api")):
        services = yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))["services"]
        for name, service in services.items():
            env = service.get("environment") or {}
            if name == split_web:
                assert env.get(MARK) == "split", f"{rel}: {name} lacks the mark"
            else:
                assert MARK not in env, f"{rel}: {name} carries the mark"
    assert yaml.safe_load((ROOT / "docker-compose.secure.yml").read_text(encoding="utf-8"))["include"] == [
        "deploy/docker-compose.secure.yml"]
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert 'files = ["-f", os.path.join(self.root, "docker-compose.secure.yml")]' in source
    for rel in (".env.example", "dockvault.py"):
        assert MARK not in (ROOT / rel).read_text(encoding="utf-8"), f"{rel} offers the mark as a setting"


def test_each_server_process_starts_its_heartbeat_and_stops_it():
    def body(path, name):
        source = (ROOT / path).read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
                return ast.get_source_segment(source, node)
        raise AssertionError(f"{name} is no longer in {path}")

    web = body("app/api/api_server.py", "lifespan")
    # After the administration's own process returned (it starts none), before the web server's yield, stopped after.
    assert web.count("tripwire_heartbeat.start_web()") == 1 and web.count("heartbeat_beater.stop()") == 1
    started = web.index("heartbeat_beater = tripwire_heartbeat.start_web()")
    assert web.index("        return\n") < started < web.rindex("    yield\n") < web.index("heartbeat_beater.stop()")
    sftp = body("app/sftp/sftp_server.py", "start_sftp_server")
    assert "heartbeat_beater = tripwire_heartbeat.start_sftp()" in sftp
    assert sftp.index("start_sftp()") < sftp.index("while not _stop.is_set()") < sftp.index("heartbeat_beater.stop()")
    # Imported with the SFTP server's module, beside its other imports, not inside its start. It was moved out when an
    # import there could let a background thread put the settings back while they were read; the start now starts the
    # runtime before any thread, so that cannot happen, and this only keeps the import with the others.
    assert "tripwire_heartbeat\n" not in sftp and "import tripwire_heartbeat" not in sftp
    tree = ast.parse((ROOT / "app/sftp/sftp_server.py").read_text(encoding="utf-8"))
    assert any(isinstance(node, ast.ImportFrom) and node.module == "app.core"
               and [a.name for a in node.names] == ["tripwire_heartbeat"] for node in tree.body)
    # The administration's own process on demand starts none.
    assert "tripwire_heartbeat" not in body("app/api/api_server.py", "_on_demand_administration_lifespan")


# --------------------------------------------------------------------------- the detection it raises

def test_the_detector_is_registered_and_what_it_sends_passes_the_filter():
    assert tripwire.DETECTORS["heartbeat"] is hb.DETECTOR
    assert hb.DETECTOR.action == tripwire.HEARTBEAT_MISSING and hb.DETECTOR.action in tripwire.ACTIONS
    entry = audit_catalog.lookup(tripwire.HEARTBEAT_MISSING)
    assert entry is not None and entry.category == "security" and entry.automatic and entry.severity == "warning"
    for role in hb.ROLES:
        evidence = {"event": f"{role}_heartbeat_missing"}
        assert tripwire.filter_evidence(evidence, strict=True) == (evidence, 0)
    assert hb.DETECTOR.id not in tripwire.MODE_DETECTORS        # it watches the others; it has no mode


def test_the_cache_table_names_the_heartbeat_key_and_its_lifetime():
    text = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    cache = text.split("\n## Cache (Redis)\n", 1)[1].split("\n## ", 1)[0]
    (row,) = [line for line in cache.splitlines() if line.startswith(f"| `{hb.PREFIX}<")]
    assert "**New in 0.38.1**" in row
    assert f"| {hb.TTL_SECONDS // 60} minutes after its last write; each process writes it every hour. |" in row
    assert hb.BEAT_SECONDS == 3600 and hb.TTL_SECONDS % 60 == 0
    assert tripwire.HEARTBEAT_MISSING in text.split("\n## What 0.38.1 added\n", 1)[1]
