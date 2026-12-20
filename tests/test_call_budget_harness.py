"""The calls budget harness's own guards and arithmetic (scripts/measure_call_budget.py), run without a stack.

The harness's figures are only as good as its refusals: a run whose calls did not take the path it names, or whose
instrument does not read back a known allocation, must not become a figure in docs/resource-budgets.md. These load
the harness and drive those parts with made-up readings.
"""

import argparse
import asyncio
import importlib.util
import re
from pathlib import Path

import pytest

from _async_run import run_coroutine

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "measure_call_budget.py"
MB = 1024 * 1024


def _harness():
    spec = importlib.util.spec_from_file_location("_call_budget_harness", HARNESS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _page(local="host", *, sent=0, received=0, packets=0, audio=0, frames=0, connections=1, state="connected"):
    """One page's statistics, as the harness's page script returns them."""
    relayed = local == "relay"
    return {
        "connections": connections, "states": [state] * connections, "locals": [local] * connections,
        "protocols": ["udp"] * connections,
        "relayed_bytes_sent": sent if relayed else 0, "relayed_bytes_received": received if relayed else 0,
        "relayed_packets_sent": packets if relayed else 0, "relayed_packets_received": packets if relayed else 0,
        "pair_bytes_sent": sent, "pair_bytes_received": received,
        "audio_sent": sent, "video_sent": 0, "audio_received": audio, "video_received": 0, "frames_decoded": frames,
        "width": 0, "height": 0, "fps": 0, "limits": [],
    }


def test_a_call_on_the_wrong_path_or_with_no_media_is_named():
    h = _harness()
    before = [_page("host", audio=100, frames=1), _page("relay", audio=100, frames=1)]
    after = [_page("host", audio=900, frames=50), _page("relay", audio=900, frames=50)]
    # Through the relay in a run that says direct, and directly in one that says relay.
    assert any("through the relay" in p for p in h.path_problems(before, after, "direct", "audio", 1))
    assert any("not the relay" in p for p in h.path_problems(before, after, "relay", "audio", 1))
    # No sound arrived during the hold; no picture in a video run.
    still = [_page("host", audio=100, frames=1)]
    assert any("no sound" in p for p in h.path_problems([before[0]], still, "direct", "audio", 1))
    assert any("no picture" in p for p in h.path_problems([before[0]], still, "direct", "video", 1))
    # A group call page with fewer connections than the call has other people, or one not connected.
    assert any("connection" in p for p in h.path_problems([before[0]], [after[0]], "direct", "audio", 5))
    lost = [_page("host", audio=900, frames=50, state="failed")]
    assert h.path_problems([before[0]], lost, "direct", "audio", 1)
    assert any("in no call" in p for p in h.path_problems([before[0]], [None], "direct", "audio", 1))
    # And a call that did what it says passes.
    assert h.path_problems([before[0]], [after[0]], "direct", "video", 1) == []


def test_the_relays_bandwidth_counts_relayed_connections_and_their_headers():
    h = _harness()
    first = [_page("relay"), _page("relay"), _page("host")]
    last = [_page("relay", sent=100_000, received=50_000, packets=1000),
            _page("relay", sent=100_000, received=50_000, packets=1000),
            _page("host", sent=999_999, received=999_999, packets=9999)]
    rates = h.relayed_rates(first, last, 10.0)
    # Each relayed packet carries IP, UDP and TURN headers the browser does not count; the direct page adds nothing.
    into = 2 * (100_000 + h.WIRE_OVERHEAD * 1000) * 8 / 10 / 1e6
    out = 2 * (50_000 + h.WIRE_OVERHEAD * 1000) * 8 / 10 / 1e6
    assert rates == {"into_relay_mbps": round(into, 3), "out_of_relay_mbps": round(out, 3)}
    assert h.WIRE_OVERHEAD == 20 + 8 + 4


def test_relay_ports_are_counted_on_its_address_and_range_only():
    h = _harness()
    relay, browser = "/system.slice/docker-abc.scope", "/user.slice/user-1000.slice/session-1.scope"
    text = "\n".join([
        f"UNCONN 0 0 192.0.2.7:50160 0.0.0.0:* uid:65534 ino:1 sk:1 cgroup:{relay} <->",
        f"UNCONN 0 0 192.0.2.7:50359 0.0.0.0:* uid:65534 ino:2 sk:2 cgroup:{relay} <->",
        f"UNCONN 0 0 192.0.2.7:50360 0.0.0.0:* uid:65534 ino:3 sk:3 cgroup:{relay} <->",   # past the range
        f"UNCONN 0 0 192.0.2.6:50200 0.0.0.0:* uid:65534 ino:4 sk:4 cgroup:{relay} <->",   # another address
        f"ESTAB 0 0 192.0.2.7:3578 192.0.2.7:40000 uid:65534 ino:5 sk:5 cgroup:{relay} <->",  # its listening port
        f"UNCONN 0 0 [::]:50200 [::]:* uid:65534 ino:6 sk:6 cgroup:{relay} <->",
        # A browser on the same host that drew a port of the range for its own connection.
        f"UNCONN 0 0 192.0.2.7:50300 0.0.0.0:* uid:1000 ino:7 sk:7 cgroup:{browser} <->",
    ])
    assert h.ports_from_ss(text, "192.0.2.7", 50160, 50359, relay) == 2
    assert h.ports_from_ss(text, "192.0.2.7", 50160, 50359) == 3
    # A cgroup whose name only starts with the relay's is another one.
    assert h.ports_from_ss(text, "192.0.2.7", 50160, 50359, "/system.slice/docker-ab") == 0


def test_relay_counters_are_summed_over_their_labels():
    h = _harness()
    text = "\n".join([
        "# HELP turn_traffic_rcvb bytes received",
        "# TYPE turn_traffic_rcvb counter",
        'turn_traffic_rcvb{realm="r",user=""} 100',
        'turn_traffic_rcvb{realm="s",user=""} 250',
        "turn_total_allocations 3",
    ])
    assert h.prometheus_totals(text) == {"turn_traffic_rcvb": 350.0, "turn_total_allocations": 3.0}


def test_the_stacks_peak_is_of_readings_taken_together_not_a_sum_of_peaks():
    h = _harness()
    rows = [(0.0, [10, 1]), (0.1, [1, 10]), (0.2, [5, None])]
    out = h.summarise(["vault", "relay"], rows)
    assert out["vault"]["peak"] == 10 and out["relay"]["peak"] == 10
    # 11 at each tick where both read: never 20, the sum of the two peaks; the tick with a gap is left out.
    assert out["stack"] == {"samples": 2, "median": 11.0, "peak": 11}


class _Sampler:
    """Marks and windows from nothing: every window holds ``samples`` readings of 100 MB."""

    def __init__(self, samples=500):
        self.samples = samples
        self.labels = ["vault", "db", "redis"]
        self.names = {label: f"x-{label}" for label in self.labels}
        self.relay_ports = None

    def mark(self, name):
        return 0.0

    def window(self, start, end, which="memory"):
        cell = {"samples": self.samples, "median": 100 * MB, "peak": 110 * MB}
        return {**{label: dict(cell) for label in self.labels}, "stack": dict(cell)}

    def cpu_percent(self, start, end):
        return {label: 1.0 for label in self.labels}

    def events_between(self, start, end):
        return {label: {"max": 0, "oom": 0, "oom_kill": 0} for label in self.labels}

    def ports_values(self, start, end):
        return []


def _session(h, monkeypatch, *, allow_failures=False, samples=500):
    args = argparse.Namespace(rest_seconds=0, hold_seconds=0, after_seconds=0, relay_metrics=None,
                              allow_failures=allow_failures)
    session = h.Session(args, vault=None, lab=None, sampler=_Sampler(samples))
    monkeypatch.setattr(h, "container_state", lambda name: {"status": "running"})

    real_sleep = asyncio.sleep

    async def no_wait(_seconds):
        await real_sleep(0)

    monkeypatch.setattr(h.asyncio, "sleep", no_wait)
    return session


def _measure(h, session, last, path="direct"):
    first = [_page("host", audio=10, frames=1), _page("host", audio=10, frames=1)]
    readings = iter([first, last])

    async def stats(_people, _which):
        return next(readings)

    async def connect():
        return [None]

    async def end():
        return [None]

    h.page_stats = stats
    people = [argparse.Namespace(errors=[]), argparse.Namespace(errors=[])]
    return run_coroutine(session._measure("r1", people, "two", 1, "audio", path, 1, connect, end))


def test_a_run_whose_calls_went_another_way_is_refused(monkeypatch):
    h = _harness()
    relayed = [_page("relay", audio=500), _page("relay", audio=500)]
    with pytest.raises(h.NotAMeasurement) as refused:
        _measure(h, _session(h, monkeypatch), relayed)
    assert "not a measurement" in str(refused.value)
    # Under a memory budget the failure is the finding: recorded, not refused.
    out = _measure(h, _session(h, monkeypatch, allow_failures=True), relayed)
    assert out["problems"] and all("through the relay" in p for p in out["problems"])


def test_a_run_that_did_what_it_says_is_reported_as_rises_from_its_rest(monkeypatch):
    h = _harness()
    out = _measure(h, _session(h, monkeypatch), [_page("host", audio=500), _page("host", audio=500)])
    assert out["problems"] == []
    assert out["rest_mb"]["vault"] == 100.0 and out["call_peak_rise_mb"]["vault"] == 10.0


def test_too_few_samples_is_not_a_peak(monkeypatch):
    h = _harness()
    with pytest.raises(h.NotAMeasurement) as refused:
        _measure(h, _session(h, monkeypatch, samples=h.MIN_SAMPLES - 1),
                 [_page("host", audio=500), _page("host", audio=500)])
    assert "too few samples" in str(refused.value)


def test_an_instrument_that_does_not_read_back_its_control_stops_everything(monkeypatch):
    """The control allocates a known amount inside the container; read back at half, nothing after it is trusted."""
    h = _harness()
    session = _session(h, monkeypatch)
    session.sampler.labels = ["vault"]
    session.sampler.names = {"vault": "x-vault"}
    session.sampler.paths = {"vault": "/no/such/cgroup"}       # no limit to read: the full-size control
    monkeypatch.setattr(h, "_timed_lines", lambda argv: {"ready": 0.0, "held": 10.0, "freed": 20.0})

    def series(t0, t1, which="memory"):
        # Half of whatever the control allocates shows up: 64 MB read as 32.
        level = 100 * MB if t0 < 5 else 100 * MB + 32 * MB
        return [(t0, [level])] * 200

    session.sampler.series = series
    with pytest.raises(SystemExit) as stopped:
        run_coroutine(session.control(["control"]))
    assert "does not read back" in str(stopped.value)


def test_under_a_memory_limit_the_control_allocates_what_fits(monkeypatch):
    """A 256 MB allocation in a container held to a few hundred MB is killed for it, and the run stops on a control
    that never ran; under a limit the control asks for 16 and 48 MB instead."""
    h = _harness()
    session = _session(h, monkeypatch)
    session.sampler.labels = ["vault"]
    session.sampler.names = {"vault": "x-vault"}
    session.sampler.paths = {"vault": "/no/such/cgroup"}
    monkeypatch.setattr(h, "read_limit_mb", lambda path: 336.0)
    asked = []

    def lines(argv):
        asked.append(int(re.search(r"\((\d+) \* 1048576\)", argv[-1]).group(1)))
        return {"ready": 0.0, "held": 10.0, "freed": 20.0}

    monkeypatch.setattr(h, "_timed_lines", lines)
    session.sampler.series = lambda t0, t1, which="memory": [(t0, [100 * MB])] * 200   # nothing shows: refused
    with pytest.raises(SystemExit):
        run_coroutine(session.control(["control"]))
    assert asked == [16, 16, 48, 48, 16, 16, 48, 48]            # each missed once, measured again, missed again


class _Checked(Exception):
    pass


def test_a_control_that_misses_once_is_measured_again_and_both_readings_are_kept(monkeypatch):
    """A small allocation can meet a swing of the process's own memory: the first reading of the first case misses
    (half shows), the second reads right, and the control holds with both readings in its output."""
    h = _harness()
    session = _session(h, monkeypatch)
    session.sampler.labels = ["vault"]
    session.sampler.names = {"vault": "x-vault"}
    session.sampler.paths = {"vault": "/no/such/cgroup"}
    monkeypatch.setattr(h, "read_limit_mb", lambda path: 336.0)
    asked = []

    def lines(argv):
        asked.append(int(re.search(r"\((\d+) \* 1048576\)", argv[-1]).group(1)))
        start = 100.0 * (len(asked) - 1)
        return {"ready": start, "held": start + 10.0, "freed": start + 20.0}

    def series(t0, t1, which="memory"):
        call = int(t0 // 100)
        shown = asked[call] * MB * (0.5 if call == 0 else 1.0)
        return [(t0, [100 * MB + (shown if t0 % 100 > 5 else 0)])] * 200

    monkeypatch.setattr(h, "_timed_lines", lines)
    session.sampler.series = series
    checked = []

    def holds(results):
        h.Session._control_holds(results)
        checked.append([dict(r) for r in results])
        raise _Checked                                            # the memory part held; the CPU part is not run here

    session._control_holds = holds
    with pytest.raises(_Checked):
        run_coroutine(session.control(["control"]))
    readings = checked[0]
    assert asked == [16, 16, 48, 16, 48]
    assert [r["ratio"] for r in readings] == [0.5, 1.0, 1.0, 1.0, 1.0]
    assert readings[0]["measured_again"] is True and readings[0]["attempt"] == 1
    assert readings[1]["attempt"] == 2 and "measured_again" not in readings[1]
