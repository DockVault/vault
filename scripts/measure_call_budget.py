#!/usr/bin/env python3
"""Measure what calls cost a running deployment: the vault, its database, its cache and the call relay.

A call's sound and picture go from browser to browser, encrypted by the browsers (WebRTC, DTLS-SRTP). The vault only
rings, passes the browsers' setup messages and keeps the call's state, over its live socket and a few HTTP requests.
The call relay (TURN, deploy/docker-compose.call-relay.yml) forwards the encrypted packets when two browsers cannot
reach each other, and every packet while "Hide network addresses in calls" is on. So the questions are what the
signalling costs the vault, its database and its cache, and what relaying costs the relay: memory, CPU and bandwidth.
This drives real calls against a stack that is already up and records what happened; it changes nothing but the call
settings it needs (calls on, group calls on, "Hide network addresses" as each scenario says).

The calls are real: Chromium, driven by Playwright, each person in a browser context of their own (two people to a
browser by default) with a fake camera and microphone, signed in through the page. A two-person call is placed with ``window.Calls.start`` (what the call
buttons run) and answered with the incoming card's own Accept button; a group call is started and joined with the
group-call bar's own buttons.

Measured as scripts/measure_transfer_budget.py measures transfers, with these differences, each for a reason:

* **Memory is read from each container's cgroup on the host**, not from a loop run inside the container. The relay
  rests at a few megabytes, so a sampler inside its cgroup (about a megabyte, measured for the transfer harness) would
  be a large share of what it reports; read from the host, the instrument is in none of the cgroups it measures.
  Page cache is subtracted, as there: the figure is what the processes allocated, with the kernel's memory for them
  (socket buffers included, which is where a relay's packets wait).
* **Every figure is the rise from the same run's own resting reading**: the median of a resting window taken after
  the run's people are signed in and their pages are open, right before the calls start. Signing in is preparation,
  not the run's cost (``sockets`` measures it on purpose).
* **The instrument is checked before it is trusted** (``control``): a known allocation made inside the vault's and
  the relay's containers must read back at about 100%, and a known amount of CPU at about 100%, or nothing runs.
* **Bandwidth through the relay is counted from both ends**: from each browser's statistics of the connections it
  uses (per call, while it goes on; with each packet's IP, UDP and TURN headers added, which a browser does not
  count), and from coturn's own counters (``--relay-metrics``, its Prometheus endpoint, which counts a session when it
  ends, so it is read after the calls have ended and their relays are freed).

A run refuses to report rather than report something misleading: a call that did not connect, media that did not
take the path the scenario names (direct, or through the relay), media that did not arrive, or a container with too
few samples ends the run, unless ``--allow-failures`` is given (for the runs under a memory budget, where a failure is
the finding: it is then recorded, with each container's out-of-memory counters, instead of refused).

Scenarios (``--scenario``, repeatable, run in order, each ``--repeat`` times):

* ``control`` -- the instrument's control, once;
* ``idle`` -- the stack at rest after start and a warm-up call;
* ``sockets:N`` -- N people sign in at once and keep the page open (each holds the live socket);
* ``calls:N:audio|video:direct|relay`` -- N two-person calls at once (started ``--stagger`` seconds apart), held,
  then ended; ``relay`` turns on "Hide network addresses in calls" first, so every call goes through the relay;
* ``group:N:audio|video:direct|relay[:K]`` -- K group calls of N people at once (K is 1 unless given);
* ``churn:N:SECONDS`` -- N pairs place, answer and end calls, one after another, for SECONDS.

Run it on the stack's Docker host, as a user who may run docker and read /sys/fs/cgroup (cgroup v2):

    VAULT_ADMIN_PASS=... python scripts/measure_call_budget.py --insecure \\
        --base-url https://localhost:443 --admin-user admin \\
        --vault vault --db vault-db --redis vault-redis --relay vault-call-relay \\
        --relay-address "$RELAY_ADDRESS" --relay-ports 49160-49359 --relay-metrics http://localhost:9641/metrics \\
        --scenario control --scenario idle --scenario calls:5:audio:direct --out calls.json

``RELAY_ADDRESS`` is the address the relay makes its relays on (the host's primary IPv4 address, which
CALL_RELAY_OWN_ADDRESS names on a test host where both browsers use the relay). coturn's counters need its Prometheus
endpoint, which deploy/docker-compose.call-relay.yml does not turn on: for a measurement, add ``--prometheus
--prometheus-port 9641 --prometheus-address 127.0.0.1`` to the relay's ``exec turnserver`` line (the endpoint's own
memory is then in the relay's figures: compare an idle relay with and without it). Without ``--relay-metrics`` the
relay's bandwidth comes from the browsers alone.

The administrator's password is read from VAULT_ADMIN_PASS, never from the command line. Output: JSON (``--out``)
and one line per run on stderr. The people it makes are removed at the end (``--keep-people`` keeps them).

Inside the vault's container this runs only Python, with a list of arguments (the control's allocation and its CPU
work), never a shell; inside the relay's, its image's shell writes and removes one file in the relay's memory-backed
/tmp, for the relay's control.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

MB = 1024 * 1024

#: Per relayed packet on the wire between a browser and the relay: IPv4 (20) + UDP (8) + TURN ChannelData (4). A
#: browser's statistics count what it hands its connection, without these.
WIRE_OVERHEAD = 32

#: A window with fewer memory samples than this, for any container, is not called a measurement.
MIN_SAMPLES = 50

#: What a known allocation must read back as, as a share of what was allocated.
CONTROL_RANGE = (0.90, 1.10)

MEDIA_FLAGS = [
    "--use-fake-ui-for-media-stream",
    "--use-fake-device-for-media-stream",
    "--autoplay-policy=no-user-gesture-required",
    # One network, as most devices have: without it Chromium makes a relay on every interface it sees, and a Docker
    # host has one for each bridge. What a second network adds is stated in docs/design/calls.md.
    "--force-webrtc-ip-handling-policy=default_public_and_private_interfaces",
]

CGROUP_ROOT = "/sys/fs/cgroup"

TWO_CONNECTED_JS = ("() => { const c = window.Calls && window.Calls._state.call; "
                    "return !!(c && c.pc && c.pc.connectionState === 'connected'); }")
TWO_IDLE_JS = "() => !!window.Calls && !window.Calls.inCall()"
GROUP_CONNECTED_JS = """(n) => {
    const c = window.GroupCalls && window.GroupCalls._state.call;
    if (!c || c.people.size !== n - 1) return false;
    for (const peer of c.people.values()) if (!peer.pc || peer.pc.connectionState !== 'connected') return false;
    return true;
}"""
GROUP_IDLE_JS = "() => !!window.GroupCalls && !window.GroupCalls.inCall()"
# What the page told its person (the app's own notices), when its live socket dropped, and how its call connections
# went, kept on the page with the time, so a call that failed can say why.
NOTICES_JS = """() => {
    if (window.__notices || typeof window.showToast !== 'function') return;
    const notes = window.__notices = [];
    const note = (text) => {
        notes.push(Math.round(performance.now() / 100) / 10 + 's ' + text);
        if (notes.length > 30) notes.shift();
    };
    const show = window.showToast;
    window.showToast = function (text, kind) {
        note((kind || 'info') + ': ' + String(text).slice(0, 100));
        return show.apply(this, arguments);
    };
    window.addEventListener('dockvault:socket', (e) => note('socket ' + (e.detail && e.detail.state)));
    const Peer = window.RTCPeerConnection;
    const Watched = function (config) {
        const pc = new Peer(config);
        pc.addEventListener('connectionstatechange', () => note('connection ' + pc.connectionState));
        pc.addEventListener('icegatheringstatechange', () => note('gathering ' + pc.iceGatheringState));
        return pc;
    };
    Watched.prototype = Peer.prototype;
    Object.setPrototypeOf(Watched, Peer);
    window.RTCPeerConnection = Watched;
}"""
NOTICES_READ_JS = "() => (window.__notices || []).slice(-10)"

# What one page's connections say about themselves, added up for the page: how many there are, their states, which
# kind of candidate each uses at this end (host, srflx, prflx or relay), the bytes and packets on the candidate pairs
# that go through the relay, what the page sends and receives, and the picture it sends.
STATS_JS = """async (which) => {
    const pcs = [];
    if (which === 'group') {
        const c = window.GroupCalls && window.GroupCalls._state.call;
        if (c) c.people.forEach((p) => { if (p.pc) pcs.push(p.pc); });
    } else {
        const c = window.Calls && window.Calls._state.call;
        if (c && c.pc) pcs.push(c.pc);
    }
    const out = { connections: pcs.length, states: [], locals: [], protocols: [],
                  relayed_bytes_sent: 0, relayed_bytes_received: 0, relayed_packets_sent: 0, relayed_packets_received: 0,
                  pair_bytes_sent: 0, pair_bytes_received: 0,
                  audio_sent: 0, video_sent: 0, audio_received: 0, video_received: 0, frames_decoded: 0,
                  width: 0, height: 0, fps: 0, limits: [] };
    for (const pc of pcs) {
        out.states.push(pc.connectionState);
        const stats = await pc.getStats();
        let pairId = null;
        stats.forEach((s) => { if (s.type === 'transport' && s.selectedCandidatePairId) pairId = s.selectedCandidatePairId; });
        stats.forEach((s) => {
            if (s.type === 'outbound-rtp') {
                if (s.kind === 'audio') out.audio_sent += s.bytesSent || 0;
                else {
                    out.video_sent += s.bytesSent || 0;
                    if (s.frameWidth) { out.width = s.frameWidth; out.height = s.frameHeight; }
                    if (s.framesPerSecond) out.fps = s.framesPerSecond;
                    if (s.qualityLimitationReason) out.limits.push(s.qualityLimitationReason);
                }
            } else if (s.type === 'inbound-rtp') {
                if (s.kind === 'audio') out.audio_received += s.bytesReceived || 0;
                else { out.video_received += s.bytesReceived || 0; out.frames_decoded += s.framesDecoded || 0; }
            }
        });
        const pair = pairId ? stats.get(pairId) : null;
        const local = pair ? stats.get(pair.localCandidateId) : null;
        out.locals.push(local ? local.candidateType : null);
        out.protocols.push(local ? (local.relayProtocol || local.protocol) : null);
        if (pair) {
            out.pair_bytes_sent += pair.bytesSent || 0;
            out.pair_bytes_received += pair.bytesReceived || 0;
            if (local && local.candidateType === 'relay') {
                out.relayed_bytes_sent += pair.bytesSent || 0;
                out.relayed_bytes_received += pair.bytesReceived || 0;
                out.relayed_packets_sent += pair.packetsSent || 0;
                out.relayed_packets_received += pair.packetsReceived || 0;
            }
        }
    }
    return out;
}"""


class NotAMeasurement(SystemExit):
    """A run that did not do what it says: reported as such, never as a figure."""


# ---------------------------------------------------------------------------------------------------- the instrument

def container_id(name: str) -> str:
    out = subprocess.run(["docker", "inspect", "--format", "{{.Id}}", name],
                         capture_output=True, text=True, timeout=30)
    if out.returncode != 0 or not out.stdout.strip():
        raise SystemExit(f"{name}: no such container")
    return out.stdout.strip()


def cgroup_path(cid: str) -> str:
    """The container's cgroup on the host (cgroup v2: the systemd driver's scope, or the cgroupfs driver's folder)."""
    for candidate in (f"{CGROUP_ROOT}/system.slice/docker-{cid}.scope", f"{CGROUP_ROOT}/docker/{cid}"):
        if os.path.exists(os.path.join(candidate, "memory.current")):
            return candidate
    raise SystemExit(f"no cgroup v2 folder for container {cid[:12]} under {CGROUP_ROOT}: this harness reads cgroup v2")


def read_memory(path: str):
    """(allocated, socket buffers) in bytes: memory.current less the page cache (active and inactive file)."""
    with open(os.path.join(path, "memory.current")) as f:
        current = int(f.read())
    cache = sock = 0
    with open(os.path.join(path, "memory.stat")) as f:
        for line in f:
            key, _, value = line.partition(" ")
            if key in ("active_file", "inactive_file"):
                cache += int(value)
            elif key == "sock":
                sock = int(value)
    return current - cache, sock


def read_cpu_usec(path: str):
    try:
        with open(os.path.join(path, "cpu.stat")) as f:
            for line in f:
                if line.startswith("usage_usec "):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def read_events(path: str) -> dict:
    """memory.events: how often the container met its limit (max), ran out (oom) and had a process killed for it."""
    out = {}
    try:
        with open(os.path.join(path, "memory.events")) as f:
            for line in f:
                key, _, value = line.partition(" ")
                out[key] = int(value)
    except (OSError, ValueError):
        pass
    return out


def read_limit_mb(path: str):
    try:
        with open(os.path.join(path, "memory.max")) as f:
            raw = f.read().strip()
    except OSError:
        return None
    return None if raw == "max" else round(int(raw) / MB, 1)


def container_state(name: str) -> dict:
    out = subprocess.run(["docker", "inspect", "--format",
                          "{{.RestartCount}} {{.State.OOMKilled}} {{.State.StartedAt}} {{.State.Status}}", name],
                         capture_output=True, text=True, timeout=30)
    parts = out.stdout.split()
    if out.returncode != 0 or len(parts) < 4:
        return {"status": "missing"}
    return {"restarts": int(parts[0]), "oom_killed": parts[1] == "true", "started": parts[2], "status": parts[3]}


def ports_from_ss(text: str, address: str, low: int, high: int, owner: str | None = None) -> int:
    """How many sockets in ``ss -Huane`` output are bound to ``address`` in the port range and, with ``owner``, were
    made by the processes of that cgroup (a browser on the same host can draw a port of the range as its own)."""
    count = 0
    for line in text.splitlines():
        if owner and f"cgroup:{owner} " not in line + " ":
            continue
        for token in line.split()[2:6]:
            host, sep, port = token.rpartition(":")
            if sep and port.isdigit() and host.strip("[]") == address and low <= int(port) <= high:
                count += 1
                break
    return count


def relay_ports_in_use(address: str, low: int, high: int, owner: str | None = None):
    """The relay's relays (allocations) now: one UDP socket each, bound to its address in its port range, made by the
    relay's own processes (``owner``, its cgroup)."""
    try:
        out = subprocess.run(["ss", "-Huane"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return ports_from_ss(out, address, low, high, owner)


def prometheus_totals(text: str) -> dict:
    """Each metric of a Prometheus page, summed over its labels."""
    totals: dict = {}
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        match = re.match(r"([A-Za-z_:][A-Za-z0-9_:]*)(\{[^}]*\})?\s+([-+0-9.eE]+)\s*$", line)
        if match:
            totals[match.group(1)] = totals.get(match.group(1), 0.0) + float(match.group(3))
    return totals


def relay_counters(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as answer:
        return prometheus_totals(answer.read().decode())


class StackSampler(threading.Thread):
    """Every container's allocated memory, read from the host in a tight loop; CPU and memory events at each mark.

    One loop reads every container in the same tick, so the stack's total is a sum of readings taken together, not of
    peaks that need not coincide. It sleeps 20 ms between ticks (about fifty a second): without a sleep it is a spin,
    and a spin on the same host takes the CPU it is there to watch.
    """

    def __init__(self, containers: dict, relay_ports=None, interval=0.02, slow=1.0):
        super().__init__(daemon=True)
        self.labels = list(containers)
        self.names = dict(containers)
        self.paths = {label: cgroup_path(container_id(name)) for label, name in containers.items()}
        self.relay_ports = relay_ports          # (address, low, high, the relay's cgroup) or None
        self.interval = interval
        self.slow_interval = slow
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self.memory = []                        # (t, [allocated per label, or None])
        self.sockets = []                       # (t, [socket buffers per label, or None])
        self.ports = []                         # (t, relays in use)
        self.marks = []                         # (name, t, {label: cpu usec}, {label: memory.events})
        self.gaps = {label: 0 for label in self.labels}

    def run(self) -> None:
        next_slow = 0.0
        while not self._stop_event.is_set():
            now = time.monotonic()
            row, sock_row = [], []
            for label in self.labels:
                try:
                    allocated, sock = read_memory(self.paths[label])
                except (OSError, ValueError):
                    # A container being restarted (killed for memory, say) has no cgroup for a moment.
                    allocated = sock = None
                    self.gaps[label] += 1
                row.append(allocated)
                sock_row.append(sock)
            with self._lock:
                self.memory.append((now, row))
                self.sockets.append((now, sock_row))
            if self.relay_ports and now >= next_slow:
                in_use = relay_ports_in_use(*self.relay_ports)
                with self._lock:
                    self.ports.append((time.monotonic(), in_use))
                next_slow = now + self.slow_interval
            self._stop_event.wait(self.interval)

    def mark(self, name: str) -> float:
        now = time.monotonic()
        cpu = {label: read_cpu_usec(path) for label, path in self.paths.items()}
        events = {label: read_events(path) for label, path in self.paths.items()}
        with self._lock:
            self.marks.append((name, now, cpu, events))
        return now

    def stop(self) -> None:
        self._stop_event.set()
        self.join(timeout=10)

    def series(self, t0: float, t1: float, which="memory"):
        with self._lock:
            return [(t, list(r)) for t, r in getattr(self, which) if t0 <= t <= t1]

    def mark_named(self, name: str):
        for mark in reversed(self.marks):
            if mark[0] == name:
                return mark
        raise KeyError(name)

    def window(self, start: str, end: str, which="memory") -> dict:
        t0, t1 = self.mark_named(start)[1], self.mark_named(end)[1]
        return summarise(self.labels, self.series(t0, t1, which))

    def cpu_percent(self, start: str, end: str) -> dict:
        """CPU between two marks, as a percentage of one core, per container (None where the counter restarted)."""
        _, t0, c0, _ = self.mark_named(start)
        _, t1, c1, _ = self.mark_named(end)
        return cpu_between(self.labels, c0, c1, t1 - t0)

    def events_between(self, start: str, end: str) -> dict:
        _, _, _, e0 = self.mark_named(start)
        _, _, _, e1 = self.mark_named(end)
        return {label: {key: e1.get(label, {}).get(key, 0) - e0.get(label, {}).get(key, 0)
                        for key in ("max", "oom", "oom_kill")} for label in self.labels}

    def ports_values(self, start: str, end: str) -> list:
        t0, t1 = self.mark_named(start)[1], self.mark_named(end)[1]
        with self._lock:
            return [v for t, v in self.ports if t0 <= t <= t1 and v is not None]


def cpu_between(labels, c0: dict, c1: dict, seconds: float) -> dict:
    seconds = max(seconds, 1e-6)
    out = {}
    for label in labels:
        if c0.get(label) is None or c1.get(label) is None or c1[label] < c0[label]:
            out[label] = None
        else:
            out[label] = round((c1[label] - c0[label]) / 1e6 / seconds * 100, 1)
    return out


def summarise(labels, rows) -> dict:
    """Samples, median and peak per label, and for the stack (the sum of each tick at which every container read)."""
    out = {}
    for i, label in enumerate(labels):
        values = [r[i] for _, r in rows if r[i] is not None]
        out[label] = {"samples": len(values),
                      "median": statistics.median(values) if values else None,
                      "peak": max(values) if values else None}
    totals = [sum(r) for _, r in rows if all(v is not None for v in r)]
    out["stack"] = {"samples": len(totals),
                    "median": statistics.median(totals) if totals else None,
                    "peak": max(totals) if totals else None}
    return out


def rises(rest: dict, other: dict, key: str) -> dict:
    """``other[key]`` less the resting median, in MB, per label (None where either is missing)."""
    out = {}
    for label, values in other.items():
        base = rest.get(label, {}).get("median")
        value = values.get(key)
        out[label] = None if base is None or value is None else round((value - base) / MB, 1)
    return out


def in_mb(summary: dict, key: str) -> dict:
    return {label: (None if v.get(key) is None else round(v[key] / MB, 1)) for label, v in summary.items()}


def thin(summary: dict, minimum: int = MIN_SAMPLES) -> list:
    return [label for label, v in summary.items() if label != "stack" and v["samples"] < minimum]


# ----------------------------------------------------------------------------------------------------- the media side

def relayed_rates(first: list, last: list, seconds: float) -> dict:
    """What the relay carried to and from the browsers between two sets of page statistics, in Mbit/s at the IP level.

    Into the relay: what the pages sent on connections that go through it; out of it: what they received on them. Each
    packet adds WIRE_OVERHEAD bytes the pages do not count. A connection that does not go through the relay adds
    nothing; what the relay passes from one of its relays to another (both people held to it) stays on the host and is
    not in these.
    """
    sent = received = 0
    for a, b in zip(first, last):
        if not a or not b:
            continue
        sent += (b["relayed_bytes_sent"] - a["relayed_bytes_sent"]) + WIRE_OVERHEAD * (
            b["relayed_packets_sent"] - a["relayed_packets_sent"])
        received += (b["relayed_bytes_received"] - a["relayed_bytes_received"]) + WIRE_OVERHEAD * (
            b["relayed_packets_received"] - a["relayed_packets_received"])
    seconds = max(seconds, 1e-6)
    return {"into_relay_mbps": round(sent * 8 / seconds / 1e6, 3),
            "out_of_relay_mbps": round(received * 8 / seconds / 1e6, 3)}


def media_summary(first: list, last: list, seconds: float, kind: str) -> dict:
    """Per page: its upload (what it sent on all its connections, kbit/s), and for video the picture it sent."""
    seconds = max(seconds, 1e-6)
    upload, wire, widths, fps, limits = [], [], [], [], {}
    for a, b in zip(first, last):
        if not a or not b:
            continue
        upload.append(((b["audio_sent"] + b["video_sent"]) - (a["audio_sent"] + a["video_sent"])) * 8 / seconds / 1000)
        wire.append((b["pair_bytes_sent"] - a["pair_bytes_sent"]) * 8 / seconds / 1000)
        if kind == "video":
            widths.append(f"{b['width']}x{b['height']}")
            fps.append(b["fps"])
            for reason in b["limits"] or ["none"]:
                limits[reason] = limits.get(reason, 0) + 1

    def spread(values):
        return None if not values else {"median": round(statistics.median(values), 1),
                                        "min": round(min(values), 1), "max": round(max(values), 1)}

    out = {"upload_media_kbps": spread(upload), "upload_on_connections_kbps": spread(wire)}
    if kind == "video":
        out["picture_sent"] = {w: widths.count(w) for w in sorted(set(widths))}
        out["fps_median"] = round(statistics.median(fps), 1) if fps else None
        out["limited_by"] = limits
    return out


def path_problems(first: list, last: list, path: str, kind: str, connections: int) -> list:
    """Why these calls are not what the scenario says: not connected, the wrong path, or no media arriving."""
    problems = []
    for i, (a, b) in enumerate(zip(first, last)):
        if not b:
            problems.append(f"page {i}: in no call")
            continue
        if b["connections"] != connections or any(s != "connected" for s in b["states"]):
            problems.append(f"page {i}: {b['connections']} connection(s), {b['states']}")
            continue
        relayed = [local == "relay" for local in b["locals"]]
        if path == "relay" and not all(relayed):
            problems.append(f"page {i}: took {b['locals']}, not the relay")
        if path == "direct" and any(relayed):
            problems.append(f"page {i}: went through the relay, not directly")
        if a and b["audio_received"] <= a["audio_received"]:
            problems.append(f"page {i}: no sound arrived during the hold")
        if kind == "video" and a and b["frames_decoded"] <= a["frames_decoded"]:
            problems.append(f"page {i}: no picture arrived during the hold")
    return problems


# --------------------------------------------------------------------------------------------------------- the vault

class Api:
    def __init__(self, base_url: str, insecure: bool):
        self.base_url = base_url.rstrip("/")
        self.insecure = insecure
        # A test stack serves a certificate it made itself: only --insecure skips the check, and only for it.
        self.context = ssl._create_unverified_context() if insecure else None   # noqa: S323
        self.token = ""

    def call(self, method: str, path: str, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.base_url + path, data=data, method=method)
        request.add_header("Content-Type", "application/json")
        if self.token:
            request.add_header("Authorization", "Bearer " + self.token)
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            with urllib.request.urlopen(request, timeout=120, context=self.context) as answer:
                raw = answer.read()
                return answer.status, (json.loads(raw) if raw else None), dict(answer.headers)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                parsed = json.loads(raw) if raw else None
            except ValueError:
                parsed = None
            return exc.code, parsed, dict(exc.headers or {})

    def login(self, username: str, password: str) -> None:
        code, body, _ = self.call("POST", "/auth/login", {"username": username, "password": password})
        if code != 200 or not body or "access_token" not in body:
            raise SystemExit(f"sign-in as {username} was refused ({code})")
        self.token = body["access_token"]


class Person:
    def __init__(self, index: int, username: str, password: str, user_id: str):
        self.index = index
        self.username = username
        self.password = password
        self.id = user_id
        self.context = None
        self.page = None
        self.loaded = None                      # the sign-in page, loaded and not yet signed in
        self.errors: list = []
        self.sign_in_retries: list = []         # what the page said each time a sign-in was tried again


class Vault:
    """The administrator's side: the people, their conversations and the call settings."""

    def __init__(self, api: Api, admin_password: str, tag: str):
        self.api = api
        self.admin_password = admin_password
        self.tag = tag
        self.people: list = []
        self.pairs: dict = {}                   # pair index -> conversation id
        self.groups: dict = {}                  # (size, index) -> (conversation id, title)

    def person(self, index: int) -> Person:
        while len(self.people) <= index:
            n = len(self.people)
            username = f"{self.tag}{n:03d}"
            password = secrets.token_urlsafe(18) + "-Aa9"       # made here, used here, never printed
            code, body, _ = self.api.call("POST", "/users", {"username": username, "password": password,
                                                             "role": "user"})
            if code not in (200, 201) or not body or "id" not in body:
                raise SystemExit(f"could not make person {username} ({code}): {(body or {}).get('detail')}")
            self.people.append(Person(n, username, password, str(body["id"])))
        return self.people[index]

    def _open_conversation(self, owner: Person, body: dict) -> str:
        member = Api(self.api.base_url, self.api.insecure)
        member.login(owner.username, owner.password)
        code, answer, _ = member.call("POST", "/chat/conversations", body)
        if code not in (200, 201):
            raise SystemExit(f"could not open a conversation ({code}): {(answer or {}).get('detail')}")
        return str(answer["conversation"]["id"])

    def pair(self, index: int) -> str:
        if index not in self.pairs:
            caller, callee = self.person(2 * index), self.person(2 * index + 1)
            self.pairs[index] = self._open_conversation(caller, {"people": [callee.id]})
        return self.pairs[index]

    def group(self, size: int, index: int):
        key = (size, index)
        if key not in self.groups:
            members = [self.person(index * size + i) for i in range(size)]
            title = f"Budget {size}-{index}"
            cid = self._open_conversation(members[0], {"people": [m.id for m in members[1:]], "title": title})
            self.groups[key] = (cid, title)
        return self.groups[key]

    def set_chat_setting(self, key: str, value) -> None:
        body = {"action": "admin.chat.write", "method": "password", "code": self.admin_password}
        code, step, headers = self.api.call("POST", "/auth/second-factor/step-up", body)
        if code == 429:
            time.sleep(int(headers.get("Retry-After") or 60) + 1)
            code, step, headers = self.api.call("POST", "/auth/second-factor/step-up", body)
        if code != 200:
            raise SystemExit(f"the step-up for {key} was refused ({code})")
        code, _, _ = self.api.call("PUT", f"/settings/managed/{key}", {"value": value},
                                   headers={"X-Second-Factor": step["receipt"]})
        if code != 200:
            raise SystemExit(f"{key} could not be set ({code})")

    def calls_config(self) -> dict:
        code, body, _ = self.api.call("GET", "/chat/calls/config")
        return body if code == 200 and isinstance(body, dict) else {}

    def stored(self, key: str):
        code, body, _ = self.api.call("GET", "/settings/managed")
        rows = body if isinstance(body, list) else (body or {}).get("settings", [])
        return next((row.get("value") for row in rows if row.get("key") == key), None)

    def ensure_calls(self, relay_only: bool, group: bool = False) -> None:
        """Calls on, group calls on when asked, and "Hide network addresses" as asked; then waits until three answers
        in a row say so (each web process reads a changed setting within its refresh interval). The call settings may
        be read 30 times a minute by one account, so they are read every two seconds."""
        config = self.calls_config()
        if config.get("available") is not True:
            self.set_chat_setting("chat_calls_enabled", True)
        if group and self.stored("chat_group_calls_enabled") is not True:
            self.set_chat_setting("chat_group_calls_enabled", True)
        if bool(config.get("relay_only")) != relay_only:
            self.set_chat_setting("chat_call_relay_only", relay_only)
        end = time.monotonic() + 120
        good, answer = 0, {}
        while good < 3:
            time.sleep(2)
            answer = self.calls_config()
            ok = answer.get("available") is True and bool(answer.get("relay_only")) == relay_only
            good = good + 1 if ok else 0
            if time.monotonic() > end:
                raise SystemExit("the call settings did not take effect within two minutes")
        if relay_only and not answer.get("relay"):
            raise SystemExit("the vault offers no call relay (CALL_TURN_URLS and CALL_TURN_SECRET): nothing to measure")

    def remove_people(self) -> None:
        for person in self.people:
            self.api.call("POST", f"/users/{person.id}/delete")


# ------------------------------------------------------------------------------------------------------ the browsers

class Lab:
    """The browsers. Each person has a browser context of their own; ``--people-per-browser`` people share one
    browser (two by default: the two people of a call), so that no single browser's audio process carries every
    microphone of a large run, as no single device does in real life."""

    def __init__(self, playwright, base_url: str, insecure: bool, sign_in_at_once: int, people_per_browser: int,
                 fake_video: str = ""):
        self.playwright = playwright
        # Chromium's own fake camera draws a plain picture that costs its encoder next to nothing; a file can be shown
        # instead (``--fake-video``), such as a picture that changes everywhere in every frame, the encoder's worst case.
        self.flags = MEDIA_FLAGS + ([f"--use-file-for-fake-video-capture={fake_video}"] if fake_video else [])
        self.base_url = base_url
        self.insecure = insecure
        self.per_browser = max(1, people_per_browser)
        self.browsers: dict = {}
        self.launching = asyncio.Lock()
        self.gate = asyncio.Semaphore(max(1, sign_in_at_once))

    async def start(self) -> None:
        await self.browser_for(0)

    async def browser_for(self, index: int):
        async with self.launching:
            key = index // self.per_browser
            if key not in self.browsers:
                self.browsers[key] = await self.playwright.chromium.launch(args=self.flags)
            return self.browsers[key]

    async def open(self, person: Person) -> None:
        """Load the sign-in page and sign in, a few people at a time (``--sign-in-at-once``)."""
        if person.page is not None:
            return
        async with self.gate:
            await self.load(person)
            await self.sign_in(person)

    async def load(self, person: Person) -> None:
        """A browser context of the person's own, on the sign-in page."""
        browser = await self.browser_for(person.index)
        context = await browser.new_context(base_url=self.base_url, permissions=["microphone", "camera"],
                                            ignore_https_errors=self.insecure)
        page = await context.new_page()
        page.on("pageerror", lambda e: person.errors.append(str(e)))
        person.context, person.page = context, None
        for attempt in range(6):
            try:
                await page.goto("/", timeout=120000)
                break
            except Exception as exc:           # noqa: BLE001
                # Docker made or removed a network on this host meanwhile (another stack starting or stopping);
                # the page is loaded again once the host's networks have settled.
                if "ERR_NETWORK_CHANGED" not in str(exc) or attempt == 5:
                    raise
                await asyncio.sleep(2 * (attempt + 1))
        await page.locator("#login-screen").wait_for(state="visible", timeout=60000)
        await page.evaluate(NOTICES_JS)
        person.loaded = page

    async def sign_in(self, person: Person) -> None:
        """Sign in through the page. A sign-in the page reports as failed (its request lost when the host's
        networks changed, or turned away while the server was busy) is tried again, twice at most, and counted."""
        page = person.loaded
        dashboard = page.locator("#dashboard-screen")
        for attempt in range(3):
            await page.fill("#username", person.username)
            await page.fill("#password", person.password)
            await page.click("#login-form button[type=submit]")
            try:
                await dashboard.wait_for(state="visible", timeout=60000)
                break
            except Exception as exc:           # noqa: BLE001
                said = await notices(person, page)
                if attempt == 2 or not await page.locator("#login-screen").is_visible():
                    raise RuntimeError(f"{type(exc).__name__}: no dashboard 60 s after signing in "
                                       f"(try {attempt + 1}); the page said {said}") from exc
                person.sign_in_retries.append(said)
        await page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=120000)
        person.page, person.loaded = page, None

    async def close(self, person: Person) -> None:
        if person.context is not None:
            await person.context.close()
        person.context = person.page = person.loaded = None

    async def stop(self) -> None:
        for browser in self.browsers.values():
            await browser.close()
        self.browsers.clear()


async def notices(person: Person, page=None) -> list:
    try:
        return await (page or person.page).evaluate(NOTICES_READ_JS)
    except Exception:                          # noqa: BLE001 - the page may be gone
        return ["(page not readable)"]


async def ring_and_answer(caller: Person, callee: Person, conversation_id: str, kind: str, timeout_s=90) -> dict:
    """Place a call and answer it; the seconds each step took. A step that times out raises, saying which step and
    what each page told its person (a call the app gave up on says so)."""
    started = time.monotonic()
    times, step = {}, "ring"
    try:
        await caller.page.evaluate("([c, k]) => window.Calls.start(c, k)", [conversation_id, kind])
        card = callee.page.locator(".call-incoming")
        step = "the incoming call shown"
        await card.wait_for(state="visible", timeout=timeout_s * 1000)
        times["shown"] = time.monotonic() - started
        name = "Accept with video" if kind == "video" else "Accept"
        step = "accept"
        await card.get_by_role("button", name=name, exact=True).click()
        times["accepted"] = time.monotonic() - started
        step = "the caller connected"
        await caller.page.wait_for_function(TWO_CONNECTED_JS, timeout=timeout_s * 1000)
        step = "the answerer connected"
        await callee.page.wait_for_function(TWO_CONNECTED_JS, timeout=timeout_s * 1000)
        times["connected"] = time.monotonic() - started
        return times
    except Exception as exc:                   # noqa: BLE001 - re-raised with what the pages said
        said = {"caller": await notices(caller), "answerer": await notices(callee)}
        raise RuntimeError(f"{type(exc).__name__} waiting for {step} after {time.monotonic() - started:.0f} s; "
                           f"the pages said {said}") from exc


async def hang_up(caller: Person, callee: Person) -> None:
    await caller.page.locator(".call-stage [data-key=leave], .call-mini [data-key=leave]").first.click(timeout=30000)
    await caller.page.wait_for_function(TWO_IDLE_JS, timeout=30000)
    await callee.page.wait_for_function(TWO_IDLE_JS, timeout=30000)


async def open_conversation(person: Person, title: str) -> None:
    page = person.page
    for attempt in range(2):
        await page.click("#nav-chats")
        item = page.locator(".chat-item", has_text=title).first
        try:
            await item.wait_for(state="visible", timeout=15000)
        except Exception:                      # noqa: BLE001 - a list read before the conversation was made
            if attempt:
                raise
            await page.reload()
            await page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=60000)
            continue
        await item.click()
        await page.locator(".chat-head-title", has_text=title).wait_for(state="visible", timeout=15000)
        return


async def group_call(members: list, title: str, kind: str, timeout_s=120) -> None:
    """The first starts the call from the conversation's bar, the others join from its card, one after another."""
    await asyncio.gather(*(open_conversation(m, title) for m in members))
    first = members[0]
    start = "With video" if kind == "video" else "Start a group call"
    await first.page.locator(".group-call-start-btn", has_text=start).first.click()
    await first.page.locator(".group-call-stage").wait_for(state="visible", timeout=timeout_s * 1000)
    for member in members[1:]:
        card = member.page.locator(".group-call-card")
        await card.wait_for(state="visible", timeout=timeout_s * 1000)
        join = "Join with video" if kind == "video" else "Join"
        await card.get_by_role("button", name=join, exact=True).click()
        await member.page.locator(".group-call-stage").wait_for(state="visible", timeout=timeout_s * 1000)
    for member in members:
        await member.page.wait_for_function(GROUP_CONNECTED_JS, arg=len(members), timeout=timeout_s * 1000)


async def leave_group(members: list) -> None:
    for member in members:
        await member.page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click(
            timeout=30000)
        await member.page.wait_for_function(GROUP_IDLE_JS, timeout=30000)


async def page_stats(people: list, which: str) -> list:
    async def one(person):
        try:
            return await person.page.evaluate(STATS_JS, which)
        except Exception:                      # noqa: BLE001 - a page that cannot answer counts as in no call
            return None
    return list(await asyncio.gather(*(one(p) for p in people)))


# ----------------------------------------------------------------------------------------------------- the scenarios

class Session:
    def __init__(self, args, vault: Vault, lab: Lab, sampler: StackSampler):
        self.args = args
        self.vault = vault
        self.lab = lab
        self.sampler = sampler
        self.relay_only = None
        self.group_on = False
        self.warm = set()                       # paths warmed by a call made outside any window
        self.run = 0
        self.rest_ports = None

    def label(self, what: str) -> str:
        self.run += 1
        return f"r{self.run}-{what}"

    async def open_pages(self, people: list) -> None:
        await asyncio.gather(*(self.lab.open(p) for p in people))

    def path(self, relay_only: bool, group: bool = False) -> None:
        if self.relay_only != relay_only or (group and not self.group_on):
            self.vault.ensure_calls(relay_only, group=group or self.group_on)
            self.relay_only = relay_only
            self.group_on = self.group_on or group

    async def warm_up(self, path: str) -> None:
        """One call placed and ended outside any window, so no run pays for a path's first use."""
        if path in self.warm:
            return
        people = [self.vault.person(0), self.vault.person(1)]
        cid = self.vault.pair(0)
        await self.open_pages(people)
        await ring_and_answer(people[0], people[1], cid, "audio")
        await asyncio.sleep(3)
        await hang_up(people[0], people[1])
        self.warm.add(path)

    def relay_snapshot(self):
        if not self.args.relay_metrics:
            return None
        try:
            return relay_counters(self.args.relay_metrics)
        except (OSError, ValueError):
            return None

    async def settle_relay(self, timeout=60) -> None:
        """Wait until the relay holds no more relays than at rest, so coturn has counted the sessions that ended."""
        if not self.sampler.relay_ports:
            await asyncio.sleep(5)
            return
        end = time.monotonic() + timeout
        target = self.rest_ports or 0
        while time.monotonic() < end:
            now = relay_ports_in_use(*self.sampler.relay_ports)
            if now is not None and now <= target:
                break
            await asyncio.sleep(1)
        await asyncio.sleep(2)

    def memory_report(self, run: str, phases: list) -> dict:
        """The rest, and for each later phase its peak and median as rises from the rest."""
        rest = self.sampler.window(f"{run}:rest", f"{run}:rest-end")
        rest_sock = self.sampler.window(f"{run}:rest", f"{run}:rest-end", "sockets")
        out = {"rest_mb": in_mb(rest, "median"), "samples": {k: v["samples"] for k, v in rest.items()}}
        short = thin(rest)
        for start, end, name in phases:
            window = self.sampler.window(f"{run}:{start}", f"{run}:{end}")
            sock = self.sampler.window(f"{run}:{start}", f"{run}:{end}", "sockets")
            out[f"{name}_peak_rise_mb"] = rises(rest, window, "peak")
            out[f"{name}_median_rise_mb"] = rises(rest, window, "median")
            out[f"{name}_socket_buffers_peak_rise_mb"] = rises(rest_sock, sock, "peak")
            out[f"{name}_peak_mb"] = in_mb(window, "peak")
            out["samples"].update({f"{name}:{k}": v["samples"] for k, v in window.items()})
            short += [f"{name}:{label}" for label in thin(window)]
        if short and not self.args.allow_failures:
            raise NotAMeasurement(f"{run}: too few samples from {short} to call anything a peak")
        return out

    async def rest(self, run: str) -> None:
        self.sampler.mark(f"{run}:rest")
        await asyncio.sleep(self.args.rest_seconds)
        self.sampler.mark(f"{run}:rest-end")
        values = self.sampler.ports_values(f"{run}:rest", f"{run}:rest-end") if self.sampler.relay_ports else []
        self.rest_ports = statistics.median(values) if values else None

    def states(self) -> dict:
        return {label: container_state(name) for label, name in self.sampler.names.items()}

    # -- control

    async def control(self, spec) -> dict:
        """A known allocation inside the vault's container (and a small one in the relay's, at its own scale) must
        read back at about 100%, and a known amount of CPU at about 100%; otherwise nothing after it is trusted."""
        run = self.label("control")
        results = []
        # Under a memory limit the larger allocation would be killed for it, so a smaller pair is used there.
        limit = read_limit_mb(self.sampler.paths["vault"])
        small, large = (16, 48) if limit is not None and limit < 1024 else (64, 256)
        cases = [("vault", small), ("vault", large), ("vault", small), ("vault", large)]
        if "relay" in self.sampler.names:
            cases += [("relay", 3), ("relay", 3)]
        for case, (label, size_mb) in enumerate(cases):
            for attempt in (1, 2):
                result = await self._control_once(label, size_mb)
                result.update(case=case, attempt=attempt)
                results.append(result)
                if CONTROL_RANGE[0] <= result["ratio"] <= CONTROL_RANGE[1]:
                    break
                # A small allocation can meet a swing of the process's own memory (the vault rises and falls by about
                # 11 MB in a quiet minute), so a miss is measured once more and kept in the output beside the reading
                # that counts. Two misses in a row stop everything.
                result["measured_again"] = attempt == 1
        self._control_holds(results)
        # CPU: two seconds of work inside the vault's container, read from its cgroup, twice.
        burn = "import time\nt = time.process_time()\nwhile time.process_time() - t < 2.0:\n    pass\n"
        for n in range(2):
            self.sampler.mark(f"{run}:cpu{n}")
            await asyncio.to_thread(subprocess.run, ["docker", "exec", self.sampler.names["vault"], "python", "-c",
                                                     burn], capture_output=True, timeout=60)
            self.sampler.mark(f"{run}:cpu{n}-end")
            c0 = self.sampler.mark_named(f"{run}:cpu{n}")[2]
            c1 = self.sampler.mark_named(f"{run}:cpu{n}-end")[2]
            read = (c1["vault"] - c0["vault"]) / 1e6
            # The interpreter's own start is in the reading too (a few hundredths of a second).
            results.append({"container": "vault", "cpu_seconds_burnt": 2.0, "cpu_seconds_read": round(read, 3),
                            "ratio": round(read / 2.0, 3)})
        self._control_holds(results)
        return {"scenario": "control", "results": results}

    async def _control_once(self, label: str, size_mb: int) -> dict:
        """Allocate ``size_mb`` inside one container, hold it, free it, and read back the rise its cgroup showed."""
        name = self.sampler.names[label]
        if label == "vault":
            code = ("import time\nprint('ready', flush=True)\ntime.sleep(4)\n"
                    f"b = b'\\x01' * ({size_mb} * 1048576)\nprint('held', flush=True)\ntime.sleep(4)\n"
                    "del b\nprint('freed', flush=True)\ntime.sleep(2)\n")
            argv = ["docker", "exec", name, "python", "-c", code]
        else:
            # The relay's image has no Python: a file in its memory-backed /tmp is memory of its cgroup.
            script = (f"echo ready; sleep 4; head -c {size_mb * MB} /dev/zero > /tmp/budget-control; "
                      "echo held; sleep 4; rm -f /tmp/budget-control; echo freed; sleep 2")
            argv = ["docker", "exec", name, "sh", "-c", script]
        times = await asyncio.to_thread(_timed_lines, argv)
        if not {"ready", "held", "freed"} <= set(times):
            raise SystemExit(f"the control in {label} did not run: {sorted(times)}")
        index = self.sampler.labels.index(label)
        base = [r[index] for _, r in self.sampler.series(times["ready"] + 1.0, times["ready"] + 3.5)
                if r[index] is not None]
        held = [r[index] for _, r in self.sampler.series(times["held"] + 1.0, times["held"] + 3.5)
                if r[index] is not None]
        if len(base) < MIN_SAMPLES or len(held) < MIN_SAMPLES:
            raise SystemExit(f"the control in {label} took too few samples to read")
        read = (statistics.median(held) - statistics.median(base)) / MB
        return {"container": label, "allocated_mb": size_mb, "read_mb": round(read, 2),
                "ratio": round(read / size_mb, 3)}

    @staticmethod
    def _control_holds(results: list) -> None:
        bad = [r for r in results if not r.get("measured_again")
               and not CONTROL_RANGE[0] <= r["ratio"] <= CONTROL_RANGE[1]]
        if bad:
            raise SystemExit(f"the instrument does not read back what it was given, so nothing it reports is "
                             f"evidence: {bad}")

    # -- idle

    async def idle(self, spec) -> dict:
        run = self.label("idle")
        self.path(False)
        await self.warm_up("direct")
        for person in list(self.vault.people):
            await self.lab.close(person)
        await asyncio.sleep(5)
        await self.rest(run)
        self.sampler.mark(f"{run}:hold")
        await asyncio.sleep(self.args.hold_seconds)
        self.sampler.mark(f"{run}:hold-end")
        out = {"scenario": "idle"}
        out.update(self.memory_report(run, [("hold", "hold-end", "idle")]))
        out["cpu_percent"] = self.sampler.cpu_percent(f"{run}:rest", f"{run}:hold-end")
        values = self.sampler.ports_values(f"{run}:rest", f"{run}:hold-end") if self.sampler.relay_ports else []
        out["relay_ports_in_use"] = max(values) if values else None
        out["limits_mb"] = {label: read_limit_mb(path) for label, path in self.sampler.paths.items()}
        return out

    # -- sockets

    async def sockets(self, spec) -> dict:
        count = int(spec[1])
        run = self.label(f"sockets{count}")
        people = [self.vault.person(i) for i in range(count)]
        for person in list(self.vault.people):
            await self.lab.close(person)
        # The sign-in pages are loaded first, a few at a time; then everyone signs in at once, as when a team
        # starts at nine, and each page then loads what a signed-in person sees and opens its live socket.
        async def load(person):
            async with self.lab.gate:
                await self.lab.load(person)

        await asyncio.gather(*(load(p) for p in people))
        before_states = self.states()
        await asyncio.sleep(5)
        await self.rest(run)
        self.sampler.mark(f"{run}:sign-in")
        started = time.monotonic()
        outcomes = await asyncio.gather(*(self.lab.sign_in(p) for p in people), return_exceptions=True)
        signed_in = time.monotonic() - started
        failed = [f"person {i}: {type(o).__name__}: {str(o).splitlines()[0][:300] if str(o) else ''}"
                  for i, o in enumerate(outcomes) if isinstance(o, BaseException)]
        if failed and not self.args.allow_failures:
            raise NotAMeasurement(f"{run}: {len(failed)} of {count} people could not sign in: {failed[:4]}")
        self.sampler.mark(f"{run}:hold")
        await asyncio.sleep(self.args.hold_seconds)
        self.sampler.mark(f"{run}:hold-end")
        for person in people:
            await self.lab.close(person)
        self.sampler.mark(f"{run}:after")
        await asyncio.sleep(self.args.after_seconds)
        self.sampler.mark(f"{run}:after-end")
        out = {"scenario": "sockets", "people": count, "sign_in_seconds": round(signed_in, 1),
               "signed_in": count - len(failed), "sign_in_failures": failed[:8]}
        out.update(self.memory_report(run, [("sign-in", "hold", "sign_in"), ("hold", "hold-end", "open"),
                                            ("after", "after-end", "closed")]))
        out["cpu_percent_sign_in"] = self.sampler.cpu_percent(f"{run}:sign-in", f"{run}:hold")
        out["cpu_percent_open"] = self.sampler.cpu_percent(f"{run}:hold", f"{run}:hold-end")
        out["events"] = self.sampler.events_between(f"{run}:rest", f"{run}:after-end")
        # A container killed for memory is started again by Docker, with counters of its own: its restarts say it.
        out["containers_before"], out["containers_after"] = before_states, self.states()
        return out

    # -- calls and group calls

    async def _measure(self, run: str, everyone: list, which: str, connections: int, kind: str, path: str,
                       calls: int, connect, end) -> dict:
        """Rest, connect, hold, end, and what each phase cost. ``connect`` and ``end`` are coroutines' factories."""
        before_states = self.states()
        await asyncio.sleep(3)
        counters_before = self.relay_snapshot()
        await self.rest(run)

        self.sampler.mark(f"{run}:ring")
        started = time.monotonic()
        outcomes = await connect()
        failures = [f"call {i}: {type(o).__name__}: {str(o).splitlines()[0][:1200] if str(o) else ''}"
                    for i, o in enumerate(outcomes) if isinstance(o, BaseException)]
        connect_seconds = time.monotonic() - started
        each = [o["connected"] for o in outcomes if isinstance(o, dict) and "connected" in o]
        # With --allow-failures a run is kept with the calls that did connect; what is per call is per one of those.
        connected = calls - sum(1 for o in outcomes if isinstance(o, BaseException))
        self.sampler.mark(f"{run}:hold")
        await asyncio.sleep(5)                   # past the first seconds, while the picture ramps up
        first = await page_stats(everyone, which)
        t_first = time.monotonic()
        await asyncio.sleep(self.args.hold_seconds)
        last = await page_stats(everyone, which)
        t_last = time.monotonic()
        self.sampler.mark(f"{run}:hold-end")
        problems = failures + path_problems(first, last, path, kind, connections)

        ends = await end()
        problems += [f"call {i}: did not end: {type(o).__name__}" for i, o in enumerate(ends)
                     if isinstance(o, BaseException)]
        self.sampler.mark(f"{run}:after")
        await asyncio.sleep(self.args.after_seconds)
        self.sampler.mark(f"{run}:after-end")
        await self.settle_relay()
        counters_after = self.relay_snapshot()
        after_states = self.states()

        if problems and not self.args.allow_failures:
            raise NotAMeasurement(f"{run}: the calls were not what this run says, so it is not a measurement: "
                                  f"{problems[:8]}")
        out = {"connect_seconds": round(connect_seconds, 1), "problems": problems, "calls_connected": connected,
               "each_connected_seconds": {"median": round(statistics.median(each), 1), "max": round(max(each), 1)}
               if each else None,
               "hold_seconds_measured": round(t_last - t_first, 1)}
        out.update(self.memory_report(run, [("ring", "hold-end", "call"), ("hold", "hold-end", "hold"),
                                            ("after", "after-end", "after")]))
        out["cpu_percent_connect"] = self.sampler.cpu_percent(f"{run}:ring", f"{run}:hold")
        out["cpu_percent_hold"] = self.sampler.cpu_percent(f"{run}:hold", f"{run}:hold-end")
        out["media"] = media_summary(first, last, t_last - t_first, kind)
        out["paths"] = sorted({f"{loc}/{proto}" for s in last if s for loc, proto in zip(s["locals"], s["protocols"])})
        if self.sampler.relay_ports:
            # While connecting a browser takes a relay for each way it might use; once connected it may let go of
            # those it does not use. Both are counted.
            peak = self.sampler.ports_values(f"{run}:ring", f"{run}:hold-end")
            held = self.sampler.ports_values(f"{run}:hold", f"{run}:hold-end")
            rest_ports = self.rest_ports or 0
            out["relay_ports"] = {
                "rest": rest_ports, "peak": max(peak) if peak else None,
                "held_median": statistics.median(held) if held else None,
                "peak_per_call": round((max(peak) - rest_ports) / connected, 2) if peak and connected else None,
                "held_per_call": round((statistics.median(held) - rest_ports) / connected, 2)
                if held and connected else None}
        rates = relayed_rates(first, last, t_last - t_first)
        rates["per_call_into_relay_kbps"] = round(rates["into_relay_mbps"] * 1000 / connected, 1) if connected else None
        rates["per_call_out_of_relay_kbps"] = round(rates["out_of_relay_mbps"] * 1000 / connected, 1) if connected else None
        out["relay_bandwidth_from_browsers"] = rates
        if counters_before is not None and counters_after is not None:
            finished = {key: counters_after.get(key, 0) - counters_before.get(key, 0)
                        for key in sorted(counters_after) if key.startswith("turn_traffic_")}
            out["relay_counters_finished"] = finished
            # The same bytes counted by the browsers, from the start of each connection to the last reading: what
            # the pages sent to the relay, each packet with its 4-byte TURN header (coturn counts UDP payloads).
            browsers = sum(b["relayed_bytes_sent"] + 4 * b["relayed_packets_sent"] for b in last if b)
            out["relay_bytes_cross_check"] = {
                "browsers_sent_to_relay": browsers, "relay_received_from_clients": finished.get("turn_traffic_rcvb"),
                "ratio": round(finished["turn_traffic_rcvb"] / browsers, 3)
                if browsers and finished.get("turn_traffic_rcvb") else None}
        out["events"] = self.sampler.events_between(f"{run}:rest", f"{run}:after-end")
        out["containers_before"], out["containers_after"] = before_states, after_states
        out["browser_errors"] = sum(len(p.errors) for p in everyone)
        return out

    async def calls(self, spec) -> dict:
        count, kind, path = int(spec[1]), spec[2], spec[3]
        if kind not in ("audio", "video") or path not in ("direct", "relay"):
            raise SystemExit(f"not a calls scenario: {':'.join(spec)}")
        run = self.label(f"calls{count}-{kind}-{path}")
        self.path(path == "relay")
        pairs = [(self.vault.person(2 * i), self.vault.person(2 * i + 1), self.vault.pair(i)) for i in range(count)]
        everyone = [p for a, b, _ in pairs for p in (a, b)]
        await self.open_pages(everyone)
        await self.warm_up(path)

        async def one(i, a, b, cid):
            await asyncio.sleep(i * self.args.stagger)
            return await ring_and_answer(a, b, cid, kind)

        async def connect():
            return await asyncio.gather(*(one(i, a, b, cid) for i, (a, b, cid) in enumerate(pairs)),
                                        return_exceptions=True)

        async def end():
            return await asyncio.gather(*(hang_up(a, b) for a, b, _ in pairs), return_exceptions=True)

        out = {"scenario": "calls", "calls": count, "kind": kind, "path": path, "stagger_seconds": self.args.stagger}
        out.update(await self._measure(run, everyone, "two", 1, kind, path, count, connect, end))
        return out

    async def group(self, spec) -> dict:
        size, kind, path = int(spec[1]), spec[2], spec[3]
        groups = int(spec[4]) if len(spec) > 4 else 1
        if kind not in ("audio", "video") or path not in ("direct", "relay") or not 2 < size <= 6:
            raise SystemExit(f"not a group scenario: {':'.join(spec)}")
        run = self.label(f"group{size}x{groups}-{kind}-{path}")
        self.path(path == "relay", group=True)
        calls = []
        for g in range(groups):
            cid, title = self.vault.group(size, g)
            calls.append(([self.vault.person(g * size + i) for i in range(size)], title))
        everyone = [p for members, _ in calls for p in members]
        await self.open_pages(everyone)
        await self.warm_up(path)

        async def connect():
            return await asyncio.gather(*(group_call(members, title, kind) for members, title in calls),
                                        return_exceptions=True)

        async def end():
            return await asyncio.gather(*(leave_group(members) for members, _ in calls), return_exceptions=True)

        out = {"scenario": "group", "people": size, "groups": groups, "kind": kind, "path": path}
        out.update(await self._measure(run, everyone, "group", size - 1, kind, path, groups, connect, end))
        return out

    # -- churn

    async def churn(self, spec) -> dict:
        count, seconds = int(spec[1]), float(spec[2])
        run = self.label(f"churn{count}")
        self.path(False)
        pairs = [(self.vault.person(2 * i), self.vault.person(2 * i + 1), self.vault.pair(i)) for i in range(count)]
        await self.open_pages([p for a, b, _ in pairs for p in (a, b)])
        await self.warm_up("direct")
        await self.rest(run)
        self.sampler.mark(f"{run}:churn")
        deadline = time.monotonic() + seconds
        done, failed = [0], []

        async def cycle(a, b, cid):
            turn = 0
            while time.monotonic() < deadline:
                started = time.monotonic()
                caller, callee = (a, b) if turn % 2 == 0 else (b, a)
                try:
                    await ring_and_answer(caller, callee, cid, "audio", timeout_s=45)
                    await asyncio.sleep(1)
                    await hang_up(caller, callee)
                    done[0] += 1
                except Exception as exc:       # noqa: BLE001 - counted, and the pair goes on
                    failed.append(f"{type(exc).__name__}: {str(exc).splitlines()[0][:120] if str(exc) else ''}")
                    for p in (caller, callee):
                        try:
                            await p.page.evaluate("() => window.Calls && window.Calls.reset && window.Calls.reset()")
                        except Exception:      # noqa: BLE001
                            pass
                    await asyncio.sleep(5)
                turn += 1
                # The two take turns to call: each places at most one call in two cycles, well under the 12 a minute
                # a person may place.
                await asyncio.sleep(max(0.0, 3.0 - (time.monotonic() - started)))

        await asyncio.gather(*(cycle(a, b, cid) for a, b, cid in pairs))
        self.sampler.mark(f"{run}:churn-end")
        self.sampler.mark(f"{run}:after")
        await asyncio.sleep(self.args.after_seconds)
        self.sampler.mark(f"{run}:after-end")
        if failed and not self.args.allow_failures and len(failed) > done[0] // 20:
            raise NotAMeasurement(f"{run}: {len(failed)} of {done[0] + len(failed)} calls failed: "
                                  f"{sorted(set(failed))[:5]}")
        out = {"scenario": "churn", "pairs": count, "seconds": seconds, "calls_completed": done[0],
               "calls_per_minute": round(done[0] / seconds * 60, 1), "failures": len(failed),
               "failure_kinds": sorted(set(failed))[:5]}
        out.update(self.memory_report(run, [("churn", "churn-end", "churn"), ("after", "after-end", "after")]))
        out["cpu_percent_churn"] = self.sampler.cpu_percent(f"{run}:churn", f"{run}:churn-end")
        values = self.sampler.ports_values(f"{run}:churn", f"{run}:churn-end") if self.sampler.relay_ports else []
        out["relay_ports_max"] = max(values) if values else None
        out["events"] = self.sampler.events_between(f"{run}:rest", f"{run}:after-end")
        return out


def _timed_lines(argv) -> dict:
    """Run ``argv`` and note when each line it prints arrives."""
    times = {}
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as proc:
        for line in proc.stdout:
            times[line.strip()] = time.monotonic()
    return times


SHAPES = {"control": (1,), "idle": (1,), "sockets": (2,), "calls": (4,), "group": (4, 5), "churn": (3,)}


def parse_scenario(text: str) -> list:
    spec = text.split(":")
    if spec[0] not in SHAPES or len(spec) not in SHAPES[spec[0]]:
        raise argparse.ArgumentTypeError(f"not a scenario: {text}")
    return spec


def table_line(result: dict) -> str:
    name = result["scenario"]
    if "refused" in result:
        return f"{result.get('spec', name):<30} REFUSED: {result['refused'][:300]}"
    if name == "control":
        return "control  " + "  ".join(f"{r['container']}:{r['ratio']:.3f}" for r in result["results"])
    key = next((k for k in ("call_peak_rise_mb", "open_median_rise_mb", "churn_peak_rise_mb", "idle_peak_rise_mb")
                if k in result), None)
    what = {"sockets": f"sockets {result.get('people')}",
            "calls": f"calls {result.get('calls')} {result.get('kind')} {result.get('path')}",
            "group": f"group {result.get('people')}x{result.get('groups')} {result.get('kind')} {result.get('path')}",
            "churn": f"churn {result.get('pairs')} pairs"}.get(name, name)
    cells = "  ".join(f"{k} {v}" for k, v in (result.get(key) or {}).items())
    return f"{what:<30} {key}: {cells}"


async def quiet_host(below: float, longest: float = 900) -> dict | None:
    """Wait until the host's load over a minute is below ``below``: a host shared with other work can starve the
    browsers so that calls take longer to connect than the app waits for. How long it waited is reported."""
    if not below:
        return None
    started = time.monotonic()
    while os.getloadavg()[0] >= below and time.monotonic() - started < longest:
        await asyncio.sleep(10)
    return {"seconds": round(time.monotonic() - started), "load_at_start": round(os.getloadavg()[0], 1),
            "below": below}


async def main_async(args) -> dict:
    from playwright.async_api import async_playwright

    password = os.environ.get("VAULT_ADMIN_PASS", "")
    if not password:
        raise SystemExit("set VAULT_ADMIN_PASS")
    api = Api(args.base_url, args.insecure)
    api.login(args.admin_user, password)
    containers = {"vault": args.vault, "db": args.db, "redis": args.redis}
    if args.relay:
        containers["relay"] = args.relay
    ports = None
    if args.relay_ports:
        low, high = (int(x) for x in args.relay_ports.split("-"))
        relay_cgroup = cgroup_path(container_id(args.relay))[len(CGROUP_ROOT):] if args.relay else None
        ports = (args.relay_address, low, high, relay_cgroup)
    sampler = StackSampler(containers, relay_ports=ports)
    sampler.start()
    vault = Vault(api, password, args.tag or f"cb{secrets.token_hex(2)}p")
    results, refused = [], None
    try:
        async with async_playwright() as playwright:
            lab = Lab(playwright, args.base_url, args.insecure, args.sign_in_at_once, args.people_per_browser,
                      args.fake_video)
            await lab.start()
            session = Session(args, vault, lab, sampler)
            # Group calls are turned on before any page opens: a page reads which kinds of call it offers as it
            # signs in.
            wants_groups = any(spec[0] == "group" for spec in args.scenario)
            vault.ensure_calls(False, group=wants_groups)
            session.relay_only, session.group_on = False, wants_groups
            try:
                for spec in args.scenario:
                    for _ in range(1 if spec[0] == "control" else args.repeat):
                        earlier = []
                        tried_again = sum(len(p.sign_in_retries) for p in vault.people)
                        for attempt in range(1 if args.allow_failures else 2):
                            waited = await quiet_host(args.wait_for_load)
                            try:
                                result = await getattr(session, spec[0])(spec)
                                break
                            except (NotAMeasurement, Exception) as exc:     # noqa: BLE001 - recorded, never a figure
                                if spec[0] == "control":
                                    raise
                                # Recorded as what it is; the run is made once more, from closed pages, and both
                                # are reported.
                                earlier.append(f"{type(exc).__name__}: {str(exc)[:6000]}")
                                result = {"scenario": spec[0], "spec": ":".join(spec), "refused": earlier[-1]}
                                for person in list(vault.people):
                                    try:
                                        await lab.close(person)
                                    except Exception:                      # noqa: BLE001
                                        person.context = person.page = None
                                session.warm.clear()
                        if earlier and "refused" not in result:
                            result["refused_before"] = earlier
                        result["spec"] = ":".join(spec)
                        result["load_average"] = os.getloadavg()
                        result["waited_for_load"] = waited
                        result["sign_ins_tried_again"] = sum(len(p.sign_in_retries) for p in vault.people) - tried_again
                        results.append(result)
                        print(table_line(result), file=sys.stderr, flush=True)
                        if args.out:
                            _write(args.out, results, None, containers, sampler, args)
            except NotAMeasurement as exc:
                refused = str(exc)
            finally:
                await lab.stop()
    finally:
        sampler.stop()
        if not args.keep_people:
            vault.remove_people()
    return _report(results, refused, containers, sampler, args)


def _report(results, refused, containers, sampler, args) -> dict:
    return {"results": results, "refused": refused, "containers": containers, "sampler_gaps": sampler.gaps,
            "repeat": args.repeat, "rest_seconds": args.rest_seconds, "hold_seconds": args.hold_seconds,
            "people_per_browser": args.people_per_browser, "stagger_seconds": args.stagger,
            "camera": os.path.basename(args.fake_video) if args.fake_video else "the browser's own fake camera"}


def _write(path, results, refused, containers, sampler, args) -> None:
    """Written after every run, so a run that dies later leaves what it measured."""
    with open(path, "w") as f:
        f.write(json.dumps(_report(results, refused, containers, sampler, args), indent=2, default=str) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--insecure", action="store_true",
                        help="accept the stack's own certificate (a test stack on this host)")
    parser.add_argument("--vault", required=True, help="the web container (vault, or vault-api in split mode)")
    parser.add_argument("--db", required=True)
    parser.add_argument("--redis", required=True)
    parser.add_argument("--relay", help="the call relay's container")
    parser.add_argument("--relay-address", help="the address the relay makes its relays on")
    parser.add_argument("--relay-ports", help="the relay's port range, MIN-MAX")
    parser.add_argument("--relay-metrics", help="coturn's Prometheus endpoint, if it runs one")
    parser.add_argument("--scenario", type=parse_scenario, action="append", required=True)
    parser.add_argument("--repeat", type=int, default=2)
    parser.add_argument("--rest-seconds", type=float, default=20)
    parser.add_argument("--hold-seconds", type=float, default=60)
    parser.add_argument("--after-seconds", type=float, default=20)
    parser.add_argument("--sign-in-at-once", type=int, default=4,
                        help="sign-ins at once while preparing a run (sockets signs its people in all at once)")
    parser.add_argument("--fake-video", default="",
                        help="a .y4m or .mjpeg file the fake camera shows instead of Chromium's own picture")
    parser.add_argument("--people-per-browser", type=int, default=2,
                        help="people sharing one browser (each in a context of their own)")
    parser.add_argument("--allow-failures", action="store_true",
                        help="record failed calls and out-of-memory events instead of refusing the run")
    parser.add_argument("--stagger", type=float, default=0.5,
                        help="seconds between the starts of the calls of a calls: run (people do not all press "
                             "the button in the same instant; a host running every browser at once cannot open "
                             "all their microphones in the same instant either)")
    parser.add_argument("--wait-for-load", type=float, default=0,
                        help="on a shared host: before each run, wait (up to 15 minutes) until the host's load "
                             "average over a minute is below this; 0 does not wait")
    parser.add_argument("--keep-people", action="store_true")
    parser.add_argument("--tag", help="prefix of the people this run makes")
    parser.add_argument("--out")
    args = parser.parse_args()
    if args.relay_ports and not args.relay_address:
        parser.error("--relay-ports needs --relay-address")
    report = asyncio.run(main_async(args))
    text = json.dumps(report, indent=2, default=str)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
    else:
        print(text)
    if report["refused"]:
        print(f"REFUSED: {report['refused']}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
