"""Live: the host's making of a temporary administrator for a run of the administration on demand, on a running
stack and its PostgreSQL.

How long the host's command takes to answer on a small server: a deployment under the personal profile may run
on one vCPU and 1 GB, and a managing operator's tooling gives up on the command after 14 seconds. The command runs in
a container of its own, made from the web container's image with those limits, the web container's mounts and
environment, and its network.
Until the command that makes an account exists, the measurement runs the host's ``invite``, which loads the web app
and writes one row in one transaction as that command will; each invitation it makes is revoked."""
import json
import os
import subprocess
import time
import uuid

import pytest

from conftest import API_CONTAINER, HOST_INVITE_HOURS, host_command

pytestmark = pytest.mark.integration

# A small server's limits, and the time the command's caller waits for its answer.
CPUS, MEMORY = "1", "1g"
ALARM_SECONDS = 14.0
RUNS = 5


def _docker(*args, timeout=60, env=None):
    try:
        return subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, env=env)
    except FileNotFoundError as exc:
        pytest.skip(f"docker unavailable: {exc}")


def _web_container():
    """(the web container's image, its environment as a dict): skipped when there is no such container."""
    done = _docker("inspect", "--format", "{{json .Config}}", API_CONTAINER)
    if done.returncode != 0:
        pytest.skip(f"no {API_CONTAINER} container on this host to measure beside")
    config = json.loads(done.stdout)
    env = dict(entry.split("=", 1) for entry in config.get("Env") or [] if "=" in entry)
    return config["Image"], env


def _on_a_small_server(image, env, *command):
    """Run ``command`` in a container with a small server's limits: (seconds until it answered, exit status, the JSON line
    it answered or {}). The environment is handed over by name (docker reads each value from this process), so no
    secret is written to a file or shown on a command line. The container is removed when it ends, and by its exact
    name if it outlives the wait."""
    name = f"dv-small-server-{uuid.uuid4().hex[:12]}"
    passed = dict(os.environ)
    names = []
    for key, value in env.items():
        passed[key] = value
        names += ["-e", key]
    started = time.monotonic()
    try:
        done = _docker("run", "--rm", "--name", name, "--cpus", CPUS, "--memory", MEMORY, "--memory-swap", MEMORY,
                       "--network", f"container:{API_CONTAINER}", "--volumes-from", API_CONTAINER, *names,
                       image, *command, timeout=180, env=passed)
    finally:
        took = time.monotonic() - started
        if _docker("ps", "-aq", "--filter", f"name=^{name}$").stdout.strip():
            _docker("rm", "-f", name)
    lines = [line for line in (done.stdout or "").splitlines() if line.strip()]
    try:
        answer = json.loads(lines[-1]) if lines else {}
    except ValueError:
        answer = {}
    return took, done.returncode, answer


def test_make_answers_within_its_alarm_on_a_small_server(record_property):
    image, env = _web_container()
    times, tokens = [], []
    try:
        for n in range(RUNS):
            took, code, answer = _on_a_small_server(
                image, env, "python", "-m", "app.core.host_operator", "invite",
                "--email", f"small-server-{uuid.uuid4().hex[:8]}@example.com", "--ttl-hours", HOST_INVITE_HOURS)
            assert code == 0 and answer.get("ok") is True, (code, answer)
            tokens.append(answer["token"])
            times.append(took)
    finally:
        for token in tokens:
            host_command("revoke-invite", "--token", token)
    worst = max(times)
    record_property("worst_seconds", round(worst, 2))
    print(f"\nThe host's command on {CPUS} vCPU and {MEMORY}: " + ", ".join(f"{t:.2f} s" for t in times)
          + f"; the worst {worst:.2f} s (the caller waits {ALARM_SECONDS:.0f} s).")
    assert worst < ALARM_SECONDS, times
