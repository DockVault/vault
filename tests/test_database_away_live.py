"""The database stopped under a running vault and started again: every request in between is answered 503, never
500, and the vault answers as before once it is back (app/core/database_away.py).

An update stops the cache, then the database, then the vault, and the vault answers for the seconds in between. The
same here, in that order: reads, a sign-in and a write sent while both are gone are each answered 503 with the busy
reason and the wait (nothing was written), the log has one line for the outage and one when it answers again, and
the same requests are answered as before after both are started.
"""
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone

import pytest
import requests

from conftest import BASE_URL, wait_out_breaker_cooldown
from _account_change_helpers import API, DB, REDIS

pytestmark = pytest.mark.integration

AWAY_SAID = "The vault cannot reach its database right now, so nothing was done. Try again in a moment."


def _docker(*args, timeout=90):
    try:
        return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        pytest.skip(f"docker unavailable: {exc}")


def _ask(admin, names, *, write=True):
    """A read of the person, a list of vaults, a write (a vault made, under a name of its own, kept in ``names``) and a
    sign-in, as the web app sends them."""
    auth = {"Authorization": f"Bearer {admin.token}"}
    names.append(f"away-{uuid.uuid4().hex[:12]}")
    sent = [
        ("GET", "/users/me", {}),
        ("GET", "/vaults", {}),
        ("POST", "/vaults", {"json": {"name": names[-1]}}),
        ("POST", "/auth/login", {"json": {"username": f"nobody-{uuid.uuid4().hex[:8]}", "password": "not-it"},
                                 "no_auth": True}),
    ]
    got = []
    for method, path, more in sent if write else [one for one in sent if one[0] == "GET"]:
        headers = {} if more.pop("no_auth", False) else auth
        try:
            r = requests.request(method, BASE_URL + path, headers=headers, timeout=30, **more)
        except requests.RequestException as exc:
            got.append((method, path, None, None, None, type(exc).__name__))
            continue
        try:
            body = r.json()
        except ValueError:
            body = None
        got.append((method, path, r.status_code, r.headers.get("Retry-After"), body, None))
    return got


def _reads(admin):
    """Reads, once a second for twelve seconds: some sent while the database is away, some after (few enough to stay
    well inside the rate limits)."""
    got, until = [], time.monotonic() + 12
    while time.monotonic() < until:
        got.extend(_ask(admin, [], write=False))
        time.sleep(1)
    return got


def _wait_until_it_answers(admin, within=120):
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        try:
            if requests.get(BASE_URL + "/users/me", headers={"Authorization": f"Bearer {admin.token}"},
                            timeout=10).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(1)
    return False


def test_the_database_stopped_and_started_again_under_a_running_vault(admin):
    probe = _docker("inspect", "-f", "{{.State.Running}}", DB)
    if probe.returncode != 0 or probe.stdout.strip() != "true":
        pytest.skip(f"no running database container {DB} to stop")
    assert _wait_until_it_answers(admin, within=30)
    since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    sent_while_away = []
    during = []
    straddling = []
    rounds = []
    try:
        assert _docker("stop", REDIS).returncode == 0
        assert _docker("stop", DB).returncode == 0
        for _ in range(3):
            during.extend(_ask(admin, sent_while_away))
        # Then pages that are still asking when the database is started again, as people use it: none is answered
        # 500, and a request still waiting on it that fails late is the same outage, with no second line.
        rounds = [threading.Thread(target=lambda: straddling.extend(_reads(admin))) for _ in range(4)]
        for one in rounds:
            one.start()
        time.sleep(3)
    finally:
        _docker("start", DB)
        _docker("start", REDIS)
        for one in rounds:
            one.join(180)
        back = _wait_until_it_answers(admin)
        wait_out_breaker_cooldown()
    assert back, "the vault did not answer within two minutes of the database's start"
    assert straddling and all(s in (503, 200) for _m, _p, s, _r, _b, _f in straddling), straddling

    statuses = [g[2] for g in during]
    assert 500 not in statuses, during
    for method, path, status, retry_after, body, failed in during:
        assert failed is None and status == 503, (method, path, status, body, failed)
        assert retry_after == "5" and body == {"detail": AWAY_SAID, "reason": "busy"}, (method, path, body)

    made = []
    after = _ask(admin, made)
    by = {(m, p): (s, b) for m, p, s, _r, b, _f in after}
    assert by[("GET", "/users/me")][0] == 200 and by[("GET", "/vaults")][0] == 200, after
    assert by[("POST", "/vaults")][0] in (200, 201), after
    assert by[("POST", "/auth/login")][0] == 401, after
    # Not one of the vaults asked for while the database was gone was made; the one asked for after was.
    auth = {"Authorization": f"Bearer {admin.token}"}
    listed = requests.get(BASE_URL + "/vaults", headers=auth, timeout=30).json()
    listed = listed.get("vaults", listed.get("items", [])) if isinstance(listed, dict) else listed
    there = {v.get("name"): v.get("id") for v in listed if isinstance(v, dict)}
    assert len(sent_while_away) == 3 and not set(sent_while_away) & set(there), sorted(there)
    assert made[0] in there, sorted(there)

    logs = _docker("logs", "--since", since, API)
    logged = logs.stdout + logs.stderr
    assert logged.count("the database cannot be reached:") == 1, logged[-4000:]
    assert logged.count("the database answers again after") == 1, logged[-4000:]
    assert "Unhandled exception" not in logged, logged[-4000:]

    requests.delete(f"{BASE_URL}/vaults/{there[made[0]]}", timeout=30, headers=auth)
