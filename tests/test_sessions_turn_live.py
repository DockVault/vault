"""The account's turn at its sessions, on a real PostgreSQL (app/api/api_server.py _sessions_turn).

A renewal ("Stay signed in") puts a new session in the place of one; a sign-out everywhere ends all of an
account's sessions. Each takes the account's turn before it reads the sessions, so neither sees half of the
other. Here the turn is held from a database session of the test's own, as a renewal or a revocation in progress
would hold it: the renewal of that account waits and then goes through, another account's does not wait, a
sign-out everywhere waits too. Then the two are raced for real, many times: when both have answered, no token of
the account works, whichever came first.
"""
import os
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest
import requests

from conftest import ApiClient, BASE_URL

pytestmark = pytest.mark.integration

DB = os.environ.get("VAULT_DB_CONTAINER", "vault-db")
TURN_CLASS = 0x5354          # app/core/sign_in_lockout.py _SESSIONS_TURN_LOCK_CLASS (a unit test pins the value there)


def _psql(sql):
    out = subprocess.run(["docker", "exec", DB, "psql", "-U", "sftp_user", "-d", "sftp_db", "-tAc", sql],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[:300]
    return out.stdout.strip()


def _turns(which, seconds=30):
    """Until a session of the database has an account's turn (``which``: "granted") or waits for one ("NOT granted")."""
    deadline = time.monotonic() + seconds
    while _psql(f"SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND classid={TURN_CLASS} AND {which}") == "0":
        assert time.monotonic() < deadline, f"no turn was ever {which}"
        time.sleep(0.05)


@contextmanager
def _the_turn_held(user_id):
    """A transaction of the test's own has the account's turn until this ends: no time is set, so nothing here goes by
    how fast the machine is. A call of the vault waits for it for 5 s at most (the connections' lock_timeout)."""
    account = str(uuid.UUID(str(user_id)))
    holder = subprocess.Popen(["docker", "exec", "-i", DB, "psql", "-U", "sftp_user", "-d", "sftp_db", "-tA"],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
    try:
        holder.stdin.write(f"BEGIN; SELECT pg_advisory_xact_lock({TURN_CLASS}, hashtext('{account}'));\n")
        holder.stdin.flush()
        _turns("granted")
        yield
    finally:
        holder.communicate("COMMIT;\n", timeout=30)


def _me(token):
    return requests.get(f"{BASE_URL}/users/me", headers={"Authorization": f"Bearer {token}"}, timeout=15)


def _extend(token):
    return requests.post(f"{BASE_URL}/auth/session/extend", headers={"Authorization": f"Bearer {token}"}, timeout=30)


def _signed_in(user):
    client = ApiClient()
    client.login(user["_username"], user["_password"])
    return client.token


def test_a_renewal_waits_for_its_accounts_turn_and_another_accounts_does_not(admin):
    """Mutations: the renewal takes no turn (never seen waiting); one turn for all accounts (the other's renewal is not
    answered while the turn is held)."""
    u, v = admin.create_user(role="user"), admin.create_user(role="user")
    try:
        mine, theirs = _signed_in(u), _signed_in(v)
        with ThreadPoolExecutor(1) as beside:
            with _the_turn_held(u["id"]):
                renewal = beside.submit(_extend, mine)
                _turns("NOT granted")
                other = _extend(theirs)
                assert other.status_code == 200, other.text
                assert not renewal.done(), renewal.result().text
            renewed = renewal.result(timeout=30)
        assert renewed.status_code == 200, renewed.text
        # It went through once the turn was free: the new token works and the old one is dead.
        assert _me(renewed.json()["access_token"]).status_code == 200 and _me(mine).status_code == 401
    finally:
        admin.delete_user(u["id"])
        admin.delete_user(v["id"])


def test_a_sign_out_everywhere_waits_for_the_same_turn(admin):
    """Mutation: the sign-out everywhere takes no turn: never seen waiting."""
    u = admin.create_user(role="user")
    try:
        token = _signed_in(u)
        with ThreadPoolExecutor(1) as beside:
            with _the_turn_held(u["id"]):
                ending = beside.submit(admin.post, f"/users/{u['id']}/terminate-sessions")
                _turns("NOT granted")
                assert not ending.done(), ending.result().text
            ended = ending.result(timeout=30)
        assert ended.status_code == 200 and ended.json()["terminated_count"] >= 1, ended.text
        assert _me(token).status_code == 401
    finally:
        admin.delete_user(u["id"])


def _sign_out(token):
    return requests.post(f"{BASE_URL}/auth/sign-out", headers={"Authorization": f"Bearer {token}"}, json={}, timeout=30)


def test_no_token_outlives_a_sign_out_that_races_a_renewal(admin):
    """A client that renews its sign-in and signs out in the same moment, both with the token it has. Mutation: the
    session in the renewed one's place not looked for: the renewal's token goes on working, caught."""
    u = admin.create_user(role="user")
    try:
        outcomes = set()
        for _round in range(15):
            token, answers, start = _signed_in(u), {}, threading.Barrier(2)

            def send(name, call, token=token, answers=answers, start=start):
                start.wait()
                answers[name] = call(token)
            racers = [threading.Thread(target=send, args=pair) for pair in (("renewal", _extend), ("out", _sign_out))]
            for racer in racers:
                racer.start()
            for racer in racers:
                racer.join(timeout=60)
            assert answers["out"].status_code == 200 and answers["out"].json()["session_ended"] is True, \
                answers["out"].text
            assert answers["renewal"].status_code in (200, 401), answers["renewal"].text
            outcomes.add(answers["renewal"].status_code)
            assert _me(token).status_code == 401
            if answers["renewal"].status_code == 200:
                assert _me(answers["renewal"].json()["access_token"]).status_code == 401
        assert outcomes
    finally:
        admin.delete_user(u["id"])


def test_no_token_outlives_a_sign_out_everywhere_that_races_a_renewal(admin):
    u = admin.create_user(role="user")
    try:
        outcomes = set()
        for _round in range(15):
            token = _signed_in(u)
            answers = {}
            start = threading.Barrier(2)

            def renew():
                start.wait()
                answers["renewal"] = _extend(token)

            def sign_out_everywhere():
                start.wait()
                answers["revocation"] = admin.post(f"/users/{u['id']}/terminate-sessions")
            racers = [threading.Thread(target=renew), threading.Thread(target=sign_out_everywhere)]
            for racer in racers:
                racer.start()
            for racer in racers:
                racer.join(timeout=30)
            assert answers["revocation"].status_code == 200, answers["revocation"].text
            assert answers["renewal"].status_code in (200, 401), answers["renewal"].text
            outcomes.add(answers["renewal"].status_code)
            # Whichever came first, nothing of the account is signed in now.
            assert _me(token).status_code == 401
            if answers["renewal"].status_code == 200:
                assert _me(answers["renewal"].json()["access_token"]).status_code == 401
        assert outcomes        # 200: the renewal came first and its session was ended; 401: it came second
    finally:
        admin.delete_user(u["id"])
