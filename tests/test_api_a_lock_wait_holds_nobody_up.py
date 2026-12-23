"""Live: a request that waits for a database lock, or that ends holding one, holds up nobody else.

The web server answers everybody on one event loop. Eight equal requests of one ordinary person, each refused after it
took a lock, used to hold everybody up for half a minute (app/core/request_end.py), and so did a request that waited
for a row another transaction held (app/core/lock_wait.py). While each of these runs, a second person asks for their
own account: the answer never takes nearly as long as the row is held, on a busy machine either."""
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest
import requests

from _account_change_helpers import DB, psql, signed_in
from conftest import BASE_URL, ZK_ENC_NAME_STUB, create_zk_vault, personal, unique

LONGEST = 2.0            # below HELD_SECONDS by a good part: whoever is held up waits for all of that
HOLDER = "lock-wait-holder"
HELD_SECONDS = 3.5


@pytest.fixture
def two(admin):
    """Two ordinary people, signed in: the one who asks, and the one who must not notice."""
    made = [admin.create_user() for _ in range(2)]
    try:
        yield [signed_in(u) for u in made] + made
    finally:
        for u in made:
            admin.delete_user(u["id"])


@pytest.fixture
def sealed_vaults(admin):
    was = admin.get("/settings").json().get("zero_knowledge_enabled")
    admin.put("/settings", json={"zero_knowledge_enabled": True}).raise_for_status()
    try:
        yield
    finally:
        admin.put("/settings", json={"zero_knowledge_enabled": bool(was)})


@contextmanager
def _others_answered(other):
    """How long the second person's requests took meanwhile, in the list this yields."""
    head, took, ended = dict(other.session.headers), [], threading.Event()

    def watch():
        with requests.Session() as asks:
            while not ended.is_set():
                began = time.monotonic()
                answer = asks.get(f"{BASE_URL}/users/me", headers=head, timeout=60)
                took.append(time.monotonic() - began)
                assert answer.status_code == 200, answer.text[:200]
                time.sleep(0.02)
    watching = threading.Thread(target=watch)
    watching.start()
    try:
        time.sleep(0.2)
        yield took
    finally:
        ended.set()
        watching.join(90)


@contextmanager
def _held(*locks):
    """Another database session holds the rows ``locks`` name, for HELD_SECONDS."""
    taken = " ".join(f"SELECT 1 FROM {lock} FOR UPDATE;" for lock in locks)
    holder = subprocess.Popen(["docker", "exec", DB, "psql", "-U", "sftp_user", "-d", "sftp_db", "-Atc",
                               f"BEGIN; {taken} SELECT pg_sleep({HELD_SECONDS}); COMMIT; -- {HOLDER}"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 20
        while psql("SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep' "
                   f"AND query LIKE '%{HOLDER}%' AND pid <> pg_backend_pid()") != "1":
            assert time.monotonic() < until, "the rows were not taken"
        yield
    finally:
        holder.wait(timeout=30)


def _at_once(client, asked):
    """The answers to ``asked``, (method, path, body) each, sent at once by ``client``'s person."""
    head = dict(client.session.headers)

    def send(one):
        method, path, body = one
        began = time.monotonic()
        answer = requests.request(method, f"{BASE_URL}{path}", headers=head, json=body, timeout=90)
        return f"{method} {path}", answer.status_code, time.monotonic() - began, answer.text[:160]
    with ThreadPoolExecutor(len(asked)) as sends:
        return list(sends.map(send, asked))


def test_equal_refused_requests_hold_nobody_up(sealed_vaults, two, request):
    """Eight of each at once, every one refused after its route took a lock."""
    client, other, *_ = two
    sealed = create_zk_vault(client)["id"]
    request.addfinalizer(lambda: client.delete_vault(sealed))
    ahead = {"enc_name": ZK_ENC_NAME_STUB, "name_key_version": 99}
    refused = {
        "an account's change that changes nothing": ("PATCH", "/users/me", {"full_name": None}, 400),
        "a sealed vault's name ahead of its key": ("PATCH", f"/vaults/{sealed}", ahead, 400),
        "a sealed folder's name ahead of its key": ("POST", f"/vaults/{sealed}/folders", {**ahead, "name_bi": "aa"},
                                                    400),
    }
    for what, (method, path, body, status) in refused.items():
        with _others_answered(other) as took:
            answers = _at_once(client, [(method, path, body)] * 8)
        assert {a[1] for a in answers} == {status}, (what, answers)
        assert max(took) < LONGEST, f"{what}: another person waited {max(took):.1f} s"


def test_a_wait_for_a_row_holds_nobody_up_and_goes_through(two, request):
    """Another transaction holds the person's account and vault while they ask for what locks them: each request waits
    for its row and then goes through, as it did when the server stood still for it."""
    client, other, person, _ = two
    vault = client.create_vault()["id"]
    request.addfinalizer(lambda: client.delete_vault(vault))
    asked = [("PATCH", "/users/me", {"full_name": unique("name")}),
             ("PATCH", f"/vaults/{vault}", {"name": unique("vault")}),
             ("PATCH", f"/vaults/{vault}", {"description": "another"}),
             ("POST", f"/vaults/{vault}/folders", {"name": unique("folder")})]
    with _others_answered(other) as took, _held(f"users WHERE id = '{person['id']}'", f"vaults WHERE id = '{vault}'"):
        answers = _at_once(client, asked)
    assert all(a[1] == 200 for a in answers), answers
    assert max(a[2] for a in answers) > 1, ("none of them waited, so this showed nothing", answers)
    assert max(took) < LONGEST, f"another person waited {max(took):.1f} s"


def test_equal_requests_that_wait_make_one_thing_and_count_each_other(admin, two, request):
    """Each of them looks before it waits for the account's row, so all of them find the name free, and room for one
    more. Eight equal invitations made eight links for one person, eight new accounts were seven faults of the server,
    and twelve uploads more than the 25 one person may have open were all opened."""
    client, _, person, _ = two
    me = psql("SELECT id FROM users WHERE username = 'admin'")
    vault = client.create_vault()["id"]
    request.addfinalizer(lambda: client.delete_vault(vault))
    if not personal():                                  # there its host makes the accounts and the invitations
        name = unique("equal")
        with _held(f"users WHERE id = '{me}'"):
            invited = _at_once(admin, [("POST", "/invites", {"username": name, "email": f"{name}@example.com",
                                                             "role": "user"})] * 8)
        assert sorted(a[1] for a in invited) == [200] + [400] * 7, invited
        assert psql(f"SELECT count(*) FROM account_invitations WHERE username = '{name}'") == "1"
        other = unique("equal")
        with _held(f"users WHERE id = '{me}'"):
            made = _at_once(admin, [("POST", "/users", {"username": other, "email": f"{other}@example.com",
                                                        "password": "Str0ng-Pass-word-1!", "role": "user"})] * 8)
        request.addfinalizer(lambda: admin.delete_user(psql(f"SELECT id FROM users WHERE username = '{other}'")))
        assert sorted(a[1] for a in made) == [200] + [400] * 7, made

    def start(n):
        return "POST", f"/vaults/{vault}/uploads", {"file_name": f"f{n}.bin", "total_size": 50, "total_chunks": 1,
                                                    "chunk_size": 1048576}
    for first in (0, 12):
        assert {a[1] for a in _at_once(client, [start(first + n) for n in range(12)])} == {200}
    with _held(f"users WHERE id = '{person['id']}'"):
        more = _at_once(client, [start(100 + n) for n in range(8)])
    assert sorted(a[1] for a in more) == [200] + [429] * 7, more
