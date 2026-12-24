"""The same wrong vault password counts once in its window, against a running vault and its own Redis.

Requests at the same moment, not one after the other: equal ones count one, different ones count each. The rule and
every place that uses it, offline: test_a_repeated_wrong_password.py.
"""
import os
import subprocess
import threading

import pytest

from _device_boundary_helpers import register_device
from conftest import ApiClient, put_back_or_stop, skip_if_container_absent, unique

from app.core.rate_limiter import API_RATE_LIMIT_SAVED_MIN

pytestmark = pytest.mark.integration

REDIS = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")
PASSWORD = "Vault-Pass-2026!"
AT_ONCE = 5


def _redis(*args):
    try:
        return subprocess.run(["docker", "exec", REDIS, "redis-cli", *args], capture_output=True, text=True, timeout=30)
    except FileNotFoundError as exc:
        pytest.skip(f"docker unavailable: {exc}")


@pytest.fixture
def member(admin, request):
    """A person who may read a vault that has a password, their client, and the key their wrong passwords count in."""
    skip_if_container_absent(_redis("ping"), REDIS)
    vault = admin.create_vault(name=unique("repeat"), password=PASSWORD)
    request.addfinalizer(lambda: admin.delete_vault(vault["id"], vault_password=PASSWORD))
    person = admin.create_user(role="user")
    request.addfinalizer(lambda: admin.delete_user(person["id"]))
    given = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": person["id"], "level": "read"},
                       headers={"X-Vault-Password": PASSWORD})
    assert given.status_code in (200, 201), given.text
    client = ApiClient()
    client.login(person["_username"], person["_password"])
    key = f"rate_limit:vault:{vault['id']}:{person['id']}"
    request.addfinalizer(lambda: _redis("del", key, f"{key}:refused"))
    return client, f"/vaults/{vault['id']}/files", key


def _count(key):
    return int((_redis("get", key).stdout or "").strip() or 0)


def _at_once(client, path, passwords):
    """One request for each password, all sent at the same moment."""
    ready, got = threading.Barrier(len(passwords)), []

    def ask(password):
        ready.wait(30)
        answer = client.get(path, headers={"X-Vault-Password": password})
        got.append((answer.status_code, answer.json().get("detail")))
    threads = [threading.Thread(target=ask, args=(p,)) for p in passwords]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(got) == len(passwords)
    return got


def test_equal_refusals_at_the_same_moment_count_one_and_different_ones_count_each(member):
    client, path, key = member
    wrong = (401, "Invalid vault password")
    assert _at_once(client, path, ["the old one"] * AT_ONCE) == [wrong] * AT_ONCE
    assert _count(key) == 1
    assert _at_once(client, path, [f"guess {n}" for n in range(AT_ONCE)]) == [wrong] * AT_ONCE
    assert _count(key) == 1 + AT_ONCE
    assert _at_once(client, path, ["the old one"] * AT_ONCE) == [wrong] * AT_ONCE
    assert _count(key) == 1 + AT_ONCE
    assert client.get(path, headers={"X-Vault-Password": PASSWORD}).status_code == 200
    lives = [int(_redis("ttl", k).stdout) for k in (key, f"{key}:refused")]
    assert 0 < min(lives) and max(lives) - min(lives) <= 1, lives


def test_a_password_that_was_refused_opens_the_vault_once_it_is_the_vaults(admin, member):
    client, path, key = member
    vault, second = path.split("/")[2], "Vault-Pass-2027!"

    def opens(password):
        return client.get(path, headers={"X-Vault-Password": password}).status_code

    def change(old, new):
        answer = admin.put(f"/vaults/{vault}/password", json={"current_password": old, "new_password": new},
                           headers={"X-Vault-Password": old})
        assert answer.status_code == 200, answer.text
    assert [opens(second), opens(second)] == [401, 401]
    change(PASSWORD, second)
    assert opens(second) == 200
    assert [opens(PASSWORD), opens(PASSWORD)] == [401, 401]
    change(second, PASSWORD)
    assert opens(PASSWORD) == 200, "refused for a mark from before the password was put back"
    assert _count(key) == 2


def test_the_request_limit_still_stops_one_that_repeats_for_ever(admin, member):
    """A repeat counts nothing at the vault's limit; the limit on an account's requests counts it like any other."""
    client, path, key = member
    limits = {f"rate_limit_api_{name}": API_RATE_LIMIT_SAVED_MIN[name] for name in ("default", "poll")}
    before = admin.get("/settings").json()
    restore = {name: before.get(name, 0) for name in limits}
    # The low limit holds for the save that takes it away too. An administrator of its own has made no other request
    # in this minute; the suite's has made many, and would be refused.
    person = admin.create_user(role="admin")
    editor = ApiClient()
    editor.login(person["_username"], person["_password"])
    try:
        answer = editor.put("/settings", json=limits)
        assert answer.status_code == 200, answer.text
        seen = [client.session.get(client._url(path), headers={"X-Vault-Password": "the old one"}, timeout=30)
                for _ in range(125)]
    finally:
        put_back_or_stop(editor, restore, "The API rate-limit policy")
        admin.delete_user(person["id"])
    codes = [r.status_code for r in seen]
    assert codes[0] == 401 and codes[-1] == 429, codes
    assert "vault access attempts" not in seen[-1].text, "stopped by the vault's limit, not by the requests'"
    assert _count(key) == 1


@pytest.mark.parametrize("place", ["a device", "a temporary credential"])
def test_a_vault_given_to_a_device_or_a_temporary_credential_counts_the_same_way(admin, request, place):
    """Both ask for the vault's password again, and count in the same place as opening the vault."""
    skip_if_container_absent(_redis("ping"), REDIS)
    vault = admin.create_vault(name=unique("repeat"), password=PASSWORD)["id"]
    key = f"rate_limit:vault:{vault}:{admin.user['id']}"

    def clean():
        _redis("del", key, f"{key}:refused")
        admin.delete_vault(vault, vault_password=PASSWORD)
    request.addfinalizer(clean)
    if place == "a device":
        device = register_device(admin)["device_id"]

        def give(password):
            return admin.post(f"/devices/{device}/grants", json={"vault_id": vault, "vault_password": password})
    else:
        def give(password):
            return admin.post("/auth/temp-credentials", json={
                "validity_minutes": 30, "vault_access_mode": "selected",
                "scope": {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": ["vault.see_info"],
                          "temp": {}},
                "selected_vaults": [{"vault_id": vault, "caps": ["vault.see_info"], "password": password}]})
    said = [give(password) for password in ("the old one", "the old one", "the old one", "another", "the old one")]
    assert {r.status_code for r in said} == {400} and len({r.text for r in said}) == 1, [r.text for r in said]
    assert _count(key) == 2
    given = give(PASSWORD)
    assert given.status_code in (200, 201), given.text
    if place == "a temporary credential":
        admin.post(f"/temp-creds/{given.json()['temp_username']}/delete")
    assert _count(key) == 2
