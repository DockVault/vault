"""Notices through the browsers' push services on the running app (app/api/push_router.py, app/core/push_notices.py,
and every way a sign-in ends in app/api/api_server.py and app/api/user_management_api.py).

No notice is sent here: the devices are given addresses of a real push service, and nothing happens in a
conversation of theirs. What is checked is the list of devices, as the database holds it:

  * the page's configuration: the vault's public key, how often a page says it is in front, never cached;
  * turning notices on: an address the rule refuses (not https, another host, a private address written as a
    number), keys that are not keys, an address another account holds, at most ten devices, the same browser again;
  * hiding names, and turning notices off on a device;
  * what ends a device, each on the running app: a sign-out on it (both routes) and on no other device, a lock, a
    deactivation, a sign-out everywhere by an administrator, a password reset by an administrator, the account's
    deletion, and the administrator's switch turned off (when nobody can turn them on, and turning off still works);
  * the web app's manifest, which a phone needs to add the vault to its Home Screen.
"""
import base64
import os
import time
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from _account_change_helpers import psql
from _chat_settings_live import put_chat_setting
from conftest import ApiClient, BASE_URL, unique

pytestmark = pytest.mark.integration

KEY = "push_notices_enabled"


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _browser(host="fcm.googleapis.com"):
    """What a browser's subscription hands the page: its push address and keys."""
    public = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return {"endpoint": f"https://{host}/fcm/send/{uuid.uuid4().hex}",
            "keys": {"p256dh": _b64(public), "auth": _b64(os.urandom(16))}}


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _signed_in(user):
    c = ApiClient(BASE_URL)
    c.login(user["_username"], user["_password"])
    return c


def _devices(user_id):
    return int(psql(f"SELECT count(*) FROM push_subscriptions WHERE user_id = '{uuid.UUID(str(user_id))}'"))


def _endpoints(user_id):
    out = psql(f"SELECT endpoint FROM push_subscriptions WHERE user_id = '{uuid.UUID(str(user_id))}' ORDER BY 1")
    return [line for line in out.splitlines() if line]


@pytest.fixture
def person(admin):
    made = admin.create_user(username=unique("pu"))
    yield made
    try:
        admin.delete_user(made["id"])
    except Exception:  # noqa: BLE001 -- a test may have deleted it already
        pass


def test_the_configuration_gives_the_public_key_and_is_never_cached(person):
    c = _signed_in(person)
    r = c.get("/push/config")
    body = _ok(r)
    assert "no-store" in [part.strip() for part in r.headers.get("Cache-Control", "").split(",")]
    assert body["available"] is True and body["reason"] is None and body["here_every"] == 30
    key = base64.urlsafe_b64decode(body["key"] + "=" * (-len(body["key"]) % 4))
    assert len(key) == 65 and key[0] == 4
    assert (body["devices"], body["this_device"], body["hide_names"]) == (0, False, False)
    assert body["call_tag_key"] is None                         # no device of this sign-in yet
    assert "endpoint" not in r.text


def test_turning_notices_on_refuses_what_the_rule_refuses_and_keeps_ten_devices(person, admin):
    c = _signed_in(person)
    good = _browser()
    for endpoint in ("http://fcm.googleapis.com/fcm/send/x", "https://push.example.com/x",
                     "https://2130706433/x", "https://fcm.googleapis.com@evil.example.com/x",
                     "https://fcm.googleapis.com:8443/x"):
        r = c.post("/push/subscriptions", json={**good, "endpoint": endpoint})
        assert r.status_code == 400, (endpoint, r.status_code, r.text)
    r = c.post("/push/subscriptions", json={**good, "keys": {"p256dh": good["keys"]["p256dh"], "auth": "AAAA"}})
    assert r.status_code == 400, r.text
    bad_point = _b64(b"\x04" + b"\x01" * 64)
    r = c.post("/push/subscriptions", json={**good, "keys": {"p256dh": bad_point, "auth": good["keys"]["auth"]}})
    assert r.status_code == 400, r.text
    assert _devices(person["id"]) == 0

    given = _ok(c.post("/push/subscriptions", json=good))
    key = given.pop("call_tag_key")
    assert given == {"devices": 1, "this_device": True, "hide_names": False}
    # The key of this browser's call tags, for this sign-in's page alone: 32 bytes, the same on the next read.
    assert len(base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))) == 32
    assert _ok(c.get("/push/config"))["this_device"] is True
    assert _ok(c.get("/push/config"))["call_tag_key"] == key
    elsewhere = _ok(_signed_in(person).get("/push/config"))
    assert elsewhere["this_device"] is False and elsewhere["call_tag_key"] is None
    assert _ok(c.post("/push/subscriptions", json=good))["devices"] == 1        # the same browser again
    other = admin.create_user(username=unique("pu"))
    try:
        r = _signed_in(other).post("/push/subscriptions", json=good)
        assert r.status_code == 409, r.text
        assert _devices(other["id"]) == 0
    finally:
        admin.delete_user(other["id"])
    browsers = [_browser() for _ in range(10)]
    for b in browsers:
        _ok(c.post("/push/subscriptions", json=b))
    assert _devices(person["id"]) == 10
    assert good["endpoint"] not in _endpoints(person["id"]), "the oldest device went"


def test_names_hidden_and_notices_turned_off_on_one_device(person):
    c = _signed_in(person)
    one, two = _browser(), _browser()
    _ok(c.post("/push/subscriptions", json=one))
    _ok(c.post("/push/subscriptions", json=two))
    assert _ok(c.put("/push/settings", json={"hide_names": True}))["hide_names"] is True
    assert psql(f"SELECT preferences->>'push_hide_names' FROM user_preferences WHERE user_id = '{person['id']}'") == "on"
    assert _ok(c.post("/push/unsubscribe", json={"endpoint": one["endpoint"]}))["devices"] == 1
    assert _endpoints(person["id"]) == [two["endpoint"]]
    assert _ok(c.post("/push/here", json={"page": "pageAAAAAAAA", "here": True})) == {"ok": True}
    assert c.post("/push/here", json={"page": "no spaces here", "here": True}).status_code == 422


def test_a_temporary_credential_turns_no_device_on_and_may_end_the_one_it_finds(person):
    """Of the account it is of: the page tells the server so when somebody signs in with one in a browser that still
    held that person's push address (static/js/push.js startTurn)."""
    c = _signed_in(person)
    found, elsewhere = _browser(), _browser()
    _ok(c.post("/push/subscriptions", json=found))
    _ok(c.post("/push/subscriptions", json=elsewhere))
    made = _ok(c.post("/auth/temp-credentials", json={"validity_minutes": 30}))
    t = ApiClient(BASE_URL)
    t.login(made["temp_username"], made["credential"])
    config = _ok(t.get("/push/config"))
    assert (config["available"], config["reason"]) == (False, "A temporary credential cannot turn on notices.")
    for given in (_browser(), found):
        assert t.post("/push/subscriptions", json=given).status_code == 403
    assert _endpoints(person["id"]) == sorted([found["endpoint"], elsewhere["endpoint"]])
    _ok(t.post("/push/unsubscribe", json={"endpoint": found["endpoint"]}))
    assert _endpoints(person["id"]) == [elsewhere["endpoint"]]
    # The person's own next sign-in turns them on there again.
    _ok(_signed_in(person).post("/push/subscriptions", json=found))
    assert _devices(person["id"]) == 2


def test_hiding_names_needs_no_device_and_outlives_them(person):
    """The person's choice, kept with their preferences: made with no device, kept through a save of the display
    preferences and through turning a device on and off, and back in the configuration of a new sign-in."""
    c = _signed_in(person)
    assert _ok(c.put("/push/settings", json={"hide_names": True})) == {"devices": 0, "this_device": False,
                                                                         "hide_names": True}
    assert c.put("/users/me/preferences", json={"theme": "dark"}).status_code == 200
    b = _browser()
    assert _ok(c.post("/push/subscriptions", json=b))["hide_names"] is True
    assert _ok(c.post("/push/unsubscribe", json={"endpoint": b["endpoint"]}))["hide_names"] is True
    assert _ok(_signed_in(person).get("/push/config"))["hide_names"] is True
    assert _ok(c.put("/push/settings", json={"hide_names": False}))["hide_names"] is False


@pytest.mark.parametrize("route", ["/auth/sign-out", "/api/logout"])
def test_a_sign_out_ends_that_devices_notices_and_no_other(person, route):
    here, there = _signed_in(person), _signed_in(person)
    mine, theirs = _browser(), _browser()
    _ok(here.post("/push/subscriptions", json=mine))
    _ok(there.post("/push/subscriptions", json=theirs))
    assert here.post(route).status_code in (200, 204)
    assert _endpoints(person["id"]) == [theirs["endpoint"]]


def test_a_sign_out_nobody_asked_for_keeps_the_device_until_an_administrator_ends_the_sessions(person, admin):
    """The page's own sign-out, after its session ran out or was refused, says so: the session ends (its token is
    refused), the device stays, marked, for notices without names; an administrator ending the person's sessions
    takes it at once."""
    here = _signed_in(person)
    mine = _browser()
    _ok(here.post("/push/subscriptions", json=mine))
    r = here.post("/auth/sign-out", json={"notices": "keep"})
    assert r.status_code == 200 and r.json()["session_ended"] is True, r.text
    assert here.get("/push/config").status_code == 401
    assert _endpoints(person["id"]) == [mine["endpoint"]]
    out = psql("SELECT ended_unasked::text || ' ' || (until <= now() at time zone 'utc')::text || ' ' || "
               "(kept_until > now() at time zone 'utc')::text FROM push_subscriptions "
               f"WHERE user_id = '{uuid.UUID(str(person['id']))}'")
    assert out.split() == ["true", "true", "true"], out
    assert admin.post(f"/users/{person['id']}/terminate-sessions").status_code == 200
    assert _devices(person["id"]) == 0


def _two_devices(person):
    for _ in range(2):
        _ok(_signed_in(person).post("/push/subscriptions", json=_browser()))
    assert _devices(person["id"]) == 2


def test_a_lock_and_a_deactivation_end_every_device(person, admin):
    _two_devices(person)
    assert admin.post(f"/api/user-management/users/{person['id']}/toggle-locked").status_code == 200
    assert _devices(person["id"]) == 0
    assert admin.post(f"/api/user-management/users/{person['id']}/toggle-locked").status_code == 200
    _two_devices(person)
    assert admin.post(f"/api/user-management/users/{person['id']}/toggle-active").status_code == 200
    assert _devices(person["id"]) == 0
    assert admin.post(f"/api/user-management/users/{person['id']}/toggle-active").status_code == 200


def test_an_administrators_sign_out_everywhere_and_password_reset_end_every_device(person, admin):
    _two_devices(person)
    assert admin.post(f"/users/{person['id']}/terminate-sessions").status_code == 200
    assert _devices(person["id"]) == 0
    _two_devices(person)
    r = admin.patch(f"/users/{person['id']}", json={"password": "Reset-By-Admin-" + uuid.uuid4().hex[:8] + "!"})
    assert r.status_code == 200, r.text
    assert _devices(person["id"]) == 0


def test_the_accounts_deletion_takes_its_devices(admin):
    made = admin.create_user(username=unique("pu"))
    _two_devices(made)
    admin.delete_user(made["id"])
    assert _devices(made["id"]) == 0


def test_a_release_that_does_not_know_the_table_still_loses_the_devices_with_their_account_or_sign_in(person):
    """Going back to a release before notices: its deletion of an account or of a sign-in knows nothing of devices,
    and the database deletes them with it (the table's two references end with what they refer to)."""
    rules = psql("SELECT confrelid::regclass::text || ':' || confdeltype::text FROM pg_constraint "
                 "WHERE conrelid = 'push_subscriptions'::regclass AND contype = 'f' ORDER BY 1")
    assert rules.splitlines() == ["active_sessions:c", "users:c"]
    _two_devices(person)
    psql("DELETE FROM active_sessions WHERE id = (SELECT session_id FROM push_subscriptions "
         f"WHERE user_id = '{uuid.UUID(str(person['id']))}' ORDER BY created_at LIMIT 1)")
    assert _devices(person["id"]) == 1


def test_the_administrators_switch_off_ends_every_device_and_nobody_can_turn_them_on(person, admin):
    body = admin.get("/settings/managed").json()
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == KEY)
    c = _signed_in(person)
    b = _browser()
    _ok(c.post("/push/subscriptions", json=b))
    try:
        assert put_chat_setting(admin, KEY, False).status_code == 200
        assert _devices(person["id"]) == 0
        end = time.monotonic() + 30
        while sum(c.get("/push/config").json().get("available") is False for _ in range(4)) < 4:
            assert time.monotonic() < end, "the switch was not read"
            time.sleep(0.5)
        config = _ok(c.get("/push/config"))
        assert config["reason"] == "Notices through browser push services are turned off on this vault."
        assert "key" not in config
        assert c.post("/push/subscriptions", json=_browser()).status_code == 403
        assert c.put("/push/settings", json={"hide_names": True}).status_code == 403
        assert c.post("/push/unsubscribe", json={"endpoint": b["endpoint"]}).status_code == 200
        assert _devices(person["id"]) == 0
    finally:
        put_chat_setting(admin, KEY, before)
    end = time.monotonic() + 30
    while sum(c.get("/push/config").json().get("available") is True for _ in range(4)) < 4:
        assert time.monotonic() < end, "the switch was not turned back on"
        time.sleep(0.5)


def test_a_request_without_a_session_is_refused():
    anon = ApiClient(BASE_URL)
    for verb, path, body in (("get", "/push/config", None), ("post", "/push/subscriptions", _browser()),
                             ("post", "/push/unsubscribe", {"endpoint": "https://fcm.googleapis.com/x"}),
                             ("put", "/push/settings", {"hide_names": True}),
                             ("post", "/push/here", {"page": "pageAAAAAAAA", "here": True})):
        r = getattr(anon, verb)(path, **({"json": body} if body is not None else {}))
        assert r.status_code in (401, 403), (path, r.status_code)


def test_the_manifest_lets_a_phone_add_the_vault_to_its_home_screen():
    import requests
    r = requests.get(f"{BASE_URL}/manifest.webmanifest", timeout=30)
    assert r.status_code == 200 and r.headers["Content-Type"].startswith("application/manifest+json")
    m = r.json()
    assert m["start_url"] == "/" and m["scope"] == "/" and m["display"] == "standalone"
    assert m["name"] and len(m["short_name"]) <= 12
    assert all(i["src"].startswith("/") for i in m["icons"])
