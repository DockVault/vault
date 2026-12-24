"""Live general-API rate-limit classes, Settings overrides, and authorization."""

import json
import os
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests

from _account_change_helpers import psql
from _settings_rows import set_value
from conftest import BASE_URL, ApiClient, put_back_or_stop, wait_out_breaker_cooldown

from app.core.rate_limiter import API_RATE_LIMIT_SAVED_MIN


pytestmark = pytest.mark.integration

RATE_KEYS = (
    "rate_limit_api_default",
    "rate_limit_api_default_window",
    "rate_limit_api_auth",
    "rate_limit_api_auth_window",
    "rate_limit_api_upload",
    "rate_limit_api_upload_window",
    "rate_limit_api_upload_chunk",
    "rate_limit_api_upload_chunk_window",
    "rate_limit_api_download",
    "rate_limit_api_download_window",
    "rate_limit_api_poll",
    "rate_limit_api_poll_window",
    "rate_limit_api_call",
    "rate_limit_api_call_window",
)


def _login(user):
    client = ApiClient()
    client.login(user["_username"], user["_password"])
    return client


def _assert_budget(client, method, path, expected_before_429):
    """The budget is used up, many requests at once, and then one more, by itself, is refused."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(lambda _n: getattr(client, method)(path), range(expected_before_429)))
    responses.append(getattr(client, method)(path))
    for response in responses[:-1]:
        assert response.status_code != 429, (path, [r.status_code for r in responses])
        assert response.headers["X-RateLimit-Limit"] == str(expected_before_429)
        assert int(response.headers["X-RateLimit-Remaining"]) >= 0
        assert int(response.headers["X-RateLimit-Reset"]) > int(time.time())
    denied = responses[-1]
    assert denied.status_code == 429, (path, [r.status_code for r in responses])
    assert denied.headers["X-RateLimit-Limit"] == str(expected_before_429)
    assert denied.headers["X-RateLimit-Remaining"] == "0"
    # Fractional Redis scores round up so the client never retries before the
    # oldest request really leaves a 60-second window.
    assert 1 <= int(denied.headers["Retry-After"]) <= 61


def test_live_class_budgets_are_independent_and_update_without_restart(admin):
    before = admin.get("/settings").json()
    restore = {key: before.get(key, 0) for key in RATE_KEYS}
    editor_user = admin.create_user(role="admin")
    traffic_user = admin.create_user(role="user")
    editor = _login(editor_user)
    traffic = _login(traffic_user)
    fake_vault = str(uuid.uuid4())
    fake_file = str(uuid.uuid4())
    # The least that may be saved for each class.
    least = dict(API_RATE_LIMIT_SAVED_MIN)
    overrides = {key: least.get(key.removeprefix("rate_limit_api_"), 60) for key in RATE_KEYS}
    deployment_defaults = before["rate_limit_api_deployment_defaults"]
    try:
        updated = editor.put("/settings", json=overrides)
        assert updated.status_code == 200, updated.text

        # One authenticated principal, four independent class prefixes. Endpoint-level
        # 404/422 responses still consume a request because abuse is bounded before routing.
        _assert_budget(traffic, "get", "/users/me", least["default"])
        _assert_budget(traffic, "get", "/auth/session", least["auth"])
        _assert_budget(traffic, "post", f"/vaults/{fake_vault}/uploads", least["upload"])
        # The per-chunk PUT bucket is INDEPENDENT of the operation-level 'upload' bucket above — this
        # separation is what stops a large upload from throttling itself mid-transfer.
        _assert_budget(
            traffic, "put",
            f"/vaults/{fake_vault}/uploads/{uuid.uuid4()}/chunks/0", least["upload_chunk"],
        )
        # Polled reads (security events / notifications / audit / monitor) are their own bucket.
        _assert_budget(traffic, "get", "/notifications/unread-count", least["poll"])
        # A call's signalling and keep-alive, for a signed-in account, are their own bucket too.
        _assert_budget(traffic, "post", f"/chat/group-calls/{uuid.uuid4()}/signal", least["call"])
        _assert_budget(
            traffic,
            "get",
            f"/vaults/{fake_vault}/files/{fake_file}/download",
            least["download"],
        )

        # Zero is a live reset to the deployment contract, not a literal zero-request budget. The least that may be
        # saved leaves the editor room for it (and for the sign-in at the administration a personal deployment asks).
        reset = editor.put("/settings", json={key: 0 for key in RATE_KEYS})
        assert reset.status_code == 200, reset.text
        fallback = traffic.get("/users/me")
        assert fallback.status_code != 429, fallback.text
        assert (
            fallback.headers["X-RateLimit-Limit"]
            == str(deployment_defaults["rate_limit_api_default"])
        )
    finally:
        # Refused by the limit all the same, it is tried again once the limit lets it.
        put_back_or_stop(editor, restore, "The API rate-limit policy")
        admin.delete_user(traffic_user["id"])
        admin.delete_user(editor_user["id"])


def test_upload_chunk_and_poll_defaults_are_generous(admin):
    """The fix: per-chunk PUTs and polled reads have their own HIGH default budgets, so a big upload
    or normal polling never trips them (chunk PUTs used to share the 20/min operation 'upload' cap)."""
    dd = admin.get("/settings").json()["rate_limit_api_deployment_defaults"]
    assert dd["rate_limit_api_upload_chunk"] >= 1000, dd   # ~15 GB/min at 5 MiB chunks
    assert dd["rate_limit_api_poll"] >= 300, dd
    assert dd["rate_limit_api_upload"] >= 60, dd            # operation-level, no longer a tiny 20


def test_rate_limit_settings_validate_bounds_and_are_audited(admin):
    before = admin.get("/settings").json()
    restore = {key: before.get(key, 0) for key in RATE_KEYS}
    try:
        for key in RATE_KEYS:
            assert admin.put("/settings", json={key: -1}).status_code == 400
            assert admin.put("/settings", json={key: True}).status_code == 400
            assert admin.put("/settings", json={key: "5"}).status_code == 400
        # One request a day, for everybody: no page would open to take it back.
        for shut in ({"rate_limit_api_default": 1}, {"rate_limit_api_default_window": 86_400},
                     {"rate_limit_api_poll": 1}, {"rate_limit_api_auth": 9}):
            refused = admin.put("/settings", json=shut)
            assert refused.status_code == 400 and "nobody could open the page" in refused.text, refused.text
        assert admin.put(
            "/settings", json={"rate_limit_api_default": 1_000_001}
        ).status_code == 400
        assert admin.put(
            "/settings", json={"rate_limit_api_default_window": 86_401}
        ).status_code == 400
        assert admin.put(
            "/settings", json={"rate_limit_api_enabled": False}
        ).status_code == 400

        payload = {key: 0 for key in RATE_KEYS}
        assert admin.put("/settings", json=payload).status_code == 200
        settings = admin.get("/settings").json()
        assert all(settings[key] == 0 for key in RATE_KEYS)
        assert isinstance(settings["rate_limit_api_enabled"], bool)
        defaults = settings["rate_limit_api_deployment_defaults"]
        assert set(defaults) == set(RATE_KEYS)
        assert all(isinstance(defaults[key], int) and defaults[key] > 0 for key in RATE_KEYS)

        rows = admin.get(
            "/audit/log", params={"action": "settings_updated", "limit": 20}
        ).json()
        assert any(
            set(RATE_KEYS).issubset(set((row.get("details") or {}).get("keys") or []))
            for row in rows
        )
    finally:
        put_back_or_stop(admin, restore, "The API rate-limit policy")


def test_concurrent_requests_cannot_overshoot_the_budget(admin):
    before = admin.get("/settings").json()
    restore = {
        "rate_limit_api_default": before.get("rate_limit_api_default", 0),
        "rate_limit_api_default_window": before.get("rate_limit_api_default_window", 0),
    }
    editor_user = admin.create_user(role="admin")
    traffic_user = admin.create_user(role="user")
    editor = _login(editor_user)
    traffic = _login(traffic_user)
    least = API_RATE_LIMIT_SAVED_MIN["default"]
    workers = [ApiClient() for _ in range(20)]
    for worker in workers:
        worker.session.headers["Authorization"] = f"Bearer {traffic.token}"

    try:
        updated = editor.put(
            "/settings",
            json={"rate_limit_api_default": least, "rate_limit_api_default_window": 60},
        )
        assert updated.status_code == 200, updated.text
        with ThreadPoolExecutor(max_workers=len(workers)) as pool:
            responses = list(pool.map(lambda client: client.get("/users/me"), workers * 7))

        allowed = [response for response in responses if response.status_code != 429]
        denied = [response for response in responses if response.status_code == 429]
        assert len(allowed) == least, [response.status_code for response in responses]
        assert len(denied) == len(responses) - least
        assert all(response.headers["X-RateLimit-Limit"] == str(least) for response in responses)
    finally:
        put_back_or_stop(editor, restore, "The API rate-limit policy")
        admin.delete_user(traffic_user["id"])
        admin.delete_user(editor_user["id"])


@pytest.fixture
def poll_limit(admin):
    """Puts the poll limit back as it was."""
    before = admin.get("/settings").json()
    yield
    put_back_or_stop(admin, {key: before.get(key, 0) for key in ("rate_limit_api_poll", "rate_limit_api_poll_window")},
                     "The API poll limit")


def _poll_row(admin):
    return next(r for r in admin.get("/settings").json()["rate_limit_settings"] if r["key"] == "rate_limit_api_poll")


@pytest.mark.parametrize("old", [5, 60, 299])
def test_a_poll_limit_an_earlier_release_saved_counts_as_the_least_and_is_shown_so(admin, poll_limit, old):
    """0.40.0 took any number from 1 up. Such a row counts as the least now, the page shows that number, and it stands
    in the way of no other save."""
    least = API_RATE_LIMIT_SAVED_MIN["poll"]
    changed = json.dumps({"rate_limit_api_poll": old, "rate_limit_api_poll_window": 60})
    psql(set_value(f"(value::jsonb || '{changed}'::jsonb)::json"))
    deadline = time.time() + 20
    while requests.get(f"{BASE_URL}/info", timeout=10).headers["X-RateLimit-Limit"] != str(least):
        assert time.time() < deadline, "the stored limit never came into force as the least"
        time.sleep(0.5)
    row = _poll_row(admin)
    assert (row["effective"], row["custom"], row["min"]) == (least, least, least)
    days = admin.get("/settings").json()["rate_limit_api_download"]
    assert admin.put("/settings", json={"rate_limit_api_download": days}).status_code == 200
    assert _poll_row(admin)["effective"] == least


def test_the_page_opens_past_the_poll_limit_and_what_it_asks_is_counted_there(admin, poll_limit):
    """What the page asks before the sign-in counts there, for the address: at the least that may be saved, 75 people of
    one address open the page in a minute. After them the page still opens, and its questions say when to ask again."""
    least = API_RATE_LIMIT_SAVED_MIN["poll"]
    saved = admin.put("/settings", json={"rate_limit_api_poll": least, "rate_limit_api_poll_window": 60})
    assert saved.status_code == 200, saved.text
    office, asked = ApiClient(), ("/branding", "/info", "/features", "/auth/policy")
    deadline = time.time() + 20
    while (first := office.get("/info")).headers["X-RateLimit-Limit"] != str(least):
        assert time.time() < deadline, "the limit just saved never came into force"
        time.sleep(0.5)
    left = int(first.headers["X-RateLimit-Remaining"])      # other tests' clients may share the address
    with ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(lambda n: office.get(asked[n % len(asked)]), range(left)))
    assert {(a.status_code, a.headers["X-RateLimit-Limit"]) for a in answers} == {(200, str(least))}
    for path in asked:
        refused = office.get(path)
        assert refused.status_code == 429 and int(refused.headers["Retry-After"]) >= 1, path
    for path in ("/", "/l/a-token", "/p/a-token", "/u/a-token", "/recording"):
        page = office.get(path)
        assert page.status_code == 200 and "<!DOCTYPE html>" in page.text and "X-RateLimit-Limit" not in page.headers
    # Other requests from there, and people who are signed in, have budgets of their own.
    assert office.get("/invites/not-a-token").status_code != 429
    assert admin.get("/info").status_code == 200


def test_rate_limit_settings_require_interactive_admin(admin, temp_user_client):
    assert temp_user_client.put(
        "/settings", json={"rate_limit_api_default": 3}
    ).status_code == 403

    minted = admin.post(
        "/auth/temp-credentials", json={"validity_minutes": 30}
    ).json()
    temporary_admin = ApiClient()
    temporary_admin.login(minted["temp_username"], minted["credential"])
    assert temporary_admin.put(
        "/settings", json={"rate_limit_api_default": 3}
    ).status_code == 403


@pytest.mark.skipif(
    os.environ.get("VAULT_REDIS_OUTAGE_TEST") not in ("1", "true", "yes"),
    reason="opt-in: pauses the disposable Redis container to prove general API fail-open",
)
def test_general_api_classes_fail_open_during_redis_outage(base_url, temp_user_client):
    container = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")

    def docker(*args):
        return subprocess.run(["docker", *args], capture_output=True, text=True)

    try:
        paused = docker("pause", container)
        assert paused.returncode == 0, paused.stderr
        time.sleep(2)
        first = temp_user_client.get("/users/me")
        second = temp_user_client.get("/users/me")
        assert first.status_code == 200, first.text
        assert second.status_code == 200, second.text
    finally:
        docker("unpause", container)
        for _ in range(30):
            try:
                health = requests.get(f"{base_url}/health", timeout=5).json()
                if health.get("redis") == "connected":
                    break
            except Exception:
                pass
            time.sleep(1)
        # Start the next test on the Redis path with a closed breaker.
        wait_out_breaker_cooldown()
