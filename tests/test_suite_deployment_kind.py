"""The suite's fixtures follow the stack under test: a deployment whose web address serves people alone, or any other.

tests/conftest.py reads the kind from the stack itself, never from a flag: the web address says ``surface: user`` at
GET /info AND the run was given the administration's address (VAULT_ADMIN_SURFACE_URL). These pin that choice both
ways, and what the ``admin`` client does on each kind, with no stack: requests and the host command are answered here.
"""
import fnmatch
import json
import re
import subprocess

import pytest
import requests

import conftest
from _own_names import own_names
from conftest import (ApiClient, DEFAULT, PERSONAL, PersonalAdminClient, personal_skip_reason,
                      read_deployment_kind, route_is_administration)

pytestmark = pytest.mark.unit

_REAL_HOST_COMMAND = conftest.host_command        # the stack fixture stands in for it

WEB = "http://web.invalid:8642"
ADMINISTRATION = "http://administration.invalid:8611"


class _Info:
    def __init__(self, body):
        self.body = body

    def json(self):
        return self.body


def _answering(surface, asked):
    def get(url, timeout=None, **_):
        asked.append(url)
        return _Info({"surface": surface, "app": {"name": "DockVault"}})
    return get


# --------------------------------------------------------------------------- the kind, read from the stack

def test_a_web_address_that_serves_people_alone_with_the_administrations_address_is_personal():
    asked = []
    assert read_deployment_kind(WEB, ADMINISTRATION, get=_answering("user", asked)) == PERSONAL
    assert asked == [f"{WEB}/info"]


@pytest.mark.parametrize("surface", ["combined", "admin", None])
def test_a_web_address_that_serves_more_is_default_whatever_the_run_was_given(surface):
    assert read_deployment_kind(WEB, ADMINISTRATION, get=_answering(surface, [])) == DEFAULT


@pytest.mark.parametrize("given", ["", None])
def test_without_the_administrations_address_the_stack_is_not_even_asked(given):
    """A default run sends no request it did not send before, whatever the web address would say."""
    asked = []
    assert read_deployment_kind(WEB, given, get=_answering("user", asked)) == DEFAULT
    assert asked == []


def test_a_web_address_that_does_not_answer_is_default():
    def get(url, timeout=None, **_):
        raise requests.ConnectionError("refused")
    assert read_deployment_kind(WEB, ADMINISTRATION, get=get) == DEFAULT


@pytest.fixture
def kind(monkeypatch):
    def set_kind(value):
        monkeypatch.setattr(conftest, "_DEPLOYMENT_KIND", {"kind": value})
    return set_kind


def test_the_admin_fixture_signs_in_the_client_the_kind_calls_for(kind):
    kind(PERSONAL)
    assert type(conftest.admin_client()) is PersonalAdminClient
    kind(DEFAULT)
    assert type(conftest.admin_client()) is ApiClient


# --------------------------------------------------------------------------- which requests go to the administration

@pytest.mark.parametrize("method, path, administration", [
    ("GET", "/users", True),
    ("POST", "/users", True),
    ("GET", "/users/me", False),                      # a named route wins over /users/{user_id}
    ("PATCH", "/users/me", False),
    ("GET", "/users/0b5c2a2e-0000-4000-8000-000000000001", True),
    ("POST", "/users/0b5c2a2e-0000-4000-8000-000000000001/delete", True),
    ("PUT", "/settings", True),
    ("POST", "/vaults", False),
    ("GET", "/health", False),
    ("GET", "/no/such/route", False),
    ("GET", f"{WEB}/settings?x=1", True),
])
def test_a_route_of_the_administration_is_told_from_the_others(method, path, administration):
    assert route_is_administration(method, path) is administration


class _Response:
    def __init__(self, status, body):
        self.status_code, self.body, self.text = status, body, json.dumps(body)
        self.response = self

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code), response=self)


@pytest.fixture
def stack(monkeypatch, kind):
    """A deployment whose web address serves people alone, answered here: the host command and every request,
    each written down. ``refused`` holds the usernames the administration does not let sign in."""
    kind(PERSONAL)
    monkeypatch.setattr(conftest, "_INVITED", {})
    monkeypatch.setattr(conftest, "_PEOPLE", {})
    monkeypatch.setattr(conftest, "_AUTHENTICATORS", {})
    monkeypatch.setattr(conftest, "_RUNNING", {"file": "tests/test_x.py"})
    seen = {"host": [], "web": [], "refused": set(), "admins": set(), "second_factor": set(), "asked": [],
            "ended": set(), "privacy": [],
            "email_only": False, "names": {}, "gone": set(), "closed": False, "run": 0}

    def host_command(*args):
        seen["host"].append(list(args))
        if args[:2] == ("admin-surface", "status"):
            return 0, {"ok": True, "admin_surface": {"running": not seen["closed"], "starting": False}}
        if args[:2] == ("admin-surface", "start"):
            seen["closed"] = False
            seen["run"] += 1
            return 0, {"ok": True, "started": True}
        if args[0] == "invite":
            return 0, {"ok": True, "token": "tok-1", "path": "/invite/tok-1"}
        return 0, {"ok": True, "deleted": True}

    def request(self, method, url, **kw):
        body = kw.get("json")
        seen["web"].append((method.upper(), url, body))
        seen.setdefault("headers", []).append((method.upper(), url, dict(kw.get("headers") or {})))
        me = str(self.headers.get("Authorization", "")).replace("Bearer t-", "").split("@", 1)[0]
        if url.startswith(ADMINISTRATION) and seen["closed"]:
            raise requests.ConnectionError("Connection reset by peer")
        if url == f"{ADMINISTRATION}/health":
            return _Response(200, {"status": "healthy"})
        if (url.startswith(ADMINISTRATION) and not url.endswith("/auth/login")
                and str(self.headers.get("Authorization", "")).endswith(f"@run{seen['run'] - 1}")):
            return _Response(401, {"detail": "Not authenticated"})      # a session of an earlier run
        if url == f"{WEB}/users/me/second-factor/recovery/regenerate":
            seen.setdefault("regenerated", []).append(dict(kw.get("headers") or {}))
            return _Response(200, {"recovery_codes": [f"n{i}" for i in range(1, 11)]})
        if url.endswith("/auth/second-factor/step-up") and seen.get("step_ups_answered"):
            where = "adm" if url.startswith(ADMINISTRATION) else "web"
            return _Response(200, {"receipt": f"{where}-{body.get('code') or body.get('password')}"})
        if url.endswith("/auth/policy"):
            return _Response(200, {"login_identifier": "email" if seen["email_only"] else "username"})
        if url.endswith("/accept"):
            return _Response(200, {"ok": True})
        if url.endswith("/auth/login"):
            if url.startswith(ADMINISTRATION) and body["username"] in seen["refused"]:
                return _Response(401, {"detail": "Incorrect username or password"})
            if url.startswith(ADMINISTRATION) and body["username"] in seen["second_factor"]:
                return _Response(200, {"second_factor_required": True, "pre_auth_token": f"p-{body['username']}"})
            if seen["email_only"] and "@" not in body["username"] and body["username"] != "root":
                return _Response(401, {"detail": "Invalid username or password"})
            if not url.startswith(ADMINISTRATION):
                seen["ended"].discard(body["username"])                  # signed in again
            role = "admin" if body["username"] in seen["admins"] else "user"
            run = f"@run{seen['run']}" if url.startswith(ADMINISTRATION) else ""
            return _Response(200, {"access_token": f"t-{body['username']}{run}",
                                   "user": {"role": role, "id": f"id-{body['username']}"}})
        if url.endswith("/auth/second-factor/verify"):
            who = str(kw.get("headers", {}).get("Authorization", "")).replace("Bearer p-", "")
            return _Response(200, {"access_token": f"t-{who}", "user": {"role": "admin"}})
        if url.endswith("/users/me"):
            return _Response(200, {"id": f"id-{me}", "username": me, "email": f"{me}@example.com", "role": "user"})
        if url.endswith("/account/privacy"):
            seen["privacy"].append((me, body))
            return _Response(200, body)
        if url.endswith("/contacts/requests") and method.upper() == "POST":
            if me in seen["ended"]:
                return _Response(401, {"detail": "Not authenticated"})
            seen["asked"].append((me, body["username"]))
            return _Response(202, {"status": "sent"})
        if url.endswith("/contacts/requests"):
            return _Response(200, {"incoming": [{"id": f"{a}-{b}", "from": {"username": a}}
                                                for a, b in seen["asked"] if b == me], "outgoing": []})
        if "/contacts/requests/" in url and url.endswith("/accept"):
            return _Response(200, {"status": "accepted"})
        if method.upper() == "GET" and url.startswith(f"{ADMINISTRATION}/users/") and url.count("/") == 4:
            who = url.rsplit("/", 1)[1]
            name = None if who in seen["gone"] else seen["names"].get(who) or conftest._INVITED.get(who)
            return _Response(200, {"username": name}) if name else _Response(404, {"detail": "User not found"})
        if method.upper() == "PATCH" and url.startswith(ADMINISTRATION):
            if "role" in (body or {}):
                seen["ended"].add(url.rsplit("/id-", 1)[-1])             # a promotion ends its sessions
            return _Response(200, {})
        if method.upper() == "PUT" and url.startswith(ADMINISTRATION):
            return _Response(400 if (body or {}).get("refused") else 200, {})
        if method.upper() == "POST" and url == f"{WEB}/users":
            return _Response(200, {"id": "u-3", "username": body["username"]})
        return _Response(404, {"detail": "Not Found"})

    seen["forgotten"] = []
    monkeypatch.setattr(ApiClient, "LOW_ON_CODES", 0)      # codes are replaced only where a test asks for it
    monkeypatch.setattr(conftest, "host_command", host_command)
    monkeypatch.setattr(conftest, "requests_made_entries", lambda user_id: set())
    seen["refusals_given_back"] = []
    seen["rule_asked"] = []
    seen["rule"] = {}                                     # username -> the administration's rule; None: not told
    monkeypatch.setattr(conftest, "may_use_the_administration",
                        lambda name: seen["rule_asked"].append(name) or seen["rule"].get(name))
    monkeypatch.setattr(conftest, "sign_in_entries", lambda: set())
    monkeypatch.setattr(conftest, "give_back_a_refused_sign_in", seen["refusals_given_back"].append)
    monkeypatch.setattr(conftest, "forget_requests_made", lambda user_id, before=(): seen["forgotten"].append(user_id))
    seen["given_back"] = []
    monkeypatch.setattr(conftest, "step_up_entries", lambda user_id: set())
    monkeypatch.setattr(conftest, "code_entries", lambda: set())
    monkeypatch.setattr(conftest, "give_back_a_step_up", lambda user_id, before: seen["given_back"].append(user_id))
    monkeypatch.setattr(requests.Session, "request", request)
    return seen


def _signed_in(username="root", cls=PersonalAdminClient):
    client = cls(WEB) if cls is ApiClient else cls(WEB, ADMINISTRATION)
    client.admin_url = ADMINISTRATION
    client.login(username, "secret")
    return client


def _where(stack):
    return [(m, url) for m, url, _b in stack["web"] if not url.endswith("/auth/login")]


def test_a_request_for_the_administration_goes_there_and_every_other_stays(stack):
    client = _signed_in()
    client.get("/users")
    client.put("/settings", json={})
    client.post("/vaults", json={})
    client.get("/users/me")
    client.get(f"{WEB}/users")                          # a full address goes where it says
    assert _where(stack) == [("GET", f"{ADMINISTRATION}/users"), ("PUT", f"{ADMINISTRATION}/settings"),
                             ("POST", f"{WEB}/vaults"), ("GET", f"{WEB}/users/me"), ("GET", f"{WEB}/users")]


def test_an_administrators_view_of_another_account_is_asked_there_and_its_own_and_a_persons_here(stack):
    stack["admins"].add("root")
    client = _signed_in()
    client.get("/permissions/users/id-pat")
    client.get("/permissions/users/id-root")
    client.get("/permissions/groups/id-pat")
    person = _signed_in("pat", ApiClient)
    person.get("/permissions/users/id-kim")
    assert _where(stack) == [("GET", f"{ADMINISTRATION}/permissions/users/id-pat"),
                             ("GET", f"{WEB}/permissions/users/id-root"),
                             ("GET", f"{WEB}/permissions/groups/id-pat"),
                             ("GET", f"{WEB}/permissions/users/id-kim")]


def test_while_a_listed_test_runs_an_administrator_asks_everything_there_and_a_person_here(stack, monkeypatch):
    stack["admins"].add("root")
    listed = "tests/test_vault_owner_not_revocable_live.py::test_the_owner_of_a_standard_vault_cannot_be_removed_either"
    monkeypatch.setattr(conftest, "_RUNNING", {"file": listed.split("::")[0], "test": listed})
    client = _signed_in()
    client.delete("/vaults/v-1/members/id-pat")
    client.get("/vaults")
    person = _signed_in("pat", ApiClient)
    person.get("/vaults")
    unlisted = "tests/test_api_vaults.py::test_a_vault_is_listed"
    monkeypatch.setattr(conftest, "_RUNNING", {"file": unlisted.split("::")[0], "test": unlisted})
    client.get("/vaults")
    assert _where(stack) == [("DELETE", f"{ADMINISTRATION}/vaults/v-1/members/id-pat"),
                             ("GET", f"{ADMINISTRATION}/vaults"),
                             ("GET", f"{WEB}/vaults"),
                             ("GET", f"{WEB}/vaults")]


def test_the_administration_is_signed_in_there_once_with_the_clients_own_credentials(stack):
    client = _signed_in()
    client.get("/users")
    client.get("/settings")
    logins = [(url, b["username"]) for m, url, b in stack["web"] if url.endswith("/auth/login")]
    assert logins == [(f"{WEB}/auth/login", "root"), (f"{ADMINISTRATION}/auth/login", "root")]
    assert "X-Forwarded-For" not in client.administration().session.headers


def test_signing_in_anew_signs_in_anew_at_the_administration(stack):
    client = _signed_in()
    client.get("/users")
    client.login("kim", "secret")
    client.get("/users")
    logins = [(url, b["username"]) for m, url, b in stack["web"] if url.endswith("/auth/login")]
    assert logins[-1] == (f"{ADMINISTRATION}/auth/login", "kim")


def test_a_step_up_for_the_administrations_action_is_earned_there_and_another_here(stack):
    client = _signed_in()
    for action in ("admin.settings.write", "compliance.case.request", "share.create", "vault.delete"):
        client.post("/auth/second-factor/step-up", json={"action": action, "method": "password", "code": "x"})
    assert _where(stack) == [("POST", f"{ADMINISTRATION}/auth/second-factor/step-up")] * 2 + \
        [("POST", f"{WEB}/auth/second-factor/step-up")] * 2


def test_a_receipt_earned_here_is_earned_there_only_when_it_is_sent_there(stack):
    stack["step_ups_answered"] = True
    client = _signed_in()
    codes = ["c1", "c2", "c3"]
    client.second_factor_held("root", "secret", codes)
    r = client.post("/auth/second-factor/step-up", json={"action": "account.second_factor", "method": "recovery",
                                                         "code": codes.pop(0)})
    assert r.json()["receipt"] == "web-c1" and codes == ["c2", "c3"]    # nothing earned there yet
    client.patch("/users/me", json={}, headers={"X-Second-Factor": "web-c1"})
    assert codes == ["c2", "c3"]                                        # spent here: still nothing there
    client.put("/second-factor/actions", json={}, headers={"X-Second-Factor": "web-c1"})
    client.put("/second-factor/actions", json={}, headers={"X-Second-Factor": "web-c1"})
    assert codes == ["c3"]                                              # c2 was spent there, once
    sent = [(m, u, h) for m, u, h in stack["headers"] if "X-Second-Factor" in h]
    assert sent == [("PATCH", f"{WEB}/users/me", {"X-Second-Factor": "web-c1"})] + \
        [("PUT", f"{ADMINISTRATION}/second-factor/actions", {"X-Second-Factor": "adm-c2"})] * 2
    client.post("/auth/second-factor/step-up", json={"action": "account.second_factor", "password": "secret"})
    client.put("/second-factor/actions", json={}, headers={"X-Second-Factor": "web-secret"})
    assert client._receipts_there["web-secret"] == "adm-secret"
    client.put("/second-factor/actions", json={}, headers={"X-Second-Factor": "unknown"})
    assert stack["headers"][-1][2] == {"X-Second-Factor": "unknown"}    # a receipt not earned here goes as it is


def test_the_requests_a_person_made_as_the_suite_made_them_are_forgotten_contact_requests_too(monkeypatch):
    windows = {"rate_limit:api:auth:user:u-1": ["r1"], "rate_limit:api:default:user:u-1": ["r2"],
               "contact_request_hour:u-1": ["h1"], "contact_request_day:u-1": ["d1"],
               "rate_limit:api:auth:user:u-2": ["other"], "sf_step_up:web:u-1": ["s1"]}
    _windows(monkeypatch, windows)
    conftest.forget_requests_made("u-1")                  # made just now: all of its requests are the suite's
    assert {key: members for key, members in windows.items() if members} == {
        "rate_limit:api:auth:user:u-2": ["other"], "sf_step_up:web:u-1": ["s1"]}


def test_the_requests_a_person_made_are_forgotten_with_one_command_a_window(monkeypatch):
    windows = {"rate_limit:api:default:user:u-1": ["r1", "r2", "r3"], "contact_request_hour:u-1": ["h1", "h2"]}
    ran = _windows(monkeypatch, windows)
    conftest.forget_requests_made("u-1")
    assert windows == {"rate_limit:api:default:user:u-1": [], "contact_request_hour:u-1": []}
    assert sorted(args[args.index("zrem") + 1:] for args in ran if "zrem" in args) == [
        ["contact_request_hour:u-1", "h1", "h2"], ["rate_limit:api:default:user:u-1", "r1", "r2", "r3"]]


def test_the_requests_an_earlier_person_made_in_the_test_stay_counted(monkeypatch):
    windows = {"rate_limit:api:default:user:u-1": ["test-1"], "contact_request_hour:u-1": ["test-2"]}
    _windows(monkeypatch, windows)
    before = conftest.requests_made_entries("u-1")
    windows["rate_limit:api:default:user:u-1"].append("suite-1")
    windows["contact_request_hour:u-1"].append("suite-2")
    conftest.forget_requests_made("u-1", before)
    assert windows == {"rate_limit:api:default:user:u-1": ["test-1"], "contact_request_hour:u-1": ["test-2"]}


def test_codes_running_low_are_replaced_here_before_a_receipt_is_earned_there(stack, monkeypatch):
    monkeypatch.setattr(ApiClient, "LOW_ON_CODES", 4)
    stack["step_ups_answered"] = True
    client = _signed_in()
    codes = ["c1", "c2", "c3", "c4", "c5", "c6"]
    client.second_factor_held("root", "secret", codes)
    for receipt in ("web-c1", "web-c3"):
        client.post("/auth/second-factor/step-up", json={"action": "account.second_factor", "method": "recovery",
                                                         "code": codes.pop(0)})
        client.put("/second-factor/actions", json={}, headers={"X-Second-Factor": receipt})
    assert stack["regenerated"] == [{"X-Second-Factor": "web-c4"}]       # three left once c3 was taken: replaced
    sent = [h["X-Second-Factor"] for m, u, h in stack["headers"] if u == f"{ADMINISTRATION}/second-factor/actions"]
    assert sent == ["adm-c2", "adm-n1"] and codes == [f"n{i}" for i in range(2, 11)]
    steps = [(u, (b or {}).get("code")) for m, u, b in stack["web"] if u.endswith(("/step-up", "/regenerate"))]
    assert steps.index((f"{WEB}/users/me/second-factor/recovery/regenerate", None)) < \
        steps.index((f"{ADMINISTRATION}/auth/second-factor/step-up", "n1"))
    # The suite's own step-ups (two there, one to replace the codes) are given back; the test's own two are not.
    assert stack["given_back"] == ["id-root"] * 3


def _windows(monkeypatch, windows):
    """A stand-in for Redis holding the limiter windows ``windows`` (key -> its members, oldest first)."""
    ran = []

    def run(args, **kw):
        ran.append(args)
        if "zrem" in args:
            key, *members = args[args.index("zrem") + 1:]
            for member in members:
                windows[key].remove(member)
            return conftest.subprocess.CompletedProcess(args, 0, f"{len(members)}\n", "")
        patterns = re.findall(r"--pattern '([^']+)'", args[-1])
        listed = "".join(f"{key} {member}\n" for key, members in windows.items() for member in members
                         if any(fnmatch.fnmatchcase(key, pattern) for pattern in patterns))
        return conftest.subprocess.CompletedProcess(args, 0, listed, "")

    monkeypatch.setattr(conftest.subprocess, "run", run)
    return ran


def test_the_suites_own_step_up_given_back_is_the_entry_it_added_and_no_other(monkeypatch):
    windows = {"sf_step_up:web:u-1": ["test-1", "test-2"], "sf_step_up:admin:u-1": ["test-3"]}
    ran = _windows(monkeypatch, windows)
    before = conftest.step_up_entries("u-1")
    windows["sf_step_up:admin:u-1"].append("suite-1")             # the suite's own step-up, made there
    conftest.give_back_a_step_up("u-1", before)
    assert windows == {"sf_step_up:web:u-1": ["test-1", "test-2"], "sf_step_up:admin:u-1": ["test-3"]}
    ran.clear()
    conftest.give_back_a_step_up(None, before)
    assert conftest.step_up_entries(None) == set() and ran == []


def test_the_step_ups_of_earlier_tests_are_taken_out_once_a_test_and_its_own_are_kept(monkeypatch):
    ran = []
    monkeypatch.setattr(conftest.subprocess, "run", lambda args, **kw: ran.append(args) or
                        conftest.subprocess.CompletedProcess(args, 0, "", ""))
    monkeypatch.setattr(conftest, "_BEGAN", {"at": 1000.5, "step_ups_from": None})
    conftest.forget_earlier_step_ups()
    conftest.forget_earlier_step_ups()                      # the test's second confirmation
    (asked,) = ran
    assert asked[:3] == ["docker", "exec", conftest.REDIS_CONTAINER]
    assert "--pattern 'sf_step_up:*'" in asked[-1]
    # Up to when the test began, and not that moment itself ("("): what it charges afterwards stays.
    assert 'redis-cli zremrangebyscore "$k" -inf "(1000.5"' in asked[-1]
    conftest._BEGAN["at"] = 2000.0                          # the next test
    conftest.forget_earlier_step_ups()
    assert len(ran) == 2 and '"(2000.0"' in ran[-1][-1]


def test_the_place_of_a_code_of_the_suites_is_given_back_and_no_other(monkeypatch):
    windows = {"sf_login_verify:10.0.0.1:u-1": ["test-1"], "sf_login_verify:10.0.0.1:u-2": ["other-1"],
               "sf_step_up:web:u-1": ["test-2"]}
    _windows(monkeypatch, windows)
    before = conftest.code_entries()
    assert before == {"sf_login_verify:10.0.0.1:u-1 test-1", "sf_login_verify:10.0.0.1:u-2 other-1"}
    windows["sf_login_verify:10.0.0.1:u-1"].append("suite-1")
    conftest._give_back_the_one_new(conftest.code_entries(), before)
    assert windows == {"sf_login_verify:10.0.0.1:u-1": ["test-1"], "sf_login_verify:10.0.0.1:u-2": ["other-1"],
                       "sf_step_up:web:u-1": ["test-2"]}


def test_a_step_up_the_suite_did_not_add_is_never_given_back(monkeypatch):
    windows = {"sf_step_up:web:u-1": ["test-1", "test-2"]}
    _windows(monkeypatch, windows)
    # Nothing new since the snapshot: the newest entry is the test's own, and it stays.
    conftest.give_back_a_step_up("u-1", conftest.step_up_entries("u-1"))
    assert windows == {"sf_step_up:web:u-1": ["test-1", "test-2"]}
    # Two new entries: which is the suite's is not known, so both stay.
    before = conftest.step_up_entries("u-1")
    windows["sf_step_up:web:u-1"] += ["suite-1", "test-3"]
    conftest.give_back_a_step_up("u-1", before)
    assert windows == {"sf_step_up:web:u-1": ["test-1", "test-2", "suite-1", "test-3"]}


def test_a_client_that_leaves_the_mail_relay_step_up_unanswered_leaves_it_so_at_the_administration(stack):
    client = _signed_in()
    assert client.administration().answers_mail_relay_step_up is True
    client.answers_mail_relay_step_up = False
    assert client.administration().answers_mail_relay_step_up is False


def test_an_administration_a_restart_closed_is_opened_again_and_its_people_sign_in_there_again(stack):
    ada, kim = _signed_in(), _signed_in("kim")
    assert ada.get("/users").status_code == 404 and kim.get("/users").status_code == 404
    stack["closed"] = True                              # the web container was restarted
    stack["host"].clear()
    assert ada.get("/users").status_code == 404         # answered by the administration opened again
    assert stack["host"] == [["admin-surface", "status"], ["admin-surface", "start", "--minutes", "60"]]
    logins = [u for m, u, b in stack["web"] if u == f"{ADMINISTRATION}/auth/login"]
    assert kim.get("/users").status_code == 404         # signed in to the earlier run: signs in again first
    assert [u for m, u, b in stack["web"] if u == f"{ADMINISTRATION}/auth/login"] == logins + logins[-1:]
    assert all(not h.get("Authorization", "").endswith("@run0") for m, u, h in stack["headers"][-2:])


def test_a_client_that_first_signs_in_there_after_a_restart_opens_the_administration_again(stack):
    stack["closed"] = True
    ada = _signed_in()
    assert ada.get("/users").status_code == 404 and stack["closed"] is False
    assert [a[:2] for a in stack["host"]] == [["admin-surface", "status"], ["admin-surface", "start"]]
    assert _where(stack)[-1] == ("GET", f"{ADMINISTRATION}/users")


def test_an_administration_that_runs_and_cannot_be_reached_is_not_opened_again(stack):
    ada = _signed_in()
    ada.get("/users")
    stack["host"].clear()

    def unreachable(*args):
        stack["host"].append(list(args))
        return 0, {"ok": True, "admin_surface": {"running": True}}
    conftest.host_command, kept = unreachable, conftest.host_command
    try:
        stack["closed"] = True
        with pytest.raises(requests.ConnectionError):
            ada.get("/users")
    finally:
        conftest.host_command = kept
    assert stack["host"] == [["admin-surface", "status"]]


def test_signing_in_at_the_administration_now_signs_in_there_once_and_only_on_such_a_deployment(stack, kind):
    client = _signed_in()
    client.sign_in_at_the_administration_now()
    client.sign_in_at_the_administration_now()
    client.get("/users")
    assert [u for m, u, b in stack["web"] if u.endswith("/auth/login")] == [f"{WEB}/auth/login",
                                                                          f"{ADMINISTRATION}/auth/login"]
    kind(DEFAULT)
    other = _signed_in("kim", cls=ApiClient)
    other.sign_in_at_the_administration_now()
    assert [u for m, u, b in stack["web"] if u.endswith("/auth/login")][-1] == f"{WEB}/auth/login"


def test_a_person_renamed_since_the_invitation_is_deleted_by_the_name_they_have_now(stack):
    client = _signed_in()
    conftest._INVITED["id-ann"] = "ann"
    stack["names"]["id-ann"] = "ann-renamed"
    assert client.delete_user("id-ann").status_code == 200
    assert stack["host"][-1][:3] == ["delete-person", "--username", "ann-renamed"]
    assert "id-ann" not in conftest._INVITED
    stack["host"].clear()
    conftest._INVITED["id-bo"] = "bo"                   # deleted already: not found, and nothing is run
    stack["gone"].add("id-bo")
    assert client.delete_user("id-bo").status_code == 404 and stack["host"] == []
    assert "id-bo" not in conftest._INVITED
    assert client.delete_user("id-nobody").status_code == 404 and stack["host"] == []
    stack["refused"].add("kim")                         # not let in there: the name kept at the invitation is used
    person = _signed_in("kim", cls=ApiClient)
    conftest._INVITED["id-cy"] = "cy"
    assert person.delete_user("id-cy").status_code == 200
    assert stack["host"][-1][:3] == ["delete-person", "--username", "cy"]


def test_a_code_from_the_authenticator_or_a_spent_list_is_not_given_again(stack):
    stack["step_ups_answered"] = True
    client = _signed_in()
    client.second_factor_held("root", "secret", [])
    client.post("/auth/second-factor/step-up", json={"action": "account.second_factor", "method": "recovery",
                                                     "code": "spent"})
    client.post("/auth/second-factor/step-up", json={"action": "account.second_factor", "method": "totp",
                                                     "code": "123456"})
    client.put("/second-factor/actions", json={}, headers={"X-Second-Factor": "web-spent"})
    client.put("/second-factor/actions", json={}, headers={"X-Second-Factor": "web-123456"})
    assert [u for m, u, b in stack["web"] if u.endswith("/step-up")] == [f"{WEB}/auth/second-factor/step-up"] * 2
    assert client._receipts_there == {}


def test_on_a_default_deployment_a_step_up_is_earned_once(stack, kind):
    kind(DEFAULT)
    stack["step_ups_answered"] = True
    client = _signed_in()
    client.second_factor_held("root", "secret", ["c2"])
    client.post("/auth/second-factor/step-up", json={"action": "account.second_factor", "method": "recovery",
                                                     "code": "c1"})
    assert [u for m, u, b in stack["web"] if u.endswith("/step-up")] == [f"{WEB}/auth/second-factor/step-up"]


def test_a_person_the_administration_does_not_let_in_sends_its_requests_to_the_web_address(stack):
    stack["refused"].add("pat")
    client = _signed_in("pat", ApiClient)
    assert client.get("/users").status_code == 404
    client.get("/settings")
    assert _where(stack) == [("GET", f"{WEB}/users"), ("GET", f"{WEB}/settings")]
    tried = [url for m, url, b in stack["web"] if url == f"{ADMINISTRATION}/auth/login"]
    assert len(tried) == 1                              # asked once


def test_one_the_administrations_rule_does_not_let_in_is_never_signed_in_there(stack):
    stack["rule"]["pat"] = False
    client = _signed_in("pat", ApiClient)
    assert client.get("/users").status_code == 404 and client.administration() is None
    assert [u for m, u, b in stack["web"] if u == f"{ADMINISTRATION}/auth/login"] == []
    assert stack["rule_asked"] == ["pat"] and stack["refusals_given_back"] == []
    stack["rule"]["kim"] = True                          # a holder of a grant: signed in there
    _signed_in("kim", ApiClient).get("/users")
    assert [b["username"] for m, u, b in stack["web"] if u == f"{ADMINISTRATION}/auth/login"] == ["kim"]
    stack["admins"].add("root")
    _signed_in().get("/users")                           # an administrator by its sign-in: not asked about
    assert stack["rule_asked"] == ["pat", "kim"]


def test_the_suites_refused_sign_in_at_the_administration_is_given_back_and_no_other(stack):
    stack["refused"].add("pat")
    _signed_in("pat", ApiClient).get("/users")
    assert stack["refusals_given_back"] == [set()]      # with what was counted just before it
    _signed_in().get("/users")                          # let in: nothing to give back
    assert stack["refusals_given_back"] == [set()]


def test_a_refused_sign_in_gives_back_only_the_entries_it_added(monkeypatch):
    windows = {"rate_limit:login_ip:10.0.0.1": ["test-1"], "rate_limit:login_user:abc|10.0.0.1": ["test-2"],
               "rate_limit:api:auth:ip:10.0.0.1": ["api-1"]}
    _windows(monkeypatch, windows)
    before = conftest.sign_in_entries()
    windows["rate_limit:login_ip:10.0.0.1"].append("suite-1")
    windows["rate_limit:login_user:def|10.0.0.1"] = ["suite-2"]
    conftest.give_back_a_refused_sign_in(before)
    assert windows == {"rate_limit:login_ip:10.0.0.1": ["test-1"], "rate_limit:login_user:abc|10.0.0.1": ["test-2"],
                       "rate_limit:api:auth:ip:10.0.0.1": ["api-1"], "rate_limit:login_user:def|10.0.0.1": []}


def _throttled(retry_after):
    answer = requests.Response()
    answer.status_code = 429
    answer._content = json.dumps({"detail": "Too many attempts", "retry_after": retry_after}).encode()
    return requests.HTTPError("429 Client Error", response=answer)


def test_a_sign_in_the_throttle_refuses_as_the_suite_makes_a_person_is_tried_once_more_when_it_would_pass(
        monkeypatch):
    slept = []
    own_names(monkeypatch, conftest, "time", sleep=slept.append)

    class _Person:
        def __init__(self, refusals):
            self.refusals, self.tried = list(refusals), 0

        def login(self, identifier, password):
            self.tried += 1
            if self.refusals:
                raise self.refusals.pop(0)

    person = _Person([_throttled(40)])
    conftest.sign_in_as_made(person, "pat", "secret")
    assert (person.tried, slept) == (2, [41])
    for refusals in ([_throttled(40), _throttled(40)], [_throttled(conftest.SIGN_IN_THROTTLE_WINDOW + 1)],
                     [requests.HTTPError("401", response=requests.Response())]):
        with pytest.raises(requests.HTTPError):          # once more only, never past the window, a 429 only
            conftest.sign_in_as_made(_Person(refusals), "pat", "secret")


def test_a_save_of_a_setting_each_process_keeps_a_while_waits_until_the_web_address_has_it(stack, monkeypatch):
    slept = []
    own_names(monkeypatch, conftest, "time", sleep=slept.append)
    client = _signed_in()
    for body in ({"max_login_attempts": 3}, {"rate_limit_api_default": 5}, {"max_file_size": 9},
                 {"invite_ttl_hours": 72}):
        client.put("/settings", json=body)
    assert slept == [conftest.WEB_COPY_SECONDS] * 3
    client.put("/vaults/v", json={"max_login_attempts": 3})          # not the administration's: no wait
    assert len(slept) == 3


def test_a_refused_save_does_not_wait(stack, monkeypatch):
    slept = []
    own_names(monkeypatch, conftest, "time", sleep=slept.append)
    client = _signed_in()
    client.put("/settings", json={"max_login_attempts": 3, "refused": True})   # answered 400 there
    assert slept == []


def test_an_account_asked_there_for_a_second_factor_sends_its_requests_to_the_web_address(stack):
    stack["second_factor"].add("ada")
    client = _signed_in("ada", ApiClient)
    client.get("/users")
    assert _where(stack) == [("GET", f"{WEB}/users")]


def test_an_account_that_holds_an_authenticator_signs_in_there_with_one_of_its_recovery_codes(stack):
    stack["admins"].add("ada")
    client = _signed_in("ada", ApiClient)
    stack["second_factor"].add("ada")
    codes = ["c1", "c2"]
    client.second_factor_held("ada", "pw", codes)          # its other sessions ended: signed in again when needed
    client.get("/users")
    verified = [(u, b) for m, u, b in stack["web"] if u.endswith("/auth/second-factor/verify")]
    assert verified == [(f"{ADMINISTRATION}/auth/second-factor/verify", {"method": "recovery", "code": "c1"})]
    assert codes == ["c2"]                                  # spent from the test's own list
    assert _where(stack)[-1] == ("GET", f"{ADMINISTRATION}/users")
    client.get("/users")
    assert codes == ["c2"]                                  # signed in there once


def test_codes_running_low_are_replaced_in_the_tests_own_list_when_the_account_signs_in_with_one(stack, monkeypatch,
                                                                                                kind):
    monkeypatch.setattr(ApiClient, "LOW_ON_CODES", 4)
    stack["step_ups_answered"] = True
    stack["admins"].add("ada")
    client = _signed_in("ada", ApiClient)
    stack["second_factor"].add("ada")
    codes = ["c1", "c2", "c3", "c4", "c5"]
    client.second_factor_held("ada", "pw", codes)          # five left: none replaced
    assert "regenerated" not in stack
    taken = codes.pop(0)                                    # the test takes one for a request it is still to send
    client.get("/users")                                    # the suite's sign-in there spends one: none replaced
    assert "regenerated" not in stack and codes == ["c3", "c4", "c5"] and taken == "c1"
    client.second_factor_held("ada", "pw", codes)          # signed in again with one: three left, replaced
    assert stack["regenerated"] == [{"X-Second-Factor": "web-c3"}]
    assert codes == [f"n{i}" for i in range(1, 11)]         # the same list
    kind(DEFAULT)
    other = ["d1", "d2"]
    _signed_in("bo", ApiClient).second_factor_held("bo", "pw", other)
    assert other == ["d1", "d2"] and len(stack["regenerated"]) == 1     # never on another deployment


def test_an_account_whose_codes_are_spent_sends_its_requests_to_the_web_address(stack):
    client = _signed_in("ada", ApiClient)
    stack["second_factor"].add("ada")
    client.second_factor_held("ada", "pw", [])
    client.get("/users")
    assert _where(stack)[-1] == ("GET", f"{WEB}/users")


def test_a_client_signed_in_again_with_a_code_signs_in_there_as_its_account(stack):
    stack["second_factor"].add("ada")
    client = ApiClient(WEB)                                 # signed in by hand, as a test's helper does
    client.admin_url = ADMINISTRATION
    client.session.headers["Authorization"] = "Bearer t-ada"
    client.second_factor_held("ada", "pw", ["c1"])
    client.get("/users")
    logins = [(u, b["username"]) for m, u, b in stack["web"] if u.endswith("/auth/login")]
    assert logins == [(f"{ADMINISTRATION}/auth/login", "ada")]
    assert _where(stack)[-1] == ("GET", f"{ADMINISTRATION}/users")
    assert client._credentials is None                      # this client's own answers are unchanged


def test_an_administrator_signs_in_at_the_administration_as_it_signs_in_here(stack):
    stack["admins"].add("root")
    _signed_in()
    logins = [(url, b["username"]) for m, url, b in stack["web"] if url.endswith("/auth/login")]
    assert logins == [(f"{WEB}/auth/login", "root"), (f"{ADMINISTRATION}/auth/login", "root")]


def test_a_person_is_not_signed_in_there_until_a_request_needs_it(stack):
    _signed_in("pat", ApiClient)
    assert [url for m, url, b in stack["web"] if url.endswith("/auth/login")] == [f"{WEB}/auth/login"]


def test_a_client_not_signed_in_goes_to_the_administration_as_it_is(stack):
    client = ApiClient(WEB)
    client.admin_url = ADMINISTRATION
    client.session.headers["Authorization"] = "Bearer forged"
    client.get("/users")
    assert _where(stack) == [("GET", f"{ADMINISTRATION}/users")]
    assert client.administration().session.headers["Authorization"] == "Bearer forged"
    assert not [url for m, url, b in stack["web"] if url.endswith("/auth/login")]


def test_on_a_default_deployment_nothing_is_sent_to_the_administration(stack, kind):
    kind(DEFAULT)
    client = _signed_in()
    client.get("/users")
    client.post("/auth/second-factor/step-up", json={"action": "admin.settings.write"})
    assert _where(stack) == [("GET", f"{WEB}/users"), ("POST", f"{WEB}/auth/second-factor/step-up")]


def test_a_client_of_the_administrations_own_address_is_left_alone(stack):
    client = ApiClient(ADMINISTRATION)
    client.admin_url = ADMINISTRATION
    client.login("root", "secret")
    client.get("/users")
    client.get("/vaults")
    assert _where(stack) == [("GET", f"{ADMINISTRATION}/users"), ("GET", f"{ADMINISTRATION}/vaults")]
    assert len([1 for _m, url, _b in stack["web"] if url.endswith("/auth/login")]) == 1


# --------------------------------------------------------------------------- people, made and removed on the host

def test_a_person_is_invited_from_the_host_accepts_and_becomes_the_makers_contact(stack):
    client = _signed_in()
    made = client.create_user(username="pat", password="Pw-123456789!")
    assert stack["host"] == [["invite", "--username", "pat", "--email", "pat@example.com", "--ttl-hours", "24",
                              "--entitlements", "zero-knowledge=on", "public-links=on", "vaults=100000",
                              "storage-gb=1000", "file-size-mb=10240"]]
    assert ("POST", f"{WEB}/invites/tok-1/accept", {"password": "Pw-123456789!"}) in stack["web"]
    assert [(m, url, b) for m, url, b in stack["web"] if "/contacts" in url or "/privacy" in url] == [
        ("PUT", f"{WEB}/account/privacy", {"findable_by": "anyone"}),
        ("POST", f"{WEB}/contacts/requests", {"username": "root"}),
        ("GET", f"{WEB}/contacts/requests", None),
        ("POST", f"{WEB}/contacts/requests/pat-root/accept", None),
        ("PUT", f"{WEB}/account/privacy", {"group_addable_by": "anyone"})]
    assert not [url for _m, url, _b in stack["web"] if url.startswith(ADMINISTRATION) or url.endswith("/users")]
    assert made["id"] == "id-pat" and made["_username"] == "pat" and made["_password"] == "Pw-123456789!"
    assert stack["forgotten"] == ["id-pat"]               # its budget of requests starts unspent, as POST /users'
    gone = client.clone_anonymous().delete_user("id-pat")  # whoever deletes them
    assert gone.status_code == 200
    assert stack["host"][-1] == ["delete-person", "--username", "pat", "--confirm-username", "pat", "--with-data"]


def test_the_maker_is_made_findable_once(stack):
    client = _signed_in()
    client.create_user(username="p1")
    client.create_user(username="p2")
    assert [body for me, body in stack["privacy"] if me == "root"] == [{"findable_by": "anyone"}]


def test_people_made_in_one_file_become_each_others_contacts_and_keep_their_own_choice(stack):
    client = _signed_in()
    for name in ("p1", "p2", "p3"):
        client.create_user(username=name)
    assert stack["asked"] == [("p1", "root"), ("p2", "root"), ("p1", "p2"), ("p3", "root"), ("p1", "p3"),
                              ("p2", "p3")]
    accepted = [url.rsplit("/", 2)[-2] for m, url, _b in stack["web"] if url.endswith("/accept")
                and "/contacts/" in url]
    assert accepted == ["p1-root", "p2-root", "p1-p2", "p3-root", "p1-p3", "p2-p3"]
    found = [(me, body) for me, body in stack["privacy"] if "findable_by" in body]
    assert found == [("root", {"findable_by": "anyone"}), ("p2", {"findable_by": "anyone"}),
                     ("p2", {"findable_by": None}), ("p3", {"findable_by": "anyone"}), ("p3", {"findable_by": None})]
    # Each one's requests are forgotten after the last it made: the asking ones' as well.
    assert stack["forgotten"] == ["id-p1", "id-p1", "id-p2", "id-p1", "id-p2", "id-p3"]


def test_only_the_last_few_people_of_the_same_file_are_asked(stack, monkeypatch):
    client = _signed_in()
    for name in ("p1", "p2", "p3", "p4", "p5", "p6"):
        client.create_user(username=name)
    assert sorted(a for a, b in stack["asked"] if b == "p6") == ["p2", "p3", "p4", "p5"]
    monkeypatch.setitem(conftest._RUNNING, "file", "tests/test_y.py")
    client.create_user(username="q1")
    assert [a for a, b in stack["asked"] if b == "q1"] == []


def test_a_test_that_shares_with_more_people_makes_more_of_them_contacts_and_the_next_test_fewer(stack, monkeypatch):
    monkeypatch.setattr(conftest, "MORE_CONTACTS", {"tests/test_x.py::test_many": 6})
    monkeypatch.setitem(conftest._RUNNING, "test", "tests/test_x.py::test_many[chromium]")
    client = _signed_in()
    for name in ("p1", "p2", "p3", "p4", "p5", "p6", "p7"):
        client.create_user(username=name)
    assert sorted(a for a, b in stack["asked"] if b == "p7") == ["p1", "p2", "p3", "p4", "p5", "p6"]
    monkeypatch.setitem(conftest._RUNNING, "test", "tests/test_x.py::test_next")
    client.create_user(username="p8")
    assert sorted(a for a, b in stack["asked"] if b == "p8") == ["p4", "p5", "p6", "p7"]


def test_a_person_deleted_or_signed_out_is_asked_no_more(stack):
    client = _signed_in()
    for name in ("p1", "p2", "p3"):
        client.create_user(username=name)
    client.delete_user("id-p1")
    stack["ended"].add("p2")
    client.create_user(username="p4")
    assert [a for a, b in stack["asked"] if b == "p4"] == ["p3"]
    assert [name for name, _c, _id in conftest._PEOPLE["tests/test_x.py"]] == ["p3", "p4"]
    assert stack["forgotten"][-3:] == ["id-p2", "id-p3", "id-p4"]     # p2's refused request counted too


def test_a_person_signs_in_by_email_where_the_deployment_asks_for_it(stack):
    stack["email_only"] = True
    made = _signed_in().create_user(username="pat", email="pat@example.com")
    logins = [b["username"] for m, url, b in stack["web"] if url == f"{WEB}/auth/login"]
    assert logins == ["root", "pat@example.com"]                      # asked first: no sign-in refused
    assert made["_username"] == "pat"


def test_a_role_other_than_user_is_given_at_the_administration(stack):
    made = _signed_in().create_user(username="pat", role="admin")
    assert ("PATCH", f"{ADMINISTRATION}/users/id-pat", {
        "role": "admin", "choose_new_password": False}) in stack["web"]
    assert made["role"] == "admin"


def test_a_person_given_a_role_signs_in_again_and_is_asked_by_the_next_person(stack):
    client = _signed_in()
    client.create_user(username="pat", role="admin")
    client.create_user(username="sam")
    assert ("pat", "sam") in stack["asked"]
    assert [name for name, _c, _id in conftest._PEOPLE["tests/test_x.py"]] == ["pat", "sam"]


def test_a_person_with_no_email_is_skipped_as_the_deployment_makes_none(stack):
    with pytest.raises(pytest.skip.Exception, match="DEPLOYMENT_PROFILE=personal"):
        _signed_in().create_user(email=None)
    assert stack["host"] == []


def test_a_person_the_suite_did_not_invite_is_looked_up_at_the_administration(stack):
    answer = _signed_in().delete_user("u-7")
    assert answer.status_code == 404 and stack["host"] == []
    assert ("GET", f"{ADMINISTRATION}/users/u-7", None) in stack["web"]


def test_a_refused_deletion_answers_as_a_refusal(stack, monkeypatch):
    monkeypatch.setattr(conftest, "host_command", lambda *a: (2, {"ok": False, "error": "held"}))
    conftest._INVITED["u-9"] = "kim"
    gone = _signed_in().delete_user("u-9")
    assert gone.status_code == 409 and gone.json()["detail"] == "held"
    assert conftest._INVITED == {"u-9": "kim"}


def test_the_administrator_the_deployment_started_with_is_given_the_same_room(stack):
    PersonalAdminClient(WEB, ADMINISTRATION).prepare("root")
    assert stack["host"] == [
        ["set-limits", "--username", "root", "--confirm-username", "root", "--vaults", "100000", "--storage-gb", "1000",
         "--file-size-mb", "10240"],
        ["set-entitlements", "--username", "root", "--confirm-username", "root", "--zero-knowledge", "on",
         "--public-links", "on"]]


def test_on_a_default_deployment_a_person_is_made_and_removed_as_before(stack, kind):
    kind(DEFAULT)
    client = _signed_in()
    client.create_user(username="pat")
    client.delete_user("u-3")
    assert stack["host"] == [] and stack["forgotten"] == []
    assert [(m, url) for m, url, _b in stack["web"] if "/users" in url] == [
        ("POST", f"{WEB}/users"), ("POST", f"{WEB}/users/u-3/delete")]


# --------------------------------------------------------------------------- what such a deployment changes on purpose

class _Item:
    def __init__(self, nodeid, *markers):
        self.nodeid, self.markers = nodeid, set(markers)

    def get_closest_marker(self, name):
        return name if name in self.markers else None


def test_a_listed_file_or_test_skips_with_the_setting_named_and_nothing_else_does(monkeypatch):
    monkeypatch.setattr(conftest, "PERSONAL_SKIPS", {
        "tests/test_a.py": "ADMIN_SURFACE=on_demand: a",
        "tests/test_b.py::test_one": "DEPLOYMENT_PROFILE=personal: b",
        "tests/test_d.py::test_one[q]": "DEPLOYMENT_PROFILE=personal: d",
        "tests/test_e.py::test_one[x@b\\xfcch]": "DEPLOYMENT_PROFILE=personal: e"})
    # pytest writes a parameter's characters beyond ASCII escaped, with a backslash, as the entry does
    assert personal_skip_reason(_Item("tests/test_e.py::test_one[x@b\\xfcch]")) == "DEPLOYMENT_PROFILE=personal: e"
    assert personal_skip_reason(_Item("tests\\test_e.py::test_one[x@b\\xfcch]")) == "DEPLOYMENT_PROFILE=personal: e"
    assert personal_skip_reason(_Item("tests/test_a.py::test_x[1]")) == "ADMIN_SURFACE=on_demand: a"
    assert personal_skip_reason(_Item("tests/test_b.py::test_one[p-q]")) == "DEPLOYMENT_PROFILE=personal: b"
    assert personal_skip_reason(_Item("tests/test_b.py::test_two")) is None
    assert personal_skip_reason(_Item("tests/test_c.py::test_one")) is None
    assert personal_skip_reason(_Item("tests/test_c.py::test_one", "sftp")) == conftest.NO_SFTP
    assert personal_skip_reason(_Item("tests/test_d.py::test_one[q]")) == "DEPLOYMENT_PROFILE=personal: d"
    assert personal_skip_reason(_Item("tests/test_d.py::test_one[p]")) is None
    assert personal_skip_reason(_Item("tests\\test_a.py::test_x")) == "ADMIN_SURFACE=on_demand: a"


def test_a_listed_test_skips_before_anything_is_set_up_for_its_file(kind, monkeypatch):
    monkeypatch.setattr(conftest, "PERSONAL_SKIPS", {"tests/test_a.py": "ADMIN_SURFACE=on_demand: a"})
    monkeypatch.setattr(conftest, "_RUNNING", {})
    kind(PERSONAL)
    with pytest.raises(pytest.skip.Exception, match="ADMIN_SURFACE=on_demand: a"):
        conftest.pytest_runtest_setup(_Item("tests/test_a.py::test_x"))
    assert conftest._RUNNING == {"file": "tests/test_a.py", "test": "tests/test_a.py::test_x"}
    conftest.pytest_runtest_setup(_Item("tests/test_b.py::test_x"))
    conftest.pytest_runtest_setup(_Item("tests/test_a.py::test_x", "unit"))      # asks no stack for anything
    kind(DEFAULT)
    conftest.pytest_runtest_setup(_Item("tests/test_a.py::test_x"))


def test_every_listed_reason_names_the_setting_and_every_entry_names_a_test_that_exists():
    import os
    tests = os.path.dirname(os.path.abspath(__file__))
    for entry, reason in conftest.PERSONAL_SKIPS.items():
        assert reason.startswith(("DEPLOYMENT_PROFILE=personal: ", "ADMIN_SURFACE=on_demand: ",
                                  "ENVIRONMENT=production: ")), entry
        path, _, name = entry.partition("::")
        assert path.startswith("tests/") and os.path.isfile(os.path.join(tests, path[len("tests/"):])), entry
        # pytest names a parameter beyond printable ASCII by its escape: an entry holding the character never meets it
        assert all(" " <= ch <= "~" for ch in entry), entry
        if name:
            source = open(os.path.join(tests, path[len("tests/"):]), encoding="utf-8").read()
            assert f"def {name.split('::')[-1].split('[', 1)[0]}(" in source, entry


def test_no_test_is_listed_twice_and_none_beside_its_whole_file():
    import ast
    import collections
    tree = ast.parse(open(conftest.__file__, encoding="utf-8").read())
    listed = next(node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
                  and getattr(node.targets[0], "id", None) == "PERSONAL_SKIPS")
    keys = [ast.literal_eval(key) for key in listed.keys]
    assert [k for k, n in collections.Counter(keys).items() if n > 1] == []    # a second entry would hide the first
    files = {k for k in keys if "::" not in k}
    assert [k for k in keys if "::" in k and k.split("::", 1)[0] in files] == []


# --------------------------------------------------------------------------- the administration's pages in a browser

class _Node(_Item):
    def __init__(self, nodeid):
        super().__init__(nodeid)
        self.added = []

    def add_marker(self, mark):
        self.added.append(mark)


def test_a_listed_browser_test_opens_the_administrations_address_there_and_nowhere_else(monkeypatch, kind):
    monkeypatch.setattr(conftest, "ADMINISTRATION_PAGES", {"tests/test_ui_a.py": "Activity",
                                                           "tests/test_ui_a.py::test_person": None,
                                                           "tests/test_ui_b.py::test_one": "Settings"})
    monkeypatch.setattr(conftest, "ADMIN_SURFACE_URL", "http://admin.test:8611")
    kind(PERSONAL)
    for nodeid in ("tests/test_ui_a.py::test_x[chromium]", "tests/test_ui_b.py::test_one[chromium]"):
        node = _Node(nodeid)
        conftest.place_the_browser(node)
        assert [(m.name, m.kwargs) for m in node.added] == [
            ("browser_context_args", {"base_url": "http://admin.test:8611"})], nodeid
    for nodeid in ("tests/test_ui_b.py::test_two[chromium]", "tests/test_ui_c.py::test_one[chromium]",
                   "tests/test_ui_a.py::test_person[chromium]"):
        node = _Node(nodeid)
        conftest.place_the_browser(node)
        assert node.added == [], nodeid
    kind(DEFAULT)                                    # a default deployment: every browser opens the web address
    node = _Node("tests/test_ui_a.py::test_x[chromium]")
    conftest.place_the_browser(node)
    assert node.added == []


class _Route:
    """A browser's sign-in on its way, and what it was answered with."""

    def __init__(self, status, body, url="http://admin.test:8611/auth/login"):
        self.request = type("Request", (), {"post_data_json": {"username": "ada", "password": "her password"},
                                            "url": url})()
        self.answer = type("Answer", (), {"status": status, "json": lambda _self: body})()
        self.given = None

    def fetch(self):
        return self.answer

    def fulfill(self, **kw):
        self.given = kw


def test_a_browsers_sign_in_at_the_administration_sets_the_authenticator_up_and_then_gives_its_codes(monkeypatch):
    """The page is given the finished sign-in, at the administration and at the web address alike; an answer that asks
    for nothing the suite holds reaches it as it came."""
    monkeypatch.setattr(conftest, "ADMIN_SURFACE_URL", "http://admin.test:8611")
    monkeypatch.setattr(conftest, "_AUTHENTICATORS", {})
    monkeypatch.setitem(conftest._OPEN_UPLOADS, "administrator", None)      # no suite administrator signed in here
    kept_up, given_back, windows = [], [], iter(range(99))
    monkeypatch.setattr(conftest, "code_entries", lambda: next(windows))
    monkeypatch.setattr(conftest, "_give_back_the_one_new", lambda now, before: given_back.append((before, now)))
    monkeypatch.setattr(ApiClient, "_keep_codes_up", lambda self, codes: kept_up.append(
        (self.base_url, self.session.headers["X-DV-Session"], self.session.headers.get("Authorization"), list(codes))))
    set_up = {"second_factor_required": True, "enrollment_required": True, "pre_auth_token": "t"}
    code = {"second_factor_required": True, "enrollment_required": False, "pre_auth_token": "t"}
    ada, sent = {"id": "1", "username": "ada", "role": "admin"}, []

    signed_in = {"session": "session.claims.its-id", "expires_in": 5}

    def request(self, method, url, **kw):
        path = url.split("/", 3)[3]
        sent.append((url, (kw.get("json") or {}).get("code")))
        assert self.headers["X-DV-Client"] == "page", "else the session comes back as a token, which no page takes"
        answers = {"users/me/second-factor/totp/enroll": {"secret": "JBSWY3DPEHPK3PXP"},
                   "users/me/second-factor/totp/confirm": {"recovery_codes": ["c1", "c2", "c3", "c4", "c5", "c6"]},
                   "users/me/second-factor/recovery/acknowledge": signed_in,
                   "auth/second-factor/verify": signed_in, "users/me": ada}
        answer = _Response(200, answers[path])
        answer.headers = {"Set-Cookie": "the session's cookie"} if answers[path] is signed_in else {}
        return answer
    monkeypatch.setattr(requests.Session, "request", request)
    finished = {"status": 200, "json": {**signed_in, "user": ada}, "headers": {"Set-Cookie": "the session's cookie"}}
    web = f"{conftest.BASE_URL}/auth/login"
    for body, url in ((set_up, web), (code, web), (code, "http://admin.test:8611/auth/login"),
                      ({"access_token": "signed-in"}, web)):
        route = _Route(200, body, url)          # nothing of the suite's yet, and no set-up is made at the web address
        conftest._finish_the_sign_in(route)
        assert route.given == {"response": route.answer} and sent == []
    route = _Route(200, set_up)
    conftest._finish_the_sign_in(route)
    assert route.given == finished
    assert conftest.authenticator_of_the_suites("ada") == ("JBSWY3DPEHPK3PXP", ["c1", "c2", "c3", "c4", "c5", "c6"])
    del sent[:]
    for url in ("http://admin.test:8611", conftest.BASE_URL):
        route = _Route(200, code, f"{url}/auth/login")
        conftest._finish_the_sign_in(route)
        assert route.given == finished
    assert [s for s in sent if s[0].endswith("/verify")] == [
        ("http://admin.test:8611/auth/second-factor/verify", "c1"), (f"{conftest.BASE_URL}/auth/second-factor/verify", "c2")]
    # The place each of the suite's codes takes in the limit on codes is given back: read before the code and after.
    assert given_back == [(0, 1), (2, 3)]
    assert kept_up == [(where, "its-id", None, codes) for where, codes in (
        ("http://admin.test:8611", ["c1", "c2", "c3", "c4", "c5", "c6"]),
        ("http://admin.test:8611", ["c2", "c3", "c4", "c5", "c6"]), (conftest.BASE_URL, ["c3", "c4", "c5", "c6"]))]
    route = _Route(401, {"detail": "no"})
    conftest._finish_the_sign_in(route)
    assert route.given == {"response": route.answer}
    # One a test took over is the test's to give: the page shows the code's step.
    assert conftest.take_over_the_authenticator("ada") == ("JBSWY3DPEHPK3PXP", ["c3", "c4", "c5", "c6"])
    route = _Route(200, code)
    conftest._finish_the_sign_in(route)
    assert route.given == {"response": route.answer}


def test_an_account_the_suite_set_an_authenticator_up_for_signs_in_and_steps_up_with_its_codes(stack, monkeypatch):
    """At the web address as at the administration; another account's sign-in and step-up are sent as they are."""
    stack["second_factor"].add("root")
    stack["step_ups_answered"] = True
    codes = ["c1", "c2", "c3", "c4"]
    conftest._AUTHENTICATORS["root"] = ("JBSWY3DPEHPK3PXP", codes)
    client = _signed_in()
    client.get("/users")
    assert codes == ["c2", "c3", "c4"], "the administration's sign-in takes one"
    for body in ({"action": "vault.delete", "method": "password", "code": "secret"},
                 {"action": "admin.settings.write", "password": "secret"}):
        client.post("/auth/second-factor/step-up", json=dict(body))
    own = {"action": "vault.delete", "method": "recovery", "code": "the test's", "password": "secret"}
    client.post("/auth/second-factor/step-up", json=own)
    steps = [(url.split("/auth/")[0], b) for m, url, b in stack["web"] if url.endswith("/step-up")]
    assert steps == [
        (WEB, {"action": "vault.delete", "method": "recovery", "code": "c2", "password": "secret"}),
        (ADMINISTRATION, {"action": "admin.settings.write", "method": "recovery", "code": "c3", "password": "secret"}),
        (WEB, own)]
    plain = {"action": "vault.delete", "method": "password", "code": "secret"}
    _signed_in("pat", ApiClient).post("/auth/second-factor/step-up", json=plain)
    conftest.take_over_the_authenticator("root")
    client.post("/auth/second-factor/step-up", json=plain)
    assert [b for m, url, b in stack["web"] if url.endswith("/step-up")][-2:] == [plain, plain]


def test_the_suites_codes_are_replaced_from_the_host_when_their_step_up_is_refused_or_none_is_left(stack, monkeypatch):
    """A test that has made its ten step-ups leaves no room for the one that replaces the codes: without this the
    run's administrator ends with none, and every test after fails. A test's own codes are never replaced there.
    Mutation: the replacement from the host left out of either place: caught."""
    stack["second_factor"].add("root")                      # its step-ups are not answered: each is refused
    asked = []
    monkeypatch.setattr(conftest, "new_codes_from_the_host",
                        lambda username: asked.append(username) or [f"h{i}" for i in range(1, 11)])
    codes = ["c1", "c2"]
    conftest._AUTHENTICATORS["root"] = ("JBSWY3DPEHPK3PXP", codes)
    client = _signed_in()
    monkeypatch.setattr(ApiClient, "LOW_ON_CODES", 4)
    client._keep_codes_up(codes)
    assert asked == ["root"] and codes == [f"h{i}" for i in range(1, 11)], "the same list"
    codes.clear()
    client._with_the_suites_code("root", {"pre_auth_token": "held"})
    assert asked == ["root", "root"] and codes == [f"h{i}" for i in range(2, 11)]
    own = ["t1", "t2"]
    client._keep_codes_up(own)
    none_left = []
    client._keep_codes_up(none_left)
    assert asked == ["root", "root"] and own == ["t1", "t2"] and none_left == []


def test_a_browser_finishes_its_sign_in_at_both_addresses_there_and_at_none_elsewhere(monkeypatch, kind):
    """A browser with a profile on the disk keeps its cache, which a route would turn off: there a test asks for it."""
    from playwright.sync_api import Browser, BrowserType
    monkeypatch.setattr(conftest, "ADMIN_SURFACE_URL", "http://admin.test:8611")
    monkeypatch.setattr(conftest, "BASE_URL", "http://web.test")
    routes = []
    context = type("Context", (), {"route": lambda _self, url, answer: routes.append((url, answer))})()
    monkeypatch.setattr(Browser, "new_context", lambda self, **kw: context)
    monkeypatch.setattr(BrowserType, "launch_persistent_context", lambda self, profile, **kw: context)
    for value, expected in ((DEFAULT, []), (PERSONAL, [
            ("http://admin.test:8611/auth/login", conftest._finish_the_sign_in),
            ("http://web.test/auth/login", conftest._finish_the_sign_in)])):
        kind(value)
        with monkeypatch.context() as patched:
            conftest.finish_sign_ins_in_browsers(_Node("tests/test_ui_a.py::test_x[chromium]"), patched)
            assert Browser.new_context(None, locale="en") is context
            assert BrowserType.launch_persistent_context(None, "a profile", locale="en") is context
        assert routes == expected, value
        routes.clear()
        conftest.finish_sign_ins_in(context)
        assert routes == expected, value
        routes.clear()


def test_the_second_administrator_of_a_mail_step_up_signs_in_at_the_address_that_asked(monkeypatch):
    """The administration asks a set-up of them at that sign-in, which a plain client's sign-in does not make."""
    asked = []
    monkeypatch.setattr(conftest._AdministrationClient, "sign_in",
                        lambda self, *who, **kw: asked.append((self.base_url, who)) or True)
    owner = conftest.ApiClient("http://web.test")
    owner.admin_url = "http://admin.test:8611"
    second = conftest._AdministrationClient(owner)._signed_in_beside("bob", "his password")
    assert isinstance(second, conftest._AdministrationClient)
    assert asked == [("http://admin.test:8611", ("bob", "his password"))]


def test_the_administrators_open_upload_links_are_revoked_and_no_other():
    asked = []
    links = [{"id": s, "status": s} for s in ("active", "paused", "exhausted", "revoked", "expired")]

    class _Client:
        def get(self, path):
            return _Response(200, {"receivers": links})

        def post(self, path):
            asked.append(path)
            return _Response(200, {})
    conftest.end_upload_links(_Client())
    assert asked == [f"/receivers/{s}/revoke" for s in ("active", "paused", "exhausted")]


def test_every_administration_page_entry_names_a_browser_test_that_exists_once():
    import ast
    import collections
    import os
    tests = os.path.dirname(os.path.abspath(__file__))
    for entry, page in conftest.ADMINISTRATION_PAGES.items():
        path, _, name = entry.partition("::")
        assert path.startswith("tests/test_ui_") and os.path.isfile(os.path.join(tests, path[len("tests/"):])), entry
        assert all(" " <= ch <= "~" for ch in entry), entry
        assert page or (name and path in conftest.ADMINISTRATION_PAGES), entry   # None: a person's part of a file
        if name:
            source = open(os.path.join(tests, path[len("tests/"):]), encoding="utf-8").read()
            assert f"def {name.split('::')[-1].split('[', 1)[0]}(" in source, entry
    for path in conftest.OWN_BROWSER_CONTEXT:   # listed whole, or by a test of it
        assert any(k.split("::", 1)[0] == path and page for k, page in conftest.ADMINISTRATION_PAGES.items()), path
        assert os.path.isfile(os.path.join(tests, path[len("tests/"):])), path
    tree = ast.parse(open(conftest.__file__, encoding="utf-8").read())
    listed = next(node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
                  and getattr(node.targets[0], "id", None) == "ADMINISTRATION_PAGES")
    keys = [ast.literal_eval(key) for key in listed.keys]
    assert [k for k, n in collections.Counter(keys).items() if n > 1] == []


def test_a_test_that_makes_its_own_browser_context_is_given_the_administrations_address_for_its_run(
        monkeypatch, kind):
    import types
    monkeypatch.setattr(conftest, "ADMINISTRATION_PAGES", {"tests/test_ui_own.py": "Compliance",
                                                           "tests/test_ui_other.py": "Activity"})
    monkeypatch.setattr(conftest, "OWN_BROWSER_CONTEXT", {"tests/test_ui_own.py"})
    monkeypatch.setattr(conftest, "ADMIN_SURFACE_URL", "http://admin.test:8611")
    kind(PERSONAL)
    for nodeid, swapped in (("tests/test_ui_own.py::test_x", True), ("tests/test_ui_other.py::test_x", False)):
        node, given_back = _Node(nodeid), []
        node.module = types.SimpleNamespace(BASE_URL=conftest.BASE_URL)
        conftest.place_the_browser(node, given_back.append)
        assert node.module.BASE_URL == ("http://admin.test:8611" if swapped else conftest.BASE_URL), nodeid
        assert len(given_back) == (1 if swapped else 0), nodeid
        for undo in given_back:
            undo()
        assert node.module.BASE_URL == conftest.BASE_URL, nodeid
    kind(DEFAULT)
    node = _Node("tests/test_ui_own.py::test_x")
    node.module = types.SimpleNamespace(BASE_URL=conftest.BASE_URL)
    conftest.place_the_browser(node, None)
    assert node.module.BASE_URL == conftest.BASE_URL and node.added == []


def test_the_notices_of_making_people_contacts_are_dismissed_and_no_other():
    notices = [{"id": "1", "type": "contact_accepted", "title": "maker accepted your contact request"},
               {"id": "2", "type": "contact_request", "title": "other wants to add you as a contact"},
               {"id": "3", "type": "contact_request", "title": "stranger wants to add you as a contact"},
               {"id": "4", "type": "share", "title": "maker shared a vault with you"}]
    dismissed = []

    class _Client:
        def get(self, path, params=None):
            assert path == "/notifications"
            return _Response(200, {"notifications": notices, "unread_count": len(notices)})

        def delete(self, path):
            dismissed.append(path)
            return _Response(200, {"ok": True})

    conftest.forget_contact_notices(_Client(), {"maker", "other"})
    assert dismissed == ["/notifications/1", "/notifications/2"]

    class _Ended(_Client):
        def get(self, path, params=None):
            return _Response(401, {"detail": "Not authenticated"})

    dismissed.clear()
    conftest.forget_contact_notices(_Ended(), {"maker"})
    assert dismissed == []


def test_the_listed_settings_are_saved_back_as_they_were_after_a_listed_test(monkeypatch):
    monkeypatch.setattr(conftest, "SETTINGS_PUT_BACK", {"tests/test_x.py": {"force_zero_knowledge": False}})
    stored = {"force_zero_knowledge": False, "zero_knowledge_enabled": True}
    saved = []

    class _Administrator:
        def get(self, path):
            assert path == "/settings"
            return _Response(200, dict(stored))

        def put(self, path, json):
            saved.append(json)
            stored.update(json)
            return _Response(200, dict(stored))

    for changed in (True, False):
        teardowns = []
        conftest.put_back_settings(_Item("tests/test_x.py::test_one"), _Administrator(), teardowns.append)
        if changed:
            stored["force_zero_knowledge"] = True           # the test's own restore was refused
        for teardown in teardowns:
            teardown()
        assert stored["force_zero_knowledge"] is False
        assert saved == ([{"force_zero_knowledge": False}] if changed else []), saved
        saved.clear()
    teardowns = []
    conftest.put_back_settings(_Item("tests/test_y.py::test_one"), _Administrator(), teardowns.append)
    assert teardowns == []


def test_an_administrators_choice_of_a_password_is_made_at_the_administration_only_where_people_choose_their_own(
        monkeypatch):
    calls = []

    class _Side:
        def patch(self, path, json):
            calls.append((path, json))
            return type("Answer", (), {"status_code": 200, "text": ""})()

    class _Maker:
        def administration(self):
            return _Side()

    class _Person:
        _credentials = ("bob", "Chosen-Passw0rd!1")

        def login(self, *credentials):
            calls.append(("login", *credentials))

    account = {"id": "u1", "_password": "Chosen-Passw0rd!1"}
    monkeypatch.setattr(conftest, "_DEPLOYMENT_KIND", {"kind": DEFAULT})
    assert conftest.chosen_by_its_maker(_Maker(), account, _Person()) is account
    assert calls == [], "where POST /users chose it, nothing more is asked"
    monkeypatch.setattr(conftest, "_DEPLOYMENT_KIND", {"kind": PERSONAL})
    assert conftest.chosen_by_its_maker(_Maker(), account, _Person()) is account
    assert calls == [("/users/u1", {"password": "Chosen-Passw0rd!1"}), ("login", "bob", "Chosen-Passw0rd!1")]


class _Saver:
    """A client whose saves are answered, in turn, by ``answers`` (status, retry_after)."""

    def __init__(self, answers):
        self.answers, self.saved = list(answers), []

    def put(self, path, json):
        self.saved.append((path, json))
        status, retry_after = self.answers.pop(0)
        answer = requests.Response()
        answer.status_code = status
        answer._content = (b'{"retry_after": %d}' % retry_after) if retry_after else b"{}"
        return answer


def test_a_put_back_refused_by_the_limit_the_test_set_waits_it_out_and_tries_again(monkeypatch):
    slept = []
    own_names(monkeypatch, conftest, "time", sleep=slept.append)
    saver = _Saver([(429, 50), (429, 500), (200, 0)])
    try:
        answer = conftest.put_back_or_stop(saver, {"rate_limit_api_default": 0}, "The policy")
    except pytest.exit.Exception as stopped:           # caught here: uncaught, it would end this session
        pytest.fail(f"the put-back stopped the session: {stopped}")
    assert answer.status_code == 200
    assert saver.saved == [("/settings", {"rate_limit_api_default": 0})] * 3
    assert slept == [51, conftest.PUT_BACK_WAIT + 1]      # as the answer says, never past the longest window


def test_a_put_back_that_cannot_be_made_stops_the_session_naming_what_was_left(monkeypatch):
    own_names(monkeypatch, conftest, "time", sleep=lambda seconds: None)
    for answers, tried in (([(429, 5)] * conftest.PUT_BACK_TRIES, conftest.PUT_BACK_TRIES), ([(500, 0)], 1)):
        saver = _Saver(answers)
        with pytest.raises(pytest.exit.Exception) as stopped:
            conftest.put_back_or_stop(saver, {"rate_limit_api_default": 0}, "The API rate-limit policy")
        assert "The API rate-limit policy could not be put back" in str(stopped.value), stopped.value
        assert "rate_limit_api_default" in str(stopped.value) and len(saver.saved) == tried


def test_a_host_command_that_did_not_run_is_never_read_as_the_hosts_refusal(stack, monkeypatch):
    def broken(*args, **kwargs):
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="Error response from daemon: No such container")
    monkeypatch.setattr(conftest.subprocess, "run", broken)
    code, answer = _REAL_HOST_COMMAND("delete-person", "--username", "kim")
    assert code == 1 and answer.get(conftest.HOST_COMMAND_DID_NOT_RUN) is True
    conftest._INVITED["u-8"] = "kim"
    stack["refused"].add("kim")
    monkeypatch.setattr(conftest, "host_command", lambda *a: (code, answer))
    with pytest.raises(AssertionError, match="the host command did not run"):
        _signed_in().delete_user("u-8")
    # The host's own refusal, a JSON answer of the command, still reads as one.
    monkeypatch.setattr(conftest, "host_command", lambda *a: (2, {"ok": False, "error": "held"}))
    assert _signed_in().delete_user("u-8").status_code == 409


def test_a_lookup_404_that_is_not_the_persons_absence_fails_the_deletion_naming_the_route(stack, monkeypatch):
    client = _signed_in()
    client.get("/users")
    side = client.administration()
    real_get = side.get

    def no_route(url, **kwargs):
        if "/users/u-6" in url:
            return _Response(404, {"detail": "Not Found"})
        return real_get(url, **kwargs)
    monkeypatch.setattr(side, "get", no_route)
    conftest._INVITED["u-6"] = "kim"
    stack["host"].clear()
    with pytest.raises(AssertionError, match=r"/users/u-6 answered 404 without finding nobody"):
        client.delete_user("u-6")
    assert stack["host"] == [] and conftest._INVITED.get("u-6") == "kim"


def test_a_setting_never_saved_is_put_back_as_the_app_reads_it_and_a_put_back_refused_stops_the_session(
        monkeypatch):
    monkeypatch.setattr(conftest, "SETTINGS_PUT_BACK",
                        {"tests/test_x.py": {"force_zero_knowledge": False, "standard_vault_allowed_groups": []}})
    stored = {"force_zero_knowledge": None}                 # a new deployment: neither was ever saved
    saved = []

    class _Administrator:
        refuse = False

        def get(self, path):
            return _Response(200, dict(stored))

        def put(self, path, json):
            saved.append(json)
            if self.refuse or not isinstance(json.get("standard_vault_allowed_groups"), list):
                return _Response(400, {"detail": "standard_vault_allowed_groups must be a list of group ids"})
            stored.update(json)
            return _Response(200, dict(stored))

    administrator = _Administrator()
    teardowns = []
    conftest.put_back_settings(_Item("tests/test_x.py::test_one"), administrator, teardowns.append)
    stored.update({"force_zero_knowledge": True, "standard_vault_allowed_groups": ["g-1"]})
    try:
        for teardown in teardowns:
            teardown()
    except pytest.exit.Exception as stopped:
        pytest.fail(f"a setting never saved was not put back: {stopped}")
    assert saved == [{"force_zero_knowledge": False, "standard_vault_allowed_groups": []}], saved
    assert stored["force_zero_knowledge"] is False and stored["standard_vault_allowed_groups"] == []

    stored["force_zero_knowledge"] = True
    administrator.refuse = True
    with pytest.raises(pytest.exit.Exception) as stopped:
        for teardown in teardowns:
            teardown()
    assert "force_zero_knowledge, standard_vault_allowed_groups could not be put back" in str(stopped.value)


def test_a_share_to_anyone_with_its_link_names_its_people_where_shares_go_one_by_one(kind):
    by_link = {"vault_id": "v", "tag_id": "t", "target_type": "vault", "claim_audience": "anyone_internal"}
    named = {**by_link, "claim_audience": "users", "audience_user_ids": ["u1"]}
    kind(DEFAULT)
    assert conftest.to_its_people(by_link, "u1") == by_link
    kind(PERSONAL)
    assert conftest.to_its_people(by_link, "u1") == {**by_link, "claim_audience": "users", "audience_user_ids": ["u1"]}
    assert conftest.to_its_people(named, "u2") == named                     # a body that names people: as it is
    with pytest.raises(AssertionError, match="names at least one"):
        conftest.to_its_people(by_link)


def test_a_share_by_link_is_asserted_refused_only_where_shares_go_one_by_one(kind):
    class _Maker:
        def __init__(self, status, text):
            self.status, self.text, self.sent = status, text, []

        def post(self, path, json):
            self.sent.append((path, json))
            answer = requests.Response()
            answer.status_code, answer._content = self.status, self.text.encode()
            return answer

    body = {"vault_id": "v", "tag_id": "t", "target_type": "vault", "claim_audience": "users"}
    kind(DEFAULT)
    maker = _Maker(200, "{}")
    conftest.refused_by_link_where_shared_one_by_one(maker, body)
    assert maker.sent == []
    kind(PERSONAL)
    refusal = '{"detail": "%s: choose the people"}' % conftest.SHARED_ONE_BY_ONE
    maker = _Maker(403, refusal)
    conftest.refused_by_link_where_shared_one_by_one(maker, body)
    assert maker.sent == [("/shares", {**body, "claim_audience": "anyone_internal"})]
    for status, text in ((200, "{}"), (403, '{"detail": "Forbidden"}')):
        with pytest.raises(AssertionError):
            conftest.refused_by_link_where_shared_one_by_one(_Maker(status, text), body)


def test_a_tag_that_allows_a_share_by_link_allows_its_people_too_where_shares_go_one_by_one(kind):
    kind(DEFAULT)
    assert conftest.audiences_of_a_tag("anyone_internal") == ["anyone_internal"]
    kind(PERSONAL)
    assert conftest.audiences_of_a_tag("anyone_internal") == ["anyone_internal", "users"]
    assert conftest.audiences_of_a_tag("users", "anyone_internal") == ["users", "anyone_internal"]
    assert conftest.audiences_of_a_tag("departments") == ["departments"]
