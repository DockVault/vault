"""The suite's fixtures follow the stack under test: a deployment whose web address serves people alone, or any other.

tests/conftest.py reads the kind from the stack itself, never from a flag: the web address says ``surface: user`` at
GET /info AND the run was given the administration's address (VAULT_ADMIN_SURFACE_URL). These pin that choice both
ways, and what the ``admin`` client does on each kind, with no stack: requests and the host command are answered here.
"""
import json

import pytest
import requests

import conftest
from conftest import (ApiClient, DEFAULT, PERSONAL, PersonalAdminClient, read_deployment_kind,
                      route_is_administration)

pytestmark = pytest.mark.unit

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


class _Recorder:
    def __init__(self, name, calls, answer=None):
        self.name, self.calls, self.answer = name, calls, answer

    def __getattr__(self, verb):
        def call(path, **kw):
            self.calls.append((self.name, verb, path))
            return self.answer
        return call


def test_the_administrator_sends_the_administration_its_requests_and_acts_as_a_person_elsewhere(monkeypatch):
    calls = []
    client = PersonalAdminClient(WEB, ADMINISTRATION)
    client._administration = _Recorder("administration", calls)
    monkeypatch.setattr(ApiClient, "get", lambda self, path, **kw: calls.append(("web", "get", path)))
    monkeypatch.setattr(ApiClient, "post", lambda self, path, **kw: calls.append(("web", "post", path)))
    monkeypatch.setattr(ApiClient, "put", lambda self, path, **kw: calls.append(("web", "put", path)))
    client.get("/users")
    client.put("/settings", json={})
    client.post("/vaults", json={})
    client.get("/users/me")
    client.get(f"{WEB}/users")                         # a full address goes where it says
    assert calls == [("administration", "get", "/users"), ("administration", "put", "/settings"),
                     ("web", "post", "/vaults"), ("web", "get", "/users/me"), ("web", "get", f"{WEB}/users")]


def test_the_administrations_side_signs_in_there_with_the_administrators_own_credentials(monkeypatch):
    signed_in = []
    monkeypatch.setattr(ApiClient, "login", lambda self, u, p: signed_in.append((self.base_url, u, p)))
    client = PersonalAdminClient(WEB, ADMINISTRATION)
    client._credentials = ("root", "secret")
    side = client.administration()
    assert signed_in == [(ADMINISTRATION, "root", "secret")]
    assert "X-Forwarded-For" not in side.session.headers
    assert client.administration() is side             # once


# --------------------------------------------------------------------------- people, made and removed on the host

class _Response:
    def __init__(self, status, body):
        self.status_code, self.body, self.text = status, body, json.dumps(body)

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))


@pytest.fixture
def host(monkeypatch):
    """The host command and the web address, answered here: each command and each request written down."""
    seen = {"host": [], "web": []}

    def host_command(*args):
        seen["host"].append(list(args))
        if args[0] == "invite":
            return 0, {"ok": True, "token": "tok-1", "path": "/invite/tok-1"}
        return 0, {"ok": True, "deleted": True}

    def request(self, method, url, **kw):
        seen["web"].append((method.upper(), url, kw.get("json")))
        if url.endswith("/accept"):
            return _Response(200, {"ok": True})
        if url.endswith("/auth/login"):
            return _Response(200, {"access_token": "t", "user": {}})
        if url.endswith("/users/me"):
            return _Response(200, {"id": "u-1", "username": "pat", "email": "pat@example.com", "role": "user"})
        return _Response(404, {"detail": "Not Found"})

    monkeypatch.setattr(conftest, "host_command", host_command)
    monkeypatch.setattr(requests.Session, "request", request)
    return seen


def test_a_person_is_invited_from_the_host_and_accepts_at_the_web_address(host):
    client = PersonalAdminClient(WEB, ADMINISTRATION)
    made = client.create_user(username="pat", password="Pw-123456789!")
    assert host["host"] == [["invite", "--username", "pat", "--email", "pat@example.com", "--ttl-hours", "24"]]
    assert (("POST", f"{WEB}/invites/tok-1/accept", {"password": "Pw-123456789!"}) in host["web"])
    assert not [url for _m, url, _b in host["web"] if url.startswith(ADMINISTRATION) or url.endswith("/users")]
    assert made["id"] == "u-1" and made["_username"] == "pat" and made["_password"] == "Pw-123456789!"
    gone = client.delete_user("u-1")
    assert gone.status_code == 200
    assert host["host"][-1] == ["delete-person", "--username", "pat", "--confirm-username", "pat", "--with-data"]


def test_a_role_other_than_user_is_given_at_the_administration(host):
    calls = []
    client = PersonalAdminClient(WEB, ADMINISTRATION)
    client._administration = _Recorder("administration", calls, _Response(200, {}))
    made = client.create_user(username="pat", role="admin")
    assert calls == [("administration", "patch", "/users/u-1")]
    assert made["role"] == "admin"


def test_a_person_with_no_email_is_skipped_as_the_deployment_makes_none(host):
    with pytest.raises(pytest.skip.Exception, match="DEPLOYMENT_PROFILE=personal"):
        PersonalAdminClient(WEB, ADMINISTRATION).create_user(email=None)
    assert host["host"] == []


def test_a_refused_deletion_answers_as_a_refusal(host, monkeypatch):
    monkeypatch.setattr(conftest, "host_command", lambda *a: (2, {"ok": False, "error": "held"}))
    client = PersonalAdminClient(WEB, ADMINISTRATION)
    client._invited["u-9"] = "kim"
    gone = client.delete_user("u-9")
    assert gone.status_code == 409 and gone.json()["detail"] == "held"
