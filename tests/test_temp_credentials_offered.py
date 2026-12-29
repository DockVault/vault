"""Whether this deployment offers temporary credentials: one decision, the route's refusal and GET /features.

app/core/deployment_profile.py temporary_credentials_offered decides it. The route that makes one
(POST /auth/temp-credentials, and the service under every route) refuses by it, and GET /features reports it as
services.temp_credentials, so the web app offers what the server makes. A personal deployment offers none; a
standard one offers them whether or not it runs SFTP (a temporary credential also signs in to the web app), and
whatever BRAND_ENABLE_SFTP says (which only decides services.sftp_enabled).
"""
import json
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deployment_profile import _rows, _save, deployment  # noqa: E402,F401
from test_contacts import _asgi, _signed_in, town  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import deployment_profile as P  # noqa: E402
from app.routers import info  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("profile, offered", [("standard", True), ("", True), ("personal", False),
                                              (" Personal ", False)])
def test_the_decision_follows_the_profile(profile, offered):
    assert P.temporary_credentials_offered(SimpleNamespace(deployment_profile=profile)) is offered


@pytest.mark.parametrize("run_sftp", [None, "", "false", "true"])
def test_a_standard_deployment_offers_them_with_or_without_sftp(monkeypatch, run_sftp):
    if run_sftp is None:
        monkeypatch.delenv("RUN_SFTP", raising=False)
    else:
        monkeypatch.setenv("RUN_SFTP", run_sftp)
    assert P.temporary_credentials_offered(SimpleNamespace(deployment_profile="standard")) is True


def _features():
    return run_coroutine(info.get_features())


@pytest.mark.parametrize("brand_sftp", [True, False])
def test_features_reports_them_offered_on_a_standard_deployment(deployment, monkeypatch, brand_sftp):
    monkeypatch.delenv("RUN_SFTP", raising=False)
    monkeypatch.setattr(info.branding, "enable_sftp", brand_sftp)
    deployment.profile(P.STANDARD)
    services = _features()["services"]
    assert services["temp_credentials"] is True
    assert services["sftp_enabled"] is brand_sftp, "sftp_enabled is not the answer for temporary credentials"


def test_features_reports_them_not_offered_on_a_personal_deployment(deployment):
    deployment.profile(P.PERSONAL)
    services = _features()["services"]
    assert services["temp_credentials"] is False
    assert services["sftp_enabled"] is False


def _past_the_permission_and_the_step_up(monkeypatch):
    from app.core import endpoint_permissions
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    # The town's sessions are no rows (the session read again: test_a_promotion_takes_what_was_added_pg.py).
    monkeypatch.setattr(api, "_session_still_stands_in_the_turn", lambda *a, **k: None)


def test_the_route_refuses_on_a_personal_deployment(deployment, town, monkeypatch):
    w = town
    _save(w, max_temp_creds_per_user=0)   # no cap: a mint that went ahead would make its row on SQLite
    _past_the_permission_and_the_step_up(monkeypatch)
    deployment.profile(P.PERSONAL)
    with _signed_in(w, w.ada):
        status, _h, out, _t = _asgi("POST", "/auth/temp-credentials", b"{}")
    assert status == 403 and json.loads(out)["detail"] == P.NO_TEMPORARY_CREDENTIALS, (status, out)
    assert _rows(w, "temporary_credentials") == []


def test_the_route_makes_one_on_a_standard_deployment_without_sftp(deployment, town, monkeypatch):
    w = town
    _save(w, max_temp_creds_per_user=0)
    _past_the_permission_and_the_step_up(monkeypatch)
    monkeypatch.delenv("RUN_SFTP", raising=False)
    deployment.profile(P.STANDARD)
    with _signed_in(w, w.ada):
        status, _h, out, _t = _asgi("POST", "/auth/temp-credentials", b"{}")
    assert status == 200, (status, out)
    made = json.loads(out)
    assert made["temp_username"].startswith("temp_") and made["credential"]
    assert [r["temp_username"] for r in _rows(w, "temporary_credentials")] == [made["temp_username"]]


@pytest.mark.parametrize("profile", [P.STANDARD, P.PERSONAL])
def test_the_route_refuses_exactly_where_features_says_not_offered(deployment, town, monkeypatch, profile):
    w = town
    _save(w, max_temp_creds_per_user=0)
    _past_the_permission_and_the_step_up(monkeypatch)
    deployment.profile(profile)
    offered = _features()["services"]["temp_credentials"]
    with _signed_in(w, w.ada):
        status, _h, out, _t = _asgi("POST", "/auth/temp-credentials", b"{}")
    refused = status == 403 and P.NO_TEMPORARY_CREDENTIALS.encode() in out
    assert refused is (not offered), (profile, offered, status, out)
    assert (status == 200) is offered, (profile, status, out)


def test_the_route_asks_the_decision_itself_before_the_service_runs(deployment, town, monkeypatch):
    """A standard deployment whose decision says no: the route refuses by the decision, not by SFTP, and the service
    (which would refuse too) is never reached."""
    w = town
    _save(w, max_temp_creds_per_user=0)
    _past_the_permission_and_the_step_up(monkeypatch)
    monkeypatch.delenv("RUN_SFTP", raising=False)
    deployment.profile(P.STANDARD)
    monkeypatch.setattr(P, "temporary_credentials_offered", lambda settings=None: False)
    reached = []
    monkeypatch.setattr(api.AuthService, "create_temporary_credential",
                        lambda self, *a, **k: reached.append(a) or pytest.fail("the service ran"))
    with _signed_in(w, w.ada):
        status, _h, out, _t = _asgi("POST", "/auth/temp-credentials", b"{}")
    assert status == 403 and json.loads(out)["detail"] == P.NO_TEMPORARY_CREDENTIALS, (status, out)
    assert reached == []
    assert _rows(w, "temporary_credentials") == []


def test_signing_in_with_one_asks_the_decision_not_sftp(deployment, town, monkeypatch):
    """A standard deployment whose decision says no: the web's sign-in refuses a temporary credential without asking
    the service, and the service refuses before it looks one up. Both ask temporary_credentials_offered, not whether
    SFTP is closed."""
    from app.core import surfaces
    from app.services import auth_service as A
    monkeypatch.delenv("RUN_SFTP", raising=False)
    deployment.profile(P.STANDARD)
    monkeypatch.setattr(P, "temporary_credentials_offered", lambda settings=None: False)
    assert not P.sftp_closed()
    asked = []
    real = A.AuthService.authenticate_temporary_credential
    monkeypatch.setattr(A.AuthService, "authenticate_temporary_credential",
                        lambda self, *a, **k: asked.append(True) or real(self, *a, **k))
    surfaces.serve_as(surfaces.USER)
    status, _h, out, _t = _asgi("POST", "/auth/login", b'{"username": "temp_0123456789ab", "password": "x"}')
    assert status == 401 and asked == [], (status, out)

    class NoLookups:
        def query(self, *a, **k):
            raise AssertionError("looked a credential up")
    with pytest.raises(A.InvalidCredentialsError):
        real(A.AuthService(NoLookups()), "temp_0123456789ab", "x", "192.0.2.7")
