"""A provider's test sign-in started at the administration on demand (app/api/sso_router.py): the provider sends the
browser to the vault's web address, which serves no Settings there, so the callback sends it on to the administration's
own address (ADMIN_SURFACE_URL) with the test's one-time code. Offline, through the ASGI app.

Where it goes is the server's record of the start and the operator's setting, never anything of a request. The record
is the sign-in state every test has: one use, ten minutes, the administrator and the session that started it.
"""
import json
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest

from test_sso_providers_routes import Admin
from test_sso_sign_in import _call, _h, _provider, _user

pytestmark = pytest.mark.unit

AT = "https://admin.example.test"
START = "/admin/sso/providers/{}/test/start"
TAB = {"verifier_hash": _h("test-tab")}


@pytest.fixture
def place(monkeypatch):
    """Which surface serves (the callback is always the web's), and what ADMIN_SURFACE_URL says."""
    from app.core import surfaces
    from app.core.config import settings
    now = {"surface": surfaces.ADMIN}
    monkeypatch.setattr(surfaces, "current_surface", lambda: now["surface"])
    monkeypatch.setattr(settings, "admin_surface_url", AT + "/")

    class Place:
        ADMIN, WEB, COMBINED = surfaces.ADMIN, surfaces.USER, surfaces.COMBINED

        @staticmethod
        def serves(surface):
            now["surface"] = surface

        @staticmethod
        def address(url):
            monkeypatch.setattr(settings, "admin_surface_url", url)
    return Place


def _harness(monkeypatch, *users):
    row = _provider(state="draft", created_at=None, updated_at=None)
    return Admin(monkeypatch, [row], users=users), row


def _started(h, row, place, at=None):
    """A test started at ``at`` (the administration): its state. The web address serves from here on."""
    place.serves(at or place.ADMIN)
    status, out = h.call("POST", START.format(row.id), TAB)
    assert status == 200, out
    state, _ = h.state_of(out["authorization_url"])
    place.serves(place.WEB)
    return state


def _callback(h, row, query):
    status, _, headers = _call(h.S, "GET", f"/auth/sso/{row.id}/callback?{query}")
    assert status == 302
    return headers


def test_it_comes_back_to_the_administrations_own_address_and_is_finished_there(monkeypatch, place):
    h, row = _harness(monkeypatch)
    state = _started(h, row, place)
    headers = _callback(h, row, f"state={state}&code=c0de")
    location = headers["location"]
    assert location.startswith(AT + "/#sso-test="), location
    assert headers["referrer-policy"] == "no-referrer"
    assert urlsplit(location).query == "", "the code is in the fragment, which no request carries"
    place.serves(place.ADMIN)
    assert h.finish_test(row, location, verifier="another tab")[0] == 409 and row.last_test is None
    # The code was spent by the wrong tab: a fresh test, claimed by the right one, once.
    location = _callback(h, row, f"state={_started(h, row, place)}&code=c0de")["location"]
    place.serves(place.ADMIN)
    status, body = h.finish_test(row, location)
    assert status == 200 and body["tested"] is True and row.last_test["tester"] == "root", body
    assert h.audit("sso_provider_tested") == [("sso_provider_tested", "success", {
        "provider_id": str(row.id), "purpose": "test", "outcome": "ok"})]
    row.last_test = None
    assert h.finish_test(row, location)[0] == 409 and row.last_test is None, "a code sent again"


def test_a_test_that_did_not_pass_comes_back_there_too(monkeypatch, place):
    h, row = _harness(monkeypatch)
    location = _callback(h, row, f"state={_started(h, row, place)}&error=access_denied")["location"]
    assert location.startswith(AT + "/#sso-test="), location
    place.serves(place.ADMIN)
    status, body = h.finish_test(row, location)
    assert status == 200 and body["tested"] is False and row.last_test["outcome"] != "ok"


def test_a_reason_alone_comes_back_there_too(monkeypatch, place):
    """What cannot wait under a code: an answer at another provider's address, and one that could not be kept."""
    from app.core import sso_state
    h, row = _harness(monkeypatch)
    state = _started(h, row, place)
    status, _, headers = _call(h.S, "GET", f"/auth/sso/{uuid.uuid4()}/callback?state={state}&code=c0de")
    assert (status, headers["location"]) == (302, AT + "/#sso-error=provider_mix_up")
    state = _started(h, row, place)

    def lost(record, **more):
        raise sso_state.Unavailable("the cache is away")
    monkeypatch.setattr(sso_state, "store_handover", lost)
    assert _callback(h, row, f"state={state}&error=access_denied")["location"] == AT + "/#sso-error=provider_error"


def test_with_no_address_set_nothing_starts_and_the_page_is_told_what_to_set(monkeypatch, place):
    h, row = _harness(monkeypatch)
    place.address("")
    status, out = h.call("POST", START.format(row.id), TAB)
    assert status == 409 and out["detail"]["reason"] == "no_administration_address", out
    assert "ADMIN_SURFACE_URL" in out["detail"]["message"]
    assert not [key for key in h.redis.rows if key.startswith("sso:state:")]
    said = h.call("GET", "/admin/sso/providers")[1]["address"]
    assert said["test_returns_to"] is None and said["test_why_not"] == out["detail"]["message"]
    place.address(AT + "/")
    said = h.call("GET", "/admin/sso/providers")[1]["address"]
    assert (said["test_returns_to"], said["test_why_not"], said["usable"]) == (AT, None, True)
    # Taken away while the person was at the provider: the callback has nowhere but its own address.
    state = _started(h, row, place)
    place.address("")
    assert _callback(h, row, f"state={state}&code=c0de")["location"].startswith("/#sso-test=")


def test_a_test_started_where_one_address_serves_everything_never_goes_to_the_administration(monkeypatch, place):
    h, row = _harness(monkeypatch)
    state = _started(h, row, place, at=place.COMBINED)
    assert json.loads(h.redis.rows["sso:state:" + state])["extras"] == {}
    assert _callback(h, row, f"state={state}&code=c0de")["location"].startswith("/#sso-test=")
    place.serves(place.COMBINED)
    assert "test_returns_to" not in h.call("GET", "/admin/sso/providers")[1]["address"]


@pytest.mark.parametrize("purpose", ["sign_in", "link", "step_up", "app"])
def test_only_a_test_is_sent_there(place, purpose):
    from types import SimpleNamespace

    from app.services import sso_sign_in as sso
    login = SimpleNamespace(purpose="test", extras={sso.FROM_THE_ADMINISTRATION: True})
    assert sso.comes_back_to(login) == AT
    login.purpose = purpose
    assert sso.comes_back_to(login) == "" and sso.comes_back_to(None) == ""


def test_a_state_changed_or_used_again_goes_nowhere_but_the_callbacks_own_address(monkeypatch, place):
    h, row = _harness(monkeypatch)
    state = _started(h, row, place)
    changed = ("A" if state[0] != "A" else "B") + state[1:]
    for query in (f"state={changed}&code=c0de", f"state={changed}&code=c0de&from_the_administration=true"
                  "&return_to=https://elsewhere.example"):
        assert _callback(h, row, query)["location"] == "/#sso-error=state_unknown"
    assert _callback(h, row, f"state={state}&code=c0de")["location"].startswith(AT + "/#sso-test=")
    assert _callback(h, row, f"state={state}&code=c0de")["location"] == "/#sso-error=state_unknown", "one use"


def test_nothing_of_the_callbacks_request_says_where_it_goes(monkeypatch, place):
    h, row = _harness(monkeypatch)
    state = _started(h, row, place, at=place.COMBINED)
    location = _callback(h, row, f"state={state}&code=c0de&from_the_administration=true"
                                 "&return_to=https://elsewhere.example&extras=%7B%7D")["location"]
    assert location.startswith("/#sso-test="), location


def test_another_administrator_cannot_claim_it(monkeypatch, place):
    from app.api.user_management_api import require_interactive_admin
    other = _user("other", role="admin")
    h, row = _harness(monkeypatch, other)
    location = _callback(h, row, f"state={_started(h, row, place)}&code=c0de")["location"]
    place.serves(place.ADMIN)
    monkeypatch.setitem(h.S.app.dependency_overrides, require_interactive_admin, lambda: other)
    assert h.finish_test(row, location)[0] == 409 and row.last_test is None
    # The administrator who started it, in another session of theirs.
    monkeypatch.setitem(h.S.app.dependency_overrides, require_interactive_admin, lambda: h.root)
    location = _callback(h, row, f"state={_started(h, row, place)}&code=c0de")["location"]
    place.serves(place.ADMIN)
    monkeypatch.setattr(h.S, "_current_session_hash", lambda request: "another-session")
    assert h.finish_test(row, location)[0] == 409 and row.last_test is None


def test_its_record_lives_no_longer_than_any_other_sign_ins(monkeypatch, place):
    from app.core import sso_state
    h, row = _harness(monkeypatch)
    state = _started(h, row, place)
    record = json.loads(h.redis.rows["sso:state:" + state])
    assert record["extras"] == {"from_the_administration": True} and record["user_id"] == str(h.root.id)
    assert record["session_hash"] == h.session_hash and sso_state.STATE_TTL_SECONDS <= 600


def test_the_callback_and_the_administrations_page_send_no_referrer(place):
    from app.api.api_server import _referrer_policy
    callback = f"/auth/sso/{uuid.uuid4()}/callback"
    for surface, page in ((place.WEB, "strict-origin-when-cross-origin"), (place.ADMIN, "no-referrer"),
                          (place.COMBINED, "strict-origin-when-cross-origin")):
        place.serves(surface)
        assert _referrer_policy(callback, "state=s&code=c") == "no-referrer"
        assert _referrer_policy("/", "") == page, surface
        assert _referrer_policy("/users/me", "") == "strict-origin-when-cross-origin"


def test_the_redirect_address_given_to_the_provider_stays_the_webs(monkeypatch, place):
    h, row = _harness(monkeypatch)
    status, out = h.call("POST", START.format(row.id), TAB)
    query = parse_qs(urlsplit(out["authorization_url"]).query)
    assert status == 200 and AT not in query["redirect_uri"][0]
