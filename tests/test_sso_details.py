"""A full name and a phone number from a single sign-on provider (app/services/sso_sign_in.py, details_in and
renew_details): the two switches and what each takes, the scope that is asked for only while the number is taken, the
claims' names, a claim that is no name or no number, an account that wrote its own, an invitation, a link and a test,
and that a number proves nothing. Through the routes, against the provider of tests/test_sso_sign_in.py; what the
database makes of a renewal is in tests/test_person_details.py."""
import ast
import logging
import types
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from test_sso_resolution import Resolving, _accept, _sign_in
from test_sso_sign_in import _call, _identity, _provider, _user

pytestmark = pytest.mark.unit

APP = Path(__file__).resolve().parents[1] / "app"
NUMBER, STANDARD = "+30 210 555 0142", "+1 (425) 555-1212"
BOTH_ON = {"sso_take_full_name": True, "sso_take_phone": True}
JIT = {"sso_account_creation": "jit", "sso_allowed_domains": ["example.test"]}


@pytest.fixture
def kept(monkeypatch):
    """What the accounts hold: {account id: {field: (value, from)}}, kept by the rule itself (person_details), its
    reading and writing of the table alone stood in."""
    from app.core import person_details as pd
    rows, given_by = {}, {}

    def row(db, user_id, **_kw):
        held = rows.get(str(user_id))
        if held is None:
            return None
        return types.SimpleNamespace(**{name: value for field in pd.FIELDS for name, value in (
            (field, held.get(field, (None, None))[0]), (field + "_from", held.get(field, (None, None))[1]),
            (field + "_provider_id", given_by.get((str(user_id), field))))})

    def change(db, user_id, values, source, provider_id=None, *, wait=True):
        news = pd._news(row(db, user_id), values, source, provider_id)
        rows.setdefault(str(user_id), {}).update({field: (value, source) for field, value in news.items()})
        given_by.update({(str(user_id), field): provider_id for field in news})
        return list(news)
    monkeypatch.setattr(pd, "_row", row)
    monkeypatch.setattr(pd, "_change", change)
    return rows


def _world(monkeypatch, policy=None, **provider):
    alice, p = _user(), _provider(policy=policy, **provider)
    h = Resolving(monkeypatch, [alice], [p], identities=[_identity(alice, p)])
    return h, p, alice


def _asked(url) -> list:
    return parse_qs(urlsplit(url).query)["scope"][0].split()


# --------------------------------------------------------------------------- the switches

@pytest.mark.parametrize("policy, held", [
    (None, {"full_name": ("Alice Example", "provider")}),                  # as a provider is made: the name, no number
    (BOTH_ON, {"full_name": ("Alice Example", "provider"), "phone": (NUMBER, "provider")}),
    ({"sso_take_full_name": False, "sso_take_phone": True}, {"phone": (NUMBER, "provider")}),
    ({"sso_take_full_name": False}, {}),
    ({"sso_take_phone": "yes", "sso_take_full_name": 0}, {"full_name": ("Alice Example", "provider")}),
])
def test_a_sign_in_takes_what_the_providers_switches_say(monkeypatch, kept, policy, held):
    h, p, alice = _world(monkeypatch, policy)
    location, _ = _sign_in(h, p, phone_number=NUMBER, phone_number_verified=True)
    assert location.startswith("/#sso="), location
    assert kept.get(str(alice.id), {}) == held
    rows = [details for action, status, details in h.audits if action == "sso_details_taken"]
    assert rows == ([{"provider_id": str(p.id), "fields": list(held)}] if held else [])
    assert NUMBER not in repr(h.audits) and "Alice Example" not in repr(rows)


def test_a_providers_value_is_renewed_at_each_sign_in_and_one_written_here_never(monkeypatch, kept):
    from app.core import person_details as pd
    h, p, alice = _world(monkeypatch, BOTH_ON)
    _sign_in(h, p, phone_number=NUMBER)
    _sign_in(h, p, name="Alice Married", phone_number="+30 210 555 0199")
    assert kept[str(alice.id)] == {"full_name": ("Alice Married", "provider"),
                                   "phone": ("+30 210 555 0199", "provider")}
    before = len(h.audits)
    _sign_in(h, p, name="Alice Married", phone_number="+30 210 555 0199")
    assert not [a for a in h.audits[before:] if a[0] == "sso_details_taken"], "nothing new, nothing recorded"
    # A provider that stops sending one takes nothing away.
    _sign_in(h, p, name=..., phone_number=None)
    assert kept[str(alice.id)]["full_name"][0] == "Alice Married"
    pd.put(None, alice.id, {"full_name": "Al", "phone": None}, pd.PERSON)
    _sign_in(h, p, name="Alice Again", phone_number=NUMBER)
    assert kept[str(alice.id)] == {"full_name": ("Al", "person"), "phone": (None, "person")}
    pd.put(None, alice.id, {"phone": "112 112"}, pd.ADMINISTRATOR)
    _sign_in(h, p, phone_number=NUMBER)
    assert kept[str(alice.id)]["phone"] == ("112 112", "administrator")


def test_somebody_with_two_providers_keeps_the_name_the_first_one_gave(monkeypatch, kept):
    alice, first = _user(), _provider(policy=BOTH_ON)
    second = _provider(policy=BOTH_ON, name="other", label="Other")
    h = Resolving(monkeypatch, [alice], [first, second],
                  identities=[_identity(alice, first), _identity(alice, second)])
    _sign_in(h, first, name="Alice Example", phone_number=None)
    _sign_in(h, second, name="A. Example", phone_number=NUMBER)
    assert kept[str(alice.id)] == {"full_name": ("Alice Example", "provider"), "phone": (NUMBER, "provider")}
    _sign_in(h, first, name="Alice Married", phone_number="+30 210 555 0199")
    assert kept[str(alice.id)] == {"full_name": ("Alice Married", "provider"), "phone": (NUMBER, "provider")}


# --------------------------------------------------------------------------- the scope and the claims

@pytest.mark.parametrize("on, written, listed, asked", [
    (False, "openid profile email", ..., "openid profile email"),
    (True, "openid profile email", ..., "openid profile email phone"),
    (True, "openid profile email", ["openid", "phone"], "openid profile email phone"),
    # Google's and Microsoft Entra's lists: a scope they do not know fails the whole sign-in there.
    (True, "openid profile email", ["openid", "email", "profile"], "openid profile email"),
    (True, "openid phone email", ["openid", "email", "profile"], "openid email phone"),
    (False, "openid phone email", ["openid", "phone"], "openid email"),
])
def test_the_scope_phone_is_asked_for_only_while_the_number_is_taken(monkeypatch, kept, on, written, listed, asked):
    h, p, _alice = _world(monkeypatch, {"sso_take_phone": on}, scopes=written)
    if listed is not ...:
        h.discovery_overrides["scopes_supported"] = listed
    status, out = h.start(p)
    assert status == 200 and _asked(out["authorization_url"]) == asked.split()


def test_the_claims_are_read_by_the_names_an_administrator_wrote(monkeypatch, kept):
    from app.services import sso_providers
    named = {"name": "display", "phone": "telephoneNumber"}
    assert sso_providers.clean({"claims": named}) == {"claims": named}
    h, p, alice = _world(monkeypatch, BOTH_ON, claims=named)
    _sign_in(h, p, display="A. Example", telephoneNumber=NUMBER, phone_number="999 999")
    assert kept[str(alice.id)] == {"full_name": ("A. Example", "provider"), "phone": (NUMBER, "provider")}


@pytest.mark.parametrize("claim, value", [
    ("phone_number", "call me maybe"), ("phone_number", "+30 210 555 0142 0142 0142 0142"), ("phone_number", "12"),
    ("phone_number", 302105550142), ("phone_number", ["+30 210 555 0142"]), ("phone_number", {"value": NUMBER}),
    ("phone_number", "+30\u202e2105550142"), ("phone_number", "\uff0b30 210 555 0142"),
    ("name", "x" * 101), ("name", "Alice\u202eelpmaxE"), ("name", "Alice\nExample"), ("name", 7), ("name", "...")])
def test_a_claim_that_is_no_name_or_no_number_is_left_out_and_noted_without_its_value(
        monkeypatch, kept, caplog, claim, value):
    h, p, alice = _world(monkeypatch, BOTH_ON)
    with caplog.at_level(logging.DEBUG):
        location, _ = _sign_in(h, p, **{"phone_number": NUMBER, claim: value})
    assert location.startswith("/#sso="), "the sign-in goes on"
    other = "phone" if claim == "name" else "full_name"
    assert set(kept[str(alice.id)]) == {other}
    field = "full name" if claim == "name" else "phone"
    noted = [r.getMessage() for r in caplog.records if "left out" in r.getMessage()]
    assert noted == [f"sso provider {p.id}: its claim for the {field} cannot be used and was left out"]
    assert str(value) not in caplog.text or len(str(value)) < 3


def test_a_number_written_as_the_standard_writes_it_is_taken(monkeypatch, kept):
    h, p, alice = _world(monkeypatch, BOTH_ON)
    _sign_in(h, p, phone_number=STANDARD)
    assert kept[str(alice.id)]["phone"] == ("+1 425 555 1212", "provider")


def test_a_switch_turned_off_while_the_provider_was_answering_takes_nothing(monkeypatch, kept):
    from app.services import sso_sign_in as sso
    alice, p = _user(), _provider(policy=BOTH_ON)
    answer = types.SimpleNamespace(details={"full_name": "Alice Example", "phone": NUMBER, "role": "admin"})
    p.policy = {"sso_take_phone": False}
    assert sso.renew_details(None, p, alice, answer) == ["full_name"]
    assert kept[str(alice.id)] == {"full_name": ("Alice Example", "provider")}


# --------------------------------------------------------------------------- the other ways to a provider's answer

def test_an_account_made_at_its_first_sign_in_has_them(monkeypatch, kept):
    p = _provider(policy={**JIT, **BOTH_ON})
    h = Resolving(monkeypatch, [_user("root", role="admin")], [p])
    location, _ = _sign_in(h, p, sub="new-1", preferred_username="nora", email="nora@example.test", name="Nora N",
                           phone_number=NUMBER)
    assert location.startswith("/#sso="), location
    (nora,) = h.users_named("nora")
    assert kept[str(nora.id)] == {"full_name": ("Nora N", "provider"), "phone": (NUMBER, "provider")}


def test_an_invitation_keeps_what_the_administrator_wrote_and_takes_the_rest_from_the_provider(monkeypatch, kept):
    root, p = _user("root", role="admin"), _provider(policy=BOTH_ON)
    h = Resolving(monkeypatch, [root], [p])
    token, _inv = h.invite(created_by=root.id, full_name="As Invited", phone=None)
    location, _ = _sign_in(h, p, token, phone_number=NUMBER)
    assert kept == {}, "the callback writes nothing for an invitation"
    status, body = h.finish(location)
    assert status == 200, body
    (user,) = h.users_named("newbie")
    assert kept[str(user.id)] == {"full_name": ("As Invited", "administrator"), "phone": (NUMBER, "provider")}
    assert [d["fields"] for a, _s, d in h.audits if a == "sso_details_taken"] == [["phone"]]


def test_an_invitation_that_said_nothing_takes_both(monkeypatch, kept):
    root, p = _user("root", role="admin"), _provider(policy=BOTH_ON)
    h = Resolving(monkeypatch, [root], [p])
    token, _inv = h.invite(created_by=root.id)
    _accept(h, p, token, phone_number=NUMBER)
    (user,) = h.users_named("newbie")
    assert kept[str(user.id)] == {"full_name": ("Alice Example", "provider"), "phone": (NUMBER, "provider")}


def test_what_waits_for_the_tab_holds_no_number_where_none_is_taken_nor_for_a_link(monkeypatch, kept):
    root, p = _user("root", role="admin"), _provider(policy=None)
    h = Resolving(monkeypatch, [root], [p])
    token, _inv = h.invite(created_by=root.id)
    _sign_in(h, p, token, phone_number=NUMBER)
    assert h.codes() and NUMBER not in repr(h.redis.rows)
    alice, p = _user(), _provider(policy=BOTH_ON)
    h = Resolving(monkeypatch, [alice], [p])
    status, out = h.start_link(p)
    assert status == 200, out
    state, _record = h.state_of(out["authorization_url"])
    h.claims_override = {"phone_number": NUMBER}
    _status, location, _ = h.callback(p, state)
    assert location.startswith("/#sso-linked="), location
    assert NUMBER not in repr(h.redis.rows)
    status, body = h.finish_link(location)
    assert status == 200 and kept == {}, "a link is no sign-in: the next one brings them"


@pytest.mark.parametrize("claims, said", [
    ({"phone_number": NUMBER}, {"full_name": "taken", "phone": "taken"}),
    ({"name": ...}, {"full_name": "missing", "phone": "missing"}),
    ({"phone_number": "none"}, {"full_name": "taken", "phone": "refused"})])
def test_a_test_sign_in_says_how_each_came_and_never_what_it_was(monkeypatch, kept, claims, said):
    root, p = _user("root", role="admin"), _provider(policy=BOTH_ON)
    h = Resolving(monkeypatch, [root], [p])
    status, out, _ = _call(h.S, "POST", f"/admin/sso/providers/{p.id}/test/start",
                           {"verifier_hash": __import__("hashlib").sha256(b"test-tab").hexdigest()})
    assert status == 200 and "phone" in _asked(out["authorization_url"])
    state, _record = h.state_of(out["authorization_url"])
    h.claims_override = claims
    _status, location, _ = h.callback(p, state)
    status, body = h.finish_test(p, location)
    assert status == 200, body
    assert p.last_test["details"] == said and kept == {}
    assert NUMBER not in repr(p.last_test) and "Alice Example" not in repr(p.last_test)


# --------------------------------------------------------------------------- never a proof

def test_whether_a_provider_calls_a_number_verified_is_read_nowhere():
    for path in sorted(APP.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Constant) and node.value == "phone_number_verified":
                raise AssertionError(path)


def test_a_number_links_and_finds_no_account(monkeypatch, kept):
    """Another person's number in a verified token opens nothing of theirs."""
    from app.core import person_details as pd
    by_address = {"sso_link_by_email": True, "sso_allowed_domains": ["example.test"]}
    alice, p = _user(), _provider(policy={**BOTH_ON, **by_address})
    h = Resolving(monkeypatch, [alice], [p])
    pd.put(None, alice.id, {"phone": NUMBER}, pd.PERSON)
    location, _ = _sign_in(h, p, sub="mallory", email="mallory@example.test", phone_number=NUMBER,
                           phone_number_verified=True)
    assert "no_account" in location and h.identities() == []


def test_the_switches_are_the_providers_and_each_is_a_yes_or_a_no():
    from app.core import sso_policy
    from app.services import sso_providers
    assert sso_policy.DEFAULTS["sso_take_full_name"] is True and sso_policy.DEFAULTS["sso_take_phone"] is False
    assert sso_policy.validate(BOTH_ON) == BOTH_ON
    for key in BOTH_ON:
        with pytest.raises(sso_policy.PolicyInvalid):
            sso_policy.validate({key: "yes"})
    assert sso_providers.LABELS["policy.sso_take_full_name"] == "Take full name"
    assert sso_providers.LABELS["policy.sso_take_phone"] == "Take phone number"
    # A switch is no part of the connection: turning one on or off leaves the provider's last test standing.
    row = _provider(policy=None)
    before = sso_providers.fingerprint(row)
    row.policy = BOTH_ON
    assert sso_providers.fingerprint(row) == before
