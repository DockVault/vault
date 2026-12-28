"""How people find each other and the contacts they make, offline on a real database (app/core/contacts.py).

  * the policy: four settings of the general store (directory_discovery, share_with_contacts_only,
    default_findable_by, default_reachable_by), locked as the rate limits are (the .env value holds); a deployment
    that sets nothing behaves as before; an .env value that is not one stops the start;
  * each person's privacy (GET and PUT /account/privacy): every value of findable_by and reachable_by, the policy as
    their ceiling, never in display preferences, a temporary credential refused;
  * the lookup: GET /users/search under prefix (as before, but each person's findable_by holds), exact_username
    (byte-exact, never an email address, one row, the person's contacts as suggestions) and off (nothing), and GET
    /contacts/lookup, which asks no vault of the caller;
  * "no such user" and "hidden" answer alike: the same status, body and headers through the whole app, the same
    statements and writes, no sooner than the least time and in the same time (the medians of rounds that take the
    cases in turn), for nobody by that name, a person hidden by nobody or by contacts, a suspended one and an external
    one; and a request not delivered records nothing of its target;
  * the rate limits, charged first and failing closed, and the cap on a sender's waiting requests;
  * a request's life: sent, accepted, declined (still waiting to its sender, never asked again), withdrawn, asked
    the other way, removed; suspended and deleted contacts; the erase's coverage;
  * the administration's pickers use the administrators' own directory, not the people's search;
  * the username a person chooses when they accept an invitation whose username the host drew, with a password and
    through a provider.

tests/test_contacts_pg.py runs two requests at once between the same two people on PostgreSQL.
"""
import contextlib
import inspect
import json
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa

from _async_run import run_coroutine
import _given_session
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import (PASSWORD, _accepting, _host, _insert, _person, _rows, _vault,  # noqa: E402,F401
                                world)

from app.api import api_server as api  # noqa: E402
from app.api import user_management_api as um  # noqa: E402
from app.core import contacts as C  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import person_erase, settings_registry, surfaces  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
LEAST = C.MIN_ANSWER_SECONDS          # the least answer time as shipped (the fixture shortens it)
# The hidden cases' answers are compared over this many rounds, each taking every case in turn, the first case of
# one round being the second of the round before (so no case always goes first), and each case's time is the least
# of its rounds: a busy machine only adds time to an answer, so the least is the nearest to the case's own.
ROUNDS = 5
# The most the cases' times may differ: half the least answer time. Every case takes at least that time, so one
# answered later than the others by half of it again can be told apart by its time. When only the times differ by
# more, the cases are measured once more, and they fail if they differ by more again.
SPREAD = LEAST / 2


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


def _req(ip="192.0.2.10"):
    return SimpleNamespace(headers={}, client=SimpleNamespace(host=ip), url=SimpleNamespace(path="/"),
                           method="GET", state=SimpleNamespace())


@pytest.fixture
def town(world, monkeypatch):
    """ada, bob, cy, dee (people), Ada (another person: a username in another case), eve (external), sid
    (suspended); the rate limiter recording what is charged; notices written, their nudge and the emails recorded."""
    w = world
    w.ada = _person(w, "ada", email="ada@example.com")
    w.bob = _person(w, "bob", email="bob@example.com")
    w.cy = _person(w, "cy", email="cy@example.com")
    w.dee = _person(w, "dee", email="dee@example.com")
    w.Ada = _person(w, "Ada", email="other.ada@example.com")
    w.eve = _person(w, "eve", role=m.RoleEnum.EXTERNAL, email="eve@example.com")
    w.sid = _person(w, "sid", active=False, email="sid@example.com")
    w.charged, w.refuse, w.down, w.emails = [], set(), set(), []

    def check(*args, **kw):
        if args or "prefix" not in kw:
            return (True, 1, 0)         # the general middleware's own call
        w.charged.append((kw["prefix"], kw["identifier"]))
        if kw["prefix"] in w.down:
            raise R.RateLimiterUnavailable("down")
        if kw["prefix"] in w.refuse:
            return (False, 0, time.time() + 30)
        return (True, 1, 0)
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", check)

    w.notified = []

    def notify(user_ids, ntype, title, body=None, target=None, dedup_prefix=None, once=False):
        # What _notify_users writes, with the ids as SQLite's UUID columns take them (it hands PostgreSQL strings).
        for uid in user_ids:
            w.notified.append((ntype, uuid.UUID(str(uid))))
            _insert(w, "notifications", user_id=uuid.UUID(str(uid)), type=ntype, title=title, body=body,
                    target=target, is_read=False, created_at=datetime.utcnow(),
                    dedup_key=f"{dedup_prefix}:{uid}" if dedup_prefix else None)
        return [str(u) for u in user_ids]
    monkeypatch.setattr(api, "_notify_users", notify)
    monkeypatch.setattr(api, "_fire_offloop", lambda fn, *a, **k: None)
    monkeypatch.setattr(api, "_fire_action_email_bulk", lambda db, key, recipients, action_context=None: (
        w.emails.append((key, list(recipients), dict(action_context or {})))))
    monkeypatch.setattr(C, "MIN_ANSWER_SECONDS", 0.005)
    return w


def _policy(w, **values):
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.key == "global"))
        c.execute(t.insert().values(key="global", value=values))


def _own(w, user_id, **values):
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == user_id).values(**values))


def _befriend(w, a, b):
    first, second = C.ordered(a, b)
    _insert(w, "contacts", user_a_id=first, user_b_id=second, created_at=datetime.utcnow())


def _call(w, route, who, *, temp=False, **kw):
    """A route's handler, as the app calls it, for the account ``who`` (a temporary credential's session with
    ``temp``)."""
    with w.factory() as db:
        user = db.get(m.User, who)
        if temp:
            user._is_temp_session = True
        return run_coroutine(_raw(route)(current_user=user, db=db, **kw))


def _refused(call):
    with pytest.raises(api.HTTPException) as refused:
        call()
    return refused.value.status_code, refused.value.detail


def _lookup(w, user_id, name, **kw):
    return _call(w, api.lookup_contact, user_id, request=_req(), username=name, **kw)


def _search(w, user_id, q, group_id="", **kw):
    return _call(w, api.search_users, user_id, request=_req(), q=q, group_id=group_id, **kw)


def _names(rows):
    return [r["username"] for r in rows]


def _ask(w, user_id, name, **kw):
    return _call(w, api.send_contact_request, user_id, request=_req(),
                 payload=api.ContactRequestCreate(username=name), **kw)


def _requests(w, user_id, **kw):
    return _call(w, api.list_contact_requests, user_id, **kw)


def _answer(w, route, user_id, request_id):
    return _call(w, route, user_id, request=_req(), request_id=uuid.UUID(str(request_id)))


# --------------------------------------------------------------------------- the policy

def test_a_deployment_that_sets_nothing_behaves_as_before(monkeypatch):
    pol = C.policy(blob={})
    assert pol == C.Policy("prefix", False, "anyone", "anyone")
    assert C.values_in_force({}) == {"directory_discovery": "prefix", "share_with_contacts_only": False,
                                     "default_findable_by": "anyone", "default_reachable_by": "anyone"}
    assert (C.findable_in_force(None, pol), C.reachable_in_force(None, pol)) == ("anyone", "anyone")
    assert settings.directory_discovery == "prefix" and settings.share_with_contacts_only is False
    assert settings.default_findable_by == "anyone" and settings.default_reachable_by == "anyone"
    # An empty line in .env is no value: the shipped value, today's.
    for key in ("directory_discovery", "default_findable_by", "default_reachable_by"):
        monkeypatch.setattr(settings, key, " ")
    assert C.policy(blob={}) == C.Policy("prefix", False, "anyone", "anyone")
    assert C.contract_problems(settings) == []


def test_a_saved_value_holds_unless_locked_and_a_locked_one_is_the_env_value(monkeypatch):
    saved = {"directory_discovery": "exact_username", "share_with_contacts_only": True,
             "default_findable_by": "contacts", "default_reachable_by": "contacts"}
    assert C.policy(blob=saved) == C.Policy("exact_username", True, "contacts", "contacts")
    # A stored value that is not one falls to the deployment's.
    assert C.policy(blob={"directory_discovery": "everyone", "share_with_contacts_only": "yes"}) == C.policy(blob={})
    monkeypatch.setattr(settings, "directory_discovery", "off")
    monkeypatch.setattr(settings, "default_findable_by", "nobody")
    assert C.policy(blob={}).discovery == "off"
    for locks in ("discovery", "*", "directory_discovery,default_findable_by"):
        monkeypatch.setattr(settings, "settings_locked_keys", locks)
        pol = C.policy(blob=saved)
        assert (pol.discovery, pol.findable) == ("off", "nobody"), locks
        assert C.settings_refusal("directory_discovery", "prefix") == "directory_discovery is locked by the deployment"
        assert C.settings_refusal("directory_discovery", "off") is None, "the value it is held at is taken"
        assert C.settings_refusal("directory_discovery", None) is None
    monkeypatch.setattr(settings, "settings_locked_keys", "discovery")
    assert C.locked_keys() == list(C.KEYS)
    monkeypatch.setattr(settings, "settings_locked_keys", "person_limits")
    assert C.locked_keys() == [] and C.policy(blob=saved).discovery == "exact_username"
    assert C.settings_refusal("directory_discovery", "bogus") == (
        "directory_discovery must be one of prefix, exact_username, off")
    assert C.settings_refusal("share_with_contacts_only", "true") == "share_with_contacts_only must be true or false"
    assert C.settings_refusal("default_reachable_by", "nobody") == "default_reachable_by must be one of anyone, contacts"


def test_an_env_value_that_is_not_one_stops_the_start(monkeypatch):
    monkeypatch.setattr(settings, "directory_discovery", "everyone")
    monkeypatch.setattr(settings, "default_reachable_by", "finders")
    problems = settings_registry.check_contract()
    assert "DIRECTORY_DISCOVERY is not valid (DIRECTORY_DISCOVERY must be one of prefix, exact_username, off)" in problems
    assert any(p.startswith("DEFAULT_REACHABLE_BY is not valid") for p in problems)
    with pytest.raises(settings_registry.SettingsContractError):
        settings_registry.start(load_now=False, interval=3600)
    settings_registry.stop()
    monkeypatch.setattr(settings, "directory_discovery", "Exact_Username")
    monkeypatch.setattr(settings, "default_reachable_by", "contacts")
    assert C.contract_problems(settings) == [] and C.deployment_value("directory_discovery") == "exact_username"


def test_put_settings_validates_and_get_settings_shows_the_values_in_force(town, monkeypatch):
    w = town
    with w.factory() as db:
        for payload, said in (({"directory_discovery": "bogus"}, "must be one of"),
                              ({"default_findable_by": "everyone"}, "must be one of"),
                              ({"share_with_contacts_only": 1}, "true or false")):
            status, detail = _refused(lambda: api._validate_settings_payload(dict(payload), db))
            assert status == 400 and said in detail
        api._validate_settings_payload({"directory_discovery": "exact_username"}, db)
        monkeypatch.setattr(settings, "settings_locked_keys", "*")
        status, detail = _refused(lambda: api._validate_settings_payload({"directory_discovery": "off"}, db))
        assert (status, detail) == (400, "directory_discovery is locked by the deployment")
        api._validate_settings_payload({"directory_discovery": "prefix"}, db)
        monkeypatch.setattr(settings, "settings_locked_keys", "")
    _policy(w, directory_discovery="exact_username", default_findable_by="contacts")
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    shown = _call(w, api.get_settings, root)
    assert {k: shown[k] for k in C.KEYS} == {"directory_discovery": "exact_username",
                                             "share_with_contacts_only": False, "default_findable_by": "contacts",
                                             "default_reachable_by": "anyone"}
    assert shown["discovery_locked"] == []
    monkeypatch.setattr(settings, "settings_locked_keys", "discovery")
    shown = _call(w, api.get_settings, root)
    assert shown["directory_discovery"] == "prefix" and shown["discovery_locked"] == list(C.KEYS)


# --------------------------------------------------------------------------- a person's privacy

def _privacy(w, user_id, temp=False, **values):
    return _call(w, api.update_account_privacy, user_id, temp=temp, request=_req(),
                 payload=api.PrivacyUpdate(**values))


def test_each_person_sets_their_own_privacy_within_the_policy(town):
    w = town
    got = _call(w, api.account_privacy, w.ada)
    assert (got["findable_by"], got["reachable_by"]) == (None, None)
    assert got["in_force"] == {"findable_by": "anyone", "reachable_by": "anyone", "group_addable_by": "anyone"}
    assert got["choices"] == {"findable_by": ["anyone", "contacts", "nobody"], "reachable_by": ["anyone", "contacts"],
                              "group_addable_by": ["anyone", "contacts", "nobody"]}
    for value in ("anyone", "contacts", "nobody"):
        got = _privacy(w, w.ada, findable_by=value)
        assert got["findable_by"] == value and got["in_force"]["findable_by"] == value
        assert _rows(w, "users", id=w.ada)[0]["findable_by"] == value
    for value in ("anyone", "contacts"):
        got = _privacy(w, w.ada, reachable_by=value)
        assert got["reachable_by"] == value and got["in_force"]["reachable_by"] == value
    # A field left out keeps its value; null or "default" puts the deployment's default back.
    kept = _privacy(w, w.ada, reachable_by=None)
    assert (kept["findable_by"], kept["reachable_by"]) == ("nobody", None)
    assert _privacy(w, w.ada, findable_by="default")["findable_by"] is None
    for values in ({"findable_by": "everyone"}, {"reachable_by": "nobody"}, {"findable_by": "Anyone"}):
        status, detail = _refused(lambda: _privacy(w, w.ada, **values))
        assert status == 400 and "must be one of" in detail
    # Recorded, the values before and after.
    rows = [r for r in _rows(w, "audit_logs", action="privacy_changed")]
    assert rows and rows[0]["user_id"] == w.ada
    assert rows[0]["details"] == {"changes": {"findable_by": {"old": None, "new": "anyone"}}}
    # The policy is the ceiling: off makes nobody findable, contacts-only sharing makes contacts reachable.
    _privacy(w, w.ada, findable_by="anyone", reachable_by="anyone")
    _policy(w, directory_discovery="off", share_with_contacts_only=True, default_findable_by="nobody")
    got = _call(w, api.account_privacy, w.ada)
    assert got["in_force"] == {"findable_by": "nobody", "reachable_by": "contacts", "group_addable_by": "anyone"}
    assert got["findable_by"] == "anyone", "kept for when the policy changes"
    assert got["default"] == {"findable_by": "nobody", "reachable_by": "anyone", "group_addable_by": "anyone"}
    assert _call(w, api.discovery_policy, w.bob) == {"directory_discovery": "off", "share_with_contacts_only": True,
                                                     "min_prefix": 2, "one_by_one": True}
    # one_by_one: whether a share to a department or to anyone by link, and a department's access, are refused to the
    # caller: under contacts-only sharing, and under a deployment default of contacts for who may share.
    _policy(w, default_reachable_by="contacts")
    assert _call(w, api.discovery_policy, w.bob)["one_by_one"] is True
    _policy(w)
    assert _call(w, api.discovery_policy, w.bob)["one_by_one"] is False, "nothing set: nothing is refused"
    # A value the code cannot read counts as the most closed one.
    pol = C.policy(blob={})
    assert (C.findable_in_force("bogus", pol), C.reachable_in_force("bogus", pol)) == ("nobody", "contacts")


def test_privacy_is_never_a_display_preference_and_a_temporary_credential_cannot_touch_it(town):
    w = town
    assert not {"findable_by", "reachable_by"} & set(api._PREF_ALLOWED)
    for call in (lambda: _call(w, api.account_privacy, w.ada, temp=True),
                 lambda: _privacy(w, w.ada, temp=True, findable_by="nobody")):
        assert _refused(call)[0] == 403
    assert _rows(w, "users", id=w.ada)[0]["findable_by"] is None


# --------------------------------------------------------------------------- the lookup

def test_the_prefix_search_is_as_before_for_a_deployment_that_sets_nothing(town):
    """A vault's owner finds active, internal people by the start of a username or an email address, at least two
    characters, wildcards taken literally, ten at most, ordered by username, each id and username only."""
    w = town
    _vault(w, w.bob, "Bob's")
    status, detail = _refused(lambda: _search(w, w.ada, "bo"))
    assert status == 403, "a person who manages no vault cannot search, as before"
    got = _search(w, w.bob, "ad")
    assert got == [{"id": str(w.Ada), "username": "Ada"}, {"id": str(w.ada), "username": "ada"}]
    assert _names(_search(w, w.bob, "other.")) == ["Ada"], "by the start of an email address too"
    assert _search(w, w.bob, "a") == [] and _search(w, w.bob, "%%") == [] and _search(w, w.bob, "s_d") == []
    assert _names(_search(w, w.bob, "si")) == [] and _names(_search(w, w.bob, "ev")) == [], "suspended, external"
    assert _names(_search(w, w.bob, "bo")) == ["bob"], "oneself, as before"
    for n in range(12):
        _person(w, f"zed{n:02d}")
    assert _names(_search(w, w.bob, "zed")) == [f"zed{n:02d}" for n in range(10)]
    # No least time, and only today's limit, under prefix.
    assert ("user_search", str(w.bob)) in w.charged and not any(p.startswith("contact_") for p, _ in w.charged)


def test_an_account_from_outside_that_manages_a_vault_searches_nobody_by_prefix(town):
    """An account from outside sees no people search, as under exact_username, even where it was given a vault to
    manage before the vault kept such accounts to rooms; refused before anything is charged or read. Mutation: the
    refusal dropped: caught."""
    w = town
    _vault(w, w.eve, "Eve's")
    _vault(w, w.bob, "Bob's")
    assert _refused(lambda: _search(w, w.eve, "ad")) == (403, C.NOT_FOR_EXTERNAL)
    assert _refused(lambda: _search(w, w.eve, "a")) == (403, C.NOT_FOR_EXTERNAL)
    assert w.charged == []
    assert _names(_search(w, w.bob, "ad")) == ["Ada", "ada"]          # the control: one of the vault's own


def test_under_prefix_each_persons_findable_by_holds(town):
    w = town
    _vault(w, w.bob, "Bob's")
    _befriend(w, w.bob, w.cy)
    _own(w, w.cy, findable_by="contacts")
    _own(w, w.dee, findable_by="contacts")
    _own(w, w.ada, findable_by="nobody")
    assert _names(_search(w, w.bob, "cy")) == ["cy"], "a contact finds one who chose contacts"
    assert _names(_search(w, w.bob, "de")) == [], "a stranger does not"
    assert _names(_search(w, w.bob, "ad")) == ["Ada"], "nobody finds one who chose nobody"
    _befriend(w, w.bob, w.ada)
    assert _names(_search(w, w.bob, "ad")) == ["Ada"], "not even a contact"
    # The deployment's default for those who chose nothing.
    _policy(w, default_findable_by="nobody")
    assert _names(_search(w, w.bob, "ad")) == [] and _names(_search(w, w.bob, "cy")) == ["cy"]
    # A temporary credential finds nobody through its owner's contacts.
    _policy(w)
    assert _names(_search(w, w.bob, "cy", temp=True)) == []
    assert _names(_search(w, w.bob, "Ad", temp=True)) == ["Ada"]


def test_under_prefix_the_department_scope_holds_for_strangers_and_narrows_by_group(town):
    w = town
    _vault(w, w.bob, "Bob's")
    g, h = _insert(w, "groups", name="G"), _insert(w, "groups", name="H")
    for user, group in ((w.bob, g), (w.ada, g), (w.dee, h), (w.cy, h)):
        _insert(w, "user_groups", user_id=user, group_id=group, group_role="member")
    _befriend(w, w.bob, w.cy)
    _policy(w, directory_search_scope="same_department")
    assert _names(_search(w, w.bob, "ad")) == ["ada"], "Ada is in no department of bob's"
    assert _names(_search(w, w.bob, "de")) == [] and _names(_search(w, w.bob, "cy")) == ["cy"], "a contact is found"
    assert _names(_search(w, w.bob, "ad", group_id=str(g))) == ["ada"]
    assert _search(w, w.bob, "cy", group_id=str(h)) == [], "a department bob is not in finds nothing"
    assert _search(w, w.bob, "ad", group_id="not-a-uuid") == []


def test_under_exact_username_only_the_exact_name_is_found_and_contacts_are_the_suggestions(town):
    w = town
    _vault(w, w.bob, "Bob's")
    _policy(w, directory_discovery="exact_username")
    assert _search(w, w.bob, "ada") == [{"id": str(w.ada), "username": "ada"}]
    assert _names(_search(w, w.bob, "Ada")) == ["Ada"], "byte for byte"
    assert _search(w, w.bob, "ad") == [] and _search(w, w.bob, "ADA") == [] and _search(w, w.bob, "ada ") == []
    assert _search(w, w.bob, "ada@example.com") == [] and _search(w, w.bob, "other.ada") == [], "never an email"
    assert _search(w, w.bob, "sid") == [] and _search(w, w.bob, "eve") == []
    _befriend(w, w.bob, w.cy)
    _befriend(w, w.bob, w.dee)
    _own(w, w.dee, findable_by="nobody")
    assert _names(_search(w, w.bob, "c")) == [] and _names(_search(w, w.bob, "cy")) == ["cy"]
    _person(w, "cyrus")
    assert _names(_search(w, w.bob, "cy")) == ["cy"], "a stranger by a prefix: never"
    _befriend(w, w.bob, _person(w, "cyan"))
    assert _names(_search(w, w.bob, "cy")) == ["cy", "cyan"], "contacts as suggestions"
    assert _names(_search(w, w.bob, "de")) == [] and _search(w, w.bob, "dee") == [], "a contact who chose nobody"
    status, detail = _refused(lambda: _search(w, w.bob, "ada", temp=True))
    assert (status, detail) == (403, C.NOT_FOR_TEMPORARY)
    assert ("contact_lookup", str(w.bob)) in w.charged and ("contact_lookup_ip", "192.0.2.10") in w.charged
    _policy(w, directory_discovery="off")
    assert _search(w, w.bob, "ada") == [] and _search(w, w.bob, "cy") == []


@pytest.mark.parametrize("mode", ["prefix", "exact_username"])
def test_the_lookup_finds_the_exact_name_under_each_findable_by_and_asks_no_vault(town, mode):
    w = town
    _policy(w, directory_discovery=mode)
    assert _lookup(w, w.ada, "bob") == [{"id": str(w.bob), "username": "bob"}], "the caller owns no vault"
    assert _lookup(w, w.ada, "bo") == [] and _lookup(w, w.ada, "bob@example.com") == []
    assert _lookup(w, w.ada, "ada") == [], "not oneself"
    assert _lookup(w, w.bob, "Ada") == [{"id": str(w.Ada), "username": "Ada"}]
    _own(w, w.bob, findable_by="contacts")
    assert _lookup(w, w.ada, "bob") == []
    _befriend(w, w.ada, w.bob)
    assert _names(_lookup(w, w.ada, "bob")) == ["bob"], "contacts find each other"
    _own(w, w.bob, findable_by="nobody")
    assert _lookup(w, w.ada, "bob") == [], "unless they chose nobody"
    _own(w, w.bob, findable_by="anyone")
    assert _names(_lookup(w, w.cy, "bob")) == ["bob"]
    assert _lookup(w, w.ada, "sid") == [] and _lookup(w, w.ada, "eve") == []
    _policy(w, directory_discovery="off")
    assert _lookup(w, w.ada, "bob") == [] and _lookup(w, w.cy, "bob") == [], "off: nobody, contacts neither"


def test_a_temporary_credential_and_an_external_account_may_not_look_up_or_ask(town):
    """Every route of contacts refuses a temporary credential's session and an external account, before anything is
    charged, looked up or changed: the lookup, a request, the two lists, and answering, withdrawing and removing."""
    w = town
    _befriend(w, w.ada, w.cy)
    _ask(w, w.bob, "ada")
    _ask(w, w.ada, "dee")
    incoming = _rows(w, "contact_requests", from_user_id=w.bob)[0]["id"]
    outgoing = _rows(w, "contact_requests", from_user_id=w.ada)[0]["id"]
    w.charged.clear()
    before = (_rows(w, "contact_requests"), _rows(w, "contacts"), len(_rows(w, "audit_logs")))
    routes = (lambda u, **k: _lookup(w, u, "bob", **k), lambda u, **k: _ask(w, u, "bob", **k),
              lambda u, **k: _call(w, api.list_contacts, u, **k), lambda u, **k: _requests(w, u, **k),
              lambda u, **k: _call(w, api.accept_contact_request, u, request=_req(), request_id=incoming, **k),
              lambda u, **k: _call(w, api.decline_contact_request, u, request=_req(), request_id=incoming, **k),
              lambda u, **k: _call(w, api.withdraw_contact_request, u, request=_req(), request_id=outgoing, **k),
              lambda u, **k: _call(w, api.remove_contact, u, request=_req(), user_id=w.cy, **k))
    for n, route in enumerate(routes):
        assert _refused(lambda: route(w.ada, temp=True)) == (403, C.NOT_FOR_TEMPORARY), n
        assert _refused(lambda: route(w.eve)) == (403, C.NOT_FOR_EXTERNAL), n
    assert w.charged == [], "refused before anything is charged or looked up"
    assert (_rows(w, "contact_requests"), _rows(w, "contacts"), len(_rows(w, "audit_logs"))) == before
    # The control: the account itself, not through a temporary credential, may do each.
    assert _call(w, api.remove_contact, w.ada, request=_req(), user_id=w.cy) == {"status": "removed"}


# --------------------------------------------------------------------------- "no such user" and "hidden" alike

@contextlib.contextmanager
def _signed_in(w, user_id):
    """The whole app, with ``user_id`` signed in on the test's database."""
    from fastapi import Depends

    def db_dep():
        s = w.factory()
        try:
            yield s
        finally:
            s.close()

    def user_dep(db=Depends(api.get_db)):
        return db.get(m.User, user_id)
    api.app.dependency_overrides[api.get_db] = db_dep
    api.app.dependency_overrides[api.get_current_user] = user_dep
    api.app.dependency_overrides.update(_given_session.answers())
    try:
        yield
    finally:
        api.app.dependency_overrides.pop(api.get_db, None)
        for dep in (api.get_current_user, *_given_session.answers()):
            api.app.dependency_overrides.pop(dep, None)


def _asgi(method, path, body=b"", query=b""):
    """One request through the whole app in raw ASGI: (status, headers, body bytes, seconds)."""
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": query, "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                             (b"authorization", b"Bearer t"), (b"x-requested-with", b"XMLHttpRequest")]}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)
        await api.app(scope, receive, send)
    started = time.monotonic()
    run_coroutine(drive(), timeout=30)
    took = time.monotonic() - started
    start = next(x for x in sent if x["type"] == "http.response.start")
    return start["status"], sorted(start["headers"]), b"".join(x.get("body", b"") for x in sent
                                                              if x["type"] == "http.response.body"), took


def _statements(w):
    seen = []

    def record(conn, cursor, statement, params, context, executemany):
        seen.append(statement)
    sa.event.listen(w.engine, "before_cursor_execute", record)
    return seen, lambda: sa.event.remove(w.engine, "before_cursor_execute", record)


def _hidden_cases(w):
    """The names that must answer alike: nobody by that name, one hidden by nobody, one hidden by contacts from a
    stranger, a suspended one, an external one."""
    _own(w, w.cy, findable_by="nobody")
    _own(w, w.dee, findable_by="contacts")
    return {"nobody by that name": "nemo", "hidden by nobody": "cy", "hidden by contacts": "dee",
            "suspended": "sid", "external": "eve"}


def _hold_the_windows(monkeypatch):
    """Stop the clock of the three readers that keep the general settings for five seconds (app/core/settings_store.py:
    the API request limits, the throttles, the largest file), at the time it is now, for the rest of the test. A
    window open now stays open, and one that has closed refills once, at the warm-up, never between two cases: on a
    slow machine five seconds can pass among the cases, and the refill's reads would then land in one case's
    statements and not the others'. These two routes reach the API request limits' window (the middleware asks it on
    every request); the other two are held as well, should a route come to read them. Nothing else is held: the
    least answer time and each case's time run on the real clock."""
    from app.core import body_limit
    from app.core import rate_limit_settings
    held = time.monotonic()
    policy = api._api_rate_limit_policy_cache
    assert policy is not None or not getattr(settings, "rate_limit_api_enabled", True), "hold the limits' window"
    for cache in (policy, rate_limit_settings._cache):
        if cache is not None:
            monkeypatch.setattr(cache, "_clock", lambda: held)
    monkeypatch.setattr(body_limit, "time", SimpleNamespace(monotonic=lambda: held))
    return held


def _alike(w, method, path, make, monkeypatch):
    """Each hidden case through the whole app, ROUNDS times, the cases taken in turn in each round and their order
    turned by one each round: what it answered, the statements it sent and its time, each round's (``answers``,
    ``rounds``, ``times``), and its first round's answer and statements and its least time (``answer``,
    ``statements``, ``took``). ``w.requests_sent`` counts the requests sent, the warm-up's too. The settings'
    windows are held first (_hold_the_windows), so the warm-up reads what a first request of a process reads once and
    no case refills a window the others do not."""
    monkeypatch.setattr(C, "MIN_ANSWER_SECONDS", LEAST)
    _hold_the_windows(monkeypatch)
    out = {}
    with _signed_in(w, w.ada):
        _asgi(method, path, *make("warm-up"))       # what a first request of a process reads once
        items = list(_hidden_cases(w).items())
        w.requests_sent = getattr(w, "requests_sent", 0) + 1 + ROUNDS * len(items)
        for round_ in range(ROUNDS):
            turn = round_ % len(items)
            for case, name in items[turn:] + items[:turn]:
                seen, stop = _statements(w)
                try:
                    status, headers, body, took = _asgi(method, path, *make(name))
                finally:
                    stop()
                got = out.setdefault(case, SimpleNamespace(answers=[], rounds=[], times=[]))
                got.answers.append((status, headers, body))
                got.rounds.append(list(seen))
                got.times.append(took)
    for got in out.values():
        got.answer, got.statements, got.took = got.answers[0], got.rounds[0], min(got.times)
    return out


def _same(out, again=None):
    """Every case answered as the first, sent the statements the first sent in the same round and took no less than
    the least time each time; and the cases' least times lie within SPREAD of each other. When only that last holds
    not, ``again`` measures the cases once more (_alike) and all of this must hold of that measure."""
    first = next(iter(out.values()))
    for case, got in out.items():
        assert got.answers == first.answers, case
        assert got.rounds == first.rounds, case
        assert min(got.times) >= LEAST, (case, got.times)
    least = {case: round(got.took, 4) for case, got in out.items()}
    if max(least.values()) - min(least.values()) > SPREAD and again is not None:
        _same(again())
        return first
    assert max(least.values()) - min(least.values()) <= SPREAD, least
    return first


def _alike_in_time(w, method, path, make, monkeypatch):
    """_alike, checked by _same, measured once more when only the times differ. Returns (the measure, its first)."""
    out = _alike(w, method, path, make, monkeypatch)
    return out, _same(out, again=lambda: _alike(w, method, path, make, monkeypatch))


def test_a_lookup_answers_nobody_and_hidden_alike_in_the_same_time(town, monkeypatch):
    w = town
    _out, first = _alike_in_time(w, "GET", "/contacts/lookup", lambda name: (b"", b"username=" + name.encode()),
                                 monkeypatch)
    assert first.answer[0] == 200 and first.answer[2] == b"[]"
    assert any("FROM users" in s for s in first.statements), "the one statement ran"
    assert not any(s.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")) for s in first.statements)
    # The control: a name the caller may find answers otherwise, from the same statements.
    with _signed_in(w, w.ada):
        status, _headers, body, _took = _asgi("GET", "/contacts/lookup", b"", b"username=bob")
    assert status == 200 and b'"bob"' in body


def test_a_request_answers_nobody_and_hidden_alike_writes_alike_and_names_no_target(town, monkeypatch):
    w = town
    _out, first = _alike_in_time(w, "POST", "/contacts/requests",
                                 lambda name: (('{"username": "%s"}' % name).encode(), b""), monkeypatch)
    assert first.answer[0] == 202 and first.answer[2] == b'{"status":"sent"}'
    writes = [s for s in first.statements if s.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))]
    assert writes and all("audit" in s for s in writes), writes
    assert _rows(w, "contact_requests") == [] and _rows(w, "notifications") == [] and w.emails == []
    rows = _rows(w, "audit_logs", action="contact_request_sent")
    assert len(rows) == w.requests_sent and all(r["details"] == {"outcome": "sent"} for r in rows)
    assert all(r["resource_id"] is None for r in rows)
    # Nothing anywhere names a hidden target: the name typed is in no row but its own account's.
    with w.engine.connect() as c:
        for table in w.md.sorted_tables:
            for r in c.execute(sa.select(table)):
                text_ = " ".join(str(v) for v in r)
                for name in ("nemo", "warm-up"):
                    assert name not in text_, (table.name, name)
                if table.name != "users":
                    for uid in (w.cy, w.dee, w.sid, w.eve):
                        assert str(uid) not in text_ and uid.hex not in text_, (table.name, uid)
    # The control: a request to someone the caller may find is delivered, and answered the same.
    with _signed_in(w, w.ada):
        status, headers, body, _took = _asgi("POST", "/contacts/requests", b'{"username": "bob"}')
    assert (status, headers, body) == first.answer
    assert len(_rows(w, "contact_requests")) == 1


def test_the_floor_is_the_guarantee_whatever_the_statement_took(town, monkeypatch):
    """The least time holds for every outcome of a lookup and a request, a refusal included."""
    w = town
    monkeypatch.setattr(C, "MIN_ANSWER_SECONDS", 0.2)
    for call in (lambda: _lookup(w, w.ada, "bob"), lambda: _lookup(w, w.ada, "nemo"), lambda: _ask(w, w.ada, "nemo"),
                 lambda: _refused(lambda: _lookup(w, w.ada, "bob", temp=True))):
        started = time.monotonic()
        call()
        assert time.monotonic() - started >= 0.2


# --------------------------------------------------------------------------- the limits

def test_a_lookup_is_charged_first_per_account_and_address_and_fails_closed(town):
    w = town
    seen, stop = _statements(w)
    try:
        for prefix in ("contact_lookup", "contact_lookup_ip"):
            w.refuse = {prefix}
            status, detail = _refused(lambda: _lookup(w, w.ada, "bob"))
            assert (status, detail) == (429, "Too many lookups; please slow down."), prefix
            w.refuse = set()
            w.down = {prefix}
            assert _refused(lambda: _lookup(w, w.ada, "bob"))[0] == 503, prefix
            w.down = set()
    finally:
        stop()
    assert seen and not any("users.username = " in s or "system_settings" in s for s in seen), (
        "nothing looked up past a limit")
    assert C.LOOKUP_LIMIT == 60 and C.LOOKUP_WINDOW == 60
    with pytest.raises(api.HTTPException) as refused:
        w.refuse = {"contact_lookup"}
        _lookup(w, w.ada, "bob")
    assert 1 <= int(refused.value.headers["Retry-After"]) <= 60


def test_a_request_is_charged_first_by_the_hour_and_the_day_and_fails_closed(town):
    w = town
    assert (C.REQUEST_HOUR_LIMIT, C.REQUEST_DAY_LIMIT) == (20, 100)
    seen, stop = _statements(w)
    try:
        for prefix in ("contact_request_hour", "contact_request_day"):
            w.refuse = {prefix}
            assert _refused(lambda: _ask(w, w.ada, "bob"))[0] == 429
            w.refuse, w.down = set(), {prefix}
            assert _refused(lambda: _ask(w, w.ada, "bob"))[0] == 503
            w.down = set()
    finally:
        stop()
    assert seen and not any("users.username = " in s or "system_settings" in s or "contact_requests" in s
                            for s in seen), "nothing looked up or counted past a limit"
    assert _rows(w, "contact_requests") == [] and _rows(w, "audit_logs", action="contact_request_sent") == []
    assert _ask(w, w.ada, "bob") == {"status": "sent"}
    assert [p for p, _ in w.charged[-2:]] == ["contact_request_hour", "contact_request_day"]


def test_a_sender_with_too_many_requests_waiting_is_told_and_a_full_target_is_not_delivered(town, monkeypatch):
    w = town
    monkeypatch.setattr(C, "PENDING_CAP", 2)
    for name in ("bob", "cy"):
        _ask(w, w.ada, name)
    status, detail = _refused(lambda: _ask(w, w.ada, "dee"))
    assert (status, detail) == (409, C.TOO_MANY_WAITING.format(n=2))
    assert len(_rows(w, "contact_requests", from_user_id=w.ada)) == 2
    # A declined one still waits, to its sender.
    _answer(w, api.decline_contact_request, w.bob, _rows(w, "contact_requests", to_user_id=w.bob)[0]["id"])
    assert _refused(lambda: _ask(w, w.ada, "dee"))[0] == 409
    # The target's own cap is silent: the same answer, nothing written that names them.
    monkeypatch.setattr(C, "PENDING_CAP", 100)
    monkeypatch.setattr(C, "INCOMING_CAP", 1)
    assert _ask(w, w.Ada, "dee") == {"status": "sent"}
    assert _ask(w, w.ada, "dee") == {"status": "sent"}
    assert len(_rows(w, "contact_requests", to_user_id=w.dee)) == 1
    last = _rows(w, "audit_logs", action="contact_request_sent")[-1]
    assert (last["details"], last["resource_id"]) == ({"outcome": "sent"}, None)


def test_the_senders_cap_counts_the_requests_they_see_listed(town, monkeypatch):
    """The cap counts what its sender sees in their outgoing requests and can withdraw: those to active accounts. A
    suspended account's request holds no place while it is suspended and counts again when it is back, so the number
    the refusal says is the number listed."""
    w = town
    monkeypatch.setattr(C, "PENDING_CAP", 2)
    for name in ("bob", "cy"):
        _ask(w, w.ada, name)
    assert _refused(lambda: _ask(w, w.ada, "dee"))[0] == 409
    _own(w, w.bob, is_active=False)
    assert [r["to"]["username"] for r in _requests(w, w.ada)["outgoing"]] == ["cy"]
    assert _ask(w, w.ada, "dee") == {"status": "sent"}
    assert len(_rows(w, "contact_requests", to_user_id=w.dee)) == 1, "delivered"
    _own(w, w.bob, is_active=True)
    listed = _requests(w, w.ada)["outgoing"]
    assert len(listed) == 3
    assert _refused(lambda: _ask(w, w.ada, "Ada")) == (409, C.TOO_MANY_WAITING.format(n=len(listed)))


def test_the_targets_cap_counts_the_requests_they_see_listed(town, monkeypatch):
    """The target's cap counts what they see in their incoming requests and can answer: those from active accounts. A
    suspended sender's request holds no place while the sender is suspended, so another's is delivered, and counts
    again when the sender is back, so the next is not delivered (and answered as one that was)."""
    w = town
    monkeypatch.setattr(C, "INCOMING_CAP", 1)

    def incoming():
        return sorted(r["from"]["username"] for r in _requests(w, w.dee)["incoming"])

    assert _ask(w, w.bob, "dee") == {"status": "sent"}
    assert _ask(w, w.cy, "dee") == {"status": "sent"}
    assert incoming() == ["bob"], "full: cy's request is not delivered"
    _own(w, w.bob, is_active=False)
    assert incoming() == []
    assert _ask(w, w.cy, "dee") == {"status": "sent"}
    assert incoming() == ["cy"], "bob's request, from a suspended account, holds no place"
    _own(w, w.bob, is_active=True)
    assert incoming() == ["bob", "cy"]
    assert _ask(w, w.ada, "dee") == {"status": "sent"}
    assert incoming() == ["bob", "cy"], "back, bob's request counts again: ada's is not delivered"
    assert len(_rows(w, "contact_requests", to_user_id=w.dee)) == 2


def test_the_recorder_keeps_every_detail_of_the_new_rows_and_drops_nothing(town, monkeypatch):
    """The privacy recorder (app/core/audit_privacy.py) applied to each new row: nothing dropped as unclassified (a
    dropped detail is listed in ``recorded``), its policy applied (version -1 is its fallback); and a change of a
    discovery setting through PUT /settings recorded as settings_updated with its value before and after."""
    w = town
    _privacy(w, w.ada, findable_by="contacts")
    _ask(w, w.ada, "bob")
    _ask(w, w.ada, "nemo")
    (req,) = _rows(w, "contact_requests")
    _answer(w, api.accept_contact_request, w.bob, req["id"])
    _call(w, api.remove_contact, w.bob, request=_req(), user_id=w.ada)
    _ask(w, w.cy, "dee")
    (req,) = _rows(w, "contact_requests")
    _answer(w, api.decline_contact_request, w.dee, req["id"])
    _answer(w, api.withdraw_contact_request, w.cy, req["id"])
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    with w.factory() as db:
        run_coroutine(api.update_settings(payload={"directory_discovery": "exact_username"}, request=_req(),
                                          current_user=db.get(m.User, root), db=db))
    actions = ("privacy_changed", "contact_request_sent", "contact_request_accepted", "contact_removed",
               "contact_request_declined", "contact_request_withdrawn", "settings_updated")
    for action in actions:
        rows = _rows(w, "audit_logs", action=action)
        assert rows, action
        for row in rows:
            assert not (row["recorded"] or {}).get("dropped"), (action, row["recorded"])
            assert row["privacy_version"] is not None and row["privacy_version"] >= 0, (action, row)
    (setting,) = _rows(w, "audit_logs", action="settings_updated")
    assert setting["details"]["changes"] == {"directory_discovery": {"old": None, "new": "exact_username"}}


# --------------------------------------------------------------------------- a request's life

def _notices(w, user_id):
    return [(n["type"], n["title"], n["body"], n["target"]) for n in _rows(w, "notifications", user_id=user_id)]


def test_a_request_is_delivered_accepted_and_removed(town):
    w = town
    assert _ask(w, w.ada, "bob") == {"status": "sent"}
    (req,) = _rows(w, "contact_requests")
    assert (req["from_user_id"], req["to_user_id"], req["state"]) == (w.ada, w.bob, "pending")
    assert set(req) == {"id", "from_user_id", "to_user_id", "state", "created_at", "decided_at"}, "nothing else"
    assert _notices(w, w.bob) == [("contact_request", "ada wants to add you as a contact",
                                   "Open Contacts to accept or decline.", "#contacts")]
    assert w.emails == [("contact_request_received", [("bob@example.com", "bob")],
                         {"change": "ada asked to add you as a contact."})]
    (sent,) = _rows(w, "audit_logs", action="contact_request_sent")
    # One word for the sender, who reads their own rows; the request, for administrators, beside it.
    assert (sent["details"], sent["resource_type"], sent["resource_id"]) == (
        {"outcome": "sent"}, "contact_request", str(req["id"]))
    mine, theirs = _requests(w, w.ada), _requests(w, w.bob)
    assert mine["incoming"] == [] and [r["to"]["username"] for r in mine["outgoing"]] == ["bob"]
    assert [r["from"]["username"] for r in theirs["incoming"]] == ["ada"] and theirs["outgoing"] == []
    # Asked again: nothing new.
    assert _ask(w, w.ada, "bob") == {"status": "sent"} and len(_rows(w, "contact_requests")) == 1
    assert len(_notices(w, w.bob)) == 1
    again = _rows(w, "audit_logs", action="contact_request_sent")[-1]
    assert (again["details"], again["resource_id"]) == ({"outcome": "sent"}, str(req["id"]))
    # Only its target accepts it.
    for who in (w.ada, w.cy):
        assert _refused(lambda: _answer(w, api.accept_contact_request, who, req["id"]))[0] == 404
    assert _answer(w, api.accept_contact_request, w.bob, req["id"]) == {"status": "accepted", "user_id": str(w.ada)}
    assert _rows(w, "contact_requests") == []
    (pair,) = _rows(w, "contacts")
    assert (pair["user_a_id"], pair["user_b_id"]) == C.ordered(w.ada, w.bob)
    assert [n[0] for n in _notices(w, w.bob)] == [], "the request's notice goes"
    assert _notices(w, w.ada) == [("contact_accepted", "bob accepted your contact request", "You are now contacts.",
                                   "#contacts")]
    assert [c["username"] for c in _call(w, api.list_contacts, w.ada)["contacts"]] == ["bob"]
    assert [c["username"] for c in _call(w, api.list_contacts, w.bob)["contacts"]] == ["ada"]
    (accepted,) = _rows(w, "audit_logs", action="contact_request_accepted")
    assert accepted["details"] == {"target_user_id": str(w.ada), "request_id": str(req["id"])}
    # Contacts already: a request writes nothing.
    assert _ask(w, w.bob, "ada") == {"status": "sent"} and _rows(w, "contact_requests") == []
    # Removed by either side, for both.
    assert _call(w, api.remove_contact, w.bob, request=_req(), user_id=w.ada) == {"status": "removed"}
    assert _rows(w, "contacts") == [] and _call(w, api.list_contacts, w.ada)["contacts"] == []
    assert _refused(lambda: _call(w, api.remove_contact, w.bob, request=_req(), user_id=w.ada))[0] == 404
    (removed,) = _rows(w, "audit_logs", action="contact_removed")
    assert removed["user_id"] == w.bob and removed["details"] == {"target_user_id": str(w.ada)}


def test_a_declined_request_still_waits_to_its_sender_who_cannot_ask_again(town):
    w = town
    _ask(w, w.ada, "bob")
    (req,) = _rows(w, "contact_requests")
    assert _answer(w, api.decline_contact_request, w.bob, req["id"]) == {"status": "declined"}
    assert _rows(w, "contact_requests")[0]["state"] == "declined" and _notices(w, w.bob) == []
    assert _notices(w, w.ada) == [], "the sender is not told"
    assert [r["state"] for r in _requests(w, w.ada)["outgoing"]] == ["pending"], "seen as waiting"
    assert _requests(w, w.bob)["incoming"] == []
    assert _ask(w, w.ada, "bob") == {"status": "sent"}
    assert _notices(w, w.bob) == [] and _rows(w, "contact_requests")[0]["state"] == "declined"
    # Withdrawn after it was declined: listed to nobody, and still in the way of asking again.
    assert _answer(w, api.withdraw_contact_request, w.ada, req["id"]) == {"status": "withdrawn"}
    assert _rows(w, "contact_requests")[0]["state"] == "withdrawn" and _requests(w, w.ada)["outgoing"] == []
    assert _refused(lambda: _answer(w, api.withdraw_contact_request, w.ada, req["id"]))[0] == 404
    assert _ask(w, w.ada, "bob") == {"status": "sent"}
    assert _notices(w, w.bob) == [] and [r["state"] for r in _requests(w, w.ada)["outgoing"]] == ["pending"]
    # The one who declined can still change their mind: their own request makes the two contacts.
    assert _ask(w, w.bob, "ada") == {"status": "sent"}
    assert len(_rows(w, "contacts")) == 1 and _rows(w, "contact_requests") == []
    assert _notices(w, w.ada)[-1][1] == "bob accepted your contact request"


def test_a_pending_request_withdrawn_leaves_both_lists_and_a_request_the_other_way_makes_contacts(town):
    w = town
    _ask(w, w.ada, "bob")
    (req,) = _rows(w, "contact_requests")
    for who in (w.bob, w.cy):
        assert _refused(lambda: _answer(w, api.withdraw_contact_request, who, req["id"]))[0] == 404
    assert _answer(w, api.withdraw_contact_request, w.ada, req["id"]) == {"status": "withdrawn"}
    assert [r["state"] for r in _rows(w, "contact_requests")] == ["withdrawn"] and _notices(w, w.bob) == []
    assert _requests(w, w.ada)["outgoing"] == [] and _requests(w, w.bob)["incoming"] == []
    assert _refused(lambda: _answer(w, api.accept_contact_request, w.bob, req["id"]))[0] == 404
    (withdrawn,) = _rows(w, "audit_logs", action="contact_request_withdrawn")
    assert withdrawn["details"] == {"target_user_id": str(w.bob), "request_id": str(req["id"])}
    # Asked the other way while a request waits: the two are contacts, and the first's notice goes.
    _ask(w, w.cy, "dee")
    (first,) = _rows(w, "contact_requests", from_user_id=w.cy)
    assert _ask(w, w.dee, "cy") == {"status": "sent"}
    assert _rows(w, "contact_requests", from_user_id=w.cy) == [] and len(_rows(w, "contacts")) == 1
    assert _notices(w, w.dee) == [] and _notices(w, w.cy)[-1][0] == "contact_accepted"
    last = _rows(w, "audit_logs", action="contact_request_sent")[-1]
    assert (last["details"], last["resource_id"]) == ({"outcome": "sent"}, str(first["id"]))


def test_suspended_contacts_are_kept_and_invisible_and_deleted_ones_are_gone(town, capsys):
    w = town
    _befriend(w, w.ada, w.bob)
    _befriend(w, w.ada, w.cy)
    _ask(w, w.dee, "ada")
    _ask(w, w.ada, "Ada")
    _own(w, w.bob, is_active=False)
    _own(w, w.dee, is_active=False)
    assert [c["username"] for c in _call(w, api.list_contacts, w.ada)["contacts"]] == ["cy"]
    assert _lookup(w, w.ada, "bob") == [] and _requests(w, w.ada)["incoming"] == []
    assert len(_rows(w, "contacts")) == 2, "kept"
    req = _rows(w, "contact_requests", from_user_id=w.dee)[0]
    assert _refused(lambda: _answer(w, api.accept_contact_request, w.ada, req["id"]))[0] == 404
    _own(w, w.bob, is_active=True)
    assert [c["username"] for c in _call(w, api.list_contacts, w.ada)["contacts"]] == ["bob", "cy"]
    # Deleted with the account (the database's cascade), on either side.
    answer, code, _err = _host(capsys, "delete-person", "--with-data", "--username", "ada", "--confirm-username", "ada")
    assert code == 0, answer
    assert _rows(w, "contacts") == [] and _rows(w, "contact_requests") == []


def _sender_reads(w, sender, target):
    """What a sender can read of their request to ``target``: their outgoing entry, and their own audit rows as the
    dashboard's feed gives them (app/api/dashboard_api.py), each with the request's id, the target's id and name and
    the times put as placeholders, so that two requests to two people compare field by field."""
    from app.api import dashboard_api
    out = [r for r in _requests(w, sender)["outgoing"] if r["to"]["id"] == str(target)]
    with w.factory() as db:
        answer = run_coroutine(_raw(dashboard_api.get_recent_events)(request=_req(), limit=100,
                                                                     current_user=db.get(m.User, sender), db=db))
    feed = [e for e in json.loads(answer.body) if e["action"].startswith("contact_")]
    return out, feed


def _placeholders(value, names):
    text = json.dumps(value, sort_keys=True, default=str)
    for real, held in names.items():
        text = text.replace(real, held)
    return json.loads(text)


def test_withdrawing_and_asking_again_looks_the_same_to_the_sender_whether_or_not_they_were_declined(town):
    """ask, decline, withdraw, ask (ada to bob) and ask, withdraw, ask (Ada to cy): field by field, the sender's
    outgoing entry and their own audit rows read the same; the entry asked again is the first one, its id and its time;
    and neither target is told twice."""
    w = town
    seen = {}
    for sender, target, name, declined in ((w.ada, w.bob, "bob", True), (w.Ada, w.cy, "cy", False)):
        _ask(w, sender, name)
        (first,) = _requests(w, sender)["outgoing"]
        req = _rows(w, "contact_requests", from_user_id=sender)[0]["id"]
        if declined:
            assert _answer(w, api.decline_contact_request, target, req) == {"status": "declined"}
        assert _requests(w, sender)["outgoing"] == [first], "a decline is not seen"
        assert _answer(w, api.withdraw_contact_request, sender, req) == {"status": "withdrawn"}
        assert _requests(w, sender)["outgoing"] == []
        assert _ask(w, sender, name) == {"status": "sent"}
        assert _requests(w, sender)["outgoing"] == [first], "the same request, its id and its time, back"
        (row,) = _rows(w, "contact_requests", from_user_id=sender)
        assert row["state"] == ("declined" if declined else "pending"), "as it was when withdrawn"
        assert [n for n in w.notified if n[1] == target] == [("contact_request", target)], "told once"
        assert len([e for e in w.emails if e[1][0][1] == name]) == 1, "emailed once"
        out, feed = _sender_reads(w, sender, target)
        names = {str(req): "<request>", str(target): "<target>", name: "<name>",
                 _rows(w, "users", id=sender)[0]["username"]: "<sender>"}
        seen[declined] = ([{k: v for k, v in e.items() if k not in ("id", "timestamp")} for e in feed],
                          [{k: v for k, v in r.items() if k != "created_at"} for r in out], names)
    (feed_a, out_a, names_a), (feed_b, out_b, names_b) = seen[True], seen[False]
    assert _placeholders(feed_a, names_a) == _placeholders(feed_b, names_b)
    assert _placeholders(out_a, names_a) == _placeholders(out_b, names_b)
    assert [e["action"] for e in feed_a] == ["contact_request_sent", "contact_request_withdrawn",
                                             "contact_request_sent"]
    assert all(e["details"] == {"outcome": "sent"} for e in feed_a if e["action"] == "contact_request_sent")


def test_withdrawing_and_asking_again_in_a_loop_tells_the_target_once(town):
    w = town
    for _round in range(4):
        assert _ask(w, w.ada, "bob") == {"status": "sent"}
        req = _rows(w, "contact_requests", from_user_id=w.ada)[0]["id"]
        assert _answer(w, api.withdraw_contact_request, w.ada, req) == {"status": "withdrawn"}
    _ask(w, w.ada, "bob")
    (row,) = _rows(w, "contact_requests")
    assert (row["state"], row["id"]) == ("pending", req)
    assert w.notified == [("contact_request", w.bob)] and len(w.emails) == 1
    assert [r["from"]["username"] for r in _requests(w, w.bob)["incoming"]] == ["ada"]


def test_asking_someone_who_asked_you_makes_contacts_whatever_became_of_your_own_request(town):
    """ada asks bob; bob declines; ada withdraws; bob asks ada; ada asks bob: the two are contacts, both requests go,
    and bob is told his request was accepted."""
    w = town
    _ask(w, w.ada, "bob")
    req = _rows(w, "contact_requests", from_user_id=w.ada)[0]["id"]
    _answer(w, api.decline_contact_request, w.bob, req)
    _answer(w, api.withdraw_contact_request, w.ada, req)
    assert _ask(w, w.bob, "ada") == {"status": "sent"}
    assert [r["state"] for r in _rows(w, "contact_requests", from_user_id=w.bob)] == ["pending"]
    assert _ask(w, w.ada, "bob") == {"status": "sent"}
    assert len(_rows(w, "contacts")) == 1 and _rows(w, "contact_requests") == []
    assert _requests(w, w.ada) == {"incoming": [], "outgoing": []}
    assert _notices(w, w.bob)[-1][:2] == ("contact_accepted", "ada accepted your contact request")
    assert _notices(w, w.ada) == [], "bob's request's notice goes from ada's bell"


def test_a_request_answered_before_its_notice_was_written_leaves_none(town, monkeypatch):
    """Two people ask each other at once: ada's request is there, bob's answers it, and only then ada's writes its
    notice. It stayed in bob's bell, of a request that was gone."""
    w = town
    write, asks = api._notify_users, []

    def later(user_ids, ntype, *a, **k):
        if ntype == C.NOTICE_REQUEST and not asks:
            asks.append(_ask(w, w.bob, "ada"))
        return write(user_ids, ntype, *a, **k)
    monkeypatch.setattr(api, "_notify_users", later)
    assert _ask(w, w.ada, "bob") == {"status": "sent"} and asks == [{"status": "sent"}]
    assert len(_rows(w, "contacts")) == 1 and _rows(w, "contact_requests") == []
    assert _notices(w, w.bob) == [] and [n[0] for n in _notices(w, w.ada)] == ["contact_accepted"]


def test_a_decline_or_a_withdrawal_that_changes_nothing_answers_404_and_records_nothing(town, monkeypatch):
    w = town
    _ask(w, w.ada, "bob")
    req = _rows(w, "contact_requests", from_user_id=w.ada)[0]["id"]
    assert _answer(w, api.decline_contact_request, w.bob, req) == {"status": "declined"}
    assert _refused(lambda: _answer(w, api.decline_contact_request, w.bob, req)) == (404, "No such contact request.")
    assert _answer(w, api.withdraw_contact_request, w.ada, req) == {"status": "withdrawn"}
    assert _refused(lambda: _answer(w, api.withdraw_contact_request, w.ada, req)) == (404, "No such contact request.")
    assert len(_rows(w, "audit_logs", action="contact_request_declined")) == 1
    assert len(_rows(w, "audit_logs", action="contact_request_withdrawn")) == 1
    # Answered meanwhile: the read found it, the conditional statement changes nothing, and nothing is recorded.
    _ask(w, w.cy, "dee")
    other = _rows(w, "contact_requests", from_user_id=w.cy)[0]
    found = SimpleNamespace(from_user_id=w.cy)
    _answer(w, api.accept_contact_request, w.dee, other["id"])
    monkeypatch.setattr(C, "_incoming", lambda db, me_id, request_id, states: found)
    monkeypatch.setattr(C, "_outgoing", lambda db, me_id, request_id: w.dee)
    assert _refused(lambda: _answer(w, api.decline_contact_request, w.dee, other["id"]))[0] == 404
    assert _refused(lambda: _answer(w, api.withdraw_contact_request, w.cy, other["id"]))[0] == 404
    assert len(_rows(w, "audit_logs", action="contact_request_declined")) == 1
    assert len(_rows(w, "audit_logs", action="contact_request_withdrawn")) == 1
    assert len(_rows(w, "contacts")) == 1


def test_a_suspended_account_answers_a_removal_and_a_withdrawal_as_one_that_is_gone(town):
    w = town
    _befriend(w, w.ada, w.cy)
    _ask(w, w.ada, "bob")
    req = _rows(w, "contact_requests", from_user_id=w.ada)[0]["id"]
    _own(w, w.bob, is_active=False)
    _own(w, w.cy, is_active=False)
    gone_remove = _refused(lambda: _call(w, api.remove_contact, w.ada, request=_req(), user_id=w.cy))
    gone_withdraw = _refused(lambda: _answer(w, api.withdraw_contact_request, w.ada, req))
    assert gone_remove == (404, "No such contact.") and gone_withdraw == (404, "No such contact request.")
    assert len(_rows(w, "contacts")) == 1 and _rows(w, "contact_requests")[0]["state"] == "pending", "kept"
    assert _rows(w, "audit_logs", action="contact_removed") == []
    assert _rows(w, "audit_logs", action="contact_request_withdrawn") == []
    # The same answers as for a contact and a request that do not exist.
    assert _refused(lambda: _call(w, api.remove_contact, w.ada, request=_req(), user_id=w.dee)) == gone_remove
    assert _refused(lambda: _answer(w, api.withdraw_contact_request, w.ada, uuid.uuid4())) == gone_withdraw
    _own(w, w.bob, is_active=True)
    _own(w, w.cy, is_active=True)
    assert _call(w, api.remove_contact, w.ada, request=_req(), user_id=w.cy) == {"status": "removed"}
    assert _answer(w, api.withdraw_contact_request, w.ada, req) == {"status": "withdrawn"}


def test_suggestions_leave_out_an_external_contact_as_the_exact_lookup_does(town):
    w = town
    _vault(w, w.bob, "Bob's")
    _policy(w, directory_discovery="exact_username")
    cyan = _person(w, "cyan")
    _befriend(w, w.bob, w.cy)
    _befriend(w, w.bob, cyan)
    assert _names(_search(w, w.bob, "cy")) == ["cy", "cyan"]
    _own(w, cyan, role=m.RoleEnum.EXTERNAL)
    assert _names(_search(w, w.bob, "cy")) == ["cy"] and _search(w, w.bob, "cyan") == []
    _own(w, cyan, role=m.RoleEnum.USER, is_active=False)
    assert _names(_search(w, w.bob, "cy")) == ["cy"], "nor a suspended one"


def test_under_exact_username_group_id_narrows_as_under_prefix(town):
    w = town
    _vault(w, w.bob, "Bob's")
    g, h = _insert(w, "groups", name="G"), _insert(w, "groups", name="H")
    for user, group in ((w.bob, g), (w.ada, g), (w.dee, h), (w.cy, h)):
        _insert(w, "user_groups", user_id=user, group_id=group, group_role="member")
    _befriend(w, w.bob, w.cy)
    _policy(w, directory_discovery="exact_username")
    assert _names(_search(w, w.bob, "dee")) == ["dee"], "no group: found"
    assert _names(_search(w, w.bob, "ada", group_id=str(g))) == ["ada"]
    assert _search(w, w.bob, "dee", group_id=str(g)) == [], "not in the group"
    assert _search(w, w.bob, "dee", group_id=str(h)) == [], "a group bob is not in finds nothing"
    assert _search(w, w.bob, "cy", group_id=str(h)) == [], "nor a contact through it"
    assert _search(w, w.bob, "ada", group_id="not-a-uuid") == []


def test_the_prefix_search_takes_no_least_time_and_the_lookups_do(town, monkeypatch):
    w = town
    _vault(w, w.bob, "Bob's")
    waited = []

    async def wait(started):
        waited.append(started)
    monkeypatch.setattr(C, "answer_no_sooner", wait)
    _search(w, w.bob, "ad")
    assert waited == [], "prefix: as before"
    _policy(w, directory_discovery="exact_username")
    _search(w, w.bob, "ada")
    _lookup(w, w.bob, "ada")
    _ask(w, w.bob, "ada")
    assert len(waited) == 3


def test_a_search_under_exact_username_answers_nobody_and_hidden_alike_in_the_same_time(town, monkeypatch):
    w = town
    _vault(w, w.ada, "Ada's")
    _policy(w, directory_discovery="exact_username")
    _out, first = _alike_in_time(w, "GET", "/users/search", lambda name: (b"", b"q=" + name.encode()), monkeypatch)
    assert first.answer[0] == 200 and first.answer[2] == b"[]"
    assert any("users.username = " in s for s in first.statements), "the one statement ran"
    with _signed_in(w, w.ada):
        status, _headers, body, _took = _asgi("GET", "/users/search", b"", b"q=bob")
    assert status == 200 and b'"bob"' in body


def test_the_administrations_directory_leaves_external_accounts_out_before_its_page(town):
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    for n in range(3):
        _person(w, f"zzi{n}")
    for n in range(12):
        _person(w, f"zze{n:02d}", role=m.RoleEnum.EXTERNAL)          # made later: first in the newest-first page

    def listed(**kw):
        with w.factory() as db:
            answer = run_coroutine(_raw(um.list_users)(request=_req(), search="zz", role=None, is_active=True,
                                                       is_locked=None, skip=0, limit=10,
                                                       current_user=db.get(m.User, root), db=db, **kw))
        return sorted(r["username"] for r in json.loads(answer.body))
    assert listed(internal_only=True) == ["zzi0", "zzi1", "zzi2"]
    control = listed(internal_only=False)
    assert len(control) == 10 and all(n.startswith("zze") for n in control), "the control: externals fill the page"
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    helper = js[js.index("async function _adminUserRows"):]
    assert "internal_only=true" in helper[:600]


def test_an_invitations_own_username_sent_back_is_no_choice(world, capsys, monkeypatch):
    w = world
    named = _invite(capsys, "--username", "carol", email="carol@example.com")
    _accepting(monkeypatch, invitations_on=True)
    assert _accept_as(w, named["token"], username="carol") == {"ok": True, "username": "carol"}
    drawn = _invite(capsys, email="second@example.com")
    assert _accept_as(w, drawn["token"], username=drawn["username"]) == {"ok": True, "username": drawn["username"]}
    assert _rows(w, "audit_logs", action="account_invitation_accept_failed") == []


def test_a_providers_start_takes_the_invitations_own_username_as_no_choice(monkeypatch):
    from test_sso_resolution import Resolving
    from test_sso_sign_in import _provider, _user
    root, p = _user("root", role="admin"), _provider()
    h = Resolving(monkeypatch, [root], [p])
    token, inv = h.invite(username="named-one", created_by=root.id)
    status, out = h.start(p, invitation=token, username="named-one")
    assert status == 200, out
    _state, record = h.state_of(out["authorization_url"])
    assert record["extras"] == {"invitation_id": str(inv.id)}


def test_the_erase_covers_contacts_and_requests_and_routes_are_the_peoples_own():
    assert person_erase.COVERAGE["contacts"] == person_erase.DELETED
    assert person_erase.COVERAGE["contact_requests"] == person_erase.DELETED
    for route in ("GET /account/privacy", "PUT /account/privacy", "GET /discovery-policy", "GET /contacts",
                  "GET /contacts/lookup", "DELETE /contacts/{user_id}", "GET /contacts/requests",
                  "POST /contacts/requests", "POST /contacts/requests/{request_id}/accept",
                  "POST /contacts/requests/{request_id}/decline", "DELETE /contacts/requests/{request_id}"):
        assert surfaces.ROUTES[route] == surfaces.USER, route
    from app.core import audit_catalog
    for action, category in (("contact_request_sent", "shares"), ("contact_request_accepted", "shares"),
                             ("contact_request_declined", "shares"), ("contact_request_withdrawn", "shares"),
                             ("contact_removed", "shares"), ("privacy_changed", "accounts")):
        assert audit_catalog.lookup(action).category == category, action


def test_the_pair_takes_its_turn_on_postgres_only():
    calls = []

    class Bound:
        dialect = SimpleNamespace(name="postgresql")

    class Db:
        def get_bind(self):
            return Bound()

        def execute(self, statement, params):
            calls.append((str(statement), params))
    a, b = uuid.uuid4(), uuid.uuid4()
    C.take_pair_turn(Db(), a, b)
    C.take_pair_turn(Db(), b, a)
    first, second = C.ordered(a, b)
    assert calls == [("SELECT pg_advisory_xact_lock(:c, hashtext(:k))", {"c": C.PAIR_LOCK, "k": f"{first}:{second}"})] * 2
    assert C.PAIR_LOCK == 0x6374


# --------------------------------------------------------------------------- the administration's pickers

def test_the_administrations_pickers_use_the_administrators_directory(town):
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    helper = js[js.index("async function _adminUserRows"):]
    assert "'/api/user-management/users?' + (everyone ? '' : 'is_active=true&internal_only=true&')" in helper[:600]
    search = js[js.index("async function _adminUserSearch"):]
    assert "Array.from(await _adminUserRows(q, limit), " in search[:200], "the pickers' search: active, internal"
    for picker, asks in (("_tagUserSearch[kind] = People.search(", "ask: _adminUserSearch,"),
                         ("_testUserSearch = People.search(", "ask: _adminUserSearch,"),
                         ("_sendTo = People.choice(", "ask: peopleWithAnAddress,")):
        assert asks in js[js.index(picker):][:300], picker
    assert "return (await _adminUserRows(text, SEND_USERS_PAGE, { everyone: true }))" in js
    # The directory they use finds people whatever the deployment's discovery policy.
    w = town
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _policy(w, directory_discovery="off")
    _own(w, w.ada, findable_by="nobody")
    with w.factory() as db:
        answer = run_coroutine(_raw(um.list_users)(request=_req(), search="ad", role=None, is_active=True,
                                                   is_locked=None, skip=0, limit=10, current_user=db.get(m.User, root),
                                                   db=db))
    rows = json.loads(answer.body)
    assert sorted(r["username"] for r in rows) == ["Ada", "ada"]


# --------------------------------------------------------------------------- the username an invitation leaves to the person

def _accept_as(w, token, username=None, email=None):
    with w.factory() as db:
        return run_coroutine(api.accept_invite(
            token=token, payload=api.InviteAccept(password=PASSWORD, email=email, username=username),
            request=SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9")), db=db))


def _invite(capsys, *extra, email="newbie@example.com"):
    return _host(capsys, "invite", "--email", email, "--ttl-hours", "24", *extra)[0]


def test_an_invitation_with_a_drawn_username_lets_the_person_choose_theirs(world, capsys, monkeypatch):
    w = world
    made = _invite(capsys)
    (row,) = _rows(w, "account_invitations")
    assert row["username_drawn"] is True and made["username"].startswith("user-")
    _accepting(monkeypatch, invitations_on=False)
    with w.factory() as db:
        shown = run_coroutine(api.get_invite(token=made["token"], request=SimpleNamespace(headers={}, client=None),
                                             db=db))
    assert shown["username_choosable"] is True and shown["username"] == made["username"]
    assert _accept_as(w, made["token"], username="Newbie") == {"ok": True, "username": "Newbie"}
    (user,) = _rows(w, "users", username="Newbie")
    assert user["email"] == "newbie@example.com" and _rows(w, "users", username=made["username"]) == []
    (accepted,) = _rows(w, "audit_logs", action="account_invitation_accepted")
    assert accepted["details"]["username"] == "Newbie"
    # None chosen: the drawn one stays.
    other = _invite(capsys, email="second@example.com")
    assert _accept_as(w, other["token"]) == {"ok": True, "username": other["username"]}


def test_a_chosen_username_is_refused_when_taken_or_for_an_invitation_that_names_one(world, capsys, monkeypatch):
    w = world
    _person(w, "bob", email="bob@example.com")
    drawn = _invite(capsys)
    named = _invite(capsys, "--username", "carol", email="carol@example.com")
    waiting = _invite(capsys, "--username", "dora", email="dora@example.com")
    assert _rows(w, "account_invitations", username="carol")[0]["username_drawn"] is None
    _accepting(monkeypatch, invitations_on=True)
    # An account's username, in any case; another invitation still waiting holds its name too.
    for chosen in ("bob", "dora"):
        with pytest.raises(api.HTTPException) as refused:
            _accept_as(w, drawn["token"], username=chosen)
        assert (refused.value.status_code, refused.value.detail) == (400, "That username is already taken."), chosen
    with pytest.raises(api.HTTPException) as refused:
        _accept_as(w, named["token"], username="caroline")
    assert (refused.value.status_code, refused.value.detail) == (
        400, "This invitation's username is set: it cannot be chosen.")
    reasons = [r["details"]["reason"] for r in _rows(w, "audit_logs", action="account_invitation_accept_failed")]
    assert reasons == ["username_taken", "username_taken", "username_not_choosable"]
    assert {u["username"] for u in _rows(w, "users")} == {"bob"}, "nothing made"
    # A name that does not read as a username is refused by the acceptance's own form, as sign-up's.
    from pydantic import ValidationError
    for bad in ("ab", "a@b", "erased-1234abcd", "x" * 51, "tab\there", "<b>"):
        with pytest.raises(ValidationError):
            api.InviteAccept(password=PASSWORD, username=bad)
        with pytest.raises(ValidationError):
            api.SignupRequest(username=bad, password=PASSWORD)
    # In any case: "Bob" would read as bob's, so it is taken too, and so is "DORA", the name of an invitation still
    # waiting (app/core/username_identity.py).
    with w.factory() as db:
        inv = db.query(m.AccountInvitation).filter(m.AccountInvitation.username == drawn["username"]).first()
        assert api._chosen_username_refusal(db, inv, "bob") == "username_taken"
        assert api._chosen_username_refusal(db, inv, "Bob") == "username_taken"
        assert api._chosen_username_refusal(db, inv, "DORA") == "username_taken"
        assert api._chosen_username_refusal(db, inv, "fresh") is None
        # A name that is an account's address is refused as a taken one is, and counted as one (the form refuses
        # "@", so only a caller that skips it reaches this). Mutation: that refusal left out of the count, caught below.
        assert api._chosen_username_answer(db, inv, "bob@example.com", at=api.CHOSEN_AT_ACCEPTANCE) == (
            "username_email_conflict")
    # Each name refused as taken is counted on its invitation; a set username's refusal says nothing of a name, and
    # is not.
    assert _rows(w, "account_invitations", username=drawn["username"])[0]["username_refusals"] == 3
    assert _rows(w, "account_invitations", username="carol")[0]["username_refusals"] == 0
    # Under the limit (test_a_chosen_username_closes_after_five_refused_as_taken) the invitation still stands and
    # takes a free name, and its own name is the person's when they choose none.
    assert _accept_as(w, drawn["token"], username="fresh") == {"ok": True, "username": "fresh"}
    assert _accept_as(w, named["token"]) == {"ok": True, "username": "carol"}


CLOSED_WORDS = "This invitation's username can no longer be chosen: accept it with the username it shows."
FIVE_TAKEN = ("bob", "cat", "dan", "eve", "fay")


def _not_looked_up(*_args, **_kwargs):
    raise AssertionError("a chosen name was looked up after the choice had closed")


def test_a_chosen_username_closes_after_five_refused_as_taken(world, capsys, monkeypatch):
    """Each refusal of a chosen name as taken tells the invitation's holder that the name is in use, which the
    deployment tells nobody else without an account. After five, the invitation takes no chosen name: a free name is
    answered as a taken one is, in words that say why, without the name being looked up, and the drawn name still
    accepts it. Four leave the choice open. A free name makes the account and uses the invitation up, so only a name
    refused as taken is counted here. Mutations: the closed check dropped: the free name is accepted; the name looked
    up before the closed answer, counted or not: the lookup raises; each caught."""
    w = world
    assert api.CHOSEN_USERNAME_REFUSALS_MAX == 5
    for name in FIVE_TAKEN:
        _person(w, name, email=f"{name}@example.com")
    closing = _invite(capsys)
    staying = _invite(capsys, email="second@example.com")
    _accepting(monkeypatch, invitations_on=False)
    for token, names in ((closing["token"], FIVE_TAKEN), (staying["token"], FIVE_TAKEN[:4])):
        for name in names:
            with pytest.raises(api.HTTPException) as refused:
                _accept_as(w, token, username=name)
            assert (refused.value.status_code, refused.value.detail) == (400, "That username is already taken."), name
    counts = {r["username"]: r["username_refusals"] for r in _rows(w, "account_invitations")}
    assert counts == {closing["username"]: 5, staying["username"]: 4}
    # Closed: a free name and a taken one get the same answer, neither is looked up, and neither is counted.
    with monkeypatch.context() as spy:
        spy.setattr(api, "_chosen_username_refusal", _not_looked_up)
        for name in ("free-name", "bob"):
            with pytest.raises(api.HTTPException) as refused:
                _accept_as(w, closing["token"], username=name)
            assert (refused.value.status_code, refused.value.detail) == (400, CLOSED_WORDS), name
    assert _rows(w, "account_invitations", username=closing["username"])[0]["username_refusals"] == 5
    reasons = [r["details"]["reason"] for r in _rows(w, "audit_logs", action="account_invitation_accept_failed")]
    assert reasons == ["username_taken"] * 9 + ["username_choice_closed"] * 2
    assert {u["username"] for u in _rows(w, "users")} == set(FIVE_TAKEN), "nothing made"
    # The page is told: the closed invitation shows its drawn name with no choice; the other still offers one.
    with w.factory() as db:
        shown = [run_coroutine(api.get_invite(token=t, request=SimpleNamespace(headers={}, client=None), db=db))
                 for t in (closing["token"], staying["token"])]
    assert [(s["username"], s["username_choosable"]) for s in shown] == [
        (closing["username"], False), (staying["username"], True)]
    # Four refusals: a free name is still the person's.
    assert _accept_as(w, staying["token"], username="free-name") == {"ok": True, "username": "free-name"}
    # Closed, the invitation is accepted with its drawn name, sent back as it was shown.
    assert _accept_as(w, closing["token"], username=closing["username"]) == {
        "ok": True, "username": closing["username"]}
    (made,) = _rows(w, "users", username=closing["username"])
    assert made["email"] == "newbie@example.com"


def _committed_before_rolled_back(log):
    """Whether the first count of a chosen name in ``log`` was committed before a rollback that followed it."""
    from app.core.models import AccountInvitation
    i = log.index(("update", AccountInvitation, 1))
    ends = [entry for entry in log[i + 1:] if entry in (("commit",), ("rollback",))]
    return ends[:1] == [("commit",)]


def test_a_chosen_username_closes_through_a_provider_too(monkeypatch):
    """At a provider's start every name tried is counted on the invitation, free or taken, before the provider is
    asked: a free one is answered with the provider's address and uses nothing up, so it says as much as a refusal
    does. After five the start answers any name with the closed reason and the acceptance's words, without looking it
    up, and the invitation is still accepted through the provider with its drawn name. A name its start counted is
    judged again at the completion whatever the count says by then, so the fifth start, which closes the choice,
    still completes with its name; it is refused there if it was taken meanwhile: counted too, in a statement
    committed before the completion's own rollback. The name the completion judges is the one the start kept in the
    sign-in state on the server (the callback reads it from there into the handover, and the finish from the
    handover), never anything the browser sends at the completion: a username sent with the callback or the finish
    is ignored. Mutations: the closed check dropped: a free name's start is answered with a provider's address; the
    name looked up before the closed answer: the lookup raises; only names refused as taken counted at the start: five
    free names leave the choice open; the count's own commit dropped: the completion's rollback comes first; each
    caught."""
    from urllib.parse import parse_qs
    from test_sso_resolution import Resolving, _accept as sso_accept
    from test_sso_sign_in import _call as sso_call, _provider, _user
    from app.core.models import User
    from app.services import sso_sign_in as sso
    root, p = _user("root", role="admin"), _provider()
    h = Resolving(monkeypatch, [root] + [_user(n) for n in FIVE_TAKEN], [p])
    assert sso.REASON_TEXTS[sso.USERNAME_CHOICE_CLOSED] == api.CHOSEN_USERNAME_WORDS["username_choice_closed"]
    closed = {"reason": "username_choice_closed", "message": CLOSED_WORDS}
    # Five taken names: each refused and counted.
    token, inv = h.invite(username="user-0a1b2c3d", username_drawn=True, created_by=root.id)
    for name in FIVE_TAKEN:
        status, out = h.start(p, invitation=token, username=name)
        assert status == 409 and out["detail"]["reason"] == "username_taken", (name, out)
    assert inv.username_refusals == 5
    # Five free names: each answered with the provider's address, and counted all the same.
    free_token, free_inv = h.invite(username="user-11223344", username_drawn=True, created_by=root.id)
    for n in range(1, 6):
        status, out = h.start(p, invitation=free_token, username=f"free-{n}")
        assert status == 200 and free_inv.username_refusals == n, (n, out)
    # Closed: any name, free or taken, gets the same answer, is not looked up, and is not counted.
    with monkeypatch.context() as spy:
        spy.setattr(api, "_chosen_username_refusal", _not_looked_up)
        for t in (token, free_token):
            for name in ("free-6", "bob"):
                status, out = h.start(p, invitation=t, username=name)
                assert status == 409 and out["detail"] == closed, (name, out)
    assert (inv.username_refusals, free_inv.username_refusals) == (5, 5)
    # Closed, the invitation is accepted through the provider with its drawn name.
    _location, record, _done = sso_accept(h, p, free_token, sub="subject-9", email="closed@example.test")
    assert "username" not in record["extras"]
    assert len(h.users_named("user-11223344")) == 1 and h.users_named("free-5") == []
    # The fifth start closes the choice and still completes with its name; a sixth start is answered with the closed
    # words. A username the browser sends at the callback or the finish is ignored.
    late_token, late = h.invite(username="user-55667788", username_drawn=True, created_by=root.id,
                                username_refusals=4)
    status, out = h.start(p, invitation=late_token, username="later")
    assert status == 200 and late.username_refusals == 5, out
    state, record = h.state_of(out["authorization_url"])
    assert record["extras"]["username"] == "later", "kept in the sign-in state on the server"
    status, out = h.start(p, invitation=late_token, username="other")          # another tab: the sixth, closed
    assert status == 409 and out["detail"] == closed, out
    h.claims_override = {"sub": "subject-10", "email": "later@example.test"}
    status, location, _ = h.callback(p, state, username="hijack")
    assert status == 302 and location.startswith("/#sso="), location
    code = parse_qs(location.split("#", 1)[1])["sso"][0]
    status, body, _ = sso_call(h.S, "POST", "/auth/finish",
                               {"code": code, "verifier": "tab-verifier", "username": "hijack"},
                               h.sent(**{"X-DV-Client": "page"}))
    assert status == 200, body
    assert len(h.users_named("later")) == 1 and h.users_named("user-55667788") == [] and late.username_refusals == 5
    assert h.users_named("hijack") == [] and h.users_named("other") == []
    # Taken while the person was at the provider: refused at the callback, and counted in a statement committed
    # before the callback's rollback.
    cb_token, cb_inv = h.invite(username="user-99aabbcc", username_drawn=True, created_by=root.id)
    status, out = h.start(p, invitation=cb_token, username="soon-taken")
    assert status == 200 and cb_inv.username_refusals == 1, out
    state, _record = h.state_of(out["authorization_url"])
    h.db.rows_of(User).append(_user("soon-taken"))
    since = len(h.db.log)
    h.claims_override = {"sub": "subject-11", "email": "soon@example.test"}
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.endswith("sso-error=username_taken"), location
    assert cb_inv.username_refusals == 2 and _committed_before_rolled_back(h.db.log[since:]), h.db.log[since:]
    # Taken after the callback, before the account is made: refused at the finish, counted and committed so too.
    fin_token, fin_inv = h.invite(username="user-ddeeff00", username_drawn=True, created_by=root.id)
    status, out = h.start(p, invitation=fin_token, username="taken-late")
    assert status == 200 and fin_inv.username_refusals == 1, out
    state, _record = h.state_of(out["authorization_url"])
    h.claims_override = {"sub": "subject-12", "email": "taken-late@example.test"}
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.startswith("/#sso="), location
    h.db.rows_of(User).append(_user("taken-late", email="someone-else@example.test"))
    since = len(h.db.log)
    status, body = h.finish(location)
    assert status == 409 and body["detail"]["reason"] == "username_taken", body
    assert fin_inv.username_refusals == 2 and _committed_before_rolled_back(h.db.log[since:]), h.db.log[since:]
    assert h.users_named("user-ddeeff00") == [] and len(h.users_named("taken-late")) == 1
    # An invitation whose count is not set (a row from before the column) counts up from nothing.
    null_token, null_inv = h.invite(username="user-0f0f0f0f", username_drawn=True, created_by=root.id,
                                    username_refusals=None)
    status, out = h.start(p, invitation=null_token, username="bob")
    assert status == 409 and null_inv.username_refusals == 1, out


def test_a_chosen_username_that_only_reads_as_another_is_refused_and_makes_nothing(world, capsys, monkeypatch):
    """A name such as " bob" beside "bob": the contacts page and a contact request's notice show both as "bob".
    The acceptance refuses such a name rather than trimming it, nothing is made, and the invitation still stands."""
    from pydantic import ValidationError
    w = world
    _person(w, "bob", email="bob@example.com")
    drawn = _invite(capsys)
    _accepting(monkeypatch, invitations_on=True)
    for chosen in (" bob", "bob ", chr(0xa0) + "bob", "bo" + chr(0x2009) + "b"):
        with pytest.raises(ValidationError):
            _accept_as(w, drawn["token"], username=chosen)
    assert {u["username"] for u in _rows(w, "users")} == {"bob"}, "nothing made"
    (still,) = _rows(w, "account_invitations", username=drawn["username"])
    assert still["accepted_at"] is None, "the invitation still stands"
    assert _accept_as(w, drawn["token"], username="bob smith") == {"ok": True, "username": "bob smith"}


def test_two_acceptances_racing_for_one_chosen_name_make_one_account(world, capsys, monkeypatch):
    """The interleaving forced: the second acceptance's check ran before the first committed (the name looked free), so
    the users table's unique name refuses its account when it is written. It is told sign-up's words for that race,
    nothing is made, and its invitation still stands."""
    w = world
    first, second = _invite(capsys), _invite(capsys, email="second@example.com")
    _accepting(monkeypatch, invitations_on=False)
    assert _accept_as(w, first["token"], username="wanted") == {"ok": True, "username": "wanted"}
    monkeypatch.setattr(api, "_chosen_username_refusal", lambda db, inv, chosen: None)
    with pytest.raises(api.HTTPException) as refused:
        _accept_as(w, second["token"], username="wanted")
    assert (refused.value.status_code, refused.value.detail) == (400, "That username or email is already in use.")
    assert f'detail="{api.CHOSEN_USERNAME_RACE_WORDS}"' in inspect.getsource(api._self_signup), \
        "the words sign-up says for the same race"
    assert len(_rows(w, "users", username="wanted")) == 1
    assert _rows(w, "users", username=second["username"]) == []
    (still,) = _rows(w, "account_invitations", username=second["username"])
    assert still["accepted_at"] is None, "the invitation still stands"
    assert _accept_as(w, second["token"], username="other") == {"ok": True, "username": "other"}


def test_another_conflict_at_the_same_moment_is_not_said_as_a_taken_username(world, capsys, monkeypatch):
    """The address taken meanwhile, not the name: the acceptance's own answer (409), not the username race's words."""
    import app.core.email_identity as email_identity
    w = world
    drawn = _invite(capsys, email="taken@example.com")
    _person(w, "bob", email="taken@example.com")      # the address taken after the invitation was made
    _accepting(monkeypatch, invitations_on=False)
    monkeypatch.setattr(email_identity, "email_in_use", lambda db, address, **kw: False)   # its check ran first
    with pytest.raises(api.HTTPException) as refused:
        _accept_as(w, drawn["token"], username="freename")
    assert (refused.value.status_code, refused.value.detail) == (409, "This invitation cannot be completed.")


def test_a_username_is_chosen_through_a_provider_too(monkeypatch):
    from test_sso_resolution import Resolving, _accept as sso_accept
    from test_sso_sign_in import _provider, _user
    root, p = _user("root", role="admin"), _provider()
    h = Resolving(monkeypatch, [root, _user("taken")], [p])
    token, inv = h.invite(username="user-0a1b2c3d", username_drawn=True, created_by=root.id)
    # Taken, said before the person goes to the provider; the start says why.
    status, out = h.start(p, invitation=token, username="taken")
    assert status == 409 and out["detail"]["reason"] == "username_taken"
    status, out = h.start(p, username="anyone")
    assert status == 400, "a username only with an invitation"
    # Chosen: carried through the provider's round trip, and the account is made with it.
    body = {"invitation": token, "username": "chosen"}
    status, out = h.start(p, **body)
    assert status == 200, out
    state, record = h.state_of(out["authorization_url"])
    assert record["extras"] == {"invitation_id": str(inv.id), "username": "chosen"}
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.startswith("/#sso=")
    status, done = h.finish(location)
    assert status == 200, done
    assert len(h.users_named("chosen")) == 1 and h.users_named("user-0a1b2c3d") == []
    # Taken meanwhile: judged again when the account is made, and nothing is made.
    token2, _inv2 = h.invite(username="user-99887766", username_drawn=True, created_by=root.id)
    status, out = h.start(p, invitation=token2, username="late")
    assert status == 200, out
    state, _record = h.state_of(out["authorization_url"])
    h.claims_override = {"sub": "subject-2", "email": "late@example.test"}       # another person at the provider
    status, location, _ = h.callback(p, state)
    assert status == 302 and location.startswith("/#sso="), location
    h.db.rows_of(m.User).append(_user("late"))
    status, done = h.finish(location)
    assert status == 409 and done["detail"]["reason"] == "username_taken"
    assert h.users_named("user-99887766") == [] and len(h.users_named("late")) == 1
    # An invitation whose username was named refuses one, through a provider as with a password.
    token3, _inv3 = h.invite(username="named-one", created_by=root.id)
    status, out = h.start(p, invitation=token3, username="other")
    assert status == 409 and out["detail"]["reason"] == "username_not_choosable"
    _location, _record, done = sso_accept(h, p, token3, sub="subject-3", email="named@example.test")
    assert len(h.users_named("named-one")) == 1
