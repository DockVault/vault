"""A sign-in through a provider that the browser makes by itself, on the server (app/services/quiet_sign_in.py and its
routes in app/api/sso_router.py): what a signed-in page is given to keep and who is given nothing, the start that asks
the provider to show nothing, the one person it lets in, and what a "no" leaves behind, which is nothing. Through the
ASGI app, against the provider of tests/test_sso_sign_in.py. Offline."""
import json
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest

from test_sso_identities_list import _signed_in_through
from test_sso_providers_routes import Admin
from test_sso_sign_in import ISSUER, Harness, _call, _claims, _h, _identity, _provider, _user
from test_sso_state import FakeRedis, _mod

pytestmark = pytest.mark.unit

ON = {"sso_quiet_sign_in": True}
SILENT = "/#sso-quiet=no"
SIGN_IN = "the-sign-in"


def _world(monkeypatch, *, user=None, policy=ON, provider=None, others=(), identity=None, **more):
    alice = user or _user()
    p = provider or _provider(policy=dict(policy))
    mine = identity or _identity(alice, p, email_at_link="alice@example.test")
    h = Harness(monkeypatch, [alice, *(u for u, _ in others)], [p], identities=[mine, *(i for _, i in others)], **more)
    _signed_in_through(h, alice, p, mine.subject)
    h.session_claims.update(idp=str(p.id), sign_in_id=SIGN_IN)
    return h, p, alice, mine


def _kept(h):
    """What the signed-in page is given to keep."""
    status, out, _ = _call(h.S, "GET", "/auth/sso/quiet")
    assert status == 200, out
    return out


def _start(h, provider, note, verifier="tab-verifier", **body):
    status, out, headers = _call(h.S, "POST", f"/auth/sso/{provider.id}/quiet",
                                 {"verifier_hash": _h(verifier), "note": note, **body}, h.sent())
    h.keep(headers)
    return status, out


def _started(h, provider, **body):
    status, out = _start(h, provider, _kept(h)["note"], **body)
    assert status == 200, out
    return h.state_of(out["authorization_url"])[0], out["authorization_url"]


def _finish(h, location, verifier="tab-verifier", at="/auth/sso/quiet/finish"):
    code = parse_qs(location.split("#", 1)[1])["sso"][0]
    status, body, headers = _call(h.S, "POST", at, {"code": code, "verifier": verifier}, h.sent(**{"X-DV-Client": "page"}))
    return status, body, headers.get("set-cookie", "").partition(";")[0].partition("=")


def _states(h):
    return [key for key in h.redis.rows if key.startswith("sso:state:")]


def _codes(h):
    return [key for key in h.redis.rows if key.startswith("signin:code:")]


# --------------------------------------------------------------------------- the whole way

def test_the_person_the_provider_still_knows_comes_in_with_nothing_pressed(monkeypatch):
    h, p, alice, mine = _world(monkeypatch)
    kept = _kept(h)
    assert set(kept) == {"provider", "label", "note"} and kept["provider"] == str(p.id)
    assert kept["label"] == "Sign in with Contoso"
    state, url = _started(h, p, return_to="#notes")
    q = parse_qs(urlsplit(url).query)
    assert q["prompt"] == ["none"] and "max_age" not in q                    # the provider shows nothing
    assert q["login_hint"] == ["alice@example.test"]                          # and is told who is meant
    record = json.loads(h.redis.rows["sso:state:" + state])
    assert record["purpose"] == "quiet" and record["client_ip"] == "203.0.113.9"
    status, location, _ = h.callback(p, state, iss=ISSUER)
    assert status == 302 and location.startswith("/#sso=") and "return_to=notes" in location, location
    status, body, (cookie, _, token) = _finish(h, location)
    assert status == 200 and "dv_session" in cookie and "access_token" not in body, body
    claims = _claims(token)
    assert claims["sub"] == str(alice.id) and claims["idp"] == str(p.id) and claims["amr"] == []
    assert abs(int(claims["auth_time"]) - time.time()) <= 60                  # a sign-in of now, with its own limit
    assert ("login_success", "alice", []) in h.audits and mine.last_sign_in_at is not None


def test_the_code_belongs_to_the_browser_and_the_tab_that_asked(monkeypatch):
    h, p, *_ = _world(monkeypatch)
    state, _ = _started(h, p)
    mine, h.cookies = h.cookies, {}                                           # the callback in another browser
    assert h.callback(p, state)[1] == SILENT and not _codes(h) and h.token_calls == []
    h.cookies = mine
    state, _ = _started(h, p)
    location = h.callback(p, state)[1]
    assert location.startswith("/#sso=")
    assert _finish(h, location, verifier="another tab")[0] == 401


def test_each_of_the_two_finishes_takes_its_own_codes(monkeypatch):
    """The finish of a quiet sign-in has a wider limit than the one of a press, and is no way round it."""
    h, p, *_ = _world(monkeypatch)
    quiet = h.callback(p, _started(h, p)[0])[1]
    assert _finish(h, quiet, at="/auth/finish")[0] == 401
    pressed = h.callback(p, h.state_of(h.start(p)[1]["authorization_url"])[0])[1]
    assert _finish(h, pressed)[0] == 401
    assert _finish(h, h.callback(p, _started(h, p)[0])[1])[0] == 200


# --------------------------------------------------------------------------- who is given nothing to keep

@pytest.mark.parametrize("why", ["as shipped", "turned off", "administrator", "auditor", "temporary credential",
                                 "administration on demand", "a password's session", "provider off", "account off"])
def test_nothing_is_kept_where_it_is_not_offered(monkeypatch, why):
    from app.core import auditor_rights
    from app.services import sso_sign_in as sso
    alice = _user(role="admin" if why == "administrator" else "user", is_active=why != "account off")
    policy = {"as shipped": {}, "turned off": {"sso_quiet_sign_in": False}}.get(why, ON)
    h, p, alice, _ = _world(monkeypatch, user=alice, policy=policy)
    if why == "auditor":
        monkeypatch.setattr(auditor_rights, "open_grant", lambda db, user_id: object() if user_id == alice.id else None)
    if why == "temporary credential":
        alice._is_temp_session = True
    if why == "administration on demand":
        monkeypatch.setattr(sso, "at_the_administration", lambda: True)
    if why == "a password's session":
        h.session_claims = {"amr": ["pwd"]}
    if why == "provider off":
        p.state = "disabled"
    assert _kept(h) == {"provider": None}
    assert "quiet_sign_in" not in _session(h)                                 # and the page does not even ask


def _session(h):
    h.S.app.dependency_overrides[h.S.get_current_user] = lambda: h.current_user
    try:
        status, out, _ = _call(h.S, "GET", "/auth/session")
    finally:
        del h.S.app.dependency_overrides[h.S.get_current_user]
    assert status == 200, out
    return out


def test_the_session_says_whether_there_is_a_note_so_that_the_page_asks_only_then(monkeypatch):
    """The page asks for the session at every load, and for the note, which counts among the sign-in requests, only after
    a yes here."""
    h, p, *_ = _world(monkeypatch)
    assert _session(h)["quiet_sign_in"] is True
    p.policy = {}
    assert "quiet_sign_in" not in _session(h)


def test_the_switch_is_off_as_shipped_and_only_a_yes_turns_it_on(monkeypatch):
    from app.core import sso_policy
    assert sso_policy.DEFAULTS["sso_quiet_sign_in"] is False
    assert sso_policy.effective({})["sso_quiet_sign_in"] is False
    assert sso_policy.effective({"sso_quiet_sign_in": "yes"})["sso_quiet_sign_in"] is False


def test_the_identities_say_where_a_browser_signs_the_person_in(monkeypatch):
    h, p, *_ = _world(monkeypatch)
    listed = lambda: [i["signs_in_by_itself"] for i in _call(h.S, "GET", "/users/me/identities")[1]["identities"]]
    assert listed() == [True]
    p.policy = {}
    assert listed() == [False]


# --------------------------------------------------------------------------- a note that is good for nothing

NOT_NOW = {"reason": "not_by_itself", "message": "This browser cannot be signed in automatically. Sign in as you usually do."}


@pytest.mark.parametrize("since", ["switch off", "provider off", "made an administrator", "made an auditor", "account off",
                                   "account locked", "signed out everywhere", "unlinked", "linked to somebody else",
                                   "a month", "tampered", "another provider's", "no note at all", "administration"])
def test_a_note_good_for_nothing_is_one_answer_and_leaves_nothing(monkeypatch, since):
    """The page is told no more than that: whoever holds a copy of a note learns nothing about the account by it."""
    from app.core import auditor_rights
    from app.core.models import RoleEnum, User
    from app.services import quiet_sign_in, sso_sign_in as sso
    h, p, alice, mine = _world(monkeypatch)
    note = _kept(h)["note"]
    if since == "switch off":
        p.policy = {}
    elif since == "provider off":
        p.state = "disabled"
    elif since == "made an administrator":
        alice.role = RoleEnum.ADMIN
    elif since == "made an auditor":
        monkeypatch.setattr(auditor_rights, "open_grant", lambda db, user_id: object())
    elif since == "account off":
        alice.is_active = False
    elif since == "account locked":
        alice.is_locked = True
    elif since == "signed out everywhere":
        alice.sessions_ended += 1
    elif since == "unlinked":
        h.identities().clear()
    elif since == "linked to somebody else":
        bob = _user("bob")
        h.db.rows_of(User).append(bob)
        mine.user_id = bob.id
    elif since == "a month":
        note = quiet_sign_in.write(mine, alice, SIGN_IN, now=time.time() - quiet_sign_in.NOTE_SECONDS - 60)
    elif since == "tampered":
        alice.sessions_ended += 1                          # and the note made to say so: only its seal is wrong
        body, seal = note.split(".")
        other = json.loads(quiet_sign_in._from_b64(body))
        other["ended"] += 1
        note = quiet_sign_in._b64(json.dumps(other, separators=(",", ":")).encode()) + "." + seal
    elif since == "another provider's":
        q = _provider(name="fabrikam", policy=dict(ON))
        h.providers.append(q)
        note = quiet_sign_in.write(_identity(alice, q), alice, SIGN_IN)
    elif since == "no note at all":
        note = "x"
    elif since == "administration":
        monkeypatch.setattr(sso, "at_the_administration", lambda: True)
    h.audits.clear()
    status, out = _start(h, p, note)
    assert (status, out["detail"]) == (409, NOT_NOW)
    assert not _states(h) and h.audits == [] and h.notices == []


# --------------------------------------------------------------------------- "Sign out"

def _signs_out(h, monkeypatch, *, how="sign-out", keep_notices=False, **claims):
    """The person signs out of the session, at the vault, by the token ``claims`` describe."""
    payload = {"sub": "x", "session_token": "this-tab-token", "sign_in_id": SIGN_IN, "exp": int(time.time()) + 600,
               **{k: v for k, v in h.session_claims.items() if k == "idp"}, **claims}
    monkeypatch.setattr(h.S, "_end_web_session", lambda *a, **kw: (None, False))
    if how == "logout":
        monkeypatch.setattr(h.S, "verify_access_token", lambda token: payload)
        monkeypatch.setattr(h.S.AuditLogger, "log_logout", lambda *a, **kw: None, raising=False)
        monkeypatch.setitem(h.S.app.dependency_overrides, h.S.get_current_user, lambda: h.current_user)
        assert _call(h.S, "POST", "/api/logout", {}, {"Authorization": "Bearer x"})[0] == 200
    else:
        h.S._sign_out_session(h.db, None, payload, keep_notices=keep_notices)


@pytest.mark.parametrize("how", ["sign-out", "logout"])
def test_a_sign_out_ends_the_note_at_the_vault_whatever_the_browser_still_holds(monkeypatch, how):
    """A browser stopped in the seconds after the press comes back with the note it had before: it opens nothing."""
    h, p, *_ = _world(monkeypatch)
    note = _kept(h)["note"]
    _signs_out(h, monkeypatch, how=how)
    h.audits.clear()
    status, out = _start(h, p, note)
    assert (status, out["detail"]) == (409, NOT_NOW) and not _states(h) and h.audits == []
    assert min(ttl for key, ttl in h.redis.ttl.items() if key.startswith("sso:quiet-over:")) >= 30 * 86400
    # Another browser of the same person holds the note of another sign-in: a sign-out is of one browser.
    h.session_claims["sign_in_id"] = "in the other browser"
    assert _start(h, p, _kept(h)["note"])[0] == 200


def test_a_sign_out_during_a_sign_in_the_browser_makes_by_itself_ends_that_too(monkeypatch):
    h, p, *_ = _world(monkeypatch)
    state, _ = _started(h, p)
    _signs_out(h, monkeypatch)
    assert h.callback(p, state)[1] == SILENT and not _codes(h)
    h, p, *_ = _world(monkeypatch)
    location = h.callback(p, _started(h, p)[0])[1]
    _signs_out(h, monkeypatch)
    h.audits.clear()
    assert _finish(h, location)[0] == 401 and h.audits == []


def test_only_a_sign_out_somebody_asked_for_ends_the_note(monkeypatch):
    """A session that ran out, and one no provider's sign-in made, end nothing of it."""
    h, p, *_ = _world(monkeypatch)
    note = _kept(h)["note"]
    _signs_out(h, monkeypatch, keep_notices=True)
    _signs_out(h, monkeypatch, idp=None)
    _signs_out(h, monkeypatch, sign_in_id=None)
    assert not [key for key in h.redis.rows if key.startswith("sso:quiet-over:")]
    assert _start(h, p, note)[0] == 200


def test_a_note_brings_somebody_back_once(monkeypatch):
    """The sign-in that came of it has a note of its own. A browser that signed out of that one and comes back with what it
    held before both holds the first again, and signs nobody in with it."""
    h, p, *_ = _world(monkeypatch)
    note = _kept(h)["note"]
    status, out = _start(h, p, note)
    location = h.callback(p, h.state_of(out["authorization_url"])[0])[1]
    assert _start(h, p, note)[0] == 200                                       # until it has
    assert _finish(h, location)[0] == 200
    assert _start(h, p, note)[0] == 409


def test_a_cache_that_was_emptied_lets_no_note_from_before_in(monkeypatch):
    """What it held of the sign-outs went with it, so the person presses once. A note from after is as good as any."""
    from app.core import sso_state
    h, p, *_ = _world(monkeypatch)
    before = _kept(h)["note"]
    at = time.time()
    h.redis.rows.clear()
    monkeypatch.setattr(time, "time", lambda: at + 5)
    assert _start(h, p, before)[0] == 409
    monkeypatch.setattr(time, "time", lambda: at + 6)
    assert _start(h, p, _kept(h)["note"])[0] == 200
    assert float(h.redis.rows[sso_state.LOGGED_OUT_REACH_KEY]) == pytest.approx(at + 5, abs=1)


def test_a_cache_that_cannot_be_reached_starts_and_finishes_nothing(monkeypatch):
    """Whether the person signed out cannot be told then; the page shows its form, and an ordinary sign-in is as it was."""
    h, p, *_ = _world(monkeypatch)
    note = _kept(h)["note"]
    location = h.callback(p, _started(h, p)[0])[1]
    state, _ = _started(h, p)
    get, put = h.redis.get, h.redis.set

    def down(ask):
        def asked(key, *a, **kw):
            if key.startswith("sso:quiet-over:"):
                raise ConnectionError("down")
            return ask(key, *a, **kw)
        return asked
    monkeypatch.setattr(h.redis, "get", down(get))
    monkeypatch.setattr(h.redis, "set", down(put))
    h.audits.clear()
    assert _start(h, p, note)[0] == 503
    assert h.callback(p, state)[1] == SILENT
    assert _finish(h, location)[0] == 503
    assert h.audits == []
    _signs_out(h, monkeypatch)                                                # signs out all the same


def test_a_note_opens_nothing_by_itself(monkeypatch):
    """Somebody with a copy, in a browser the provider knows nobody in: the provider's no is all they get."""
    h, p, *_ = _world(monkeypatch)
    state, _ = _started(h, p)
    assert h.callback(p, state, code=None, error="login_required")[1] == SILENT
    assert not _codes(h) and h.token_calls == []


# --------------------------------------------------------------------------- the provider says no

@pytest.mark.parametrize("error", ["login_required", "interaction_required", "consent_required",
                                   "account_selection_required", "access_denied"])
def test_a_no_brings_the_ordinary_page_and_is_no_failed_sign_in(monkeypatch, error):
    h, p, alice, _ = _world(monkeypatch)
    state, _ = _started(h, p)
    h.audits.clear()
    status, location, _ = h.callback(p, state, code=None, error=error)
    assert status == 302 and location == SILENT                               # no reason, so no error to show
    assert h.audits == [] and h.notices == [] and h.emails == [] and alice.failed_login_attempts == 0
    assert not _states(h) and not _codes(h)


def test_an_error_nobody_of_ours_asked_for_is_recorded_as_before(monkeypatch):
    """The callback is public. A pressed sign-in's error keeps its reason and its row, and one without a state its
    answer: only the server's own record of the start makes a sign-in a quiet one, never the address."""
    h, p, *_ = _world(monkeypatch)
    state, _ = h.state_of(h.start(p)[1]["authorization_url"])
    h.audits.clear()
    assert h.callback(p, state, code=None, error="login_required", quiet="1")[1] == "/#sso-error=provider_error"
    (action, how, details), = h.audits
    assert action == "sso_sign_in_refused" and how == "failure" and details["reason"] == "provider_error"
    assert h.callback(p, "made-up", code=None, error="login_required")[1] == "/#sso-error=state_unknown"


def test_a_technical_refusal_is_recorded_and_not_as_a_failed_sign_in(monkeypatch):
    """A provider that answers with a token that does not hold is something an administrator looks for."""
    h, p, *_ = _world(monkeypatch)
    state, _ = _started(h, p)
    h.audits.clear()
    h.claims_override = {"aud": "another client"}
    assert h.callback(p, state)[1] == SILENT
    (action, _, details), = h.audits
    assert action == "sso_flow_refused" and details["purpose"] == "quiet" and details["reason"]


def test_an_account_turned_off_at_the_provider_gets_no_session(monkeypatch):
    """The provider refuses, in the way it does when nothing may be shown; the vault makes nothing of it either."""
    h, p, *_ = _world(monkeypatch)
    state, _ = _started(h, p)
    h.token_answer = {"error": "invalid_grant"}
    assert h.callback(p, state)[1] == SILENT and not _codes(h)


# --------------------------------------------------------------------------- only the one person

def _everything(rows):
    return [dict(vars(row)) for row in rows]


@pytest.mark.parametrize("colleague", ["with an account", "turned off here", "refused by the provider's rules",
                                       "with no account", "with the address of an account"])
def test_a_colleague_at_the_provider_is_not_let_in_and_nothing_is_written_about_them(monkeypatch, colleague):
    from app.core.models import User
    bob = _user("bob", is_active=colleague != "turned off here")
    p = _provider(policy={**ON, "sso_account_creation": "jit", "sso_link_by_email": True,
                          **({"sso_allowed_domains": ["example.test"], "sso_refusal_ends_access": True}
                             if colleague == "refused by the provider's rules" else {})})
    known = colleague in ("with an account", "turned off here", "refused by the provider's rules")
    others = [(bob, _identity(bob, p, subject="subject-2"))] if known else [(bob, None)]
    alice = _user()
    h = Harness(monkeypatch, [alice, bob], [p], identities=[_identity(alice, p), *(i for _, i in others if i)])
    _signed_in_through(h, alice, p, "subject-1")
    h.session_claims.update(idp=str(p.id), sign_in_id=SIGN_IN)
    state, _ = _started(h, p)
    address = {"with the address of an account": "bob@example.test",
               "refused by the provider's rules": "bob@elsewhere.test"}.get(colleague, "new@example.test")
    h.claims_override = {"sub": "subject-2", "email": address}
    h.audits.clear()
    people, identities = _everything(h.db.rows_of(User)), _everything(h.identities())
    assert h.callback(p, state)[1] == SILENT
    assert not _codes(h)                                                      # nobody came in
    assert _everything(h.db.rows_of(User)) == people and _everything(h.identities()) == identities
    assert h.audits == [] and h.notices == [] and h.emails == []


def test_what_changed_while_the_browser_was_at_the_provider_counts(monkeypatch):
    for change in ("signed out everywhere", "made an administrator", "switch off", "unlinked"):
        from app.core.models import RoleEnum
        h, p, alice, _ = _world(monkeypatch)
        state, _ = _started(h, p)
        if change == "signed out everywhere":
            alice.sessions_ended += 1
        elif change == "made an administrator":
            alice.role = RoleEnum.ADMIN
        elif change == "switch off":
            p.policy = {}
        else:
            h.identities().clear()
        assert h.callback(p, state)[1] == SILENT, change
        assert not _codes(h), change


@pytest.mark.parametrize("change", ["signed out everywhere", "made an administrator", "made an auditor", "switch off",
                                    "provider off", "account off", "unlinked", "linked to somebody else",
                                    "a code of an earlier release"])
def test_what_changed_until_the_page_finished_it_counts_and_nothing_is_said_of_it(monkeypatch, change):
    """A minute lies between the provider's answer and the page that finishes. Nobody pressed anything: a refusal there is
    no failed sign-in of the account, and somebody made an administrator is not asked for a password."""
    from app.core import auditor_rights
    from app.core.models import PendingLogin, RoleEnum, User
    h, p, alice, mine = _world(monkeypatch)
    location = h.callback(p, _started(h, p)[0])[1]
    if change == "signed out everywhere":
        alice.sessions_ended += 1
    elif change == "made an administrator":
        alice.role = RoleEnum.ADMIN
    elif change == "made an auditor":
        monkeypatch.setattr(auditor_rights, "open_grant", lambda db, user_id: object())
    elif change == "switch off":
        p.policy = {}
    elif change == "provider off":
        p.state = "disabled"
    elif change == "account off":
        alice.is_active = False
    elif change == "unlinked":
        h.identities().clear()
    elif change == "linked to somebody else":
        bob = _user("bob")
        h.db.rows_of(User).append(bob)
        mine.user_id = bob.id
    else:
        (key,) = _codes(h)
        held = json.loads(h.redis.rows[key])
        assert held.pop("quiet")["sign_in"] == SIGN_IN
        h.redis.rows[key] = json.dumps(held)
    h.audits.clear()
    status, body, (_, _, token) = _finish(h, location)
    assert status == 401 and not token, body
    assert h.audits == [] and h.notices == [] and h.emails == [] and h.db.rows_of(PendingLogin) == []
    assert not _codes(h)


def test_a_provider_changed_as_the_page_finishes_is_no_failed_sign_in_either(monkeypatch):
    """The last look at the provider is under its lock, after everything else was asked."""
    from app.services import quiet_sign_in
    h, p, *_ = _world(monkeypatch)
    location = h.callback(p, _started(h, p)[0])[1]
    stands = quiet_sign_in.person_of

    def then_it_is_turned_off(db, row, note):
        found = stands(db, row, note)
        p.state = "disabled"
        return found
    monkeypatch.setattr(quiet_sign_in, "person_of", then_it_is_turned_off)
    h.audits.clear()
    assert _finish(h, location)[0] in (401, 403)
    assert h.audits == []


def test_a_code_somebody_else_tries_is_recorded_as_any_other(monkeypatch):
    h, p, *_ = _world(monkeypatch)
    location = h.callback(p, _started(h, p)[0])[1]
    h.audits.clear()
    assert _finish(h, location, verifier="another tab")[0] == 401
    assert len(h.audits) == 1, h.audits


def test_it_accepts_no_invitation_and_makes_and_links_nothing(monkeypatch):
    """The start takes neither an invitation nor a username, and the record of it holds none."""
    h, p, *_ = _world(monkeypatch)
    status, out = _start(h, p, _kept(h)["note"], invitation_token="t" * 40, username="new")
    assert status == 200
    _, record = h.state_of(out["authorization_url"])
    assert set(record["extras"]) == {"quiet"}


# --------------------------------------------------------------------------- the limits

class _Counting:
    """The limiter, counting: (prefix, who) -> how many, refused above the limit."""

    def __init__(self):
        self.seen = {}

    def __call__(self, identifier, limit, window, prefix, **kw):
        n = self.seen[(prefix, identifier)] = self.seen.get((prefix, identifier), 0) + 1
        return n <= limit, max(0, limit - n), int(time.time()) + window


def test_a_company_behind_one_address_opens_its_vault_and_the_presses_keep_their_own_limit(monkeypatch):
    from app.api import sso_router
    from app.core.rate_limiter import rate_limiter
    from app.services import quiet_sign_in
    h, p, alice, _ = _world(monkeypatch)
    count = _Counting()
    monkeypatch.setattr(rate_limiter, "check_rate_limit", count)
    people = [(_identity_of(h, p, n), _user_of(h, n)) for n in range(200)]
    notes = [quiet_sign_in.write(*person, f"sign-in-{n}") for n, person in enumerate(people)]
    for n, note in enumerate(notes):
        h.cookies = {}                                                        # each its own browser
        status, out = _start(h, p, note)
        assert status == 200, (n, out)
        h.claims_override = {"sub": f"person-{n}"}
        location = h.callback(p, h.state_of(out["authorization_url"])[0])[1]  # and the whole way back
        assert _finish(h, location)[0] == 200, n
    # None of it used up a press: not its limit, and not everybody's sign-ins behind the address.
    assert not [key for key in count.seen if key[0] in ("sso_start", "sign_in_finish", "rate_limit:api:auth")]
    assert h.start(p)[0] == 200 and count.seen[("sso_start", "203.0.113.9")] == 1
    assert (sso_router.START_LIMIT, sso_router.START_WINDOW) == _pressed_limits()
    # One browser's own tries are few.
    again = [quiet_sign_in.write(*person, f"the next sign-in {n}") for n, person in enumerate(people[:2])]
    for _ in range(quiet_sign_in.LIMIT_FOR_A_NOTE):
        assert _start(h, p, again[0])[0] == 200
    status, out = _start(h, p, again[0])
    assert status == 429 and _start(h, p, again[1])[0] == 200


def test_a_morning_without_the_provider_keeps_nobody_from_signing_in_after_it(monkeypatch):
    """Two hundred browsers left for a provider that was down and never came back. The starts nobody finished are
    counted for the person alone: a colleague's browser tries, and a press is taken."""
    from app.core import sso_state
    h, p, *_ = _world(monkeypatch)
    from app.services import quiet_sign_in
    began = time.time()
    monkeypatch.setattr(sso_state.time, "time", lambda: began - 1200)
    for n in range(200):
        assert _start(h, p, quiet_sign_in.write(_identity_of(h, p, n), _user_of(h, n), f"sign-in-{n}"))[0] == 200
    monkeypatch.setattr(sso_state.time, "time", lambda: began)
    assert _start(h, p, _kept(h)["note"])[0] == 200 and h.start(p)[0] == 200


def test_the_general_limit_of_sign_ins_counts_neither_the_start_nor_the_finish_nor_the_way_back():
    from app.core import rate_limiter as R
    for method, path in (("POST", "/auth/sso/p-1/quiet"), ("POST", "/auth/sso/quiet/finish")):
        assert R.is_quiet_sign_in_request(method, path) and R.is_quiet_sign_in_request(method.lower(), path + "/")
        assert not R.is_quiet_sign_in_request("GET", path)
    for path in ("/auth/sso/p-1/start", "/auth/finish", "/auth/sso//quiet", "/auth/sso/p-1/finish", "/auth/sso/p-1/quiet/x"):
        assert not R.is_quiet_sign_in_request("POST", path), path
        assert R.classify_api_rate_limit("POST", path) == "auth", path
    assert R.classify_api_rate_limit("GET", "/auth/sso/p-1/callback") == "poll"
    assert R.classify_api_rate_limit("POST", "/auth/sso/p-1/callback") == "auth"
    assert R.classify_api_rate_limit("GET", "/auth/sso/quiet") == "auth"


def _pressed_limits():
    return 30, 300


def _user_of(h, n):
    from app.core.models import User
    return next(u for u in h.db.rows_of(User) if u.username == f"person-{n}")


def _identity_of(h, p, n):
    from app.core.models import User
    person = _user(f"person-{n}")
    h.db.rows_of(User).append(person)
    mine = _identity(person, p, subject=f"person-{n}")
    h.identities().append(mine)
    return mine


def test_without_the_limiter_nothing_is_started(monkeypatch):
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter
    h, p, *_ = _world(monkeypatch)
    note = _kept(h)["note"]

    def down(*a, **kw):
        if str(kw.get("prefix")).startswith("sso_quiet"):
            raise RateLimiterUnavailable("down")
        return True, 1, 0
    monkeypatch.setattr(rate_limiter, "check_rate_limit", down)
    assert _start(h, p, note)[0] == 503 and not _states(h)


# --------------------------------------------------------------------------- a release that does not know it

def test_an_older_release_ignores_the_switch_and_a_state_of_a_quiet_sign_in(monkeypatch):
    from app.core import sso_policy
    st = _mod()
    redis = FakeRedis()
    kept = dict(provider_id=str(uuid.uuid4()), source="quiet:x", client_ip=None, verifier_hash=_h("v"), redis=redis)
    now = st.begin(purpose=st.QUIET, extras={"quiet": {}}, **kept)
    assert st.take(now.state, redis=redis).purpose == "quiet"
    left = st.begin(purpose=st.QUIET, extras={"quiet": {}}, **kept)
    monkeypatch.setattr(st, "PURPOSES", (st.SIGN_IN, st.LINK, st.TEST, st.STEP_UP, st.APP))
    assert st.take(left.state, redis=redis) is None                           # unknown, never a sign-in for anybody
    # A provider's rules are read name by name, and a name nobody knows is nobody's rule.
    assert "sso_of_a_later_release" not in sso_policy.effective({"sso_of_a_later_release": True})


# --------------------------------------------------------------------------- the administrator's switch

def test_the_switch_asks_for_what_every_change_of_sign_in_asks_for_and_is_recorded_by_name(monkeypatch):
    from app.services import sso_providers
    p = _provider(policy=None)
    h = Admin(monkeypatch, [p])
    status, out = h.call("PATCH", f"/admin/sso/providers/{p.id}", {"policy": dict(ON)})
    assert status == 200 and out["changed"] == ["policy.sso_quiet_sign_in"] and p.policy == ON
    assert h.order.count("step_up") == 1
    assert sso_providers.LABELS["policy.sso_quiet_sign_in"] == "Automatic sign-in"
    assert any("sso_quiet_sign_in" in body for _by, _title, body in h.told), h.told        # the administrators' notice

    def refused(db, user, request):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail={"reason": "step_up_required"})
    monkeypatch.setattr(h.R, "_step_up", refused)
    assert h.call("PATCH", f"/admin/sso/providers/{p.id}", {"policy": {"sso_quiet_sign_in": False}})[0] == 403
    assert p.policy == ON
