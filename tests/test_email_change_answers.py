"""Changing one's own email address: what the vault answers, and when it asks for a code, offline on a real database.

  * The code is the default wherever the vault can send mail. "Never set" is a settings store without the key; an
    administrator's off or on is the key with false or true, and stands whatever the mail settings say. A whole-page
    save that sends the default back leaves it unset. The personal profile pins it on.
  * Without the code the answer cannot be the same for a taken and a free address (a free one is written), so a taken
    or invited address is refused without saying why, an account has a few tries an hour, counted before the address
    is looked up, and each refusal is recorded.
  * With the code everything the person can see is the same for every address: the answer, the code minted (which ends
    an earlier one), and the mail server's own trouble.
  * An invitation that carries no address is accepted with one the person types: refused in one set of words whatever
    the reason, with a few tries for each invitation; the refusal past them is recorded, once while it lasts.
"""
import time
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from test_host_accounts import PASSWORD, _person, _rows, world  # noqa: E402,F401
from test_account_places import _as, _audit_reasons, _quiet, _raw, _refused, _req  # noqa: E402
from test_answers_alike_whoever_exists import _accept, people  # noqa: E402,F401
from test_deployment_profile import _get, _put, _save, _stored, deployment  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import account_policy as AP, database, deployment_profile as P, redis_guard, surfaces  # noqa: E402
from app.core import email_actions, email_send, models as m, otp_service, rate_limiter, security  # noqa: E402

pytestmark = pytest.mark.unit

KEY = "email_change_requires_verification"
MAIL = {"smtp_server": "mail.example.test", "from_email": "vault@example.test"}
OWN = (400, api.OWN_ADDRESS_REFUSED)
INVITED = (400, api.INVITED_ADDRESS_REFUSED)
NEEDS_CODE = "Changing your email requires verification."


def _asks(w) -> bool:
    with w.factory() as db:
        return api._email_change_requires_verification(db)


# --------------------------------------------------------------------------- when a code is asked for

def test_never_set_asks_for_a_code_where_mail_works_and_an_answer_given_stands(deployment):
    """Mutations: the default off with mail; on without it; a stored off read as unset; the pin left out: caught."""
    w = deployment
    for stored, asks in (({}, False), (MAIL, True), ({KEY: False}, False), ({**MAIL, KEY: False}, False),
                         ({KEY: True}, True), ({**MAIL, KEY: True}, True)):
        _save(w, **stored)
        assert _asks(w) is asks, stored
    w.profile(P.PERSONAL)
    for stored in ({}, MAIL, {**MAIL, KEY: False}):
        _save(w, **stored)
        assert _asks(w) is True, stored


@pytest.mark.parametrize("mail", [{}, MAIL])
def test_a_whole_page_save_leaves_a_choice_nobody_made_unmade(deployment, mail):
    """Mutation: the default sent back saved as an answer: with no mail a stored off, which would outlive the day mail
    is set up; caught."""
    w = deployment
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _save(w, **mail)
    page = _get(w, root)
    assert page[KEY] is bool(mail) and page[AP.EMAIL_CHANGE_DEFAULT_KEY] is bool(mail)
    sent = {k: page[k] for k in (KEY, AP.EMAIL_CHANGE_DEFAULT_KEY)}
    status, out = _put(w, root, {**sent, "app_name": "After"})
    assert status == 200, out
    assert _stored(w) == {**mail, "app_name": "After"}
    # The page read before mail was set up, saved after: still nobody's answer.
    _save(w, **MAIL)
    assert _put(w, root, sent)[0] == 200 and KEY not in _stored(w)


def test_an_administrators_off_is_saved_and_kept(deployment):
    """The upgrade from a release where off was the default: a stored off is an answer. Mutations: an off sent alone,
    or changed on the page, left out as the default: caught."""
    w = deployment
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _save(w, **MAIL, **{KEY: False})
    page = _get(w, root)
    assert page[KEY] is False and page[AP.EMAIL_CHANGE_DEFAULT_KEY] is None
    assert _put(w, root, {k: page[k] for k in (KEY, AP.EMAIL_CHANGE_DEFAULT_KEY)})[0] == 200
    assert _stored(w)[KEY] is False and _asks(w) is False
    _save(w, **MAIL)
    page = _get(w, root)
    assert _put(w, root, {KEY: False, AP.EMAIL_CHANGE_DEFAULT_KEY: page[AP.EMAIL_CHANGE_DEFAULT_KEY]})[0] == 200
    assert _stored(w)[KEY] is False, "turned off on the page"
    _save(w)
    assert _put(w, root, {KEY: False})[0] == 200
    assert _stored(w) == {KEY: False}, "sent alone, it is an answer though it is the default's value"


def test_the_personal_profile_takes_only_on_and_saves_nothing(deployment):
    """Mutations: another value taken; the pinned value refused for want of mail: caught."""
    w = deployment
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _save(w, **{KEY: False})
    w.profile(P.PERSONAL)
    surfaces.serve_as(surfaces.ADMIN)
    page = _get(w, root)
    assert page[KEY] is True and page[AP.EMAIL_CHANGE_DEFAULT_KEY] is None and page["smtp_configured"] is False
    assert _put(w, root, {KEY: True, "app_name": "After"})[0] == 200
    status, out = _put(w, root, {KEY: False})
    assert status == 400 and "is locked by the deployment" in str(out)
    assert _stored(w) == {KEY: False, "app_name": "After"}


# --------------------------------------------------------------------------- without a code

@pytest.fixture
def direct(people, monkeypatch):
    """The people of test_answers_alike_whoever_exists, on a vault without mail; w.tries is what the limiter was asked
    and w.left how many it still allows (a refusal lasts twenty minutes), and w.recorded the cache's notes that a
    refusal was recorded, with the seconds each stays."""
    w = people
    w.tries, w.left, w.recorded = [], 100, {}

    class _Cache:
        def set(self, key, value, nx=False, ex=None):
            assert nx and value == "1"
            return None if key in w.recorded else not w.recorded.update({key: ex})
    monkeypatch.setattr(database, "redis_client", _Cache())
    monkeypatch.setattr(redis_guard, "guard_is_open", lambda now: False)

    def limit(identifier, limit, window, prefix="rate_limit", fail_open=True, entry_id=None):
        if prefix == "address_try":
            w.tries.append((identifier, limit, window, fail_open))
            return len(w.tries) <= w.left, 0, int(time.time()) + 1200
        return True, 0, 0
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", limit)
    monkeypatch.setattr(security, "verify_password", lambda given, stored: given == PASSWORD)
    w.step_up = api._enforce_step_up
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api.UserResponse, "model_validate",
                        classmethod(lambda cls, user: SimpleNamespace(email=user.email)))
    return w


def _change(w, who, **body):
    return _as(w, who, api.update_own_account, request=_req(), body=api.SelfUpdate(current_password=PASSWORD, **body))


def test_a_taken_and_an_invited_address_are_refused_alike_and_recorded(direct):
    """Mutations: either said to be in use; the record left out, or naming the address: caught."""
    w = direct
    for email in ("carol@example.com", "CAROL@example.com", "ivy@example.com"):
        assert _refused(lambda: _change(w, w.bob, email=email)) == OWN
    assert "use." not in api.OWN_ADDRESS_REFUSED and "taken" not in api.OWN_ADDRESS_REFUSED
    rows = _rows(w, "audit_logs", action="self_account_update")
    assert [(r["status"], r["details"]) for r in rows] == [
        ("failure", {"fields": ["email"], "reason": "email_not_available"})] * 3
    assert {str(r["user_id"]) for r in rows} == {str(w.bob)}
    assert _rows(w, "users", username="bob")[0]["email"] == "bob@example.com"
    assert _change(w, w.bob, email="new@example.com").email == "new@example.com"


@pytest.mark.parametrize("personal, who", [(True, "whoever runs this vault"), (False, "an administrator")])
def test_a_vault_that_wants_a_code_and_cannot_send_one_says_so_at_once(direct, monkeypatch, personal, who):
    """The first answer asked for a code that could not come, and only the second said why. Mutations: the first answer
    as it was; the same helper named under both profiles: caught."""
    w = direct
    monkeypatch.setattr(api, "_email_change_requires_verification", lambda db: True)
    monkeypatch.setattr(P, "is_personal", lambda: personal)
    said = (400, "Changing your email requires verification with a code sent to the new address, and this vault cannot "
                 f"send email. Ask {who} to set up its mail server.")
    assert _refused(lambda: _change(w, w.bob, email="new@example.com")) == said
    ask = api.EmailChangeRequest(new_email="new@example.com", current_password=PASSWORD)
    assert _refused(lambda: _as(w, w.bob, api.request_email_change, request=_req(), body=ask)) == said
    monkeypatch.setattr(api, "_smtp_configured", lambda db: True)
    status, detail = _refused(lambda: _change(w, w.bob, email="new@example.com"))
    assert status == 400 and detail.startswith(NEEDS_CODE), "with mail it asks for the code, as before"


def test_an_account_has_a_few_tries_whatever_the_address(direct, monkeypatch):
    """Mutations: only a taken address counted (the answer past the limit then tells them apart); the limiter out of
    reach letting a try through: caught."""
    w = direct
    w.left = 2
    assert _refused(lambda: _change(w, w.bob, email="carol@example.com")) == OWN
    assert _change(w, w.bob, email="new@example.com").email == "new@example.com"
    past = {email: _refused(lambda: _change(w, w.bob, email=email))[0]
            for email in ("carol@example.com", "free@example.com")}
    assert set(past.values()) == {429}
    assert set(w.tries) == {(f"account:{w.bob}", *api.ADDRESS_TRIES, False)} and api.ADDRESS_TRIES == (5, 3600)
    w.left = 100
    assert _change(w, w.bob, email=None).email is None
    assert len(w.tries) == 4, "taking the address away asks nothing of anybody"

    def down(*a, **k):
        raise rate_limiter.RateLimiterUnavailable("down")
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", down)
    assert _refused(lambda: _change(w, w.bob, email="free@example.com"))[0] == 503


def test_too_many_addresses_for_ones_own_account_leave_one_row_for_as_long_as_it_lasts(direct, monkeypatch):
    """The account was refused past its tries and nothing said so. One row, with the reason and never an address, as at
    an invitation. Mutations: no row; one at every try; one for a try that could not be counted: caught."""
    w = direct
    w.left = 0
    past = ("carol@example.com", "free@example.com", "ivy@example.com")
    assert {_refused(lambda: _change(w, w.bob, email=email))[0] for email in past} == {429}
    ((note, seconds),) = w.recorded.items()
    assert note == f"address_try:account:{w.bob}:recorded" and 1190 <= seconds <= 1200, "as long as the refusal"
    (row,) = _rows(w, "audit_logs", action="self_account_update")
    assert (row["status"], str(row["user_id"])) == ("failure", str(w.bob))
    assert row["details"] == {"fields": ["email"], "reason": "too_many_addresses"}
    assert not any(email in str(row) for email in past)
    w.recorded.clear()                                      # the refusal is over, and another begins
    assert _refused(lambda: _change(w, w.bob, email="free@example.com"))[0] == 429
    assert len(_rows(w, "audit_logs", action="self_account_update")) == 2
    w.recorded.clear()

    def down(*a, **k):
        raise rate_limiter.RateLimiterUnavailable("down")
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", down)
    assert _refused(lambda: _change(w, w.bob, email="free@example.com"))[0] == 503
    assert len(_rows(w, "audit_logs", action="self_account_update")) == 2 and not w.recorded


@pytest.mark.parametrize("left, said", [(100, OWN[0]), (0, 429)], ids=["taken", "too_many"])
def test_a_password_sent_beside_a_refused_address_does_not_change(direct, monkeypatch, left, said):
    """The record commits. Mutation: no rollback before it: the new password is written though the change is refused;
    caught, for either refusal."""
    w = direct
    w.left = left
    monkeypatch.setattr(api, "_validate_password_policy", lambda db, password: None)
    before = _rows(w, "users", username="bob")[0]["password_hash"]
    assert _refused(lambda: _change(w, w.bob, email="carol@example.com", new_password="Another-Passw0rd!9"))[0] == said
    assert [r["status"] for r in _rows(w, "audit_logs", action="self_account_update")] == ["failure"]
    assert _rows(w, "users", username="bob")[0]["password_hash"] == before


@pytest.mark.parametrize("old_hash", [False, True])
def test_an_address_taken_in_the_same_moment_is_refused_in_the_same_words(direct, monkeypatch, old_hash):
    """Also when the password's hash is made again with the change, which writes the address before the commit.
    Mutations: the database's own refusal not caught (an error page), at the commit or at that write: caught."""
    w = direct
    monkeypatch.setattr(api, "email_in_use", lambda *a, **k: False)
    if old_hash:
        monkeypatch.setattr(security, "password_needs_upward_rehash", lambda stored: True)
    assert _refused(lambda: _change(w, w.bob, email="carol@example.com")) == OWN
    assert _rows(w, "users", username="bob")[0]["email"] == "bob@example.com"
    assert [r["status"] for r in _rows(w, "audit_logs", action="self_account_update")] == ["failure"]


# --------------------------------------------------------------------------- with a code

@pytest.fixture
def coded(direct, monkeypatch):
    """Mail configured. w.minted: the codes; w.sent: the messages; w.checked: the times the mail server was tried
    before the answer; w.later: what runs after it."""
    w = direct
    w.minted, w.sent, w.checked, w.later = [], [], [], []
    monkeypatch.setattr(email_send, "smtp_configured", lambda db: True)
    monkeypatch.setattr(email_send, "resolve_default_config", lambda db: dict(MAIL))
    monkeypatch.setattr(otp_service, "issue", lambda db, **kw: w.minted.append(kw["destination"]) or "c0de")
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: w.checked.append(msg))
    monkeypatch.setattr(email_actions, "send_action_email",
                        lambda db, key, *, recipient, action_context=None: w.sent.append(
                            (key, recipient["email"], action_context["code"])))
    thread = api.threading.Thread

    def held(*args, target=None, **kw):
        if getattr(target, "__qualname__", "").startswith("_send_email_change_code"):
            return SimpleNamespace(start=lambda: w.later.append(target))
        return thread(*args, target=target, **kw)       # the workers the handler itself waits for
    monkeypatch.setattr(api.threading, "Thread", held)
    from app.core import database

    @contextmanager
    def session():
        with w.factory() as db:
            yield db
    monkeypatch.setattr(database, "get_db_context", session)
    return w


def _ask(w, who, email):
    out = _as(w, who, api.request_email_change, request=_req(),
              body=api.EmailChangeRequest(new_email=email, current_password=PASSWORD))
    return out.status_code, out.body


ADDRESSES = ("free@example.com", "carol@example.com", "bob@example.com")     # free, taken, their own


def test_a_code_asked_for_is_answered_alike_and_sent_only_to_a_free_address(coded):
    """Mutations: the address looked up before the answer; no code minted for a taken one (an earlier code would go on
    working, which shows it); the code sent to a taken address: caught."""
    w = coded
    before = None
    for email in ADDRESSES:
        seen = (_ask(w, w.bob, email), len(w.minted), len(w.checked), len(w.later), len(w.sent))
        assert before is None or seen == (before[0], *(n + 1 for n in before[1:4]), 0), email
        before = seen
    assert before[0][0] == 202 and w.minted == list(ADDRESSES) and w.checked == [None] * 3
    for run in w.later:
        run()
    assert w.sent == [("email_change", "free@example.com", "c0de")]
    rows = _rows(w, "audit_logs", action="email_change_requested")
    assert len(rows) == 3 and len({str(r["details"]) for r in rows}) == 1


def test_the_code_asks_for_the_step_up_a_direct_change_asks_for(coded, monkeypatch):
    """An administrator may ask for a second factor at an address change: the request for the code asks for it,
    whatever the address and before a code is minted, and the direct change, refused for the code, does not ask first.
    Mutations: not asked at the request; asked after the code; asked before the refusal at the direct change: caught."""
    w = coded
    asked = []

    def step_up(db, user, request, action, **kw):
        asked.append(action)
        raise api.HTTPException(status_code=403, detail="step up")
    monkeypatch.setattr(api, "_enforce_step_up", step_up)
    assert {email: _refused(lambda: _ask(w, w.bob, email)) for email in ADDRESSES} == {
        email: (403, "step up") for email in ADDRESSES}
    assert asked == ["account.change_email"] * 3 and w.minted == [] and w.later == [] and w.checked == []
    status, said = _refused(lambda: _change(w, w.bob, email="free@example.com"))
    assert status == 400 and "verification" in said and len(asked) == 3


def test_too_many_requests_cost_nobody_a_second_factor(coded, monkeypatch):
    """The limit is asked before the proof is spent, and only once there is one: a request without it is told to bring
    it and counts nothing (otherwise each code would cost two of the three). Mutations: the proof spent before the
    limit; the limit asked before the proof is asked for: caught."""
    from app.core import second_factor
    w = coded
    w.asked, w.spent, w.open = [], [], True
    monkeypatch.setattr(api, "_enforce_step_up", w.step_up)
    monkeypatch.setattr(api, "_sf_requirement_for", lambda db, user, action: (
        {"password": False, "otp": action == "account.change_email", "must_enroll": False}, True))
    monkeypatch.setattr(api, "_sf_step_up_methods", lambda *a: ["totp"])
    monkeypatch.setattr(api, "_current_session_hash", lambda request: "session")
    monkeypatch.setattr(second_factor, "consume_step_up_receipt",
                        lambda db, *, user, action, receipt, session_hash: w.spent.append(receipt) or
                        receipt == "proof")

    def limit(identifier, limit, window, prefix="rate_limit", fail_open=True, entry_id=None):
        w.asked.append((prefix, limit, window))
        return w.open, 0, 0
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", limit)

    def ask(**headers):
        request = _req()
        request.headers.update({k.replace("_", "-"): v for k, v in headers.items()})
        return _as(w, w.bob, api.request_email_change, request=request, body=api.EmailChangeRequest(
            new_email="free@example.com", current_password=PASSWORD)).status_code
    status, said = _refused(ask)
    assert (status, said["reason"], w.asked, w.spent) == (403, "step_up_required", [], [])
    w.open = False
    assert _refused(lambda: ask(X_Second_Factor="proof"))[0] == 429
    assert w.asked == [("email_change_code", 3, 300)] and w.spent == [] and w.minted == []
    w.open = True
    assert _refused(lambda: ask(X_Second_Factor="made up"))[0] == 403 and w.minted == []
    assert ask(X_Second_Factor="proof") == 202
    assert w.spent == ["made up", "proof"] and w.minted == ["free@example.com"]


def test_a_mail_server_in_trouble_is_said_for_every_address(coded, monkeypatch):
    """Mutation: the server tried only for a free address: caught."""
    w = coded

    def broken(cfg, msg):
        raise email_send.EmailSendError("transport", "Could not reach the SMTP server.")
    monkeypatch.setattr(email_send, "smtp_send", broken)
    answers = {email: _refused(lambda: _ask(w, w.bob, email)) for email in ADDRESSES}
    assert set(answers.values()) == {(502, "Could not reach the SMTP server.")}
    assert w.later == [] and w.minted == list(ADDRESSES)


def test_trying_the_mail_server_signs_in_and_sends_nothing(monkeypatch):
    """Mutation: a message sent all the same: caught."""
    did = []

    class Server:
        def __init__(self, host, port, **kw):
            did.append((host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            did.append("quit")

        def ehlo(self):
            pass

        def has_extn(self, name):
            return True

        def starttls(self, context):
            did.append("tls")

        def login(self, user, password):
            did.append("login")

        def send_message(self, msg):
            did.append("sent")
    monkeypatch.setattr(email_send.smtplib, "SMTP", Server)
    email_send.smtp_check({**MAIL, "smtp_username": "u", "smtp_password": "p"})
    assert did == [("mail.example.test", 587), "tls", "login", "quit"]


def test_a_code_whose_address_was_taken_meanwhile_is_refused_in_the_same_words(direct, monkeypatch):
    w = direct
    monkeypatch.setattr(otp_service, "verify", lambda db, **kw: SimpleNamespace(
        ok=True, destination="carol@example.com"))
    def confirm():
        return _refused(lambda: _as(w, w.bob, api.confirm_email_change, request=_req(),
                                    body=api.EmailChangeConfirm(code="c0de")))
    assert confirm() == OWN
    monkeypatch.setattr(api, "email_in_use", lambda *a, **k: False)     # taken after the look, before the write
    assert confirm() == OWN
    assert _rows(w, "users", username="bob")[0]["email"] == "bob@example.com"


def test_the_look_before_the_write_finds_an_address_the_database_would_take_twice(direct, monkeypatch):
    """Where two accounts already held one address in two spellings, the start cannot build the index that keeps
    addresses apart in any case (app/core/email_identity.py): there only the look refuses it, and the database takes
    "carol@" beside "Carol@". Mutation: the look left out at the confirmation: caught."""
    w = direct
    with w.factory() as db:
        db.get(m.User, w.carol).email = "Carol@Example.com"
        db.commit()
    monkeypatch.setattr(otp_service, "verify", lambda db, **kw: SimpleNamespace(
        ok=True, destination="carol@example.com"))
    assert _refused(lambda: _as(w, w.bob, api.confirm_email_change, request=_req(),
                                body=api.EmailChangeConfirm(code="c0de"))) == OWN
    assert _rows(w, "users", username="bob")[0]["email"] == "bob@example.com"


def test_ten_tries_at_a_code_and_no_more(coded, monkeypatch):
    """Whatever the code's own three wrong tries say (a new code starts them again). Mutations: no limit at the
    confirmation; another number: caught."""
    w = coded
    judged, tries = [], []

    def limit(identifier, limit, window, prefix="rate_limit", fail_open=True, entry_id=None):
        if prefix != "email_change_confirm":
            return True, 0, 0
        tries.append((identifier, window))
        return len(tries) <= limit, 0, 0
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", limit)
    monkeypatch.setattr(otp_service, "verify",
                        lambda db, **kw: judged.append(kw["code"]) or SimpleNamespace(ok=False, destination=None))
    answers = [_refused(lambda: _as(w, w.bob, api.confirm_email_change, request=_req(),
                                    body=api.EmailChangeConfirm(code=str(n))))[0] for n in range(12)]
    assert answers == [400] * 10 + [429] * 2 and judged == [str(n) for n in range(10)]
    assert set(tries) == {(str(w.bob), 300)}


@pytest.mark.parametrize("route", ["request", "confirm"])
def test_a_temporary_credential_neither_asks_for_a_code_nor_uses_one(coded, monkeypatch, route):
    """It acts for its owner within what it was given, and the owner's address is not part of that. Mutation: either
    route's refusal left out: caught."""
    w = coded
    monkeypatch.setattr(otp_service, "verify", lambda db, **kw: SimpleNamespace(
        ok=True, destination="free@example.com"))
    call, body = {
        "request": (api.request_email_change, api.EmailChangeRequest(new_email="free@example.com",
                                                                     current_password=PASSWORD)),
        "confirm": (api.confirm_email_change, api.EmailChangeConfirm(code="c0de"))}[route]

    def go():
        with w.factory() as db:
            me = db.get(m.User, w.bob)
            me._is_temp_session = True
            return run_coroutine(_raw(call)(current_user=me, db=db, request=_req(), body=body))
    assert _refused(go) == (403, "Temporary credentials cannot change account settings.")
    assert w.minted == [] and _rows(w, "users", username="bob")[0]["email"] == "bob@example.com"


# --------------------------------------------------------------------------- an invitation

def test_an_invitations_typed_address_is_refused_in_one_set_of_words_with_a_few_tries(direct, monkeypatch):
    """Past the tries every address is answered alike too: a refused domain that was not counted would go on being
    refused in words, and a taken address no longer, which tells the two apart. Mutations: a taken address said to be
    in use; tries not counted, counted only for a taken one, or counted after the domain is judged; the refusal past
    them not recorded, or at every try, or a refusal for the moment recorded as one: caught."""
    w = direct
    policy = {**api._account_policy(None), "signup_email_domain_mode": "denylist",
              "signup_email_domains": ["example.org"]}
    monkeypatch.setattr(api, "_account_policy", lambda db: dict(policy))
    made = _as(w, w.root, api.create_invite, payload=api.InviteCreate(username="erin"), request=_req())
    answers = {email: _refused(lambda: _accept(w, made["token"], email))
               for email in ("carol@example.com", "erin@example.org", "erin@ex\u00e4mple.com")}
    assert set(answers.values()) == {INVITED}, answers
    assert _audit_reasons(w, "account_invitation_accept_failed") == ["email_in_use", "email_domain", "email_non_ascii"]
    (inv,) = _rows(w, "account_invitations", username="erin")
    assert w.tries == [(f"invitation:{inv['id']}", *api.ADDRESS_TRIES, False)] * 3
    w.left = 3
    past = ("carol@example.com", "erin@example.org", "erin@ex\u00e4mple.com", "erin@example.com")
    assert {_refused(lambda: _accept(w, made["token"], email))[0] for email in past} == {429}
    assert not _rows(w, "users", username="erin")
    # Recorded once for as long as it lasts, with the reason and never an address; then again.
    failures = "account_invitation_accept_failed"
    assert _audit_reasons(w, failures)[3:] == ["too_many_addresses"]
    (row,) = [r for r in _rows(w, "audit_logs", action=failures) if r["details"]["reason"] == "too_many_addresses"]
    assert set(row["details"]) == {"token_prefix", "reason"} and row["user_id"] is None
    ((note, seconds),) = w.recorded.items()
    assert note == f"address_try:invitation:{inv['id']}:recorded" and 1190 <= seconds <= 1200, "as long as the refusal"
    assert not any(email in str(_rows(w, "audit_logs", action=failures)) for email in past)
    w.recorded.clear()
    assert _refused(lambda: _accept(w, made["token"], "erin@example.com"))[0] == 429
    assert _audit_reasons(w, failures)[3:] == ["too_many_addresses"] * 2
    # A try that could not be counted is refused for the moment, and is no try too many.
    counted = rate_limiter.rate_limiter.check_rate_limit

    def down(prefix="rate_limit", **kw):
        if prefix == "address_try":
            raise rate_limiter.RateLimiterUnavailable("down")
        return counted(prefix=prefix, **kw)
    w.recorded.clear()
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", down)
    assert _refused(lambda: _accept(w, made["token"], "erin@example.com"))[0] == 503
    assert _audit_reasons(w, failures)[3:] == ["too_many_addresses"] * 2 and not w.recorded
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", counted)
    w.left = 100
    assert _accept(w, made["token"], "erin@example.com") == {"ok": True, "username": "erin"}
    # An invitation that carries its address asks nothing of the person, and counts no try.
    held = _as(w, w.root, api.create_invite, payload=api.InviteCreate(username="fay", email="fay@example.com"),
               request=_req())
    count = len(w.tries)
    assert _accept(w, held["token"], None) == {"ok": True, "username": "fay"} and len(w.tries) == count


def test_the_page_never_sends_the_box_unless_it_was_changed():
    """The page saves only what was changed on it (tests/test_settings_save_only_changes.py), so a box shown at its
    default is not sent and stays a default. A change of it is an answer, and goes without the default beside it."""
    from pathlib import Path
    script = (Path(__file__).resolve().parent.parent / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "email_change_verification_default" not in script
    save = script.split("async function saveAllSettings() {", 1)[1].split("\n}\n", 1)[0]
    assert "_settingsToSave(now)" in save and "body: JSON.stringify(changes)" in save


def test_the_settings_page_says_what_off_means():
    """In a line of its own that always shows: a help text over forty words shows one sentence and keeps the rest under
    "More" (static/js/settings-help.js), and the text the script writes there is never shortened again."""
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "static"
    page = (root / "index.html").read_text(encoding="utf-8")
    line = page.split('id="accounts-email-verify-off">', 1)[1].split("</p>", 1)[0]
    assert line == ("While it is off, a person’s own address changes at once, without proof that the new address is "
                    "theirs.")
    script = (root / "js" / "app.js").read_text(encoding="utf-8").split("'accounts-email-verify-help'", 1)[1]
    first, second, with_mail, without = re.findall(r"'([^']*)'", script.split("help.textContent = ", 1)[1])[:4]
    assert "On unless an administrator" in with_mail and "Configure email" in without
    for ending in (with_mail, without):
        assert len((first + second + ending).split()) <= 40, first + second + ending
