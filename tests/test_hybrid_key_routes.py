"""The routes of a person's post-quantum keys, offline: registering one (POST /ecc/keys/hybrid) and listing one's own
(GET /ecc/keys/hybrid), driven through the whole application on a throwaway SQLite database holding every table.

Each refusal of the contract for these routes, with its status, reason and sentence; where two hold at once, the
one earlier in the contract's order is the answer. Every field of a success. The registration's vectors (the key's
SHA-384 and its fingerprint). A temporary sign-in refused before the rate budget is charged. A retired key never
listed. A provider that cannot run answered crypto-unavailable, never busy; a deadlock rerun, and busy (with its
reason) once the reruns are spent. tests/test_hybrid_key_routes_pg.py has what only PostgreSQL shows.
"""
import base64
import hashlib
import json
import pathlib
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import Depends
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _metadata  # noqa: E402  (every table, as SQLite builds them)

from app.api import api_server as api  # noqa: E402
from app.api import ecc_router  # noqa: E402
from app.core import audit_privacy, data_requirements, database, envelope_hold  # noqa: E402
from app.core import one_at_a_time, settings_registry  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.crypto_providers import hybrid_kem  # noqa: E402
from app.core.crypto_providers.interfaces import SelfTestFailed  # noqa: E402
from app.services import audit_logger, hybrid_keys  # noqa: E402

pytestmark = pytest.mark.unit

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "crypto"
VECTORS = json.loads((FIXTURES / "pq-registration-v1" / "pq-registration-v1.json").read_text(encoding="utf-8"))
FINGERPRINTS = json.loads((FIXTURES / "fingerprint-sha384-v1" / "fingerprint-sha384-v1.json").read_text(
    encoding="utf-8"))
ENVELOPE = '{"v":1,"kdf":"x","sealed":"y"}'
ENVELOPE_SHA256 = hashlib.sha256(ENVELOPE.encode()).hexdigest()
PATH = "/ecc/keys/hybrid"
BUSY = "The vault is busy with this right now. Try again in a moment."
FORBIDDEN = ("inactive", "terminated", "locked", "password", "unauthorized", "401")


def _hex(value) -> bytes:
    return bytes.fromhex("".join(value) if isinstance(value, list) else value)


KEYS = {k["name"]: _hex(k["public_key"]) for k in VECTORS["keys"]}
KEY_SHA384 = {k["name"]: _hex(k["public_key_sha384"]).hex() for k in VECTORS["keys"]}
FINGERPRINT = {c["name"]: _hex(c["fingerprint"]).hex() for c in FINGERPRINTS["components"]
               if c["key_suite_id"] == "0x0102"}
KEY_A, KEY_B, KEY_C = KEYS["pq person"], KEYS["pq other"], KEYS["pq team"]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


# The envelope of the newer form a registration names: only such an envelope holds a key's seed.
SEEDS = '{"v":2,"envelope":"the bytes that hold the seeds"}'
SEEDS_SHA256 = hashlib.sha256(SEEDS.encode()).hexdigest()


def _body(key=KEY_A, generation=1, envelope=SEEDS_SHA256, **more):
    return {"public_key": _b64(key), "generation": generation, "envelope_sha256": envelope, **more}


@pytest.fixture
def world(tmp_path, monkeypatch):
    md = _metadata()
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'keys.db'}", connect_args={"check_same_thread": False})

    @sa.event.listens_for(engine, "connect")
    def _foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
    md.create_all(engine)
    one_at_a_time.mark_ready(data_requirements.running_version(), engine=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(settings_registry, "_cache", settings_registry._Cache())
    monkeypatch.setattr(audit_privacy, "_cache", audit_privacy._Cache())
    w = SimpleNamespace(engine=engine, factory=factory, setting="on-unlock", limited=False, limits=[], audits=[],
                        temp=False, gone=False)
    monkeypatch.setattr(hybrid_keys, "rewrap_setting", lambda: w.setting)

    def limiter(identifier, limit, window, prefix="rate_limit"):
        # The key routes' budgets only: the application's own limit on every request stays open.
        if not prefix.startswith("ecc:"):
            return (True, limit, 0)
        w.limits.append((prefix, limit, window))
        return (not w.limited, 0, 30)
    monkeypatch.setattr(ecc_router._rate_limiter, "check_rate_limit", limiter)
    # The rows the after-commit handler writes, as it hands them to the audit log.
    monkeypatch.setattr(audit_logger.AuditLogger, "log_action", lambda _self, **row: w.audits.append(row))
    hybrid_kem.reset()
    yield w
    hybrid_kem.reset()
    engine.dispose()


def person(w, *, pair=True, waited=True, name=None, envelope=ENVELOPE):
    with w.factory() as db:
        user = m.User(id=uuid.uuid4(), username=name or "p" + uuid.uuid4().hex[:8], password_hash="x",
                      role=m.RoleEnum.USER, is_active=True)
        db.add(user)
        db.flush()
        if pair:
            db.add(m.UserKeyPair(user_id=user.id, public_key="classical", encrypted_private_key=envelope,
                                 fingerprint="f" * 64))
        if waited:
            db.add(m.ZkWebOnlyChoice(user_id=user.id, first_fetch_at=datetime.utcnow() - timedelta(days=40),
                                     web_only_chosen_at=datetime.utcnow()))
        db.commit()
        return user.id


def holder(w, **made):
    """A person whose stored envelope is of the newer form."""
    return person(w, envelope=SEEDS, **made)


def component(w, who, key, *, status="active", generation=1):
    with w.factory() as db:
        row = m.UserKeyComponent(id=uuid.uuid4(), user_id=who, key_suite_id=0x0102, generation=generation,
                                 public_key=_b64(key), fingerprint=hybrid_keys.fingerprint(key), status=status,
                                 created_at=datetime.utcnow() - timedelta(minutes=generation),
                                 pop_verified_at=datetime.utcnow() if status != "pending-pop" else None,
                                 retired_at=datetime.utcnow() if status == "retired" else None)
        db.add(row)
        numbers = db.get(m.UserKeyGeneration, (who, 0x0102))
        if numbers is None:
            db.add(m.UserKeyGeneration(user_id=who, key_suite_id=0x0102, last_generation=generation))
        else:
            numbers.last_generation = max(numbers.last_generation, generation)
        db.commit()
        return row.id


def rows(w, who):
    with w.factory() as db:
        return [(r.generation, r.status, r.public_key) for r in db.query(m.UserKeyComponent)
                .filter(m.UserKeyComponent.user_id == who).order_by(m.UserKeyComponent.generation)]


def last_generation(w, who):
    with w.factory() as db:
        numbers = db.get(m.UserKeyGeneration, (who, 0x0102))
        return None if numbers is None else numbers.last_generation


def _asgi(method, path, body, headers=()):
    sent = []
    raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    path, _, query = path.partition("?")
    # A request that carries a cookie is the page's: it sends no bearer token.
    bearer = [] if any(k.lower() == "cookie" for k, _v in headers) else [(b"authorization", b"Bearer t")]

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": query.encode(), "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                             (b"content-length", str(len(raw)).encode()),
                             *bearer, (b"x-requested-with", b"XMLHttpRequest"),
                             *[(k.lower().encode(), v.encode()) for k, v in headers]]}

        async def receive():
            return {"type": "http.request", "body": raw, "more_body": False}

        async def send(message):
            sent.append(message)
        await api.app(scope, receive, send)
    run_coroutine(drive(), timeout=120)
    start = next(x for x in sent if x["type"] == "http.response.start")
    headers = {k.decode().lower(): v.decode() for k, v in start.get("headers", [])}
    data = b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body")
    return start["status"], headers, json.loads(data) if data else None


def call(w, who, method="POST", body=None, path=PATH, headers=()):
    """(status, headers, answer) of one request as ``who``."""
    def db_dep():
        s = w.factory()
        try:
            yield s
        finally:
            s.close()

    def user_dep(db=Depends(database.get_db)):
        user = m.User(id=uuid.uuid4(), username="gone") if w.gone else db.get(m.User, who)
        if w.temp:
            user._is_temp_session = True
        # The session the request came in, as the authentication dependency gives it.
        user._session_token = getattr(w, "session", None) or f"the session of {who}"
        return user
    api.app.dependency_overrides[database.get_db] = db_dep
    api.app.dependency_overrides[ecc_router.get_current_user] = user_dep
    try:
        return _asgi(method, path, body, headers)
    finally:
        api.app.dependency_overrides.pop(database.get_db, None)
        api.app.dependency_overrides.pop(ecc_router.get_current_user, None)


def refusal(reason):
    status, sentence = hybrid_keys.REFUSALS[reason]
    return status, {"detail": sentence, "reason": hybrid_keys.WIRE_REASONS.get(reason, reason)}


def answered(got, reason):
    status, _headers, body = got
    assert (status, body) == refusal(reason), got


# ----------------------------------------------------------------------------------------------- registration

def test_a_first_key_is_registered_waiting_with_every_field(world):
    who = holder(world)
    status, _headers, body = call(world, who, body=_body())
    assert status == 201, body
    assert set(body) == {"component_id", "key_suite", "generation", "status", "key_sha384", "created"}
    assert str(uuid.UUID(body["component_id"])) == body["component_id"]
    assert (body["key_suite"], body["generation"], body["status"], body["created"]) == ("0x0102", 1, "pending-pop",
                                                                                         True)
    assert body["key_sha384"] == KEY_SHA384["pq person"]
    assert rows(world, who) == [(1, "pending-pop", _b64(KEY_A))]
    assert last_generation(world, who) == 1
    assert world.limits == [("ecc:register", 15, 60)]
    assert [a["details"] for a in world.audits] == [{"key_suite": "0x0102", "generation": 1, "status": "pending-pop",
                                                     "component_id": body["component_id"]}]


@pytest.mark.parametrize("name", ["pq person", "pq other", "pq team", "pq team generation 3", "pq pending person"])
def test_each_reference_key_is_taken_with_its_hash_and_fingerprint(world, name):
    who = holder(world)
    status, _headers, body = call(world, who, body=_body(KEYS[name]))
    assert status == 201, body
    assert body["key_sha384"] == KEY_SHA384[name]
    with world.factory() as db:
        stored = db.query(m.UserKeyComponent.fingerprint).filter(m.UserKeyComponent.user_id == who).scalar()
    if name in FINGERPRINT:
        assert stored == FINGERPRINT[name]
    assert stored == hybrid_keys.fingerprint(KEYS[name])


def test_the_same_key_again_answers_its_row_and_writes_nothing(world):
    who = holder(world)
    first = call(world, who, body=_body())[2]
    status, _headers, again = call(world, who, body=_body())
    assert status == 201 and again == {**first, "created": False}
    owner = holder(world)
    made = component(world, owner, KEY_C)
    status, _headers, body = call(world, owner, body=_body(KEY_C, generation=2))
    assert (status, body["component_id"], body["status"], body["created"]) == (201, str(made), "active", False)
    assert len(world.audits) == 1


def test_a_temporary_sign_in_is_refused_before_the_rate_budget(world):
    who = holder(world)
    world.temp = True
    answered(call(world, who, body=_body()), "zk-temporary-credential")
    answered(call(world, who, body={"generation": "not even a body"}), "zk-temporary-credential")
    answered(call(world, who, method="GET"), "zk-temporary-credential")
    assert world.limits == [] and rows(world, who) == []


@pytest.mark.parametrize("bad", [
    {"generation": 1, "envelope_sha256": ENVELOPE_SHA256},
    _body(key=KEY_A[:-1]),
    {**_body(), "public_key": _b64(KEY_A)[:-4] + "!!!!"},
    _body(generation=True),
    _body(generation="1"),
    _body(generation=1.0),
    _body(generation=0),
    _body(envelope=ENVELOPE_SHA256.upper()),
    _body(envelope=ENVELOPE_SHA256[:-1]),
    b"{not json",
])
def test_a_body_the_route_cannot_read_is_request_invalid_before_the_budget(world, bad):
    who = holder(world)
    status, _headers, body = call(world, who, body=bad)
    assert status == 422 and isinstance(body["detail"], list) and "reason" not in body, body
    assert world.limits == [] and rows(world, who) == []


def test_too_many_registrations_are_rate_limited(world):
    who = holder(world)
    world.limited = True
    status, headers, body = call(world, who, body=_body())
    assert (status, body) == (429, {"detail": "Too many key-management requests; please slow down."})
    assert headers["retry-after"].isdigit()
    assert rows(world, who) == []


def test_a_library_that_cannot_run_is_crypto_unavailable_never_busy(world):
    who = holder(world)
    hybrid_kem.reset(hybrid_kem.Unavailable("no ML-KEM here"))
    status, headers, body = call(world, who, body=_body())
    assert status == 503 and "retry-after" not in headers, (headers, body)
    assert set(body) == {"detail", "reason", "error_id"}
    assert body["reason"] == "crypto-unavailable" and body["detail"] == api.ENCRYPTION_UNAVAILABLE
    assert rows(world, who) == [] and world.audits == []


def test_a_provider_failure_inside_the_key_check_is_crypto_unavailable(world, monkeypatch):
    who = holder(world)

    def fails(public):
        raise SelfTestFailed("the provider failed")
    monkeypatch.setattr(hybrid_kem, "check_public", fails)
    status, headers, body = call(world, who, body=_body())
    assert (status, body["reason"]) == (503, "crypto-unavailable") and "retry-after" not in headers


def test_crypto_unavailable_words_never_sign_a_page_out():
    assert not any(word in api.ENCRYPTION_UNAVAILABLE.lower() for word in FORBIDDEN)
    for reason, (_status, sentence) in hybrid_keys.REFUSALS.items():
        if reason not in hybrid_keys.SIGNS_OUT:
            assert not any(word in sentence.lower() for word in FORBIDDEN), reason


def test_a_held_envelope_refuses_the_registration(world, monkeypatch):
    who = holder(world)
    monkeypatch.setattr(envelope_hold, "held_until", lambda db, user, now=None: datetime.utcnow())
    status, _headers, body = call(world, who, body=_body())
    assert status == 403 and body["reason"] == "zk-envelope-hold", body
    assert rows(world, who) == []


def test_a_hold_placed_after_the_routes_first_look_is_seen_under_the_lock(world, monkeypatch):
    who = holder(world)
    looks = []

    def held_from_the_second_look(db, user, now=None):
        looks.append(1)
        return None if len(looks) == 1 else datetime.utcnow()
    monkeypatch.setattr(envelope_hold, "held_until", held_from_the_second_look)
    status, _headers, body = call(world, who, body=_body())
    assert (status, body["reason"], len(looks)) == (403, "zk-envelope-hold", 2)
    assert rows(world, who) == []


def _over_the_modulus(key):
    return bytes([0x01, 0x0D]) + key[2:]


def _point_off_the_curve(key):
    return key[:-1] + bytes([key[-1] ^ 1])


def _compressed_marker(key):
    return key[:1568] + b"\x02" + key[1569:]


@pytest.mark.parametrize("spoil", [_over_the_modulus, _point_off_the_curve, _compressed_marker])
def test_a_key_that_is_not_one_is_key_malformed(world, spoil):
    who = holder(world)
    answered(call(world, who, body=_body(spoil(KEY_A))), "key-malformed")
    assert rows(world, who) == []


def test_an_account_without_its_classical_key_is_refused(world):
    who = holder(world, pair=False)
    answered(call(world, who, body=_body()), "no-encryption-key")


def test_an_account_deleted_while_the_request_ran_is_account_gone(world):
    who = holder(world)
    world.gone = True
    status, _headers, body = call(world, who, body=_body())
    assert (status, body) == (401, {"detail": "Session has been terminated. Please login again.",
                                    "reason": "zk-account-gone"})


def test_the_first_key_waits_thirty_days(world):
    no_record = holder(world, waited=False)
    answered(call(world, no_record, body=_body()), "pq-key-waiting")
    recent = holder(world, waited=False)
    with world.factory() as db:
        db.add(m.ZkWebOnlyChoice(user_id=recent, first_fetch_at=datetime.utcnow() - timedelta(days=29)))
        db.commit()
    answered(call(world, recent, body=_body()), "pq-key-waiting")
    old_app = holder(world, waited=False)
    with world.factory() as db:
        db.add(m.ZkWebOnlyChoice(user_id=old_app, first_fetch_at=datetime.utcnow() - timedelta(days=60)))
        db.add(m.ZkEnvelopeFetch(user_id=old_app, client_kind="token", client_ref="r", client_name="an old app",
                                 last_fetch_at=datetime.utcnow(), last_without_header_at=datetime.utcnow()))
        db.commit()
    answered(call(world, old_app, body=_body()), "pq-key-waiting")
    passed = holder(world, waited=False)
    with world.factory() as db:
        db.add(m.ZkWebOnlyChoice(user_id=passed, first_fetch_at=datetime.utcnow() - timedelta(days=31)))
        db.add(m.ZkEnvelopeFetch(user_id=passed, client_kind="token", client_ref="r", client_name="an old app",
                                 last_fetch_at=datetime.utcnow() - timedelta(days=31),
                                 last_without_header_at=datetime.utcnow() - timedelta(days=31)))
        db.commit()
    assert call(world, passed, body=_body())[0] == 201


@pytest.mark.parametrize("setting", ["off", "admin-run"])
def test_no_first_key_while_the_server_writes_none(world, setting):
    world.setting = setting
    who = holder(world)
    answered(call(world, who, body=_body()), "pq-key-writes-off")
    replacing = holder(world)
    component(world, replacing, KEY_B, status="retired")
    status, _headers, body = call(world, replacing, body=_body(generation=2))
    assert (status, body["generation"], body["status"]) == (201, 2, "pending-pop"), body


def test_an_envelope_changed_in_another_tab_is_refused_before_any_write(world):
    who = holder(world)
    answered(call(world, who, body=_body(envelope="0" * 64)), "envelope-differs")
    assert rows(world, who) == [] and last_generation(world, who) is None


def test_a_retired_key_is_never_taken_again(world):
    who = holder(world)
    component(world, who, KEY_A, status="retired")
    answered(call(world, who, body=_body(KEY_A, generation=2)), "key-retired")
    assert rows(world, who) == [(1, "retired", _b64(KEY_A))]


def test_a_number_is_never_given_twice(world):
    who = holder(world)
    answered(call(world, who, body=_body(generation=2)), "generation-not-next")
    assert call(world, who, body=_body(KEY_A, generation=1))[0] == 201
    # While it waits, another key is refused and nothing is written: the waiting key stays as it was.
    for generation in (1, 2):
        answered(call(world, who, body=_body(KEY_B, generation=generation)), "waiting-exists")
    assert rows(world, who) == [(1, "pending-pop", _b64(KEY_A))] and last_generation(world, who) == 1
    # Once it is gone (retired, as by the envelope write that gives it up), its number is spent.
    with world.factory() as db:
        db.query(m.UserKeyComponent).filter(m.UserKeyComponent.user_id == who).update(
            {"status": "retired", "retired_at": datetime.utcnow()})
        db.commit()
    answered(call(world, who, body=_body(KEY_B, generation=1)), "generation-not-next")
    status, _headers, body = call(world, who, body=_body(KEY_B, generation=2))
    assert (status, body["generation"], body["created"]) == (201, 2, True)
    assert rows(world, who) == [(1, "retired", _b64(KEY_A)), (2, "pending-pop", _b64(KEY_B))]
    answered(call(world, who, body=_body(KEY_A, generation=3)), "key-retired")
    assert call(world, who, method="GET")[2]["next_generation"] == 3


def test_a_second_active_key_is_refused(world):
    who = holder(world)
    component(world, who, KEY_A)
    answered(call(world, who, body=_body(KEY_B, generation=2)), "active-exists")
    assert rows(world, who) == [(1, "active", _b64(KEY_A))]


# The refusals two at a time: the one earlier in the contract's order answers.
def test_where_two_refusals_hold_the_earlier_one_answers(world, monkeypatch):
    hold = {"on": False}
    monkeypatch.setattr(envelope_hold, "held_until",
                        lambda db, user, now=None: datetime.utcnow() if hold["on"] else None)
    who = holder(world)
    world.temp = True
    answered(call(world, who, body=b"{"), "zk-temporary-credential")
    world.temp, world.limited = False, True
    assert call(world, who, body=b"{")[0] == 422 and world.limits == []
    hybrid_kem.reset(hybrid_kem.Unavailable("x"))
    assert call(world, who, body=_body())[0] == 429
    world.limited, hold["on"] = False, True
    assert call(world, who, body=_body())[2]["reason"] == "crypto-unavailable"
    hybrid_kem.reset()
    assert call(world, who, body=_body(_over_the_modulus(KEY_A)))[2]["reason"] == "zk-envelope-hold"
    hold["on"] = False
    bare = holder(world, pair=False, waited=False)
    answered(call(world, bare, body=_body(_over_the_modulus(KEY_A))), "key-malformed")
    answered(call(world, bare, body=_body()), "no-encryption-key")
    world.setting = "off"
    # The setting before the wait, the order of the first envelope's write too.
    answered(call(world, holder(world, waited=False), body=_body()), "pq-key-writes-off")
    answered(call(world, holder(world), body=_body(envelope="0" * 64)), "pq-key-writes-off")
    world.setting = "on-unlock"
    answered(call(world, holder(world, waited=False), body=_body(envelope="0" * 64)), "pq-key-waiting")
    retired = holder(world)
    component(world, retired, KEY_A, status="retired")
    answered(call(world, retired, body=_body(KEY_A, generation=2, envelope="0" * 64)), "envelope-differs")
    component(world, retired, KEY_B, generation=2)
    answered(call(world, retired, body=_body(KEY_A, generation=7)), "key-retired")
    answered(call(world, retired, body=_body(KEY_C, generation=7)), "active-exists")


def test_a_deadlock_reruns_the_transaction_and_its_audit_is_sent_once(world, monkeypatch):
    who = holder(world)
    real, tries = hybrid_keys.register, []

    def deadlocks_once(db, *args, **kwargs):
        tries.append(1)
        if len(tries) == 1:
            db.query(m.User).filter(m.User.id == who).update({"username": "changed-then-rolled-back"})
            hybrid_keys._audit_later(db, who, "x", SimpleNamespace(id=uuid.uuid4(), generation=99), "never-sent")
            raise _deadlock()
        return real(db, *args, **kwargs)
    monkeypatch.setattr(hybrid_keys, "register", deadlocks_once)
    assert call(world, who, body=_body())[0] == 201
    assert len(tries) == 2 and len(world.audits) == 1 and world.audits[0]["details"]["generation"] == 1
    with world.factory() as db:
        assert db.get(m.User, who).username != "changed-then-rolled-back"


def _deadlock():
    from sqlalchemy.exc import OperationalError
    return OperationalError("SELECT 1", {}, SimpleNamespace(pgcode="40P01"))


def test_deadlocks_past_the_reruns_answer_busy_with_its_reason(world, monkeypatch):
    who = holder(world)
    tries = []

    def always(db, *args, **kwargs):
        tries.append(1)
        raise _deadlock()
    monkeypatch.setattr(hybrid_keys, "register", always)
    status, headers, body = call(world, who, body=_body())
    assert (status, body) == (503, {"detail": BUSY, "reason": "busy"})
    assert headers["retry-after"] == "5" and len(tries) == 3 and world.audits == []


def test_the_shared_busy_answers_carry_their_reason():
    from starlette.requests import Request
    request = Request({"type": "http", "method": "GET", "path": "/vaults", "headers": [], "query_string": b"",
                       "client": ("192.0.2.1", 1), "server": ("t", 80), "scheme": "http", "root_path": ""})
    answer = api._busy_answer(request, "a test")
    assert json.loads(answer.body) == {"detail": BUSY, "reason": "busy"}
    raised = api._busy_try_again()
    assert (raised.status_code, raised.detail, raised.more) == (503, BUSY, {"reason": "busy"})


# ---------------------------------------------------------------------------------------------------- the list

def test_ones_own_keys_are_listed_newest_first_with_every_field(world):
    who = holder(world)
    status, _headers, body = call(world, who, method="GET")
    assert (status, body) == (200, {"components": [], "next_generation": 1})
    made = call(world, who, body=_body())[2]
    status, _headers, body = call(world, who, method="GET")
    assert status == 200 and body["next_generation"] == 2
    [row] = body["components"]
    assert set(row) == {"component_id", "key_suite", "generation", "status", "public_key", "created_at",
                        "activated_at", "kit_acknowledged_at"}
    assert (row["component_id"], row["key_suite"], row["generation"], row["status"], row["public_key"]) == (
        made["component_id"], "0x0102", 1, "pending-pop", _b64(KEY_A))
    assert row["created_at"].endswith("Z") and datetime.fromisoformat(row["created_at"][:-1])
    assert (row["activated_at"], row["kit_acknowledged_at"]) == (None, None)
    assert world.limits == [("ecc:register", 15, 60)]


def test_the_next_number_never_goes_back_to_one_once_a_number_was_given(world):
    """Whether the only key was retired (so not listed), or a waiting key was removed and left no row at all."""
    retired = holder(world)
    component(world, retired, KEY_A, status="retired", generation=1)
    removed = holder(world)
    with world.factory() as db:
        db.add(m.UserKeyGeneration(user_id=removed, key_suite_id=0x0102, last_generation=1))
        db.commit()
    for who in (retired, removed):
        assert call(world, who, method="GET")[2] == {"components": [], "next_generation": 2}
        answered(call(world, who, body=_body(KEY_B, generation=1)), "generation-not-next")
        assert call(world, who, body=_body(KEY_B, generation=2))[0] == 201
        assert call(world, who, method="GET")[2]["next_generation"] == 3
    never = holder(world)
    assert call(world, never, method="GET")[2] == {"components": [], "next_generation": 1}


def test_a_retired_key_is_never_listed(world):
    who = holder(world)
    component(world, who, KEY_A, status="retired", generation=1)
    component(world, who, KEY_B, status="active", generation=2)
    component(world, who, KEY_C, status="pending-pop", generation=3)
    body = call(world, who, method="GET")[2]
    assert [(c["generation"], c["status"]) for c in body["components"]] == [(3, "pending-pop"), (2, "active")]
    assert body["components"][1]["activated_at"].endswith("Z")
    assert body["next_generation"] == 4
    other = holder(world)
    component(world, other, KEY_A, status="retired", generation=1)
    assert call(world, other, method="GET")[2] == {"components": [], "next_generation": 2}
    status, _headers, made = call(world, other, body=_body(KEY_B, generation=2))
    assert status == 201
    listed = call(world, other, method="GET")[2]
    assert [c["component_id"] for c in listed["components"]] == [made["component_id"]]
    assert all(_b64(KEY_A) != c["public_key"] for c in listed["components"])


# ------------------------------------------------------------------------- the envelope's replacement

ENVELOPE_V2 = '{"v":2,"envelope":"the version-2 bytes"}'
ENVELOPE_V2_NEXT = '{"v":2,"envelope":"the next version-2 bytes"}'
ENVELOPE_V1_NEXT = '{"v":1,"kdf":"x","sealed":"z"}'
PRIVATE = "/ecc/keys/private"


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def owner(world, monkeypatch):
    """A person with a real classical key and ``stored`` as the envelope; the second factor not asked."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)

    def make(stored, **made):
        who = person(world, **made)
        public = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        with world.factory() as db:
            pair = db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).one()
            pair.public_key, pair.encrypted_private_key = public, stored
            db.commit()
        return who, public
    return make


def stored_envelope(w, who):
    with w.factory() as db:
        return db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).one().encrypted_private_key


def challenges(w, who):
    with w.factory() as db:
        return db.query(m.ECCKeyUpdateChallenge).filter(m.ECCKeyUpdateChallenge.user_id == who).count()


def replace(w, who, public, envelope, headers=(), **fields):
    """PUT /ecc/keys/private with a proof made for ``envelope`` from a fresh challenge, and ``fields``."""
    from app.core.security import SecretPurpose, decrypt_secret_strict
    from app.services import ecc_update_pop
    status, _h, issued = call(w, who, "POST", None, path=PRIVATE + "/challenge")
    assert status == 200
    with w.factory() as db:
        row = db.get(m.ECCKeyUpdateChallenge, uuid.UUID(issued["challenge_id"]))
        server = decrypt_secret_strict(row.server_private_key, SecretPurpose.KEY_UPDATE_CHALLENGE_KEY,
                                       row=str(row.id))
    mac = ecc_update_pop.expected_mac(server, public, issued["challenge_id"], issued["nonce"], str(who), envelope)
    body = {"encrypted_private_key": envelope,
            "pop": {"challenge_id": issued["challenge_id"], "mac": _b64(mac)}, **fields}
    return call(w, who, "PUT", body, path=PRIVATE, headers=headers)


def test_a_version_2_write_without_replaces_is_refused_before_its_challenge_is_spent(world, owner):
    for stored in (ENVELOPE_V2, ENVELOPE):
        who, public = owner(stored)
        status, _h, answer = replace(world, who, public, ENVELOPE_V2_NEXT)
        assert (status, answer) == refusal("replaces-required")
        assert stored_envelope(world, who) == stored and challenges(world, who) == 1


def test_an_older_page_over_a_version_2_envelope_is_refused(world, owner):
    # Without replaces (the page that never sends it), and with the right one: the envelope is newer than the page.
    who, public = owner(ENVELOPE_V2)
    for fields in ({}, {"replaces": _sha(ENVELOPE_V2)}):
        status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, **fields)
        assert (status, answer) == refusal("envelope-form-older")
        assert stored_envelope(world, who) == ENVELOPE_V2


def test_replaces_naming_other_bytes_is_envelope_changed_first(world, owner):
    who, public = owner(ENVELOPE_V2)
    component(world, who, KEY_A)
    for envelope in (ENVELOPE_V2_NEXT, ENVELOPE_V1_NEXT):
        status, _h, answer = replace(world, who, public, envelope, replaces=_sha(ENVELOPE), keeps=[])
        assert (status, answer) == refusal("envelope-changed")
    assert stored_envelope(world, who) == ENVELOPE_V2


def test_a_write_that_leaves_out_a_key_in_use_or_waiting_is_refused(world, owner):
    who, public = owner(ENVELOPE_V2)
    active = component(world, who, KEY_A, status="active", generation=1)
    waiting = component(world, who, KEY_B, status="pending-pop", generation=2)
    retired = component(world, who, KEY_C, status="retired", generation=3)
    for keeps in (None, [], [str(active)], [str(waiting)], [str(retired)]):
        fields = {} if keeps is None else {"keeps": keeps}
        status, _h, answer = replace(world, who, public, ENVELOPE_V2_NEXT, replaces=_sha(ENVELOPE_V2), **fields)
        assert (status, answer) == refusal("components-not-kept")
        assert stored_envelope(world, who) == ENVELOPE_V2
    # Every key named: taken, a retired key and a key the server removed need not be (and are ignored).
    status, _h, answer = replace(world, who, public, ENVELOPE_V2_NEXT, replaces=_sha(ENVELOPE_V2),
                                 keeps=[str(waiting), str(active), str(uuid.uuid4())])
    assert (status, answer) == (200, {"ok": True, "message": "Encryption passphrase updated.",
                                      "envelope_sha256": _sha(ENVELOPE_V2_NEXT)})
    assert stored_envelope(world, who) == ENVELOPE_V2_NEXT


def test_an_older_page_over_an_older_envelope_without_keys_is_taken_as_before(world, owner):
    who, public = owner(ENVELOPE)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT)
    assert (status, answer) == (200, {"ok": True, "message": "Encryption passphrase updated.",
                                      "envelope_sha256": _sha(ENVELOPE_V1_NEXT)})
    # A first version-2 envelope names the bytes it replaces.
    status, _h, answer = replace(world, who, public, ENVELOPE_V2, replaces=_sha(ENVELOPE_V1_NEXT))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V2))


@pytest.mark.parametrize("setting", ["off", "on-unlock"])
@pytest.mark.parametrize("waited", [True, False], ids=["waited", "waiting"])
@pytest.mark.parametrize("named", [False, True], ids=["without replaces", "with replaces"])
def test_an_older_page_over_an_older_envelope_is_taken_whatever_the_setting_and_the_wait(world, owner, setting,
                                                                                          waited, named):
    """The refusal of a first version-2 envelope never catches an older one written over an older one: while
    CRYPTO_REWRAP is off, and while the person's wait for a first key runs."""
    world.setting = setting
    who, public = owner(ENVELOPE, waited=waited)
    extra = {"replaces": _sha(ENVELOPE)} if named else {}
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, **extra)
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V1_NEXT))
    assert stored_envelope(world, who) == ENVELOPE_V1_NEXT


@pytest.mark.parametrize("bad", [{"replaces": "A" * 64}, {"replaces": "a" * 63}, {"keeps": ["not an id"]},
                                 {"keeps": "x"}])
def test_a_replacement_the_route_cannot_read_is_request_invalid(world, owner, bad):
    who, public = owner(ENVELOPE_V2)
    status, _h, answer = replace(world, who, public, ENVELOPE_V2_NEXT, **bad)
    assert status == 422 and isinstance(answer["detail"], list)
    assert stored_envelope(world, who) == ENVELOPE_V2


# ------------------------------------------------------------------------------- the registration's later rules

def test_no_key_is_registered_under_an_envelope_of_the_older_form(world):
    """An envelope of the older form cannot hold a key's seed: a key registered under it, once active, would be
    stored nowhere. The registration names the stored bytes rightly and is still refused, and writes nothing."""
    who = person(world)
    answered(call(world, who, body=_body(envelope=ENVELOPE_SHA256)), "envelope-differs")
    assert rows(world, who) == [] and last_generation(world, who) is None and world.audits == []


def test_the_same_waiting_key_again_gets_its_answer_whatever_the_setting(world):
    who = holder(world)
    first = call(world, who, body=_body())[2]
    world.setting = "off"
    status, _headers, again = call(world, who, body=_body())
    assert (status, again) == (201, {**first, "created": False})


@pytest.mark.parametrize("setting", ["off", "on-unlock"])
def test_an_account_once_given_a_number_is_not_asked_the_wait_or_the_setting(world, setting):
    """The first key is the key of an account never given a number (its number row): the number alone says it."""
    world.setting = setting
    who = holder(world, waited=False)
    with world.factory() as db:
        db.add(m.UserKeyGeneration(user_id=who, key_suite_id=0x0102, last_generation=1))
        db.commit()
    status, _headers, body = call(world, who, body=_body(generation=2))
    assert (status, body["generation"], body["created"]) == (201, 2, True)


def test_a_second_key_while_one_waits_is_refused_in_its_place_among_the_refusals(world):
    assert hybrid_keys.REFUSALS["waiting-exists"] == (
        409, "Your post-quantum key is being set up in another tab or on another device. Try again in a moment.")
    who = holder(world)
    waiting = component(world, who, KEY_A, status="pending-pop")
    before = rows(world, who)
    # Earlier answers win: the envelope named wrongly, the same key again.
    answered(call(world, who, body=_body(KEY_B, generation=2, envelope="0" * 64)), "envelope-differs")
    status, _headers, again = call(world, who, body=_body(KEY_A, generation=5))
    assert (status, again["component_id"], again["created"]) == (201, str(waiting), False)
    # Then waiting-exists, before the number's check.
    answered(call(world, who, body=_body(KEY_B, generation=5)), "waiting-exists")
    # active-exists answers before it.
    component(world, who, KEY_C, generation=2)
    answered(call(world, who, body=_body(KEY_B, generation=3)), "active-exists")
    assert rows(world, who) == before + [(2, "active", _b64(KEY_C))] and len(world.audits) == 0


def test_an_older_envelope_that_says_it_keeps_a_key_is_refused(world, owner):
    """Only an envelope of the newer form holds a key's seed: an older one naming a key in keeps is refused."""
    who, public = owner(ENVELOPE)
    active = component(world, who, KEY_A)
    for keeps in ([str(active)], [str(uuid.uuid4())]):
        status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, keeps=keeps)
        assert (status, answer) == refusal("components-not-kept")
        assert stored_envelope(world, who) == ENVELOPE


def test_another_persons_waiting_key_is_not_one_to_keep(world, owner):
    who, public = owner(ENVELOPE)
    other = person(world)
    component(world, other, KEY_B, status="pending-pop")
    component(world, other, KEY_C, status="active", generation=2)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT)
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V1_NEXT))
