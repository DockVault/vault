"""What a vault stored of addresses before it was told to keep none goes (app/core/address_removal.py), offline, on a
throwaway SQLite database with a chain of its own (tests/_removal_env.py).

- The record: none in a vault that never turned the switch on; one Activity row for each change; a new database has
  nothing to take out and says nothing of it.
- What is no record goes with the first pass: beside sessions, uploads and sign-ins under way, counts and locks under
  an address in the database and in the cache, the words of notices, a saved search, a detection marked expected, a
  provider's token that names one, in the database or waiting in the cache. Only the vault's own keys are touched there.
- The cache's copy on the disk is over only once its server shows one begun after the deletion that ended well; what a
  server does not answer is said once, in the log and in Settings.
- Alerts and failed sign-ins kept in full go in the held job, but for those a rule keeps, which are named.
- The audit log's go through a removal the server asks for, and the chain still verifies: no waiting time, of
  addresses alone, only while .env keeps none, and nobody cancels it on a page.
- With the switch off nothing of all this runs.

What PostgreSQL keeps of the values apart from the rows is in tests/test_address_removal_pg.py, and the cache's copy on
the disk of a real Redis in tests/test_address_removal_redis.py.
"""
import base64
import json
import shutil
import uuid
from datetime import datetime, timedelta

import pytest
from redis.exceptions import NoPermissionError, ResponseError
from sqlalchemy.exc import OperationalError

from _audit_chain_env import T0, failures
from _erase_env import add_tables
from _removal_env import RemovalEnv, until
from app.core import address_removal as gone
from app.core import audit_chain_format as fmt
from app.core import audit_chain_policy as pol
from app.core import audit_chain_restore as restore
from app.core import audit_head_record as hr
from app.core import audit_integrity as ai
from app.core import audit_privacy as ap
from app.core import audit_rewrite as rw
from app.core import audit_value_removal as vr
from app.core import retention, rollback_markers
from app.core.config import settings
from app.core.models import (ActiveSession, ActivitySavedSearch, AuditLog, AuditSeal, AuditValueRemoval, Notification,
                             PendingLogin, RateLimitRecord, ReceiverUploadSession, SecurityAlert, SecurityRecord,
                             SignInLockout, SignInPhantom, SsoSession, TripwireExpected)
from app.core.security import SecretPurpose, decrypt_secret_strict, encrypt_secret
from app.services.sso_sign_in import NO_HINT

pytestmark = pytest.mark.unit

V4, V6 = "203.0.113.77", "2001:db8:aa:bb::1"
PLACE = "place-" + "0a" * 16
FAR_OFF = datetime(2099, 1, 2, 3, 4)


class Cache:
    """The few calls of the cache the job makes. A copy it is told to write (``copy``: the keys and commands in it) is
    done after ``takes`` looks at INFO, with what the keys were when it was begun, or as ``ends`` says: "err", or
    "stopped", which leaves no trace in the server's account."""

    def __init__(self, texts=(), hashes=None):
        self.texts, self.hashes, self.values = set(texts), dict(hashes or {}), {}
        self.config = {"save": "3600 1 300 100", "appendonly": "no"}
        self.asked, self.refuses = [], {}
        self.slow = ["SCAN 0 COUNT 500", f"DEL rate_limit:login_ip:{V4}"]
        self.copy, self.under, self.takes, self.ends = {}, None, 1, "ok"
        self.server = {"run_id": "a", "rdb_bgsave_in_progress": 0, "rdb_last_bgsave_status": "ok",
                       "rdb_last_save_time": 1000, "aof_rewrite_in_progress": 0, "aof_rewrite_scheduled": 0,
                       "aof_last_bgrewrite_status": "ok"}

    def _ask(self, name):
        self.asked.append(name)
        if name in self.refuses:
            raise self.refuses[name] if isinstance(self.refuses[name], Exception) else ResponseError(self.refuses[name])

    def config_get(self, name):
        self._ask("config")
        return {name: self.config[name]} if name in self.config else {}

    BUSY = {"save": "rdb_bgsave_in_progress", "rewrite": "aof_rewrite_in_progress"}

    def writes(self, kind):
        assert self.under is None, "two copies at once"
        self.under = [kind, self.takes, sorted(self.texts)]
        self.server[self.BUSY[kind]] = 1

    def bgsave(self, schedule=True):
        self._ask("save")
        self.writes("save")

    def bgrewriteaof(self):
        self._ask("rewrite")
        self.writes("rewrite")

    def info(self):
        self._ask("info")
        self.server["now"] = self.server.get("now", 1000) + 1
        if self.under:
            self.under[1] -= 1
            if self.under[1] < 0:
                kind, _, what = self.under
                self.under = None
                self.server[self.BUSY[kind]] = 0
                if self.ends != "stopped":
                    self.server[{"save": "rdb_last_bgsave_status", "rewrite": "aof_last_bgrewrite_status"}[kind]] = self.ends
                if self.ends == "ok":
                    self.copy[kind] = what
                    if kind == "save":
                        self.server["rdb_last_save_time"] = self.server["now"]
        return dict(self.server)

    def get(self, raw):
        value = self.values.get(raw.decode())
        return value.encode() if value is not None else None

    def slowlog_get(self, num=None):
        self._ask("slow")
        return [{"id": n, "command": text.encode()} for n, text in enumerate(self.slow[:num])]

    def slowlog_reset(self):
        self._ask("slow gone")
        self.slow = []

    def scan_iter(self, count=None, _type=None, match=None):
        names = {"HASH": list(self.hashes), "STRING": list(self.texts)}.get(_type, [*self.texts, *self.hashes])
        return iter([n.encode() for n in names])

    def delete(self, raw):
        name = raw.decode()
        known = name in self.texts or name in self.hashes
        self.texts.discard(name)
        self.hashes.pop(name, None)
        return int(known)

    def hkeys(self, raw):
        return [f.encode() for f in self.hashes[raw.decode()]]

    def hdel(self, raw, *fields):
        for f in fields:
            self.hashes[raw.decode()].pop(f.decode())
        return len(fields)


@pytest.fixture
def cache(monkeypatch):
    from app.core import database
    store = Cache()
    monkeypatch.setattr(database, "redis_client", store)
    monkeypatch.setattr(gone, "_COPY_PAUSE_SECONDS", 0)
    return store


@pytest.fixture
def env(monkeypatch, tmp_path, cache):
    monkeypatch.delenv(pol.NO_ADDRESSES_INPUT, raising=False)
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    e = RemovalEnv(monkeypatch, tmp_path, audit_archive_start_after_days=0)
    add_tables(e.engine, (ActiveSession, PendingLogin, RateLimitRecord, ReceiverUploadSession, SignInLockout,
                          SignInPhantom, SsoSession, TripwireExpected))
    e.said = []
    monkeypatch.setattr(retention, "_say", e.said.append)
    yield e
    e.close()


def switch(env, on):
    """.env as the next start finds it: the app's configuration and the environment the chain reads."""
    env.monkeypatch.setattr(settings, "keep_no_addresses", on)
    if on:
        env.monkeypatch.setenv(pol.NO_ADDRESSES_INPUT, "true")
    else:
        env.monkeypatch.delenv(pol.NO_ADDRESSES_INPUT, raising=False)


def start(env, new_database=False):
    with env.session() as db:
        return gone.record(db, new_database=new_database, now=env.clock())


def status(env):
    with env.session() as db:
        return gone.status(db)


def add(env, *rows):
    with env.session() as db:
        db.add_all(rows)
        db.commit()


def all_of(env, model):
    with env.session() as db:
        return db.query(model).all()


def changes(env):
    with env.session() as db:
        return [r.details for r in db.query(AuditLog).filter(AuditLog.action == gone.CHANGED_ACTION)
                .order_by(AuditLog.timestamp).all()]


# --------------------------------------------------------------------------- the record of the switch

def test_a_vault_that_keeps_addresses_records_nothing(env):
    assert start(env) is None and changes(env) == [] and status(env) == {"kept": True}
    with env.session() as db:
        assert gone.recorded(db) is None
    assert gone.start_line(status(env)) is None


def test_each_change_of_the_switch_stands_in_the_activity_log_once(env):
    switch(env, True)
    assert start(env) == (gone.KEPT, gone.NONE_KEPT)
    assert start(env) is None                                             # the next start finds it recorded
    state = status(env)
    assert state["kept"] is False and state["cleared_at"] is None and state["since"] == "2026-10-20T09:00:00Z"
    assert "are being taken out" in gone.start_line(state)
    switch(env, False)
    env.clock.advance(hours=1)
    assert start(env) == (gone.NONE_KEPT, gone.KEPT) and start(env) is None
    assert changes(env) == [{"old": gone.KEPT, "new": gone.NONE_KEPT}, {"old": gone.NONE_KEPT, "new": gone.KEPT}]
    assert status(env) == {"kept": True}


def test_a_new_vault_has_nothing_to_take_out(env):
    switch(env, True)
    assert start(env, new_database=True) is None and changes(env) == []
    state = status(env)
    assert state["fresh"] and state["cleared_at"] and state["waits"] == []
    assert gone.start_line(state) == "KEEP_NO_ADDRESSES is on: this vault keeps no addresses."


def test_the_action_is_one_the_activity_page_knows():
    from app.core import audit_catalog
    assert audit_catalog.lookup(gone.CHANGED_ACTION).category == "administration"


# --------------------------------------------------------------------------- what is no record

def _stored(env, cache):
    user = uuid.uuid4()
    add(env,
        ActiveSession(id=uuid.uuid4(), user_id=user, session_token="t", ip_address=V4),
        ReceiverUploadSession(session_id=uuid.uuid4(), client_ip=V6),
        PendingLogin(id=uuid.uuid4(), client_ip=V4),
        SignInLockout(id=uuid.uuid4(), user_id=user, source=V4, failed_attempts=3),
        SignInLockout(id=uuid.uuid4(), user_id=user, source="*", failed_attempts=3),
        SignInLockout(id=uuid.uuid4(), user_id=user, source=PLACE, failed_attempts=1),
        SignInPhantom(key=f"{V4}:abcd", state="1"), SignInPhantom(key="*:abcd", state="1"),
        RateLimitRecord(id=uuid.uuid4(), identifier="2001:db8:aa:bb::/64", action="login", attempt_count=2),
        RateLimitRecord(id=uuid.uuid4(), identifier=PLACE, action="login", attempt_count=2),
        Notification(id=uuid.uuid4(), user_id=user, type="temp_login", title="t",
                     body=f"Your temporary credential was used from {V4}."),
        Notification(id=uuid.uuid4(), user_id=user, type="message", title="t", body=f"Ada wrote: from {V4}"),
        ActivitySavedSearch(id=uuid.uuid4(), user_id=user, name="s", filters={"ip": V4, "q": "x"}),
        TripwireExpected(id=uuid.uuid4(), detector="d", match={"client_ip": V4, "user": "a"}),
        TripwireExpected(id=uuid.uuid4(), detector="d", match={"user": "a"}))
    cache.texts |= {f"rate_limit:login_ip:{V4}", "chat:online:1", f"signup_ip:{PLACE}"}
    cache.hashes["publiclink:wrong:1"] = {V4: 1, PLACE: 1}


def _pass(env, job):
    return job(retention.Pass(env.session, now=env.clock()))


def test_what_is_no_record_goes_with_the_first_pass(env, cache):
    _stored(env, cache)
    switch(env, True)
    start(env)
    _pass(env, gone.run_stored)
    assert [r.ip_address for r in all_of(env, ActiveSession)] == [""]
    assert [r.client_ip for r in all_of(env, ReceiverUploadSession) + all_of(env, PendingLogin)] == [None, None]
    assert sorted(r.source for r in all_of(env, SignInLockout)) == ["*", PLACE]
    assert [r.key for r in all_of(env, SignInPhantom)] == ["*:abcd"]
    assert [r.identifier for r in all_of(env, RateLimitRecord)] == [PLACE]
    said = {r.type: r.body for r in all_of(env, Notification)}
    assert said == {"temp_login": "Your temporary credential was used.", "message": f"Ada wrote: from {V4}"}
    assert [r.filters for r in all_of(env, ActivitySavedSearch)] == [{"q": "x"}]
    assert [r.match for r in all_of(env, TripwireExpected)] == [{"user": "a"}]
    assert cache.texts == {"chat:online:1", f"signup_ip:{PLACE}"}
    assert cache.hashes == {"publiclink:wrong:1": {PLACE: 1}} and cache.slow == []
    with env.session() as db:
        assert gone.recorded(db)["stored"] is True
    add(env, ActiveSession(id=uuid.uuid4(), user_id=uuid.uuid4(), session_token="u", ip_address=V4))
    assert _pass(env, gone.run_stored).cleared == 0                      # over: nothing is read again


def _token(**claims):
    """An identity provider's token with ``claims``, as far as the vault reads one it checked before."""
    body = {"iss": "https://203.0.113.5/realm", "aud": "https://198.51.100.9", "sub": "subject-1", **claims}
    return "eyJh." + base64.urlsafe_b64encode(json.dumps(body).encode()).decode().rstrip("=") + ".sig"


def test_a_providers_token_that_names_an_address_goes_and_any_other_stays(env, cache):
    plain = _token(email="a@example.com")
    kept = {name: uuid.uuid4() for name in ("plain", "names one", "in a list", "unreadable", "gone before", "none")}
    sealed = {"plain": encrypt_secret(plain), "names one": encrypt_secret(_token(ipaddr=V4)),
              "in a list": encrypt_secret(_token(ctx={"seen": ["x", V6]})), "unreadable": encrypt_secret("eyJh.%%.x"),
              "gone before": "not one of ours", "none": None}
    add(env, *(SsoSession(session_id=kept[k], provider_id=uuid.uuid4(), auth_time=T0, idp_sid=k, id_token_enc=sealed[k])
               for k in kept))
    switch(env, True)
    start(env)
    _pass(env, gone.run_stored)

    def opened(value):
        return value and decrypt_secret_strict(value, SecretPurpose.SSO_ID_TOKEN)
    now = {r.idp_sid: r.id_token_enc for r in all_of(env, SsoSession)}
    assert now["plain"] == sealed["plain"] and opened(now["plain"]) == plain, "the vault's and the provider's own names"
    assert [opened(now[k]) for k in ("names one", "in a list", "unreadable")] == [NO_HINT] * 3
    assert now["gone before"] is None and now["none"] is None


def test_a_token_waiting_in_the_cache_for_the_second_step_goes_too(env, cache):
    """Begun before the switch and finished after the first pass, that sign-in would put the token into the database."""
    held = {"sso:logout-hint:1": _token(ipaddr=V4), "sso:logout-hint:2": _token(sid="s"), "sso:logout-hint:3": None}
    cache.texts |= set(held)
    cache.values = {k: encrypt_secret(v) if v else "unreadable" for k, v in held.items()}
    switch(env, True)
    start(env)
    _pass(env, gone.run_stored)
    assert cache.texts == {"sso:logout-hint:2"}


def _stored_is_over(env):
    with env.session() as db:
        return bool(gone.recorded(db).get("stored"))


def _waits(env):
    """What the vault says it waits for with the cache's step, as Settings shows it."""
    _pass(env, gone.run_recorded)
    return status(env)["waits"]


def _switched_on(env, cache):
    cache.texts.add(f"rate_limit:login_ip:{V4}")
    cache.copy = {"save": ["an older copy"], "rewrite": ["an older copy"]}
    switch(env, True)
    start(env)


@pytest.mark.parametrize("config,kept", [
    ({"save": "3600 1", "appendonly": "no"}, ["save"]), ({"save": "", "appendonly": "yes"}, ["rewrite"]),
    ({"save": "3600 1", "appendonly": "yes"}, ["rewrite", "save"]), ({"save": "", "appendonly": "no"}, []),
])
def test_the_caches_copy_on_the_disk_is_written_again_where_it_keeps_one(env, cache, config, kept):
    """Else it holds the keys that were deleted until enough of them changed for the cache to save by itself. A cache
    that keeps nothing on the disk is not made to."""
    _switched_on(env, cache)
    cache.config = config
    _pass(env, gone.run_stored)
    assert [a for a in cache.asked if a in ("save", "rewrite")] == kept and cache.texts == set()
    assert [k for k, what in cache.copy.items() if what == []] == sorted(kept, reverse=True)
    assert _stored_is_over(env) and status(env)["beyond"] is None and env.said == []


def test_a_copy_that_takes_long_is_waited_for(env, cache, monkeypatch):
    monkeypatch.setattr(gone, "_COPY_SECONDS", 0)
    _switched_on(env, cache)
    cache.takes = 3
    _pass(env, gone.run_stored)
    assert not _stored_is_over(env) and gone.CACHE_WRITES in _waits(env)
    _pass(env, gone.run_stored)
    assert not _stored_is_over(env) and cache.asked.count("save") == 1, "the one under way is looked at, not begun anew"
    while not _stored_is_over(env):
        _pass(env, gone.run_stored)
    assert cache.asked.count("save") == 1 and cache.copy["save"] == []


@pytest.mark.parametrize("kind,config", [("save", {"save": "3600 1", "appendonly": "no"}),
                                         ("rewrite", {"save": "", "appendonly": "yes"})])
def test_a_copy_that_could_not_be_written_is_not_taken_for_one(env, cache, kind, config):
    """The folder is full, or not the server's to write to: the old copy is still there, with the addresses in it."""
    _switched_on(env, cache)
    cache.config, cache.ends = config, "err"
    for _ in range(2):
        _pass(env, gone.run_stored)
        assert not _stored_is_over(env) and gone.CACHE_FAILED in _waits(env) and cache.copy[kind] == ["an older copy"]
    assert len(env.said) == 2 and gone.CACHE_FAILED in env.said[0]
    cache.ends = "ok"
    _pass(env, gone.run_stored)
    assert _stored_is_over(env) and cache.copy[kind] == [] and gone.CACHE_FAILED not in _waits(env)


def test_the_server_that_cannot_begin_a_copy_has_not_written_one(env, cache):
    _switched_on(env, cache)
    cache.refuses = {"save": "Can't save in background: fork: Cannot allocate memory"}
    _pass(env, gone.run_stored)
    assert not _stored_is_over(env) and gone.CACHE_FAILED in _waits(env)


def test_a_copy_begun_before_the_keys_went_is_not_taken_for_a_new_one(env, cache):
    _switched_on(env, cache)
    cache.writes("save")
    _pass(env, gone.run_stored)
    assert _stored_is_over(env) and cache.asked.count("save") == 1 and cache.copy["save"] == []


def test_a_copy_begun_before_a_later_deletion_is_not_enough(env, cache, monkeypatch):
    """A process of the release before that still ran wrote one more key while the copy was being written."""
    monkeypatch.setattr(gone, "_COPY_SECONDS", 0)
    _switched_on(env, cache)
    _pass(env, gone.run_stored)
    late = f"rate_limit:login_ip:{V6}"
    cache.texts.add(late)
    cache.under[2].append(late)
    monkeypatch.setattr(gone, "_COPY_SECONDS", 10)
    _pass(env, gone.run_stored)
    assert _stored_is_over(env) and cache.asked.count("save") == 2 and cache.copy["save"] == []


@pytest.mark.parametrize("what", ["stopped", "started again"])
def test_a_copy_that_was_broken_off_is_begun_again(env, cache, monkeypatch, what):
    """The server says "ok" of its last save, which is the one before the deletion."""
    monkeypatch.setattr(gone, "_COPY_SECONDS", 0)
    _switched_on(env, cache)
    _pass(env, gone.run_stored)
    if what == "stopped":
        cache.ends = "stopped"
        while cache.under:
            cache.info()
    else:
        cache.under = None
        cache.server |= {"run_id": "b", "rdb_bgsave_in_progress": 0, "rdb_last_save_time": 2000}
    assert not _stored_is_over(env) and cache.copy["save"] == ["an older copy"]
    cache.ends = "ok"
    monkeypatch.setattr(gone, "_COPY_SECONDS", 10)
    _pass(env, gone.run_stored)
    assert _stored_is_over(env) and cache.asked.count("save") == 2 and cache.copy["save"] == []


@pytest.mark.parametrize("refuses", [
    dict.fromkeys(("config", "save", "rewrite", "info", "slow"), NoPermissionError("this user has no permissions to run it")),
    {"config": "unknown command 'CONFIG'"}, {"info": "unknown command 'INFO'"},
    {"save": "BGSAVE is not allowed"}, {"slow": "unknown command 'SLOWLOG'"}])
def test_a_server_that_does_not_answer_holds_nothing_up_and_its_keeper_is_told_once(env, cache, refuses):
    _switched_on(env, cache)
    cache.refuses = refuses
    _pass(env, gone.run_stored)
    assert cache.texts == set() and _stored_is_over(env)
    _pass(env, gone.run_stored)
    assert env.said == [f"Warning: KEEP_NO_ADDRESSES: {gone.CACHE_UNSEEN}"]
    assert status(env)["beyond"] == gone.CACHE_UNSEEN + "."


def test_it_is_said_once_also_where_something_else_takes_more_passes(env, cache):
    _switched_on(env, cache)
    cache.refuses, cache.ends = {"slow": "unknown command 'SLOWLOG'"}, "err"
    for _ in range(3):
        _pass(env, gone.run_stored)
        assert not _stored_is_over(env)
    assert [gone.CACHE_UNSEEN in said for said in env.said].count(True) == 1 and len(env.said) == 4


@pytest.mark.parametrize("lacks", ["save", "appendonly", "rdb_last_bgsave_status", "run_id"])
def test_a_server_that_leaves_a_thing_out_of_its_answer_has_not_answered(env, cache, lacks):
    _switched_on(env, cache)
    cache.config.pop(lacks, None)
    cache.server.pop(lacks, None)
    _pass(env, gone.run_stored)
    assert _stored_is_over(env) and status(env)["beyond"]


def test_what_is_under_way_as_the_switch_is_turned_on_ends_before_the_copy_is_written(env, cache):
    """A sign-in begun a minute before has the address in its value. It ends by itself; written then, the copy on the
    disk would hold it for as long as nothing much changes in the cache."""
    _switched_on(env, cache)
    cache.texts |= {"sso:state:1", "shop:visit"}
    cache.values = {"sso:state:1": json.dumps({"client_ip": V4}), "shop:visit": V4}
    _pass(env, gone.run_stored)
    assert not _stored_is_over(env) and gone.CACHE_UNDER_WAY in _waits(env) and "save" not in cache.asked
    cache.texts.discard("sso:state:1")
    _pass(env, gone.run_stored)
    assert _stored_is_over(env) and cache.copy["save"] == ["shop:visit"]


def test_nothing_that_names_an_address_is_under_way_for_longer_than_that(env, cache):
    from app.api import api_server
    from app.core import sign_in_codes, sso_state
    from app.services import sign_in
    assert gone._UNDER_WAY_SECONDS >= max(sso_state.STATE_TTL_SECONDS, sso_state.HANDOVER_TTL_SECONDS,
                                          sign_in_codes.CODE_TTL_SECONDS, sign_in.PRE_AUTH_TTL_MINUTES * 60,
                                          api_server._PUBLINK_GRANT_TTL)
    _switched_on(env, cache)
    cache.texts.add("operation:1")
    cache.values = {"operation:1": json.dumps({"filename": f"trace of {V4}.txt"})}     # a person's own words
    env.clock.at += timedelta(seconds=gone._UNDER_WAY_SECONDS)
    _pass(env, gone.run_stored)
    assert _stored_is_over(env)


def test_what_other_programs_keep_in_the_same_cache_stays(env, cache):
    """A key is the vault's by the beginning of its name (app/core/cache_names.py), and the list of slow commands is the
    whole server's: it is emptied only where a command in it names an address."""
    theirs = {"shop:cart:10.1.2.3", "allowlist:198.51.100.7", f"geo:cache:{V6}", f"my_rate_limit:{V4}"}
    cache.texts |= theirs | {f"rate_limit:login_ip:{V4}", f"login_phantom:{V6}|ab", f"notelink:fail:{V4}"}
    cache.hashes |= {"shop:hosts": {V4: 1}, "receiver:wrong:1": {V6: 1}}
    cache.slow = ["GET shop:cart:7", "SCAN 0 COUNT 500"]
    switch(env, True)
    start(env)
    _pass(env, gone.run_stored)
    assert cache.texts == theirs and cache.hashes == {"shop:hosts": {V4: 1}, "receiver:wrong:1": {}}
    assert cache.slow and "slow gone" not in cache.asked


def test_a_cache_that_cannot_be_read_is_asked_again(env, cache, monkeypatch):
    switch(env, True)
    start(env)
    monkeypatch.setattr(cache, "scan_iter", lambda **k: (_ for _ in ()).throw(ConnectionError("down")))
    _pass(env, gone.run_stored)
    assert not _stored_is_over(env) and gone.CACHE_AWAY in _waits(env)
    assert len(env.said) == 1 and "the next pass tries again" in env.said[0]


def test_with_the_switch_off_neither_job_touches_anything(env, cache):
    _stored(env, cache)
    add(env, SecurityRecord(id=uuid.uuid4(), at=T0, kind="login_failure", name="x", address=V4))
    before = (set(cache.texts), dict(cache.hashes))
    for job in (gone.run_stored, gone.run_recorded):
        done = _pass(env, job)
        assert (done.cleared, done.deleted) == (0, 0)
    assert all_of(env, ActiveSession)[0].ip_address == V4 and all_of(env, SecurityRecord)[0].address == V4
    assert (cache.texts, cache.hashes) == before


# --------------------------------------------------------------------------- the records

def test_alerts_and_failed_sign_ins_lose_theirs(env):
    add(env,
        SecurityAlert(id=uuid.uuid4(), event_type="a", severity="warning", ip_address=V4, message="3 from {ip_address}",
                      details={"client_ip": V4, "n": 3}),
        SecurityAlert(id=uuid.uuid4(), event_type="b", severity="warning", ip_address=None, message=f"seen from {V6}",
                      details=None),
        SecurityRecord(id=uuid.uuid4(), at=T0, kind="login_failure", name="x", address=V4))
    env.put(T0 - timedelta(hours=30), ip_address=V4)
    env.run_until_sealed()
    switch(env, True)
    start(env)
    _pass(env, gone.run_recorded)
    alerts = {a.event_type: a for a in all_of(env, SecurityAlert)}
    assert alerts["a"].ip_address is None and V4 not in json.dumps(alerts["a"].details) and alerts["a"].details["n"] == 3
    assert alerts["a"].message == "3 from {ip_address}" and alerts["b"].message == "seen from {ip_address}"
    assert [r.address for r in all_of(env, SecurityRecord)] == [None]


@pytest.mark.parametrize("address", [V4, V6, f"::ffff:{V4}"])
@pytest.mark.parametrize("before", ["\n", "\t", "\u00a0", "\uff08", "\u756a", " "],
                         ids=["line-break", "tab", "hard-space", "full-width-bracket", "japanese", "space"])
def test_an_address_in_an_alerts_details_is_found_beside_any_character(env, before, address):
    """The details are looked through value by value. Mutation: turned into JSON first, where a line break ends in the
    letter "n": caught."""
    add(env, SecurityAlert(id=uuid.uuid4(), event_type="a", severity="warning", ip_address=None, message="m",
                           details={"said": [f"twice{before}{address}\nx"], "n": 3}))
    switch(env, True)
    start(env)
    _pass(env, gone.run_recorded)
    assert all_of(env, SecurityAlert)[0].details == {"said": [f"twice{before}-\nx"], "n": 3}


def test_a_row_a_rule_keeps_stays_and_is_named(env, monkeypatch):
    kept, free = uuid.uuid4(), uuid.uuid4()
    monkeypatch.setattr(retention, "deletable", lambda model, now, *also: [*also, model.id != kept])
    add(env, *(SecurityRecord(id=i, at=T0, kind="login_failure", name="x", address=V4) for i in (kept, free)))
    env.put(T0 - timedelta(hours=30), ip_address=V4)
    env.run_until_sealed()
    switch(env, True)
    start(env)
    _pass(env, gone.run_recorded)
    assert {r.id: r.address for r in all_of(env, SecurityRecord)} == {kept: V4, free: None}
    assert "1 failed sign-ins a hold keeps as they are" in status(env)["waits"]
    assert status(env)["cleared_at"] is None


def _with_history(env, days=3):
    """Rows of some days before and the day of T0, sealed; one with addresses in its details."""
    ids = [env.put(T0 - timedelta(days=d, hours=h), ip_address=address)
           for d in range(1, days + 1) for h, address in ((2, V4), (3, V6), (4, None))]
    ids.append(env.put(T0 - timedelta(hours=5), ip_address=None, recorded={"ip": "203.0.113.0/24"}))
    env.run_until_sealed()
    return ids


def test_the_audit_logs_addresses_go_within_the_day_and_its_chain_verifies(env):
    ids = _with_history(env)
    switch(env, True)
    start(env)
    asked_at = env.clock()
    assert until(env, lambda: status(env)["cleared_at"] is not None, step=0.25, hours=24)
    assert env.clock() - asked_at <= timedelta(hours=2, minutes=45)       # the hour it was asked in, sealed, and a pass
    for i in ids:
        row = env.get(i)
        assert row.ip_address is None and "ip" not in (row.recorded or {})
        assert row.user_agent == "Mozilla/5.0 test" and row.username == "alice"     # and nothing else goes
    assert failures(env.verify()) == []
    with env.session() as db:
        record = gone.recorded(db)
        assert record["removal"] is True and record["waits"] == []
    assert any("are gone" in line for line in env.said)
    assert "are gone since" in gone.start_line(status(env))
    # Once over it is over: the next passes ask for nothing more.
    asked = [s.seq for s in env.seals() if s.kind == "request"]
    env.passes(24)
    assert [s.seq for s in env.seals() if s.kind == "request"] == asked and len(asked) == 1


def test_a_hold_stops_the_records_and_says_so(env, monkeypatch):
    ids = _with_history(env, days=1)
    switch(env, True)
    start(env)
    env.settings.retention_hold = True
    monkeypatch.setenv("RETENTION_HOLD", "true")
    env.passes(12, step=3)
    assert env.get(ids[0]).ip_address == V4
    assert status(env)["cleared_at"] is None and gone.HELD in status(env)["waits"]
    assert gone.HELD in gone.start_line(status(env))


def _asked(env):
    ids = _with_history(env, days=1)
    switch(env, True)
    start(env)
    assert until(env, lambda: any(s.kind == "request" for s in env.seals()), step=1, hours=6)
    return ids, [s for s in env.seals() if s.kind == "request"][-1]


def test_the_servers_removal_waits_for_nothing_and_nobody_cancels_it(env):
    _, seal = _asked(env)
    assert seal.detail["by"] == "server" and seal.detail["what"] == "removal"
    assert seal.detail["new"]["levels"] == rw.no_address_levels() == {
        key: ap.NONE if key == ap.IP else ap.FULL for key in ap.POLICY_KEYS}
    assert seal.detail["not_before"][:16] == seal.sealed_at.isoformat()[:16]
    with pytest.raises(vr.Refused, match="KEEP_NO_ADDRESSES"):
        env.cancel_removal(seal.detail["request"], env.admin("bo"))


def test_it_does_not_wait_behind_an_administrators_own_removal(env):
    ids = _with_history(env, days=1)
    env.levels[ap.EMAILS] = ap.NONE
    asked = env.ask_removal()                                             # due in seven days
    switch(env, True)
    start(env)
    assert until(env, lambda: status(env)["cleared_at"] is not None, step=0.25, hours=6)
    assert env.get(ids[0]).ip_address is None and env.removal_row(asked["id"]).status == vr.PENDING
    assert failures(env.verify()) == []
    env.week()
    assert env.removal_row(asked["id"]).status == vr.COMPLETED and failures(env.verify()) == []


def test_a_removal_the_database_ended_does_not_count_and_another_is_asked_for(env):
    """Whoever writes the database can mark the row as no longer waiting before the removal begins. Mutation: the one
    that was cancelled still taken for the vault's: caught."""
    ids, seal = _asked(env)
    with env.session() as db:
        db.get(AuditValueRemoval, uuid.UUID(seal.detail["request"])).status = vr.CANCELLED
        db.commit()
    _said_gone_once_it_is(env)
    assert [s.detail["cancels"] for s in env.seals() if s.kind == "cancel"] == [seal.seq]
    assert len(_requests(env)) == 2 and env.get(ids[0]).ip_address is None


def test_the_mark_of_a_removal_stays_whichever_way_the_switch_is_turned(env):
    """It keeps a release that does not know the removal's seals off this database (app/core/rollback_markers.py), and
    those stay in the chain for good. Mutation: the record begun anew without it: caught."""
    def marked():
        with env.session() as db:
            return rollback_markers._addresses_removed(db, env.clock())
    _with_history(env, days=1)
    switch(env, True)
    start(env)
    assert not marked()
    assert until(env, lambda: _requests(env), step=1, hours=6) and marked()
    for on in (False, True, False):
        switch(env, on)
        assert start(env) and marked()
    assert len(_requests(env)) == 1


@pytest.mark.parametrize("change, why", [
    (lambda d, inputs: inputs.pop(pol.NO_ADDRESSES_INPUT), "whose .env keeps addresses"),
    (lambda d, inputs: d["new"]["levels"].update({ap.EMAILS: ap.NONE}), "of more than addresses"),
])
def test_the_chain_takes_the_servers_removal_only_from_a_vault_that_keeps_none_and_of_addresses(env, change, why):
    _, seal = _asked(env)
    detail, inputs = json.loads(json.dumps(seal.detail)), dict(env.view().newest_policy()[1]["inputs"])
    assert rw.no_addresses_problem(detail, inputs) is None
    change(detail, inputs)
    assert why in rw.no_addresses_problem(detail, inputs)
    # And the check of the chain asks it: a request without the waiting time is taken for this reason alone.
    env.monkeypatch.setattr(rw, "no_addresses_problem", lambda d, i: "refused here")
    assert any("refused here" in f.get("message", str(f)) if isinstance(f, dict) else "refused here" in str(f)
               for f in env.verify().findings)


def _holding_one(env):
    """The rows of the activity log that hold an address in any form, as a removal would take it out."""
    with env.session() as db:
        return [row.id for row in db.query(AuditLog).all() if rw.reduced(
            {c.key: getattr(row, c.key) for c in AuditLog.__table__.columns}, rw.no_address_levels(), rw.Context())]


def _quarter_hours(env, passes):
    for _ in range(passes):
        env.clock.advance(minutes=15)
        retention.run_pass(env.session, now=env.clock())


def _said_gone_once_it_is(env, hours=12):
    """Passes until the vault says that the addresses are gone. It never says so while a row holds one."""
    for _ in range(4 * hours):
        _quarter_hours(env, 1)
        if status(env)["cleared_at"] is not None:
            assert _holding_one(env) == [], "gone, and the activity log holds an address"
            return
    raise AssertionError(f"not gone after {hours} hours: {status(env)}")


def _requests(env):
    return [s for s in env.seals() if s.kind == "request"]


@pytest.mark.parametrize("turns, seconds", [
    ([(0, 0)], 10), ([(1, 0)], 10), ([(6, 0)], 10), ([(0, 0), (0, 0)], 10), ([(0, 2), (0, 0)], 10),
    ([(1, 1), (6, 0)], 10), ([(0, 0)], 0), ([(0, 1), (0, 0)], 0),
], ids=["no-pass", "one-pass", "six-passes", "twice", "twice-with-passes-between", "twice-and-long",
        "in-the-same-second", "twice-in-the-same-second"])
def test_a_removal_is_asked_for_again_each_time_the_switch_went_off_and_on(env, turns, seconds):
    """``turns``: how many passes ran while it was off, and then while it was on again, each time; ``seconds``: from the
    start with it off to the row, and from there to the start with it on. A start writes no seal, and no two starts need
    be a second apart: the chain and the clock cannot tell that it was off."""
    _asked(env)
    _said_gone_once_it_is(env)
    rows = []
    for off, on in turns:
        switch(env, False)
        assert start(env) == (gone.NONE_KEPT, gone.KEPT)
        env.clock.advance(seconds=seconds)
        rows.append(env.put(env.clock(), ip_address=V4))
        _quarter_hours(env, off)
        env.clock.advance(seconds=seconds)
        switch(env, True)
        assert start(env) == (gone.KEPT, gone.NONE_KEPT)
        assert status(env)["cleared_at"] is None
        _quarter_hours(env, on)
    _said_gone_once_it_is(env)
    assert [env.get(i).ip_address for i in rows] == [None] * len(rows)
    assert len(_requests(env)) >= 2 and failures(env.verify()) == []
    # Over is over: nothing more is asked for.
    asked = len(_requests(env))
    env.passes(24)
    assert len(_requests(env)) == asked and status(env)["cleared_at"]


def test_only_a_removal_asked_for_since_the_switch_was_last_turned_on_counts(env):
    """Whatever the log holds, and with no pass and no second between. Mutation: the record's removal carried over from
    before the change of the switch: caught."""
    _asked(env)
    _said_gone_once_it_is(env)
    for on in (False, True):
        switch(env, on)
        assert start(env)
    _quarter_hours(env, 1)
    assert status(env)["cleared_at"] is None
    _said_gone_once_it_is(env)
    assert len(_requests(env)) == 2


@pytest.mark.parametrize("values", [
    {"ip_address": V6}, {"ip_address": None, "recorded": {"ip": "203.0.113.0/24"}},
    {"ip_address": None, "details": {"n": 1, "client_ip": V4}},
    {"ip_address": None, "recorded": {"details": {"client_ip": "203.0.113.0/24"}}},
], ids=["in-full", "shortened", "in-the-details", "shortened-in-the-details"])
def test_the_log_is_looked_through_for_one_address_left_before_gone_is_said(env, values):
    """Another process of the vault may run on with the old .env for a while, and write a row in an hour the removal
    does not cover. A new one is asked for by itself. Mutation: "gone" said once the first removal is over: caught."""
    _, seal = _asked(env)
    scope = rw.removal_scope(seal.detail)[1]
    late = env.put(scope + timedelta(minutes=5), **values)
    _said_gone_once_it_is(env)
    assert late not in _holding_one(env) and len(_requests(env)) == 2
    assert failures(env.verify()) == []


def _server_removals_told(env):
    return [facts for event, facts in env.removal_told if event == "completed"]


@pytest.mark.parametrize("beside", [None, FAR_OFF], ids=["alone", "beside-one-far-ahead"])
def test_a_part_that_still_runs_with_the_old_settings_is_named_and_the_administrators_are_told_once(env, beside):
    """An SFTP server in a container of its own that kept its old .env: one event an hour. One may be of the moment of
    the restart; from the second on Settings and the log say what is so and what to do. Mutations: said at the first or
    never, and a notice for each removal, as before: caught."""
    _asked(env)
    if beside:
        env.put(beside, ip_address=None)
    said, removals = [], []
    for _ in range(16):
        env.put(env.clock(), ip_address=V4)
        _quarter_hours(env, 4)
        assert status(env)["cleared_at"] is None
        removals.append(len(_requests(env)))
        said.append(status(env)["old_settings"])
    assert removals[-1] >= 5
    for asked, words in zip(removals, said):                              # the first is the switch's own
        assert (words is not None) is (asked >= 3), (asked, words)
    warned = [line for line in env.said if "old settings" in line]
    assert len(warned) == removals[-1] - 2 and warned[-1] == f"Warning: KEEP_NO_ADDRESSES: {said[-1]}"
    at = datetime.fromisoformat(said[-1].split(", at ")[1].split(" UTC")[0])
    assert timedelta() < env.clock() - at < timedelta(hours=5)
    assert "Restart all of it (python dockvault.py restart)" in said[-1] and "old settings" not in gone.start_line(
        status(env))
    _said_gone_once_it_is(env)                                            # restarted: no such event any more
    assert status(env)["old_settings"] is None and len(_server_removals_told(env)) == 1


def test_the_administrators_are_told_again_only_when_the_switch_was_turned_on_again(env):
    """And of a removal an administrator asked for each time (tests/test_audit_value_removal.py)."""
    _asked(env)
    _said_gone_once_it_is(env)
    assert len(_server_removals_told(env)) == 1
    switch(env, False)
    start(env)
    env.put(env.clock(), ip_address=V4)
    switch(env, True)
    start(env)
    _said_gone_once_it_is(env)
    assert len(_requests(env)) == 2 and len(_server_removals_told(env)) == 2


def test_events_a_wrong_clock_dated_ahead_blame_no_part_of_the_vault(env):
    """They go one after the other as their time comes, each by a removal the look asks for, though nothing writes an
    address any more. Mutation: every removal the look asks for counted: caught."""
    _asked(env)
    for hours in (6, 10, 14, 18):
        env.put(env.clock() + timedelta(hours=hours), ip_address=V4)
    for _ in range(4 * 30):
        _quarter_hours(env, 1)
        assert status(env)["old_settings"] is None
    assert status(env)["cleared_at"] and _holding_one(env) == [] and len(_requests(env)) >= 4
    assert not any("old settings" in line for line in env.said)


def test_a_row_written_late_into_an_hour_already_gone_through_goes_too(env):
    """One a process held on to: its hour lies behind the removal, and is one the chain still takes late rows of. One
    more removal is enough."""
    _, seal = _asked(env)
    _said_gone_once_it_is(env)
    late = env.put(rw.removal_scope(seal.detail)[1] - timedelta(minutes=30), ip_address=V4)
    with env.session() as db:                                             # as if no pass had said so yet
        gone._note(db, cleared_at=None)
        db.commit()
    _said_gone_once_it_is(env)
    assert env.get(late).ip_address is None and len(_requests(env)) == 2


def _with_no_time(env, **values):
    row_id = env.put(None, **values)
    with env.session() as db:                                             # the column's default would give it one
        db.query(AuditLog).filter(AuditLog.id == row_id).update({AuditLog.timestamp: None})
        db.commit()
    return row_id


@pytest.mark.parametrize("ahead, undated, waits", [
    ([{"ip_address": V4}], 0, ["1 events of the activity log dated ahead, the latest 2099-01-02 03:04 UTC: "]),
    ([], 2, ["2 events of the activity log with no time: "]),
    # Each once, wherever it names one, and the latest whichever of them comes first.
    ([{"ip_address": V4, "details": {"client_ip": V4}}, {"ip_address": None, "details": {"client_ip": V4}},
      {"ip_address": None, "recorded": {"ip": "203.0.113.0/24", "details": {"client_ip": "203.0.113.0/24"}}}], 1,
     ["3 events of the activity log dated ahead, the latest 2099-01-02 03:04 UTC: ",
      "1 events of the activity log with no time: "]),
], ids=["one-ahead", "with-no-time", "both"])
def test_events_no_removal_reaches_are_named_and_ask_for_none_until_they_are_deleted(env, ahead, undated, waits):
    """One the clock dated far ahead, and one with no time, which is in no hour of the chain. Settings say how many
    there are and until when, and the guide what to do: no seal covers them, so the log checks out without them.
    Mutations: a removal asked for all the same, for ever, and an event counted twice: caught."""
    _asked(env)
    rows = [env.put(FAR_OFF - timedelta(days=n), **values) for n, values in enumerate(ahead)]
    rows += [_with_no_time(env, ip_address=V4) for _ in range(undated)]
    env.passes(24, step=1)
    state = status(env)
    assert state["cleared_at"] is None and len(state["waits"]) == len(waits)
    for said, begins in zip(state["waits"], waits):
        assert said.startswith(begins) and "the hardening guide says what to do" in said
    assert len(_requests(env)) == 1 and sorted(_holding_one(env)) == sorted(rows)
    with env.session() as db:                                             # by hand, as the guide has it
        db.query(AuditLog).filter(AuditLog.id.in_(rows)).delete(synchronize_session=False)
        db.commit()
    _said_gone_once_it_is(env)
    assert len(_requests(env)) == 1 and failures(env.verify()) == []


def test_an_event_dated_some_hours_ahead_goes_once_its_time_has_come(env):
    _asked(env)
    env.put(env.clock() + timedelta(hours=6), ip_address=V4)
    env.passes(5, step=1)
    assert "1 events of the activity log dated ahead" in status(env)["waits"][0] and len(_requests(env)) == 1
    _said_gone_once_it_is(env)
    assert len(_requests(env)) == 2 and failures(env.verify()) == []


@pytest.mark.parametrize("code, named", [("57014", True), ("53200", False)], ids=["out-of-time", "another-error"])
def test_a_look_that_does_not_end_in_its_time_is_said_and_tried_again(env, monkeypatch, code, named):
    """PostgreSQL ends it (tests/test_address_removal_pg.py). Mutation: what the pass before waited for left standing
    in Settings: caught."""
    real, tried = vr.address_left, []

    def ended(*args):
        tried.append(1)
        raise OperationalError("SELECT", {}, type("Ended", (Exception,), {"pgcode": code})())
    monkeypatch.setattr(vr, "address_left", ended)
    _asked(env)
    env.passes(6, step=1)
    assert len(tried) >= 3 and status(env)["cleared_at"] is None
    warned = f"Warning: KEEP_NO_ADDRESSES: {gone.LOOK_NOT_ENDED}"
    assert (status(env)["waits"] == [gone.LOOK_NOT_ENDED]) is named and (warned in env.said) is named
    monkeypatch.setattr(vr, "address_left", real)
    _said_gone_once_it_is(env)
    assert len(_requests(env)) == 1


# --------------------------------------------------------------------------- after "gone", once a day

def _gone(env, days=1):
    """A vault that has said that the addresses are gone, and when it did."""
    _with_history(env, days=days)
    switch(env, True)
    start(env)
    _said_gone_once_it_is(env)
    return datetime.fromisoformat(status(env)["cleared_at"].rstrip("Z"))


@pytest.fixture
def looks(env, monkeypatch):
    """[(when, from which time on), ...] of each look of a later day, which reads no event from before that time."""
    made, real = [], vr.address_left

    def look(db, view, now, read_to, *later):
        if any(later):
            made.append((now, read_to))
        return real(db, view, now, read_to, *later)
    monkeypatch.setattr(vr, "address_left", look)
    return made


@pytest.mark.parametrize("values", [
    {"ip_address": V6}, {"ip_address": None, "recorded": {"ip": "203.0.113.0/24"}},
    {"ip_address": None, "details": {"n": 1, "client_ip": V4}},
    {"ip_address": None, "recorded": {"details": {"client_ip": "203.0.113.0/24"}}},
], ids=["in-full", "shortened", "in-the-details", "shortened-in-the-details"])
def test_an_event_written_after_gone_is_found_the_next_day(env, values):
    """By a part of the vault that kept its old .env and writes rarely. Mutation: "gone" said once and for all, as
    before: caught."""
    said = _gone(env)
    _quarter_hours(env, 4 * 5)
    late = env.put(env.clock(), **values)
    while env.clock() < said + timedelta(hours=23):
        _quarter_hours(env, 1)
        assert status(env)["cleared_at"] and late in _holding_one(env)
    _quarter_hours(env, 5)
    state = status(env)
    assert state["cleared_at"] is None and len(_requests(env)) == 2 and len(state["waits"]) == 1
    assert state["waits"][0].startswith(gone.AUDIT_WAITS)
    assert state["old_settings"] is None, "one may be of the moment of the restart"
    _said_gone_once_it_is(env, hours=4)
    assert late not in _holding_one(env) and failures(env.verify()) == []


def test_a_part_that_writes_rarely_is_named_and_the_administrators_are_told_once(env):
    """An SFTP server with the old settings that somebody signs in to every twelve hours. Mutations: the count begun
    anew with each "gone", and a notice for each removal: caught."""
    _gone(env)
    said, held = [], []
    for hour in range(24 * 5):
        if hour % 12 == 10:
            env.put(env.clock(), ip_address=V4)
        env.passes(1, step=1)
        state = status(env)
        held.append(state["cleared_at"] is not None)
        said.append(state["old_settings"])
    asked = len(_requests(env)) - 1                                       # the first is the switch's own
    assert 4 <= asked <= 5 and True in held and False in held
    warned = [line for line in env.said if "old settings" in line]
    assert len(warned) == asked - 1
    assert {f"Warning: KEEP_NO_ADDRESSES: {words}" for words in said if words} == set(warned)
    assert all(words is None for words, over in zip(said, held) if over), "not beside the sentence that they are gone"
    env.passes(30, step=1)                                                # restarted: no such event any more
    done = len(_requests(env))
    env.passes(24 * 3, step=1)
    assert status(env)["cleared_at"] and _holding_one(env) == [] and len(_requests(env)) == done
    assert len(_server_removals_told(env)) == 1 and failures(env.verify()) == []


@pytest.mark.parametrize("over", [False, True], ids=["before-gone", "after-gone"])
def test_what_such_a_part_writes_beside_the_log_goes_too(env, cache, over):
    """Its counts of failed sign-ins and the notice of a temporary credential hold the address as well, and the passes
    had gone through these once. Mutation: not gone through again: caught."""
    (_gone if over else _asked)(env)
    env.passes(6, step=1) if over else _quarter_hours(env, 4)
    assert _stored_is_over(env) and bool(status(env)["cleared_at"]) is over
    user = uuid.uuid4()
    env.put(env.clock(), ip_address=V4)
    add(env, SignInLockout(id=uuid.uuid4(), user_id=user, source=V4, failed_attempts=1),
        RateLimitRecord(id=uuid.uuid4(), identifier=V4, action="sftp_pk", attempt_count=1),
        Notification(id=uuid.uuid4(), user_id=user, type="temp_login", title="t",
                     body=f"Your temporary credential was used from {V4}."))
    cache.texts.add(f"rate_limit:login_ip:{V4}")
    env.passes(24, step=1)
    assert len(_requests(env)) == 2 and _stored_is_over(env)
    assert all_of(env, SignInLockout) == all_of(env, RateLimitRecord) == [] and cache.texts == set()
    assert "Your temporary credential was used." in [r.body for r in all_of(env, Notification)]
    assert not any(V4 in r.body for r in all_of(env, Notification))
    assert status(env)["cleared_at"] and _holding_one(env) == []


BESIDE = {
    "a session": lambda at, who: ActiveSession(id=uuid.uuid4(), user_id=who, session_token=str(at), ip_address=V4,
                                               started_at=at, expires_at=at + timedelta(days=90)),
    "a failed sign-in": lambda at, who: SecurityRecord(id=uuid.uuid4(), at=at, kind="login_failure", address=V6),
    "a count": lambda at, who: SignInLockout(id=uuid.uuid4(), user_id=who, source=V4, failed_attempts=1,
                                             window_start=at),
}


def _writes(env, what):
    """What a part of the vault with the old settings writes now beside the activity log."""
    env.monkeypatch.setattr(settings, "keep_no_addresses", False)
    add(env, BESIDE[what](env.clock(), uuid.uuid4()))
    env.monkeypatch.setattr(settings, "keep_no_addresses", True)


def _standing(env):
    """The addresses beside the activity log, as they stand in the database."""
    with env.engine.connect() as c:
        return [value for table, column in (("active_sessions", "ip_address"), ("security_records", "address"),
                                            ("sign_in_lockouts", "source"))
                for value, in c.exec_driver_sql(f"SELECT {column} FROM {table}") if value in (V4, V6)]


@pytest.mark.parametrize("what", list(BESIDE))
def test_a_part_whose_events_hold_none_is_found_by_what_it_writes_beside_them(env, what):
    """An SFTP server that was left running follows the recording levels, which the web server's start brought down: its
    events hold no address, and the rest of what it writes does. Mutation: only the events looked at: caught."""
    _gone(env)
    for asked in (2, 3):
        env.passes(20, step=1)
        _writes(env, what)
        assert status(env)["cleared_at"] and _standing(env)
        env.passes(5, step=1)
        state = status(env)
        assert state["cleared_at"] is None and len(_requests(env)) == asked and _standing(env) == []
        assert (state["old_settings"] is not None) is (asked == 3)
        env.passes(3, step=1)
        assert status(env)["cleared_at"]
    warned, = [line for line in env.said if "old settings" in line]
    assert "An entry written since this was turned on, at 2026-" in warned and len(_server_removals_told(env)) == 1


def test_a_session_such_a_part_wrote_does_not_hold_the_vault_up_until_it_ends(env):
    """Mutation: waited for, and never gone through again, as before: caught."""
    _asked(env)
    _quarter_hours(env, 4)
    assert _stored_is_over(env)
    _writes(env, "a session")
    _said_gone_once_it_is(env)
    assert _standing(env) == [] and len(_requests(env)) == 2


def test_the_later_look_is_made_once_a_day_and_a_restart_neither_repeats_nor_forgets_it(env, looks):
    """From two hours before the last one on, the first from before "gone" was said. Mutations: the time kept in the
    process, and a look with every pass: caught."""
    said = _gone(env)
    assert looks == []
    for hour in range(24 * 3 + 1):
        if hour % 7 == 0:
            env.fresh_process()
            assert start(env) is None
        env.passes(1, step=1)
    assert [at for at, _ in looks] == [said + timedelta(days=n) for n in (1, 2, 3)]
    assert [since for _, since in looks] == [said + timedelta(days=n, hours=-2) for n in (0, 1, 2)]
    # The vault was off for four days: one look, over all of them.
    env.clock.advance(days=4)
    env.fresh_process()
    _quarter_hours(env, 8)
    assert len(looks) == 4 and looks[-1][1] == said + timedelta(days=3, hours=-2)
    assert status(env)["cleared_at"] and len(_requests(env)) == 1


def test_an_event_that_came_late_into_the_database_is_found_up_to_two_hours_back(env):
    """In its details alone, where the look through the whole log that follows must find it too, or "gone" would be said
    again at once. Mutation: that one read only from the end of the last removal on: caught."""
    said = _gone(env)
    late = [env.put(said - timedelta(minutes=m), ip_address=None, details={"client_ip": V4}) for m in (119, 121)]
    _quarter_hours(env, 4 * 24 + 1)
    assert status(env)["cleared_at"] is None and len(_requests(env)) == 2
    while not status(env)["cleared_at"]:
        _quarter_hours(env, 1)
    assert _holding_one(env) == [], "the removal reads every event, that of 121 minutes too"
    assert late and failures(env.verify()) == []


def test_turning_the_switch_off_and_on_begins_the_later_looks_anew(env, looks):
    """Off, the vault keeps addresses and looks for none, from the changed .env on. Mutation: a look all the same before
    the start that records it: caught."""
    _gone(env)
    env.passes(20, step=1)
    switch(env, False)
    env.passes(24 * 3)
    start(env)
    env.passes(24 * 3)
    assert looks == [], "nothing in a vault that keeps addresses"
    switch(env, True)
    start(env)
    with env.session() as db:
        assert not {"looked", "cleared_at", "again"} & set(gone.recorded(db))
    _said_gone_once_it_is(env)
    said = datetime.fromisoformat(status(env)["cleared_at"].rstrip("Z"))
    _quarter_hours(env, 4 * 25)
    assert looks == [(said + timedelta(days=1), said - timedelta(hours=2))]


def test_a_new_vault_is_looked_through_as_well_and_the_second_event_names_the_old_part(env):
    """Mutations: the first find not counted there, and Settings still calling the vault one that never kept any:
    caught."""
    switch(env, True)
    start(env, new_database=True)
    said = []
    for _ in range(3):
        env.put(env.clock(), ip_address=V4)
        for _ in range(24):
            env.passes(1, step=1)
            said.append((len(_requests(env)), status(env)["old_settings"] is not None))
    assert not status(env)["fresh"]
    assert {asked for asked, named in said if named} and min(asked for asked, named in said if named) == 2
    env.passes(30, step=1)
    assert status(env)["cleared_at"] and _holding_one(env) == []
    assert "are gone since" in gone.start_line(status(env)) and failures(env.verify()) == []


def test_a_later_look_that_does_not_end_in_its_time_is_said_and_tried_again(env, monkeypatch):
    """Mutation: taken for one that found nothing: caught."""
    _gone(env)
    late = env.put(env.clock() + timedelta(hours=3), ip_address=V4)
    _quarter_hours(env, 4 * 23)
    real = vr.address_left

    def ended(*args):
        raise OperationalError("SELECT", {}, type("Ended", (Exception,), {"pgcode": "57014"})())
    monkeypatch.setattr(vr, "address_left", ended)
    _quarter_hours(env, 8)
    warned = f"Warning: KEEP_NO_ADDRESSES: {gone.LOOK_NOT_ENDED}"
    assert env.said.count(warned) >= 3 and status(env)["cleared_at"] and late in _holding_one(env)
    monkeypatch.setattr(vr, "address_left", real)
    _quarter_hours(env, 1)
    assert status(env)["cleared_at"] is None
    _said_gone_once_it_is(env)


def test_a_last_look_by_a_clock_that_was_ahead_holds_none_up(env, looks):
    """Else none would be made until that time has come. Mutation: caught."""
    _gone(env)
    with env.session() as db:
        gone._note(db, looked="2027-03-01T00:00:00Z")
        db.commit()
    late = env.put(env.clock() - timedelta(hours=20), ip_address=V4)
    _quarter_hours(env, 1)
    assert [now - since for now, since in looks] == [timedelta(hours=26)] and status(env)["cleared_at"] is None
    _said_gone_once_it_is(env)
    assert late not in _holding_one(env)
    _quarter_hours(env, 4 * 12)
    assert len(looks) == 1


def test_after_gone_an_event_dated_ahead_excuses_no_part_of_the_vault(env):
    """Those that stood there when the vault said "gone" hold no address, so one that is found later was written since,
    whatever its time. Mutation: their times still taken for the times of old events: caught."""
    _asked(env)
    for hours in (12, 24 * 9):
        env.put(env.clock() + timedelta(hours=hours), ip_address=None)
    _said_gone_once_it_is(env)
    env.passes(20, step=1)
    for asked in (2, 3):
        env.put(env.clock(), ip_address=V4)
        env.passes(26, step=1)
        assert len(_requests(env)) == asked
    assert len([line for line in env.said if "old settings" in line]) == 1


def test_the_switch_leaves_the_chains_inputs_as_they_were_while_it_is_off(monkeypatch):
    for value in (None, "false", "0", "no"):
        environ = {} if value is None else {pol.NO_ADDRESSES_INPUT: value}
        assert pol.NO_ADDRESSES_INPUT not in pol.raw_inputs(environ)
    assert pol.raw_inputs({"keep_no_addresses": "True"})[pol.NO_ADDRESSES_INPUT] == "true"


# --------------------------------------------------------------------------- after a restore, and a chain that stopped

GRACE = timedelta(days=7)


def _restored(env):
    """A backup of before the switch, put back whole over the vault it was made of once the addresses were gone, as
    ``dockvault.py restore`` leaves it: the database, the head record and the mark of a restore not finished."""
    ids = _with_history(env, days=1)
    add(env, SecurityRecord(id=uuid.uuid4(), at=T0, kind="login_failure", name="x", address=V4),
        ActiveSession(id=uuid.uuid4(), user_id=uuid.uuid4(), session_token="t", ip_address=V4))
    database, head = env.engine.url.database, env.st.head_store()
    env.engine.dispose()
    shutil.copyfile(database, database + ".backup")
    backup = head.load()
    switch(env, True)
    start(env)
    _said_gone_once_it_is(env)
    replaced = hr.read_file(head.path)
    env.engine.dispose()
    shutil.copyfile(database + ".backup", database)
    hr._write_file(head.path, backup)
    hr.write_mark(head.path, {"at": fmt.time_text(env.clock()), "bundle": "b", "record": replaced,
                              "restored_record": backup})
    env.fresh_process()
    start(env)
    return [i for i in ids if env.get(i).ip_address is not None]


def _accept(env):
    host = ai.ChainState(settings=env.settings, clock=env.clock)
    host.process_kind = "host"
    seen = restore.accept_restore(env.engine, host, read=True)
    restore.accept_restore(env.engine, host, expect=seen["state"])


def test_a_restore_not_accepted_is_named_with_what_finishes_it(env):
    """Mutations: the status without what holds the records, and "within a day" said all the same: caught."""
    rows = _restored(env)
    assert rows
    for hours in (0, 24 * 10):                                            # it does not end by itself
        env.passes(hours, step=2)
        state = status(env)
        assert state["cleared_at"] is None and state["soon"] is False and state["held"]["until"] is None
        assert "run dockvault.py audit accept-restore" in state["held"]["why"]
        assert "and for 7 days after" in state["held"]["why"]
        line = gone.start_line(state)
        assert state["held"]["why"] in line and "within a day" not in line
        assert "the activity log, the security alerts and the failed sign-ins wait: " in line
    # What is no record went in the first pass all the same; the records keep theirs.
    assert not all_of(env, ActiveSession)[0].ip_address and state["waits"] == []
    assert all_of(env, SecurityRecord)[0].address == V4 and all(env.get(i).ip_address for i in rows)


def test_an_accepted_restore_is_named_no_more_by_a_process_that_has_not_read_the_chain(env):
    """Whether one is open says a file, which each process reads. Mutation: it kept in the record as well: caught."""
    _restored(env)
    env.passes(2, step=1)
    assert "accept-restore" in status(env)["held"]["why"]
    _accept(env)
    env.fresh_process()
    assert not ai.state().view_read and status(env)["held"] is None
    assert "accept-restore" not in gone.start_line(status(env))


def test_after_a_restore_the_day_is_named_and_the_addresses_go_once_it_has_passed(env):
    """Seven days as shipped, from the restore's acceptance, in which nothing recorded is changed. Mutations: the end of
    the days not said, and the job run in them: caught."""
    rows = _restored(env)
    _accept(env)
    began = env.clock()
    env.passes(2, step=1)
    state = status(env)
    assert state["held"]["why"] == gone.RESTORED and state["soon"] is False and state["waits"] == []
    ends = datetime.fromisoformat(state["held"]["until"].rstrip("Z"))
    assert timedelta() <= ends - (began + GRACE) <= timedelta(hours=1)
    line = gone.start_line(state)
    assert f"wait until {state['held']['until']} at the earliest: in the days after a restore" in line
    assert "within a day" not in line
    while env.clock() < ends - timedelta(hours=1):
        env.passes(1, step=1)
        assert status(env)["held"] and all(env.get(i).ip_address for i in rows)
    assert all_of(env, SecurityRecord)[0].address == V4
    env.passes(2, step=1)
    assert status(env)["held"] is None
    _said_gone_once_it_is(env, hours=6)
    assert all_of(env, SecurityRecord)[0].address is None and failures(env.verify()) == []


def test_a_process_that_has_not_read_the_chain_says_what_the_last_pass_found(env):
    """A start before the chain is read, and the administration on demand. Without a pass before, and once the noted day
    has passed, it cannot tell: it promises no day. Mutations: "within a day" while it cannot tell, and what a pass
    found not kept: caught."""
    env.monkeypatch.setattr(gone, "_utcnow", env.clock)
    _restored(env)
    _accept(env)
    assert status(env)["held"] is None and status(env)["soon"] is False
    assert "within a day" not in gone.start_line(status(env))
    env.passes(2, step=1)
    known = status(env)["held"]
    assert known["until"]
    env.fresh_process()
    assert not ai.state().view_read and status(env)["held"] == known
    env.clock.advance(days=8)
    assert status(env)["held"] is None and status(env)["soon"] is False


@pytest.mark.parametrize("met_at_a_start", [True, False], ids=["at-a-start", "while-it-runs"])
def test_a_chain_that_does_not_check_out_is_named_with_where_to_look(env, met_at_a_start):
    """Met at a start, nothing recorded changes; met by a process that had read the chain, the alerts and the failed
    sign-ins still lose theirs, and the log waits. Mutation: the reason left out: caught."""
    _with_history(env, days=1)
    add(env, SecurityRecord(id=uuid.uuid4(), at=T0, kind="login_failure", name="x", address=V4))
    switch(env, True)
    start(env)
    newest = env.seals()[-1].seq
    with env.session() as db:
        db.query(AuditSeal).filter(AuditSeal.seq == newest).update({AuditSeal.row_bytes: 2 ** 60})
        db.commit()
    if met_at_a_start:
        env.fresh_process()
    env.passes(2, step=1)
    state, reason = status(env), gone.CHAIN_STOPPED.format(kind="head-record-mismatch")
    assert state["cleared_at"] is None and state["soon"] is False
    assert (state["held"], state["waits"]) == (({"why": reason, "until": None}, []) if met_at_a_start
                                               else (None, [reason]))
    assert (all_of(env, SecurityRecord)[0].address == V4) is met_at_a_start
    assert "the integrity status on the Activity page says what to do" in gone.start_line(state)


def test_where_nothing_holds_it_a_start_says_within_a_day(env):
    _with_history(env, days=1)
    switch(env, True)
    start(env)
    state = status(env)
    assert state["held"] is None and state["soon"] is True and ", within a day; " in gone.start_line(state)
    env.passes(1, step=1)
    state = status(env)
    assert state["soon"] is False and state["waits"] and "(waiting: " in gone.start_line(state)
