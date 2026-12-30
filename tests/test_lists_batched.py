"""The lists read what they show in a fixed number of statements, offline on a real database.

  * the batched helpers give what the per-item paths give, branch by branch: a vault's permissions for many vaults
    at once (owner, member, Manager, a department's grant of read or write, a zero-knowledge vault a department
    holds, no access, a vault that is gone; for a person, an administrator with and without the administration
    served, an auditor and a temporary credential), and whether each lapsed account is held to its provider (an
    administrator, an auditor's right in force, proposed or suspended, a refusal, a lapse that closes the other ways
    in or does not, days not yet run out, two providers);
  * the per-page counts of the administrators' paged user list and the sessions and names of the temporary
    credentials' list are each account's own;
  * a notice to many people is written in statements that do not grow with them, keeps its keys (a person already
    told is skipped and the others are still told; once means once, a dismissal included; a ledger row is taken
    back when its notification was already there), skips a person with no account, tells nobody outside, and
    nudges the sockets in one round trip;
  * the indexes of the temporary credentials' lookups are declared on the models and made at the start the same;
  * the live socket's handshake checks the session in a thread, so the event loop goes on while they run.

Each test runs the real code against a throwaway SQLite database with every table (tests/test_host_accounts.py's
world). tests/test_lists_constant_pg.py counts each list's statements at 50 and 500 people on PostgreSQL.
"""
import json
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, _vault, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import user_management_api as um  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import notification_rows, recording_notice  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services import sso_freshness  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


def _req():
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.10"), url=SimpleNamespace(path="/"),
                           method="GET", state=SimpleNamespace())


def _statements(w, call):
    seen = []

    def record(_conn, _cursor, statement, *_a):
        seen.append(statement)
    sa.event.listen(w.engine, "before_cursor_execute", record)
    try:
        out = call()
    finally:
        sa.event.remove(w.engine, "before_cursor_execute", record)
    return out, seen


# --------------------------------------------------------------------------- a vault's permissions, many at once

def _group(w, name, *members):
    gid = _insert(w, "groups", name=name)
    for who in members:
        _insert(w, "user_groups", user_id=who, group_id=gid)
    return gid


def _member(w, vault, who, **perms):
    flags = {"read_permission": True, "write_permission": False, "delete_permission": False,
             "manage_permission": False, **perms}
    _insert(w, "vault_members", vault_id=vault, user_id=who, **flags)


def _grant(w, vault, gid, permission):
    _insert(w, "vault_group_access", vault_id=vault, group_id=gid, permission=permission)


@pytest.fixture
def vaults(world):
    """Owners, members, a department and its grants, across every branch of get_vault_permissions."""
    w = world
    w.owner = _person(w, "owner")
    w.member = _person(w, "member")
    w.manager = _person(w, "manager")
    w.dept = _person(w, "dept")
    w.admin = _person(w, "admin", role=m.RoleEnum.ADMIN)
    w.auditor = _person(w, "auditor")
    w.nobody = _person(w, "nobody")
    gid = _group(w, "Finance", w.dept, w.member, w.auditor)
    other = _group(w, "Ops", w.dept)
    w.v_owned = _vault(w, w.owner, "Owned")
    w.v_shared = _vault(w, w.owner, "Shared")
    w.v_group_write = _vault(w, w.owner, "Group write")
    w.v_group_read = _vault(w, w.owner, "Group read")
    w.v_zk = _vault(w, w.owner, "ZK", kind="zero_knowledge")
    w.v_admins = _vault(w, w.admin, "Admin's")
    _member(w, w.v_shared, w.member, write_permission=True, delete_permission=True)
    _member(w, w.v_shared, w.manager, manage_permission=True)
    _member(w, w.v_group_write, w.member)                 # a member row wins over the department's write
    _grant(w, w.v_group_write, gid, "write")
    _grant(w, w.v_group_write, other, "read")             # the higher of two departments' grants
    _grant(w, w.v_group_read, gid, "read")
    _grant(w, w.v_zk, gid, "write")                         # never through a department
    outsiders = _group(w, "Outsiders", w.owner)
    _grant(w, w.v_group_read, outsiders, "write")         # a department none of the callers is in gives them nothing
    _member(w, w.v_zk, w.manager, write_permission=True)
    _insert(w, "auditor_grants", user_id=w.auditor, username_at_grant="auditor", proposed_by_username="admin",
            status="active")
    w.ids = [w.v_owned, w.v_shared, w.v_group_write, w.v_group_read, w.v_zk, w.v_admins, uuid.uuid4()]
    return w


def _who(db, w, name):
    """The caller as each path sees it: a person, an administrator (with the administration served or not), an
    auditor, or a temporary credential of the member's account."""
    if name == "temporary":
        user = db.get(m.User, w.member)
        user._is_temp_session = True
        user._temp_cred_id = uuid.uuid4()
        return user
    return db.get(m.User, getattr(w, name))


CALLERS = ["owner", "member", "manager", "dept", "admin", "auditor", "nobody", "temporary"]


@pytest.mark.parametrize("served", [True, False])
def test_many_vaults_permissions_are_what_each_vault_answers_for_every_caller(vaults, monkeypatch, served):
    from app.core import admin_power
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: served)
    kinds = set()
    with vaults.factory() as db:
        service = PermissionService(db)
        for name in CALLERS:
            user = _who(db, vaults, name)
            one_by_one = {vid: service.get_vault_permissions(user, vid) for vid in vaults.ids}
            assert service.get_vault_permissions_many(user, vaults.ids) == one_by_one, name
            kinds |= {repr(sorted(p.items())) if p else None for p in one_by_one.values()}
    # Every branch was asked: the owner's, a member's (with and without managing), a department's write and read,
    # and none (zero-knowledge through a department, no access, a vault that is gone).
    assert {None, repr(sorted({"read": True, "write": True, "delete": True, "manage": True}.items())),
            repr(sorted({"read": True, "write": True, "delete": True, "manage": False}.items())),
            repr(sorted({"read": True, "write": False, "delete": False, "manage": True}.items())),
            repr(sorted({"read": True, "write": True, "delete": False, "manage": False}.items())),
            repr(sorted({"read": True, "write": False, "delete": False, "manage": False}.items()))} <= kinds, kinds


def test_many_vaults_permissions_take_a_fixed_number_of_statements(vaults):
    with vaults.factory() as db:
        service = PermissionService(db)
        user = db.get(m.User, vaults.dept)
        _, few = _statements(vaults, lambda: service.get_vault_permissions_many(user, vaults.ids[:2]))
        _, all_of_them = _statements(vaults, lambda: service.get_vault_permissions_many(user, vaults.ids))
    assert len(few) <= 4 and len(all_of_them) <= 4, (few, all_of_them)


def test_the_vault_list_reads_the_permissions_of_all_its_vaults_at_once(vaults):
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    listing = source[source.index("async def list_vaults("):]
    listing = listing[:listing.index("\n@app.")]
    assert "get_vault_permissions_many(current_user, _listed_ids)" in listing
    assert "get_vault_permissions(" not in listing.replace("get_vault_permissions_many(", "")
    assert "_Receiver.vault_id.in_(_listed_ids)" in listing


# --------------------------------------------------------------------------- held to a provider, many at once

def _provider(w, name, **policy):
    return _insert(w, "sso_providers", kind="oidc", name=name, state="enabled", policy=policy or None)


def _identity(w, who, provider, *, last=None, refused=None):
    return _insert(w, "external_identities", user_id=who, provider_id=provider, issuer="https://idp.example",
                   subject=uuid.uuid4().hex, subject_source="oidc:sub", linked_by="self",
                   linked_at=datetime.utcnow() - timedelta(days=400), last_sign_in_at=last, refused_at=refused)


def test_held_among_is_what_held_to_a_provider_answers_for_every_account(world):
    w = world
    long_ago, lately = datetime.utcnow() - timedelta(days=60), datetime.utcnow() - timedelta(days=2)
    closes, pauses = _provider(w, "Closes"), _provider(w, "Pauses", sso_lapse_ends_sign_in=False)
    people = {}

    def person(name, role=m.RoleEnum.USER, grant=None):
        people[name] = _person(w, name, role=role)
        if grant is not None:
            _insert(w, "auditor_grants", user_id=people[name], username_at_grant=name, proposed_by_username="x",
                    status=grant)
        return people[name]
    _identity(w, person("lapsed"), closes, last=long_ago)
    _identity(w, person("refused"), closes, last=lately, refused=datetime.utcnow())
    _identity(w, person("fresh"), closes, last=lately)
    _identity(w, person("paused"), pauses, last=long_ago)
    _identity(w, person("admin", role=m.RoleEnum.ADMIN), closes, last=long_ago)
    _identity(w, person("auditor", grant="active"), closes, last=long_ago)
    _identity(w, person("proposed", grant="proposed"), closes, last=long_ago)
    _identity(w, person("suspended", grant="suspended"), closes, last=long_ago)
    both = person("two")
    _identity(w, both, pauses, last=long_ago)
    _identity(w, both, closes, last=long_ago - timedelta(days=5))
    person("unlinked")
    with w.factory() as db:
        users = [db.get(m.User, uid) for uid in people.values()]
        one_by_one = {u.id: sso_freshness.held_to_a_provider(db, u) for u in users}
        together = sso_freshness.held_among(db, users)
    assert {k: v.identity_id if v else None for k, v in together.items()} == {
        k: v.identity_id if v else None for k, v in one_by_one.items()}
    held = {name for name, uid in people.items() if one_by_one[uid] is not None}
    assert held == {"lapsed", "refused", "proposed", "suspended", "two"}, held


def test_the_identities_page_in_the_database_is_the_page_worked_out_one_by_one(world):
    """Where each identity stands, the counts, the order and the page, asked of the database
    (sso_admin_router._identity_page_in_sql), are what _standing gives for each identity one by one
    (_identity_page_here), at the edges: a refusal over a lapse, a refusal answered by a later sign-in, days counted
    from the link when there was no sign-in, the last moment before the days run out and the first after,
    and a provider that asks no days."""
    from app.api import sso_admin_router as sso
    w = world
    now = datetime(2026, 6, 1, 12, 0, 0)
    asks, asks_none = _provider(w, "Asks", sso_freshness_days=30), _provider(w, "AsksNone", sso_freshness_days=0)
    edge = now - timedelta(days=30)
    cases = {
        "refused and lapsed": dict(last=now - timedelta(days=90), refused=now - timedelta(days=1)),
        "refused": dict(last=now - timedelta(days=2), refused=now - timedelta(days=1)),
        "refused when it signed in": dict(last=now - timedelta(days=2), refused=now - timedelta(days=2)),
        "answered": dict(last=now - timedelta(days=1), refused=now - timedelta(days=3)),
        "lapsed": dict(last=now - timedelta(days=40)),
        "at the edge": dict(last=edge),
        "just before": dict(last=edge + timedelta(microseconds=1)),
        "fresh": dict(last=now - timedelta(days=1)),
        "linked long ago, never signed in": dict(linked=now - timedelta(days=45)),
        "linked lately, never signed in": dict(linked=now - timedelta(days=3)),
    }
    for i, (name, when) in enumerate(cases.items()):
        who = _person(w, ("Zed" if i % 2 else "amy") + f"{i:02d}")
        for provider in (asks, asks_none):
            _insert(w, "external_identities", user_id=who, provider_id=provider, issuer="https://idp.example",
                    subject=uuid.uuid4().hex, subject_source="oidc:sub", linked_by="self",
                    linked_at=when.get("linked", now - timedelta(days=400)), last_sign_in_at=when.get("last"),
                    refused_at=when.get("refused"))
    with w.factory() as db:
        for provider_id in (asks, asks_none):
            provider = db.get(m.SsoProvider, provider_id)
            for state in (None, "linked", "refused", "lapsed"):
                for skip, limit in ((0, 50), (0, 3), (3, 4), (9, 50)):
                    sql = sso._identity_page_in_sql(db, provider, now, state=state, skip=skip, limit=limit)
                    here = sso._identity_page_here(db, provider, now, state=state, skip=skip, limit=limit)
                    assert ([(i.id, n) for i, n in sql[0]], sql[1], sql[2]) == (
                        [(i.id, n) for i, n in here[0]], here[1], here[2]), (provider.name, state, skip, limit)
            counts = sso._identity_page_in_sql(db, provider, now)[2]
            if provider_id == asks:
                assert counts == {"refused": 3, "lapsed": 3, "linked": 4}, counts
            else:
                assert counts == {"refused": 3, "lapsed": 0, "linked": 7}, counts


# --------------------------------------------------------------------------- the paged list and the credentials

def _credential(w, owner, *, sessions=0, made_by=None, idle=False):
    now = datetime.utcnow()
    cid = _insert(w, "temporary_credentials", user_id=owner, temp_username=f"temp_{uuid.uuid4().hex[:10]}",
                  credential_hash="x", expires_at=now + timedelta(hours=1), deactivate_at=now + timedelta(hours=1),
                  created_at=now, is_active=True, created_by_temp_credential_id=made_by)
    for _ in range(sessions):
        _insert(w, "active_sessions", session_token=uuid.uuid4().hex, user_id=owner, temp_credential_id=cid,
                ip_address="198.51.100.7", is_active=True, revoked=False, started_at=now,
                last_activity=now - timedelta(hours=3) if idle else now)
    return cid


def test_the_paged_user_list_counts_each_accounts_own(world):
    w = world
    admin, ada, bob = _person(w, "admin", role=m.RoleEnum.ADMIN), _person(w, "ada"), _person(w, "bob")
    for _ in range(3):
        _credential(w, ada)
    _credential(w, bob)
    for who, n in ((ada, 2), (bob, 1)):
        for _ in range(n):
            _insert(w, "active_sessions", session_token=uuid.uuid4().hex, user_id=who, ip_address="198.51.100.7",
                    is_active=True, revoked=False)
    _insert(w, "active_sessions", session_token=uuid.uuid4().hex, user_id=bob, ip_address="198.51.100.7",
            is_active=False, revoked=False)
    import json
    with w.factory() as db:
        answer = run_coroutine(_raw(um.list_users)(request=_req(), search=None, role=None, is_active=None,
                                                   is_locked=None, internal_only=False, skip=0, limit=100,
                                                   current_user=db.get(m.User, admin), db=db))
    got = {row["username"]: (row["temp_credentials_count"], row["active_sessions_count"])
           for row in json.loads(answer.body)}
    assert got == {"admin": (0, 0), "ada": (3, 2), "bob": (1, 1)}


def test_the_credentials_list_gives_each_credential_its_own_sessions_and_owner(world):
    w = world
    admin, ada, bob = _person(w, "admin", role=m.RoleEnum.ADMIN), _person(w, "ada"), _person(w, "bob")
    a1, a2 = _credential(w, ada, sessions=2), _credential(w, ada, sessions=1, idle=True)
    b1 = _credential(w, bob, sessions=1)
    import json
    with w.factory() as db:
        answer = run_coroutine(_raw(api.list_temp_credentials)(request=_req(), current_user=db.get(m.User, admin),
                                                               db=db))
    rows = {row["id"]: row for row in json.loads(answer.body)}
    assert {k: (rows[str(k)]["username"], rows[str(k)]["active_session_count"]) for k in (a1, a2, b1)} == {
        a1: ("ada", 2), a2: ("ada", 0), b1: ("bob", 1)}
    assert {s["id"] for s in rows[str(a1)]["active_sessions"]} == {
        str(r["id"]) for r in _rows(w, "active_sessions", temp_credential_id=a1)}


# --------------------------------------------------------------------------- a notice to many people

@pytest.fixture
def notices(world, monkeypatch):
    """Nudges recorded as the batch publish would send them."""
    w = world
    w.published = []
    monkeypatch.setattr(api, "_guarded_publish_shared", lambda message: False)   # each person's frame by itself
    monkeypatch.setattr(api, "_guarded_publish_many", lambda channel, frames: w.published.append(list(frames)))
    return w


def _people(w, n, prefix):
    return [_person(w, f"{prefix}{i}") for i in range(n)]


def _notified(w, **where):
    return sorted(str(r["user_id"]) for r in _rows(w, "notifications", **where))


def test_reading_and_dismissing_tell_the_persons_other_sessions(notices, monkeypatch):
    w = notices
    monkeypatch.setattr(api, "_fire_offloop", lambda run, *args: run(*args))
    bob, cy = _people(w, 2, "p")
    for title in ("One", "Two", "Three", "Four"):
        api._notify_users([bob, cy], "share_received", title, target="#shared")
    told = lambda: [(e["type"], e["notification_type"], e["target"], e["owner_user_id"])  # noqa: E731
                    for frames in w.published for e in (json.loads(f)["event"] for f in frames)]
    mine = [r["id"] for r in _rows(w, "notifications", user_id=bob)]
    ring = ("notification", "bell_changed", None, str(bob))

    def as_bob(route, **kw):
        w.published.clear()
        with w.factory() as db:
            run_coroutine(route(current_user=db.get(m.User, bob), db=db, **kw))
        return told()

    assert as_bob(api.mark_notification_read, notification_id=mine[0]) == [ring]
    assert as_bob(api.mark_notification_read, notification_id=mine[0]) == []        # read already
    assert as_bob(api.dismiss_notification, notification_id=mine[0]) == []          # in no number any more
    assert as_bob(api.dismiss_notification, notification_id=mine[1]) == [ring]
    assert as_bob(api.mark_all_notifications_read) == [ring]
    assert as_bob(api.mark_all_notifications_read) == []


def test_a_notice_to_500_people_takes_as_many_statements_as_one_to_50(notices):
    few, many = _people(notices, 50, "f"), _people(notices, 500, "m")
    told_few, few_sent = _statements(notices, lambda: api._notify_users(few, "share_received", "A share"))
    told_many, many_sent = _statements(notices, lambda: api._notify_users(many, "share_received", "A share"))
    assert len(told_few) == 50 and len(told_many) == 500
    assert len(few_sent) == len(many_sent), (len(few_sent), len(many_sent))
    assert [len(batch) for batch in notices.published] == [50, 500], "one round trip of nudges per notice"
    assert _notified(notices, type="share_received") == sorted(str(u) for u in few + many)


def test_a_person_already_told_is_skipped_and_the_others_are_told(notices):
    ada, bob, cy, outsider = _people(notices, 4, "p")
    assert api._notify_users([ada], "share_received", "A share", dedup_prefix="share:1") == [str(ada)]
    told = api._notify_users([ada, bob, cy, uuid.uuid4()], "share_received", "A share", dedup_prefix="share:1")
    assert told == [str(bob), str(cy)], "one person's earlier row, and one with no account, drop nobody else"
    assert _notified(notices) == sorted(str(u) for u in (ada, bob, cy))
    assert {r["dedup_key"] for r in _rows(notices, "notifications")} == {f"share:1:{u}" for u in (ada, bob, cy)}
    assert not _rows(notices, "notifications", user_id=outsider)
    assert notices.published[-1] and len(notices.published[-1]) == 2


def test_once_means_once_a_dismissal_included_and_a_ledger_row_is_taken_back(notices):
    ada, bob, cy = _people(notices, 3, "o")
    assert api._notify_users([ada, bob], "terms", "Terms", dedup_prefix="terms:7", once=True) == [str(ada), str(bob)]
    t = notices.md.tables["notifications"]
    with notices.engine.begin() as c:              # ada dismisses hers: the ledger keeps the notice given
        c.execute(t.delete().where(t.c.user_id == ada))
    # cy has the notification already (written without the ledger): she is not told again, and no ledger row of
    # hers is left behind.
    api._notify_users([cy], "terms", "Terms", dedup_prefix="terms:7")
    assert api._notify_users([ada, bob, cy], "terms", "Terms", dedup_prefix="terms:7", once=True) == []
    assert {str(r["user_id"]) for r in _rows(notices, "notice_ledger")} == {str(ada), str(bob)}
    assert _notified(notices) == sorted(str(u) for u in (bob, cy))


def test_the_recording_notice_tells_each_active_person_once_and_nudges_them_together(world):
    ada, bob = _person(world, "ada"), _person(world, "bob")
    _person(world, "gone", active=False)
    nudged = []
    assert recording_notice.announce(5, session_factory=world.factory, nudge_many=nudged.append) == 2
    assert recording_notice.announce(5, session_factory=world.factory, nudge_many=nudged.append) == 0
    assert nudged == [sorted([str(ada), str(bob)])] or sorted(nudged[0]) == sorted([str(ada), str(bob)])
    assert len(nudged) == 1
    assert {r["dedup_key"] for r in _rows(world, "notifications")} == {f"privacy:v5:{u}" for u in (ada, bob)}


def test_the_rows_of_many_people_are_one_insert(notices):
    people = _people(notices, 30, "r")
    with notices.factory() as db:
        _, sent = _statements(notices, lambda: notification_rows.write(
            db, people, ntype="t", title="T", dedup_prefix="k", once=True))
        db.commit()
    inserts = [s for s in sent if s.lstrip().upper().startswith("INSERT")]
    assert len(inserts) == 2, inserts              # the ledger's, the notifications'


def test_a_notice_to_more_people_than_one_insert_takes_is_written_in_several(notices, monkeypatch):
    monkeypatch.setattr(notification_rows, "ROWS_AT_ONCE", 7)
    people = _people(notices, 20, "c")
    with notices.factory() as db:
        told, sent = _statements(notices, lambda: notification_rows.write(db, people, ntype="t", title="T",
                                                                          dedup_prefix="c"))
        db.commit()
    assert told == people
    assert len([s for s in sent if s.lstrip().upper().startswith("INSERT")]) == 3, sent
    assert _notified(notices, type="t") == sorted(str(u) for u in people)


# --------------------------------------------------------------------------- the indexes

TEMP_INDEXES = {"idx_temp_cred_user", "idx_temp_cred_made_by", "idx_session_temp_cred"}


def test_the_credentials_indexes_are_made_when_missing_and_made_again_change_nothing(world):
    def made():
        with world.engine.connect() as c:
            return {name for name in c.execute(sa.text("SELECT name FROM sqlite_master WHERE type = 'index'")
                                               ).scalars() if name in TEMP_INDEXES}
    with world.engine.begin() as c:
        for name in TEMP_INDEXES:
            c.execute(sa.text(f"DROP INDEX IF EXISTS {name}"))
    assert made() == set()
    for _ in range(2):
        with world.engine.begin() as c:
            for statement in m.TEMP_CREDENTIAL_INDEXES:
                c.execute(sa.text(statement))
    assert made() == TEMP_INDEXES


def test_the_start_makes_the_credentials_indexes_as_the_models_declare_them():
    from sqlalchemy.dialects import postgresql, sqlite
    from sqlalchemy.schema import CreateIndex
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    start = source[source.index("def _run_lightweight_migrations"):]
    assert "*_temp_credential_indexes()," in start[:start.index("for stmt in statements")]
    assert api._temp_credential_indexes() == m.TEMP_CREDENTIAL_INDEXES
    declared = {i.name: i for t in (m.TemporaryCredential.__table__, m.ActiveSession.__table__) for i in t.indexes}
    assert {s.split("IF NOT EXISTS ")[1].split()[0] for s in m.TEMP_CREDENTIAL_INDEXES} == TEMP_INDEXES
    for statement in m.TEMP_CREDENTIAL_INDEXES:
        name = statement.split("IF NOT EXISTS ")[1].split()[0]
        for dialect in (postgresql.dialect(), sqlite.dialect()):
            assert str(CreateIndex(declared[name]).compile(dialect=dialect)) == statement.replace(
                " IF NOT EXISTS", ""), (name, dialect.name)


# --------------------------------------------------------------------------- the live socket's handshake

class _Socket:
    """A WebSocket as the endpoint uses it: one auth message, then nothing."""

    def __init__(self, token):
        self.sent, self.closed, self._first = [], None, {"type": "auth", "token": token}

    async def accept(self):
        pass

    async def receive_json(self):
        import asyncio
        if self._first is not None:
            first, self._first = self._first, None
            return first
        await asyncio.sleep(3600)

    async def send_json(self, data):
        self.sent.append(data)

    async def close(self, code=1000):
        if self.closed is None:
            self.closed = code


def test_the_handshake_checks_the_session_off_the_event_loop(monkeypatch):
    """While the session's checks take a second (a slow Redis or database), a coroutine on the same loop goes on
    ticking: the checks run in a thread. Their answer is the client's, as before."""
    import asyncio
    from app.core.security import create_access_token
    ran = []

    def slow(session_token, is_temporary, user_id):
        ran.append(session_token)
        time.sleep(1.0)
        raise ValueError("Session terminated")
    monkeypatch.setattr(api, "_ws_handshake_check", slow)
    token = create_access_token({"sub": str(uuid.uuid4()), "username": "ada", "session_token": "s-1",
                                 "is_temporary": False})
    socket = _Socket(token)

    async def main():
        gaps, done = [], []

        async def tick():
            last = time.monotonic()
            while not done:
                await asyncio.sleep(0.02)
                now = time.monotonic()
                gaps.append(now - last)
                last = now
        ticker = asyncio.ensure_future(tick())
        await api.websocket_monitor_endpoint(socket)
        done.append(True)
        await ticker
        return max(gaps)
    worst = run_coroutine(main(), timeout=30)
    assert ran == ["s-1"]
    assert socket.sent[-1] == {"type": "error", "message": "Session terminated"} and socket.closed == 1008
    # On the loop the checks would hold it for their whole second; a busy machine alone, for a tenth or two.
    assert worst < 0.7, f"the loop stood still for {worst:.2f} s while the handshake was checked"


# --------------------------------------------------------------------------- a creator's shares, the connections

def _shares(w, creator, n):
    tag = _insert(w, "share_tags", name=f"Tag {uuid.uuid4().hex[:6]}", is_active=True)
    for i in range(n):
        vault = _vault(w, creator, f"V{i}")
        folder = _insert(w, "folders", vault_id=vault, name=f"Folder {i}") if i % 2 else None
        _insert(w, "shares", creator_id=creator, vault_id=vault, tag_id=tag,
                target_type="folder" if folder else "vault", target_folder_id=folder, claim_audience="users",
                audience_user_ids=[], audience_department_ids=[], expires_at=datetime.utcnow() + timedelta(days=1),
                view_only=False, view_only_preview=False, status="active", created_at=datetime.utcnow())


def test_a_creators_shares_and_their_names_take_as_many_statements_for_3_as_for_30(world):
    few, many = _person(world, "few"), _person(world, "many")
    _shares(world, few, 3)
    _shares(world, many, 30)
    counts, names = {}, {}
    for who in (few, many):
        with world.factory() as db:
            user = db.get(m.User, who)
            answer, seen = _statements(world, lambda: run_coroutine(
                api.list_my_shares(request=_req(), current_user=user, db=db)))
        counts[who], names[who] = len(seen), {(a["vault_name"], a["target_name"]) for a in answer}
    assert counts[few] == counts[many], counts
    assert names[many] == {(f"V{i}", f"Folder {i}" if i % 2 else None) for i in range(30)}


def test_a_shares_names_are_its_vaults_and_its_folders_or_live_files_only(world, monkeypatch):
    """The names the list of a creator's shares loads for all of them at once: the vault's, the folder's, the file's
    while it is live; an expired file's name is not shown, as the per-share read did not show it."""
    from app.core import file_expiry
    monkeypatch.setattr(file_expiry, "enforcement_enabled", lambda: True)
    from test_host_accounts import _file
    who = _person(world, "creator")
    vault = _vault(world, who, "Holiday")
    tag = _insert(world, "share_tags", name="Tag names", is_active=True)
    folder = _insert(world, "folders", vault_id=vault, name="Photos")
    live, gone = _file(world, vault, 3), _file(world, vault, 4)
    t = world.md.tables["files"]
    with world.engine.begin() as c:
        c.execute(t.update().where(t.c.id == live).values(original_name="live.txt",
                                                          expires_at=datetime.utcnow() + timedelta(days=1)))
        c.execute(t.update().where(t.c.id == gone).values(original_name="gone.txt",
                                                          expires_at=datetime.utcnow() - timedelta(days=1)))
    for kind, target in (("vault", {}), ("folder", {"target_folder_id": folder}), ("file", {"target_file_id": live}),
                         ("file", {"target_file_id": gone})):
        _insert(world, "shares", creator_id=who, vault_id=vault, tag_id=tag, target_type=kind, claim_audience="users",
                audience_user_ids=[], audience_department_ids=[], expires_at=datetime.utcnow() + timedelta(days=1),
                view_only=False, view_only_preview=False, status="active", created_at=datetime.utcnow(), **target)
    with world.factory() as db:
        answer = run_coroutine(api.list_my_shares(request=_req(), current_user=db.get(m.User, who), db=db))
    assert sorted((a["vault_name"], a["target_name"] or "") for a in answer) == [
        ("Holiday", ""), ("Holiday", ""), ("Holiday", "Photos"), ("Holiday", "live.txt")]


def test_the_active_connections_take_as_many_statements_for_2_sessions_as_for_10(world, monkeypatch):
    from app.api import dashboard_api
    monkeypatch.setattr(dashboard_api, "acts_as_interactive_admin", lambda user: True)
    admin = _person(world, "admin", role=m.RoleEnum.ADMIN)
    counts = {}
    for n in (2, 10):
        for i in range(n - sum(1 for r in _rows(world, "active_sessions"))):
            who = _person(world, f"c{n}-{i}")
            _insert(world, "active_sessions", session_token=uuid.uuid4().hex, user_id=who,
                    ip_address="198.51.100.7", is_active=True, revoked=False, started_at=datetime.utcnow(),
                    last_activity=datetime.utcnow())
        with world.factory() as db:
            answer, seen = _statements(world, lambda: run_coroutine(_raw(dashboard_api.get_active_connections)(
                request=_req(), current_user=db.get(m.User, admin), db=db)))
        counts[n] = len(seen)
        import json
        assert len(json.loads(answer.body)) == n and all(r["username"].startswith("c") for r in json.loads(answer.body))
    assert counts[2] == counts[10], counts
