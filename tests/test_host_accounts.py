"""The host command's actions for a managing operator, offline on a real database (python -m app.core.host_operator
status, invite, revoke-invite, suspend, reactivate, delete-person --with-data; app/core/host_accounts.py).

Each test runs the whole command, as the tooling does, against a throwaway SQLite database holding every table (with
its foreign keys enforced, as PostgreSQL enforces them), and reads the answer from the last line of standard output.
The invitations made here are accepted through the public acceptance itself. test_host_invite_places.py runs two
invitations at once for the last place on a real PostgreSQL.
"""
import contextlib
import inspect
import json
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import user_management_api as um  # noqa: E402
from app.core import audit_privacy, database, host_accounts, host_operator, invitations, surfaces  # noqa: E402
from app.core import data_requirements, one_at_a_time, settings_registry  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.session_hash_utils import hash_session_token  # noqa: E402

pytestmark = pytest.mark.unit

PEPPER = "p" * 48
HOST = "operator@host"
PASSWORD = "Accept-Passw0rd!123"


def _metadata():
    """Every table, as SQLite can build it: less the indexes over an expression, the defaults that name a time
    zone, and with PostgreSQL's ARRAY and JSONB columns as JSON. The tables of what legal holds keep too (their
    own base: on PostgreSQL the install builds them), so a hold keeps here what it keeps there."""
    md = sa.MetaData()
    for table in [*m.Base.metadata.sorted_tables, *m.KeptBase.metadata.sorted_tables]:
        copy = table.to_metadata(md)
        for index in [i for i in copy.indexes if not all(isinstance(e, sa.Column) for e in i.expressions)]:
            copy.indexes.discard(index)
        for column in copy.columns:
            default = column.server_default
            if default is not None and "AT TIME ZONE" in str(getattr(default, "arg", "")).upper():
                column.server_default = None
            if isinstance(column.type, (sa.ARRAY, postgresql.ARRAY, postgresql.JSONB)):
                column.type = sa.JSON()
    return md


@pytest.fixture
def world(tmp_path, monkeypatch):
    md = _metadata()
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'host.db'}", connect_args={"check_same_thread": False})

    @sa.event.listens_for(engine, "connect")
    def _foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
    md.create_all(engine)
    one_at_a_time.mark_ready(data_requirements.running_version(), engine=engine)    # the vault's start is done
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    @contextlib.contextmanager
    def context():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
    monkeypatch.setattr(database, "get_db_context", context)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(settings_registry, "_cache", settings_registry._Cache())
    monkeypatch.setattr(audit_privacy, "_required", audit_privacy._required)
    monkeypatch.setattr(audit_privacy, "_cache", audit_privacy._Cache())
    monkeypatch.setattr(surfaces, "_declared", surfaces._declared)
    storage = tmp_path / "storage"
    storage.mkdir()
    monkeypatch.setattr(settings, "file_storage_path", str(storage))
    monkeypatch.setattr(settings, "plan_max_users", -1)
    monkeypatch.setattr(api, "_invite_pepper", lambda: PEPPER)
    told, closed = [], []
    monkeypatch.setattr(api, "_notify_account_change",
                        lambda db, user, **kw: told.append((user.username, kw["title"], kw["by"])))
    monkeypatch.setattr(api, "_guarded_publish_force",
                        lambda channel, message: closed.append(json.loads(message)) or True)
    monkeypatch.setattr(host_operator, "_wait_for_background_work", lambda started_before: None)
    w = SimpleNamespace(engine=engine, factory=factory, md=md, storage=storage, told=told, closed=closed)
    yield w
    engine.dispose()


def _host(capsys, *argv):
    """The command's answer (the last line of standard output), its exit status, and what it wrote on standard
    error."""
    code = host_operator.run(list(argv))
    out, err = capsys.readouterr()
    lines = [line for line in out.splitlines() if line.strip()]
    return json.loads(lines[-1]), code, err


def _named(*argv):
    name = argv[0]
    return ["--username", name, "--confirm-username", name, *argv[1:]]


def _person(w, name, *, role=m.RoleEnum.USER, email=None, active=True):
    with w.factory() as s:
        u = m.User(id=uuid.uuid4(), username=name, email=email, password_hash="x", role=role, is_active=active,
                   is_locked=False)
        s.add(u)
        s.commit()
        return u.id


def _insert(w, table, **values):
    t = w.md.tables[table]
    if "id" in t.c and "id" not in values:
        values["id"] = uuid.uuid4()
    with w.engine.begin() as c:
        c.execute(t.insert().values(**values))
    return values.get("id")


def _vault(w, owner, name, kind="standard"):
    return _insert(w, "vaults", owner_id=owner, name=name, type=kind, is_active=True, size_limit=10 ** 9,
                   total_size_bytes=0, file_count=0, team_key_version=1, dek_version=1)


def _file(w, vault, size, folder=None, **who):
    """A file row, and its blob in the vault's directory. ``who``: uploaded_by, modified_by."""
    path = w.storage / str(vault) / f"{uuid.uuid4()}.bin"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return _insert(w, "files", vault_id=vault, folder_id=folder, name=f"f{size}.txt", original_name=f"f{size}.txt",
                   size_bytes=size, storage_path=str(path), is_encrypted=True, **who)


def _rows(w, table, **where):
    t = w.md.tables[table]
    with w.engine.connect() as c:
        q = sa.select(t)
        for key, value in where.items():
            q = q.where(t.c[key] == value)
        return [dict(r._mapping) for r in c.execute(q)]


def _audit(w, action):
    return [r for r in _rows(w, "audit_logs", action=action)]


def _session(w, user, *, active=True):
    return _insert(w, "active_sessions", session_token=hash_session_token(uuid.uuid4().hex), user_id=user,
                   ip_address="198.51.100.7", is_active=active, revoked=False)


# --------------------------------------------------------------------------- status

def test_status_answers_the_surface_version_profile_and_the_databases_counts(world, capsys):
    from app.core import data_requirements
    ada, bob = _person(world, "ada", role=m.RoleEnum.ADMIN), _person(world, "bob")
    _person(world, "cy", active=False)
    v1, v2 = _vault(world, bob, "Bob's"), _vault(world, ada, "Ada's")
    _insert(world, "vaults", owner_id=bob, name="Gone", type="standard", is_active=False, size_limit=1,
            total_size_bytes=5000, file_count=1, team_key_version=1, dek_version=1)
    with world.engine.begin() as c:
        t = world.md.tables["vaults"]
        c.execute(t.update().where(t.c.id == v1).values(total_size_bytes=300))
        c.execute(t.update().where(t.c.id == v2).values(total_size_bytes=45))
    now = datetime.utcnow()
    for username, extra in (("p1", {}), ("p2", {}), ("used", {"accepted_at": now}), ("old", {}),
                            ("gone", {"revoked_at": now})):
        _insert(world, "account_invitations", username=username, email=None, role="user", token_prefix=username,
                token_hash=uuid.uuid4().hex, created_at=now,
                expires_at=now - timedelta(hours=1) if username == "old" else now + timedelta(hours=1), **extra)
    _insert(world, "system_settings", key="global", value={"deployment_storage_limit_gb": 2})
    answer, code, _err = _host(capsys, "status")
    assert code == 0
    assert answer == {"ok": True, "surface": "combined", "version": data_requirements.running_version() or None,
                      "profile": "standard",
                      "people": {"total": 3, "active": 2, "suspended": 1, "invited_pending": 2},
                      "storage": {"used_bytes": 345, "limit_bytes": 2 * 1024 ** 3}, "vaults": 2,
                      "temporary_administrators": {"current": 0, "left_over": 0}}


def test_status_without_a_storage_limit_says_null(world, monkeypatch):
    monkeypatch.setattr(settings, "max_storage_gb", 0)
    with world.factory() as db:
        counts = host_accounts.status_counts(db)
    assert counts["storage"] == {"used_bytes": 0, "limit_bytes": None}
    assert counts["people"] == {"total": 0, "active": 0, "suspended": 0, "invited_pending": 0}


def test_status_counts_that_fail_or_come_late_leave_the_rest_of_the_answer(monkeypatch):
    class Refusing:
        def __call__(self):
            raise RuntimeError("no database here")
    monkeypatch.setattr(database, "SessionLocal", Refusing())
    failed = host_accounts.counts_from_the_database(seconds=2)
    assert failed == {"people": None, "storage": None, "vaults": None, "temporary_administrators": None,
                      "counts_unavailable": host_accounts.COUNTS_FAILED}
    import threading
    stop = threading.Event()

    class Slow:
        def __call__(self):
            stop.wait(5)
            raise RuntimeError("late")
    monkeypatch.setattr(database, "SessionLocal", Slow())
    late = host_accounts.counts_from_the_database(seconds=0.3)
    stop.set()
    assert late["counts_unavailable"] == host_accounts.COUNTS_LATE.format(seconds=0.3) and late["people"] is None


# --------------------------------------------------------------------------- invite

def _invite(capsys, *extra, email="ada@example.com", hours="72"):
    argv = ["invite"]
    if email is not None:
        argv += ["--email", email]
    if hours is not None:
        argv += ["--ttl-hours", hours]
    return _host(capsys, *argv, *extra)


def test_an_invitation_answers_its_token_path_and_expiry_and_keeps_only_its_hash(world, capsys):
    before = datetime.utcnow()
    answer, code, err = _invite(capsys, email="Ada@Example.com")
    after = datetime.utcnow()
    assert code == 0, answer
    token = answer["token"]
    assert set(answer) == {"ok", "invitation", "token", "path", "expires_at", "username", "email"}
    assert answer["path"] == f"/?invite={token}" and answer["email"] == "ada@example.com"
    assert answer["username"].startswith("user-") and len(answer["username"]) == 13
    expires = datetime.fromisoformat(answer["expires_at"].rstrip("Z"))
    assert answer["expires_at"].endswith("Z")
    # The answer gives the expiry in whole seconds: 72 hours after the command's time cut to its second. That time
    # lies between before and after, and a second may begin between them, so the bound starts at before's second.
    assert before.replace(microsecond=0) + timedelta(hours=72) <= expires <= after + timedelta(hours=72)
    (row,) = _rows(world, "account_invitations")
    assert row["made_by_host"] is True and row["created_by"] is None and row["role"] == "user"
    assert row["email"] == "ada@example.com" and row["username"] == answer["username"]
    assert row["token_hash"] == invitations.hash_invite_token(token, PEPPER) and row["token_prefix"] == token[:12]
    (audit,) = _audit(world, "account_invitation_created")
    assert (audit["username"], audit["user_id"], audit["resource_id"]) == (HOST, None, str(row["id"]))
    assert audit["details"] == {"username": answer["username"], "email": "ada@example.com", "role": "user",
                                "token_prefix": token[:12], "expires_at": answer["expires_at"], "by": "host operator"}
    # The token is on standard output alone: in no row of any table, and never on standard error.
    with world.engine.connect() as c:
        for table in world.md.sorted_tables:
            for r in c.execute(sa.select(table)):
                assert token not in json.dumps([str(v) for v in r]), table.name
    assert token not in err


def test_an_invitation_takes_the_username_named(world, capsys):
    answer, code, _err = _invite(capsys, "--username", "ada")
    assert code == 0 and answer["username"] == "ada"


@pytest.mark.parametrize("argv, said", [
    (["invite", "--ttl-hours", "72"], "Name the person's email address with --email"),
    (["invite", "--email", "ada@example.com"], "--ttl-hours H, from 1 to 720 hours."),
    (["invite", "--email", "ada@example.com", "--ttl-hours", "0"], "from 1 to 720 hours: 0 is not"),
    (["invite", "--email", "ada@example.com", "--ttl-hours", "721"], "from 1 to 720 hours: 721 is not"),
    (["invite", "--email", "not-an-address", "--ttl-hours", "1"], "The invitation's email does not read"),
    (["invite", "--email", "ada@example.com", "--ttl-hours", "1", "--username", "erased-00000000"],
     "The invitation's username does not read"),
    # The limits and the extras are what an invitation grants in this release, by the names the answer gives; any
    # other name is refused in words (tests/test_account_limits.py and tests/test_account_entitlements.py cover what is
    # granted).
    (["invite", "--email", "ada@example.com", "--ttl-hours", "1", "--entitlements", "zero_knowledge"],
     "--entitlements does not grant 'zero_knowledge': this release grants storage-gb, vaults, file-size-mb, "
     "zero-knowledge and public-links"),
    (["invite", "--email", "ada@example.com", "--ttl-hours", "1", "--entitlements", "sftp=on"],
     "--entitlements does not grant 'sftp'"),
    (["invite", "--email", "ada@example.com", "--ttl-hours", "1", "--entitlements"],
     "Name what the invitation grants: --entitlements storage-gb=N"),
    (["suspend", "--email", "ada@example.com", *_named("ada")], "--email goes with invite or revoke-invite only"),
    (["invite", "--email", "a@example.com", "--ttl-hours", "1", "--with-data"], "--with-data goes with delete-person"),
    (["status", "--token", "abc"], "--token goes with revoke-invite only"),
])
def test_an_invitation_that_does_not_read_is_refused_and_nothing_is_made(world, capsys, argv, said):
    answer, code, _err = _host(capsys, *argv)
    assert code == 2 and answer["ok"] is False and said in answer["error"], answer
    assert _rows(world, "account_invitations") == [] and _audit(world, "account_invitation_created") == []


def test_an_address_or_a_name_that_is_taken_is_refused(world, capsys):
    _person(world, "bob", email="bob@example.com")
    answer, code, _err = _invite(capsys, email="BOB@example.com")
    assert code == 2 and "bob@example.com is taken" in answer["error"]
    assert _invite(capsys)[1] == 0
    answer, code, _err = _invite(capsys)
    assert code == 2 and "ada@example.com is taken" in answer["error"], "an invitation waiting holds the address"
    answer, code, _err = _invite(capsys, "--username", "bob", email="other@example.com")
    assert code == 2 and "The username 'bob' is taken" in answer["error"]
    assert len(_rows(world, "account_invitations")) == 1


def test_the_deployments_email_rules_apply(world, capsys, monkeypatch):
    real = api._account_policy
    monkeypatch.setattr(api, "_account_policy", lambda db: {**real(db), "signup_email_domain_mode": "allowlist",
                                                           "signup_email_domains": ["example.org"]})
    answer, code, _err = _invite(capsys)
    assert code == 2 and "That email domain is not permitted." in answer["error"]
    assert _invite(capsys, email="ada@example.org")[1] == 0


def test_an_invitation_is_refused_when_the_secret_is_not_configured(world, capsys, monkeypatch):
    monkeypatch.setattr(api, "_invite_pepper", lambda: "short")
    answer, code, _err = _invite(capsys)
    assert code == 2 and answer["error"] == host_accounts.NO_PEPPER


def test_a_full_deployment_counts_the_active_accounts_and_the_invitations_waiting(world, capsys, monkeypatch):
    monkeypatch.setattr(settings, "plan_max_users", 3)
    _person(world, "ada", role=m.RoleEnum.ADMIN)
    _person(world, "off", active=False)                       # a suspended account takes no place
    now = datetime.utcnow()
    _insert(world, "account_invitations", username="old", email=None, role="user", token_prefix="old",
            token_hash="h1", created_at=now, expires_at=now - timedelta(minutes=1))   # expired: no place
    assert _invite(capsys, email="one@example.com")[1] == 0
    assert _invite(capsys, email="two@example.com")[1] == 0
    answer, code, _err = _invite(capsys, email="three@example.com")
    assert code == 2 and answer["full"] is True
    assert answer["error"] == host_accounts.FULL.format(cap=3, accounts=1, pending=2)
    assert len(_rows(world, "account_invitations")) == 3
    monkeypatch.setattr(settings, "plan_max_users", 0)
    assert _invite(capsys, email="four@example.com")[0]["full"] is True


def _accepting(monkeypatch, *, invitations_on):
    from app.core import endpoint_permissions, rate_limiter
    monkeypatch.setattr(api, "_account_policy",
                        lambda db: {"invite_enabled": invitations_on, "email_requirement": "optional"})
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(endpoint_permissions, "grant_default_permissions_for_role", lambda *a, **k: [])
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)


def _accept(w, token, email=None):
    with w.factory() as db:
        return run_coroutine(api.accept_invite(
            token=token, payload=api.InviteAccept(password=PASSWORD, email=email),
            request=SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9")), db=db))


def test_the_invitation_is_accepted_with_invitations_off_and_takes_its_address_alone(world, capsys, monkeypatch):
    answer, _code, _err = _invite(capsys)
    _accepting(monkeypatch, invitations_on=False)
    with world.factory() as db:
        shown = run_coroutine(api.get_invite(token=answer["token"], request=SimpleNamespace(headers={}, client=None),
                                             db=db))
    assert (shown["username"], shown["email"]) == (answer["username"], "ada@example.com")
    assert _accept(world, answer["token"], email="mallory@example.net") == {"ok": True, "username": answer["username"]}
    (made,) = _rows(world, "users", username=answer["username"])
    assert made["email"] == "ada@example.com", "the address the body named is not taken"
    assert made["role"] == m.RoleEnum.USER and made["email_confirmed_at"] is not None
    with pytest.raises(api.HTTPException) as again:
        _accept(world, answer["token"])
    assert again.value.status_code == 404, "single use"


def test_an_administrators_invitation_still_waits_for_the_switch(world, capsys, monkeypatch):
    # The control: the switch still holds an invitation an administrator made.
    ada = _person(world, "ada", role=m.RoleEnum.ADMIN)
    token, prefix = invitations.mint_invite()
    now = datetime.utcnow()
    _insert(world, "account_invitations", username="newbie", email="n@example.com", role="user",
            token_prefix=prefix, token_hash=invitations.hash_invite_token(token, PEPPER), created_at=now,
            expires_at=now + timedelta(hours=1), created_by=ada)
    _accepting(monkeypatch, invitations_on=False)
    with pytest.raises(api.HTTPException) as refused:
        _accept(world, token)
    assert refused.value.status_code == 404
    _accepting(monkeypatch, invitations_on=True)
    assert _accept(world, token)["username"] == "newbie"


def test_single_sign_on_holds_an_invitation_to_the_same_switch():
    from app.services import sso_sign_in
    source = inspect.getsource(sso_sign_in.judge_invitation)
    assert "api._invitation_switch_holds(account_policy, inv)" in source
    assert 'account_policy.get("invite_enabled")' not in source
    assert api._invitation_switch_holds({"invite_enabled": False}, SimpleNamespace(made_by_host=None))
    assert not api._invitation_switch_holds({"invite_enabled": False}, SimpleNamespace(made_by_host=True))
    assert not api._invitation_switch_holds({"invite_enabled": True}, SimpleNamespace(made_by_host=None))


# --------------------------------------------------------------------------- revoke-invite

def test_an_invitation_not_used_yet_is_revoked_and_recorded(world, capsys, monkeypatch):
    made, _code, _err = _invite(capsys)
    t = world.md.tables["account_invitations"]
    with world.engine.begin() as c:         # what an administrator wrote about the person they invite
        c.execute(t.update().values(full_name="Ada Lovelace", phone="142"))
    answer, code, _err = _host(capsys, "revoke-invite", "--token", made["token"])
    assert (answer, code) == ({"ok": True, "revoked": True}, 0)
    (row,) = _rows(world, "account_invitations")
    assert row["revoked_at"] is not None and (row["full_name"], row["phone"]) == (None, None)
    (audit,) = _audit(world, "account_invitation_revoked")
    assert audit["username"] == HOST and audit["details"] == {
        "username": made["username"], "email": "ada@example.com", "token_prefix": made["token"][:12],
        "by": "host operator"}
    _accepting(monkeypatch, invitations_on=True)
    with pytest.raises(api.HTTPException):
        _accept(world, made["token"])


def test_an_unknown_used_expired_or_revoked_invitation_is_refused_alike(world, capsys, monkeypatch):
    tokens = {}
    for what in ("used", "expired", "revoked"):
        tokens[what] = _invite(capsys, email=f"{what}@example.com")[0]["token"]
    with world.engine.begin() as c:
        t = world.md.tables["account_invitations"]
        c.execute(t.update().where(t.c.email == "used@example.com").values(accepted_at=datetime.utcnow()))
        c.execute(t.update().where(t.c.email == "expired@example.com").values(
            expires_at=datetime.utcnow() - timedelta(seconds=1)))
    assert _host(capsys, "revoke-invite", "--token", tokens["revoked"])[1] == 0
    tokens["unknown"] = invitations.mint_invite()[0]
    tokens["same prefix"] = tokens["used"][:12] + "x" * 31
    for what, token in tokens.items():
        answer, code, _err = _host(capsys, "revoke-invite", "--token", token)
        assert (answer, code) == ({"ok": False, "error": host_accounts.NO_SUCH_INVITATION}, 2), what
    assert len(_audit(world, "account_invitation_revoked")) == 1
    assert _host(capsys, "revoke-invite")[0]["error"].startswith("Name the invitation with --token")


def test_a_token_that_begins_with_a_dash_is_taken_as_the_tokens_value(world, capsys, monkeypatch):
    # A token is url-safe base64, which may begin with "-": read as an option, it was refused as arguments that
    # do not read, and the invitation it named could not be revoked.
    token = "-" + "A" * 42
    monkeypatch.setattr(invitations, "mint_invite", lambda: (token, token[:invitations.PREFIX_LEN]))
    made, code, _err = _invite(capsys)
    assert code == 0 and made["token"] == token
    assert _host(capsys, "revoke-invite", "--token", token)[:2] == ({"ok": True, "revoked": True}, 0)


# --------------------------------------------------------------------------- suspend and reactivate

def _seed_standing(w, name, other_owner, *, role=m.RoleEnum.ADMIN):
    """An account with two sessions (one live, one the cleanup marked idle), a zero-knowledge key in another
    person's vault, an administrator's invitation waiting, and an anonymous link owner check to ask."""
    uid = _person(w, name, role=role, email=f"{name}@example.com")
    live, idle = _session(w, uid), _session(w, uid, active=False)
    vault = _vault(w, other_owner, f"{name}'s team", kind="zero_knowledge")
    key = _insert(w, "vault_member_keys", vault_id=vault, user_id=uid, encrypted_dek="d", ephemeral_public_key="e",
                  key_version=1, is_active=True)
    now = datetime.utcnow()
    invite = _insert(w, "account_invitations", username=f"{name}-new-admin", email=None, role="admin",
                     token_prefix=f"{name}-p", token_hash=uuid.uuid4().hex, created_at=now,
                     expires_at=now + timedelta(days=1), created_by=uid)
    return SimpleNamespace(id=uid, live=live, idle=idle, key=key, invite=invite)


def _state(w, seeded):
    session = {r["id"]: r for r in _rows(w, "active_sessions", user_id=seeded.id)}
    (key,) = _rows(w, "vault_member_keys", id=seeded.key)
    (inv,) = _rows(w, "account_invitations", id=seeded.invite)
    (user,) = _rows(w, "users", id=seeded.id)
    with w.factory() as db:
        link_owner = api._link_owner_if_live(db, seeded.id)
    return {"active": user["is_active"], "sessions_ended": user["sessions_ended"],
            "live": (session[seeded.live]["is_active"], session[seeded.live]["revoked"]),
            "idle": (session[seeded.idle]["is_active"], session[seeded.idle]["revoked"]),
            "key": key["is_active"], "invitation_revoked": inv["revoked_at"] is not None,
            "links_answer": link_owner is not None}


def test_suspend_does_what_an_administrators_deactivation_does(world, capsys):
    """Two accounts seeded alike: one an administrator turns off with the toggle, the other the host suspends. They
    end the same, and every way in is shut: both sessions revoked for good (the live one force-closed), the key to
    another person's vault switched off, the administrator's invitation it made revoked, its links silent."""
    owner, admin = _person(world, "owner"), _person(world, "root", role=m.RoleEnum.ADMIN)
    toggled, suspended = _seed_standing(world, "tog", owner), _seed_standing(world, "sus", owner)
    toggle = inspect.unwrap(um.toggle_user_active)
    with world.factory() as db:
        acting = db.get(m.User, admin)
        run_coroutine(toggle(user_id=toggled.id, current_user=acting, db=db, request=None))
    closed_by_toggle = list(world.closed)
    answer, code, _err = _host(capsys, "suspend", *_named("sus"))
    assert code == 0 and answer["changed"] is True
    with world.factory() as db:
        assert answer["account"] == host_operator._describe(db, db.get(m.User, suspended.id))
    assert answer["account"]["active"] is False
    expected = {"active": False, "sessions_ended": 1, "live": (False, True), "idle": (False, True), "key": False,
                "invitation_revoked": True, "links_answer": False}
    assert _state(world, toggled) == expected
    assert _state(world, suspended) == expected
    assert [c["session_id"] for c in closed_by_toggle] == [str(toggled.live)]
    assert [c["session_id"] for c in world.closed[len(closed_by_toggle):]] == [str(suspended.live)]
    assert world.closed[-1]["terminated_by"] == HOST
    (row,) = [r for r in _audit(world, "USER_STATUS_CHANGED") if r["resource_id"] == str(suspended.id)]
    assert (row["username"], row["user_id"]) == (HOST, None)
    assert row["details"] == {"target_username": "sus", "is_active": False, "by": "host operator"}
    revoked = [r for r in _audit(world, "account_invitation_revoked") if r["resource_id"] == str(suspended.invite)]
    assert [r["username"] for r in revoked] == [HOST], "what follows from it is recorded as the host's too"
    assert ("sus", "Your account was deactivated", "the server's operator, on the host") in world.told
    assert ("tog", "Your account was deactivated", "root") in world.told


def test_the_host_and_the_toggle_share_the_one_deactivation():
    assert "set_account_active(db, user, not user.is_active, actor=current_user, request=request)" in inspect.getsource(
        um.toggle_user_active)
    # The host, off the server's loop, waits for the places' turn as long as its connection lets it; the web route
    # takes the short wait, the default.
    assert ("um.set_account_active(db, user, bool(active), actor=HOST, short_wait=False,"
            in inspect.getsource(host_accounts.set_active))


def test_reactivate_turns_it_on_and_a_second_ask_changes_nothing(world, capsys, monkeypatch):
    _person(world, "root", role=m.RoleEnum.ADMIN)
    uid = _person(world, "bo", active=False)
    answer, code, _err = _host(capsys, "reactivate", *_named("bo"))
    assert code == 0 and answer["changed"] is True and answer["account"]["active"] is True
    assert ("bo", "Your account was reactivated", "the server's operator, on the host") in world.told
    again, code, _err = _host(capsys, "reactivate", *_named("bo"))
    assert code == 0 and again["changed"] is False
    assert len([r for r in _audit(world, "USER_STATUS_CHANGED") if r["resource_id"] == str(uid)]) == 1
    assert _host(capsys, "suspend", *_named("bo"))[0]["changed"] is True
    assert _host(capsys, "suspend", *_named("bo"))[0]["changed"] is False
    # Back on takes a place: refused when the plan has none left.
    monkeypatch.setattr(settings, "plan_max_users", 1)
    answer, code, _err = _host(capsys, "reactivate", *_named("bo"))
    assert code == 2 and answer["full"] is True
    assert answer["error"] == host_accounts.FULL_PLACES.format(cap=1, accounts=1, pending=0) + " Nothing was changed."
    assert _rows(world, "users", id=uid)[0]["is_active"] is False


def test_a_reactivation_never_takes_the_place_an_invitation_holds(world, capsys, monkeypatch):
    """Two places: root holds one, an invitation the other. Reactivating bob would leave the invitation without its
    place, so that it could not be used, or the deployment with one account more than it allows."""
    monkeypatch.setattr(settings, "plan_max_users", 2)
    _person(world, "root", role=m.RoleEnum.ADMIN)
    uid = _person(world, "bob", active=False)
    made, code, _err = _invite(capsys)
    assert code == 0
    answer, code, _err = _host(capsys, "reactivate", *_named("bob"))
    assert code == 2 and answer["full"] is True
    assert answer["error"] == host_accounts.FULL_PLACES.format(cap=2, accounts=1, pending=1) + " Nothing was changed."
    assert _rows(world, "users", id=uid)[0]["is_active"] is False and _audit(world, "USER_STATUS_CHANGED") == []
    _accepting(monkeypatch, invitations_on=False)
    assert _accept(world, made["token"])["username"] == made["username"], "the invitation keeps its place"


def test_the_places_are_counted_in_one_statement(world):
    """Accounts and invitations in one snapshot: an acceptance committed between two counts (an invitation used, an
    account made) would be in neither, and one invitation too many made."""
    seen = []
    sa.event.listen(world.engine, "before_cursor_execute", lambda *a, **k: seen.append(a[2]))
    with world.factory() as db:
        assert host_accounts.places_taken(db) == (0, 0)
    assert len(seen) == 1, seen


@pytest.mark.parametrize("action", ["suspend", "delete-person"])
def test_the_last_administrator_is_refused(world, capsys, action):
    uid = _person(world, "root", role=m.RoleEnum.ADMIN)
    _person(world, "off-admin", role=m.RoleEnum.ADMIN, active=False)
    extra = ["--with-data"] if action == "delete-person" else []
    answer, code, _err = _host(capsys, action, *_named("root", *extra))
    assert code == 2 and "This would leave no active administrator" in answer["error"]
    (row,) = _rows(world, "users", id=uid)
    assert row["is_active"] is True


@pytest.mark.parametrize("action", ["suspend", "reactivate", "delete-person"])
def test_a_wrong_or_unconfirmed_account_changes_nothing(world, capsys, action):
    uid = _person(world, "alice")
    extra = ["--with-data"] if action == "delete-person" else []
    answer, code, _err = _host(capsys, action, "--username", "alicia", "--confirm-username", "alicia", *extra)
    assert code == 2 and answer["error"] == "There is no account named 'alicia'."
    for typed in (["--confirm-username", "Alice"], []):
        answer, code, _err = _host(capsys, action, "--username", "alice", *typed, *extra)
        assert code == 2 and "does not match" in answer["error"]
    assert _rows(world, "users", id=uid)[0]["is_active"] is True
    assert _audit(world, "USER_STATUS_CHANGED") == [] and _audit(world, "user_deleted") == []


# --------------------------------------------------------------------------- delete with data

def _two_people(w):
    """alice and bob. alice owns a standard vault bob is a member of (with a nested folder) and a zero-knowledge
    vault, each with files on the disk, notes, a note link and a file link; bob uploaded a file into her vault. She
    may write in bob's vault, holds its key, uploaded and last changed a file there, shared one of its files and sent
    him a note. bob owns his vault, with files, a note of his own and a file link."""
    _person(w, "root", role=m.RoleEnum.ADMIN)
    alice, bob = _person(w, "alice"), _person(w, "bob")
    shared, zk, bobs = _vault(w, alice, "Shared"), _vault(w, alice, None, kind="zero_knowledge"), _vault(w, bob, "B")
    top = _insert(w, "folders", vault_id=shared, name="top")
    inner = _insert(w, "folders", vault_id=shared, name="inner", parent_folder_id=top)
    sizes = {"shared": [30, 100, 200], "zk": [50], "bobs": [7, 8, 9]}
    files = {"shared": [_file(w, shared, 100, inner), _file(w, shared, 200), _file(w, shared, 30, uploaded_by=bob)],
             "zk": [_file(w, zk, 50)],
             "bobs": [_file(w, bobs, 7), _file(w, bobs, 8), _file(w, bobs, 9, uploaded_by=alice, modified_by=alice)]}
    _insert(w, "vault_members", vault_id=shared, user_id=bob, read_permission=True, write_permission=True,
            delete_permission=False, manage_permission=False)
    _insert(w, "vault_members", vault_id=bobs, user_id=alice, read_permission=True, write_permission=True,
            delete_permission=False, manage_permission=False)
    _insert(w, "vault_member_keys", vault_id=bobs, user_id=alice, encrypted_dek="d", ephemeral_public_key="e",
            key_version=1, is_active=True)
    with w.factory() as s:
        for owner, title in ((alice, "a1"), (alice, "a2"), (bob, "b1")):
            s.add(m.Note(owner_id=owner, title=title, body="text"))
        s.add(m.Note(owner_id=bob, title="from alice", body="text", sent_from_user_id=alice, sent_from_name="alice",
                     adopted=False))
        s.commit()
    _insert(w, "note_public_links", owner_id=alice, token_hash="nh", token_len=43, title_snapshot="t",
            body_snapshot="b", secret_kind="none", use_count=0, view_count=0, revoked=False)
    _insert(w, "public_links", owner_id=alice, token_hash="ph", token_len=43, vault_id=shared, target_type="file",
            target_file_id=files["shared"][1], secret_kind="none", use_count=0, download_count=0, bytes_served=0,
            revoked=False)
    _insert(w, "public_links", owner_id=bob, token_hash="bh", token_len=43, vault_id=bobs, target_type="file",
            target_file_id=files["bobs"][1], secret_kind="none", use_count=0, download_count=0, bytes_served=0,
            revoked=False)
    tag = _insert(w, "share_tags", name="Normal", is_active=True, max_lifetime_minutes=60, default_lifetime_minutes=60,
                  allow_view_only=True, default_view_only=False, force_view_only=False, view_only_preview=False,
                  allow_custom=True, allowed_audiences=[], allowed_department_ids=[], allowed_user_ids=[],
                  blocked_user_ids=[], auto_enroll_new_users=False)
    _insert(w, "shares", creator_id=alice, vault_id=bobs, tag_id=tag, target_type="file",
            target_file_id=files["bobs"][0],
            claim_audience="users", audience_user_ids=[], audience_department_ids=[],
            expires_at=datetime.utcnow() + timedelta(days=1), view_only=False, view_only_preview=False,
            status="active")
    return SimpleNamespace(alice=alice, bob=bob, shared=shared, zk=zk, bobs=bobs, files=files, sizes=sizes)


def test_delete_person_takes_what_the_person_alone_owns_and_nothing_of_anyone_elses(world, capsys):
    p = _two_people(world)
    answer, code, err = _host(capsys, "delete-person", *_named("alice", "--with-data"))
    assert code == 0, (answer, err[-3000:])
    assert answer == {"ok": True, "account": "alice", "deleted": True, "vaults": 2, "files": 4, "bytes": 380,
                      "dirs_left": 0}
    assert _rows(world, "users", id=p.alice) == []
    for vault in (p.shared, p.zk):
        assert _rows(world, "vaults", id=vault) == [] and _rows(world, "files", vault_id=vault) == []
        assert not (world.storage / str(vault)).exists(), "the blobs went with the vault"
    assert _rows(world, "folders", vault_id=p.shared) == []
    assert [r["user_id"] for r in _rows(world, "vault_members")] == [], "both memberships went"
    assert _rows(world, "vault_member_keys", user_id=p.alice) == []
    for table in ("notes", "note_public_links", "public_links"):
        assert _rows(world, table, owner_id=p.alice) == [], table
    assert _rows(world, "shares") == []
    assert _rows(world, "files", id=p.files["shared"][2]) == [], "bob's upload went with alice's vault"
    # bob, his vault, its files on the disk (the one alice uploaded among them), his notes (the one alice sent him
    # among them) and his link are as they were; what named alice in them names nobody now.
    assert len(_rows(world, "users", id=p.bob)) == 1 and len(_rows(world, "vaults", id=p.bobs)) == 1
    assert sorted(r["size_bytes"] for r in _rows(world, "files", vault_id=p.bobs)) == p.sizes["bobs"]
    (hers,) = _rows(world, "files", id=p.files["bobs"][2])
    assert (hers["uploaded_by"], hers["modified_by"]) == (None, None)
    assert len(list((world.storage / str(p.bobs)).iterdir())) == 3
    notes = sorted((r["owner_id"], r["sent_from_user_id"]) for r in _rows(world, "notes"))
    assert notes == [(p.bob, None), (p.bob, None)] and len(_rows(world, "notes", sent_from_name="alice")) == 1
    assert [r["owner_id"] for r in _rows(world, "public_links")] == [p.bob]
    # bob's vault owes a rotation: someone who held its current key is gone.
    assert _rows(world, "vaults", id=p.bobs)[0]["rotation_owed_epoch"] == 1
    # Recorded as the server's operator's: each vault, then the account with the counts.
    vaults = _audit(world, "vault_deleted")
    assert sorted(r["resource_id"] for r in vaults) == sorted([str(p.shared), str(p.zk)])
    assert {r["username"] for r in vaults} == {HOST} and {r["user_id"] for r in vaults} == {None}
    (account,) = _audit(world, "user_deleted")
    assert (account["username"], account["resource_id"]) == (HOST, str(p.alice))
    assert account["details"] == {"deleted_username": "alice", "vaults": 2, "file_count": 4, "bytes": 380,
                                  "dirs_left": 0, "by": "host operator"}
    # The Activity page shows each as the server's operator's, not as a person's name.
    from app.services import activity_events
    for row in vaults + [account]:
        assert activity_events.row_view(SimpleNamespace(**row))["host_operator"] is True, row["action"]


def test_a_vault_whose_owner_is_also_listed_among_its_members_goes_too(world, capsys):
    # The vault and the account go in one flush, and the membership row names both: it is removed once.
    p = _two_people(world)
    _insert(world, "vault_members", vault_id=p.shared, user_id=p.alice, read_permission=True, write_permission=True,
            delete_permission=True, manage_permission=True)
    answer, code, err = _host(capsys, "delete-person", *_named("alice", "--with-data"))
    assert code == 0 and answer["vaults"] == 2, (answer, err[-3000:])
    assert _rows(world, "vault_members") == [] and _rows(world, "users", id=p.alice) == []


def test_delete_person_of_someone_with_nothing_answers_zero(world, capsys):
    _person(world, "root", role=m.RoleEnum.ADMIN)
    _person(world, "empty")
    answer, code, _err = _host(capsys, "delete-person", *_named("empty", "--with-data"))
    assert (code, answer["vaults"], answer["files"], answer["bytes"]) == (0, 0, 0, 0)


def test_an_account_deleted_meanwhile_is_not_deleted_twice(world, capsys, monkeypatch):
    """Another deletion of the same account commits while this one waits for the account's turn: in the turn it finds
    the account gone, and stops with nothing written. The deletion is recorded once, by the one that did it."""
    _person(world, "root", role=m.RoleEnum.ADMIN)
    dora = _person(world, "dora")
    real, other = api._sessions_turn, []

    def turn(db, user_id):
        if user_id == dora and not other:
            other.append(1)
            with world.factory() as s:          # the other deletion, in a session of its own
                host_accounts.delete_person(s, api, s.get(m.User, dora))
        return real(db, user_id)
    monkeypatch.setattr(api, "_sessions_turn", turn)
    answer, code, _err = _host(capsys, "delete-person", *_named("dora", "--with-data"))
    assert (code, answer) == (2, {"ok": False, "error": host_accounts.GONE_MEANWHILE.format(name="dora")})
    assert _rows(world, "users", id=dora) == []
    (deleted,) = _audit(world, "user_deleted")
    assert deleted["details"]["deleted_username"] == "dora"


def test_a_directory_that_could_not_be_removed_is_said_and_recorded(world, capsys, monkeypatch):
    """The rows are gone once the transaction commits; a vault's directory is removed after it, and one that could
    not be is in the answer and in the account's record (the pruner removes it later: test_deleted_vault_dirs.py). A
    vault that never had a directory left nothing behind."""
    from app.services import vault_service
    p = _two_people(world)
    _vault(world, p.alice, "Never used")                   # no directory at all
    real = vault_service.shutil.rmtree

    def refuses(path, *a, **k):
        if str(p.zk) in str(path):
            raise PermissionError("a file that cannot be removed")
        return real(path, *a, **k)
    monkeypatch.setattr(vault_service.shutil, "rmtree", refuses)
    answer, code, err = _host(capsys, "delete-person", *_named("alice", "--with-data"))
    assert code == 0 and (answer["vaults"], answer["dirs_left"]) == (3, 1), (answer, err[-2000:])
    assert (world.storage / str(p.zk)).exists() and not (world.storage / str(p.shared)).exists()
    (account,) = _audit(world, "user_deleted")
    assert account["details"]["dirs_left"] == 1


def test_a_hold_the_database_refuses_is_recorded_under_its_case(world, capsys, monkeypatch):
    """A hold placed after the checks: the database refuses the vault's deletion (the vaults trigger on PostgreSQL,
    one alike here), nothing is deleted, and the refusal is recorded under the case, as a vault's own deletion
    records it."""
    from app.core import hold_refusals
    p = _two_people(world)
    case = _case(world, _person(world, "carol"), status="closed")
    _insert(world, "legal_hold_vaults", case_id=case, vault_id=p.zk, placed_by_username="root",
            placed_at=datetime.utcnow())
    with world.engine.begin() as c:
        c.exec_driver_sql("CREATE TRIGGER held BEFORE DELETE ON vaults WHEN EXISTS (SELECT 1 FROM legal_hold_vaults "
                          "h WHERE h.vault_id = OLD.id AND h.released_at IS NULL) BEGIN SELECT RAISE(ABORT, "
                          "'held by a case'); END")
    monkeypatch.setattr(hold_refusals, "is_trigger_refusal", lambda exc: "held by a case" in str(exc))
    real, asked = hold_refusals.vault_keeping, []

    def not_yet(db, vault_id, now=None):         # the checks before the delete find no hold: it comes after them
        asked.append(vault_id)
        return None if len(asked) <= 2 else real(db, vault_id, now)
    monkeypatch.setattr(hold_refusals, "vault_keeping", not_yet)
    answer, code, err = _host(capsys, "delete-person", *_named("alice", "--with-data"))
    assert code == 2 and "C-2026-0001" in answer["error"] and answer["error"].endswith("Nothing was deleted."), (
        answer, err[-2000:])
    _nothing_deleted(world, p)
    (row,) = _audit(world, "hold_blocked_delete")
    assert (row["username"], row["resource_id"]) == (HOST, str(p.zk))
    assert row["details"]["kind"] == "vault" and row["details"]["case_number"] == "C-2026-0001"


def test_delete_person_without_with_data_is_refused(world, capsys):
    p = _two_people(world)
    answer, code, _err = _host(capsys, "delete-person", *_named("alice"))
    assert (answer, code) == ({"ok": False, "error": host_accounts.WITH_DATA}, 2)
    assert "--with-data" in host_accounts.WITH_DATA
    assert len(_rows(world, "users", id=p.alice)) == 1 and len(_rows(world, "vaults", id=p.shared)) == 1


# --------------------------------------------------------------------------- the vaults' rows, at once

# What a table needs beyond what _a_row gives it (a check constraint names the values it takes; a callable makes
# the row a value must name first: a key wrap is sealed to exactly one component).
_ROW_NEEDS = {"vault_key_proofs": {"source": "create"}, "system_folders": {"role": "shared"},
              "chat_attachments": {"state": "delivered"}, "chat_conversations": {"kind": "group"},
              "chat_members": {"place": "member"}, "chat_messages": {"kind": "text"},
              "vault_team_key_components": {"role": "wrap", "status": "active"},
              # A member row holds its version-2 wrap under the column's default label (one with none carries a
              # label of its own, which _a_row does not pick).
              "vault_member_keys": {"encrypted_dek": "w", "ephemeral_public_key": "e"},
              "vault_member_index_keys": {"encrypted_index_key": "w", "ephemeral_public_key": "e"},
              # A report names a wrap of its own vault (one foreign key names the two together).
              "key_wrap_reports": {"state": "open", "vault_id": lambda w, made, at: at["vaults"],
                                   "wrap_id": lambda w, made, at: _a_team_wrap(w, at["vaults"])},
              # A team data-key wrap: of the vault it names, to the team (the vault), sealed to its team component.
              "key_wraps": {"kind": "team", "subject_type": "vault", "recipient_type": "team", "blob": "eA==",
                            "subject_id": lambda w, made, at: at["vaults"],
                            "recipient_id": lambda w, made, at: at["vaults"],
                            "recipient_team_component_id": lambda w, made, at: _insert(
                                w, "vault_team_key_components", vault_id=at["vaults"], team_generation=2, role="wrap",
                                key_suite_id=1, public_key="k", fingerprint="f", status="active")}}
_TARGETS = ("vaults", "files", "folders")


def _a_team_wrap(w, vault):
    """A team data-key wrap of ``vault``, sealed to a team component of a generation of its own."""
    team = _insert(w, "vault_team_key_components", vault_id=vault, team_generation=3, role="wrap", key_suite_id=1,
                   public_key="k", fingerprint="f", status="active")
    return _insert(w, "key_wraps", kind="team", subject_type="vault", subject_id=vault, vault_id=vault,
                   recipient_type="team", recipient_id=vault, recipient_team_component_id=team, epoch=1,
                   wrap_suite_id=1, blob="eA==")


def _a_value(column, n):
    import enum
    try:
        kind = column.type.python_type
    except NotImplementedError:
        kind = str
    if isinstance(kind, type) and issubclass(kind, enum.Enum):
        return list(kind)[0]
    return {bool: False, int: 1, float: 1.0, datetime: datetime.utcnow(), dict: {}, list: [], bytes: b"x",
            uuid.UUID: uuid.uuid4()}.get(kind, f"x{n}")


def _a_row(w, name, made, at, counter=[0]):
    """One row of the table ``name`` with every value it needs: a vault, file, folder or account it names is the one
    in ``at``; any other table it must name gets a row of its own first (``made``: table -> that row's id)."""
    table = w.md.tables[name]
    values = {}
    for column in table.columns:
        counter[0] += 1
        if column.name in _ROW_NEEDS.get(name, {}) or column.computed is not None:
            continue                    # given below, or worked out by the database
        targets = [fk.column.table.name for fk in column.foreign_keys]
        if targets:
            target = targets[0]
            if target in at and not (target == name):
                values[column.name] = at[target]
            elif not column.nullable:
                if target not in made:
                    made[target] = _a_row(w, target, made, at)
                values[column.name] = made[target]
        elif not (column.nullable or column.default is not None or column.server_default is not None):
            values[column.name] = _a_value(column, counter[0])
    values.update({column: need(w, made, at) if callable(need) else need
                   for column, need in _ROW_NEEDS.get(name, {}).items()})
    if "id" in table.c and "id" not in values:
        values["id"] = uuid.uuid4()
    with w.engine.begin() as c:
        c.execute(table.insert().values(**values))
    return values.get("id")


def _counts(engine, md):
    with engine.connect() as c:
        return {t.name: c.execute(sa.select(sa.func.count()).select_from(t)).scalar() for t in md.sorted_tables}


def test_the_rows_deleted_at_once_are_the_rows_the_orms_cascades_delete(world, tmp_path):
    """The same database twice: one vault deleted by the ORM's cascades (the Vault object deleted from a session),
    and as the host's deletion of a person deletes it (delete_vaults_rows_at_once). Every table that names a vault, a
    folder or a file holds a row of the deleted vault and one of a vault that stays. Afterwards every table holds
    the same number of rows in both, and the rows of the deleted vault are gone (row for row, with the tables that
    name those tables' rows too: tests/test_vault_rows_deleted_alike.py)."""
    import shutil as _shutil
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    owner, other = _person(world, "olga"), _person(world, "otto")
    children = sorted({t.name for t in world.md.sorted_tables for fk in t.foreign_keys
                       if fk.column.table.name in _TARGETS and t.name not in _TARGETS})
    made = {}
    vaults = {}
    for who, label in ((owner, "goes"), (other, "stays")):
        vault = _vault(world, who, label)
        top = _insert(world, "folders", vault_id=vault, name="top")
        inner = _insert(world, "folders", vault_id=vault, name="inner", parent_folder_id=top)
        at = {"vaults": vault, "folders": inner, "files": _file(world, vault, 3, inner), "users": who}
        _file(world, vault, 4, top)
        for name in children:
            _a_row(world, name, made, at)
        vaults[label] = vault
    before = _counts(world.engine, world.md)
    assert all(before[name] >= 2 for name in children), {n: before[n] for n in children if before[n] < 2}
    world.engine.dispose()
    copy = tmp_path / "copy.db"
    _shutil.copy(tmp_path / "host.db", copy)
    at_once = sa.create_engine(f"sqlite:///{copy}")
    sa.event.listen(at_once, "connect", lambda connection, _record: connection.execute("PRAGMA foreign_keys=ON"))
    with world.factory() as db:
        db.delete(db.get(m.Vault, vaults["goes"]))
        db.commit()
    with sessionmaker(bind=at_once)() as db:
        VaultService(db, PermissionService(db)).delete_vaults_rows_at_once([vaults["goes"]], "olga")
        db.commit()
    by_orm, by_statements = _counts(world.engine, world.md), _counts(at_once, world.md)
    at_once.dispose()
    assert by_statements == by_orm
    assert by_orm["vaults"] == before["vaults"] - 1 and by_orm["files"] == before["files"] - 2
    # A table whose every reference to a vault, folder or file is ON DELETE SET NULL keeps its rows (a chat
    # attachment stays in its message, shown as no longer available) with those references cleared.
    nulled = {t.name for t in world.md.sorted_tables if t.name in children
              and all(fk.ondelete == "SET NULL" for fk in t.foreign_keys if fk.column.table.name in _TARGETS)}
    assert all(by_orm[name] < before[name] for name in children if name not in nulled), \
        "every child of the deleted vault went"
    with world.engine.connect() as c:
        for name in nulled:
            table = world.md.tables[name]
            for fk in [fk for fk in table.foreign_keys if fk.column.table.name == "vaults"]:
                left = c.execute(sa.select(sa.func.count()).select_from(table)
                                 .where(fk.parent == vaults["goes"])).scalar()
                assert left == 0, (name, fk.parent.name)
            assert by_orm[name] == before[name], name


def _case(w, auditor, *, status="active", number="C-2026-0001"):
    return _insert(w, "compliance_cases", number=number, status=status, purpose="investigation",
                   legal_basis="legal_obligation", special_category=False, criminal_offence=False,
                   justification_enc="x", owner_note_enc="x", auditor_id=auditor, auditor_username="carol",
                   hold_requested=False, approved_by_operator=False, can_export=False, password_override=False,
                   total_access_days=0, version=1, requested_at=datetime.utcnow(), created_at=datetime.utcnow(),
                   updated_at=datetime.utcnow())


def _nothing_deleted(w, p):
    assert len(_rows(w, "users", id=p.alice)) == 1
    assert len(_rows(w, "vaults", id=p.shared)) == 1 and (w.storage / str(p.shared)).exists()
    assert _audit(w, "user_deleted") == [] and _audit(w, "vault_deleted") == []


@pytest.mark.parametrize("held", ["custodian", "vault"])
def test_a_legal_hold_on_the_person_or_a_vault_of_theirs_refuses_it_and_is_recorded(world, capsys, held):
    p = _two_people(world)
    case = _case(world, _person(world, "carol"))
    if held == "custodian":
        _insert(world, "compliance_case_people", case_id=case, user_id=p.alice, why="custodian")
        _insert(world, "legal_hold_vaults", case_id=case, vault_id=p.bobs, placed_by_username="root",
                placed_at=datetime.utcnow())
    else:
        _insert(world, "legal_hold_vaults", case_id=case, vault_id=p.zk, placed_by_username="root",
                placed_at=datetime.utcnow())
    # Closed, so that it is the hold that refuses, not the open case.
    with world.engine.begin() as c:
        t = world.md.tables["compliance_cases"]
        c.execute(t.update().where(t.c.id == case).values(status="closed"))
    answer, code, _err = _host(capsys, "delete-person", *_named("alice", "--with-data"))
    assert code == 2 and "C-2026-0001" in answer["error"] and answer["error"].endswith("Nothing was deleted.")
    assert ("custodian of case" if held == "custodian" else "under a legal hold") in answer["error"]
    _nothing_deleted(world, p)
    (row,) = _audit(world, "hold_blocked_delete")
    assert row["username"] == HOST and row["details"]["kind"] == ("account" if held == "custodian" else "vault")


@pytest.mark.parametrize("covers", ["named", "custodian scope", "vault scope", "folder scope", "approved vault"])
def test_an_open_compliance_case_covering_the_person_or_a_vault_of_theirs_refuses_it(world, capsys, covers):
    p = _two_people(world)
    case = _case(world, _person(world, "carol"), status="pending", number=None)
    folder = _rows(world, "folders", vault_id=p.shared)[0]["id"]
    rows = {"named": ("compliance_case_people", {"user_id": p.alice, "why": "named"}),
            "custodian scope": ("compliance_case_scopes", {"kind": "custodian", "target_id": p.alice}),
            "vault scope": ("compliance_case_scopes", {"kind": "vault", "target_id": p.zk}),
            "folder scope": ("compliance_case_scopes", {"kind": "folder", "target_id": folder}),
            "approved vault": ("compliance_case_vaults", {"vault_id": p.shared, "vault_type_at_approval": "standard"})}
    table, values = rows[covers]
    _insert(world, table, case_id=case, **values)
    answer, code, _err = _host(capsys, "delete-person", *_named("alice", "--with-data"))
    assert code == 2 and answer["error"] == host_accounts.IN_A_CASE.format(
        name="alice", case="a compliance case waiting for approval", status="pending")
    _nothing_deleted(world, p)
    # A case that ended no longer keeps it.
    with world.engine.begin() as c:
        t = world.md.tables["compliance_cases"]
        c.execute(t.update().where(t.c.id == case).values(status="closed"))
    assert _host(capsys, "delete-person", *_named("alice", "--with-data"))[1] == 0


def test_a_case_of_another_persons_vault_does_not_keep_the_account(world, capsys):
    p = _two_people(world)
    case = _case(world, _person(world, "carol"))
    _insert(world, "compliance_case_vaults", case_id=case, vault_id=p.bobs, vault_type_at_approval="standard")
    _insert(world, "compliance_case_people", case_id=case, user_id=p.bob, why="owner")
    assert _host(capsys, "delete-person", *_named("alice", "--with-data"))[1] == 0


def test_a_cases_auditor_is_kept_with_the_case(world, capsys):
    p = _two_people(world)
    _case(world, p.alice, status="closed")
    answer, code, _err = _host(capsys, "delete-person", *_named("alice", "--with-data"))
    assert code == 2 and answer["error"] == host_accounts.AN_AUDITOR.format(name="alice", case="compliance case "
                                                                                             "C-2026-0001")
    _nothing_deleted(world, p)


# --------------------------------------------------------------------------- the actions are offered

def test_every_new_action_is_an_action_of_the_tool_and_in_its_usage():
    for action in ("invite", "revoke-invite", "suspend", "reactivate", "delete-person", "status"):
        assert action in host_operator.ACTIONS
        assert f"python -m app.core.host_operator {action}" in host_operator.__doc__


# --------------------------------------------------------------------------- an upgrade's first start

def test_every_action_either_writes_and_waits_for_the_start_or_only_reads_or_answers_before_the_app():
    kinds = (host_operator.WRITING_ACTIONS, host_operator.READING_ACTIONS, host_operator.BEFORE_THE_APP)
    assert sorted(a for kind in kinds for a in kind) == sorted(host_operator.ACTIONS), "each action in one kind"


@pytest.mark.parametrize("mark", [None, "0.0.1"], ids=["no mark yet", "the last version's mark"])
def test_an_action_that_writes_waits_for_the_start_and_one_that_reads_answers(world, capsys, mark):
    """The first start of a new release adds what the actions write (a column of the invitations, of the sessions).
    Until the vault's start has marked the schema ready for this version, every action that changes something is
    refused, exit status 2, and nothing is written; the actions that only read answer. Once it is, they work."""
    ada = _person(world, "ada")
    _person(world, "root", role=m.RoleEnum.ADMIN)
    with world.engine.begin() as c:
        c.execute(sa.text("DELETE FROM system_settings WHERE key = :k"), {"k": one_at_a_time.MARK_KEY})
    if mark is not None:
        one_at_a_time.mark_ready(mark, engine=world.engine)
    refused = {"ok": False, "starting": True, "error": host_operator.STILL_STARTING}
    asked = {"invite": ["--email", "ada2@example.com", "--ttl-hours", "24"], "revoke-invite": ["--token", "t"],
             "delete-person": ["--with-data", *_named("ada")], "clear-admin-access": ["--confirm", "clear-admin-access"],
             "approve": ["--request-id", str(uuid.uuid4()), "--confirm-username", "ada"], "admin-account": ["make"],
             "mail-server": ["clear"], "password-reset": ["on"], "settings": ["set"]}
    for action in host_operator.WRITING_ACTIONS:
        answer, code, _err = _host(capsys, action, *asked.get(action, _named("ada")))
        assert (answer, code) == (refused, 2), action
    assert _rows(world, "account_invitations") == [] and _rows(world, "audit_logs") == []
    assert _rows(world, "users", id=ada)[0]["is_active"] is True
    answer, code, _err = _host(capsys, "lookup", "--username", "ada")
    assert code == 0 and answer["account"]["username"] == "ada"
    answer, code, _err = _host(capsys, "list")
    assert code == 0 and answer == {"ok": True, "requests": []}
    one_at_a_time.mark_ready(data_requirements.running_version(), engine=world.engine)
    answer, code, _err = _host(capsys, "suspend", *_named("ada"))
    assert code == 0 and answer["changed"] is True
    assert _rows(world, "users", id=ada)[0]["is_active"] is False


# --------------------------------------------------------------------------- the answer and the caller's alarm

def _stand_in_app(monkeypatch, act):
    """The command with a web app that is no more than a module, the saved settings read as nothing, and ``act``
    as the action."""
    import sys
    import types
    monkeypatch.setitem(sys.modules, "app.api.api_server", types.ModuleType("app.api.api_server"))
    monkeypatch.setattr(host_operator, "load_the_stored_settings", lambda: None)
    monkeypatch.setattr(surfaces, "_declared", surfaces._declared)
    monkeypatch.setattr(host_operator, "_run", act)


def test_the_answer_is_written_before_the_wait_for_the_emails(monkeypatch, capsys):
    """A change is made, then its emails are waited for: the caller's alarm could end the process during that wait,
    so the answer is out before it starts, and nothing comes after it."""
    _stand_in_app(monkeypatch, lambda args, api: host_operator._answer({"ok": True, "changed": True}))
    out_at_the_wait = []
    monkeypatch.setattr(host_operator, "_wait_for_background_work",
                        lambda started_before: out_at_the_wait.append(capsys.readouterr().out))
    assert host_operator.run(["suspend", "--username", "ada", "--confirm-username", "ada"]) == 0
    assert out_at_the_wait == ['{"ok": true, "changed": true}\n']
    assert capsys.readouterr().out == ""


def test_the_wait_ends_a_margin_before_the_callers_alarm(monkeypatch):
    import signal
    import threading
    import time
    calls = []

    def alarm(seconds):
        calls.append(seconds)
        return 2 if seconds == 0 else 0
    monkeypatch.setattr(signal, "alarm", alarm, raising=False)
    assert host_operator.wait_budget() == 2 - host_operator.ALARM_MARGIN_SECONDS
    assert calls == [0, 2], "read with alarm(0) and set again at once"
    # The wait uses it: an email thread that would take a minute is waited for that long, and no longer.
    started_before = set(threading.enumerate())
    threading.Thread(target=time.sleep, args=(60,), daemon=True, name="a slow email").start()
    waits = []
    real_join = threading.Thread.join

    def join(self, timeout=None):
        if self.name == "a slow email":
            waits.append(timeout)
        return real_join(self, timeout)
    monkeypatch.setattr(threading.Thread, "join", join)
    began = time.monotonic()
    host_operator._wait_for_background_work(started_before)
    assert len(waits) == 1 and waits[0] <= 2 - host_operator.ALARM_MARGIN_SECONDS, waits
    # The time it was given ends before the alarm, by the margin. The clock only catches a wait for the whole email,
    # a minute: a loaded host is late by seconds.
    assert time.monotonic() - began < 30
    calls.clear()
    monkeypatch.setattr(signal, "alarm", lambda seconds: calls.append(seconds) or 0, raising=False)
    assert host_operator.wait_budget() == host_operator.WAIT_SECONDS and calls == [0], "no alarm set: none is set"
    monkeypatch.delattr(signal, "alarm", raising=False)
    assert host_operator.wait_budget() == host_operator.WAIT_SECONDS


_UNDER_AN_ALARM = '''
import signal, sys, threading, time, types
sys.path[:0] = [{root!r}, {tests!r}]
from _bare_api_env import set_bare_api_env
set_bare_api_env()
signal.alarm(4)
# The command imports the web app as "import app.api.api_server as api", which reads it as an
# attribute of the real (empty) package: a stub only in sys.modules is not found that way.
import app.api
app.api.api_server = sys.modules["app.api.api_server"] = types.ModuleType("app.api.api_server")
from app.core import host_operator
host_operator.load_the_stored_settings = lambda: None
def act(args, api):
    threading.Thread(target=time.sleep, args=(60,), daemon=True, name="a notice email").start()
    host_operator._answer({{"ok": True, "changed": True}})
host_operator._run = act
sys.exit(host_operator.run(["suspend", "--username", "ada", "--confirm-username", "ada"]))
'''


@pytest.mark.skipif(not hasattr(__import__("signal"), "alarm"), reason="signal.alarm is POSIX's")
def test_a_slow_notice_email_never_costs_the_answer_under_a_short_alarm(tmp_path):
    """As a managing operator's tooling runs the command: an alarm of 4 s, and a notice email that takes a minute.
    The answer is the last line, and the process ends with its own status before the alarm."""
    import os
    import subprocess
    import sys
    import time
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    code = _UNDER_AN_ALARM.format(root=str(root), tests=str(root / "tests"))
    began = time.monotonic()
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(tmp_path), capture_output=True, text=True,
                          env={**os.environ, "PYTHONUTF8": "1"}, timeout=60)
    # Its own status, so it ended before the alarm (which would have ended it with SIGALRM's), and not after the
    # email's minute: the interpreter's start before the alarm is set takes seconds on a loaded host.
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-2000:])
    assert proc.stdout.strip().splitlines()[-1] == '{"ok": true, "changed": true}'
    assert time.monotonic() - began < 30


# --------------------------------------------------------------------------- status's time limits

def test_the_counts_time_limits_fit_within_the_shortest_alarm():
    assert inspect.signature(host_accounts.counts_from_the_database).parameters["seconds"].default \
        == host_accounts.COUNTS_SECONDS
    # Starting the command takes about two seconds; a second to spare.
    assert host_accounts.COUNTS_SECONDS + 3 <= host_accounts.SHORTEST_ALARM_SECONDS
    assert host_accounts.COUNTS_STATEMENT_MS < host_accounts.COUNTS_SECONDS * 1000


def test_status_answers_within_its_limit_when_the_database_does_not(monkeypatch):
    import threading
    import time
    release = threading.Event()

    class Hangs:
        def __call__(self):
            release.wait(60)
            raise RuntimeError("late")
    joins = []
    real_join = threading.Thread.join

    def join(self, timeout=None):
        if self.name == "status-counts":
            joins.append(timeout)
        return real_join(self, timeout)
    monkeypatch.setattr(threading.Thread, "join", join)
    monkeypatch.setattr(database, "SessionLocal", Hangs())
    args, _refused = host_operator._parse(["status"])
    began = time.monotonic()
    answer, code = host_operator.before_the_app(args)
    took = time.monotonic() - began
    release.set()
    assert code == 0 and answer["surface"] in ("user", "combined") and answer["people"] is None
    assert answer["counts_unavailable"] == host_accounts.COUNTS_LATE.format(seconds=host_accounts.COUNTS_SECONDS)
    # Its limit, and not the database's minute; seconds past the limit only on a host as loaded as a full test run.
    assert host_accounts.COUNTS_SECONDS - 0.5 <= took < host_accounts.COUNTS_SECONDS + 10
    assert joins == [host_accounts.COUNTS_SECONDS], joins


def test_the_counts_statements_are_held_to_their_limit_on_postgres(monkeypatch):
    said = []

    class Postgres:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def execute(self, statement, params=None):
            said.append((str(statement), params))

        def query(self, *a, **k):
            raise RuntimeError("the counts are not this test's")

        def rollback(self):
            pass
    monkeypatch.setattr(database, "SessionLocal", lambda: Postgres())
    answer = host_accounts.counts_from_the_database(seconds=2)
    assert said == [("SELECT set_config('statement_timeout', :ms, true)",
                     {"ms": str(host_accounts.COUNTS_STATEMENT_MS)})]
    assert answer["counts_unavailable"] == host_accounts.COUNTS_FAILED


def test_a_case_covering_a_vault_is_found_whoever_else_a_case_is_about(world):
    """The administrator's delete of a person asks whether an open case covers the person's main vault: a case that
    covers it refuses even when that case (or another) also names the person, and a case about the person alone
    does not cover a vault."""
    p = _two_people(world)
    named_only = _case(world, _person(world, "carol"), status="pending", number=None)
    _insert(world, "compliance_case_people", case_id=named_only, user_id=p.alice, why="named")
    with world.factory() as db:
        assert host_accounts.open_case_covering(db, [p.shared]) is None
    covering = _case(world, _person(world, "dave"), status="pending", number=None)
    _insert(world, "compliance_case_people", case_id=covering, user_id=p.alice, why="named")
    _insert(world, "compliance_case_scopes", case_id=covering, kind="vault", target_id=p.shared)
    with world.factory() as db:
        found = host_accounts.open_case_covering(db, [p.shared])
        assert found is not None and found.id == covering
        assert host_accounts.open_case_covering(db, []) is None


def test_a_temporary_password_that_no_memory_is_free_for_says_so_and_what_to_do(world, capsys, monkeypatch):
    """In a small container this command and a hash do not fit beside the vault at any moment: "try again in a moment"
    would never help. A vault that is only busy keeps those words."""
    from app.core import hash_slots, password_reset, security
    w = world
    ada = _person(w, "ada")
    before = _rows(w, "users", id=ada)

    def reset(short_of, links, *extra):
        def no_hash(_secret):
            raise hash_slots.Busy(short_of)
        monkeypatch.setattr(security, "hash_password", no_hash)
        monkeypatch.setattr(password_reset, "pepper_ok", lambda _pepper: links)
        answer, code, _err = _host(capsys, "reset-password", *_named("ada"), *extra)
        assert code == 2 and answer["ok"] is False
        return answer["error"]

    said = reset(hash_slots.NO_ROOM, True, "--temporary-password")
    assert "too little memory" in said and "reset link instead" in said and "Nothing was changed." in said
    said = reset(hash_slots.NO_ROOM, False)                         # no links here: one is not offered
    assert "too little memory" in said and "link" not in said and "RUN_SFTP" in said
    assert reset(None, True, "--temporary-password") == hash_slots.BUSY_WORDS
    assert _rows(w, "users", id=ada) == before and not _rows(w, "credential_changes", target_user_id=ada)
