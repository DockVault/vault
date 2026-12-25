"""A deployment of many people for the lists' statement counts, on SQLite (the house's offline world) or PostgreSQL.

Seeded once and grown: each person is in a department (all of them in "Everyone", which a share is addressed to and
a vault granted to), has a second factor on some, two to four temporary credentials with a live session each, an
ordinary session, one invitation, an identity at a provider, a vault of their own that the administrator is a member
of and the person before them a member (a Manager on some), a vault the hoarder owns, a claim of the share, a note
sent to the administrator, a contact with the person before them, and on some a public link, a note link and an
upload link with its drop vault. The administrator and person 0 sign in; person 0's own things do not change while
the others grow.

Each list is asked through the whole app in process (raw ASGI, the routes' dependencies given the database and the
signed-in account), once to warm what a first request reads, then counted: a before_cursor_execute listener on the
requests' own engine, so what the app reads in sessions of its own (the background engine) is not counted.
"""
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import sqlalchemy as sa
from fastapi import Depends
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from app.api import api_server as api
from app.core import endpoint_permissions
from app.core import models as m

SIZES = (50, 500)


class People:
    """The seeded deployment. ``tables``: name -> Table, as the database was built (the house's SQLite world copies
    the models' tables with PostgreSQL's types made portable)."""

    def __init__(self, engine, tables, request_engine):
        self.engine, self.tables, self.request_engine = engine, tables, request_engine
        self.people = []
        now = datetime.utcnow()
        with engine.begin() as c:
            self.admin = self._user(c, "admin", role=m.RoleEnum.ADMIN)
            self.hoarder = self._user(c, "hoarder")
            self.everyone = self._ins(c, "groups", name="Everyone")
            self.small = self._ins(c, "groups", name="Small")
            self.group_vault = self._vault(c, self.hoarder, "For everyone")
            self._ins(c, "vault_group_access", vault_id=self.group_vault, group_id=self.everyone, permission="read")
            tag = self._ins(c, "share_tags", name="Normal", is_active=True, max_lifetime_minutes=10080,
                            default_lifetime_minutes=1440, auto_enroll_new_users=True)
            self.share = self._ins(c, "shares", creator_id=self.admin, vault_id=self.group_vault, tag_id=tag,
                                   target_type="vault", claim_audience="departments", audience_user_ids=[],
                                   audience_department_ids=[str(self.everyone)],
                                   expires_at=now + timedelta(days=30), view_only=False, view_only_preview=False,
                                   status="active", created_at=now)
            self.provider = self._ins(c, "sso_providers", kind="oidc", name="Contoso", state="enabled",
                                      policy={"sso_freshness_days": 30})
            self.note_tag = self._ins(c, "note_link_tags", name="Open note links", is_active=True)
            self.receiver_tag = self._ins(c, "receiver_tags", name="Open upload links", is_active=True)
        self._grant(self.admin, m.RoleEnum.ADMIN)
        self._grant(self.hoarder, m.RoleEnum.USER)

    def _ins(self, c, table, **values):
        t = self.tables[table]
        if "id" in t.c and "id" not in values:
            values["id"] = uuid.uuid4()
        c.execute(t.insert().values(**values))
        return values.get("id")

    def _user(self, c, name, role=m.RoleEnum.USER):
        now = datetime.utcnow()
        return self._ins(c, "users", username=name, email=f"{name}@example.test", password_hash="x", role=role,
                         is_active=True, is_locked=False, created_at=now, updated_at=now)

    def _vault(self, c, owner, name, kind="standard"):
        return self._ins(c, "vaults", owner_id=owner, name=name, type=kind, is_active=True, size_limit=10 ** 9,
                         total_size_bytes=1000, file_count=1, team_key_version=1, dek_version=1)

    def _grant(self, who, role):
        with sessionmaker(bind=self.engine)() as db:
            endpoint_permissions.grant_default_permissions_for_role(str(who), role, db)
            db.commit()

    def grow(self, upto):
        now = datetime.utcnow()
        with self.engine.begin() as c:
            for i in range(len(self.people), upto):
                who = self._user(c, f"p{i:04d}")
                before = self.people[-1] if self.people else None
                self.people.append(who)
                self._ins(c, "user_groups", user_id=who, group_id=self.everyone)
                if i % 10 == 0:
                    self._ins(c, "user_groups", user_id=who, group_id=self.small)
                if i % 3 == 0:
                    self._ins(c, "second_factor_enrollments", user_id=who, method="totp", status="active",
                              created_at=now)
                for _ in range(2 + i % 3):
                    cred = self._ins(c, "temporary_credentials", user_id=who,
                                     temp_username=f"temp_{uuid.uuid4().hex[:12]}", credential_hash="x",
                                     created_at=now, expires_at=now + timedelta(hours=2),
                                     deactivate_at=now + timedelta(hours=2), is_active=True)
                    self._ins(c, "active_sessions", session_token=uuid.uuid4().hex, user_id=who,
                              temp_credential_id=cred, ip_address="198.51.100.7", is_active=True, revoked=False,
                              started_at=now, last_activity=now)
                self._ins(c, "active_sessions", session_token=uuid.uuid4().hex, user_id=who,
                          ip_address="198.51.100.8", is_active=True, revoked=False, started_at=now,
                          last_activity=now - timedelta(seconds=i))
                self._ins(c, "account_invitations", username=f"inv{i:04d}", email=f"inv{i}@example.test",
                          role="user", token_prefix=uuid.uuid4().hex[:8], token_hash=uuid.uuid4().hex, created_at=now,
                          expires_at=now + timedelta(days=1), created_by=self.admin)
                self._ins(c, "external_identities", user_id=who, provider_id=self.provider,
                          issuer="https://idp.example", subject=uuid.uuid4().hex, subject_source="oidc:sub",
                          linked_by="self", linked_at=now,
                          last_sign_in_at=now - timedelta(days=60 if i % 4 == 0 else 1))
                own = self._vault(c, who, f"Vault {i}")
                self._ins(c, "vault_members", vault_id=own, user_id=self.admin, read_permission=True,
                          write_permission=False, delete_permission=False, manage_permission=False)
                if before is not None:
                    self._ins(c, "vault_members", vault_id=own, user_id=before, read_permission=True,
                              write_permission=True, delete_permission=False, manage_permission=i % 2 == 0)
                    first, second = sorted([who, before])
                    self._ins(c, "contacts", user_a_id=first, user_b_id=second, created_at=now)
                self._vault(c, self.hoarder, f"Hoard {i}")
                self._ins(c, "share_claims", share_id=self.share, user_id=who, download_count=0, preview_count=0,
                          revoked=False)
                self._ins(c, "notes", owner_id=self.admin, title=f"From {i}", body="hello", sent_from_user_id=who,
                          sent_from_name=f"p{i:04d}", adopted=i % 2 == 0, created_at=now, updated_at=now)
                if i % 2 == 0:
                    self._ins(c, "public_links", owner_id=who, token_hash=uuid.uuid4().hex, token_len=24,
                              vault_id=own, target_type="folder", created_at=now)
                    self._ins(c, "note_public_links", owner_id=who, tag_id=self.note_tag,
                              token_hash=uuid.uuid4().hex, token_len=24, created_at=now)
                    self._ins(c, "receivers", owner_id=who, tag_id=self.receiver_tag, token_hash=uuid.uuid4().hex,
                              token_len=24, created_at=now, vault_id=self._vault(c, who, f"Drop {i}"))
        if self.people and not getattr(self, "person_ready", False):
            self._grant(self.people[0], m.RoleEnum.USER)
            self.person_ready = True

    def lists(self):
        """(name, who, path, query) of every list measured."""
        return lists_of(self)


def lists_of(d):
    admin, person = d.admin, d.people[0] if d.people else None
    return [
        ("GET /users", admin, "/users", b""),
        ("GET /api/user-management/users", admin, "/api/user-management/users", b"limit=1000"),
        ("GET /temp-creds/list (admin)", admin, "/temp-creds/list", b""),
        ("GET /temp-creds/list (person)", person, "/temp-creds/list", b""),
        ("GET /vaults (admin)", admin, "/vaults", b""),
        ("GET /vaults (person)", person, "/vaults", b""),
        ("GET /shares (admin)", admin, "/shares", b""),
        ("GET /shares (person)", person, "/shares", b""),
        ("GET /shares/shared-with-me (person)", person, "/shares/shared-with-me", b""),
        ("GET /shares/{id}/claims", admin, f"/shares/{d.share}/claims", b""),
        ("GET /invites", admin, "/invites", b""),
        ("GET /groups/{id}", admin, f"/groups/{d.everyone}", b""),
        ("GET /admin/note-links", admin, "/admin/note-links", b""),
        ("GET /admin/public-links", admin, "/admin/public-links", b""),
        ("GET /admin/receivers", admin, "/admin/receivers", b""),
        ("GET /notes (admin)", admin, "/notes", b""),
        ("GET /notes/received (admin)", admin, "/notes/received", b""),
        ("GET /notes (person)", person, "/notes", b""),
        ("GET /contacts (person)", person, "/contacts", b""),
        ("GET /contacts/requests (person)", person, "/contacts/requests", b""),
        ("GET /admin/sso/providers/{id}/identities", admin, f"/admin/sso/providers/{d.provider}/identities",
         b"limit=200"),
        ("GET /api/dashboard/active-connections", admin, "/api/dashboard/active-connections", b""),
        ("GET /compliance/vault-picker", admin, "/compliance/vault-picker", b"owner=hoarder"),
        ("GET /dashboard/stats", admin, "/dashboard/stats", b""),
        ("GET /dashboard/summary", admin, "/dashboard/summary", b""),
        ("GET /api/dashboard/mine (admin)", admin, "/api/dashboard/mine", b""),
        ("GET /api/dashboard/mine (person)", person, "/api/dashboard/mine", b""),
        # A page of each list that grows with the people (app/core/paging.py).
        ("GET /users (a page)", admin, "/users", b"limit=50"),
        ("GET /users (a page by last sign-in)", admin, "/users", b"limit=50&sort=last_sign_in&dir=desc"),
        ("GET /temp-creds/list (admin, a page)", admin, "/temp-creds/list", b"limit=50"),
        ("GET /invites (a page)", admin, "/invites", b"limit=50"),
        ("GET /shares/{id}/claims (a page)", admin, f"/shares/{d.share}/claims", b"limit=50"),
        ("GET /groups/{id} (a page)", admin, f"/groups/{d.everyone}", b"limit=50"),
        ("GET /admin/note-links (a page)", admin, "/admin/note-links", b"limit=50"),
        ("GET /admin/public-links (a page)", admin, "/admin/public-links", b"limit=50"),
        ("GET /admin/receivers (a page)", admin, "/admin/receivers", b"limit=50"),
        ("GET /notes/received (admin, a page)", admin, "/notes/received", b"limit=50"),
        ("GET /notes (admin, a page)", admin, "/notes", b"limit=50"),
        ("GET /contacts (person, a page)", person, "/contacts", b"limit=50"),
    ]


LIST_NAMES = [entry[0] for entry in lists_of(SimpleNamespace(admin=None, people=[None], share="s", everyone="g",
                                                               provider="p"))]


def _asgi(method, path, query=b""):
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": query, "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                             (b"authorization", b"Bearer t"), (b"x-requested-with", b"XMLHttpRequest")]}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)
        await api.app(scope, receive, send)
    run_coroutine(drive(), timeout=120)
    start = next(x for x in sent if x["type"] == "http.response.start")
    headers = {k.decode().lower(): v.decode() for k, v in start.get("headers", [])}
    return start["status"], headers, b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body")


def ask(d, who, method, path, query=b""):
    """(status, statements on the requests' engine, seconds, bytes, the statements) of one request as ``who``."""
    status, _headers, body, took, seen = answer(d, who, method, path, query)
    return status, len(seen), took, len(body), seen


def answer(d, who, method, path, query=b""):
    """(status, headers, body, seconds, the statements on the requests' engine) of one request as ``who``."""
    factory = sessionmaker(bind=d.request_engine, autocommit=False, autoflush=False)

    def db_dep():
        s = factory()
        try:
            yield s
        finally:
            s.close()

    def user_dep(db=Depends(api.get_db)):
        return db.get(m.User, who)
    seen = []

    def record(_conn, _cursor, statement, *_a):
        seen.append(statement)
    from app.api import dashboard_api, user_management_api
    doors = (api.get_current_user, user_management_api.get_current_user, dashboard_api.get_current_user)
    api.app.dependency_overrides[api.get_db] = db_dep
    for door in doors:
        api.app.dependency_overrides[door] = user_dep
    sa.event.listen(d.request_engine, "before_cursor_execute", record)
    started = time.monotonic()
    try:
        status, headers, body = _asgi(method, path, query)
    finally:
        took = time.monotonic() - started
        sa.event.remove(d.request_engine, "before_cursor_execute", record)
        api.app.dependency_overrides.pop(api.get_db, None)
        for door in doors:
            api.app.dependency_overrides.pop(door, None)
    return status, headers, body, took, seen


def measure(d, sizes=SIZES, after_growth=None):
    """{list name: {size: (status, statements, seconds, bytes)}} and {list name: {size: statements}}, each list asked
    once to warm and once counted at each size; the table printed."""
    out, statements = {}, {}
    for size in sizes:
        d.grow(size)
        if after_growth is not None:
            after_growth()
        for name, who, path, query in d.lists():
            ask(d, who, "GET", path, query)
            status, count, took, size_bytes, seen = ask(d, who, "GET", path, query)
            out.setdefault(name, {})[size] = (status, count, took, size_bytes)
            statements.setdefault(name, {})[size] = seen
    print(f"\n{'list':50s} statements {sizes[0]} / {sizes[1]}   ms {sizes[0]} / {sizes[1]}   bytes {sizes[0]} / "
          f"{sizes[1]}   status")
    for name, at in out.items():
        a, b = at[sizes[0]], at[sizes[1]]
        print(f"{name:50s} {a[1]:5d} / {b[1]:5d}   {a[2] * 1000:7.1f} / {b[2] * 1000:7.1f}   {a[3]:8d} / {b[3]:8d}"
              f"   {a[0]} / {b[0]}")
    return SimpleNamespace(counts=out, statements=statements)
