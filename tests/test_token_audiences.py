"""A sign-in token carries the surface it was minted on (its audience), and each surface takes only its own.

A token from the user surface is refused on the admin surface and the other way round, so a session signed in where
administration is not served cannot be carried to where it is; and changing which surfaces a deployment serves ends
every session, since no token minted before matches. A combined surface (every process today) mints a token with no
audience and takes one, as every earlier release did, so neither an upgrade nor going back to such a release signs
anybody out. Each surface is set here by hand.
"""
from contextlib import contextmanager
from datetime import timedelta
from types import SimpleNamespace

import jwt
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import admin_power, security, surfaces  # noqa: E402
from app.core.models import RoleEnum  # noqa: E402

pytestmark = pytest.mark.unit

SURFACES = (surfaces.COMBINED, surfaces.USER, surfaces.ADMIN)


@pytest.fixture
def on(monkeypatch):
    def set_surface(surface):
        monkeypatch.setattr(surfaces, "current_surface", lambda: surface)
    return set_surface


def _claims(token):
    return jwt.decode(token, options={"verify_signature": False})


@pytest.mark.parametrize("minted", SURFACES)
def test_a_token_is_taken_only_on_the_surface_of_the_kind_that_minted_it(on, minted):
    on(minted)
    token = security.create_access_token({"sub": "a1", "session_token": "s"})
    assert _claims(token).get("aud", "none") == {surfaces.COMBINED: "none", surfaces.USER: "user",
                                                 surfaces.ADMIN: "admin"}[minted]
    for used in SURFACES:
        on(used)
        assert (security.verify_access_token(token) is not None) is (used == minted), (minted, used)


def test_a_token_from_before_audiences_is_taken_on_a_combined_surface_only(on):
    settings = security._runtime_settings()
    old = jwt.encode({"sub": "a1", "exp": security.datetime.now(security.timezone.utc) + timedelta(minutes=5)},
                     settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    assert "aud" not in _claims(old)
    on(surfaces.COMBINED)
    assert security.verify_access_token(old)["sub"] == "a1"
    for split in (surfaces.USER, surfaces.ADMIN):
        on(split)
        assert security.verify_access_token(old) is None


def test_going_back_to_a_release_before_audiences_keeps_a_combined_session_and_its_sign_out(on):
    """0.36 and every release before it decode a token expecting no audience, at a request and at the sign-out
    alike: a token that carries one is invalid there. A combined surface's token carries none, so after going back
    every session signed in on it still works, and its sign-out still ends it. Decoded here as those releases do."""
    settings = security._runtime_settings()
    key, algorithms = settings.jwt_secret_key, [settings.jwt_algorithm]
    on(surfaces.COMBINED)
    token = security.create_access_token({"sub": "a1", "session_token": "s"})
    assert jwt.decode(token, key, algorithms=algorithms)["session_token"] == "s"            # a request
    assert jwt.decode(token, key, algorithms=algorithms,
                      options={"verify_exp": False})["session_token"] == "s"               # the sign-out
    # The same decoding refuses a token that carries an audience: the user and the admin surface's, which no
    # earlier release served.
    for split in (surfaces.USER, surfaces.ADMIN):
        on(split)
        with pytest.raises(jwt.InvalidAudienceError):
            jwt.decode(security.create_access_token({"sub": "a1"}), key, algorithms=algorithms)


def test_a_token_a_later_release_mints_on_a_combined_surface_is_taken_there_only(on):
    """A later release may mint "all" on a combined surface. Taken here on a combined surface, so going back from
    that release signs nobody out; never on the user or the admin surface."""
    settings = security._runtime_settings()
    later = jwt.encode({"sub": "a1", "aud": surfaces.COMBINED_LATER_AUDIENCE,
                        "exp": security.datetime.now(security.timezone.utc) + timedelta(minutes=5)},
                       settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    on(surfaces.COMBINED)
    assert security.verify_access_token(later)["sub"] == "a1"
    assert "aud" not in _claims(security.create_access_token({"sub": "a1"}))             # what it mints: none
    for split in (surfaces.USER, surfaces.ADMIN):
        on(split)
        assert security.verify_access_token(later) is None


def test_the_caller_cannot_choose_a_tokens_audience(on):
    on(surfaces.USER)
    token = security.create_access_token({"sub": "a1", "aud": "admin"})
    assert _claims(token)["aud"] == "user"
    on(surfaces.ADMIN)
    assert security.verify_access_token(token) is None
    on(surfaces.COMBINED)
    token = security.create_access_token({"sub": "a1", "aud": "admin"})
    assert "aud" not in _claims(token)
    assert security.verify_access_token(token)["sub"] == "a1"
    on(surfaces.ADMIN)
    assert security.verify_access_token(token) is None


def test_no_token_is_minted_or_taken_on_a_surface_nobody_knows(on):
    on(surfaces.COMBINED)
    token = security.create_access_token({"sub": "a1"})
    on("somewhere")
    with pytest.raises(RuntimeError):
        security.create_access_token({"sub": "a1"})
    assert security.verify_access_token(token) is None


def test_a_sign_out_reads_a_token_from_any_surface(on):
    on(surfaces.USER)
    token = security.create_access_token({"sub": "a1", "session_token": "s"})
    on(surfaces.ADMIN)
    assert security.verify_access_token(token) is None
    assert security.verify_access_token_for_sign_out(token)["session_token"] == "s"


def test_a_renewal_mints_for_the_surface_it_is_asked_on(on):
    from app.api.api_server import _renewed_token
    on(surfaces.COMBINED)
    user = SimpleNamespace(id="a1", username="root")
    now = security.datetime.now(security.timezone.utc)
    renewed = _renewed_token(user, {"aud": "admin", "amr": ["pwd"]}, "s2", int(now.timestamp()),
                             now + timedelta(minutes=5), now)
    assert "aud" not in _claims(renewed), "the old token's audience is not carried"
    assert security.verify_access_token(renewed)["session_token"] == "s2"


class _Session:
    """A stand-in for a database session: keeps what is added, and finds ``rows`` by their model."""
    def __init__(self, rows=None):
        self.added, self.rows = [], rows or {}

    def add(self, row):
        self.added.append(row)

    def flush(self):
        pass

    def query(self, model):
        found = self.rows.get(model)
        return SimpleNamespace(filter=lambda *_a: SimpleNamespace(first=lambda: found))


@pytest.mark.parametrize("surface", SURFACES)
def test_a_session_records_the_surface_it_was_signed_in_on(on, surface):
    from app.services.auth_service import AuthService
    on(surface)
    db = _Session()
    AuthService(db)._create_session(SimpleNamespace(id="u1"), None, "127.0.0.1", commit=False)
    (row,) = db.added
    assert row.surface == surface


def test_a_credential_made_where_administrator_power_does_not_apply_passes_none_on(on):
    from app.core.models import TemporaryCredential, User
    from app.services.auth_service import AuthService
    admin = SimpleNamespace(id="a1", role=RoleEnum.ADMIN)
    person = SimpleNamespace(id="u1", role=RoleEnum.USER)
    on(surfaces.COMBINED)
    assert AuthService(_Session({User: admin}))._minted_with_admin_power("a1", None) is True
    assert AuthService(_Session({User: person}))._minted_with_admin_power("u1", None) is False
    weak_parent = SimpleNamespace(minted_with_admin_power=False)
    old_parent = SimpleNamespace(minted_with_admin_power=None)
    assert AuthService(_Session({User: admin, TemporaryCredential: weak_parent}))._minted_with_admin_power(
        "a1", "p1") is False
    assert AuthService(_Session({User: admin, TemporaryCredential: old_parent}))._minted_with_admin_power(
        "a1", "p1") is True
    on(surfaces.USER)
    assert AuthService(_Session({User: admin}))._minted_with_admin_power("a1", None) is False


@contextmanager
def _from(where):
    """A request from inside the admin access rule ("inside") or outside it ("outside", as app/core/admin_access.py
    marks one)."""
    from app.core import admin_access
    mark = admin_access._REFUSED.set(object()) if where == "outside" else None
    try:
        yield
    finally:
        if mark is not None:
            admin_access._REFUSED.reset(mark)


# Where a credential is made, and whether administrator power applies to its maker there.
WHERE = [(surfaces.COMBINED, "inside", True), (surfaces.COMBINED, "outside", False),
         (surfaces.ADMIN, "inside", True), (surfaces.ADMIN, "outside", False), (surfaces.USER, "inside", False)]


def test_every_path_that_mints_a_temporary_credential_records_whether_administrator_power_applied(on):
    """An administrator's credential, made on each surface from inside and from outside the admin access rule,
    through both writers of the table (a credential an account makes, and a device's sync credential), and a child of
    each made from inside and from outside: the row records True or False, never NULL (which a session of it would
    read as power not withheld). A child has the power only when its parent and its own making both had it."""
    import uuid
    from _kept_db import kept_database
    from app.core.models import Device, DeviceGrant, SystemSetting, TemporaryCredential, User, Vault
    from app.services.auth_service import AuthService

    with kept_database() as (factory, engine):
        with factory() as s:
            admin = User(username="root", password_hash="x", role=RoleEnum.ADMIN, is_active=True, is_locked=False)
            s.add(admin)
            s.add(SystemSetting(key="global", value={"max_temp_creds_per_user": 0}))
            s.commit()
            admin_id = admin.id
        vault_id, device_id = uuid.uuid4(), uuid.uuid4()
        with engine.begin() as c:
            c.execute(Vault.__table__.insert().values(
                id=vault_id, owner_id=admin_id, name="v", type="standard", is_active=True, size_limit=10 ** 9,
                total_size_bytes=0, file_count=0, team_key_version=1, dek_version=1))
            c.execute(Device.__table__.insert().values(id=device_id, user_id=admin_id, secret_hash="0" * 64, epoch=1,
                                                       is_active=True, suspended=False))
            c.execute(DeviceGrant.__table__.insert().values(id=uuid.uuid4(), device_id=device_id, vault_id=vault_id,
                                                            is_active=True, vault_password_fingerprint=None))

        def made(surface, where, mint):
            on(surface)
            with _from(where), factory() as s:
                return uuid.UUID(mint(AuthService(s))["id"])

        def recorded(credential_id):
            with factory() as s:
                return s.get(TemporaryCredential, credential_id).minted_with_admin_power

        for surface, where, power in WHERE:
            parent = made(surface, where, lambda svc: svc.create_temporary_credential(
                admin_id, can_create_temp_credentials=True))
            assert recorded(parent) is power, (surface, where)
            for child_where, child_power in (("inside", True), ("outside", False)):
                child = made(surfaces.COMBINED, child_where, lambda svc: svc.create_temporary_credential(
                    admin_id, created_by_temp_credential_id=parent))
                assert recorded(child) is (power and child_power), (surface, where, "a child made", child_where)
            synced = made(surface, where, lambda svc: svc.mint_device_sync_credential(SimpleNamespace(id=device_id),
                                                                                       vault_id))
            assert recorded(synced) is power, (surface, where, "a device's")


def test_the_two_writers_are_the_only_places_a_temporary_credential_is_made():
    """The test above drives every place app/ makes a row of the table: a new one fails here until it is added
    there, and none passes the column by leaving it out."""
    import ast
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    made = []

    def visit(node, where, names, path):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            where = node.name
        if isinstance(node, ast.Call):
            f = node.func
            if (isinstance(f, ast.Name) and f.id in names) or (isinstance(f, ast.Attribute)
                                                              and f.attr == "TemporaryCredential"):
                made.append((path.relative_to(root).as_posix(), where,
                             "minted_with_admin_power" in {k.arg for k in node.keywords}))
        for child in ast.iter_child_nodes(node):
            visit(child, where, names, path)

    for path in sorted((root / "app").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {"TemporaryCredential"} | {a.asname for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
                                           for a in n.names if a.name == "TemporaryCredential" and a.asname}
        visit(tree, None, names, path)
    assert sorted(made) == [("app/services/auth_service.py", "create_temporary_credential", True),
                            ("app/services/auth_service.py", "mint_device_sync_credential", True)]


@pytest.mark.parametrize("minted_with,power", [(True, True), (None, True), (False, False)])
def test_a_session_of_such_a_credential_has_no_administrator_power_on_any_surface(on, minted_with, power):
    from app.core.temp_scope import attach_scope
    session_user = SimpleNamespace(id="a1", role=RoleEnum.ADMIN)
    credential = SimpleNamespace(id="t1", temp_username="t", scope=None, vault_access_mode="all",
                                 can_create_temp_credentials=False, minted_with_admin_power=minted_with)
    attach_scope(None, session_user, credential)
    for surface in (surfaces.COMBINED, surfaces.ADMIN):
        on(surface)
        assert admin_power.acts_as_admin(session_user) is power
    on(surfaces.USER)
    assert not admin_power.acts_as_admin(session_user)
