"""A sign-in token carries the surface it was minted on (its audience), and each surface takes only its own.

A token from the user surface is refused on the admin surface and the other way round, so a session signed in where
administration is not served cannot be carried to where it is; and changing which surfaces a deployment serves ends
every session, since no token minted before matches. A combined surface (every process today) mints "all" and also
takes a token with no audience, as every earlier release minted, so an upgrade signs nobody out. Each surface is set
here by hand.
"""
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
    assert _claims(token)["aud"] == {surfaces.COMBINED: "all", surfaces.USER: "user", surfaces.ADMIN: "admin"}[minted]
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


def test_the_caller_cannot_choose_a_tokens_audience(on):
    on(surfaces.USER)
    token = security.create_access_token({"sub": "a1", "aud": "admin"})
    assert _claims(token)["aud"] == "user"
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
    assert _claims(renewed)["aud"] == "all"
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
