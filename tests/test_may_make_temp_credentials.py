"""GET /auth/session says whether this session may make a temporary credential (may_make_temp_credentials), and says
what POST /auth/temp-credentials does: the same refusals, asked in the same function, and the same right.

The page offers Generate by it (static/js/app.js tempCredRights; tests/test_temp_credentials_offered_page.py, and in a
browser tests/test_ui_temp_creds_rights.py)."""
import ast
import inspect
import tempfile
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as api  # noqa: E402
from app.core import deployment_profile, rooms, run_admins  # noqa: E402
from app.core.models import RoleEnum, User, UserEndpointPermission  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def db():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'session.db'}")
        for model in (User, UserEndpointPermission):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


@pytest.fixture
def ada(db, monkeypatch):
    monkeypatch.setattr(api, "_temp_session_end", lambda db, user: None)
    user = User(id=uuid.uuid4(), username="ada", email="ada@example.com", password_hash="x", role=RoleEnum.ADMIN,
                is_active=True)
    db.add(user)
    db.commit()
    return user


def _told(db, user):
    """The session's answer; and the refusal itself agrees with it."""
    told = run_coroutine(api.get_session_access(current_user=user, db=db))["may_make_temp_credentials"]
    if told:
        api._refuse_temp_credentials_from(user)
    return told


def _temporary(user, *, can_create=False, scope=None):
    user._is_temp_session, user._temp_can_create, user._temp_scope = True, can_create, scope
    return user


def test_an_accounts_own_session_may_with_the_right_to_manage_them(db, ada):
    assert _told(db, ada) is True
    ada.role = RoleEnum.USER
    db.commit()
    assert _told(db, ada) is False, "no right to manage them"


def test_a_temporary_session_without_a_scope_may_only_when_it_was_allowed_to(db, ada):
    assert _told(db, _temporary(ada)) is False
    with pytest.raises(HTTPException) as refused:
        api._refuse_temp_credentials_from(ada)
    assert refused.value.status_code == 403
    assert _told(db, _temporary(ada, can_create=True)) is True


@pytest.mark.parametrize("pages, create, may", [
    (["temp_creds"], True, True), (["temp_creds"], False, False), ([], True, False)])
def test_a_scoped_one_goes_by_its_own_rights(db, ada, pages, create, may):
    scope = {"v": 1, "pages": pages, "caps": [], "vault_caps_default": [], "temp": {"view": True, "create": create}}
    assert _told(db, _temporary(ada, can_create=True, scope=scope)) is may


def test_the_other_refusals_are_told_too(db, ada, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(deployment_profile, "temporary_credentials_offered", lambda settings=None: False)
        assert _told(db, ada) is False
    with monkeypatch.context() as m:
        m.setattr(run_admins, "is_one", lambda user: True)
        assert _told(db, ada) is False
    with monkeypatch.context() as m:
        m.setattr(rooms, "temp_credentials_refusal", lambda user: "Not for accounts from outside.")
        assert _told(db, ada) is False
    assert _told(db, ada) is True


def test_the_route_asks_the_same_function_before_anything_else():
    route = ast.parse(inspect.getsource(inspect.unwrap(api.create_temp_credentials))).body[0]
    first = next(s for s in route.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)))
    assert ast.unparse(first) == "_refuse_temp_credentials_from(current_user)"
