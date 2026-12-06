"""A route under a step-up decorator declares what the decorator reads, or the import stops; and what an
account may do, and which groups it is in, change under the step-up that editing the account asks for.

The decorator takes the signed-in account, the database session and the HTTP request from the arguments
the route is called with. A route that declared no request ran with no step-up and nothing said so, and a
route whose ``request`` is its body handed the decorator the body. app/core/step_up_route.py is asked once,
as the route's module is imported. Offline.
"""
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import user_management_api as users_api  # noqa: E402
from app.core.step_up_route import request_parameter  # noqa: E402

pytestmark = pytest.mark.unit


async def _by_its_usual_name(request: Request, current_user=None, db=None):
    return None


async def _body_named_request(request: dict, current_user=None, db=None, http_request: Request = None):
    return None


async def _no_request(current_user=None, db=None):
    return None


async def _only_a_body(request: dict, current_user=None, db=None):
    return None


async def _no_account(request: Request, db=None):
    return None


async def _no_database(request: Request, current_user=None):
    return None


def _not_a_coroutine(request: Request, current_user=None, db=None):
    return None


def test_the_request_is_found_by_what_it_is_not_by_its_name():
    assert request_parameter(_by_its_usual_name, "some.action") == "request"
    assert request_parameter(_body_named_request, "some.action") == "http_request"


@pytest.mark.parametrize("route, missing", [
    (_no_request, "Request"), (_only_a_body, "Request"), (_no_account, "current_user"), (_no_database, "'db'"),
    (_not_a_coroutine, "async def"),
])
def test_a_route_the_step_up_could_not_be_asked_on_is_refused(route, missing):
    with pytest.raises(TypeError) as refused:
        request_parameter(route, "some.action")
    assert missing in str(refused.value) and "some.action" in str(refused.value)


@pytest.mark.parametrize("decorator", [api.require_step_up, users_api.require_step_up])
def test_both_decorators_refuse_such_a_route_as_it_is_defined(decorator):
    with pytest.raises(TypeError):
        decorator("admin.user.manage")(_no_request)
    with pytest.raises(TypeError):
        decorator("admin.user.manage")(_only_a_body)


def test_the_decorator_hands_the_step_up_the_request_under_whatever_name(monkeypatch):
    seen = []
    monkeypatch.setattr(api, "_enforce_step_up", lambda db, user, request, action: seen.append((request, action)))
    guarded = api.require_step_up("admin.user.manage")(_body_named_request)
    the_request, the_body = SimpleNamespace(headers={}), {"endpoint_group": "X"}
    run_coroutine(guarded(request=the_body, current_user=object(), db=object(), http_request=the_request))
    assert seen == [(the_request, "admin.user.manage")]


# --------------------------------------------------------------------------- the four routes

@pytest.fixture
def step_up(monkeypatch):
    """The step-up, refusing: a route that asks for it stops there, before it reads anything."""
    asked = []

    def refuse(db, user, request, action):
        asked.append((action, request))
        raise HTTPException(status_code=403, detail={"second_factor_required": True, "action": action})

    monkeypatch.setattr(api, "_enforce_step_up", refuse)
    return asked


def _admin():
    return SimpleNamespace(id=uuid.uuid4(), username="alice", role=api.RoleEnum.ADMIN)


def test_granting_a_permission_asks_for_the_step_up(step_up):
    http = SimpleNamespace(headers={})
    with pytest.raises(HTTPException) as refused:
        run_coroutine(api.grant_user_permission(
            user_id=uuid.uuid4(), request=api.GrantPermissionRequest(endpoint_group="USER_MANAGE"),
            current_user=_admin(), db=object(), http_request=http))
    assert refused.value.status_code == 403
    assert step_up == [("admin.user.manage", http)]        # the HTTP request, not the body named `request`


def test_revoking_a_permission_asks_for_the_step_up(step_up):
    http = SimpleNamespace(headers={})
    with pytest.raises(HTTPException):
        run_coroutine(api.revoke_user_permission(user_id=uuid.uuid4(), group_name="USER_MANAGE",
                                                 current_user=_admin(), db=object(), request=http))
    assert step_up == [("admin.user.manage", http)]


def test_adding_and_removing_a_group_member_ask_for_the_step_up(step_up):
    http = SimpleNamespace(headers={})
    with pytest.raises(HTTPException):
        run_coroutine(api.add_group_members(group_id=uuid.uuid4(),
                                            payload=api.GroupMembersAdd(user_ids=[uuid.uuid4()]),
                                            current_user=_admin(), db=object(), request=http))
    with pytest.raises(HTTPException):
        run_coroutine(api.remove_group_member(group_id=uuid.uuid4(), user_id=uuid.uuid4(),
                                              current_user=_admin(), db=object(), request=http))
    assert step_up == [("admin.user.manage", http), ("admin.user.manage", http)]
