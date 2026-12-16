"""Every route of the app is classified in app/core/surfaces.py, and a route that only an administrator, an auditor
or a holder of a management permission may use is classified as administration.

The surfaces a deployment serves (ADMIN_SURFACE) read this table: a route missing from it, or an administration route
classified as a user one, would be served where administration is not reachable. So a new route cannot ship
unclassified, and the table cannot call one of those routes anything but administration. The routes are walked from
the app itself (tests/_route_walk.py), included routers and their prefixes among them.
"""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api.api_server import app  # noqa: E402
from app.core import surfaces  # noqa: E402
from _route_walk import served_routes  # noqa: E402

pytestmark = pytest.mark.unit

# The dependencies that admit only an administrator (an interactive one), or an administrator or a live auditor.
ADMIN_ONLY_DEPENDENCIES = {"require_interactive_admin", "require_activity_viewer", "require_live_auditor_or_admin"}
# The endpoint permission groups of management: an administrator passes them, a person given the permission too.
MANAGEMENT_GROUPS = {"USER_MANAGE", "USER_VIEW", "DASHBOARD_VIEW", "AUDIT_VIEW"}


def _served():
    out = {}
    for path, route in served_routes(app.routes):
        for method in sorted(getattr(route, "methods", None) or []) or ["WS"]:
            out[f"{method} {path}"] = route
    return out


def _dependencies(dependant, names=None):
    names = set() if names is None else names
    for dependency in getattr(dependant, "dependencies", None) or []:
        names.add(getattr(getattr(dependency, "call", None), "__name__", ""))
        _dependencies(dependency, names)
    return names


def _decorator_groups(endpoint):
    """The strings the endpoint's decorators hold (require_endpoint_permission keeps its group in its closure)."""
    found, seen = set(), set()
    while endpoint is not None and id(endpoint) not in seen:
        seen.add(id(endpoint))
        for cell in getattr(endpoint, "__closure__", None) or ():
            try:
                value = cell.cell_contents
            except ValueError:
                continue
            if isinstance(value, str):
                found.add(value)
        endpoint = getattr(endpoint, "__wrapped__", None)
    return found


def test_every_route_is_classified_and_every_entry_names_a_route():
    served = _served()
    assert len(served) > 400, "the walk is not seeing the app's routes"
    assert sorted(set(served) - set(surfaces.ROUTES)) == [], "routes missing from app/core/surfaces.py"
    assert sorted(set(surfaces.ROUTES) - set(served)) == [], "entries of app/core/surfaces.py that name no route"
    assert set(surfaces.ROUTES.values()) == {surfaces.USER, surfaces.ADMIN, surfaces.BOTH, surfaces.MACHINE}


def test_a_route_only_an_administrator_an_auditor_or_a_manager_may_use_is_administration():
    gated = {}
    for key, route in _served().items():
        dependencies = _dependencies(getattr(route, "dependant", None))
        groups = _decorator_groups(getattr(route, "endpoint", None))
        if ADMIN_ONLY_DEPENDENCIES & dependencies or MANAGEMENT_GROUPS & groups:
            gated[key] = surfaces.surface_of(*key.split(" ", 1))
    assert len(gated) > 150, "the dependencies and groups are not being read"
    assert {key: cls for key, cls in gated.items() if cls != surfaces.ADMIN} == {}


@pytest.mark.parametrize("key,cls", [
    ("POST /auth/login", "both"), ("GET /users/me", "both"), ("POST /auth/finish", "both"),
    ("GET /health", "machine"),
    ("GET /vaults", "user"), ("POST /vaults", "user"), ("WS /ws/monitor", "user"), ("GET /me/compliance-access", "user"),
    ("PUT /settings", "admin"), ("GET /activity/events", "admin"), ("POST /invites", "admin"),
    ("GET /compliance/cases", "admin"),
    # A reset link's token in the body: on both surfaces, where the path's routes are the user surface's.
    ("POST /reset/check", "both"), ("POST /reset/use", "both"), ("GET /reset/{token}", "user"),
    ("POST /reset/{token}", "user"),
])
def test_the_table_reads_as_intended_for_routes_a_rule_alone_could_get_wrong(key, cls):
    assert surfaces.surface_of(*key.split(" ", 1)) == cls


def test_a_route_the_table_does_not_know_has_no_class():
    assert surfaces.surface_of("GET", "/no/such/route") is None
    assert surfaces.surface_of("get", "/vaults") == surfaces.USER
