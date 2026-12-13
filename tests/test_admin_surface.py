"""ADMIN_SURFACE: where a deployment serves the administration.

combined (the default) serves every route at the web address, as before. on_demand serves people's own work and
the sign-in there and never the administration: the web process serves the user surface, where every
administration route is not registered (404 like a path that does not exist, absent from the OpenAPI document);
the host command serves the admin surface. The setting is checked at start, and the start that sees a new way of
serving ends every session.
"""
import ast
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import APIRouter, FastAPI, WebSocket
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import surfaces  # noqa: E402
from app.core.config import RuntimeBootstrapError, Settings, _validate_runtime_settings, settings  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def mode(monkeypatch):
    """Set ADMIN_SURFACE for this test, with no surface declared by the process."""
    monkeypatch.setattr(surfaces, "_declared", None)

    def set_mode(value):
        monkeypatch.setattr(settings, "admin_surface", value)
    return set_mode


# --- the setting ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("value, taken", [("combined", "combined"), ("on_demand", "on_demand"),
                                          (" On_Demand ", "on_demand"), ("COMBINED", "combined")])
def test_the_setting_takes_the_two_ways_of_serving_in_any_case(value, taken):
    assert Settings(admin_surface=value).admin_surface == taken
    assert Settings().admin_surface == "combined"


def _refused(**values):
    """What the start says when the settings hold ``values``: RuntimeBootstrapError's message, or None."""
    try:
        _validate_runtime_settings(Settings(**values))
    except RuntimeBootstrapError as refused:
        assert refused.code == "admin-surface-invalid"
        return refused.safe_message
    return None


@pytest.mark.parametrize("value, said", [
    ("separate", "ADMIN_SURFACE=separate is not offered in this release"),
    ("", "ADMIN_SURFACE must be one of combined, on_demand (it is '')"),
    ("ondemand", "ADMIN_SURFACE must be one of combined, on_demand (it is 'ondemand')"),
    ("user", "ADMIN_SURFACE must be one of combined, on_demand (it is 'user')")])
def test_any_other_value_stops_the_start_in_words_that_name_the_line(value, said):
    """The words reach the operator: the start's own check says them (a settings error alone says only that one
    setting has an invalid value)."""
    message = _refused(admin_surface=value)
    assert message and said in message and "Fix the line in .env" in message
    assert _refused() is None and _refused(admin_surface="on_demand") is None


@pytest.mark.parametrize("value", ["", "https://admin.example.com", "http://10.0.0.5:8001", "https://a.example/admin"])
def test_the_administrations_address_is_a_full_web_address_or_nothing(value):
    assert Settings(admin_surface_url=value).admin_surface_url == value
    assert _refused(admin_surface_url=value) is None


@pytest.mark.parametrize("value", ["admin.example.com", "ftp://admin.example.com", "https://", "https://u:p@a.example",
                                   "https://a.example/?x=1", "https://a.example/#f", "https://a.example/?",
                                   "https://a.example:99999", "https://a .example", "javascript:alert(1)",
                                   "https://a.example/o'brien", 'https://a.example/"x"'])
def test_an_address_that_is_not_one_stops_the_start(value):
    assert "ADMIN_SURFACE_URL must be a full http or https address" in _refused(admin_surface_url=value)


@pytest.mark.parametrize("field, value, said", [
    ("admin_on_demand_max_minutes", 0, "ADMIN_ON_DEMAND_MAX_MINUTES must be from 1 to 120 (it is 0)"),
    ("admin_on_demand_max_minutes", 121, "ADMIN_ON_DEMAND_MAX_MINUTES must be from 1 to 120 (it is 121)"),
    ("admin_api_port", 0, "ADMIN_API_PORT must be a port from 1 to 65535 (it is 0)"),
    ("admin_api_port", 70000, "ADMIN_API_PORT must be a port from 1 to 65535 (it is 70000)")])
def test_the_ceiling_and_the_port_have_bounds(field, value, said):
    assert said in _refused(**{field: value})
    assert Settings().admin_on_demand_max_minutes == 120 and Settings().admin_api_port == 8001
    assert _refused(admin_on_demand_max_minutes=1) is None and _refused(admin_on_demand_max_minutes=120) is None


@pytest.mark.parametrize("taken, name", [("api_port", "API_PORT"), ("sftp_port", "SFTP_PORT")])
def test_on_demand_the_administration_needs_a_port_of_its_own(taken, name):
    said = _refused(admin_surface="on_demand", **{taken: 8001})
    assert f"ADMIN_API_PORT (8001) is the port of {name}" in said
    assert _refused(admin_surface="combined", **{taken: 8001}) is None       # unused there: no matter
    assert _refused(admin_surface="on_demand") is None


def test_every_problem_is_said_at_once():
    said = _refused(admin_surface="separate", admin_api_port=0, admin_on_demand_max_minutes=500,
                    admin_surface_url="nope")
    for part in ("separate is not offered", "ADMIN_API_PORT must be", "ADMIN_ON_DEMAND_MAX_MINUTES must be",
                 "ADMIN_SURFACE_URL must be"):
        assert part in said


def test_env_example_documents_every_setting_with_its_default():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "\nADMIN_SURFACE=combined\n" in text
    for line in ("# ADMIN_API_PORT=8001", "# ADMIN_ON_DEMAND_MAX_MINUTES=120", "# ADMIN_SURFACE_URL="):
        assert line in text
    fields = Settings.model_fields
    assert (fields["admin_surface"].default, fields["admin_api_port"].default,
            fields["admin_on_demand_max_minutes"].default, fields["admin_surface_url"].default) == \
        ("combined", 8001, 120, "")


# --- which surface a process serves -----------------------------------------------------------------------------

def test_a_combined_deployment_serves_every_route_in_every_process(mode):
    mode("combined")
    assert surfaces.current_surface() == surfaces.COMBINED
    surfaces.serve_as(surfaces.ADMIN)
    assert surfaces.current_surface() == surfaces.COMBINED
    surfaces.serve_as(surfaces.USER)
    assert surfaces.current_surface() == surfaces.COMBINED


def test_on_demand_a_process_serves_the_user_surface_unless_it_declared_the_admin_one(mode):
    mode("on_demand")
    assert surfaces.current_surface() == surfaces.USER            # the web server, SFTP, a script
    surfaces.serve_as(surfaces.ADMIN)
    assert surfaces.current_surface() == surfaces.ADMIN           # the host command, the administration's process
    surfaces.serve_as(surfaces.USER)
    assert surfaces.current_surface() == surfaces.USER


def test_the_surface_belongs_to_the_process_so_another_thread_sees_it(mode):
    import threading
    mode("on_demand")
    surfaces.serve_as(surfaces.ADMIN)
    seen = []
    worker = threading.Thread(target=lambda: seen.append(surfaces.current_surface()))
    worker.start()
    worker.join()
    assert seen == [surfaces.ADMIN]


@pytest.mark.parametrize("value", ["combined", "both", "machine", "", None, "ADMIN"])
def test_only_the_two_split_surfaces_can_be_declared(value):
    with pytest.raises(ValueError):
        surfaces.serve_as(value)


def test_the_user_surface_serves_every_class_but_the_administration_and_no_unknown_route():
    assert [surfaces.serves(surfaces.USER, c) for c in (surfaces.USER, surfaces.BOTH, surfaces.MACHINE)] == [True] * 3
    assert not surfaces.serves(surfaces.USER, surfaces.ADMIN) and not surfaces.serves(surfaces.USER, None)
    for whole in (surfaces.ADMIN, surfaces.COMBINED):
        assert all(surfaces.serves(whole, c) for c in (surfaces.USER, surfaces.BOTH, surfaces.MACHINE, surfaces.ADMIN))
    assert not surfaces.serves("elsewhere", surfaces.USER)


def _declared_admin_in(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == "serve_as":
            arg = node.args[0] if node.args else None
            if not (isinstance(arg, ast.Attribute) and arg.attr == "USER"):
                yield node


def test_only_the_host_command_and_the_administrations_own_process_declare_the_admin_surface():
    """The SFTP server and every other process serve the user surface where the deployment splits them: nothing
    but the host command and the administration's own process on demand declares the admin surface."""
    found = {}
    for path in (ROOT / "app").rglob("*.py"):
        if path.name == "surfaces.py":
            continue
        calls = list(_declared_admin_in(ast.parse(path.read_text(encoding="utf-8"))))
        if calls:
            found[path.relative_to(ROOT).as_posix()] = len(calls)
    assert found == {"app/core/host_operator.py": 1, "app/api/admin_server.py": 1}


def test_the_administrations_own_process_declares_it_before_it_loads_the_web_app():
    """The web app takes off, as it is imported, every route its process's surface does not serve: declared after,
    the administration's own process would serve the user surface's routes alone."""
    tree = ast.parse((ROOT / "app" / "api" / "admin_server.py").read_text(encoding="utf-8"))
    (main,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]
    lines = {"declared": [], "app": []}
    for node in ast.walk(main):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "serve_as":
            lines["declared"].append(node.lineno)
        if isinstance(node, ast.Import) and any(a.name.startswith("app.api.api_server") for a in node.names):
            lines["app"].append(node.lineno)
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("app.api"):
            lines["app"].append(node.lineno)
    assert lines["declared"] and lines["app"] and max(lines["declared"]) < min(lines["app"]), lines
    # Nothing at the module's top level imports anything of the app before main runs.
    top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert not [n for n in top if (getattr(n, "module", None) or "").startswith("app")
                or any(a.name.startswith("app") for a in n.names)]


def test_the_host_command_declares_it_before_it_loads_the_web_app():
    source = (ROOT / "app" / "core" / "host_operator.py").read_text(encoding="utf-8")
    run = source[source.index("def run(argv=None)"):]
    assert run.index("surfaces.serve_as(surfaces.ADMIN)") < run.index("import app.api.api_server as api")


# --- the routes a surface does not serve are not registered ----------------------------------------------------

def _call(app, method, path, body=b"{}"):
    """One request to ``app`` in raw ASGI (the suite has no HTTP test client): (status, body as text)."""
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path,
                 "raw_path": path.encode(), "query_string": b"", "root_path": "",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json")],
                 "client": ("127.0.0.1", 1234), "server": ("testserver", 80), "scheme": "http"}
        answered = asyncio.Event()
        handed = False

        async def receive():
            # The body once, then nothing until the client leaves, as a server does: a file response
            # waits on receive() for that disconnect while it streams, so a receive() that answered at
            # once every time would keep the file from ever being sent.
            nonlocal handed
            if not handed:
                handed = True
                return {"type": "http.request", "body": body, "more_body": False}
            await answered.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                answered.set()

        await app(scope, receive, send)

    run_coroutine(drive(), timeout=30)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    return status, b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body").decode()


def _websocket(app, path):
    """Open a WebSocket to ``path`` on ``app`` in raw ASGI: the types of what the app sent."""
    sent, incoming = [], [{"type": "websocket.connect"}]

    async def drive():
        scope = {"type": "websocket", "path": path, "raw_path": path.encode(), "query_string": b"",
                 "root_path": "", "headers": [(b"host", b"testserver")], "client": ("127.0.0.1", 1234),
                 "server": ("testserver", 80), "scheme": "ws", "subprotocols": []}

        async def receive():
            return incoming.pop(0) if incoming else {"type": "websocket.disconnect", "code": 1000}

        async def send(message):
            sent.append(message)

        await app(scope, receive, send)

    run_coroutine(drive(), timeout=30)
    return [m.get("text") or m["type"] for m in sent]


def _small_app():
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)     # as the app outside development

    @app.get("/users/me")
    def me():
        return {"route": "me"}

    @app.get("/users")
    def everyone():
        return {"route": "users"}

    @app.get("/not-in-the-table")
    def unknown():
        return {"route": "unknown"}

    # One route for two methods of two classes (the table has the user's GET and the administration's POST).
    @app.api_route("/api/user-management/users/{user_id}/temp-credentials", methods=["GET", "POST"])
    def credentials(user_id: str):
        return {"route": "credentials"}

    keys = APIRouter()

    @keys.get("/keys/public")
    def public_key():
        return {"route": "key"}

    zk = APIRouter()

    @zk.get("/unsealed")
    def unsealed():
        return {"route": "unsealed"}

    @app.websocket("/ws/monitor")
    async def monitor(ws: WebSocket):
        await ws.accept()
        await ws.send_text("hello")
        await ws.close()

    app.include_router(keys, prefix="/ecc")
    app.include_router(zk, prefix="/zk")
    return app


def test_on_the_user_surface_the_administration_is_taken_off_even_after_requests_were_served(mode):
    app = _small_app()
    mixed = "/api/user-management/users/u1/temp-credentials"
    for path in ("/users", "/zk/unsealed", "/users/me", "/ecc/keys/public", "/not-in-the-table", mixed):
        assert _call(app, "GET", path)[0] == 200                  # served, and the router's lookups are built
    assert app.openapi()["paths"]                                 # and its document
    mode("on_demand")
    assert surfaces.drop_unserved_routes(app) == 4
    assert app.openapi_schema is None                             # a FastAPI that keeps it would serve it stale
    nothing = _call(app, "GET", "/no-such-path")
    assert nothing == (404, '{"detail":"Not Found"}')
    for path in ("/users", "/zk/unsealed", "/not-in-the-table", mixed):   # the mixed route goes whole
        assert _call(app, "GET", path) == nothing, path
    assert _call(app, "GET", "/users/me") == (200, '{"route":"me"}')
    assert _call(app, "GET", "/ecc/keys/public") == (200, '{"route":"key"}')
    assert "hello" in _websocket(app, "/ws/monitor")
    paths = app.openapi()["paths"]
    assert set(paths) == {"/users/me", "/ecc/keys/public"}


def _shared_paths_app():
    """The two shapes of the table where an administration route and a user route take one path by two methods: the
    invitation (GET for the user, DELETE for the administration, named differently), at the top; the temporary
    credentials (GET and POST), through a router included with a prefix."""
    from fastapi import APIRouter
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)     # as the app outside development

    @app.get("/invites/{token}")
    def invitation(token: str):
        return {"route": "invitation"}

    @app.delete("/invites/{invite_id}")
    def revoke(invite_id: str):
        return {"route": "revoked"}

    users = APIRouter()

    @users.get("/users/{user_id}/temp-credentials")
    def credentials(user_id: str):
        return {"route": "credentials"}

    @users.post("/users/{user_id}/temp-credentials")
    def mint(user_id: str):
        return {"route": "minted"}

    app.include_router(users, prefix="/api/user-management")
    return app


def test_an_administration_route_that_shares_a_path_with_a_user_route_answers_404_not_405(mode):
    """On the user surface the administration's method on a path the user surface serves by another answers what a
    path that does not exist answers, not 405 with the methods the path takes. The user's method still answers, and
    a method neither takes still answers 405 (it names no administration route)."""
    app = _shared_paths_app()
    credentials = "/api/user-management/users/u1/temp-credentials"
    mode("on_demand")
    assert surfaces.drop_unserved_routes(app) == 2
    nothing = _call(app, "GET", "/no-such-path")
    assert _call(app, "DELETE", "/invites/abc") == nothing
    assert _call(app, "POST", credentials) == nothing
    assert _call(app, "GET", "/invites/abc") == (200, '{"route":"invitation"}')
    assert _call(app, "GET", credentials) == (200, '{"route":"credentials"}')
    assert _call(app, "PUT", "/invites/abc")[0] == 405
    assert _call(app, "PATCH", credentials)[0] == 405
    assert _call(app, "DELETE", credentials)[0] == 405     # a method that went, but on another path
    # Dropped again (a second call): still 404, and the user's method still served.
    surfaces.drop_unserved_routes(app)
    assert _call(app, "DELETE", "/invites/abc") == nothing
    assert _call(app, "GET", "/invites/abc")[0] == 200


def test_on_a_combined_surface_both_methods_are_served(mode):
    app = _shared_paths_app()
    mode("combined")
    assert surfaces.drop_unserved_routes(app) == 0
    assert _call(app, "DELETE", "/invites/abc") == (200, '{"route":"revoked"}')
    assert _call(app, "POST", "/api/user-management/users/u1/temp-credentials") == (200, '{"route":"minted"}')


@pytest.mark.parametrize("declared", [None, surfaces.ADMIN])
def test_a_surface_that_serves_every_route_takes_none_off(mode, declared):
    for value in ("combined", "on_demand"):
        if value == "on_demand" and declared is None:
            continue
        mode(value)
        if declared:
            surfaces.serve_as(declared)
        app = _small_app()
        assert surfaces.drop_unserved_routes(app) == 0
        assert _call(app, "GET", "/zk/unsealed")[0] == 200


def _sub_application_with_an_included_router():
    sub = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    inner = APIRouter()

    @inner.get("/users")
    def everyone():
        return {"route": "users"}

    sub.include_router(inner)
    return sub


def _mount_starlette(app):
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    app.mount("/sub", Starlette(routes=[Route("/users", lambda request: PlainTextResponse("x"))]))


def _mount_fastapi(app):
    app.mount("/sub", _sub_application_with_an_included_router())     # its routes sit in an included router


def _host_route(app):
    from starlette.routing import Host
    app.router.routes.append(Host("admin.example.com", _sub_application_with_an_included_router()))


def _low_priority_route(app):
    from fastapi.routing import APIRoute
    app.router._low_priority_routes.append(APIRoute("/users/{user_id}", lambda user_id: {}, methods=["GET"]))


@pytest.mark.parametrize("add, said", [(_mount_starlette, "the mount at /sub"), (_mount_fastapi, "the mount at /sub"),
                                       (_host_route, "a Host under / has no path"),
                                       (_low_priority_route, "low-priority routes")])
def test_what_the_walk_cannot_look_inside_stops_the_user_surface_from_starting(mode, add, said):
    """Served whole, a mounted application, a host route or a router's low-priority routes could serve the
    administration at the web address: the start stops instead."""
    app = _small_app()
    add(app)
    mode("on_demand")
    with pytest.raises(RuntimeError, match=said):
        surfaces.drop_unserved_routes(app)


def test_a_static_directory_is_served_on_every_surface(mode, tmp_path):
    from starlette.staticfiles import StaticFiles
    (tmp_path / "app.js").write_text("ok", encoding="utf-8")
    app = _small_app()
    app.mount("/static", StaticFiles(directory=str(tmp_path)), name="static")
    mode("on_demand")
    assert surfaces.drop_unserved_routes(app) == 4
    assert _call(app, "GET", "/static/app.js") == (200, "ok")


def test_the_paths_registered_stay_readable_after_some_were_taken_off(mode):
    """What an erased audit row may keep (app/core/audit_chain_erase.py) does not depend on the surface."""
    app = _small_app()
    before = surfaces.registered_templates(app)
    assert {"/users", "/users/me", "/not-in-the-table"} <= before
    mode("on_demand")
    surfaces.drop_unserved_routes(app)
    assert "/users" not in {getattr(r, "path", None) for r in app.routes}
    assert surfaces.registered_templates(app) == before
    surfaces.drop_unserved_routes(app)                                 # again: the first record stands
    assert surfaces.registered_templates(app) == before


_ON_THE_USER_SURFACE = r'''
import json, os, sys, uuid
sys.path[:0] = [sys.argv[1], os.path.join(sys.argv[1], "tests")]
from _bare_api_env import set_bare_api_env
set_bare_api_env()
os.environ["ADMIN_SURFACE"] = "on_demand"
from app.api.api_server import app
from app.core import surfaces
from _route_walk import served_routes
from test_admin_surface import _call

from starlette.routing import compile_path
walked = list(served_routes(app.routes))
served = sorted({key for path, route in walked for key in surfaces.route_keys(route, path)})
patterns = [compile_path(path)[0] for path, _route in walked]
nothing = _call(app, "GET", "/no-such-path-" + uuid.uuid4().hex)
answers, shared = {}, []
for key, cls in surfaces.ROUTES.items():
    if cls != surfaces.ADMIN:
        continue
    method, path = key.split(" ", 1)
    sample = path
    while "{" in sample:
        start = sample.index("{"); end = sample.index("}", start)
        name = sample[start + 1:end].split(":")[0]
        value = str(uuid.uuid4()) if name.endswith("id") else "sample"
        sample = sample[:start] + value + sample[end + 1:]
    answers[key] = list(_call(app, method, sample))
    if any(pattern.match(sample) for pattern in patterns):
        shared.append(key)          # a path the user surface serves, by another method
schema = app.openapi()
documented = sorted(f"{m.upper()} {p}" for p, ops in schema["paths"].items() for m in ops)
from app.core import audit_chain_erase
# A path that does not exist must answer 404 here: anything else (a host check that read a stray .env, say) would
# make every comparison below say nothing.
assert nothing[0] == 404, nothing
kept = {}
for key in ("GET /invites/{token}", "GET /api/user-management/users/{user_id}/temp-credentials"):
    method, path = key.split(" ", 1)
    kept[key] = list(_call(app, method, path.replace("{token}", "sample").replace("{user_id}", str(uuid.uuid4()))))
print(json.dumps({"surface": surfaces.current_surface(), "served": served, "answers": answers, "kept": kept,
                  "nothing": list(nothing), "documented": documented, "shared": sorted(shared),
                  "templates": sorted(audit_chain_erase.route_templates())}))
'''


@pytest.fixture(scope="module")
def user_surface():
    """The real app imported in a process of its own on an on_demand deployment's web address. It runs in an empty
    directory, so no deployment's .env reaches it (the start reads the one in its working directory), with no input,
    and stops well inside the suite's own deadline."""
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "on_the_user_surface.py"
        script.write_text(_ON_THE_USER_SURFACE, encoding="utf-8")
        env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
        env.pop("ADMIN_SURFACE", None)
        proc = subprocess.run([sys.executable, str(script), str(ROOT)], cwd=tmp, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
                              check=False)
    assert proc.returncode == 0, proc.stderr[-4000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_the_web_address_of_an_on_demand_deployment_serves_the_user_surface(user_surface):
    assert user_surface["surface"] == surfaces.USER


def test_it_serves_every_route_of_the_table_but_the_administrations(user_surface):
    kept = sorted(key for key, cls in surfaces.ROUTES.items() if cls != surfaces.ADMIN)
    assert user_surface["served"] == kept


def test_every_administration_route_answers_as_a_path_that_does_not_exist(user_surface):
    """Generated from the table: each administration route, by its method, answers what a path that does not exist
    answers, also where the user surface serves the same path by another method (not 405 with the methods it takes):
    every administration route answers 404, with no exception for the operator to list."""
    admin = [key for key, cls in surfaces.ROUTES.items() if cls == surfaces.ADMIN]
    assert len(admin) > 150 and set(user_surface["answers"]) == set(admin)
    for key, (status, body) in user_surface["answers"].items():
        assert [status, body] == user_surface["nothing"], key
    # The paths both an administration route and a served route take (a new one shows here, to be looked at); the
    # served route of each still answers, by its own method.
    assert sorted(user_surface["shared"]) == ["DELETE /invites/{invite_id}",
                                              "POST /api/user-management/users/{user_id}/temp-credentials"]
    for key, (status, body) in user_surface["kept"].items():
        assert [status, body] != user_surface["nothing"], key
    assert sorted(user_surface["kept"]) == ["GET /api/user-management/users/{user_id}/temp-credentials",
                                            "GET /invites/{token}"]
    assert user_surface["nothing"][0] == 404


def test_the_openapi_document_names_no_administration_route(user_surface):
    admin = {key for key, cls in surfaces.ROUTES.items() if cls == surfaces.ADMIN}
    documented = set(user_surface["documented"])
    assert documented and not (documented & admin)


def test_a_combined_deployment_serves_the_administration_as_before():
    from app.api.api_server import app
    from _route_walk import served_routes
    served = {key for path, route in served_routes(app.routes) for key in surfaces.route_keys(route, path)}
    assert {key for key, cls in surfaces.ROUTES.items() if cls == surfaces.ADMIN} <= served


def test_an_erase_keeps_the_same_route_templates_on_the_user_surface(user_surface):
    from app.core import audit_chain_erase
    from app.api import api_server  # noqa: F401 -- the running web app the templates are read from
    combined = sorted(audit_chain_erase.route_templates())
    assert "/users/{user_id}" in combined
    assert user_surface["templates"] == combined


# --- the start that sees a new way of serving ends every session ------------------------------------------------

@pytest.fixture
def db(monkeypatch):
    from app.core.models import ActiveSession, AuditLog, ChunkedUploadSession, SystemSetting
    import app.api.api_server as api
    monkeypatch.setattr(api, "_guarded_publish_force", lambda channel, message: True)
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'surface.db'}")
        for model in (ActiveSession, AuditLog, ChunkedUploadSession, SystemSetting):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def _recorded(db):
    """The Activity rows written, as (action, details, account id, name)."""
    from app.core.models import AuditLog
    rows = []
    for row in db.query(AuditLog).order_by(AuditLog.timestamp).all():
        details = row.details if isinstance(row.details, dict) else json.loads(row.details or "{}")
        rows.append((row.action, details, row.user_id, row.username))
    return rows


def _sessions(db, *, active=2, revoked=1, inactive=1):
    from app.core.models import ActiveSession
    from app.core.session_hash_utils import hash_session_token
    for is_active, is_revoked, count in ((True, False, active), (True, True, revoked), (False, False, inactive)):
        for _ in range(count):
            db.add(ActiveSession(session_token=hash_session_token(uuid.uuid4().hex), user_id=uuid.uuid4(),
                                 ip_address="198.51.100.7", is_active=is_active, revoked=is_revoked))
    db.commit()


def _still_taken(db):
    from app.core.models import ActiveSession
    return db.query(ActiveSession).filter(ActiveSession.revoked.is_(False)).count()


def test_the_first_start_that_serves_another_way_ends_every_session_and_says_so(db):
    from app.core import surface_mode
    _sessions(db)
    assert surface_mode.end_sessions_on_a_new_mode(db, "on_demand") == 3        # the two active, the idle one
    assert _still_taken(db) == 0
    assert surface_mode.recorded_mode(db) == "on_demand"
    assert _recorded(db) == [("sessions_ended_for_surface_change",
                              {"old": "combined", "new": "on_demand", "terminated_count": 3}, None, None)]
    _sessions(db, revoked=0, inactive=0)
    assert surface_mode.end_sessions_on_a_new_mode(db, "on_demand") is None     # the next start: the same way
    assert _still_taken(db) == 2 and len(_recorded(db)) == 1
    assert surface_mode.end_sessions_on_a_new_mode(db, "combined") == 2          # and back
    assert _recorded(db)[-1][1] == {"old": "on_demand", "new": "combined", "terminated_count": 2}


def test_the_end_and_its_activity_row_are_written_together_or_not_at_all(db, monkeypatch):
    """One transaction: a row that cannot be written leaves every session as it was and the way unrecorded, so the
    next start does it all again."""
    from app.core import surface_mode
    from app.services.audit_logger import AuditLogger
    _sessions(db)

    def broken(self, **kw):
        raise RuntimeError("the row cannot be built")
    monkeypatch.setattr(AuditLogger, "build_row", broken)
    with pytest.raises(RuntimeError):
        surface_mode.end_sessions_on_a_new_mode(db, "on_demand")
    db.rollback()
    assert _still_taken(db) == 3 and surface_mode.recorded_mode(db) is None and _recorded(db) == []
    monkeypatch.undo()
    assert surface_mode.end_sessions_on_a_new_mode(db, "on_demand") == 3


def test_an_upgrade_that_keeps_serving_every_route_ends_nothing(db):
    from app.core import surface_mode
    _sessions(db)
    assert surface_mode.end_sessions_on_a_new_mode(db, "combined") is None
    assert _still_taken(db) == 3 and _recorded(db) == []
    assert surface_mode.recorded_mode(db) == "combined"


def test_a_new_databases_first_start_on_demand_ends_nothing_and_writes_no_activity(db):
    from app.core import surface_mode
    assert surface_mode.end_sessions_on_a_new_mode(db, "on_demand") == 0
    assert _recorded(db) == [] and surface_mode.recorded_mode(db) == "on_demand"


def test_the_way_of_serving_is_read_from_the_setting(db, mode):
    from app.core import surface_mode
    mode("on_demand")
    _sessions(db)
    assert surface_mode.end_sessions_on_a_new_mode(db) == 3
    assert surface_mode.recorded_mode(db) == "on_demand"
    mode("combined")
    _sessions(db, revoked=0, inactive=0)
    assert surface_mode.end_sessions_on_a_new_mode(db) == 2
    assert surface_mode.recorded_mode(db) == "combined"


@pytest.fixture
def the_start_uses(db, monkeypatch):
    """The start's step reads this test's database."""
    import contextlib
    from app.core import database

    @contextlib.contextmanager
    def this_database():
        yield db
    monkeypatch.setattr(database, "get_db_context", this_database)
    return db


def test_the_starts_step_ends_the_sessions_of_the_earlier_way(the_start_uses, mode, capsys):
    import app.api.api_server as api
    from app.core import surface_mode
    mode("on_demand")
    _sessions(the_start_uses)
    assert api._end_sessions_on_a_new_surface_mode() is None
    assert _still_taken(the_start_uses) == 0 and surface_mode.recorded_mode(the_start_uses) == "on_demand"
    assert [row[0] for row in _recorded(the_start_uses)] == ["sessions_ended_for_surface_change"]
    assert "3 session(s) ended" in capsys.readouterr().out


def test_the_starts_step_never_stops_the_start(monkeypatch, capsys):
    import contextlib
    import app.api.api_server as api
    from app.core import database

    @contextlib.contextmanager
    def unreachable():
        raise ConnectionError("no database")
        yield  # pragma: no cover
    monkeypatch.setattr(database, "get_db_context", unreachable)
    assert api._end_sessions_on_a_new_surface_mode() is None
    assert "not ended (ConnectionError)" in capsys.readouterr().out


# --- the live Activity signal ------------------------------------------------------------------------------------

class _Account:
    def __init__(self, role):
        from app.core.models import RoleEnum
        self.id, self.role = uuid.uuid4(), getattr(RoleEnum, role)


@pytest.fixture
def socket_reader(monkeypatch):
    """_ws_sees_activity over a stand-in database holding the account; an auditor's right is in force when the
    call says so."""
    import app.api.api_server as api
    from app.core import auditor_rights, database
    state = {}

    class Query:
        def filter(self, *_a):
            return self

        def first(self):
            return state["account"]

    class Db:
        def query(self, *_a):
            return Query()

        def close(self):
            pass

    monkeypatch.setattr(database, "SessionLocal", Db)
    monkeypatch.setattr(auditor_rights, "auditor_live",
                        lambda db, user, now=None: type("Standing", (), {"live": state["auditor"]})())

    def sees(account, *, auditor=False, temporary=False):
        state["account"], state["auditor"] = account, auditor
        return api._ws_sees_activity(str(account.id), temporary)
    return sees


def test_the_live_activity_signal_reaches_an_auditor_only_where_the_administration_is_served(socket_reader, mode):
    user, admin = _Account("USER"), _Account("ADMIN")
    mode("combined")
    assert socket_reader(user, auditor=True) and socket_reader(admin)
    assert not socket_reader(user) and not socket_reader(admin, temporary=True)
    mode("on_demand")
    assert not socket_reader(user, auditor=True) and not socket_reader(admin)      # the web address: no signal
    surfaces.serve_as(surfaces.ADMIN)
    assert socket_reader(user, auditor=True) and socket_reader(admin)


def test_the_audit_catalogue_labels_the_row():
    from app.core.audit_catalog import lookup
    entry = lookup("sessions_ended_for_surface_change")
    assert entry is not None and entry.category == "sign_in" and entry.automatic


_MINT_BEFORE_THE_START = r'''
import json, os, sys
from datetime import timedelta
sys.path[:0] = [sys.argv[1], os.path.join(sys.argv[1], "tests")]
from _bare_api_env import set_bare_api_env
set_bare_api_env()
os.environ["ADMIN_SURFACE"] = "on_demand"
import jwt
from app.core import config, security, surfaces
if sys.argv[2] == "admin":
    surfaces.serve_as(surfaces.ADMIN)          # as the host command declares, before anything started its runtime
started = config.runtime_is_initialized()
# The token with its own lifetime first: the one without reads the lifetime from the settings, which starts the runtime.
with_lifetime = security.create_access_token({"sub": "x"}, expires_delta=timedelta(minutes=5))
plain = security.create_access_token({"sub": "x"})
claims = lambda token: jwt.decode(token, options={"verify_signature": False})
print(json.dumps({"started_before": started, "with_lifetime": claims(with_lifetime), "plain": claims(plain)}))
'''


@pytest.mark.parametrize("declared", ["user", "admin"])
def test_a_token_minted_before_the_runtime_started_is_for_the_surface_the_deployment_says(tmp_path, declared):
    """A process that mints a token before anything started its runtime (a script, a one-off command, one that
    declared the admin surface as the host command does) mints it for the surface its deployment serves: its settings
    are read first, never the defaults they hold until the start (a combined deployment, whose tokens carry no
    audience, and which neither surface of an on_demand one takes). With no run of the administration on demand in
    this process, no run is bound into the token. In a process of its own, in an empty directory, so no deployment's
    .env reaches it."""
    script = tmp_path / "mint_before_the_start.py"
    script.write_text(_MINT_BEFORE_THE_START, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    env.pop("ADMIN_SURFACE", None)
    proc = subprocess.run([sys.executable, str(script), str(ROOT), declared], cwd=tmp_path, env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=300, check=False)
    assert proc.returncode == 0, proc.stderr[-4000:]
    answer = json.loads(proc.stdout.strip().splitlines()[-1])
    audience = surfaces.token_audience(surfaces.ADMIN if declared == "admin" else surfaces.USER)
    assert audience is not None and answer["started_before"] is False, answer
    for kind in ("with_lifetime", "plain"):
        assert answer[kind].get("aud") == audience, (kind, answer)
        assert set(answer[kind]) == {"sub", "exp", "iat", "aud"}, (kind, answer)      # no run bound
