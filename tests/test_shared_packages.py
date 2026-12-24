"""The npm packages the vault publishes for apps, @dockvault/crypto and @dockvault/api
(docs/design/shared-packages.md).

Both are built here from the sources as they stand. The crypto package holds the served scripts word for word and passes
the tests the scripts are held to; the API package names every route of the app and sends what its types say; neither
can be published from its source folder, and neither enters the image."""
import ast
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from types import SimpleNamespace

import pytest

from _shared_packages import ROOT, build, package

pytestmark = pytest.mark.unit

PACKAGES = ROOT / "packages"
SCRIPTS = ("crypto_suites.js", "crypto_providers.js", "ecc_crypto.js", "zk_key_checks.js", "zk_passphrase.js")
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


@pytest.fixture(scope="module")
def node():
    found = shutil.which("node")
    if not found:
        pytest.skip("Node is not installed")
    return found


@pytest.fixture(scope="module")
def crypto(node, tmp_path_factory):
    return package(node, "crypto", tmp_path_factory.mktemp("crypto"))


@pytest.fixture(scope="module")
def api(node, tmp_path_factory):
    return package(node, "api", tmp_path_factory.mktemp("api"))


def _ask(node, mode, built):
    done = subprocess.run([node, str(ROOT / "tests" / "js" / "packages_check.mjs"), mode, str(built / "index.js")],
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _source(path):
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


# --------------------------------------------------------------------------- both


def _made_of(built) -> str:
    """The line in which a built file says what of others' work it holds."""
    text = (built / "index.js").read_text(encoding="utf-8")
    found = re.search(r"^/\*! Built by scripts/vendor_noble\.py .*$", text, re.M)
    return found.group(0) if found else ""


@pytest.mark.parametrize("name", ["crypto", "api"])
def test_what_is_published_names_its_version_its_source_and_its_licence(request, name):
    built = request.getfixturevalue(name)
    manifest = json.loads((built / "package.json").read_text(encoding="utf-8"))
    assert manifest["name"] == f"@dockvault/{name}" and manifest["version"] == VERSION
    assert manifest["license"] == "Apache-2.0"
    # npm compares it with the repository of the workflow that publishes, letter for letter.
    assert manifest["repository"] == {"type": "git", "url": "git+https://github.com/DockVault/vault.git",
                                      "directory": f"packages/{name}"}
    assert manifest["publishConfig"] == {"access": "public"}
    assert manifest["bugs"] == {"url": "https://github.com/DockVault/vault/issues"}
    assert not {"private", "scripts", "dependencies", "peerDependencies", "optionalDependencies"} & set(manifest)
    for file in (manifest["types"], *manifest["exports"]["."].values()):
        assert (built / file).is_file(), file
    assert sorted(p.name for p in built.iterdir()) == ["LICENSE", "NOTICE", "README.md", "index.d.ts", "index.js",
                                                       "package.json"]
    assert "Apache License" in (built / "LICENSE").read_text(encoding="utf-8")
    notice = (built / "NOTICE").read_text(encoding="utf-8")
    assert "Copyright The DockVault Authors" in notice
    for licence in sorted((ROOT / "docs" / "third-party" / "noble").glob("LICENSE-*")):
        included = licence.name.replace("LICENSE-noble-", "@noble/")
        # By its heading too: two of them have the same text.
        named = f"---- {included} ----\n\n{_source(licence).strip()}\n" in notice.replace("\r\n", "\n")
        assert named == (included in re.findall(r"@noble/[\w-]+", _made_of(built))), licence.name
        assert named or f"---- {included} ----" not in notice, licence.name
    # Both say where a vulnerability goes: the page bugs names is public.
    assert "/.github/SECURITY.md" in (built / "README.md").read_text(encoding="utf-8")


def test_the_release_tests_the_files_it_publishes(node, tmp_path, monkeypatch):
    """It names the folder of the unpacked files, and a build of this moment must not take their place."""
    monkeypatch.setenv("DOCKVAULT_PACKED", str(tmp_path / "packed"))
    assert package(node, "crypto", tmp_path) == tmp_path / "packed" / "crypto"
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["crypto", "api"])
def test_the_example_of_the_readme_is_compiled(name):
    """It stands, line for line, in the file the compiler reads, so it is code an app can start from."""
    example = re.search(r"^```js\n(.*?)^```$", _source(PACKAGES / name / "README.md"), re.M | re.S).group(1)
    example = re.sub(r"^import .*\n+", "", example)
    compiled = _source(PACKAGES / "types.check.mts")
    assert "".join(f"    {line}" if line.strip() else line for line in example.splitlines(True)) in compiled


@pytest.mark.parametrize("name", ["crypto", "api"])
def test_the_source_folder_cannot_be_published(name):
    """npm refuses a private package. The built folder is the one that is published."""
    manifest = json.loads((PACKAGES / name / "package.json").read_text(encoding="utf-8"))
    assert manifest["private"] is True and manifest["version"] == "0.0.0"


def test_the_packages_are_no_part_of_the_image():
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert {"packages/", "package.json", "package-lock.json", "node_modules/"} <= set(ignored)


def test_the_root_manifest_leaves_the_served_scripts_classic():
    """With "module" there, Node would read every file of static/js and tests/js as an ES module."""
    manifest = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    assert manifest["type"] == "commonjs" and manifest["private"] is True and "dependencies" not in manifest


# --------------------------------------------------------------------------- crypto


def test_the_crypto_package_is_the_served_scripts_word_for_word(crypto):
    """Every line of the five scripts is there, in order, but the lines that make each a classic script; and the
    library with ML-KEM and SHA-3 before them, as it is served."""
    built = (crypto / "index.js").read_text(encoding="utf-8")
    library = _source(ROOT / "static" / "js" / "vendor" / "noble" / "noble-pq.js").rstrip()
    assert 0 < built.find(library) < built.find("// ---- static/js/crypto_suites.js ----")
    loading = re.compile(r"\(typeof (\w+) !== 'undefined'\)\n +\? \1\n +: \(typeof require === 'function' "
                         r"\? require\('\./\w+\.js'\) : null\);")
    at = 0
    for name in SCRIPTS:
        text = _source(ROOT / "static" / "js" / name)
        text = loading.sub(r"\1;", text)
        text, tail = re.subn(r"\nif \(typeof module !== 'undefined' && module\.exports\) \{\n"
                             r"    module\.exports = \w+;\n\}\n$", "", text)
        assert tail == 1, name
        found = built.find(text.rstrip(), at)
        assert found >= 0, f"{name} is not in the package as it is served"
        at = found + len(text.rstrip())
    code = re.sub(r"`[^`\n]*`", "", built)
    assert not re.search(r"\brequire\s*\(", code), "a bundler would look for the module it names"


@pytest.mark.parametrize("name, old, new", [
    ("ecc_crypto.js", "    module.exports = ECCCryptoLibrary;", "    module.exports = { ECCCryptoLibrary };"),
    ("ecc_crypto.js", "require('./crypto_suites.js')", "require('./other.js')"),
    ("zk_passphrase.js", "'use strict';\n", "'use strict';\nconst other = require('./other.js');\n"),
])
def test_a_script_that_loads_in_another_way_stops_the_build(node, tmp_path, name, old, new):
    """Rather than a package that finds half of its code missing at its first use."""
    for part in ("static/js", "packages/crypto"):
        (tmp_path / part).mkdir(parents=True)
    for script in SCRIPTS:
        shutil.copy(ROOT / "static" / "js" / script, tmp_path / "static" / "js" / script)
    shutil.copytree(ROOT / "static" / "js" / "vendor" / "noble", tmp_path / "static" / "js" / "vendor" / "noble")
    shutil.copy(ROOT / "VERSION", tmp_path / "VERSION")
    shutil.copy(PACKAGES / "assemble.mjs", tmp_path / "packages" / "assemble.mjs")
    shutil.copytree(PACKAGES / "crypto", tmp_path / "packages" / "crypto", dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("dist"))
    out = tmp_path / "out"
    out.mkdir()
    assert build(node, "crypto", out, root=tmp_path).returncode == 0
    script = tmp_path / "static" / "js" / name
    text = _source(script)
    assert text.count(old) >= 1
    script.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    done = build(node, "crypto", out, root=tmp_path)
    assert done.returncode != 0 and name in done.stderr, done.stderr


def test_the_crypto_types_name_what_the_module_has(node, crypto):
    """Each export, and each public method of the library: none missing from the types, and none only there."""
    names = _ask(node, "names", crypto)
    types = re.sub(r"/\*.*?\*/|//[^\n]*", "", (crypto / "index.d.ts").read_text(encoding="utf-8"), flags=re.S)
    exported = set(re.findall(r"^export (?:const|class) (\w+)", types, re.M))
    assert exported == set(names)

    def members(declaration):
        body = types[types.index(declaration):]
        body = body[:re.search(r"^\}", body, re.M).start()]
        return set(re.findall(r"^    (?:readonly )?(\w+)\??[(:]", body, re.M)) - {"constructor"}
    assert members("export class ECCCryptoLibrary") - {"DEBUG", "pqLoader"} == set(names["ECCCryptoLibrary"])
    for name in ("CryptoSuites", "CryptoProviders", "ZkKeyChecks", "ZkPassphrase"):
        assert members(f"export const {name}:") == set(names[name]), name
    codes = types[types.index("export type CryptoErrorCode"):types.index("export const CODES")]
    assert set(re.findall(r"'(\w+)'", codes)) == set(names["CODES"])


def _between(text, at, ends):
    """``text`` from ``at`` to the first of ``ends`` outside every bracket, cut at its commas."""
    parts, start, depth = [], at, 0
    for i in range(at, len(text)):
        if depth == 0 and text[i] in ends:
            return [part for part in (*parts, text[start:i].strip()) if part], i
        if text[i] in "([{<":
            depth += 1
        elif text[i] in ")]}" or text[i] == ">" and text[i - 1] != "=":
            depth -= 1
        elif text[i] == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    raise AssertionError(text[at:at + 80])


def _bare(text):
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)


def test_the_crypto_types_give_each_method_the_parameters_it_has(node, crypto):
    """The compiler never reads the JavaScript, so two parameters that changed places would show nowhere: an app would
    compile, and seal its data under the wrong thing or not at all."""
    code = (crypto / "index.js").read_text(encoding="utf-8")
    types = _bare((crypto / "index.d.ts").read_text(encoding="utf-8"))
    names = _ask(node, "names", crypto)
    looked = 0
    function = r"\n *(?:async )?function {}\("
    for owner, head in (("ECCCryptoLibrary", r"\n    (?:async )?{}\("), ("ZkKeyChecks", function),
                        ("ZkPassphrase", function)):
        declared = types[re.search(rf"^export (?:class|const) {owner}\b", types, re.M).start():]
        for name in names[owner]:
            found = [m.end() for m in re.finditer(head.format(re.escape(name)), code)]
            if not found and name.isupper():
                continue                    # a constant
            assert len(found) == 1, f"{owner}.{name}: {len(found)} functions of this name"
            taken = [part.split("=", 1) for part in _between(_bare(code[found[0]:found[0] + 900]), 0, ")")[0]]
            typed = _between(declared, re.search(rf"\n    {name}\(", declared).end(), ")")[0]
            typed = [re.match(r"(\w+)(\??)\s*:", part).groups() for part in typed]
            # One the code takes apart where it takes it has no name there.
            assert [part[0].strip() if "{" not in part[0] else other[0] for part, other in zip(taken, typed)] == [
                one for one, _ in typed] and len(taken) == len(typed), f"{owner}.{name}"
            assert not [one for part, (one, may) in zip(taken, typed) if len(part) == 2 and not may], (
                f"{owner}.{name}: the code can do without it")
            looked += 1
    assert looked > 55


def _kind(types, text):
    """What tests/js/packages_check.mjs calls a value of the type ``text``."""
    text = text.strip()
    text = re.sub(r"^Promise<(.*)>$", r"\1", text, flags=re.S)
    if text in ("string", "number", "boolean", "CryptoKey", "Blob", "ArrayBuffer", "Uint8Array"):
        return text
    if text.startswith("{"):
        members, _ = _between(text[1:].replace(";", ","), 0, "}")
        pairs = (re.split(r"\??:\s*", member, maxsplit=1) for member in members)
        return {name: _kind(types, one) for name, one in pairs}
    named = re.search(rf"^export (?:type {text} =|interface {text}) ", types, re.M)
    assert named, f"the test does not know the type {text}"
    return _kind(types, _between(types, named.end(), ";\n")[0][0]) if "type" in named.group(0) else _kind(
        types, types[named.end():types.index("}", named.end()) + 1])


def test_the_crypto_types_say_what_the_main_methods_answer(node, crypto):
    types = _bare((crypto / "index.d.ts").read_text(encoding="utf-8"))
    library = types[types.index("export class ECCCryptoLibrary"):]
    kinds = _ask(node, "kinds", crypto)
    # The type says no more than that it is an object.
    assert set(kinds.pop("encryptPrivateKeyV1")) == {"v", "kdf", "iter", "cipher", "salt", "iv", "ct"}
    for name, kind in kinds.items():
        _, end = _between(library, library.index(f"\n    {name}(") + len(name) + 6, ")")
        [answer], _ = _between(library, end + 2, ";")
        assert _kind(types, answer) == kind, name


def test_the_crypto_package_works_without_a_page_and_asks_no_server(node, crypto):
    """The web app has its server decompress a compressed point, with the session's token; an app has no such server,
    and a package that sent something to an address it chose itself would be worse than one that refuses."""
    out = _ask(node, "alone", crypto)
    assert out["same"] is True and out["window"] == "undefined"
    assert out["compressed"]["transport"] is True and out["compressed"]["code"] is None
    assert out["asked"] == 0


def test_every_provider_of_the_built_package_passes_its_own_check_when_an_app_asks_as_the_types_say(node, crypto):
    """The library with ML-KEM is part of the package, so the hybrid key type's check runs without being handed one.

    (mutation: leave the library out of what createSet() takes where nothing passes `pq` -> red.)"""
    rows = _ask(node, "report", crypto)
    assert {result for _, result in rows} == {"passed"}, rows
    assert "kem-hybrid" in {family for family, _ in rows} and len(rows) >= 9


@pytest.mark.crypto_compatibility
def test_the_pinned_vectors_pass_on_the_built_package(node, crypto):
    """The files that hold the served code to its vectors, run with the package in its place."""
    done = subprocess.run([sys.executable, str(PACKAGES / "run_vectors.py"), str(crypto / "index.js"), "--quick"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=500)
    assert done.returncode == 0, done.stdout[-4000:] + done.stderr[-1000:]
    assert int(re.search(r"(\d+) passed", done.stdout).group(1)) > 300, done.stdout[-400:]


def test_a_vector_run_that_never_used_the_package_does_not_pass(crypto, monkeypatch):
    sys.path.insert(0, str(PACKAGES))
    try:
        import run_vectors
    finally:
        sys.path.remove(str(PACKAGES))
    monkeypatch.setattr(run_vectors.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0))
    assert run_vectors.run(crypto / "index.js", quick=True) == 1


# --------------------------------------------------------------------------- api


def test_the_api_package_names_every_route_of_the_app(api):
    from app.api.api_server import app
    types = (api / "index.d.ts").read_text(encoding="utf-8")
    named = set(re.findall(r'^    "((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /[^"]*)": \{$', types, re.M))
    routes = {f"{method.upper()} {path}" for path, item in app.openapi()["paths"].items() for method in item}
    assert len(routes) > 400 and named == routes
    assert 'body: Schemas["LoginRequest"];' in types[types.index('"POST /auth/login"'):][:200]


# Every function that reads a request's body itself, and the operations whose body that is.
READS_ITS_BODY = {
    ("api_server.py", "receiver_upload_chunk"):
        ["PUT /receivers/{token}/upload-session/{session_id}/chunks/{chunk_index}"],
    ("api_server.py", "upload_chunk"): ["PUT /vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}"],
    ("api_server.py", "_what_the_finish_says"): ["POST /vaults/{vault_id}/uploads/{session_id}/complete"],
    ("api_server.py", "_complete_chunked_upload"): ["POST /vaults/{vault_id}/uploads/{session_id}/complete"],
    ("api_server.py", "create_vault"): ["POST /vaults"],
    ("api_server.py", "_sign_out_keeps_notices"): ["POST /auth/sign-out"],
    ("sso_router.py", "backchannel_logout"): ["POST /auth/sso/{provider_id}/backchannel-logout"],
    ("profile_photos_router.py", "_body"): ["PUT /account/photo"],
    ("api_server.py", "download_from_a_terminal"): ["POST /p/{token}"],
    ("api_server.py", "upload_from_a_terminal"): ["POST /u/{token}"],
    # A post-quantum key's routes, which answer a body that is not one in the contract's words.
    ("hybrid_key_routes.py", "register_hybrid_key"): ["POST /ecc/keys/hybrid"],
    ("hybrid_key_routes.py", "hybrid_key_challenge"): ["POST /ecc/keys/hybrid/challenge"],
    # its body is the signed bytes of the proof, read as they came
    ("hybrid_key_routes.py", "hybrid_key_possession"): ["POST /ecc/keys/hybrid/pop"],
    ("hybrid_key_routes.py", "account_challenge"): ["POST /ecc/account/challenge"],
    # the signed bytes of an account statement, read as they came
    ("hybrid_key_routes.py", "account_statement"): ["POST /ecc/account/statements"],
    # The bytes of a body the route also declares, for the proof over them.
    ("ecc_router.py", "_raw_body"): [
        "PUT /ecc/vaults/{vault_id}/index-key", "PUT /ecc/vaults/{vault_id}/key-proof",
        "POST /ecc/vaults/{vault_id}/members", "POST /ecc/vaults/{vault_id}/rekey",
        # the retire form of the envelope write: one proof over the bytes, operation 0x0A
        "PUT /ecc/keys/private"],
}


def test_a_route_that_reads_its_body_itself_still_declares_it():
    """The framework describes what a route declares. A body read from the request is in the document only when the
    route says so (openapi_extra), and without it the package's types would refuse to send one."""
    from app.api.api_server import app
    found = set()
    for file in sorted((ROOT / "app" / "api").rglob("*.py")):
        functions = [part for part in ast.walk(ast.parse(file.read_text(encoding="utf-8")))
                     if isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for part in functions:
            for call in ast.walk(part):
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr in ("stream", "json", "form", "body")
                        and isinstance(call.func.value, ast.Name) and call.func.value.id.endswith("request")):
                    found.add((file.name, part.name))
    assert found == set(READS_ITS_BODY), "add it here, and its body to the route where the route declares none"
    paths = app.openapi()["paths"]
    for operation in (one for listed in READS_ITS_BODY.values() for one in listed):
        method, path = operation.split(" ")
        assert "requestBody" in paths[path][method.lower()], operation


# Every route that says what it answers and builds an answer itself, which nothing compares with what it says. Each was
# read: it answers what its type names, and nothing else. One that is not here is read first, and what it answers
# beside its response_model goes to its `responses` (app/api/answers.py).
BUILDS_ITS_ANSWER = {
    "GET /api/user-management/users": 'Array<Schemas["UserListItem"]>',
    "GET /api/user-management/users/{user_id}": 'Schemas["UserDetailResponse"]',
    "PUT /api/user-management/users/{user_id}": 'Schemas["UserUpdateResponse"] | Schemas["UserUpdateHeldResponse"]',
    "GET /api/user-management/users/{user_id}/activity": 'Array<Schemas["UserActivityItem"]>',
    "GET /api/user-management/users/{user_id}/temp-credentials": 'Array<Schemas["TempCredentialListItem"]>',
    "GET /groups/{group_id}": 'Schemas["GroupDetailAnswer"]',
    "GET /users": 'Schemas["UsersAnswer"]',
    "GET /users/me": 'Schemas["UserResponse"]',
    "GET /users/{user_id}": 'Schemas["UserResponse"]',
    "PATCH /users/{user_id}": 'Schemas["UserResponse"] | Schemas["UserWithHeldChanges"]',
    "POST /auth/login": 'Schemas["SignInAnswer"]',
    "POST /users/{user_id}/ssh-keys": 'Schemas["SSHKeyResponse"] | Schemas["HeldChange"]',
}


def _operations(api):
    """The members of each operation of the package's types, as text."""
    types = (api / "index.d.ts").read_text(encoding="utf-8")
    types = types[types.index("export interface Operations"):]
    return dict(re.findall(r'^    "([A-Z]+ /[^"]*)": \{\n(.*?)^    \};$', types, re.M | re.S))


def test_a_route_that_builds_its_own_answer_names_every_shape_it_has(api):
    """The types would promise one answer where the route has two: a list where a page comes, a key where the change is
    still waiting, a session where a second factor is missing."""
    from app.api.api_server import app
    from _route_walk import served_routes

    def builds(function):
        called = {getattr(part.func, "id", getattr(part.func, "attr", "")) for part in ast.walk(
            ast.parse(inspect.cleandoc("\n" + inspect.getsource(function)))) if isinstance(part, ast.Call)}
        return bool(called & {"Response", "JSONResponse", "StreamingResponse", "FileResponse", "PlainTextResponse"})
    found = {f"{method} {path}" for path, route in served_routes(app.routes)
             if getattr(route, "response_model", None) is not None and builds(inspect.unwrap(route.endpoint))
             for method in route.methods}
    assert found == set(BUILDS_ITS_ANSWER)
    operations = _operations(api)
    for name, shape in {**BUILDS_ITS_ANSWER,
                        "POST /auth/second-factor/verify": 'Schemas["SecondStepAnswer"]'}.items():
        assert f"\n        response: {shape};\n" in "\n" + operations[name], name


def test_the_answers_beside_a_routes_own_are_as_described():
    """Nothing in the app makes them from these shapes, so each is compared with what the routes build."""
    from fastapi import Request
    from app.api import answers, api_server
    from app.core import paging, session_cookie
    from app.services import sign_in

    def built(function, holding):
        """The keys of the one answer in ``function`` that has the key ``holding``, and those given to it later."""
        tree = ast.parse(inspect.cleandoc("\n" + inspect.getsource(function)))
        [first] = [keys for keys in ({key.value for key in part.keys if isinstance(key, ast.Constant)}
                                     for part in ast.walk(tree) if isinstance(part, ast.Dict)) if holding in keys]
        later = {part.slice.value for part in ast.walk(tree) if isinstance(part, ast.Subscript)
                 and isinstance(part.ctx, ast.Store) and getattr(part.value, "id", "") == "body"}
        return first, later

    def fields(model):
        needed = {name for name, field in model.model_fields.items() if field.is_required()}
        return needed, set(model.model_fields) - needed
    assert built(sign_in.begin_pending, "second_factor_required") == fields(answers.SignInStep)
    # The token is added where every session is answered; the vault's own page gets its session otherwise.
    assert "return session_answer(request, {\"recovery_code_used\": " in inspect.getsource(
        api_server.second_factor_login_verify)
    token = session_cookie.session_answer(Request({"type": "http", "headers": []}), {}, "a token")
    first, later = built(api_server.second_factor_login_verify, "recovery_code_used")
    assert (first | set(token), later) == fields(answers.SecondFactorAccepted)

    now = datetime(2026, 10, 1, 9, 0)
    change = SimpleNamespace(id="r", kind="reset_link", status="held", target_user_id="c", summary=None,
                             requested_by_name="alice", requested_by_id="a", requested_at=now, expires_at=now)
    last = SimpleNamespace(requested_by_id="b", requested_by_name="bob", applied_at=now)
    held = api_server._held_body(SimpleNamespace(change=change, last=last), SimpleNamespace(username="carol"), "a")
    assert answers.HeldChange.model_validate(held).model_dump() == held

    page = paging.envelope("users", [], 0, paging.Page(0, 1))
    assert set(page) == set(api_server.UsersPage.model_fields)
    assert set(page) - {"users"} == set(api_server.GroupDetailPage.model_fields) - set(
        api_server.GroupDetailResponse.model_fields)


def test_the_headers_a_route_reads_by_itself_are_in_the_types(api, headers):
    """The receipt of a step-up, the proof of a key: no route declares them, so an app would learn of them from the
    refusal alone."""
    from app.api.api_server import app
    from _route_walk import served_routes
    operations = _operations(api)

    def naming(header):
        return {name for name, members in operations.items() if f'"{header}"?: string' in members}
    assert naming("x-zk-key-proof") == {"POST /vaults", "POST /ecc/keys/hybrid/pop", "POST /ecc/account/statements",
                                        *READS_ITS_BODY["ecc_router.py", "_raw_body"]}
    activity = {f"{one}{end}" for end in ("/events", "/export") for one in ("GET /activity", "POST /activity")}
    activity = (activity - {"POST /activity/events"}
                | {"POST /activity/events/search", "GET /activity/events/{event_id}"})
    assert naming("x-activity-unlock") == activity
    assert naming("x-case-unlock") >= activity | {"GET /activity/summary", "POST /activity/summary/search"}
    stepped_up = naming("x-second-factor")

    def asks(function):
        """Whether the route itself asks for a step-up: by the decorator, by its function, or by a check that
        fixed_step_up.guard made (which carries its action). The build finds those that leave it to another function."""
        names = (function.__globals__.get(name) for name in function.__code__.co_names)
        return bool(re.search(r"@require_step_up\(|_enforce_step_up\(", inspect.getsource(function))
                    or any(callable(one) and isinstance(getattr(one, "action", None), str) for one in names))
    plain = {f"{method} {path}" for path, route in served_routes(app.routes)
             if getattr(route, "include_in_schema", False) and asks(inspect.unwrap(route.endpoint))
             for method in route.methods}
    assert len(plain) > 70 and plain <= stepped_up, (len(plain), plain - stepped_up)
    assert stepped_up < set(operations) and not stepped_up & {
        "GET /vaults", "POST /auth/login", "GET /version", "POST /auth/second-factor/step-up"}
    readme = (api / "README.md").read_text(encoding="utf-8")
    assert not [name for name in headers.KNOWN if f"- `{name.lower()}`: " not in readme]
    # The page's own two say whose cookie a request comes with: an app has none, and every operation would name them.
    from app.core import session_cookie
    assert headers.PAGE_ONLY == {session_cookie.PAGE_HEADER, session_cookie.SESSION_HEADER}
    assert not {name for header in headers.PAGE_ONLY for name in naming(header)}
    assert "a\nsign-in with `X-DV-Client: page` gets no token." in readme
    named = set(re.findall(r"`((?:GET|POST) /[^`]+)`", readme))
    assert named and named <= set(operations), named - set(operations)


@pytest.fixture(scope="module")
def headers():
    spec = importlib.util.spec_from_file_location("package_headers", PACKAGES / "api" / "headers.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("reads", [
    'request.headers.get("X-One")', 'request.headers["X-One"]', "request.headers.get(NAME)",
    "request.headers.get(names.NAME)", "request.headers.get(OTHER)", "names.of(request)", "of(request)",
    "through(request)", "given()._of(request)", "at_hand._of(request)",
])
def test_a_header_is_found_however_the_app_reads_it(headers, tmp_path, reads):
    app = tmp_path / "app" / "core"
    app.mkdir(parents=True)
    (tmp_path / "app" / "__init__.py").write_text("")
    (app / "names.py").write_text('NAME = "X-One"\ndef of(request):\n    return request.headers.get(NAME)\n_of = of\n')
    (tmp_path / "app" / "routes.py").write_text(
        f'NAME = "X-One"\ndef route(request):\n    from app.core import names\n    return {reads}\n'
        "def through(request):\n    from .core.names import NAME as OTHER, of\n    return of(request)\n"
        "def given():\n    from app.core import names as answered\n    return answered\n"
        "def other():\n    at_hand = given()\n"
        'def without(request):\n    return request.headers.get("Range"), request.headers.get("X-Forwarded-For")\n')
    found = headers.readers(tmp_path)
    assert found["app.routes", "route"] == {"X-One"} and found["app.routes", "without"] == set()
    with pytest.raises(SystemExit, match="X-One"):
        headers.declare({"paths": {}}, None, tmp_path)


def _types(node, tmp_path, schema=None, **operation):
    document = {"info": {"version": VERSION}, "components": {"schemas": {"One": schema or {"type": "string"}}},
                "paths": {"/x/{id}": {"post": {"responses": {"200": {}}, **operation}}}}
    (tmp_path / "in.json").write_text(json.dumps(document), encoding="utf-8")
    done = build(node, "api", tmp_path, str(tmp_path / "in.json"))
    text = (tmp_path / "api" / "index.d.ts").read_text(encoding="utf-8") if done.returncode == 0 else ""
    return done, text


@pytest.mark.parametrize("schema, expected", [
    ({"anyOf": [{"type": "integer"}, {"type": "null"}]}, "number | null"),
    ({"anyOf": [{}, {"type": "null"}]}, "unknown"),
    ({"type": "array", "items": {"anyOf": [{"type": "string"}, {"type": "number"}]}}, "Array<string | number>"),
    ({"enum": ["a", "b"], "type": "string"}, '"a" | "b"'),
    ({"type": "object", "additionalProperties": {"$ref": "#/components/schemas/One"}},
     '{ [name: string]: Schemas["One"] }'),
    ({"type": "object", "properties": {"a": {"type": "string"}, "b-c": {"const": 1}}, "required": ["a"]},
     '{\n        a: string;\n        "b-c"?: 1;\n    }'),
    ({"type": "object", "properties": {"x": {}}, "additionalProperties": False}, "{\n        x?: unknown;\n    }"),
    ({"allOf": [{"$ref": "#/components/schemas/One"}, {"type": "object", "properties": {"a": {"type": "string"}}}]},
     '(Schemas["One"]) & ({\n        a?: string;\n    })'),
])
def test_a_schema_becomes_its_type(node, tmp_path, schema, expected):
    done, text = _types(node, tmp_path, schema)
    assert done.returncode == 0, done.stderr
    assert f"    One: {expected};\n" in text, text[text.index("interface Schemas"):][:300]


def test_an_operation_says_what_it_needs_and_what_it_can_do_without(node, tmp_path):
    text = {"type": "string"}
    done, types = _types(
        node, tmp_path,
        parameters=[{"name": "id", "in": "path", "required": True, "schema": text},
                    {"name": "must", "in": "query", "required": True, "schema": text},
                    {"name": "may", "in": "query", "schema": {"type": "integer"}},
                    {"name": "x-password", "in": "header", "schema": text},
                    {"name": "Authorization", "in": "header", "schema": text}],
        requestBody={"content": {"application/json": {"schema": {"$ref": "#/components/schemas/One"}}}})
    assert done.returncode == 0, done.stderr
    operation = types[types.index('"POST /x/{id}"'):]
    assert operation[:operation.index("};\n}")] == (
        '"POST /x/{id}": {\n        path: { id: string };\n        query: { must: string; may?: number };\n'
        '        headers: { "x-password"?: string };\n        body?: Schemas["One"];\n        response: unknown;\n    ')
    done, types = _types(node, tmp_path, requestBody={
        "required": True, "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}})
    assert "        body: Blob | ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string;" in types


def test_the_document_is_that_of_an_ordinary_deployment(tmp_path):
    """Whatever the process that builds was started with, and leaving nothing where it runs."""
    here = tmp_path / "here"
    here.mkdir()
    done = subprocess.run([sys.executable, str(PACKAGES / "api" / "openapi.py"), "out.json"], cwd=here, timeout=180,
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "ADMIN_SURFACE": "off",
                               "DEPLOYMENT_PROFILE": "personal"})
    assert done.returncode == 0, done.stderr[-1500:]
    from app.api.api_server import app
    assert json.loads((here / "out.json").read_text(encoding="utf-8"))["paths"].keys() == app.openapi()["paths"].keys()
    assert [p.name for p in here.iterdir()] == ["out.json"]


@pytest.mark.parametrize("schema, word", [({"type": "string", "not": {}}, "not"), ({"type": "tuple"}, "tuple"),
                                          ({"$ref": "https://example.com/x"}, "https://example.com/x")])
def test_a_schema_the_build_cannot_write_stops_it(node, tmp_path, schema, word):
    done, _ = _types(node, tmp_path, schema)
    assert done.returncode != 0 and word in done.stderr


def test_a_document_of_another_version_stops_the_build(node, tmp_path):
    (tmp_path / "in.json").write_text(json.dumps({"info": {"version": "0.0.1"}, "paths": {}}), encoding="utf-8")
    done = build(node, "api", tmp_path, str(tmp_path / "in.json"))
    assert done.returncode != 0 and "0.0.1" in done.stderr


def test_what_the_client_sends_and_what_it_makes_of_the_answer(node, api):
    out = _ask(node, "client", api)
    get, login, upload, static, own, anonymous = out["sent"][:6]
    assert get["url"] == "https://v.example/vault/vaults/a%2Fb%20c?limit=5&tag=x&tag=y"
    assert get["method"] == "GET" and get["headers"] == {"authorization": "Bearer t0k"} and get["body"] is None
    assert login["body"] == '{"username":"ada"}' and login["headers"]["content-type"] == "application/json"
    assert login["headers"]["x-one"] == "1" and "x-none" not in login["headers"]
    # fetch writes a form's content type itself, with the boundary only it knows.
    assert upload["body"] == "FormData" and "content-type" not in upload["headers"]
    assert static["url"].endswith("/static/one/two%20three")
    assert own["headers"] == {"authorization": "Bearer given", "x-always": "yes"}
    assert anonymous["headers"] == {}
    assert {request["redirect"] for request in out["sent"]} == {"error"}
    answers = out["answers"]
    assert answers["json"] == {"ok": True} and answers["empty"] is None and answers["text"] == "plain"
    assert answers["error"] == {"name": "VaultApiError", "flag": True, "status": 403, "reason": "step-up",
                                "operation": "GET /x", "detail": {"reason": "step-up", "message": "m"},
                                "message": "GET /x: 403"}
    assert answers["named"] == ["zk-key-proof-required", "beside", None, None, None, None, None]
    assert answers["raw"] == 428, "raw answers whatever the status"
    assert answers["cut"] == {"name": "SyntaxError", "flag": False}, "an answer cut short is not a whole one"
    assert answers["cutRefusal"] == {"name": "VaultApiError", "status": 502, "body": '{"deta'}
    assert out["asIs"] == {"text": "a,b", "textType": None, "signal": True, "duplex": "half", "noDuplex": None,
                           "signed": True}, "a proof is made over exactly JSON.stringify(body)"


def test_a_request_that_would_go_elsewhere_is_not_sent(node, api):
    out = _ask(node, "client", api)
    assert set(out["refused"].values()) == {"TypeError"}, out["refused"]
    assert out["sentByRefused"] == 0
    # Accepted, and still at the vault's address: a bare ? or # would put every path behind it.
    assert out["bare"] == ["https://v.example/vault/info"] * 2
