"""The npm packages the vault publishes for apps, @dockvault/crypto and @dockvault/api
(docs/design/shared-packages.md).

Both are built here from the sources as they stand. The crypto package holds the served scripts word for word and passes
the tests the scripts are held to; the API package names every route of the app and sends what its types say; neither
can be published from its source folder, and neither enters the image."""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
PACKAGES = ROOT / "packages"
SCRIPTS = ("crypto_suites.js", "crypto_providers.js", "ecc_crypto.js", "zk_key_checks.js", "zk_passphrase.js")
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


@pytest.fixture(scope="module")
def node():
    found = shutil.which("node")
    if not found:
        pytest.skip("Node is not installed")
    return found


def _build(node, name, out, *arguments, root=ROOT):
    env = {**os.environ, "DOCKVAULT_PACKAGES_OUT": str(out), "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([node, str(root / "packages" / name / "build.mjs"), *arguments],
                          capture_output=True, text=True, encoding="utf-8", env=env, cwd=out, timeout=180)


@pytest.fixture(scope="module")
def crypto(node, tmp_path_factory):
    out = tmp_path_factory.mktemp("crypto")
    done = _build(node, "crypto", out)
    assert done.returncode == 0, done.stderr
    return out / "crypto"


@pytest.fixture(scope="module")
def api(node, tmp_path_factory):
    out = tmp_path_factory.mktemp("api")
    done = _build(node, "api", out)
    assert done.returncode == 0, done.stderr
    return out / "api"


def _ask(node, mode, package):
    done = subprocess.run([node, str(ROOT / "tests" / "js" / "packages_check.mjs"), mode, str(package / "index.js")],
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _source(path):
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


# --------------------------------------------------------------------------- both


@pytest.mark.parametrize("name", ["crypto", "api"])
def test_what_is_published_names_its_version_its_source_and_its_licence(request, name):
    package = request.getfixturevalue(name)
    manifest = json.loads((package / "package.json").read_text(encoding="utf-8"))
    assert manifest["name"] == f"@dockvault/{name}" and manifest["version"] == VERSION
    assert manifest["license"] == "Apache-2.0"
    # npm compares it with the repository of the workflow that publishes, letter for letter.
    assert manifest["repository"] == {"type": "git", "url": "git+https://github.com/DockVault/vault.git",
                                      "directory": f"packages/{name}"}
    assert manifest["publishConfig"] == {"access": "public"}
    assert not {"private", "scripts", "dependencies", "peerDependencies", "optionalDependencies"} & set(manifest)
    for file in (manifest["types"], *manifest["exports"]["."].values()):
        assert (package / file).is_file(), file
    assert sorted(p.name for p in package.iterdir()) == ["LICENSE", "NOTICE", "README.md", "index.d.ts", "index.js",
                                                         "package.json"]
    assert "Apache License" in (package / "LICENSE").read_text(encoding="utf-8")
    assert "Copyright DockVault" in (package / "NOTICE").read_text(encoding="utf-8")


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
    """Every line of the five scripts is there, in order, but the lines that make each a classic script."""
    built = (crypto / "index.js").read_text(encoding="utf-8")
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
    shutil.copy(ROOT / "VERSION", tmp_path / "VERSION")
    shutil.copy(PACKAGES / "assemble.mjs", tmp_path / "packages" / "assemble.mjs")
    shutil.copytree(PACKAGES / "crypto", tmp_path / "packages" / "crypto", dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("dist"))
    out = tmp_path / "out"
    out.mkdir()
    assert _build(node, "crypto", out, root=tmp_path).returncode == 0
    script = tmp_path / "static" / "js" / name
    text = _source(script)
    assert text.count(old) >= 1
    script.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    done = _build(node, "crypto", out, root=tmp_path)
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
    assert members("export class ECCCryptoLibrary") - {"DEBUG"} == set(names["ECCCryptoLibrary"])
    for name in ("CryptoSuites", "CryptoProviders", "ZkKeyChecks", "ZkPassphrase"):
        assert members(f"export const {name}:") == set(names[name]), name
    codes = types[types.index("export type CryptoErrorCode"):types.index("export const CODES")]
    assert set(re.findall(r"'(\w+)'", codes)) == set(names["CODES"])


def test_the_crypto_package_works_without_a_page_and_asks_no_server(node, crypto):
    """The web app has its server decompress a compressed point, with the session's token; an app has no such server,
    and a package that sent something to an address it chose itself would be worse than one that refuses."""
    out = _ask(node, "alone", crypto)
    assert out["same"] is True and out["window"] == "undefined"
    assert out["compressed"]["transport"] is True and out["compressed"]["code"] is None
    assert out["asked"] == 0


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
    ("api_server.py", "_complete_chunked_upload"): ["POST /vaults/{vault_id}/uploads/{session_id}/complete"],
    ("api_server.py", "create_vault"): ["POST /vaults"],
    ("api_server.py", "_sign_out_keeps_notices"): ["POST /auth/sign-out"],
    ("sso_router.py", "backchannel_logout"): ["POST /auth/sso/{provider_id}/backchannel-logout"],
    # The bytes of a body the route also declares, for the proof over them.
    ("ecc_router.py", "_raw_body"): [
        "PUT /ecc/vaults/{vault_id}/index-key", "PUT /ecc/vaults/{vault_id}/key-proof",
        "POST /ecc/vaults/{vault_id}/members", "POST /ecc/vaults/{vault_id}/rekey"],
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


def _types(node, tmp_path, schema=None, **operation):
    document = {"info": {"version": VERSION}, "components": {"schemas": {"One": schema or {"type": "string"}}},
                "paths": {"/x/{id}": {"post": {"responses": {"200": {}}, **operation}}}}
    (tmp_path / "in.json").write_text(json.dumps(document), encoding="utf-8")
    done = _build(node, "api", tmp_path, str(tmp_path / "in.json"))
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
    done = _build(node, "api", tmp_path, str(tmp_path / "in.json"))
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
    assert answers["raw"] == 403, "raw answers whatever the status"
    assert answers["cut"] == {"name": "SyntaxError", "flag": False}, "an answer cut short is not a whole one"
    assert answers["cutRefusal"] == {"name": "VaultApiError", "status": 502, "body": '{"deta'}
    assert out["asIs"] == {"text": "a,b", "textType": None, "signal": True, "duplex": "half", "noDuplex": None}


def test_a_request_that_would_go_elsewhere_is_not_sent(node, api):
    out = _ask(node, "client", api)
    assert set(out["refused"].values()) == {"TypeError"}, out["refused"]
    assert out["sentByRefused"] == 0
    # Accepted, and still at the vault's address: a bare ? or # would put every path behind it.
    assert out["bare"] == ["https://v.example/vault/info"] * 2
