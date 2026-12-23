"""Nothing the image runs imports a module of the standard library that the image takes out.

The Dockerfile removes standard-library modules from the image: today _sqlite3, the extension module that needs
Alpine's SQLite library (tests/test_image_without_sqlite.py holds the built image to it), and with it sqlite3, the
module that loads _sqlite3. The offline and PostgreSQL tests run outside the image, where both are there, so an
import of either passes them and fails only in the image: a connection listener that imported sqlite3 failed every
start of the image, on any database, while every test outside it passed.

So this reads, offline:

- which modules the image leaves out, from the final stage's rm commands (an extension module under lib-dynload, or
  a file or package of Python's own library), with the public module of each private one (_x gives x) and every
  module of the standard library that imports one of them when it is itself imported;
- which Python files the image holds, from the final stage's COPY and ADD lines and the .dockerignore that `COPY . .`
  honours, which takes in app/, the entrypoint, the default command and the other scripts the container can run;
- and refuses, in every one of those files, `import X`, `from X import ...`, `importlib.import_module("X")` and
  `__import__("X")` of a module left out, wherever it stands, inside a function too.

The packages the build removes with apk are libraries, not modules: the module that loads such a library is the one
an rm line removes, and that line is what is read here. The locked third-party dependencies are not read; the check
in the image (tests/test_image_without_sqlite.py) and the image's start hold those.

Controls: the Dockerfile yields at least one module left out, the image's files include what the image starts, and a
file planted in a temporary directory with such imports, inside a function among others, is refused line by line.

A second part holds the listener that gives SQLite connections dv_wrap_sha256: with sqlite3 unimportable, as in the
image, importing the models, calling the listener and connecting a pool of another driver's connections raise
nothing, and on SQLite the function is still there.
"""
from __future__ import annotations

import ast
import hashlib
import importlib
import os
import posixpath
import re
import subprocess
import sys
import sysconfig
import textwrap
from pathlib import Path

import pytest

from test_image_contract import DOCKERFILE, ROOT, exec_form, final_stage, removed_by_the_build, what_the_image_starts

pytestmark = pytest.mark.unit

DOCKERIGNORE = (ROOT / ".dockerignore").read_text(encoding="utf-8")
_PYTHON_LIBRARY = re.compile(r"/usr/local/lib/python3\.\d+/(?P<rest>.+)")
_MODULE_NAME = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")
_IMPORT_CALLS = frozenset({"import_module", "__import__"})


# --- what the image leaves out ----------------------------------------------------------------------------------


def removed_modules(text):
    """The modules the final stage's rm commands delete from Python's own library. A path there that does not name
    a module plainly (a shell pattern in the name, say) is refused rather than guessed at."""
    paths, _packages = removed_by_the_build(text)
    modules = set()
    for path in paths:
        found = _PYTHON_LIBRARY.fullmatch(path.rstrip("/"))
        if found is None:
            continue
        rest = found["rest"]
        if rest.startswith("site-packages/"):
            rest = rest[len("site-packages/"):]
        if rest.startswith("lib-dynload/"):
            name = rest[len("lib-dynload/"):].split(".")[0]
        else:
            rest = re.sub(r"(?:/__init__)?\.py$", "", rest)
            name = rest.replace("/", ".")
        if not _MODULE_NAME.fullmatch(name):
            raise ValueError(f"a removal from Python's library this test does not follow: {path}")
        modules.add(name)
    return modules


def is_one_of(name, modules):
    """Whether importing `name` needs one of `modules`: it is one of them or inside one of them (a package)."""
    return any(name == module or name.startswith(module + ".") for module in modules)


def _module_of(rel_path):
    """The dotted module name of a file at `rel_path` (posix, relative to its import root) and its package."""
    parts = rel_path[:-len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
        return ".".join(parts), ".".join(parts)
    return ".".join(parts), ".".join(parts[:-1])


def _from_target(node, package):
    """The absolute module an ImportFrom names, its relative dots resolved against `package`."""
    if not node.level:
        return node.module or ""
    base = package.split(".") if package else []
    base = base[:len(base) - (node.level - 1)] if node.level > 1 else base
    return ".".join(base + ([node.module] if node.module else []))


def _imported_by(node, package):
    """The modules one import statement asks for (`from P import N` may ask for the submodule P.N)."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    target = _from_target(node, package)
    return [target] + [f"{target}.{alias.name}" if target else alias.name for alias in node.names]


def stdlib_modules_needing(modules):
    """Every module of the standard library that fails to import without one of `modules`: one whose own body
    imports one of them, or one of these, as a statement of its own (not inside a try, an if or a function),
    followed until nothing more is found. The standard library's tests and installed packages are left aside."""
    stdlib = Path(sysconfig.get_path("stdlib"))
    sources = {}
    for path in stdlib.rglob("*.py"):
        rel = path.relative_to(stdlib).as_posix()
        if rel.split("/")[0] in ("test", "site-packages", "idlelib"):
            continue
        sources[rel] = path
    needing, found = set(modules), set()
    while True:
        leaves = {module.rsplit(".", 1)[-1] for module in needing}
        added = set()
        for rel, path in sources.items():
            name, package = _module_of(rel)
            if name in found or is_one_of(name, needing):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if not any(leaf in text for leaf in leaves):
                continue
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            statements = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
            if any(is_one_of(imported, needing) for node in statements for imported in _imported_by(node, package)):
                added.add(name)
        if not added:
            return found
        found |= added
        needing |= added


def modules_left_out(text):
    """The modules the image cannot import: the ones its build removes, the public module of each private one, and
    every module of the standard library that imports one of those."""
    removed = removed_modules(text)
    named = set(removed)
    for module in removed:
        public = module.lstrip("_")
        if module.startswith("_") and public in sys.stdlib_module_names:
            named.add(public)
    return named | stdlib_modules_needing(named)


# --- the Python files the image holds -------------------------------------------------------------------------------


def _ignore_pattern(pattern):
    """A .dockerignore pattern as a regular expression over a context-relative posix path (Go's filepath.Match,
    with `**` for any number of directories)."""
    out, index = "", 0
    while index < len(pattern):
        char = pattern[index]
        if pattern.startswith("**/", index):
            out, index = out + "(?:.*/)?", index + 3
            continue
        if pattern.startswith("**", index):
            out, index = out + ".*", index + 2
            continue
        if char == "*":
            out += "[^/]*"
        elif char == "?":
            out += "[^/]"
        elif char == "[":
            end = pattern.index("]", index)
            out, index = out + pattern[index:end + 1], end + 1
            continue
        elif char == "\\":
            out, index = out + re.escape(pattern[index + 1]), index + 2
            continue
        else:
            out += re.escape(char)
        index += 1
    return re.compile(out + r"\Z")


def ignore_rules(text):
    """The .dockerignore's patterns in order, as (pattern text, expression, whether it is a `!` exception)."""
    rules = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pattern = posixpath.normpath(line[1:] if negated else line).lstrip("/")
        rules.append((pattern, _ignore_pattern(pattern), negated))
    return rules


def is_ignored(rel, rules):
    """Whether `COPY . .` leaves `rel` out: the last pattern that matches it, or a directory above it, decides."""
    parts = rel.split("/")
    prefixes = ["/".join(parts[:count]) for count in range(1, len(parts) + 1)]
    ignored = False
    for _pattern, expression, negated in rules:
        if any(expression.match(prefix) for prefix in prefixes):
            ignored = not negated
    return ignored


def copied_sources(text):
    """The sources of the final stage's COPY and ADD lines that come from the build context (not --from another
    stage or image)."""
    sources = []
    for keyword, arguments in final_stage(text):
        if keyword not in ("COPY", "ADD"):
            continue
        words = arguments.split()
        options = [word for word in words if word.startswith("--")]
        if any(option.startswith("--from=") for option in options):
            continue
        rest = " ".join(word for word in words if not word.startswith("--"))
        paths = exec_form(rest) or rest.split()
        sources += paths[:-1]
    return sources


def image_python_files(root, dockerfile_text, ignore_text):
    """The .py files the build copies into the image from the context at `root`, as context-relative posix paths."""
    rules = ignore_rules(ignore_text)
    reopened = [pattern for pattern, _expression, negated in rules if negated]
    found = set()
    for source in copied_sources(dockerfile_text):
        source = posixpath.normpath(source).lstrip("/")
        starts = [root] if source == "." else sorted(root.glob(source))
        for start in starts:
            if start.is_file():
                rel = start.relative_to(root).as_posix()
                if rel.endswith(".py") and not is_ignored(rel, rules):
                    found.add(rel)
                continue
            for directory, subdirectories, files in os.walk(start):
                here = Path(directory).relative_to(root).as_posix()
                here = "" if here == "." else here + "/"
                subdirectories[:] = [
                    name for name in subdirectories
                    if not (is_ignored(here + name, rules)
                            and not any(p.startswith(here + name + "/") or p.startswith("**") for p in reopened))]
                for name in files:
                    rel = here + name
                    if name.endswith(".py") and not is_ignored(rel, rules):
                        found.add(rel)
    return sorted(found)


# --- the imports ------------------------------------------------------------------------------------------------


def _import_call_target(node):
    """The module a call of importlib.import_module or __import__ names as a string literal, else None."""
    func = node.func
    called = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
    if called not in _IMPORT_CALLS or not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str) and not first.value.startswith("."):
        return first.value
    return None


def refused_imports(root, rel_paths, left_out):
    """Every import of a module left out, in the files at `rel_paths` under `root`: "path:line: module"."""
    refused = []
    for rel in rel_paths:
        _name, package = _module_of(rel)
        tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                asked = _imported_by(node, package)
            elif isinstance(node, ast.Call):
                target = _import_call_target(node)
                asked = [target] if target else []
            else:
                continue
            for module in asked:
                if is_one_of(module, left_out):
                    refused.append(f"{rel}:{node.lineno}: {module}")
                    break
    return refused


@pytest.fixture(scope="module")
def left_out():
    return modules_left_out(DOCKERFILE)


def test_the_dockerfile_names_the_modules_the_image_leaves_out(left_out):
    removed = removed_modules(DOCKERFILE)
    # Control: the read finds a removal, and today's one (the SQLite module) with its public module.
    assert removed, "the Dockerfile's final stage removes no module of Python's library, as read here"
    assert "_sqlite3" in removed, removed
    assert {"_sqlite3", "sqlite3"} <= left_out, left_out
    # A module of the standard library that imports sqlite3 when it is imported is left out with it.
    if (Path(sysconfig.get_path("stdlib")) / "dbm" / "sqlite3.py").is_file():
        assert "dbm.sqlite3" in left_out, left_out
    assert not is_one_of("ssl", left_out) and not is_one_of("dbm", left_out), left_out


def test_a_removal_this_test_does_not_follow_is_refused():
    with pytest.raises(ValueError):
        removed_modules("FROM base\nRUN rm /usr/local/lib/python3.14/lib-dynload/_sql*.so\n")
    text = ("FROM base\nRUN rm -rf /usr/local/lib/python3.14/ensurepip /etc/motd"
            " && rm /usr/local/lib/python3.14/lib-dynload/_ctypes.cpython-314-x86_64-linux-musl.so\n")
    assert removed_modules(text) == {"ensurepip", "_ctypes"}


def test_the_files_read_are_the_python_the_image_holds():
    files = image_python_files(ROOT, DOCKERFILE, DOCKERIGNORE)
    started = what_the_image_starts(DOCKERFILE)
    for script in started["scripts"]:
        assert posixpath.relpath(script, started["workdir"]) in files, (script, files[:20])
    for module in started["modules"]:
        assert module.replace(".", "/") + ".py" in files, module
    assert "app/core/models.py" in files and "app/__init__.py" in files
    # Control: what .dockerignore keeps out of the image is not read.
    assert not any(rel.startswith(("tests/", "packages/", ".github/")) for rel in files), files
    assert "dockvault.py" not in files


def test_nothing_the_image_holds_imports_a_module_it_leaves_out(left_out):
    files = image_python_files(ROOT, DOCKERFILE, DOCKERIGNORE)
    assert len(files) > 100, len(files)
    refused = refused_imports(ROOT, files, left_out)
    assert refused == [], "these import a module the image leaves out:\n" + "\n".join(refused)


_PLANTED = '''\
import json
import ssl
from dbm import dumb


def connect(path):
    import sqlite3
    return sqlite3.connect(path)


def lazily():
    import importlib
    importlib.import_module("sqlite3.dbapi2")
    __import__("_sqlite3")
    from sqlite3 import dbapi2
    from dbm import sqlite3 as backend
    return json.dumps({"name": "sqlite3"})
'''


def test_a_planted_import_inside_a_function_is_refused(tmp_path, left_out):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "planted.py").write_text(_PLANTED, encoding="utf-8", newline="\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "left_out.py").write_text("import sqlite3\n", encoding="utf-8", newline="\n")
    files = image_python_files(tmp_path, "FROM base\nCOPY . .\n", "tests/\n")
    assert files == ["app/planted.py"], files
    refused = refused_imports(tmp_path, files, left_out)
    expected = ["app/planted.py:7: sqlite3", "app/planted.py:13: sqlite3.dbapi2", "app/planted.py:14: _sqlite3",
                "app/planted.py:15: sqlite3"]
    if "dbm.sqlite3" in left_out:
        expected.append("app/planted.py:16: dbm.sqlite3")
    assert sorted(refused) == sorted(expected), refused


def test_dockerignore_patterns_are_read_as_docker_reads_them():
    rules = ignore_rules("tests/\n**/*.pyc\n.env.*\n!.env.example\ndeploy/docker-compose*.yml\n")
    assert is_ignored("tests/conftest.py", rules)
    assert is_ignored("app/core/__pycache__/x.pyc", rules) and is_ignored("x.pyc", rules)
    assert is_ignored(".env.local", rules) and not is_ignored(".env.example", rules)
    assert is_ignored("deploy/docker-compose.yml", rules) and not is_ignored("docker-compose.yml", rules)
    assert not is_ignored("app/tests/x.py", rules)


# --- the listener that gives SQLite dv_wrap_sha256 --------------------------------------------------------------

_WITHOUT_SQLITE = textwrap.dedent('''\
    import sys
    sys.modules["sqlite3"] = None
    sys.modules["_sqlite3"] = None
    sys.path.insert(0, sys.argv[1])
    try:
        import sqlite3
        raise SystemExit("sqlite3 imported although it was blocked")
    except ImportError:
        pass
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy.pool import QueuePool
    from app.core import models

    class Connection:
        """A connection of a database driver other than SQLite."""
        def rollback(self):
            pass

        def close(self):
            pass

    models._sqlite_wrap_sha256(Connection(), None)
    # A pool of such connections: the listener hears every engine's connections, through the pool.
    pool = QueuePool(Connection)
    names = [getattr(fn, "__name__", "") for fn in pool.dispatch.connect]
    assert "_sqlite_wrap_sha256" in names, names
    pool.connect().close()
    pool.dispose()
    print("connected without sqlite3")
    ''')


def test_the_listener_does_nothing_where_sqlite3_cannot_be_imported():
    ran = subprocess.run([sys.executable, "-c", _WITHOUT_SQLITE, str(ROOT / "tests")], cwd=ROOT,
                         capture_output=True, text=True, timeout=120)
    assert ran.returncode == 0, (ran.stdout + ran.stderr)[-3000:]
    assert ran.stdout.strip().splitlines()[-1] == "connected without sqlite3", ran.stdout


def test_a_sqlite_connection_still_gets_dv_wrap_sha256():
    from sqlalchemy import create_engine, text

    from _bare_api_env import set_bare_api_env

    set_bare_api_env()
    importlib.import_module("app.core.models")  # registers the listener

    engine = create_engine("sqlite://")
    try:
        with engine.connect() as connection:
            digest = connection.execute(text("SELECT dv_wrap_sha256('eA==')")).scalar_one()
    finally:
        engine.dispose()
    assert digest == hashlib.sha256(b"x").hexdigest()
