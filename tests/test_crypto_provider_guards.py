"""Static rules around the crypto providers, read from the source as text and syntax trees.

* A registry suite is named only by the registry, its readers and views, and the providers. Code that
  uses a suite asks the providers for it; it does not spell the suite's name.
* The known-answer hooks (``seed`` and ``entropy``) fix what is otherwise random. No server code
  outside the providers passes them, the providers pass them on only from their own callers or inside
  a ``self_test``, and every method that takes one takes it by keyword with no value by default.
* The server never opens or seals a wrap to a person's key: it holds no one's private key. The wrap
  providers are a reference implementation of the wrap formats, which the known answers and the tests
  check; no server module asks for one.
"""

from __future__ import annotations

import ast
import inspect
import re
from pathlib import Path

import pytest

from app.core import crypto_suites
from app.core.crypto_providers import interfaces, kem_dem, provider_set, pyca

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
PROVIDERS_DIR = "app/core/crypto_providers/"

# Files that may name a suite, and why.
NAMES_ALLOWED = {
    # The browser's reader carries the registry file between its marker lines.
    "static/js/crypto_suites.js",
    # The browser's providers: each use of a suite names it once, in the table of uses.
    "static/js/crypto_providers.js",
    # A view of the registry: its named generation constants are looked up by suite name.
    "app/core/key_wrap_algorithms.py",
}
HOOKS = ("seed", "entropy")


def _relative(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _code_files():
    """Every file of code the image ships: the server, the browser scripts and the tools beside them."""
    skip = {"__pycache__", "vendor", "node_modules"}
    files = [p for p in (ROOT / "app").rglob("*.py")]
    files += [p for p in (ROOT / "static" / "js").rglob("*.js")]
    files += [p for p in (ROOT / ".github" / "scripts").rglob("*.py")]
    files += sorted(ROOT.glob("*.py"))
    return sorted(p for p in files if not skip & set(p.parts))


def _server_files():
    return sorted(p for p in (ROOT / "app").rglob("*.py") if "__pycache__" not in p.parts)


def _suite_names_in(text: str):
    names = sorted((s.name for s in crypto_suites.REGISTRY.suites), key=len, reverse=True)
    pattern = re.compile(r"(?<![A-Za-z0-9_-])(" + "|".join(re.escape(n) for n in names) + r")(?![A-Za-z0-9_-])")
    return sorted(set(pattern.findall(text)))


def test_no_code_outside_the_registry_and_the_providers_names_a_suite():
    found = {}
    for path in _code_files():
        rel = _relative(path)
        if rel.startswith(PROVIDERS_DIR) or rel in NAMES_ALLOWED:
            continue
        names = _suite_names_in(path.read_text(encoding="utf-8", errors="replace"))
        if names:
            found[rel] = names
    assert not found, ("these files name a registry suite; ask app/core/crypto_providers for the suite "
                       f"instead: {found}")


def test_the_scan_for_suite_names_sees_a_name():
    """The scan is not vacuous: it finds a name the way code would write it, and not a longer word."""
    assert _suite_names_in('USE = REGISTRY.by_name("dv-proof-registration-v1")') == ["dv-proof-registration-v1"]
    assert _suite_names_in("x = 'dv-key-p384'") == ["dv-key-p384"]
    assert _suite_names_in("'dv-key-p384-other' and dv-proof-registration-v10") == []
    assert {_relative(p) for p in _code_files()} >= {"app/services/ecc_pop.py", "static/js/ecc_crypto.js",
                                                    "dockvault.py", "app/core/key_wrap_algorithms.py"}


def _parents(tree):
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    return parent


def _function_of(node, parent):
    while node in parent:
        node = parent[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    return None


def _hook_calls(path: Path):
    """(line, keyword, value, enclosing function) of every call that passes a known-answer hook."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    parent = _parents(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg in HOOKS:
                    yield node.lineno, keyword.arg, keyword.value, _function_of(node, parent)


def test_no_server_code_outside_the_providers_passes_a_known_answer_hook():
    found = [f"{_relative(p)}:{line} {arg}=" for p in _server_files() if not _relative(p).startswith(PROVIDERS_DIR)
             for line, arg, _, _ in _hook_calls(p)]
    assert not found, "only known-answer tests may fix a provider's randomness: " + ", ".join(found)


def _passed_on(value, function) -> bool:
    """True when ``value`` uses nothing but the enclosing function's own hook parameters and constants."""
    if function is None:
        return False
    own = {a.arg for a in function.args.args + function.args.kwonlyargs} & set(HOOKS)
    for node in ast.walk(value):
        if isinstance(node, ast.Name) and node.id not in own and not node.id.isupper():
            return False
    return True


def _provider_files():
    return sorted((ROOT / PROVIDERS_DIR).glob("*.py"))


def test_inside_the_providers_a_hook_is_only_passed_on_or_used_by_a_self_test():
    found = []
    for path in _provider_files():
        for line, arg, value, function in _hook_calls(path):
            if function is not None and function.name == "self_test":
                continue
            if not _passed_on(value, function):
                found.append(f"{_relative(path)}:{line} {arg}={ast.unparse(value)}")
    assert not found, "a provider fixes its randomness outside a known-answer test: " + ", ".join(found)


def test_the_hook_rules_see_what_they_should():
    """Both rules are not vacuous: the providers do pass hooks, and a fixed value is told from one passed on."""
    calls = [(p.name, arg) for p in _provider_files() for _, arg, _, _ in _hook_calls(p)]
    assert ("pyca.py", "seed") in calls and ("kem_dem.py", "entropy") in calls
    fixed = ast.parse("def seal(self, entropy=None):\n    f(entropy=SALT + other)\n").body[0]
    passed = ast.parse("def seal(self, *, entropy=None):\n    f(entropy=None if entropy is None else entropy[:-N])\n")
    assert not _passed_on(fixed.body[0].value.keywords[0].value, fixed)
    function = passed.body[0]
    assert _passed_on(function.body[0].value.keywords[0].value, function)


def _hook_methods():
    modules = (interfaces, pyca, kem_dem, provider_set)
    for module in modules:
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ != module.__name__:
                continue
            for name, method in vars(cls).items():
                if callable(method):
                    for parameter in inspect.signature(method).parameters.values():
                        if parameter.name in HOOKS:
                            yield f"{cls.__name__}.{name}", parameter


def test_every_method_that_takes_a_hook_takes_it_by_keyword_with_no_value_by_default():
    methods = list(_hook_methods())
    assert {"KemProvider.keygen", "KemProvider.encapsulate", "WrapProvider.seal", "PycaKem.encapsulate",
            "KemDemWrap.seal", "CheckedKem.keygen", "CheckedWrap.seal"} <= {m for m, _ in methods}
    wrong = [m for m, p in methods if p.kind is not inspect.Parameter.KEYWORD_ONLY or p.default is not None]
    assert not wrong, f"a known-answer hook must be keyword-only and default to None: {wrong}"


def test_no_server_module_asks_for_a_wrap_provider():
    found = []
    for path in _server_files():
        rel = _relative(path)
        if rel.startswith(PROVIDERS_DIR):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "wrap_for":
                found.append(f"{rel}:{node.lineno}")
            elif isinstance(node, ast.ImportFrom) and (node.module or "").endswith("kem_dem"):
                found.append(f"{rel}:{node.lineno}")
    assert not found, "the server holds no one's private key and opens or seals no wrap: " + ", ".join(found)
