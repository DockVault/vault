"""The request headers a route reads by itself, added to the OpenAPI document (packages/api/openapi.py).

The framework describes the headers a route declares as parameters. A header read from the request, such as the receipt
of a step-up, is in no parameter, and the document would not name it. Here the app's own source says which route reads
one: a function that reads it, every function that uses that one, and so on up to the routes. So a route that starts to
ask for a step-up has the header in the package's types at the next build, and nobody keeps a list of routes.

Only headers of the vault's own (X-...) are looked for. One that is not listed below stops the build, so that somebody
says what it is for.
"""
import ast
import inspect
from pathlib import Path

# What each holds is in packages/api/README.md.
KNOWN = {"X-Second-Factor", "X-ZK-Key-Proof", "X-Activity-Unlock", "X-Case-Unlock", "X-DV-Crypto",
         "X-Carried-File"}
# Sent by the vault's own page, whose session is in a cookie (app/core/session_cookie.py). An app keeps its token and
# sends it as a bearer token: these are in no type, or every operation would seem to ask for them.
PAGE_ONLY = {"x-dv-client", "x-dv-session"}


class Source:
    """The app's modules as trees: what each name at a module's top level stands for, across its imports."""

    def __init__(self, root: Path):
        self.tops, self.imports, self.modules, trees = {}, {}, {}, {}
        for file in sorted((root / "app").rglob("*.py")):
            parts = file.relative_to(root).with_suffix("").parts
            trees[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = (
                ast.parse(file.read_text(encoding="utf-8")), parts[:-1])
        for module, (tree, package) in trees.items():
            tops, imports = self.tops.setdefault(module, {}), self.imports.setdefault(module, {})
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    tops[node.name] = node
                elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                        if isinstance(target, ast.Name):
                            tops[target.id] = node.value
            # A name imported anywhere in a module, inside a function too, is taken to mean the same everywhere in it.
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for one in node.names:
                        imports[one.asname or one.name.split(".")[0]] = (
                            one.name if one.asname else one.name.split(".")[0], None)
                elif isinstance(node, ast.ImportFrom):
                    above = package[:len(package) - node.level + 1] if node.level else ()
                    base = ".".join([*above, *([node.module] if node.module else [])])
                    for one in node.names:
                        whole = f"{base}.{one.name}"
                        imports[one.asname or one.name] = (whole, None) if whole in trees else (base, one.name)
        # A function that only answers a module (def _api(): from app.api import api_server; return api_server), and
        # the name its answer is given: api = _api().
        for module, tops in self.tops.items():
            for name, node in tops.items():
                last = node.body[-1] if isinstance(node, ast.FunctionDef) else None
                base, inside = self.imports[module].get(getattr(getattr(last, "value", None), "id", None), (None, None))
                if isinstance(last, ast.Return) and base and inside is None:
                    self.modules[module, name] = base
        for module, (tree, _package) in trees.items():
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    answered = self.modules.get(self.named(module, node.value.func))
                    for target in node.targets:
                        if answered and isinstance(target, ast.Name):
                            self.imports[module][target.id] = (answered, None)

    def named(self, module, node):
        """The (module, name) at some module's top level that ``node`` stands for in ``module``, or None."""
        imports = self.imports[module]
        if isinstance(node, ast.Name):
            if node.id in self.tops[module]:
                return module, node.id
            base, name = imports.get(node.id, (None, None))
            return (base, name) if name else None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            base, name = imports.get(node.value.id, (None, None))
            return (base, node.attr) if base and name is None else None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            base = self.modules.get(self.named(module, node.value.func))
            return (base, node.attr) if base else None
        return None

    def text(self, module, node):
        """The string ``node`` is: written there, or a constant of some module."""
        if not isinstance(node, ast.Constant):
            found = self.named(module, node)
            node = self.tops.get(found[0], {}).get(found[1]) if found else None
        return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

    def read(self, module, node):
        """The vault's own headers that ``node`` takes from some ``headers``: x.headers.get(...), x.headers[...]. Not
        what a middleware reads of the answer on its way out, response.headers: no app sends that."""
        def headers(part):
            if isinstance(part, ast.Attribute):
                return part.attr == "headers" and not (isinstance(part.value, ast.Name) and part.value.id == "response")
            return isinstance(part, ast.Name) and part.id == "headers"
        for part in ast.walk(node):
            taken = None
            if (isinstance(part, ast.Call) and isinstance(part.func, ast.Attribute) and part.func.attr == "get"
                    and headers(part.func.value) and part.args):
                taken = part.args[0]
            elif isinstance(part, ast.Subscript) and isinstance(part.ctx, ast.Load) and headers(part.value):
                taken = part.slice
            name = self.text(module, taken) if taken is not None else None
            # X-Forwarded-For and its like come from a proxy, not from an app.
            if name and name.lower().startswith("x-") and not name.lower().startswith("x-forwarded-"):
                yield name


def readers(root: Path) -> dict:
    """{(module, name): the headers it reads, itself or through what it uses} for everything at a top level."""
    source, users, found = Source(root), {}, {}
    for module, tops in source.tops.items():
        for name, node in tops.items():
            found[module, name] = set(source.read(module, node))
            for used in {source.named(module, part) for part in ast.walk(node)} - {None}:
                users.setdefault(used, set()).add((module, name))
    waiting = [one for one, headers in found.items() if headers]
    while waiting:
        one = waiting.pop()
        for user in users.get(one, ()):
            if not found[one] <= found[user]:
                found[user] |= found[one]
                waiting.append(user)
    return found


def declare(document: dict, app, root: Path) -> None:
    """Add to each operation of ``document`` the headers its route reads and does not declare."""
    from fastapi.routing import iter_route_contexts
    found = readers(root)
    new = set().union(*found.values()) - KNOWN - PAGE_ONLY
    if new:
        raise SystemExit(f"the app reads {', '.join(sorted(new))} from a request: add it to KNOWN in "
                         "packages/api/headers.py, and what it holds to packages/api/README.md")
    for route in iter_route_contexts(app.routes):
        item = document["paths"].get(getattr(route, "path_format", None), {})
        for method in getattr(route, "methods", None) or ():
            operation = item.get(method.lower())
            if operation is None:
                continue
            function = inspect.unwrap(route.endpoint)
            listed = operation.setdefault("parameters", [])
            declared = {one["name"].lower() for one in listed if one["in"] == "header"}
            for name in sorted(found[function.__module__, function.__name__] - PAGE_ONLY):
                if name.lower() not in declared:
                    listed.append({"name": name.lower(), "in": "header", "required": False,
                                   "schema": {"type": "string"}})
