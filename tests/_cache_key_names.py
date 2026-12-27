"""Every name app/ gives a key in the cache, read from the source: ``found()`` is {beginning: [(file, function)]},
``unread()`` the calls whose key it could not follow.

A key's beginning is what stands before its first changing part (``rate_limit:login_ip:`` of
``f"rate_limit:login_ip:{subject}"``). It is followed from each command on a client of the cache back through names,
arguments, returned values and constants, in the whole of app/, as far as a piece of text."""
import ast
from functools import lru_cache
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"
# The commands of the cache that name a key, and the place of the key among the arguments.
COMMANDS = {**dict.fromkeys((
    "get", "getdel", "set", "setex", "delete", "unlink", "exists", "expire", "ttl", "pttl", "incr", "incrby", "mget",
    "hget", "hexists", "hset", "hgetall", "hincrby", "hdel", "hkeys", "hvals", "sadd", "srem", "smembers",
    "sismember", "scard", "zadd", "zrem", "zcard", "zcount", "zremrangebyscore", "zremrangebyrank",
    "rpush", "lpush", "lrange"), 0), "eval": 2}
CLIENTS = {"redis", "r", "pipe", "redis_client", "_redis", "_client"}


class _Module:
    def __init__(self, path):
        self.path = path
        self.name = path.relative_to(APP.parent).with_suffix("").as_posix().replace("/", ".")
        self.tree = ast.parse(path.read_text(encoding="utf-8"))
        self.parents = {child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)}
        self.imports = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.imports[a.asname or a.name] = (node.module, a.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    self.imports[a.asname or a.name] = (a.name, None)

    def around(self, node):
        """The functions ``node`` stands in, the nearest first, then the module."""
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                yield node
        yield self.tree


@lru_cache(maxsize=1)
def _modules():
    return {m.name: m for m in (_Module(p) for p in sorted(APP.rglob("*.py")))}


@lru_cache(maxsize=1)
def _by_name():
    """({function's name: [(module, def)]}, {called name: [(module, call)]}, {handed on name: [(module, call)]}).

    A function handed on with what it is to be given, ``run_to_end(work, db, LIMIT)``, stands in the third as the call
    that comes of it, ``work(db, LIMIT)``."""
    defs, calls, handed = {}, {}, {}
    for m in _modules().values():
        for node in ast.walk(m.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs.setdefault(node.name, []).append((m, node))
            elif isinstance(node, ast.Call):
                calls.setdefault(_called(node), []).append((m, node))
                for n, arg in enumerate(node.args[:-1], start=1):
                    if isinstance(arg, (ast.Name, ast.Attribute)):
                        call = ast.Call(func=arg, args=node.args[n:], keywords=node.keywords)
                        handed.setdefault(_called(call), []).append((m, call))
    return defs, calls, handed


def _called(call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None


def _own(scope):
    """The nodes of ``scope`` that stand in no function inside it."""
    todo = list(ast.iter_child_nodes(scope))
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(node))


class Unread(Exception):
    pass


_CHANGES = "\0"                                           # what follows in the text changes from key to key


def _bound(m, scope, name):
    """What ``name`` is bound to in ``scope``: [(module, expression)]."""
    out = []
    for node in _own(scope):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                out += _unpacked(target, node.value, name)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            out += _unpacked(node.target, node.value, name)
        elif isinstance(node, (ast.For, ast.comprehension)):
            rows = node.iter
            if isinstance(rows, ast.Name):                # for a, b in checks: checks = ((..., ...), (..., ...))
                rows = next((n.value for around in m.around(node) for n in _own(around) if isinstance(n, ast.Assign)
                             and any(isinstance(t, ast.Name) and t.id == rows.id for t in n.targets)), rows)
            for row in rows.elts if isinstance(rows, (ast.Tuple, ast.List)) else [ast.Starred(node.iter)]:
                if isinstance(row, ast.Starred) and isinstance(row.value, ast.GeneratorExp):
                    row = row.value.elt
                out += _unpacked(node.target, row, name)
    return [(m, value) for value in out]


def _unpacked(target, value, name):
    if isinstance(target, ast.Name):
        return [value] if target.id == name else []
    if isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts):
            return [v for t, e in zip(target.elts, value.elts) for v in _unpacked(t, e, name)]
        if any(isinstance(t, ast.Name) and t.id == name for t in target.elts):
            return [value]
    return []


def _parameter(m, function, name, seen):
    """The beginnings of what callers hand ``function`` for its parameter ``name``."""
    args = function.args
    names = [a.arg for a in (*args.posonlyargs, *args.args)]
    if name not in names + [a.arg for a in args.kwonlyargs]:
        return None
    if isinstance(function, ast.Lambda):
        at = names.index(name) - (len(names) - len(args.defaults))
        if at < 0:
            raise Unread(name)
        return _heads(m, args.defaults[at], seen)
    method = isinstance(m.parents.get(function), ast.ClassDef)
    place = names.index(name) - (1 if method else 0) if name in names else None
    called = m.parents[function].name if method and function.name == "__init__" else function.name
    out, default = set(), dict(zip(names[len(names) - len(args.defaults):], args.defaults))
    default.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    _, calls, handed = _by_name()
    for where, call in calls.get(called, []) + handed.get(called, []):
        if not _means(where, call, m, function, method, called):
            continue
        given = next((k.value for k in call.keywords if k.arg == name), None)
        if given is None and place is not None and place < len(call.args):
            given = call.args[place]
        if given is None:
            given = default.get(name)
        if given is None and method:
            continue                                      # another class's method of that name
        if given is None:
            raise Unread(name)
        out |= _heads(where, given, seen)
    return out


def _means(where, call, m, function, method, called):
    """Whether ``call``, of something called ``called`` in ``where``, is one of ``function`` of ``m``."""
    f = call.func
    if method and function.name != "__init__":
        if not isinstance(f, ast.Attribute):
            return False
        if m.parents[function].name.endswith("Store"):    # not a dict's .get, and not the cache's own command
            return where is m and isinstance(f.value, ast.Name) and f.value.id == "store"
        made_there = where.imports.get(f.value.id, (m.name,))[0] if isinstance(f.value, ast.Name) else m.name
        return where is m or (made_there == m.name and not called.startswith("_"))
    if where is m:
        return True
    if isinstance(f, ast.Name):
        return where.imports.get(f.id, ("",))[0] == m.name
    if not isinstance(f.value, ast.Name) or f.value.id not in where.imports:
        return False
    module, name = where.imports[f.value.id]
    return (f"{module}.{name}" if name else module) == m.name


def _heads(m, node, seen=()):
    """The beginnings the text ``node`` may have, each up to its first changing part."""
    if (m.name, id(node)) in seen:
        return set()
    seen = (*seen, (m.name, id(node)))
    if isinstance(node, ast.Constant):
        return {node.value} if isinstance(node.value, str) else set()
    if isinstance(node, ast.JoinedStr):
        first, *rest = node.values
        after = rest[0].value if rest and isinstance(rest[0], ast.Constant) else ""
        if isinstance(first, ast.Constant):
            return {first.value + _CHANGES} if rest else {first.value}
        return {head if head.endswith(_CHANGES) else head + after + _CHANGES for head in _heads(m, first.value, seen)}
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _heads(m, node.left, seen)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        text = node.left.value
        if not text.startswith("%s"):
            return {text.split("%")[0] + _CHANGES}
        first = node.right.elts[0] if isinstance(node.right, ast.Tuple) else node.right
        return {head if head.endswith(_CHANGES) else head + text[2:].split("%")[0] + _CHANGES
                for head in _heads(m, first, seen)}
    if isinstance(node, ast.IfExp):
        return _heads(m, node.body, seen) | _heads(m, node.orelse, seen)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return set().union(*(_heads(m, e, seen) for e in node.elts))
    if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
        return _heads(m, node.elt, seen)
    if isinstance(node, (ast.Starred, ast.Subscript)):
        return _heads(m, node.value, seen)
    if isinstance(node, ast.Call):
        if _called(node) in ("list", "sorted", "tuple") and node.args:
            return _heads(m, node.args[0], seen)
        return _returned(m, _called(node), seen)
    if isinstance(node, ast.Name):
        return _named(m, node, node.id, seen)
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and node.value.id in m.imports:
            module, name = m.imports[node.value.id]
            inside = _modules().get(f"{module}.{name}" if name else module)
            if inside is not None:
                return _named(inside, None, node.attr, seen)
        found = [(m, n.value) for n in ast.walk(m.tree) if isinstance(n, ast.Assign) for t in n.targets
                 if isinstance(t, ast.Attribute) and t.attr == node.attr]
        if found:
            return set().union(*(_heads(where, value, seen) for where, value in found))
    raise Unread(f"{m.name}:{getattr(node, 'lineno', 0)} {ast.unparse(node)}")


def _named(m, node, name, seen):
    scopes = list(m.around(node)) if node is not None else [m.tree]
    for scope in scopes:
        found = _bound(m, scope, name)
        if found:
            return set().union(*(_heads(where, value, seen) for where, value in found))
        if scope is not m.tree:
            given = _parameter(m, scope, name, seen)
            if given is not None:
                return given
    if name in m.imports and m.imports[name][0] in _modules():
        return _named(_modules()[m.imports[name][0]], None, m.imports[name][1], seen)
    return _returned(m, name, seen)                       # a function handed on by its name


def _returned(m, name, seen):
    made = _by_name()[0].get(name, [])
    made = [(where, f) for where, f in made if where is m] or made
    if not made:                                          # something that holds a function handed in: self._key_of
        for scope in ast.walk(m.tree):
            if isinstance(scope, ast.Assign) and any(isinstance(t, ast.Attribute) and t.attr == name
                                                     for t in scope.targets):
                return _heads(m, scope.value, seen)
        raise Unread(f"{m.name} {name}()")
    out = set()
    for where, function in made:
        for node in _own(function):
            if isinstance(node, ast.Return) and node.value is not None:
                out |= _heads(where, node.value, seen)
    return out


def _is_client(node):
    node = node.func if isinstance(node, ast.Call) else node
    return (node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", None)) in CLIENTS


def _keys(call):
    """The expressions that name a key in ``call``, a command on a client of the cache; none in any other call."""
    f = call.func
    if isinstance(f, ast.Call) and _called(f) == "register_script":
        return next(([k.value] for k in call.keywords if k.arg == "keys"), [])
    if not isinstance(f, ast.Attribute) or f.attr not in COMMANDS:
        return []
    if not _is_client(f.value):
        return []
    at = COMMANDS[f.attr]
    if f.attr == "eval":
        return call.args[2:2 + call.args[1].value] if len(call.args) > 2 else []
    return call.args if f.attr in ("delete", "unlink", "exists") else call.args[at:at + 1]


@lru_cache(maxsize=1)
def _all():
    found, unread = {}, {}
    for m in _modules().values():
        for call in ast.walk(m.tree):
            for key in _keys(call) if isinstance(call, ast.Call) else ():
                inside = [f.name for f in m.around(call) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]
                where = (m.path.relative_to(APP).as_posix(), inside[-1] if inside else "")
                try:
                    for head in _heads(m, key):
                        found.setdefault(head.rstrip(_CHANGES), []).append(where)
                except Unread as exc:
                    unread[where] = f"{ast.unparse(key)} ({exc})"
    return found, unread


@lru_cache(maxsize=1)
def commands():
    """The commands app/ sends on a client of the cache."""
    return {call.func.attr for calls in _by_name()[1].values() for _, call in calls
            if isinstance(call.func, ast.Attribute) and _is_client(call.func.value)}


def found():
    return _all()[0]


def unread():
    return _all()[1]


if __name__ == "__main__":
    for head, where in sorted(found().items()):
        print(repr(head), sorted(set(where))[:3])
    print(sorted(commands() - set(COMMANDS)))
    for where, why in unread().items():
        print(where, why)
