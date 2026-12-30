"""A clock, a sleep or a socket for one module under test, and for no other thread of the process.

``monkeypatch.setattr(module.time, "monotonic", ...)`` changes the time of the whole process: ``module.time`` is the one
module ``time`` there is. Threads of the app live on in a test's process (the one that asks every few seconds whether
the cache is back, the one that looks at rings), and one of them then takes a value the test had counted out, stands in
the list of what the test saw, or meets the test's socket. ``own_names`` gives the module a copy of what it imported, so
only what the module itself asks for is the test's."""
import types


def own_names(monkeypatch, module, name, **instead):
    """The global ``name`` of ``module``, a module it imported, is a copy with ``instead`` in it until the test ends.
    Everything else in the copy is the real thing. Returns the copy."""
    real = vars(module)[name]
    assert isinstance(real, (types.ModuleType, types.SimpleNamespace)), (module.__name__, name)
    unknown = sorted(set(instead) - set(vars(real)))
    assert not unknown, f"{name} has no {unknown}"
    copy = types.SimpleNamespace(**{**vars(real), **instead})
    monkeypatch.setattr(module, name, copy)
    return copy
