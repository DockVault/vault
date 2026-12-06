"""What a route must declare to carry a step-up decorator, checked when the decorator is applied.

A step-up decorator reads the signed-in account, the database session and the HTTP request from the
arguments FastAPI passes the route. A route that declares none of the last gives the decorator nothing to
read the receipt from: it would run unguarded, and nothing would say so. A route whose ``request``
parameter is its request body would hand the decorator the body instead. So the decorator asks here once,
as its module is imported: the answer is the name of the parameter that receives the HTTP request, or an
error that stops the import.
"""
import inspect

from starlette.requests import Request


def request_parameter(func, action: str) -> str:
    """The name of the parameter of ``func`` that is annotated as the HTTP request. Raises TypeError when
    the route declares none, declares no ``current_user`` or no ``db``, or is not a coroutine: the step-up
    for ``action`` could not be enforced on it."""
    name = getattr(func, "__name__", repr(func))
    if not inspect.iscoroutinefunction(func):
        raise TypeError(f"{name}: a route guarded by the step-up {action!r} must be an async def")
    parameters = inspect.signature(func).parameters
    for needed in ("current_user", "db"):
        if needed not in parameters:
            raise TypeError(f"{name}: a route guarded by the step-up {action!r} must declare {needed!r}")
    for parameter in parameters.values():
        if parameter.annotation is Request or parameter.annotation == "Request":
            return parameter.name
    raise TypeError(f"{name}: a route guarded by the step-up {action!r} must declare a parameter annotated "
                    "Request, or the step-up is never asked for")
