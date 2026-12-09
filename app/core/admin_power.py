"""Who acts as an administrator in a request, and who holds the administrator role: two questions, one place each.

- ``holds_admin_role(account)``: the account's role is administrator. A fact about the account, the same on every
  surface: who the administrators are (to count, list, notify or protect them, the last one among them), and the
  stricter rules an administrator's account keeps everywhere (its password at every sign-in, its own lockout, never
  linked or made through a provider's verified address). ``is_admin_role(role)`` asks it of a role on its own: an
  invitation's, a requested change's, a group mapping's.
- ``acts_as_admin(account)``: administrator power applies to the account in this request: it holds the role, and
  the surface the request came in on allows administration (app/core/surfaces.py: the admin surface, or a combined
  one). This is every check that lets an administrator do more than a user could (reach someone else's vault,
  share, device or temporary credential, pass a permission group, go over a cap or a budget, see the whole
  deployment). ``acts_as_interactive_admin`` also refuses a temporary credential, which keeps its maker's role.
  ``effective_role(account)`` is the role the account acts with: an administrator's account acts as a user where
  administration is not served, with the user role's defaults.

On a combined surface (every process today) acting as an administrator and holding the role are the same thing,
so no check answers differently from before. tests/test_admin_power.py fails on a comparison with the
administrator role anywhere else in app/; a query over accounts (``User.role == RoleEnum.ADMIN``) is not a check of
a request, and is left as it is.
"""
from app.core import admin_access, surfaces
from app.core.models import RoleEnum


def is_admin_role(role) -> bool:
    """Whether ``role``, a RoleEnum or the text kept for one, is the administrator role."""
    return getattr(role, "value", role) == RoleEnum.ADMIN.value


def holds_admin_role(account) -> bool:
    """Whether ``account``'s role is administrator, on any surface (the module docstring: never for what a request
    may do)."""
    return is_admin_role(getattr(account, "role", None))


def administration_served_here() -> bool:
    """Whether the administration is served to the request in progress: this process serves it (the admin surface,
    or a combined one) and the request did not come from outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS
    (app/core/admin_access.py). The rights that act only inside the administration, an auditor's among them, ask this
    too: where it is False none of them acts."""
    return surfaces.allows_admin_power(surfaces.current_surface()) and not admin_access.request_refused()


def acts_as_admin(account) -> bool:
    """Whether administrator power applies to ``account`` in this request: it holds the role, on a surface that
    allows administration. A temporary credential passes, as a check of its maker's role always let it, unless it
    was made where administrator power did not apply (app/core/temp_scope.py: attach_scope)."""
    return (holds_admin_role(account) and administration_served_here()
            and not getattr(account, "_admin_power_withheld", False))


def acts_as_interactive_admin(account) -> bool:
    """acts_as_admin, and not a temporary credential: an administrator signed in as themselves."""
    return acts_as_admin(account) and not getattr(account, "_is_temp_session", False)


def surface_for_the_page() -> str:
    """The surface the request in progress is served as, for the web app (GET /info): the process's own (``admin``
    or ``combined``) where the administration is served to it, else ``user``: on the user surface, and on any other
    for a request from outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS, which no administration route answers.
    The web app then shows no entry of the administration, whatever the account's role says."""
    return surfaces.current_surface() if administration_served_here() else surfaces.USER


# Why an administrator's account has no administration in the request in progress (administration_elsewhere).
ON_ITS_OWN_ADDRESS = "own_address"      # this process serves the user surface: the administration runs elsewhere
NOT_FROM_HERE = "not_from_here"         # the request came from outside the administration's network or host rule


def administration_elsewhere(account):
    """Why the administration is not served to ``account`` in the request in progress although it holds the
    administrator role, or None: ON_ITS_OWN_ADDRESS on the user surface, NOT_FROM_HERE outside the access rule. None
    for anyone else, and for a temporary credential (it never administers, wherever it is used)."""
    if not holds_admin_role(account) or getattr(account, "_is_temp_session", False):
        return None
    if not surfaces.allows_admin_power(surfaces.current_surface()):
        return ON_ITS_OWN_ADDRESS
    if admin_access.request_refused():
        return NOT_FROM_HERE
    return None


def effective_role(account):
    """The role ``account`` acts with in this request: its own, except that an administrator's account acts as a
    user where administration is not served."""
    role = getattr(account, "role", None)
    if is_admin_role(role) and not acts_as_admin(account):
        return RoleEnum.USER
    return role
