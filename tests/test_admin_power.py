"""Administrator power applies only where the surface allows administration, and every check of the administrator
role goes through app/core/admin_power.py.

On the user surface an administrator is a user like anyone else: no route lets them do more than a user could, and
they hold the user role's defaults. That holds only if no check compares a role with the administrator role on its
own, so the app is read here for any comparison with the role (as RoleEnum.ADMIN, its value or the text "admin"),
any collection or name that holds it, and RoleEnum under another name, anywhere but the helpers. A query that
compares a model's column with the role (User.role == RoleEnum.ADMIN) asks about accounts and is left alone; a query
that reads the caller's own row that way cannot be told from one, so this test cannot catch it and a change that
adds one is read by hand.
Each surface a request can come in on is set here by hand: every process serves the combined surface, where nothing
answers differently from before.
"""
import ast
import pathlib
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import account_authority, admin_power, endpoint_permissions, rate_limit_settings, surfaces  # noqa: E402
from app.core.endpoint_permissions import endpoint_permission_denial  # noqa: E402
from app.core.models import RoleEnum  # noqa: E402

pytestmark = pytest.mark.unit

APP = pathlib.Path(__file__).resolve().parent.parent / "app"
HELPERS = APP / "core" / "admin_power.py"

# Comparisons with the text "admin" that are not about a role, by file and the line's text.
NOT_A_ROLE = {
    ("app/core/audit_chain_pending.py",
     'ids = {u for u in (_uuid(d.get("user_id")) for d in details if d.get("by") == "admin") if u is not None}'):
        "who wrote an audit chain seal: an administrator's request or the server",
    ("app/core/audit_chain_pending.py", 'if by == "admin":'): "the same",
    ("app/core/audit_chain_verify.py", 'elif d.get("by") != "admin":'): "the same",
}


# ---- the contract: no check of the administrator role outside the helpers ------------------------------------

def _is_roleenum(node) -> bool:
    return (isinstance(node, ast.Name) and node.id == "RoleEnum") or (
        isinstance(node, ast.Attribute) and node.attr == "RoleEnum")


def _is_admin_member(node) -> bool:
    """``RoleEnum.ADMIN`` or ``RoleEnum.ADMIN.value`` (also as ``models.RoleEnum.ADMIN``)."""
    if isinstance(node, ast.Attribute) and node.attr == "value":
        node = node.value
    return isinstance(node, ast.Attribute) and node.attr == "ADMIN" and _is_roleenum(node.value)


def _is_admin_text(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.lower() == "admin"


def _holds_the_role(node) -> bool:
    """Whether the role (the member or its text) is anywhere inside ``node``, but for a comparison nested in it,
    which is read on its own."""
    if _is_admin_member(node) or _is_admin_text(node):
        return True
    return any(_holds_the_role(child) for child in ast.iter_child_nodes(node) if not isinstance(child, ast.Compare))


def _is_column(node) -> bool:
    """A model's column, as a query compares it (``User.role``)."""
    return (isinstance(node, ast.Attribute) and node.attr == "role" and isinstance(node.value, ast.Name)
            and node.value.id.lstrip("_")[:1].isupper())


def _a_query(operands) -> bool:
    """The role itself compared with model columns and nothing else."""
    roles = [o for o in operands if _holds_the_role(o)]
    others = [o for o in operands if not _holds_the_role(o)]
    return (bool(others) and all(_is_admin_member(o) or _is_admin_text(o) for o in roles)
            and all(_is_column(o) for o in others))


def raw_checks(source: str):
    """The lines of ``source`` that check the administrator role, or hold it, without the helpers."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            if any(_holds_the_role(o) for o in operands) and not _a_query(operands):
                found.add(node.lineno)
        elif isinstance(node, (ast.Tuple, ast.List, ast.Set)) and any(_is_admin_member(e) for e in node.elts):
            found.add(node.lineno)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and _is_admin_member(node.value):
            found.add(node.lineno)
        elif isinstance(node, ast.MatchValue) and _is_admin_member(node.value):
            found.add(node.lineno)
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                a.name.split(".")[-1] == "RoleEnum" and a.asname for a in node.names):
            found.add(node.lineno)
    return sorted(found)


def _offenders():
    files = [p for p in APP.rglob("*.py") if p != HELPERS]
    assert len(files) > 100, "the app is not being read"
    out = []
    for path in files:
        lines = path.read_text(encoding="utf-8").splitlines()
        rel = path.relative_to(APP.parent).as_posix()
        out += [(rel, lines[n - 1].strip()) for n in raw_checks("\n".join(lines))]
    return out


def test_no_check_of_the_administrator_role_outside_the_helpers():
    offenders = [o for o in _offenders() if o not in NOT_A_ROLE]
    assert offenders == [], (
        "check through app/core/admin_power.py: acts_as_admin (what this request may do), holds_admin_role (a fact "
        "about the account) or is_admin_role (a role on its own)")


def test_every_exception_still_names_a_line_the_reading_finds():
    assert set(NOT_A_ROLE) <= set(_offenders())


@pytest.mark.parametrize("code", [
    "user.role == RoleEnum.ADMIN",
    "RoleEnum.ADMIN != current_user.role",
    "models.RoleEnum.ADMIN == u.role",
    "u.role in (RoleEnum.USER, RoleEnum.ADMIN)",
    "getattr(u, 'role', None) == RoleEnum.ADMIN.value",
    "old_role == RoleEnum.ADMIN.value",
    "u.role is RoleEnum.ADMIN",
    "u.role.value == 'admin'",
    "u.role.name == 'ADMIN'",
    "getattr(u.role, 'value', u.role) == 'admin'",
    "str(getattr(u, 'role', None)) == 'admin'",
    "mapping.role != 'admin'",
    "_role(viewer) == 'admin'",
    "role_name(user) == 'admin'",
    "shown['role'] == 'admin'",
    "'admin' in (user.role.value,)",
    "rank(caller.role) >= rank(RoleEnum.ADMIN)",
    "u.role == RoleEnum('admin')",
    "ADMIN = RoleEnum.ADMIN",
    "ADMIN_ROLES = {RoleEnum.ADMIN}",
    "from app.core.models import RoleEnum as Roles",
    "match u.role:\n    case RoleEnum.ADMIN:\n        pass",
])
def test_the_reading_finds_each_way_of_writing_the_check(code):
    assert len(raw_checks(code)) == 1


@pytest.mark.parametrize("code", [
    "db.query(User).filter(User.role == RoleEnum.ADMIN)",
    "db.query(User).filter(User.role != RoleEnum.ADMIN)",
    "q.filter(AccountInvitation.role == RoleEnum.ADMIN.value)",
    "q.filter(SsoGroupMapping.role == 'admin')",
    "create_user(role=RoleEnum.ADMIN)",
    "_set_role(db, user, RoleEnum.ADMIN, actor=approver)",
    "RANK = {RoleEnum.USER: 1, RoleEnum.ADMIN: 2}",
    "u.role == RoleEnum.USER",
    "acts_as_admin(u) and holds_admin_role(t) and is_admin_role(m.role)",
    "q.filter(SsoGroupMapping.role == 'admin').first() is None",
])
def test_the_reading_leaves_queries_assignments_and_the_helpers_alone(code):
    assert raw_checks(code) == []


# ---- the helpers, on each surface ---------------------------------------------------------------------------------

def _admin(**extra):
    return SimpleNamespace(**{"id": "a1", "role": RoleEnum.ADMIN, "username": "root", "is_active": True, **extra})


def _user(**extra):
    return SimpleNamespace(**{"id": "u1", "role": RoleEnum.USER, "username": "pat", "is_active": True, **extra})


@pytest.fixture
def on(monkeypatch):
    def set_surface(surface):
        monkeypatch.setattr(surfaces, "current_surface", lambda: surface)
    return set_surface


def test_every_process_serves_the_combined_surface_for_now():
    assert surfaces.current_surface() == surfaces.COMBINED


@pytest.mark.parametrize("surface,power", [
    (surfaces.COMBINED, True), (surfaces.ADMIN, True), (surfaces.USER, False), ("something else", False),
])
def test_administrator_power_applies_only_where_administration_is_served(on, surface, power):
    on(surface)
    admin = _admin()
    assert admin_power.holds_admin_role(admin)
    assert admin_power.acts_as_admin(admin) is power
    assert admin_power.acts_as_interactive_admin(admin) is power
    assert admin_power.effective_role(admin) is (RoleEnum.ADMIN if power else RoleEnum.USER)
    assert not admin_power.acts_as_admin(_user())
    assert admin_power.effective_role(_user()) is RoleEnum.USER


def test_a_temporary_credential_keeps_its_makers_role_but_is_never_interactive(on):
    on(surfaces.COMBINED)
    temp = _admin(_is_temp_session=True)
    assert admin_power.acts_as_admin(temp)
    assert not admin_power.acts_as_interactive_admin(temp)


@pytest.mark.parametrize("role,answer", [
    (RoleEnum.ADMIN, True), ("admin", True), (RoleEnum.USER, False), ("user", False), (RoleEnum.EXTERNAL, False),
    (None, False), ("ADMIN", False),
])
def test_the_role_on_its_own_is_read_from_the_enum_or_its_text(role, answer):
    assert admin_power.is_admin_role(role) is answer
    assert admin_power.holds_admin_role(SimpleNamespace(role=role)) is answer
    assert not admin_power.holds_admin_role(None)


def test_the_admin_dependencies_refuse_an_administrator_on_the_user_surface(on):
    from app.api.api_server import _admin_or_403
    admin, temp = _admin(), _admin(_is_temp_session=True)
    on(surfaces.COMBINED)
    assert _admin_or_403(None, admin) is admin
    assert _admin_or_403(None, temp) is temp
    with pytest.raises(HTTPException) as refused:
        _admin_or_403(None, temp, interactive=True)
    assert refused.value.status_code == 403
    on(surfaces.USER)
    for interactive in (False, True):
        with pytest.raises(HTTPException) as refused:
            _admin_or_403(None, admin, interactive=interactive)
        assert (refused.value.status_code, refused.value.detail) == (403, "Admin privileges required")


def test_on_the_user_surface_an_administrator_holds_the_user_roles_defaults_and_no_more(on):
    admin = _admin()
    on(surfaces.COMBINED)
    assert endpoint_permission_denial(None, admin, "USER_MANAGE") is None
    assert endpoint_permissions.holds_groups(None, admin, "USER_MANAGE")
    on(surfaces.USER)
    assert endpoint_permission_denial(None, admin, "FILE_DOWNLOAD") is None
    assert endpoint_permission_denial(None, admin, "VAULT_CREATE") is None
    assert endpoint_permission_denial(None, admin, "USER_MANAGE") == "missing_required_group"
    assert endpoint_permission_denial(None, admin, "USER_VIEW") == "missing_required_group"


def test_who_may_change_an_account_follows_the_surface_but_a_links_maker_keeps_their_standing(on):
    admin, other_admin, person = _admin(), SimpleNamespace(id="a2", role=RoleEnum.ADMIN), _user()
    on(surfaces.COMBINED)
    assert account_authority.refusal(admin, other_admin) is None
    assert account_authority.link_refusal(admin, other_admin, maker_may_manage_users=True) is None
    on(surfaces.USER)
    assert account_authority.refusal(admin, other_admin) == account_authority.ADMINISTRATOR
    assert account_authority.refusal(admin, person) is None
    # A reset link an administrator made is used on a public page: it stands there as it was made.
    assert account_authority.link_refusal(admin, other_admin, maker_may_manage_users=True) is None


class _Rows:
    """A stand-in for a session whose every query finds ``row``."""
    def __init__(self, row):
        self.row = row

    def query(self, *_a):
        return self

    def filter(self, *_a):
        return self

    def first(self):
        return self.row


@pytest.mark.parametrize("surface", [surfaces.COMBINED, surfaces.USER])
def test_a_reset_link_an_administrator_made_stands_on_every_surface(on, monkeypatch, surface):
    from app.api.api_server import _reset_link_refusal
    on(surface)
    admin, person = _admin(), _user()
    link = SimpleNamespace(made_by_other=True, created_by=admin.id, user_id=person.id)
    assert _reset_link_refusal(_Rows(admin), link, person) is None
    # A user who manages users stands by the grant they hold, on every surface too.
    manager = SimpleNamespace(id="m1", role=RoleEnum.USER, username="mo", is_active=True)
    link = SimpleNamespace(made_by_other=True, created_by=manager.id, user_id=person.id)
    monkeypatch.setattr(endpoint_permissions, "_user_has_required_groups", lambda db, uid, group: True)
    assert _reset_link_refusal(_Rows(manager), link, person) is None
    monkeypatch.setattr(endpoint_permissions, "_user_has_required_groups", lambda db, uid, group: False)
    assert _reset_link_refusal(_Rows(manager), link, person) == account_authority.MAKER_WITHOUT_PERMISSION


@pytest.mark.parametrize("users,admins", [(5, 20), (5, 2)])
def test_an_administrators_account_keeps_the_stricter_password_attempt_limit_where_it_is_a_user(
        on, monkeypatch, users, admins):
    limits = {"rate_limit_vault_attempts": users, "rate_limit_vault_attempts_admin": admins}
    monkeypatch.setattr(rate_limit_settings, "effective", lambda key: limits[key])
    on(surfaces.COMBINED)
    assert rate_limit_settings.vault_attempts_limit(_admin()) == admins
    assert rate_limit_settings.vault_attempts_limit(_user()) == users
    assert rate_limit_settings.vault_attempts_limit(None) == users
    on(surfaces.USER)
    assert rate_limit_settings.vault_attempts_limit(_admin()) == min(users, admins)
    assert rate_limit_settings.vault_attempts_limit(_user()) == users


def test_an_administrators_own_permissions_say_what_this_surface_grants(on, monkeypatch):
    from app.api import api_server
    admin = _admin(id=uuid.uuid4(), email=None)
    monkeypatch.setattr(endpoint_permissions, "get_user_permissions", lambda user_id, db: [])

    def granted():
        return run_coroutine(api_server.get_user_permissions(admin.id, current_user=admin, db=_Rows(admin))).granted_groups

    on(surfaces.COMBINED)
    assert "USER_MANAGE" in granted()
    on(surfaces.USER)
    assert set(granted()) == set(endpoint_permissions.role_default_groups(RoleEnum.USER))
    assert "USER_MANAGE" not in granted()


def test_placing_a_hold_or_ending_ones_own_takes_administrator_power_or_the_auditor_right(on, monkeypatch):
    from app.core import auditor_rights, legal_holds, password_origin
    monkeypatch.setattr(legal_holds, "access_enabled", lambda: True)
    monkeypatch.setattr(auditor_rights, "auditor_live", lambda db, user, now=None: SimpleNamespace(live=False, reason="x"))
    monkeypatch.setattr(auditor_rights, "_changed_since", lambda db, user, since: None)
    monkeypatch.setattr(password_origin, "is_set_by_other", lambda user: False)
    admin = _admin()
    case = SimpleNamespace(grant_id=None, starter_changed_at=None, requested_at=None)
    on(surfaces.COMBINED)
    assert legal_holds.may_place(None, admin) is None
    assert legal_holds.starter_refusal(None, case, admin) is None
    on(surfaces.USER)
    assert legal_holds.may_place(None, admin) == legal_holds.NOT_ALLOWED
    assert legal_holds.starter_refusal(None, case, admin) == "not_able"
