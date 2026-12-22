"""The crypto policy in the panel, offline on a real database (app/core/crypto_policy.py through
app/api/managed_settings_router.py).

A change of a crypto policy setting asks for the fixed step-up admin.crypto_policy.write, through the route's real
guard: refused without a receipt, with a receipt earned for another action (the Records page's own above all, which
guarded these settings before), with one earned by another session, and from a temporary credential; taken with the
right receipt, once, with its audit row. The two an administrator may change are raised only: the .env value is
their floor. A locked setting, and one only .env sets, are refused before anything is asked. Every other setting of
the page still asks for the Records page's step-up. The boot contract refuses to start while no route guards the
key.
"""
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import managed_settings_router as routes  # noqa: E402
from app.core import crypto_policy as cp  # noqa: E402
from app.core import fixed_step_up  # noqa: E402
from app.core import otp_service  # noqa: E402
from app.core import second_factor as sf  # noqa: E402
from app.core import second_factor_actions as acts  # noqa: E402
from app.core import second_factor_policy as pol  # noqa: E402
from app.core import setting_changes as sc  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.core.models import (AuditArchiveBlock, AuditLog, AuditSeal, ManagedSetting,  # noqa: E402
                             ManagedSettingChange, OtpCode, RoleEnum, SecondFactorAction, SecondFactorEnrollment,
                             SecondFactorRecoveryCode, SystemSetting, User)
from test_crypto_policy import _registry_without_post_quantum  # noqa: E402
from test_managed_settings_routes import _REAL_STEP_UP, chain, env, quiet  # noqa: E402,F401

pytestmark = pytest.mark.unit

STEP_UP = "admin.crypto_policy.write"
RETENTION = reg.MANAGED_STEP_UP
KDF, PQ = cp.ENVELOPE_KDF_COST, cp.REQUIRE_PQ_FOR_NEW_VAULTS
# The crypto policy's specs as the application registers them, kept before the fixture sets the registry aside.
SPECS = {key: reg.spec_for(key) for key in cp.KEYS}
# The settings the step-up reads on its way (whether passkeys count as a second factor).
READ_BY_THE_STEP_UP = [reg.spec_for("webauthn_mode")]


@pytest.fixture
def db(monkeypatch, tmp_path):
    """A throwaway SQLite database with the tables of a managed change and of a step-up receipt."""
    import sqlalchemy as sa
    from sqlalchemy.orm import sessionmaker
    from app.core.rate_limiter import rate_limiter
    monkeypatch.setattr(otp_service, "_resolve_redis", lambda redis: None)
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(api, "_current_session_hash", lambda request: request.headers.get("x-test-session"))
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'crypto-panel.db'}")
    copies = sa.MetaData()
    for model in (User, ManagedSetting, ManagedSettingChange, AuditLog, AuditSeal, AuditArchiveBlock, SystemSetting,
                  OtpCode, SecondFactorAction, SecondFactorEnrollment, SecondFactorRecoveryCode):
        table = model.__table__.to_metadata(copies)
        for column in table.columns:
            if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
    copies.create_all(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(reg, "_default_session_factory", factory)
    session = factory()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def panel(env, db, quiet, monkeypatch):
    """The crypto policy's real specs beside the page's throwaway setting, .env at its defaults, the route's real
    guard and step-up check, and an administrator with no second factor (the password alone earns a receipt)."""
    for spec in [*READ_BY_THE_STEP_UP, *SPECS.values()]:
        reg.register(spec)
    for key in cp.KEYS:
        setattr(env, key, Settings.model_fields[key].default)
        monkeypatch.delenv(key.upper(), raising=False)
    monkeypatch.setattr(routes, "_step_up", _REAL_STEP_UP)
    admin = User(id=uuid.uuid4(), username="ada", email="ada@example.test", password_hash="x", role=RoleEnum.ADMIN,
                 is_active=True, is_locked=False)
    db.add(admin)
    db.commit()
    return SimpleNamespace(settings=env, db=db, admin=admin, told=quiet["announced"])


def _request(receipt=None, session="s-1"):
    headers = [(b"x-test-session", session.encode())]
    if receipt:
        headers.append((b"x-second-factor", receipt.encode()))
    return Request({"type": "http", "method": "PUT", "path": "/settings/managed", "headers": headers,
                    "client": ("127.0.0.1", 50000), "query_string": b""})


def _receipt(p, action=STEP_UP, session="s-1"):
    return sf.issue_step_up_receipt(p.db, user_id=p.admin.id, action=action, session_hash=session)


def _put(p, key, value, receipt=None, session="s-1", user=None):
    return routes.put_managed_setting(key, routes.ManagedValue(value=value), request=_request(receipt, session),
                                      current_user=user or p.admin, db=p.db)


def _refused(p, key, value, **kw):
    with pytest.raises(HTTPException) as caught:
        _put(p, key, value, **kw)
    return caught.value


def _written(p):
    return (p.db.query(ManagedSetting).count(), p.db.query(ManagedSettingChange).count(),
            p.db.query(AuditLog).count())


# --------------------------------------------------------------------------- the step-up

def test_the_key_is_a_fixed_step_up_that_asks_for_the_password_every_time_added_at_the_end():
    assert acts.FIXED_STEP_UP_ACTIONS[STEP_UP] == ("Change the crypto policy", pol.POLICY_PASSWORD_ALWAYS)
    listed = [key for key in acts.FIXED_STEP_UP_ACTIONS if key not in acts.COMPLIANCE_STEP_UPS]
    # Added at the end: after every key of 0.37.0, whose last was the administration's address (other keys added
    # since may follow it).
    assert listed.index(STEP_UP) > listed.index("admin.admin_access.write") and cp.STEP_UP == STEP_UP
    assert STEP_UP not in acts.ACTION_KEYS and acts.is_step_up_action(STEP_UP)
    assert STEP_UP in routes.STEP_UPS and routes._GUARDS[STEP_UP].action == STEP_UP
    [row] = [row for row in fixed_step_up.describe() if row["key"] == STEP_UP]
    assert row["requires"] == "Always: your password, and your second factor when you have one"


def test_a_change_without_a_receipt_is_refused_naming_the_key_and_nothing_is_written(panel):
    refused = _refused(panel, KDF, 700000)
    assert refused.status_code == 403 and refused.detail["action"] == STEP_UP
    assert refused.detail["reason"] == "step_up_required"
    assert _written(panel) == (0, 0, 0) and panel.told == []


@pytest.mark.parametrize("action", [RETENTION, "admin.audit_privacy.write", "admin.settings.write"])
def test_a_receipt_earned_for_another_action_is_refused(panel, action):
    refused = _refused(panel, KDF, 700000, receipt=_receipt(panel, action))
    assert refused.status_code == 403 and refused.detail["action"] == STEP_UP
    assert _written(panel) == (0, 0, 0)


def test_a_receipt_earned_by_another_session_is_refused(panel):
    refused = _refused(panel, KDF, 700000, receipt=_receipt(panel, session="s-2"))
    assert refused.status_code == 403 and _written(panel) == (0, 0, 0)


def test_a_temporary_credential_is_refused_even_with_the_right_receipt(panel):
    receipt = _receipt(panel)
    panel.admin._is_temp_session = True
    refused = _refused(panel, KDF, 700000, receipt=receipt)
    assert refused.status_code == 403 and "temporary credential" in refused.detail
    assert _written(panel) == (0, 0, 0)


def test_the_right_receipt_changes_it_once_with_its_audit_row_and_every_administrator_is_told(panel):
    receipt = _receipt(panel)
    out = _put(panel, KDF, 700000, receipt=receipt)
    assert out["status"] == "applied"
    assert (out["setting"]["value"], out["setting"]["source"]) == (700000, reg.SOURCE_ADMIN)
    assert reg.resolve(KDF) == 700000 and cp.current().envelope_kdf_cost == 700000
    [row] = panel.db.query(AuditLog).filter(AuditLog.action == sc.CHANGED).all()
    assert row.username == "ada" and KDF in str(row.details)
    assert [(event, key, new) for event, key, _old, new, _by in panel.told] == [(sc.CHANGED_AT_ONCE, KDF, 700000)]
    refused = _refused(panel, KDF, 800000, receipt=receipt)                    # used once
    assert refused.status_code == 403 and reg.resolve(KDF) == 700000


def test_the_records_pages_other_settings_still_ask_for_its_own_step_up_and_take_its_receipt(panel):
    """The page's throwaway setting, as every other setting of the Records page: a crypto policy receipt opens
    nothing there, and its own receipt still does."""
    refused = _refused(panel, "keep_days", 400, receipt=_receipt(panel))
    assert refused.status_code == 403 and refused.detail["action"] == RETENTION
    assert _put(panel, "keep_days", 400, receipt=_receipt(panel, RETENTION))["status"] == "applied"


# --------------------------------------------------------------------------- raised only, locks, .env alone

def test_the_panel_cannot_go_below_the_env_value_and_says_which_line_sets_it(panel):
    panel.settings.crypto_envelope_kdf_cost = 900000
    receipt = _receipt(panel)
    refused = _refused(panel, KDF, 800000, receipt=receipt)
    assert refused.status_code == 400
    assert refused.detail == ("crypto_envelope_kdf_cost cannot be 800000 iterations: the deployment keeps it at least "
                              "900000 iterations (CRYPTO_ENVELOPE_KDF_COST in .env)")
    assert _written(panel) == (0, 0, 0)
    assert _put(panel, KDF, 950000, receipt=receipt)["status"] == "applied"    # refused first: the receipt is unspent
    assert reg.resolve(KDF) == 950000
    # A value stored above an older floor is held at the floor once .env raises it.
    panel.settings.crypto_envelope_kdf_cost = 990000
    assert reg.resolve(KDF) == 990000
    [row] = reg.describe([KDF])
    assert (row["floor"], row["floor_env"], row["clamped"]) == (990000, "CRYPTO_ENVELOPE_KDF_COST", True)


def test_a_switch_set_on_in_env_cannot_be_turned_off_and_on_is_refused_by_the_policy(panel):
    refused = _refused(panel, PQ, True, receipt=_receipt(panel))
    assert refused.status_code == 400 and "no post-quantum wrap level is usable" in refused.detail
    assert reg.check_bounds(reg.spec_for(PQ), False, SimpleNamespace(crypto_require_pq_for_new_vaults=True)) == (
        "crypto_require_pq_for_new_vaults cannot be off: the deployment keeps it on "
        "(CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS in .env)")


@pytest.mark.parametrize("lock", [KDF, cp.GROUP, "*"])
def test_a_lock_wins_over_the_panel_and_over_a_value_stored_before_it(panel, lock):
    assert _put(panel, KDF, 700000, receipt=_receipt(panel))["status"] == "applied"
    panel.settings.settings_locked_keys = lock
    refused = _refused(panel, KDF, 800000, receipt=_receipt(panel))
    assert refused.status_code == 400 and refused.detail == (
        "crypto_envelope_kdf_cost is locked by the deployment (SETTINGS_LOCKED_KEYS)")
    assert reg.resolve(KDF) == 600000
    [row] = reg.describe([KDF])
    assert (row["source"], row["locked"], row["stored"]) == (reg.SOURCE_LOCKED, True, None)


@pytest.mark.parametrize("key", [k for k in cp.KEYS if k not in cp.EDITABLE])
def test_a_setting_only_env_sets_is_refused_before_anything_is_asked(panel, key):
    refused = _refused(panel, key, SPECS[key].default)
    assert refused.status_code == 400 and refused.detail == f"{key} is set by the deployment, not in the panel"
    assert _written(panel) == (0, 0, 0)
    assert panel.db.query(OtpCode).count() == 0


def test_the_page_lists_each_with_its_floor_and_where_it_is_set(panel):
    panel.settings.settings_locked_keys = cp.PROFILE
    out = routes.get_managed_settings(current_user=panel.admin, db=panel.db)
    rows = {row["key"]: row for row in out["settings"] if row["group"] == cp.GROUP}
    assert list(rows) == list(cp.KEYS)
    assert {key for key, row in rows.items() if row["editable"] == reg.ADMIN} == set(cp.EDITABLE)
    assert (rows[KDF]["floor"], rows[KDF]["floor_env"], rows[KDF]["max"]) == (600000, "CRYPTO_ENVELOPE_KDF_COST",
                                                                              cp.KDF_COST_MAX)
    assert (rows[cp.PROFILE]["source"], rows[cp.PROFILE]["locked"]) == (reg.SOURCE_LOCKED, True)
    assert all(row["env"] == key.upper() for key, row in rows.items())
    # Every row says whether the panel can change it now, and in this build it can change each of them. The
    # post-quantum switch still says that it is recorded only, for as long as nothing reads the policy.
    assert all("unavailable" in row for row in out["settings"])
    assert [key for key, row in rows.items() if row["unavailable"]] == []
    assert cp.IN_EFFECT or cp._LATER in rows[PQ]["help"]


def test_without_a_usable_post_quantum_level_the_page_shows_the_switch_read_only_with_the_reason(panel, monkeypatch):
    monkeypatch.setattr(cp, "REGISTRY", _registry_without_post_quantum())
    out = routes.get_managed_settings(current_user=panel.admin, db=panel.db)
    assert {row["key"]: row["unavailable"] for row in out["settings"] if row["unavailable"]} == {
        PQ: cp.require_pq_unavailable()}


def test_the_switch_shown_read_only_is_still_refused_by_the_route(panel, monkeypatch):
    """The page draws it without a field, but a save sent to the route anyway is refused as before, and nothing
    is written."""
    monkeypatch.setattr(cp, "REGISTRY", _registry_without_post_quantum())
    [row] = reg.describe([PQ])
    assert row["unavailable"]
    refused = _refused(panel, PQ, True, receipt=_receipt(panel))
    assert refused.status_code == 400 and "no post-quantum wrap level is usable" in refused.detail
    assert _written(panel) == (0, 0, 0)


# --------------------------------------------------------------------------- the boot contract

def test_the_boot_contract_refuses_to_start_while_no_route_guards_the_key(monkeypatch):
    assert fixed_step_up.contract_problems() == []
    api._assert_step_up_boot_contract()
    monkeypatch.setattr(fixed_step_up, "GUARDED", set(fixed_step_up.GUARDED) - {STEP_UP})
    assert fixed_step_up.contract_problems() == [f"fixed step-ups no route guards: ['{STEP_UP}']"]
    with pytest.raises(RuntimeError, match=STEP_UP):
        api._assert_step_up_boot_contract()
