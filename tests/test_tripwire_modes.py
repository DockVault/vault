"""Each detector's mode (app/core/tripwire.py): off, observe or block, a setting of the settings registry.

Each detector of tripwire.MODE_DETECTORS has its setting on Settings, Activity and records, observe by default, an
advanced setting that SETTINGS_LOCKED_KEYS can lock at its .env value. ``tripwire.mode(detector_id)`` reads it. Block
is not available in this release: the panel refuses it with the reason and records the attempt, a .env line that sets
it stops the start, and a stored value of it is never in force. A change asks for the fixed step-up
``admin.detection.write`` through PUT /settings/managed/{key}, which a receipt for another action, no receipt and a
temporary credential do not pass; the boot contract pairs that key with the route's guard. A change is told to
every administrator as one of what the detectors do, with its own notice and email. The setting is in the app's
configuration, .env.example and dockvault.py alike. Offline, on a throwaway SQLite database.
"""
import importlib.util
import re
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import managed_settings_router as routes  # noqa: E402
from app.core import audit_catalog, fixed_step_up, otp_service, setting_changes, tripwire  # noqa: E402
from app.core import audit_integrity  # noqa: E402
from app.core import database  # noqa: E402
from app.core import second_factor as sf  # noqa: E402
from app.core import second_factor_actions as acts  # noqa: E402
from app.core import second_factor_policy as pol  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.core.models import (AuditLog, ManagedSetting, ManagedSettingChange, OtpCode, RoleEnum,  # noqa: E402
                             SecondFactorAction, SecondFactorEnrollment, SecondFactorRecoveryCode, User)

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
DETECTION = "admin.detection.write"
IDS = tuple(tripwire.MODE_DETECTORS)
KEYS = tuple(tripwire.mode_key(i) for i in IDS)
ENVS = tuple(key.upper() for key in KEYS)
KEY = KEYS[0]


@pytest.fixture
def deployment(monkeypatch):
    """The deployment's settings as .env gives them, which a test changes, and no stored value."""
    settings = reg._deployment_settings()
    monkeypatch.setattr(reg, "_cache", reg._Cache())
    monkeypatch.setattr(settings, "settings_locked_keys", "", raising=False)
    for key in KEYS:
        monkeypatch.setattr(settings, key, "observe", raising=False)
    return settings


def _store(key, value, version=1):
    reg._cache.rows = {**reg._cache.rows, key: (value, version)}


# --------------------------------------------------------------------------- the settings

def test_two_detectors_have_a_mode_each_one_setting_on_the_records_page():
    assert IDS == ("response_hit", "decoy_presented")
    assert tripwire.MODES == ("off", "observe", "block") and tripwire.DEFAULT_MODE == "observe"
    specs = {spec.key: spec for spec in reg.all_specs() if spec.group == tripwire.MODE_GROUP}
    assert set(specs) == set(KEYS) == {"tripwire_mode_response_hit", "tripwire_mode_decoy_presented"}
    for detector_id in IDS:
        spec = specs[tripwire.mode_key(detector_id)]
        assert (spec.kind, spec.choices, spec.default, spec.env) == ("enum", tripwire.MODES, "observe", spec.key)
        assert (spec.editable, spec.lockable, spec.reduction) == (reg.ADMIN, True, None)
        assert (spec.level, spec.page, spec.since, spec.step_up) == (reg.ADVANCED, reg.MANAGED_PAGE, "0.38.1",
                                                                      DETECTION)
        assert spec.label == tripwire.MODE_DETECTORS[detector_id][0]
        assert "block is not available in this release" in spec.help and spec.key.upper() in spec.help
    # Not a setting the audit log's integrity chain records: a change of one is saved and told as any other.
    from app.core import audit_chain_policy
    assert not set(KEYS) & set(audit_chain_policy.chain_setting_keys())


def test_the_default_is_observe(deployment):
    for detector_id, key in zip(IDS, KEYS):
        assert tripwire.mode(detector_id) == "observe"
        (row,) = reg.describe([key])
        assert (row["value"], row["source"], row["locked"]) == ("observe", reg.SOURCE_DEFAULT, False)


def test_env_sets_the_mode_and_an_administrators_value_replaces_it(deployment):
    deployment.tripwire_mode_response_hit = "off"
    assert tripwire.mode("response_hit") == "off" and tripwire.mode("decoy_presented") == "observe"
    _store(KEY, "observe")
    assert tripwire.mode("response_hit") == "observe"
    _store(KEY, "off", 2)
    deployment.tripwire_mode_response_hit = "observe"
    assert tripwire.mode("response_hit") == "off"


@pytest.mark.parametrize("lock", [KEY, "tripwire", "*", "audit_hot_days, TRIPWIRE"])
def test_a_lock_in_env_wins_over_the_administrators_value(deployment, lock):
    deployment.settings_locked_keys = lock
    _store(KEY, "off")
    assert tripwire.mode("response_hit") == "observe"                  # the .env value, not the stored one
    (row,) = reg.describe([KEY])
    assert (row["value"], row["source"], row["locked"], row["stored"]) == ("observe", reg.SOURCE_LOCKED, True, None)
    deployment.tripwire_mode_response_hit = "off"
    _store(KEY, "observe", 2)
    assert tripwire.mode("response_hit") == "off"
    assert routes.refusal(reg.spec_for(KEY), "observe") == f"{KEY} is locked by the deployment (SETTINGS_LOCKED_KEYS)"


def test_a_lock_of_another_key_or_group_leaves_the_mode_to_the_administrators(deployment):
    deployment.settings_locked_keys = f"audit_hot_days, {KEYS[1]}"
    _store(KEY, "off")
    assert tripwire.mode("response_hit") == "off"
    assert routes.refusal(reg.spec_for(KEY), "observe") is None


# --------------------------------------------------------------------------- block, refused in this release

def test_block_is_refused_with_a_plain_reason():
    spec = reg.spec_for(KEY)
    assert reg.check_value(spec, "block") == tripwire.BLOCK_REFUSED
    assert tripwire.BLOCK_REFUSED.startswith("block is not available in this release: ")
    for value in ("off", "observe"):
        assert reg.check_value(spec, value) is None
    assert reg.check_value(spec, "enforce") == f"{KEY} must be one of off, observe, block"


def test_block_in_env_stops_the_start_naming_the_line_and_is_never_in_force(deployment):
    assert reg.check_contract(deployment) == []
    deployment.tripwire_mode_decoy_presented = "block"
    problems = reg.check_contract(deployment)
    assert problems == [f"TRIPWIRE_MODE_DECOY_PRESENTED is not valid ({tripwire.BLOCK_REFUSED})"]
    assert tripwire.mode("decoy_presented") == "observe"
    deployment.settings_locked_keys = "*"
    assert tripwire.mode("decoy_presented") == "observe"


def test_a_stored_block_is_never_in_force(deployment):
    _store(KEY, "block")
    assert tripwire.mode("response_hit") == "observe"
    deployment.tripwire_mode_response_hit = "off"
    assert tripwire.mode("response_hit") == "off"


def test_mode_never_says_block_whatever_the_copy_holds(deployment, monkeypatch):
    monkeypatch.setattr(reg, "resolve", lambda key: "block")
    assert tripwire.mode("response_hit") == "observe"


def test_a_detector_without_a_mode_raises_in_a_test_run_and_is_observed_otherwise(deployment, monkeypatch):
    for detector_id in ("no_such_detector", None, 7):
        with pytest.raises(tripwire.UnknownDetector):
            tripwire.mode(detector_id)
    monkeypatch.setattr(tripwire, "_strict", lambda: False)
    assert tripwire.mode("no_such_detector") == "observe"

    def broken(key):
        raise RuntimeError("no copy")

    monkeypatch.setattr(reg, "resolve", broken)
    assert tripwire.mode("response_hit") == "observe"


def test_a_copy_that_cannot_be_read_raises_in_a_test_run(deployment, monkeypatch):
    def broken(key):
        raise RuntimeError("no copy")

    monkeypatch.setattr(reg, "resolve", broken)
    with pytest.raises(RuntimeError, match="no copy"):
        tripwire.mode("response_hit")


# --------------------------------------------------------------------------- the route

@pytest.fixture
def db(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'modes.db'}")
        # A copy of each table with SQLite's spelling of "now" where Postgres's is the default.
        copies = sa.MetaData()
        for model in (User, AuditLog, ManagedSetting, ManagedSettingChange, OtpCode, SecondFactorAction,
                      SecondFactorEnrollment, SecondFactorRecoveryCode):
            table = model.__table__.to_metadata(copies)
            for column in table.columns:
                if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                    column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
        copies.create_all(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        monkeypatch.setattr(otp_service, "_resolve_redis", lambda redis: None)
        from app.core import rate_limiter
        monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
        monkeypatch.setattr(api, "_current_session_hash", lambda request: request.headers.get("x-test-session"))
        yield session
        session.close()
        engine.dispose()


def _admin(db, name="ada"):
    user = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=RoleEnum.ADMIN,
                is_active=True, is_locked=False)
    db.add(user)
    db.commit()
    return user


def _request(receipt=None, session="session-1"):
    headers = [(b"x-test-session", session.encode())]
    if receipt:
        headers.append((b"x-second-factor", receipt.encode()))
    return Request({"type": "http", "method": "PUT", "path": f"/settings/managed/{KEY}", "headers": headers,
                    "client": ("127.0.0.1", 50000), "query_string": b""})


def _receipt(db, user, action, session="session-1"):
    return sf.issue_step_up_receipt(db, user_id=user.id, action=action, session_hash=session)


def _put(db, user, value, request=None, key=KEY):
    return routes.put_managed_setting(key, routes.ManagedValue(value=value), request=request or _request(),
                                      current_user=user, db=db)


def _refused(fn, *args, **kw):
    with pytest.raises(HTTPException) as refused:
        fn(*args, **kw)
    return refused.value


def _written(db):
    return (db.query(ManagedSetting).count(), db.query(ManagedSettingChange).count(),
            db.query(AuditLog).filter(AuditLog.action != tripwire.MODE_REFUSED_ACTION).count())


def _refusals(db):
    return db.query(AuditLog).filter(AuditLog.action == tripwire.MODE_REFUSED_ACTION).all()


@pytest.fixture
def busy(monkeypatch):
    """Past the step-up, the change meets a busy chain (409) and is not made: what a passed step-up reaches."""
    class Busy:
        def __enter__(self):
            raise audit_integrity.ChainBusy()

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(routes.chain_seals, "change_transaction", lambda bind: Busy())


def test_a_change_of_a_mode_asks_for_the_detection_step_up_and_nothing_else_passes(deployment, db, busy):
    ada = _admin(db)
    # No receipt.
    refused = _refused(_put, db, ada, "off")
    assert refused.status_code == 403
    assert (refused.detail["action"], refused.detail["reason"]) == (DETECTION, "step_up_required")
    assert refused.detail["methods"] == ["password"]
    # A receipt for another action: the Records page's own, of the same policy, and one of the matrix.
    for other in (reg.MANAGED_STEP_UP, "admin.audit_privacy.write", "admin.settings.write"):
        refused = _refused(_put, db, ada, "off", _request(_receipt(db, ada, other)))
        assert refused.status_code == 403 and refused.detail["action"] == DETECTION, other
    # The right receipt earned in another session.
    refused = _refused(_put, db, ada, "off", _request(_receipt(db, ada, DETECTION, "session-2")))
    assert refused.status_code == 403 and refused.detail["action"] == DETECTION
    # A temporary credential, with a receipt of its own session for the right action.
    receipt = _receipt(db, ada, DETECTION)
    ada._is_temp_session = True
    refused = _refused(_put, db, ada, "off", _request(receipt))
    assert refused.status_code == 403 and "temporary credential" in refused.detail
    ada._is_temp_session = False
    assert _written(db) == (0, 0, 0) and _refusals(db) == []
    # The right receipt, in its session, passes the step-up and reaches the change (here a busy chain).
    refused = _refused(_put, db, ada, "off", _request(receipt))
    assert refused.status_code == 409 and refused.detail.startswith("Busy, retry")


def test_the_route_asks_the_records_settings_for_their_own_key_still(deployment, db, busy):
    ada = _admin(db)
    refused = _refused(_put, db, ada, None, key="audit_hot_days")
    assert refused.status_code == 403 and refused.detail["action"] == reg.MANAGED_STEP_UP
    refused = _refused(_put, db, ada, None, _request(_receipt(db, ada, DETECTION)), key="audit_hot_days")
    assert refused.status_code == 403 and refused.detail["action"] == reg.MANAGED_STEP_UP


def test_block_is_refused_by_the_route_with_its_reason_and_the_refusal_is_recorded(deployment, db, monkeypatch):
    asked = []
    monkeypatch.setattr(fixed_step_up, "enforce", lambda db_, user, request, action: asked.append(action))
    ada = _admin(db)
    refused = _refused(_put, db, ada, "block")
    assert (refused.status_code, refused.detail) == (400, tripwire.BLOCK_REFUSED)
    assert asked == [] and _written(db) == (0, 0, 0)
    (row,) = _refusals(db)
    assert (row.username, row.status, row.resource_type, row.resource_id) == ("ada", "failure", "setting", KEY)
    assert row.details == {"key": KEY, "new": "block", "reason": tripwire.BLOCK_REFUSED}
    assert reg.resolve(KEY) == "observe"
    # Locked, block is refused for the lock, and recorded all the same.
    deployment.settings_locked_keys = "tripwire"
    refused = _refused(_put, db, ada, "block", key=KEYS[1])
    assert refused.detail == f"{KEYS[1]} is locked by the deployment (SETTINGS_LOCKED_KEYS)"
    assert [(r.resource_id, r.details["reason"]) for r in _refusals(db)] == [
        (KEY, tripwire.BLOCK_REFUSED), (KEYS[1], refused.detail)]


def test_no_other_refusal_is_recorded(deployment, db, monkeypatch):
    monkeypatch.setattr(fixed_step_up, "enforce", lambda db_, user, request, action: None)
    ada = _admin(db)
    assert _refused(_put, db, ada, "enforce").status_code == 400
    assert _refused(_put, db, ada, True).status_code == 400
    assert _refused(_put, db, ada, "block", key="audit_hot_days").status_code == 400
    deployment.settings_locked_keys = "*"
    assert _refused(_put, db, ada, "off").status_code == 400
    assert _refusals(db) == [] and _written(db) == (0, 0, 0)


def test_a_refusal_that_cannot_be_recorded_is_refused_all_the_same(deployment, db, monkeypatch):
    def failing(db_, spec, value, why, user):
        raise RuntimeError("no record")

    monkeypatch.setattr(setting_changes, "REFUSAL_RECORDERS", [failing, *setting_changes.REFUSAL_RECORDERS])
    ada = _admin(db)
    refused = _refused(_put, db, ada, "block")
    assert (refused.status_code, refused.detail) == (400, tripwire.BLOCK_REFUSED)
    assert len(_refusals(db)) == 1                     # the next recorder still wrote its row


def test_the_refusal_is_recorded_once_by_the_one_recorder():
    assert setting_changes.REFUSAL_RECORDERS.count(tripwire.record_refused_mode) == 1
    tripwire._register_modes()
    assert setting_changes.REFUSAL_RECORDERS.count(tripwire.record_refused_mode) == 1


def test_the_refusal_is_a_catalogued_security_action():
    entry = audit_catalog.lookup(tripwire.MODE_REFUSED_ACTION)
    assert (entry.category, entry.label) == ("security", "Detector set to block refused")


# --------------------------------------------------------------------------- the step-up and the boot contract

def test_the_detection_step_up_is_fixed_asks_for_the_password_every_time_and_is_paired_at_boot(monkeypatch):
    assert acts.FIXED_STEP_UP_ACTIONS[DETECTION] == ("Change what the vault's detectors do",
                                                      pol.POLICY_PASSWORD_ALWAYS)
    assert DETECTION not in acts.ACTION_KEYS and tripwire.MODE_STEP_UP == DETECTION
    assert DETECTION in routes.STEP_UPS and routes._GUARDS[DETECTION].action == DETECTION
    assert DETECTION in fixed_step_up.GUARDED
    assert fixed_step_up.contract_problems() == []
    api._assert_step_up_boot_contract()
    # Without the route's guard, the boot contract refuses to start.
    monkeypatch.setattr(fixed_step_up, "GUARDED", fixed_step_up.GUARDED - {DETECTION})
    assert fixed_step_up.contract_problems() == [f"fixed step-ups no route guards: ['{DETECTION}']"]
    with pytest.raises(RuntimeError, match=re.escape(DETECTION)):
        api._assert_step_up_boot_contract()


# --------------------------------------------------------------------------- config, .env.example and dockvault.py

@pytest.fixture(scope="module")
def dv():
    spec = importlib.util.spec_from_file_location("dockvault_detection_modes", ROOT / "dockvault.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _example():
    return (ROOT / ".env.example").read_text(encoding="utf-8")


def test_each_mode_is_a_setting_of_the_app_documented_once_with_its_default_and_kept_by_the_tool(dv):
    fields = Settings.model_fields
    example = _example()
    for key, env in zip(KEYS, ENVS):
        assert fields[key].default == "observe", key
        assert example.count(f"\n# {env}=observe\n") == 1, env
        assert not re.search(rf"^{env}=", example, re.M), env
    assert dv.DETECTION_ENV_KEYS == ENVS
    detection = example.split("# Detection (ADVANCED).", 1)[1]
    assert "block, which this release does not offer: a line that sets block stops the start" in " ".join(
        line.lstrip("# ") for line in detection.splitlines()[:6])
    locks = " ".join(line.strip().lstrip("#").strip() for line in
                     example.split("# SETTINGS_LOCKED_KEYS=", 1)[1].split("# LOG_TOKEN_PEPPER=", 1)[0].splitlines())
    assert (f"The group tripwire (or each key by name: {KEYS[0]}, {KEYS[1]}) holds each detector's mode at its "
            "TRIPWIRE_MODE_* value") in " ".join(locks.split())


def test_a_fresh_volume_set_keeps_the_modes_as_the_old_env_set_them(dv, monkeypatch):
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)

    def lines(old):
        return dv.build_env_lines({**dv.new_set_config(old, "prefix-1", "dep-1"), "server_name": "localhost"})

    old = {ENVS[0]: "off", ENVS[1]: "observe"}
    written = dv.parse_env("\n".join(lines(old)))
    assert {env: written.get(env) for env in ENVS} == old
    one = dv.parse_env("\n".join(lines({ENVS[1]: "off"})))
    assert one.get(ENVS[1]) == "off" and ENVS[0] not in one
    assert not [line for line in lines({}) if line.split("=", 1)[0] in ENVS]


# --------------------------------------------------------------------------- the page

def test_the_records_page_draws_the_modes_in_their_group_as_a_choice():
    script = (ROOT / "static" / "js" / "settings-retention.js").read_text(encoding="utf-8")
    assert "['tripwire', 'Detection']" in script
    enum = script.split("if (row.kind === 'enum') {", 1)[1].split("return list;", 1)[0]
    assert "el('select', 'form-control retention-choice')" in enum and "row.choices" in enum
    assert "if (row.kind === 'enum') return field.value;" in script


# --------------------------------------------------------------------------- telling the administrators

@pytest.fixture
def told(monkeypatch):
    """Every active administrator (one), and what each is told: notices and emails as they would be sent."""
    seen = {"notices": [], "emails": []}
    admin = SimpleNamespace(id=uuid.uuid4(), email="alice@example.com", username="alice")

    class Query:
        def filter(self, *a):
            return self

        def all(self):
            return [admin]

    class Db:
        def query(self, *a):
            return Query()

    @contextmanager
    def ctx():
        yield Db()

    monkeypatch.setattr(database, "get_db_context", ctx)
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **k: seen[
        "notices"].append((ntype, title, body, target)))
    monkeypatch.setattr(api, "_fire_action_email_bulk", lambda db, key, recipients, ctx=None: seen["emails"].append(
        (key, recipients, ctx)))
    return seen


def test_a_change_of_a_mode_is_told_as_what_the_detectors_do(told):
    setting_changes.announce(setting_changes.CHANGED_AT_ONCE, {"key": KEY, "old": "observe", "new": "off"}, "alice")
    ((ntype, title, body, target),) = told["notices"]
    assert (ntype, target) == ("detection_change", "#settings")
    assert title == "What a detector does was changed"
    assert body == "alice changed “Decoy value in a response” from observe to off."
    ((key, recipients, ctx),) = told["emails"]
    assert key == "detection_change" and recipients == [("alice@example.com", "alice")]
    assert ctx["change"] == body and ctx["by"] == "alice"


def test_the_other_kinds_are_told_as_before(told):
    for key in ("webauthn_mode", "admin_access_networks", "audit_max_days"):
        setting_changes.announce(setting_changes.CHANGED_AT_ONCE, {"key": key, "old": None, "new": None}, "bob")
    assert [(n[0], n[3]) for n in told["notices"]] == [("sign_in_policy_change", "#settings/signin"),
                                                       ("admin_access_change", "#settings/security"),
                                                       ("retention_change", "#settings")]
    assert [e[0] for e in told["emails"]] == ["sign_in_policy_change", "admin_access_change", "retention_change"]


def test_the_email_is_a_system_email_that_carries_what_changed():
    from app.core import email_actions
    spec = email_actions.SPEC_BY_KEY["detection_change"]
    assert (spec["category"], spec["name"]) == (email_actions.SYSTEM, "What the detectors do")
    body = spec["default_body_html"]
    for token in ("{{action.change}}", "{{action.when}}", "{{action.by}}"):
        assert token in body
    assert "Settings, Activity and records" in body and "how long records are kept" not in body
    assert ("A detector that is off no longer records or reports what it watches for. A detection marked expected "
            "is still recorded, but no longer raises an alert. If you did not expect this, check Settings, Activity "
            "and records at once.") in body
    assert email_actions._fallback_body_if_missing_required_token(email_actions.SYSTEM, "<p>Hi</p>", spec) == body
