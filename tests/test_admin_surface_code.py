"""The second factor at the administration on demand (app/services/sign_in.py, app/core/admin_run.py), through the
ASGI app against an in-memory database, with the process serving the admin surface of an on-demand deployment and
a run of its own.

A wrong code counts against the pending sign-in it was typed at and nothing else: it arms no lock on the account,
from the address it came from or from any, so the next sign-in from that address is taken by the password as before.
Offline."""
import types
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from test_passkey_second_factor import Harness as StepHarness, _call_h
from test_passkey_sign_in import _api, _user

pytestmark = pytest.mark.unit

PASSWORD = "pw"


def _run(minutes=30):
    from app.core import admin_run
    now = datetime.now(timezone.utc)
    return admin_run.Run(id=uuid.uuid4().hex, until=(now + timedelta(minutes=minutes)).replace(microsecond=0),
                         boot="b" * 32, run_dir="/nowhere")


class Administration:
    """The sign-in harness on the administration on demand: the second-factor rules read from the settings and the
    account (as the server reads them), the password checked by the real service with its lockouts stood in for, and
    every call that would count a failed sign-in against the account, or arm a lock on it, recorded."""

    def __init__(self, monkeypatch, users, *, surface="admin", mfa_mode="optional"):
        from app.core import admin_run, security, sign_in_lockout, surfaces
        from app.core.config import settings
        from app.core.models import SystemSetting
        from app.services import auth_service as A
        S = _api()
        in_effect, effective = S._login_second_factor_in_effect, S._second_factor_effective
        self.h = h = StepHarness(monkeypatch, users)
        self.S, self.db, self.users = S, h.db, users
        # The caller's session as a sign-in at the password form reads it (a web session of its own).
        h.session.temp_credential_id, h.session.channel = None, None
        monkeypatch.setattr(S, "_login_second_factor_in_effect", in_effect)
        monkeypatch.setattr(S, "_second_factor_effective", effective)
        h.db.rows_of(SystemSetting).append(types.SimpleNamespace(key="global", value={"mfa_mode": mfa_mode}))
        # The deployment and the process.
        monkeypatch.setattr(settings, "admin_surface", "on_demand")
        monkeypatch.setattr(surfaces, "_declared", None)
        monkeypatch.setattr(admin_run, "_current", None)
        monkeypatch.setattr(admin_run, "_stop_reason", None)
        monkeypatch.setattr(admin_run, "_record_closed", False)
        surfaces.serve_as(surfaces.ADMIN if surface == "admin" else surfaces.USER)
        admin_run.serve(_run())
        # The password: the account's is "pw".
        monkeypatch.setattr(security, "verify_password", lambda plain, hashed: plain == PASSWORD and hashed == "x")
        monkeypatch.setattr(A, "verify_password", lambda plain, hashed: plain == PASSWORD and hashed == "x")
        # The memory store has no advisory lock and no lockout rows: the lockouts' writes are stood in for, and
        # whatever would count a failure against the account or arm a lock on it is recorded.
        self.armed = []
        for name in ("take_turn", "end_administrators_open_locks", "clear_after_success"):
            monkeypatch.setattr(sign_in_lockout, name, lambda *a, **k: None)
        monkeypatch.setattr(sign_in_lockout, "release_expired", lambda *a, **k: 0)
        monkeypatch.setattr(sign_in_lockout, "phantom_attempt", lambda *a, **k: None)
        monkeypatch.setattr(sign_in_lockout, "record_failure",
                            lambda db, user, address, **kw: self.armed.append(("record_failure", address)) or [])
        monkeypatch.setattr(sign_in_lockout, "phantom_failure",
                            lambda identifier, address, **kw: self.armed.append(("phantom_failure", address)))

    def authenticator(self, user, *, method="totp"):
        """An active authenticator app for ``user``, its seed sealed as the server seals it: the seed."""
        from app.core import second_factor as sf
        from app.core.models import SecondFactorEnrollment
        from app.core.security import encrypt_secret
        seed = sf.generate_totp_secret()
        row = types.SimpleNamespace(id=uuid.uuid4(), user_id=user.id, method=method, status="active",
                                    secret_enc=encrypt_secret(seed) if method == "totp" else None,
                                    last_used_step=0, last_used_at=None, created_at=datetime.utcnow(),
                                    confirmed_at=datetime.utcnow())
        self.db.rows_of(SecondFactorEnrollment).append(row)
        return seed

    def login(self, username, password=PASSWORD, headers=None):
        return _call_h(self.S, "POST", "/auth/login", {"username": username, "password": password}, headers)

    def code(self, body, method, code):
        return _call_h(self.S, "POST", "/auth/second-factor/verify", {"method": method, "code": code},
                       {"Authorization": f"Bearer {body['pre_auth_token']}"})

    def counted(self):
        """What counted a failed sign-in against an account: the service's own count, the background record, and
        the lockouts' arming."""
        return list(self.h.counted) + list(self.h.monitor) + list(self.armed)


def _pending(db):
    from app.core.models import PendingLogin
    return db.rows_of(PendingLogin)


# --------------------------------------------------------------------------- a wrong code and the address's lock

def test_a_wrong_code_arms_no_lock(monkeypatch):
    from app.services import sign_in
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    a.authenticator(root)
    status, held = a.login("root")
    assert status == 200 and held["stage"] == sign_in.STAGE_SECOND_FACTOR and held["access_token"] is None, held
    (pending,) = _pending(a.db)
    for n in range(1, sign_in.MAX_PENDING_ATTEMPTS + 1):
        status, out = a.code(held, "totp", "000000")
        assert status == 401, out
        assert pending.attempts == n
    assert pending.consumed_at is not None, "the last wrong code spent the pending sign-in"
    status, out = a.code(held, "totp", "000000")
    assert status == 401 and "start again" in out["detail"], out
    assert a.counted() == [], "a wrong code counts only against the pending sign-in it was typed at"
    # The account's next sign-in from the same address is taken by the password, as before: no lock stands.
    status, again = a.login("root")
    assert status == 200 and again["stage"] == sign_in.STAGE_SECOND_FACTOR and again["access_token"] is None, again
    assert again["pre_auth_token"] != held["pre_auth_token"] and len(_pending(a.db)) == 2
    # The control: a wrong password from that address is counted against the account, where a lock is armed.
    status, out = a.login("root", password="wrong")
    assert status == 401 and a.h.counted == ["root"], out
