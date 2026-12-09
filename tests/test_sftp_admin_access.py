"""ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS judge an SFTP session as they judge a web request.

An administrator who signs in over SFTP from outside a set list works as a user there: no administrator power applies
to any operation of the session, to the account the session signed in with (also where its work leaves the
operation's context), nor to any account an operation reads again from the database. The rule is the one in force at
each operation, judged by the address the connection came from; a session names no host, so a list of host names
leaves no SFTP session administrator power. Inside the lists, and with both lists empty, nothing changes.

These run the real connection handler over a real loopback connection, a real paramiko client signing in with a
password; the database, the password check and the audit log are stand-ins, and an operation of the session (a
directory listing) is replaced by a probe that reads the principal as every operation does and records what the
checks say.
"""
from __future__ import annotations

import contextvars
import socket
import threading
import time
import types
import uuid
from contextlib import contextmanager

import paramiko
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import admin_access, config  # noqa: E402
from app.core.admin_power import acts_as_admin, administration_served_here  # noqa: E402
from app.core.models import RoleEnum  # noqa: E402
from app.sftp import sftp_server as S  # noqa: E402

pytestmark = pytest.mark.unit

INSIDE, OUTSIDE = "192.0.2.10", "203.0.113.9"
PASSWORD = "Sftp-Admin-Access-1"


@pytest.fixture
def host_key(tmp_path):
    from app.sftp.host_key import generate_ed25519_host_key, load_host_key
    path = tmp_path / "host_key"
    generate_ed25519_host_key(path)
    return load_host_key(path)


def _account(role=RoleEnum.ADMIN):
    return types.SimpleNamespace(id=uuid.uuid4(), username="ada", role=role, is_active=True, is_locked=False,
                                 locked_until=None, sftp_enabled=True, sftp_password_auth=True)


class _Query:
    def __init__(self, found):
        self.found = found

    def filter(self, *_a, **_k):
        return self

    def first(self):
        return self.found

    def all(self):
        return []

    def update(self, *_a, **_k):
        return 0


class _DB:
    def __init__(self, account):
        self.account = account

    def query(self, entity, *_more):
        from app.core.models import User
        return _Query(self.account if entity is User else None)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


def _checks(principal):
    """What the checks every operation asks say: of the session's principal in the operation, of the same principal
    with the operation's context left behind (an empty one), of an administrator's account read again from the
    database (it carries no mark of its own), and whether the administration is served to the operation."""
    fresh = types.SimpleNamespace(role=RoleEnum.ADMIN)
    return {"principal": acts_as_admin(principal),
            "principal_elsewhere": contextvars.Context().run(acts_as_admin, principal),
            "read_again": acts_as_admin(fresh),
            "served": administration_served_here()}


@pytest.fixture
def session(monkeypatch, host_key):
    """Sign an administrator in over SFTP from ``peer`` and list the root ``times`` times (``between`` runs between
    two listings): what the checks said at each listing, and when the session ended."""
    from app.services import sso_freshness
    account = _account()
    monkeypatch.setattr(config.settings, "sftp_auth_grace_seconds", 5)
    monkeypatch.setattr(S, "_connection_admission", S._ConnectionAdmission(0, 0))

    @contextmanager
    def db_context():
        yield _DB(account)

    class Auth:
        def __init__(self, db):
            pass

        def authenticate_user(self, username, password, ip, **_kw):
            if username != account.username or password != PASSWORD:
                raise ValueError("wrong password")
            return account, "session-" + uuid.uuid4().hex

    class Audit:
        def __init__(self, db):
            pass

        def log_login_success(self, *_a, **_k):
            pass

        def log_login_failure(self, *_a, **_k):
            pass

    monkeypatch.setattr(S, "get_db_context", db_context)
    monkeypatch.setattr(S, "AuthService", Auth)
    monkeypatch.setattr(S, "AuditLogger", Audit)
    monkeypatch.setattr(S, "_user_requires_temp_cred_for_sftp", lambda *a, **k: False)
    monkeypatch.setattr(sso_freshness, "closes_a_connection", lambda *a, **k: False)
    monkeypatch.setattr(S.SFTPServerInterface, "_check_session_valid", lambda self: True)
    seen, ended = [], []

    def listing(self, path):
        with S.get_db_context() as db:
            principal = self._load_principal(db)
        assert principal is not None, "the session's principal was refused"
        seen.append(_checks(principal))
        return []
    monkeypatch.setattr(S.SFTPServerInterface, "list_folder", listing)

    def session_ended(self):
        self._session_over = True
        ended.append({"read_again": acts_as_admin(types.SimpleNamespace(role=RoleEnum.ADMIN)),
                      "served": administration_served_here()})
    monkeypatch.setattr(S.SFTPServerInterface, "session_ended", session_ended)

    def run(peer, times=1, between=None):
        seen.clear()
        ended.clear()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client_end = socket.create_connection(listener.getsockname())
        server_end, _ = listener.accept()
        listener.close()
        handler = threading.Thread(target=S.handle_sftp_client, args=(server_end, (peer, 40000), host_key),
                                   daemon=True)
        handler.start()
        transport = paramiko.Transport(client_end)
        try:
            transport.start_client(timeout=15)
            transport.auth_password(account.username, PASSWORD)
            sftp = paramiko.SFTPClient.from_transport(transport)
            for turn in range(times):
                if turn and between is not None:
                    between()
                sftp.listdir("/")
            sftp.close()
        finally:
            transport.close()
            handler.join(timeout=20)
            client_end.close()
        assert not handler.is_alive(), "the connection was never closed"
        deadline = time.monotonic() + 10
        while not ended and time.monotonic() < deadline:
            time.sleep(0.05)
        return list(seen), list(ended)
    return run


@pytest.fixture
def lists(monkeypatch):
    def set_lists(networks="", hosts=""):
        monkeypatch.setattr(config.settings, "admin_allowed_networks", networks)
        monkeypatch.setattr(config.settings, "admin_allowed_hosts", hosts)
    set_lists()
    return set_lists


NO_POWER = {"principal": False, "principal_elsewhere": False, "read_again": False, "served": False}
POWER = {"principal": True, "principal_elsewhere": True, "read_again": True, "served": True}


def test_an_administrator_signed_in_over_sftp_from_outside_a_set_list_works_as_a_user(session, lists):
    lists(networks="192.0.2.0/24")
    seen, ended = session(OUTSIDE)
    assert seen == [NO_POWER], "from outside the networks no administrator power applies to the session"
    assert ended == [{"read_again": False, "served": False}], "nor to the work done when the session ends"


def test_inside_the_list_and_with_no_list_the_session_keeps_administrator_power(session, lists):
    lists(networks="192.0.2.0/24")
    assert session(INSIDE)[0] == [POWER]
    lists()
    assert session(OUTSIDE)[0] == [POWER], "with both lists empty nothing changes, as before them"


def test_a_list_of_host_names_leaves_no_sftp_session_administrator_power(session, lists):
    """A session names no host, as a request without a Host header names none: outside every list of host names."""
    lists(hosts="admin.example.com")
    assert session(INSIDE)[0] == [NO_POWER]


def test_each_operation_is_judged_by_the_rule_in_force_then(session, lists):
    """A list set while the session is open applies from its next operation, as a narrowing applies to the next
    request at the web address."""
    lists()
    seen, _ = session(OUTSIDE, times=2, between=lambda: lists(networks="192.0.2.0/24"))
    assert seen == [POWER, NO_POWER]


# --- the rule itself -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("networks, hosts, address, reason", [
    ("", "", OUTSIDE, None), ("", "", None, None),
    ("192.0.2.0/24", "", INSIDE, None), ("192.0.2.0/24", "", OUTSIDE, admin_access.NETWORK),
    ("192.0.2.0/24", "", None, admin_access.NETWORK), ("192.0.2.0/24", "", "not an address", admin_access.NETWORK),
    ("", "admin.example.com", INSIDE, admin_access.HOST),
    ("192.0.2.0/24", "admin.example.com", INSIDE, admin_access.HOST)])
def test_a_connection_that_names_no_host_is_judged_by_the_rule_as_a_request_without_a_host_is(
        lists, monkeypatch, networks, hosts, address, reason):
    monkeypatch.setattr(admin_access, "_gateways", lambda: ())
    lists(networks=networks, hosts=hosts)
    assert admin_access.peer_refusal(address) == reason
    with admin_access.judged_as(address) as said:
        assert said == reason and admin_access.request_refused() is (reason is not None)
    assert not admin_access.request_refused(), "the mark comes off after"


def test_a_rule_that_cannot_be_worked_out_leaves_the_connection_outside(lists, monkeypatch):
    lists(networks="192.0.2.0/24")

    def broken():
        raise RuntimeError("no rule")
    monkeypatch.setattr(admin_access, "rule", broken)
    assert admin_access.peer_refusal(INSIDE) == admin_access.NETWORK


def test_inside_the_rule_a_mark_already_in_force_stays(lists):
    lists(networks="192.0.2.0/24")
    with admin_access.judged_as(OUTSIDE):
        with admin_access.judged_as(INSIDE) as said:
            assert said is None and admin_access.request_refused()
        assert admin_access.request_refused()
    assert not admin_access.request_refused()
