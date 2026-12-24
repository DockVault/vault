"""A vault that keeps no addresses (KEEP_NO_ADDRESSES, app/core/addresses.py), offline.

Three parts:
- what one place decides: what may be written down, and the stand-in a count is kept under;
- the keys of the stand-ins: new every day, the one before for an hour more, never written, and the same in the web
  process and those that ask it over its socket;
- the source, read: a new reader of an address that goes round the module fails here, with a control that proves the
  reading finds one.

tests/live/test_keep_no_addresses.py looks for the addresses themselves in a vault that ran a day's use.
"""
import ast
import os
import pathlib
import stat
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import addresses, net_utils  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = pathlib.Path(__file__).resolve().parents[1]
V4, V6 = "203.0.113.77", "2001:db8:aa:bb::1"
V6_SAME, V6_OTHER = "2001:db8:aa:bb:ffff::9", "2001:db8:aa:bc::1"


@pytest.fixture
def fresh(monkeypatch, tmp_path):
    """The module as a process begins with it: no key, nobody asked. The socket's directory is the test's own."""
    for name, value in (("_held", None), ("_made_here", False), ("_asked_for", False), ("_ask_after", 0.0),
                        ("_said", False), ("_following", False)):
        monkeypatch.setattr(addresses, name, value)
    monkeypatch.setattr(settings, "sftp_host_key_path", str(tmp_path / "host_key"))
    token = net_utils.set_client_ip(None)
    yield tmp_path
    net_utils.reset_client_ip(token)


@pytest.fixture
def off(fresh, monkeypatch):
    """As shipped."""
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    return fresh


@pytest.fixture
def on(fresh, monkeypatch):
    """KEEP_NO_ADDRESSES=true."""
    monkeypatch.setattr(settings, "keep_no_addresses", True)
    return fresh


# --------------------------------------------------------------------------------------------------
# The place that decides
# --------------------------------------------------------------------------------------------------

def test_as_shipped_an_address_is_written_and_counted_as_before(off):
    assert settings.__class__.model_fields["keep_no_addresses"].default is False
    assert addresses.address_for_record(V4) == V4 and addresses.address_for_record(None) is None
    net_utils.set_client_ip(V6)
    assert addresses.current_address_for_record() == V6
    assert addresses.throttle_subject(V4) == V4
    assert addresses.throttle_subject(V6) == "2001:db8:aa:bb::/64" == addresses.throttle_subjects(V6)[0]
    assert addresses.throttle_subject(None) == "unknown"                  # never the request's: as before
    assert addresses.place_to_bind(V6) == V6 and addresses.is_bound_to(V6, V6)
    assert not addresses.is_bound_to(V6, V6_SAME)


def test_the_setting_writes_no_address_and_counts_under_a_stand_in(on):
    assert addresses.address_for_record(V4) is None
    net_utils.set_client_ip(V4)
    assert addresses.current_address_for_record() is None
    subject = addresses.throttle_subject(None)                            # what a caller holds of it is None
    assert addresses.is_stand_in(subject) and subject == addresses.throttle_subject(V4)
    assert V4 not in subject
    # An address a caller still holds wins over the request's; a whole /64 is one place, the next one another.
    assert addresses.throttle_subject(V6) == addresses.throttle_subject(V6_SAME) != subject
    assert addresses.throttle_subject(V6_OTHER) != addresses.throttle_subject(V6)
    assert addresses.throttle_subject("::ffff:" + V4) == subject
    # A stand-in is never written as an address, nor stood in for again.
    assert addresses.address_for_record(subject) is None
    assert addresses.throttle_subject(subject) == subject
    net_utils.set_client_ip(None)
    assert addresses.throttle_subject(None) == "unknown"


def test_a_stand_in_a_vault_made_is_no_address_once_it_keeps_them_again(on, monkeypatch):
    stand_in = addresses.throttle_subject(V4)
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    assert addresses.address_for_record(stand_in) is None


def test_a_column_of_addresses_takes_none(on, monkeypatch):
    from app.core import models as m
    columns = [(m.ActiveSession.__table__.c.ip_address, ""),
               (m.ReceiverUploadSession.__table__.c.client_ip, None), (m.SecurityRecord.__table__.c.address, None),
               (m.SecurityAlert.__table__.c.ip_address, None), (m.PendingLogin.__table__.c.client_ip, None)]
    for column, empty in columns:
        assert isinstance(column.type, addresses.ClientAddress), column
        assert column.nullable == (empty is None), column
        assert column.type.process_bind_param(V4, None) == empty
        assert "CHAR" in str(column.type.compile()).upper()
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    for column, _empty in columns:
        assert column.type.process_bind_param(V4, None) == V4
        assert column.type.process_bind_param(None, None) is None


def test_every_column_that_holds_an_address_is_of_the_type():
    """A new column named as those are is one of them, or is said here to hold none."""
    import re
    from app.core.models import Base
    counts = {"rate_limit_records.identifier", "sign_in_lockouts.source", "sign_in_phantoms.key"}   # subjects
    # The audit log's own rows (app/core/audit_privacy.py writes them), and the table of its levels.
    levels = {"audit_logs.ip_address", "audit_privacy_policies.ip"}
    found = {f"{t.name}.{c.name}" for t in Base.metadata.tables.values() for c in t.columns
             if re.search(r"(^|_)(ip|ip_address|client_ip|address|remote_ip|peer)$", c.name)
             and not isinstance(c.type, addresses.ClientAddress)}
    assert found - counts == levels, "a column for an address: make it ClientAddress (app/core/addresses.py)"


# --------------------------------------------------------------------------------------------------
# The keys
# --------------------------------------------------------------------------------------------------

@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(at=1000.0)
    monkeypatch.setattr(addresses, "time", SimpleNamespace(monotonic=lambda: now.at, sleep=lambda _s: None))
    return now


def test_a_key_lasts_a_day_and_the_one_before_an_hour_more(on, clock, monkeypatch):
    monkeypatch.setattr(addresses, "_made_here", True)
    first = addresses.throttle_subject(V4)
    clock.at += addresses.KEY_SECONDS - 1
    assert addresses.throttle_subjects(V4) == [first]
    clock.at += 2
    second, before = addresses.throttle_subjects(V4)
    assert before == first != second == addresses.throttle_subject(V4)
    assert addresses.is_bound_to(first, V4)                               # a download begun before the change
    dropped = addresses._held.previous
    clock.at += addresses.KEY_GRACE_SECONDS
    assert addresses.throttle_subjects(V4) == [second] and not addresses.is_bound_to(first, V4)
    assert bytes(dropped) == bytes(addresses.KEY_BYTES)                   # overwritten, not only let go
    # Nobody asked for days: neither key is left.
    clock.at += 3 * addresses.KEY_SECONDS
    assert len(addresses.throttle_subjects(V4)) == 1 and second not in addresses.throttle_subjects(V4)


def test_no_key_is_written_or_said(on, capsys):
    addresses.throttle_subject(V4)
    key = bytes(addresses._held.current)
    said = "".join(capsys.readouterr())
    for text in (said, repr(addresses._held), str(vars(settings)), str(dict(os.environ))):
        assert key.hex() not in text and repr(key) not in text
    assert [p for p in on.rglob("*") if p.is_file()] == []


unix_only = pytest.mark.skipif(not hasattr(__import__("socket"), "AF_UNIX") or sys.platform == "win32",
                               reason="the vault runs on Linux: its processes share the keys over a Unix socket")


@unix_only
def test_the_other_processes_get_the_web_processs_keys(on, monkeypatch):
    assert addresses.serve() is True and addresses.serve() is True
    mine = addresses.throttle_subject(V4)
    path = addresses.socket_path()
    assert path.parent == on and stat.S_ISSOCK(path.stat().st_mode)
    assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0, "only the account the vault runs as may ask"
    given = addresses._ask(0.0)
    assert bytes(given.current) == bytes(addresses._held.current) and 0 < given.until <= addresses.KEY_SECONDS
    # Another process, as the SFTP server and the administration on demand are: the same place, the same name.
    program = ("from _bare_api_env import set_bare_api_env; set_bare_api_env()\n"
               "from app.core.config import initialize_runtime; initialize_runtime(interactive=False)\n"
               "from app.core import addresses\n"
               f"print(addresses.throttle_subject({V4!r}), addresses._asked_for)")
    env = {**os.environ, "KEEP_NO_ADDRESSES": "true", "SFTP_HOST_KEY_PATH": str(on / "host_key"),
           "PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT / "tests")])}
    other = subprocess.run([sys.executable, "-c", program], cwd=str(ROOT), env=env, capture_output=True, text=True,
                           timeout=60)
    assert other.stdout.split() == [mine, "True"], (other.stdout, other.stderr[-400:])
    assert bytes(addresses._held.current).hex() not in other.stdout + other.stderr


@unix_only
def test_a_process_with_nobody_to_ask_counts_under_a_key_of_its_own_and_says_so_once(on, monkeypatch, capsys):
    one = addresses.throttle_subject(V4)
    assert addresses.is_stand_in(one) and addresses.throttle_subject(V4) == one
    monkeypatch.setattr(addresses, "_ask_after", 0.0)
    assert addresses.throttle_subject(V4) == one
    assert "".join(capsys.readouterr()).count("addresses.key.own") == 1
    # The web process is there now: from the next question on, the same places are counted.
    keys = addresses._Ring(0.0)
    monkeypatch.setattr(addresses, "_ask", lambda now: addresses._Ring(now, keys.current))
    monkeypatch.setattr(addresses, "_ask_after", 0.0)
    assert addresses.throttle_subject(V4) != one


def test_nothing_starts_where_addresses_are_kept(off):
    before = threading.active_count()
    addresses.follow()
    assert addresses.serve() is False
    assert threading.active_count() == before and addresses._held is None
    assert not addresses.socket_path().exists()


# --------------------------------------------------------------------------------------------------
# The source
# --------------------------------------------------------------------------------------------------

# What reads a client's address, by call or by attribute.
_CALLS = {"client_ip", "current_client_ip", "source_of", "getpeername", "_peer"}
_ATTRIBUTES = {"client", "live_address"}
_KEYS = {"client", "x-forwarded-for", "x-real-ip", "forwarded"}

# Each reader of an address there is, by (file, function), and what it does with it. None of them writes it down.
READERS = {
    ("app/core/addresses.py", "current_address_for_record"): "decides",
    ("app/core/addresses.py", "throttle_subject"): "decides",
    ("app/core/addresses.py", "throttle_subjects"): "decides",
    ("app/core/addresses.py", "_source"): "decides",
    ("app/core/net_utils.py", "client_ip"): "works out the address of a request behind trusted proxies",
    ("app/core/net_utils.py", "forwarded_for_chain"): "the same",
    ("app/api/api_server.py", "ClientIPMiddleware.__call__"): "puts it where the request's code can ask addresses.py",
    ("app/api/api_server.py", "get_client_ip"): "gives what address_for_record gives",
    ("app/api/api_server.py", "_external_scheme"): "is the peer a trusted proxy",
    ("app/core/session_cookie.py", "is_https"): "is the peer a trusted proxy",
    ("app/core/session_cookie.py", "_note_a_cookie_without_secure"): "the start's advice, which names none in the mode",
    ("app/core/admin_access.py", "_address"): "the networks the administration answers; its row asks address_for_record",
    ("app/core/rate_limiter.py", "RateLimitMiddleware._get_client_identifier"): "hands it to throttle_subject",
    ("app/core/request_guard.py", "_source"): "open connections, counted in memory",
    ("app/core/websocket_guard.py", "connect_source"): "open connections, counted in memory",
    ("app/core/response_tripwire.py", "_socket_address"): "gives what address_for_record gives",
    ("app/sftp/sftp_server.py", "_ConnectionAdmission.admit"): "open connections, counted in memory",
    ("app/sftp/sftp_server.py", "_ConnectionAdmission.authenticated"): "the same",
    ("app/sftp/sftp_server.py", "_ConnectionAdmission.release"): "the same",
    ("app/sftp/sftp_server.py", "_MessageSFTPServer._process"): "the networks administrator power applies from",
    ("app/sftp/sftp_server.py", "_MessageSFTPServer.finish_subsystem"): "the same",
    ("app/sftp/sftp_server.py", "SFTPServer.__init__"): "keeps the address apart from what may be written down",
    # An attribute named client that is no request's: the connection to an identity provider.
    ("app/services/oidc_client.py", "_DeadlineConnection"): "the vault's own connection outward",
    ("app/services/oidc_client.py", "_DeadlineConnection.connect"): "the vault's own connection outward",
    ("app/services/oidc_client.py", "fetch_json"): "the vault's own connection outward",
}


def _readers(source: str) -> dict:
    """{function: [lines]} of what reads a client's address in ``source``."""
    found = {}

    def visit(node, where):
        for child in ast.iter_child_nodes(node):
            inside, reads = where, False
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inside = f"{where}.{child.name}" if where else child.name
            elif isinstance(child, ast.Call):
                name = getattr(child.func, "id", getattr(child.func, "attr", None))
                first = child.args[0] if child.args else None
                reads = name in _CALLS or (name == "get" and isinstance(first, ast.Constant)
                                           and str(first.value).lower() in _KEYS)
            elif isinstance(child, ast.Attribute):
                reads = child.attr in _ATTRIBUTES
            elif isinstance(child, ast.Subscript):
                reads = isinstance(child.slice, ast.Constant) and str(child.slice.value).lower() in _KEYS
            if reads:
                found.setdefault(where, []).append(child.lineno)
            visit(child, inside)

    visit(ast.parse(source), "")
    return found


def test_every_reader_of_an_address_is_known():
    """A record, a counter, a line of a log or a mail takes its address from get_client_ip (a request's), from
    current_address_for_record() or address_for_record(), and a stored count from throttle_subject: each None or a
    stand-in in a vault that keeps no addresses. Code that needs the address itself is listed here with what for."""
    found = {}
    for path in [*sorted((ROOT / "app").rglob("*.py")), ROOT / "run_combined.py"]:
        label = path.relative_to(ROOT).as_posix()
        for where, lines in _readers(path.read_text(encoding="utf-8")).items():
            found[(label, where)] = lines
    new = {f"{label}:{lines} {where}" for (label, where), lines in found.items() if (label, where) not in READERS}
    assert not new, ("a new reader of a client's address. What is written down goes through address_for_record, a "
                     "stored count through throttle_subject (app/core/addresses.py); one that only needs it for the "
                     f"request is added to READERS with what for: {sorted(new)}")
    gone = set(READERS) - set(found)
    assert not gone, f"no longer read an address: take them out of READERS: {sorted(gone)}"


def test_the_reading_finds_an_address_taken_past_the_module():
    control = '''
def a(request): return request.client.host
def b(request): return net_utils.client_ip(request)
class C:
    def d(self): return self.sock.getpeername()
def e(headers): return headers.get("X-Forwarded-For")
def f(scope): return scope["client"][0]
def g(ip): return f"k:{source_of(ip)}"
def h(request): return get_client_ip(request), throttle_subject(None), self.client_address
'''
    assert set(_readers(control)) == {"a", "b", "C.d", "e", "f", "g"}


def test_the_two_answers_the_rest_of_the_code_asks_are_none_in_the_mode(on, monkeypatch):
    """get_client_ip and the SFTP connection's client_address, which records are made from, and the logs' line."""
    from starlette.requests import Request
    from app.api import api_server
    from app.core import log_redaction
    from app.sftp import sftp_server
    request = Request({"type": "http", "method": "GET", "path": "/x", "headers": [], "query_string": b"",
                       "client": (V4, 5), "server": ("t", 80), "scheme": "http"})
    connection = sftp_server.SFTPServer(V4)
    assert api_server.get_client_ip(request) is None and net_utils.client_ip(request) == V4
    assert (connection.client_address, connection.live_address) == (None, V4)
    assert log_redaction._client_shown(V4 + ":5") == "-"
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    connection = sftp_server.SFTPServer(V4)
    assert api_server.get_client_ip(request) == V4 == connection.client_address
    assert log_redaction._client_shown(V4 + ":5") == V4 + ":5"
