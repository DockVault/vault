"""A vault that keeps no addresses (KEEP_NO_ADDRESSES, app/core/addresses.py), offline.

Three parts:
- what one place decides: what may be written down, and the stand-in a count is kept under;
- the keys of the stand-ins: new every day, the one before for an hour more, never written, and the same in the web
  process and those that ask it over its socket;
- the source, read: a new reader of an address that goes round the module fails here, with a control that proves the
  reading finds one.

tests/test_keep_no_addresses_live.py looks for the addresses themselves in a vault that ran a day's use.
"""
import ast
import os
import pathlib
import socket
import stat
import subprocess
import sys
import threading
import time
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
    monkeypatch.setattr(addresses, "time", SimpleNamespace(monotonic=lambda: now.at, sleep=lambda _s: None,
                                                              time=lambda: 1_800_000_000 + now.at))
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


def test_the_web_process_knows_since_when_it_has_the_oldest_of_its_keys(on, clock, monkeypatch):
    assert addresses.oldest_key_made() is None, "another process does not know"
    monkeypatch.setattr(addresses, "_made_here", True)
    first = addresses.time.time()
    assert addresses.throttle_subject(V4) and addresses.oldest_key_made() == first
    clock.at += addresses.KEY_SECONDS + 5
    second = addresses.time.time()
    assert addresses.oldest_key_made() == first, "the one before is known for an hour more"
    clock.at += addresses.KEY_GRACE_SECONDS
    assert addresses.oldest_key_made() == second
    clock.at += 9 * addresses.KEY_SECONDS             # nobody looked for days
    assert addresses.oldest_key_made() == addresses.time.time()


def test_no_key_is_written_or_said(on, capsys):
    addresses.throttle_subject(V4)
    key = bytes(addresses._held.current)
    said = "".join(capsys.readouterr())
    for text in (said, repr(addresses._held), str(vars(settings)), str(dict(os.environ))):
        assert key.hex() not in text and repr(key) not in text
    assert [p for p in on.rglob("*") if p.is_file()] == []


unix_only = pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform == "win32",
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


def test_the_other_processes_have_the_new_key_as_soon_as_it_is_made(on, clock, monkeypatch):
    """They ask again every half a minute, and at once when the day of the key they hold is over: a place the web
    process has just locked out would otherwise try on over SFTP until they next asked."""
    maker = addresses._Ring(clock.at, left=100.0)
    asked = []

    def ask(now):
        asked.append(now)
        maker.turn(now)
        return addresses._Ring(now, maker.current, maker.until - now, maker.previous, maker.previous_until - now)
    monkeypatch.setattr(addresses, "_ask", ask)
    monkeypatch.setattr(addresses, "_following", True)

    def as_the_maker_counts():
        maker.turn(clock.at)
        return addresses._stand_in(maker.current, addresses._source(V4))
    first = addresses.throttle_subject(V4)
    assert first == as_the_maker_counts() and len(asked) == 1
    clock.at += 95                                    # asked again, and then not for 30 s, were it not for the change
    assert addresses.throttle_subject(V4) == first and len(asked) == 2
    clock.at += 4
    assert addresses.throttle_subject(V4) == first and len(asked) == 2
    clock.at += 2                                     # the web process has a new key for one second
    assert addresses.throttle_subjects(V4) == [as_the_maker_counts(), first]
    assert first != as_the_maker_counts() and len(asked) == 3
    assert addresses.throttle_subject(V4) and len(asked) == 3, "asked at every question"


def test_the_key_before_stays_for_its_hour_when_the_web_process_does_not_answer_at_the_change(on, clock, monkeypatch):
    """The SFTP server then makes a key of its own. A place locked out a minute ago is still known."""
    answers = [addresses._Ring(clock.at, left=100.0)]
    monkeypatch.setattr(addresses, "_ask", lambda now: answers.pop() if answers else None)
    monkeypatch.setattr(addresses, "_following", True)
    before = addresses.throttle_subject(V4)
    clock.at += 101
    today, known = addresses.throttle_subjects(V4)
    assert known == before != today and addresses.is_bound_to(before, V4)
    clock.at += addresses.KEY_GRACE_SECONDS
    assert addresses.throttle_subjects(V4) == [today]


@unix_only
def test_an_answer_that_dribbles_in_holds_nobody_up(on):
    """The half second is for the whole answer, not for each byte of it."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(addresses.socket_path()))
    listener.listen(1)

    def dribble():
        line, _ = listener.accept()
        with line:
            for byte in addresses._MAGIC + bytes(12):
                try:
                    line.sendall(bytes([byte]))
                except OSError:                       # the one who asked went away
                    return
                time.sleep(0.2)
    answering = threading.Thread(target=dribble, daemon=True)
    answering.start()
    began = time.monotonic()
    try:
        assert addresses._ask(began) is None
        assert time.monotonic() - began < 2 * addresses.ASK_TIMEOUT_SECONDS
    finally:
        answering.join(5)
        listener.close()


def test_an_answer_whose_time_ends_on_its_way_is_asked_for_again(on, clock, monkeypatch):
    keys = [addresses._Ring(0.0), addresses._Ring(0.0)]
    answers = [addresses._Ring(clock.at, keys[0].current, 0.0), addresses._Ring(clock.at, keys[1].current, 50.0)]
    monkeypatch.setattr(addresses, "_ask", lambda now: answers.pop(0))
    monkeypatch.setattr(addresses, "_following", True)
    assert addresses.throttle_subject(V4) == addresses._stand_in(keys[0].current, V4)
    assert addresses.throttle_subject(V4) == addresses._stand_in(keys[1].current, V4) and answers == []


def _called_in(path, function):
    """The calls ``function`` makes by name, in the order they stand in the source."""
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    (it,) = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == function]
    calls = sorted((n for n in ast.walk(it) if isinstance(n, ast.Call)), key=lambda n: (n.lineno, n.col_offset))
    names = [(ast.unparse(n.func), ast.unparse(n.args[0]) if n.args else "") for n in calls]
    return [f"{name}({first})" if name == "asyncio.to_thread" else name for name, first in names]


@pytest.mark.parametrize("path, function, in_this_order", [
    ("app/api/api_server.py", "lifespan", ["initialize_runtime", "init_db", "_drop_the_places_of_an_earlier_start",
                                           "addresses.serve", "_record_whether_addresses_are_kept",
                                           "asyncio.to_thread(audit_integrity.read_at_start)",
                                           "_say_how_far_the_addresses_have_gone"]),
    ("app/api/api_server.py", "_on_demand_administration_lifespan", ["initialize_runtime", "addresses.follow"]),
    ("app/sftp/sftp_server.py", "start_sftp_server", ["initialize_runtime", "addresses.follow"]),
], ids=["the web process", "the administration on demand", "the SFTP server"])
def test_each_process_makes_or_follows_the_keys_as_it_starts(path, function, in_this_order):
    """Without these calls nothing else would fail: a quiet process would keep a key for longer than its day, and the
    Users page would show locks by place of an earlier start. The web process drops those before it gives a new key
    out, or it would drop what an SFTP server counted under that one meanwhile. It says how far the addresses stored
    before have gone once it has read the audit log's chain, which knows of a restore."""
    called = [name for name in _called_in(path, function) if name in in_this_order]
    assert called == in_this_order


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
_KEYS = {"client", "x-forwarded-for", "x-real-ip", "forwarded", "peername"}

COUNTED_IN_MEMORY = "open connections, counted in memory"
HANDED_ON = "hands it to throttle_subject"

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
    ("app/core/rate_limiter.py", "RateLimitMiddleware._get_client_identifier"): HANDED_ON,
    ("app/core/request_guard.py", "_source"): COUNTED_IN_MEMORY,
    ("app/core/request_guard.py", "Door.connection_made"): COUNTED_IN_MEMORY,
    ("app/core/websocket_guard.py", "connect_source"): HANDED_ON,
    ("app/core/response_tripwire.py", "_socket_address"): "gives what address_for_record gives",
    ("app/sftp/sftp_server.py", "_ConnectionAdmission.admit"): COUNTED_IN_MEMORY,
    ("app/sftp/sftp_server.py", "_ConnectionAdmission.authenticated"): COUNTED_IN_MEMORY,
    ("app/sftp/sftp_server.py", "_ConnectionAdmission.release"): COUNTED_IN_MEMORY,
    ("app/sftp/sftp_server.py", "_MessageSFTPServer._process"): "the networks administrator power applies from",
    ("app/sftp/sftp_server.py", "_MessageSFTPServer.finish_subsystem"): "the same",
    ("app/sftp/sftp_server.py", "SFTPServer.__init__"): "keeps the address apart from what may be written down",
    # An attribute named client that is no request's: the connection to an identity provider, or to the media server.
    ("app/core/media_server.py", "_Https"): "the vault's own connection outward",
    ("app/core/media_server.py", "_Https.connect"): "the vault's own connection outward",
    ("app/core/media_server.py", "_request"): "the vault's own connection outward",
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
                reads = name in _CALLS or (name in ("get", "get_extra_info") and isinstance(first, ast.Constant)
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


def _stores_named(source: str) -> set:
    """What ``source`` names of the places that outlive a connection: the cache, the counts kept in it, the database."""
    named = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            named |= {part for name in [getattr(node, "module", None) or "", *(a.name for a in node.names)]
                      for part in name.split(".")}
        elif isinstance(node, (ast.Name, ast.Attribute)):
            named.add(getattr(node, "id", getattr(node, "attr", None)))
    return {n for n in named if any(word in n.lower() for word in ("redis", "rate_limit", "session", "sqlalchemy"))}


def test_what_is_said_of_a_reader_is_so():
    """One that counts "in memory" names no store in its module (the SFTP server's in its class), and one that hands
    the address to throttle_subject calls it and reads it nowhere else."""
    for (label, where), what in READERS.items():
        source = (ROOT / label).read_text(encoding="utf-8")
        tree = ast.parse(source)
        if what == COUNTED_IN_MEMORY:
            owner = where.partition(".")[0]
            held = next((n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == owner), None)
            text = source if held is None or label.endswith("request_guard.py") else ast.get_source_segment(source, held)
            assert _stores_named(text) == set(), (label, where)
        elif what == HANDED_ON:
            function = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                            and n.name == where.rpartition(".")[2])
            handed = {id(inner) for n in ast.walk(function) if isinstance(n, ast.Call)
                      and getattr(n.func, "id", getattr(n.func, "attr", "")) == "throttle_subject"
                      for inner in ast.walk(n)}
            reads = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                     and getattr(n.func, "id", getattr(n.func, "attr", "")) in _CALLS]
            assert reads and all(id(n) in handed for n in reads), (label, where)
    # The control: the limit on WebSocket connects is a count in the cache, and its module says so. It also reads whether
    # a call's connection came with a session (the cookie, and this process's memory).
    assert _stores_named((ROOT / "app/core/websocket_guard.py").read_text(encoding="utf-8")) == {
        "rate_limiter", "check_rate_limit", "_has_a_session", "session_cookie", "session_id"}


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
def i(raw): return raw.get_extra_info("peername")[0]
'''
    assert set(_readers(control)) == {"a", "b", "C.d", "e", "f", "g", "i"}


@pytest.mark.parametrize("client", [V4, V6], ids=["IPv4", "IPv6"])
def test_an_opened_websocket_is_counted_in_the_cache_under_a_stand_in(on, monkeypatch, client):
    """The limit on WebSocket connects is a count in the cache, on the web address and on the administration alike."""
    from app.core import rate_limiter as limits, websocket_guard as guard
    counted = []

    def count(identifier, *a, prefix, **k):
        counted.append(f"{prefix}:{identifier}")
        return True, 1, 0
    monkeypatch.setattr(limits.rate_limiter, "check_rate_limit", count)
    scope = {"type": "websocket", "path": "/ws/monitor", "headers": [], "client": (client, 5)}
    assert guard.connect_allowed(guard.connect_source(scope)) is True
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    assert guard.connect_allowed(guard.connect_source(scope)) is True
    in_the_mode, as_shipped = (key.partition("ip:")[2] for key in counted)
    assert addresses.is_stand_in(in_the_mode), "a client's address in the cache of a vault that keeps none"
    assert as_shipped == {V4: V4, V6: "2001:db8:aa:bb::/64"}[client]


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
