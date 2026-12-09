"""Settings, Security: an administrator narrows ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS, never widens them.

The two settings (app/core/admin_access_settings.py) are lists in the settings registry, checked by their spelling
alone; the gate (app/core/admin_access.py) applies them together with the .env lists, so a request must be inside
every list that is not empty. A save (app/api/admin_access_router.py) is refused before its step-up when an entry is
outside .env or ALLOWED_HOSTS, or when the rule it makes would keep out the administrator saving it; a save that
clears a list never is. Every administrator is told, with an email of its own. The server's operator clears the
narrowing from the host, lock or no lock (app/core/host_operator.py). Offline: raw ASGI, a throwaway SQLite
database where one is needed.
"""
import ipaddress
import json
import tempfile
import types
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as api  # noqa: E402
from app.api import admin_access_router as router  # noqa: E402
from app.api import managed_settings_router as managed  # noqa: E402
from app.core import admin_access  # noqa: E402
from app.core import admin_access_settings as aas  # noqa: E402
from app.core import setting_changes as sc  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
NETWORKS, HOSTS = aas.NETWORKS, aas.HOSTS
GATEWAY = ipaddress.ip_address("172.17.0.1")


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    """No .env lists, no lock, an empty copy of the registry, nothing the rule worked out before, and no gateway:
    each test sets what it is about."""
    reg.all_specs()
    for name in ("admin_allowed_networks", "admin_allowed_hosts", "settings_locked_keys"):
        monkeypatch.setattr(settings, name, "")
    monkeypatch.setattr(reg, "_cache", reg._Cache())
    for name in ("_composed", "_last_good", "_said"):
        monkeypatch.setattr(admin_access, name, None)
    monkeypatch.setattr(admin_access, "_gateways", lambda: ())
    monkeypatch.setattr(admin_access, "record", lambda *a: True)


def _stored(**values):
    """This process's copy holds ``values`` (key -> stored list): a new copy object, as a refresh makes."""
    reg._cache.rows = {key: (value, version) for version, (key, value) in enumerate(values.items(), start=1)}


def _env(networks="", hosts="", locked=""):
    """The .env lists and SETTINGS_LOCKED_KEYS (put back after the test by ``clean``)."""
    settings.admin_allowed_networks = networks
    settings.admin_allowed_hosts = hosts
    settings.settings_locked_keys = locked


# --------------------------------------------------------------------------- the two settings

def test_the_two_settings_are_lists_on_the_security_page_that_narrow_nothing_by_default():
    assert "app.core.admin_access_settings" in reg.SPEC_MODULES
    specs = {s.key: s for s in reg.all_specs() if s.group == aas.GROUP}
    assert set(specs) == set(aas.KEYS) == {"admin_access_networks", "admin_access_hosts"}
    for spec in specs.values():
        assert (spec.kind, spec.default, spec.env, spec.editable, spec.lockable) == ("list", [], None, reg.ADMIN, True)
        assert (spec.page, spec.since, spec.level, spec.reduction) == ("security", "0.37.0", reg.ADVANCED, None)
        assert spec.label and "never widen" in spec.help and aas.HOST_CLEAR in spec.help
        assert reg.check_value(spec, spec.default) is None
    assert aas.HOST_CLEAR == "python -m app.core.host_operator clear-admin-access --confirm clear-admin-access"
    # Never the .env names: a stored value would then stand in for the .env list, which widens it.
    assert reg.spec_for("admin_allowed_networks") is None and reg.spec_for("admin_allowed_hosts") is None
    assert (aas.GROUP, aas.PAGE, aas.SINCE, aas.MAX_ENTRIES) == ("admin_access", "security", "0.37.0", 64)


def test_the_contract_stays_clean_whatever_env_lists():
    candidate = Settings(admin_allowed_networks="10.0.0.0/8, 2001:db8::/32", admin_allowed_hosts="admin.example.com",
                         allowed_hosts="admin.example.com")
    assert [p for p in reg.check_contract(candidate) if "admin_access" in p] == []


@pytest.mark.parametrize("key, value", [
    (NETWORKS, []), (NETWORKS, ["192.0.2.10"]), (NETWORKS, ["192.0.2.0/24", "2001:db8::/32", "2001:db8::5"]),
    (HOSTS, []), (HOSTS, ["admin.example.com"]), (HOSTS, ["*.ops.example.org", "admin.example.com"])])
def test_what_the_settings_take(key, value):
    assert reg.check_value(reg.spec_for(key), value) is None


@pytest.mark.parametrize("key, value, said", [
    (NETWORKS, ["nonsense"], "is not an address or a range"),
    (NETWORKS, ["192.0.2.10/32"], "is written '192.0.2.10' here"),
    (NETWORKS, ["2001:DB8::/32"], "is written '2001:db8::/32' here"),
    (NETWORKS, [" 192.0.2.10"], "is written '192.0.2.10' here"),
    (NETWORKS, ["10.0.0.1/8"], "has host bits set"),
    (NETWORKS, ["fe80::1%eth0"], "names an interface"),
    (NETWORKS, ["192.0.2.10", "192.0.2.10"], "is listed twice"),
    (NETWORKS, [f"10.0.{i}.0/24" for i in range(65)], "At most 64 networks"),
    (NETWORKS, ["1" * 254], "longer than 253"),
    (NETWORKS, "192.0.2.10", "must be a list of text values"),
    (HOSTS, ["Admin.example.com"], "is written 'admin.example.com' here"),
    (HOSTS, ["admin.example.com."], "is written 'admin.example.com' here"),
    (HOSTS, ["admin.example.com:443"], "is written 'admin.example.com' here"),
    (HOSTS, ["*"], "leave the list empty for that"),
    (HOSTS, ["10.0.0.1"], "list addresses among the networks instead"),
    (HOSTS, ["a.example.com", "a.example.com"], "is listed twice"),
    (HOSTS, [f"h{i}.example.com" for i in range(65)], "At most 64 host names")])
def test_what_the_settings_refuse_by_their_spelling(key, value, said):
    why = reg.check_value(reg.spec_for(key), value)
    assert why is not None and said in why, why
    assert "ADMIN_ALLOWED" not in why


def test_a_stored_value_is_judged_by_its_spelling_alone_never_by_env(monkeypatch):
    """A stored value that fails the check is ignored by the registry: compared with .env, the whole narrowing
    would drop without a word whenever .env changed. Outside .env it still reads, and stays in force (where the
    gate's AND keeps it from widening anything)."""
    _env(networks="192.0.2.0/24", hosts="admin.example.com")
    monkeypatch.setattr(settings, "allowed_hosts", "vault.example.com")
    assert reg.check_value(reg.spec_for(NETWORKS), ["198.51.100.0/24"]) is None
    assert reg.check_value(reg.spec_for(HOSTS), ["other.example.org"]) is None
    _stored(**{NETWORKS: ["198.51.100.0/24"], HOSTS: ["other.example.org"]})
    assert reg.resolve(NETWORKS) == ["198.51.100.0/24"] and reg.resolve(HOSTS) == ["other.example.org"]


def test_the_route_writes_each_entry_in_one_spelling_once_and_in_order():
    assert aas.canonical(NETWORKS, [" 192.0.2.10 ", "2001:DB8::/32", "192.0.2.10/32", "10.0.0.0/8", "::1"]) == [
        "10.0.0.0/8", "192.0.2.10", "::1", "2001:db8::/32"]
    assert aas.canonical(HOSTS, ["Admin.Example.COM.", "admin.example.com:8443", "*.Ops.example.org"]) == [
        "*.ops.example.org", "admin.example.com"]
    # An entry that does not read is kept, last, so the check refuses it with its reason.
    assert aas.canonical(NETWORKS, ["nonsense", "192.0.2.10"]) == ["192.0.2.10", "nonsense"]
    assert aas.canonical(NETWORKS, None) is None and aas.canonical(NETWORKS, "x") == "x"
    assert aas.canonical(NETWORKS, [1]) == [1]
    # An empty list is no narrowing, as null is: one value, so clearing what is clear changes nothing.
    assert aas.canonical(NETWORKS, []) is None and aas.canonical(HOSTS, []) is None
    # What it writes is always what the check takes, so a saved value is never ignored as invalid.
    for key, value in ((NETWORKS, ["2001:DB8::1/128", "192.0.2.0/24", "192.0.2.0/24"]), (HOSTS, ["A.b.C.", "*.x.org"])):
        assert reg.check_value(reg.spec_for(key), aas.canonical(key, value)) is None
    assert aas.canonical_network("192.0.2.10/32") == ("192.0.2.10", None)
    assert aas.canonical_host("Admin.Example.COM:443") == ("admin.example.com", None)


# --------------------------------------------------------------------------- the guards of a save

@pytest.fixture
def deployment(monkeypatch):
    def set_(networks="", hosts="", allowed_hosts=""):
        _env(networks=networks, hosts=hosts)
        monkeypatch.setattr(settings, "allowed_hosts", allowed_hosts)
    return set_


@pytest.mark.parametrize("value", [["198.51.100.0/24"], ["192.0.0.0/16"], ["2001:db8::/32"],
                                   ["192.0.2.0/25", "198.51.100.7"]])
def test_a_network_outside_a_non_empty_env_list_is_refused(deployment, value):
    deployment(networks="192.0.2.0/24")
    why = aas.save_refusal(NETWORKS, value, address="192.0.2.10", host="vault.example.com")
    assert why is not None and "is outside ADMIN_ALLOWED_NETWORKS (192.0.2.0/24)" in why and "never widen" in why


def test_networks_inside_env_or_with_no_env_list_are_taken(deployment):
    deployment(networks="192.0.2.0/24, 2001:db8::/32")
    assert aas.save_refusal(NETWORKS, ["192.0.2.0/25", "2001:db8:1::/48"], address="192.0.2.10", host="") is None
    deployment()
    assert aas.save_refusal(NETWORKS, ["198.51.100.0/24"], address="198.51.100.7", host="") is None


@pytest.mark.parametrize("value, refused", [
    (["example.com"], True), (["other.org"], True), (["a.example.com"], False), (["*.a.example.com"], False),
    (["*.example.com"], False), (["admin.example.org"], False)])
def test_a_host_outside_a_non_empty_env_list_is_refused_and_a_pattern_never_covers_its_own_name(
        deployment, value, refused):
    deployment(hosts="*.example.com, admin.example.org")
    host = value[0][2:] if value[0].startswith("*.") else value[0]
    host = "x." + host if value[0].startswith("*.") else host
    why = aas.save_refusal(HOSTS, value, address="192.0.2.10", host=host)
    if refused:
        assert why is not None and "is not covered by ADMIN_ALLOWED_HOSTS" in why, why
    else:
        assert why is None, why


def test_a_host_the_host_check_would_refuse_is_refused_whatever_env_lists(deployment):
    deployment(allowed_hosts="vault.example.com")
    why = aas.save_refusal(HOSTS, ["admin.example.com"], address="192.0.2.10", host="admin.example.com")
    assert why is not None and "is not in ALLOWED_HOSTS" in why
    deployment(hosts="*.example.com", allowed_hosts="vault.example.com")
    assert "is not in ALLOWED_HOSTS" in aas.save_refusal(HOSTS, ["admin.example.com"], address="192.0.2.10",
                                                         host="admin.example.com")
    deployment(allowed_hosts="vault.example.com, *.example.com")
    assert aas.save_refusal(HOSTS, ["admin.example.com"], address="192.0.2.10", host="admin.example.com") is None


def test_a_list_that_would_keep_out_the_administrator_saving_it_is_refused_naming_their_address(deployment):
    deployment(networks="192.0.2.0/24")
    why = aas.save_refusal(NETWORKS, ["192.0.2.0/25"], address="192.0.2.200", host="vault.example.com")
    assert why is not None and "keep you out" in why
    assert "connected from 192.0.2.200" in why and "Add 192.0.2.200, or a range that holds it, to the list" in why
    assert aas.save_refusal(NETWORKS, ["192.0.2.0/25"], address="192.0.2.100", host="vault.example.com") is None
    # A forwarded IPv4 address in IPv6 form is the same address.
    assert aas.save_refusal(NETWORKS, ["192.0.2.0/25"], address="::ffff:192.0.2.100", host="") is None


def test_a_list_of_host_names_that_would_keep_out_the_administrator_saving_it_is_refused_naming_their_host(deployment):
    why = aas.save_refusal(HOSTS, ["admin.example.com"], address="192.0.2.10", host="vault.example.com")
    assert why is not None and "keep you out" in why
    assert "reached the vault as vault.example.com" in why and "Add vault.example.com to the list" in why
    assert aas.save_refusal(HOSTS, ["admin.example.com"], address="192.0.2.10", host="admin.example.com") is None
    assert aas.save_refusal(HOSTS, ["*.example.com"], address="192.0.2.10", host="vault.example.com") is None


@pytest.mark.parametrize("address", ["unknown", None, "", "not-an-address", "fe80::1%eth0"])
def test_a_networks_save_from_an_address_that_does_not_read_is_refused(deployment, address):
    why = aas.save_refusal(NETWORKS, ["192.0.2.0/24"], address=address, host="vault.example.com")
    assert why is not None and "Your address could not be read" in why


@pytest.mark.parametrize("host, said", [("", "named no host"), ("10.0.0.5", "an address rather than a host name"),
                                        ("::1", "an address rather than a host name")])
def test_a_hosts_save_from_a_host_that_is_no_name_is_refused(deployment, host, said):
    why = aas.save_refusal(HOSTS, ["admin.example.com"], address="192.0.2.10", host=host)
    assert why is not None and said in why, why


def test_the_gateway_is_never_covered_by_a_range_so_a_saver_there_must_list_it_alone(deployment, monkeypatch):
    monkeypatch.setattr(admin_access, "_gateways", lambda: (GATEWAY,))
    why = aas.save_refusal(NETWORKS, ["172.17.0.0/16"], address="172.17.0.1", host="vault.example.com")
    assert why is not None and "the container's gateway, which a range never covers" in why
    assert "add 172.17.0.1 on its own to the list only with the web port published on loopback" in why
    # Never the advice alone: listed on its own, the gateway admits every connection Docker relays.
    assert "admits every connection Docker relays to the published port" in why and "WEB_BIND=127.0.0.1" in why
    assert aas.save_refusal(NETWORKS, ["172.17.0.0/16", "172.17.0.1"], address="172.17.0.1", host="") is None
    spec = reg.spec_for(NETWORKS)
    assert "admits every connection Docker relays" in spec.help and "WEB_BIND=127.0.0.1" in spec.help


def test_the_other_list_given_stands_in_for_this_processs_copy(deployment):
    """The route's second judging passes the other list as the database holds it: that, never the copy, decides."""
    _stored(**{HOSTS: ["vault.example.com"]})
    assert aas.save_refusal(NETWORKS, ["192.0.2.0/24"], address="192.0.2.10", host="vault.example.com") is None
    why = aas.save_refusal(NETWORKS, ["192.0.2.0/24"], address="192.0.2.10", host="vault.example.com",
                           other=["admin.example.com"])
    assert why is not None and "reached the vault as vault.example.com" in why
    _stored(**{HOSTS: ["admin.example.com"]})
    assert aas.save_refusal(NETWORKS, ["192.0.2.0/24"], address="192.0.2.10", host="vault.example.com",
                            other=None) is None
    _stored(**{NETWORKS: ["192.0.2.10"]})
    why = aas.save_refusal(HOSTS, ["vault.example.com"], address="192.0.2.10", host="vault.example.com",
                           other=["198.51.100.0/24"])
    assert why is not None and "connected from 192.0.2.10" in why


def test_the_other_list_counts_as_in_force(deployment, monkeypatch):
    deployment(allowed_hosts="")
    _stored(**{HOSTS: ["admin.example.com"]})
    why = aas.save_refusal(NETWORKS, ["192.0.2.0/24"], address="192.0.2.10", host="vault.example.com")
    assert why is not None and "reached the vault as vault.example.com" in why and "to the host names" in why
    assert aas.save_refusal(NETWORKS, ["192.0.2.0/24"], address="192.0.2.10", host="admin.example.com") is None
    _stored(**{NETWORKS: ["192.0.2.0/24"]})
    why = aas.save_refusal(HOSTS, ["admin.example.com"], address="198.51.100.7", host="admin.example.com")
    assert why is not None and "connected from 198.51.100.7" in why and "to the networks" in why
    # Locked, the stored list is not in force, so it keeps nobody out.
    monkeypatch.setattr(settings, "settings_locked_keys", "admin_access")
    assert aas.save_refusal(HOSTS, ["admin.example.com"], address="198.51.100.7", host="admin.example.com") is None


@pytest.mark.parametrize("value", [None, []])
@pytest.mark.parametrize("key", [NETWORKS, HOSTS])
def test_a_save_that_clears_a_list_is_never_refused(deployment, key, value, monkeypatch):
    """The way back: whatever .env says, and even when the saver's address or host does not read."""
    monkeypatch.setattr(admin_access, "_gateways", lambda: (GATEWAY,))
    deployment(networks="192.0.2.0/24", hosts="admin.example.com", allowed_hosts="admin.example.com")
    _stored(**{NETWORKS: ["192.0.2.10"], HOSTS: ["admin.example.com"]})
    for address, host in (("unknown", ""), (None, "10.0.0.5"), ("172.17.0.1", "evil.example"), ("198.51.100.7", "")):
        assert aas.save_refusal(key, value, address=address, host=host) is None


def test_a_value_the_registry_refuses_is_refused_here_too(deployment):
    assert "must be a list of text values" in aas.save_refusal(NETWORKS, "192.0.2.0/24", address="192.0.2.10",
                                                               host="")
    assert "is not a setting" in aas.save_refusal("audit_max_days", [1], address="192.0.2.10", host="")


# --------------------------------------------------------------------------- the gate on the real app

def _call(method, path, *, client="192.0.2.10", host="vault.example.com", body=None, headers=()):
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path,
                 "raw_path": path.encode(), "query_string": b"", "root_path": "",
                 "headers": [(b"host", host.encode()), (b"content-type", b"application/json"), *headers],
                 "client": (client, 40000), "server": ("testserver", 80), "scheme": "http"}
        payload = json.dumps(body).encode() if body is not None else b"{}"

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            sent.append(message)

        await api.app(scope, receive, send)

    run_coroutine(drive(), timeout=60)
    start = next(m for m in sent if m["type"] == "http.response.start")
    text = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body").decode()
    return start["status"], text


MISSING = (404, '{"detail":"Not Found"}')


def test_inside_env_but_outside_the_narrowing_the_administration_is_not_there(monkeypatch):
    asked = []
    monkeypatch.setattr(admin_access, "record", lambda *a: asked.append(a) or True)
    _env(networks="192.0.2.0/24")
    _stored(**{NETWORKS: ["192.0.2.10"]})
    assert _call("GET", "/settings", client="192.0.2.20") == MISSING
    assert _call("GET", "/settings", client="192.0.2.10") != MISSING
    assert asked == [(admin_access.NETWORK, "/settings", "192.0.2.20", "GET")]


def test_the_narrowing_never_admits_what_env_refuses():
    """A stored list outside .env (saved before .env changed): both must hold, so it admits no one .env refuses,
    and here no one at all."""
    _env(networks="192.0.2.0/24")
    _stored(**{NETWORKS: ["198.51.100.0/24"]})
    assert _call("GET", "/settings", client="198.51.100.7") == MISSING
    assert _call("GET", "/settings", client="192.0.2.10") == MISSING


def test_with_no_env_list_the_narrowing_alone_applies():
    _stored(**{NETWORKS: ["192.0.2.10"]})
    assert _call("GET", "/settings", client="198.51.100.7") == MISSING
    assert _call("GET", "/settings", client="192.0.2.10") != MISSING
    assert _call("GET", "/users/me", client="198.51.100.7") == _call("GET", "/users/me", client="192.0.2.10")


def test_the_host_narrowing():
    _env(hosts="*.example.com")
    _stored(**{HOSTS: ["admin.example.com"]})
    assert _call("GET", "/settings", host="vault.example.com") == MISSING
    assert _call("GET", "/settings", host="Admin.Example.com:443") != MISSING


def test_the_host_narrowing_never_admits_what_env_hosts_refuse():
    """A stored host list outside ADMIN_ALLOWED_HOSTS (saved before .env changed): both must hold, so no host .env
    refuses is answered, and here no host at all."""
    _env(hosts="admin.example.com")
    _stored(**{HOSTS: ["other.example.org"]})
    assert _call("GET", "/settings", host="other.example.org") == MISSING
    assert _call("GET", "/settings", host="admin.example.com") == MISSING


@pytest.mark.parametrize("locked", ["admin_access", "*", "admin_access_networks"])
def test_a_locked_narrowing_is_set_aside(locked):
    _env(networks="192.0.2.0/24", locked=locked)
    _stored(**{NETWORKS: ["192.0.2.10"]})
    assert _call("GET", "/settings", client="192.0.2.20") != MISSING
    assert _call("GET", "/settings", client="198.51.100.7") == MISSING        # .env still applies


def test_a_stored_value_that_no_longer_reads_narrows_nothing_and_the_start_says_so():
    _env(networks="192.0.2.0/24")
    _stored(**{NETWORKS: ["192.0.2.10/32"]})
    assert admin_access.rule().narrowed_networks == ()
    assert _call("GET", "/settings", client="192.0.2.20") != MISSING
    said = aas.start_warnings()
    assert any("no longer reads" in s and "Networks the administration can be reached from" in s for s in said)


def test_with_both_env_lists_and_the_narrowing_empty_nothing_is_checked(monkeypatch):
    _stored(**{NETWORKS: [], HOSTS: None})
    seen = []
    original = admin_access.refusal
    monkeypatch.setattr(admin_access, "refusal", lambda *a: seen.append(a) or original(*a))
    assert admin_access.rule().empty
    assert _call("GET", "/settings", client="198.51.100.7") != MISSING
    assert seen == []


def test_refusal_checks_every_list_that_is_not_empty():
    nets = (ipaddress.ip_network("192.0.2.0/24"),)
    narrow = (ipaddress.ip_network("192.0.2.10/32"),)
    assert admin_access.refusal(admin_access.Rule((), (), narrow, ()), "192.0.2.11", "") == admin_access.NETWORK
    assert admin_access.refusal(admin_access.Rule(nets, (), narrow, ()), "192.0.2.10", "") is None
    assert admin_access.refusal(admin_access.Rule((), (), (), ("a.example.com",)), "x", "b.example.com") == "host"
    assert admin_access.refusal(admin_access.Rule((), ("*.example.com",), (), ("a.example.com",)), "x",
                                "a.example.com") is None
    # The narrowing never stands in for the .env list: a host only the narrowing names is refused.
    assert admin_access.refusal(admin_access.Rule((), ("admin.example.com",), (), ("other.example.org",)),
                                "192.0.2.10", "other.example.org") == admin_access.HOST
    assert admin_access.refusal(admin_access.Rule(nets, (), (ipaddress.ip_network("198.51.100.0/24"),), ()),
                                "198.51.100.7", "") == admin_access.NETWORK
    assert not admin_access.Rule((), (), (), ("a.example.com",)).empty
    assert not admin_access.Rule((), (), narrow, ()).empty and admin_access.Rule().empty


# --------------------------------------------------------------------------- the rule's cache

def test_the_rule_resolves_the_narrowing_once_per_copy_env_and_lock(monkeypatch):
    calls = []
    real = reg.resolve
    monkeypatch.setattr(reg, "resolve", lambda key: calls.append(key) or real(key))
    _env(networks="192.0.2.0/24")
    _stored(**{NETWORKS: ["192.0.2.10"]})
    for _ in range(50):
        assert admin_access.rule().narrowed_networks == (ipaddress.ip_network("192.0.2.10/32"),)
    assert calls == [NETWORKS, HOSTS]
    _stored(**{NETWORKS: ["192.0.2.11"]})                  # a refresh brought a new copy
    assert admin_access.rule().narrowed_networks == (ipaddress.ip_network("192.0.2.11/32"),)
    assert len(calls) == 4
    _env(networks="192.0.2.0/25")                          # .env changed
    admin_access.rule()
    assert len(calls) == 6
    _env(networks="192.0.2.0/25", locked="admin_access")   # the lock changed
    assert admin_access.rule().narrowed_networks == () and len(calls) == 8
    admin_access.rule()
    assert len(calls) == 8


def test_the_rule_never_raises_and_falls_back_to_the_last_rule_then_to_env(monkeypatch, capsys):
    _env(networks="192.0.2.0/24")
    _stored(**{NETWORKS: ["192.0.2.10"]})
    good = admin_access.rule()
    assert good.narrowed_networks
    real = aas.in_force

    def broken():
        raise RuntimeError("cannot read")
    monkeypatch.setattr(aas, "in_force", broken)
    for _ in range(3):
        _stored(**{NETWORKS: ["192.0.2.10"]})               # a new copy each time: worked out again, said once
        assert admin_access.rule() == good                 # the last rule for the same .env
    out = capsys.readouterr().out
    assert out.count("could not be read (RuntimeError)") == 1
    _env(networks="192.0.2.0/25")                          # another .env: its lists alone
    assert admin_access.rule() == admin_access.Rule((ipaddress.ip_network("192.0.2.0/25"),), ())
    monkeypatch.setattr(reg, "held", lambda: (_ for _ in ()).throw(RuntimeError("no copy")))
    assert admin_access.rule() == admin_access.Rule((ipaddress.ip_network("192.0.2.0/25"),), ())
    monkeypatch.setattr(reg, "held", lambda: reg._cache.rows)
    monkeypatch.setattr(aas, "in_force", real)
    _stored(**{NETWORKS: ["192.0.2.10"]})
    assert admin_access.rule().narrowed_networks == (ipaddress.ip_network("192.0.2.10/32"),)
    # Read again since, a later failure is said again.
    monkeypatch.setattr(aas, "in_force", broken)
    _stored(**{NETWORKS: ["192.0.2.10"]})
    admin_access.rule()
    assert capsys.readouterr().out.count("could not be read (RuntimeError)") == 1


def test_a_narrowing_with_no_setting_registered_is_none_while_nothing_is_stored_and_an_error_once_one_is(monkeypatch):
    real = reg.spec_for
    monkeypatch.setattr(reg, "spec_for", lambda key: None if key in aas.KEYS else real(key))
    assert aas.in_force() == ((), ())
    _stored(**{NETWORKS: ["192.0.2.10"]})
    with pytest.raises(LookupError):
        aas.in_force()


def test_saver_judges_the_request_as_the_gate_does(monkeypatch):
    from app.core import net_utils
    request = Request({"type": "http", "method": "PUT", "path": "/", "client": ("192.0.2.10", 1),
                       "headers": [(b"host", b"Admin.Example.COM:8443"), (b"host", b"other.example")],
                       "query_string": b""})
    assert admin_access.saver(request) == ("192.0.2.10", "admin.example.com")
    monkeypatch.setattr(net_utils, "current_client_ip", lambda: "198.51.100.7")     # what the middleware decided
    assert admin_access.saver(request) == ("198.51.100.7", "admin.example.com")


def test_the_fallback_keeps_the_env_hosts_it_was_worked_out_for(monkeypatch):
    """The last rule stands in only for the same .env lists, hosts as well as networks: a rule worked out under
    other .env hosts would let through a host the .env list in force refuses."""
    _env(networks="192.0.2.0/24", hosts="*.example.com")
    _stored(**{NETWORKS: ["192.0.2.10"]})
    assert admin_access.rule().narrowed_networks
    monkeypatch.setattr(aas, "in_force", lambda: (_ for _ in ()).throw(RuntimeError("cannot read")))
    _env(networks="192.0.2.0/24", hosts="admin.example.com")
    assert admin_access.rule() == admin_access.Rule((ipaddress.ip_network("192.0.2.0/24"),), ("admin.example.com",))


class _Socket:
    """A live socket as the monitor endpoint holds it: its scope as it connected."""

    def __init__(self, client, host="vault.example.com", headers=()):
        self.scope = {"type": "websocket", "path": "/ws/monitor", "client": (client, 1), "query_string": b"",
                      "headers": [(b"host", host.encode()), *headers], "root_path": ""}


def test_a_live_socket_is_judged_again_by_the_rule_in_force_now(monkeypatch):
    """The narrowing applies while a socket lives: judged by its address and host as the gate judges them."""
    from app.core import net_utils
    socket = _Socket("203.0.113.9")
    assert admin_access.socket_refused(socket) is False                 # no rule: inside
    _stored(**{NETWORKS: ["192.0.2.0/24"]})
    assert admin_access.socket_refused(socket) is True                  # narrowed since it connected
    assert admin_access.socket_refused(_Socket("192.0.2.9")) is False
    _stored(**{HOSTS: ["admin.example.com"]})
    assert admin_access.socket_refused(_Socket("192.0.2.9", host="Admin.Example.com:443")) is False
    assert admin_access.socket_refused(_Socket("192.0.2.9", host="vault.example.com")) is True
    # Behind a trusted proxy, the address the proxy forwards is the one judged, as the gate judges it.
    _stored(**{NETWORKS: ["192.0.2.0/24"]})
    monkeypatch.setattr(settings, "trusted_proxies", "203.0.113.5/32")
    net_utils._trusted_networks.cache_clear()
    try:
        forwarded = ((b"x-forwarded-for", b"192.0.2.100"),)
        assert admin_access.socket_refused(_Socket("203.0.113.5", headers=forwarded)) is False
        assert admin_access.socket_refused(_Socket("203.0.113.5", headers=((b"x-forwarded-for", b"203.0.113.9"),)))
    finally:
        monkeypatch.setattr(settings, "trusted_proxies", "")
        net_utils._trusted_networks.cache_clear()
    assert admin_access.socket_refused(object()) is True                 # nothing to judge: outside


def test_the_monitor_socket_judges_itself_again_at_each_re_check():
    """At connect, and at every re-check before the Activity signal is asked for again, the socket's own address and
    host are judged by the rule in force; once outside, it stays outside."""
    import ast
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    endpoint = next(n for n in ast.walk(ast.parse(source))
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == "websocket_monitor_endpoint")
    text = ast.unparse(endpoint)
    assert "_refused_outside = _access.request_refused() or _access.socket_refused(websocket)" in text
    # The process's live sockets (app/core/live_feed.py) judge each socket again with the gate's own judgement ...
    assert "judge_outside=_access.socket_refused" in text and "refused_outside=_refused_outside" in text
    hub = ast.parse((ROOT / "app" / "core" / "live_feed.py").read_text(encoding="utf-8"))
    check = next(n for n in ast.walk(hub) if isinstance(n, ast.AsyncFunctionDef) and n.name == "_check_once")
    body = ast.unparse(check)
    # ... at every re-check, before the Activity signal is asked for again; once outside, it stays outside.
    again = body.index("m.refused_outside = m.refused_outside or self._outside(m.websocket)")
    assert again < body.index("self._rights,")
    assert "_viewer_key(m) for m in viewers" in body[again:]
    # A judgement that fails leaves the socket outside: the Activity right fails closed.
    from app.core import live_feed

    class _Hub(live_feed.Hub):
        def __init__(self):
            self._judge_outside = lambda websocket: 1 / 0
    assert _Hub()._outside(object()) is True


# --------------------------------------------------------------------------- what the start says

def test_the_start_says_when_env_and_the_narrowing_share_nothing(monkeypatch):
    _env(networks="192.0.2.0/24", hosts="admin.example.com")
    _stored(**{NETWORKS: ["198.51.100.0/24"], HOSTS: ["other.example.org"]})
    said = aas.start_warnings()
    assert any("ADMIN_ALLOWED_NETWORKS and the networks listed in Settings, Security share no address" in s
               and aas.HOST_CLEAR in s for s in said), said
    assert any("ADMIN_ALLOWED_HOSTS and the host names listed in Settings, Security share no host" in s
               for s in said), said
    _stored(**{NETWORKS: ["192.0.2.10"], HOSTS: ["admin.example.com"]})
    assert aas.start_warnings() == []
    # A range never covers the gateway: a narrowing to the gateway alone shares nothing with an .env range.
    monkeypatch.setattr(admin_access, "_gateways", lambda: (GATEWAY,))
    _env(networks="172.17.0.0/16")
    _stored(**{NETWORKS: ["172.17.0.1"]})
    assert any("share no address" in s for s in aas.start_warnings())
    _env(networks="172.17.0.1")
    said = aas.start_warnings()                          # shared now; what the gateway admits is still said
    assert not any("share no address" in s for s in said) and any("gateway (172.17.0.1)" in s for s in said)


def test_the_start_says_when_a_host_narrowing_stands_with_no_networks_and_when_the_lock_sets_it_aside():
    _stored(**{HOSTS: ["admin.example.com"]})
    assert any("apply with no list of networks" in s for s in aas.start_warnings())
    _stored(**{HOSTS: ["admin.example.com"], NETWORKS: ["192.0.2.0/24"]})
    assert not any("apply with no list of networks" in s for s in aas.start_warnings())
    _env(locked="admin_access")
    said = aas.start_warnings()
    assert any(s.startswith("SETTINGS_LOCKED_KEYS sets aside") and "ADMIN_ALLOWED_HOSTS alone" in s for s in said)


def test_the_start_warnings_never_raise(monkeypatch):
    monkeypatch.setattr(aas, "in_force", lambda: (_ for _ in ()).throw(RuntimeError("no")))
    assert aas.start_warnings() == ["The narrowing of where the administration can be reached from could not be "
                                    "checked (RuntimeError)."]


def test_the_narrowed_networks_get_the_caveats_the_env_list_gets(monkeypatch):
    """Where the address the narrowing is checked against could be chosen by the client: the container's gateway
    listed alone (it admits every connection Docker relays), TRUST_ALL_PROXIES, a TRUSTED_PROXIES range."""
    monkeypatch.setattr(admin_access, "_gateways", lambda: (GATEWAY,))
    _stored(**{NETWORKS: ["172.17.0.1"]})
    said = aas.start_warnings()
    assert any("The networks listed in Settings, Security name the container's gateway (172.17.0.1)" in s
               and "every connection Docker relays" in s and "WEB_BIND=127.0.0.1" in s for s in said), said
    _stored(**{NETWORKS: ["192.0.2.0/24"]})
    assert aas.start_warnings() == []
    monkeypatch.setattr(settings, "trust_all_proxies", True)
    assert any(s.startswith("The networks listed in Settings, Security with TRUST_ALL_PROXIES=true")
               for s in aas.start_warnings())
    monkeypatch.setattr(settings, "trust_all_proxies", False)
    monkeypatch.setattr(settings, "trusted_proxies", "10.0.0.0/8")
    assert any(s.startswith("The networks listed in Settings, Security with TRUSTED_PROXIES=10.0.0.0/8: every host "
                            "in that range is believed") for s in aas.start_warnings())
    _stored()
    assert aas.start_warnings() == []                     # no narrowing of networks: nothing to say of it
    # The .env list's own sentences are the ones they always were.
    assert admin_access.warnings(Settings(admin_allowed_networks="192.0.2.0/24", trusted_proxies="10.0.0.0/8")) == [
        "ADMIN_ALLOWED_NETWORKS with TRUSTED_PROXIES=10.0.0.0/8: every host in that range is believed when it names "
        "any address in X-Forwarded-For, an allowed one too, so the rule holds only if the range holds proxies alone "
        "(list each proxy's address instead where you can)."]


def test_the_start_says_when_allowed_hosts_no_longer_admits_the_narrowed_names(monkeypatch):
    """ALLOWED_HOSTS changed after the save: the Host check refuses a request for those names before the
    administration is reached. Every name refused keeps every administrator out."""
    monkeypatch.setattr(settings, "allowed_hosts", "vault.example.com")
    _stored(**{NETWORKS: ["192.0.2.0/24"], HOSTS: ["admin.example.com"]})
    said = aas.start_warnings()
    assert any(s.startswith("ALLOWED_HOSTS refuses every host name listed in Settings, Security (admin.example.com), "
                            "so no administrator can reach the administration") and aas.HOST_CLEAR in s
               for s in said), said
    _stored(**{NETWORKS: ["192.0.2.0/24"], HOSTS: ["admin.example.com", "vault.example.com"]})
    said = aas.start_warnings()
    assert said == ["ALLOWED_HOSTS refuses admin.example.com, listed in Settings, Security: a request for it never "
                    "reaches the administration."], said
    monkeypatch.setattr(settings, "allowed_hosts", "vault.example.com, admin.example.com")
    assert aas.start_warnings() == []


def test_the_page_answers_with_the_same_warnings(routes, monkeypatch):
    monkeypatch.setattr(admin_access, "_gateways", lambda: (GATEWAY,))
    _stored(**{NETWORKS: ["172.17.0.1", "192.0.2.10"]})
    status, text = _call("GET", "/settings/admin-access", client="192.0.2.10")
    assert status == 200 and json.loads(text)["warnings"] == aas.start_warnings() != []


def test_the_web_process_says_them_once_the_stored_values_are_loaded():
    import ast
    import inspect
    life = inspect.getsource(api.lifespan)
    loaded = life.index("    settings_registry.start()\n")
    said = life.index("admin_access_settings.start_warnings()")
    assert loaded < said < life.index("    _say_the_passkeys_made_at_another_address()\n")
    # And each is printed, not only worked out.
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    lifespan = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.AsyncFunctionDef)
                    and n.name == "lifespan")
    (loop,) = [n for n in ast.walk(lifespan) if isinstance(n, ast.For)
               and ast.unparse(n.iter) == "admin_access_settings.start_warnings()"]
    printed = [n for n in ast.walk(loop) if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "print"]
    assert len(printed) == 1 and loop.target.id in ast.unparse(printed[0].args[0])


# --------------------------------------------------------------------------- the routes

@pytest.fixture
def routes(monkeypatch):
    """The two routes on the real app, as an administrator, with the step-up, the change, the refresh and the
    announcement recorded in the order they happen."""
    import time
    from _memory_db import MemoryDB
    from app.api.user_management_api import require_interactive_admin
    from app.core import rate_limiter as R
    from app.core.database import get_db
    from app.core.models import User
    from app.core.rate_limiter import rate_limiter
    root = types.SimpleNamespace(id=uuid.uuid4(), username="root", role=None)
    db = MemoryDB({User: [root]})
    monkeypatch.setitem(api.app.dependency_overrides, get_db, lambda: db)
    monkeypatch.setitem(api.app.dependency_overrides, require_interactive_admin, lambda: root)
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 1, 0))
    R._cb_record_failure(time.time())
    monkeypatch.setattr(router, "limit_statements", lambda db, timeout_ms=0: None)
    monkeypatch.setattr(managed, "limit_statements", lambda db, timeout_ms=0: None)
    order = []
    monkeypatch.setattr(router, "_step_up", lambda db, user, request: order.append(("step_up", user.username)))
    monkeypatch.setattr(managed, "_step_up", lambda spec, db, user, request: order.append(("managed step_up",)))
    monkeypatch.setattr(sc, "request", lambda db, key, value, *, actor, now=None, judge=None: (
        order.append(("request", key, value, actor.username))
        or sc.Outcome("applied", key=key, old=[], new=value, setting=value)))
    monkeypatch.setattr(db, "commit", lambda: order.append(("commit",)), raising=False)
    monkeypatch.setattr(db, "rollback", lambda: order.append(("rollback",)), raising=False)
    monkeypatch.setattr(reg, "refresh", lambda *a, **k: order.append(("refresh",)) or True)
    monkeypatch.setattr(sc, "announce_outcome", lambda outcome, by: order.append(("announce", outcome.status, by)))
    # The changes' lock, and the values in force as the transaction reads them: here, as this process's copy holds
    # them (the real-database tests below hold them apart).
    monkeypatch.setattr(sc, "_lock", lambda db: order.append(("lock",)))
    monkeypatch.setattr(sc, "in_force", lambda db, spec: (reg.resolve(spec.key) or None, reg.resolve(spec.key),
                                                          reg.resolve(spec.key)))
    return order


def test_the_page_reads_the_settings_env_lists_where_you_are_and_the_step_up(routes):
    _env(networks="192.0.2.0/24, 2001:DB8::/32", hosts="Admin.Example.com")
    status, text = _call("GET", "/settings/admin-access", client="192.0.2.10", host="admin.example.com")
    assert status == 200, text
    body = json.loads(text)
    assert [row["key"] for row in body["settings"]] == list(aas.KEYS)
    assert all(row["value"] == [] and row["page"] == "security" for row in body["settings"])
    assert body["deployment"] == {"networks": ["192.0.2.0/24", "2001:db8::/32"], "hosts": ["admin.example.com"]}
    assert body["you"] == {"address": "192.0.2.10", "host": "admin.example.com", "inside": True}
    assert body["warnings"] == [] and body["step_up"] == "admin.admin_access.write"
    assert routes == []


@pytest.mark.parametrize("value, said", [
    (["198.51.100.0/24"], "is outside ADMIN_ALLOWED_NETWORKS"),
    (["192.0.2.0/28"], "keep you out"),
    (["nonsense"], "is not an address or a range"),
    ("192.0.2.10", "must be a list of text values")])
def test_a_refused_save_is_answered_before_the_step_up(routes, value, said):
    _env(networks="192.0.2.0/24")
    status, text = _call("PUT", f"/settings/admin-access/{NETWORKS}", client="192.0.2.100", body={"value": value})
    assert status == 400 and said in json.loads(text)["detail"], text
    assert routes == []                                    # no receipt spent, nothing written


def test_a_locked_setting_is_refused_before_the_step_up(routes):
    _env(locked="admin_access")
    status, text = _call("PUT", f"/settings/admin-access/{HOSTS}", host="vault.example.com",
                         body={"value": ["vault.example.com"]})
    assert status == 400 and "locked by the deployment" in json.loads(text)["detail"]
    assert routes == []


@pytest.mark.parametrize("key", ["not_a_setting", "audit_max_days", "webauthn_mode", "admin_allowed_networks"])
def test_another_setting_is_not_found_here(routes, key):
    assert _call("PUT", f"/settings/admin-access/{key}", body={"value": None})[0] == 404
    assert routes == []


def test_a_save_asks_the_step_up_then_changes_refreshes_and_tells(routes):
    _env(networks="192.0.2.0/24")
    status, text = _call("PUT", f"/settings/admin-access/{NETWORKS}", client="192.0.2.10",
                         body={"value": [" 192.0.2.10/32 ", "192.0.2.0/28", "192.0.2.10"]})
    assert status == 200, text
    assert routes == [("step_up", "root"), ("lock",), ("request", NETWORKS, ["192.0.2.0/28", "192.0.2.10"], "root"),
                      ("commit",), ("refresh",), ("announce", "applied", "root")]
    body = json.loads(text)
    assert body["status"] == "applied" and body["setting"]["key"] == NETWORKS
    assert body["you"]["address"] == "192.0.2.10"


@pytest.mark.parametrize("value", [None, []])
def test_a_save_that_clears_is_taken_from_wherever_the_administrator_is(routes, value):
    _env(networks="192.0.2.0/24")
    _stored(**{NETWORKS: ["192.0.2.10"]})
    status, text = _call("PUT", f"/settings/admin-access/{NETWORKS}", client="192.0.2.10", body={"value": value})
    assert status == 200, text
    assert routes[2] == ("request", NETWORKS, None, "root")            # [] and null are one value: null
    assert "message" not in json.loads(text)


@pytest.mark.parametrize("value", [None, []])
def test_clearing_a_list_that_narrows_nothing_writes_nothing_tells_nobody_and_says_so(routes, value):
    status, text = _call("PUT", f"/settings/admin-access/{HOSTS}", body={"value": value})
    assert status == 200, text
    body = json.loads(text)
    assert body["status"] == "unchanged" and body["message"] == "Nothing was narrowed, so nothing was cleared."
    assert ("request", HOSTS, None, "root") not in routes and ("commit",) not in routes
    assert [step for step in routes if step[0] == "announce"] == [("announce", "unchanged", "root")]


def test_the_route_judges_the_saver_behind_a_trusted_proxy_as_the_gate_does(routes, monkeypatch):
    """The address the proxy forwards, never the proxy's own, is the one judged: judged by the proxy's, this save
    would keep out every administrator behind it."""
    from app.core import net_utils
    _env(networks="192.0.2.0/24, 203.0.113.0/24")
    monkeypatch.setattr(settings, "trusted_proxies", "203.0.113.5/32")
    net_utils._trusted_networks.cache_clear()
    try:
        status, text = _call("PUT", f"/settings/admin-access/{NETWORKS}", client="203.0.113.5",
                             headers=((b"x-forwarded-for", b"192.0.2.100"),), body={"value": ["203.0.113.0/24"]})
        assert status == 400 and "connected from 192.0.2.100" in json.loads(text)["detail"], text
        assert routes == []
    finally:
        monkeypatch.setattr(settings, "trusted_proxies", "")
        net_utils._trusted_networks.cache_clear()


def test_the_route_judges_the_savers_host_as_the_gate_does(routes):
    status, text = _call("PUT", f"/settings/admin-access/{HOSTS}", host="Admin.Example.com:443",
                         body={"value": ["admin.example.com"]})
    assert status == 200, text
    assert routes[0] == ("step_up", "root") and routes[2] == ("request", HOSTS, ["admin.example.com"], "root")


def test_a_change_not_saved_is_answered_with_an_error_id_and_nothing_told(routes, monkeypatch):
    def broken(db, key, value, *, actor, now=None, judge=None):
        raise RuntimeError("the audit row could not be written")
    monkeypatch.setattr(sc, "request", broken)
    status, text = _call("PUT", f"/settings/admin-access/{HOSTS}", body={"value": ["vault.example.com"]})
    assert status == 503 and "Nothing was changed (error" in json.loads(text)["detail"]
    assert routes == [("step_up", "root"), ("lock",), ("rollback",)]
    monkeypatch.setattr(sc, "request", lambda *a, **k: (_ for _ in ()).throw(reg.SettingRefused("refused here")))
    assert _call("PUT", f"/settings/admin-access/{HOSTS}", body={"value": ["vault.example.com"]}) == (
        400, '{"detail":"refused here"}')


def test_the_managed_settings_route_neither_lists_nor_writes_them(routes):
    rows = managed.listed_specs()
    assert rows and not [r for r in rows if r["key"] in aas.KEYS or r["page"] == "security"]
    for key in aas.KEYS:
        with pytest.raises(HTTPException) as refused:
            managed.spec_or_404(key)
        assert refused.value.status_code == 404
        assert _call("PUT", f"/settings/managed/{key}", body={"value": None})[0] == 404, key
    assert managed.spec_or_404("audit_max_days").key == "audit_max_days"
    assert routes == []


def test_put_settings_refuses_the_two_env_names_in_any_case():
    for spelled in ("ADMIN_ALLOWED_NETWORKS", "admin_allowed_networks", "Admin_Allowed_Hosts", "ADMIN_ALLOWED_HOSTS"):
        with pytest.raises(HTTPException) as refused:
            api._validate_settings_payload({spelled: "0.0.0.0/0"}, db=None)
        assert refused.value.status_code == 400
        assert refused.value.detail == f"{spelled.lower()} is managed by the deployment environment"


def test_both_routes_are_the_administrations_and_only_an_interactive_administrator_reaches_them():
    from app.api.user_management_api import require_interactive_admin
    from app.core import surfaces
    assert surfaces.ROUTES["GET /settings/admin-access"] == surfaces.ADMIN
    assert surfaces.ROUTES["PUT /settings/admin-access/{setting}"] == surfaces.ADMIN
    from _route_walk import served_routes
    found = {}
    for path, route in served_routes(api.app.routes):
        if path in ("/settings/admin-access", "/settings/admin-access/{setting}"):
            found[path] = [d.call for d in route.dependant.dependencies]
    assert set(found) == {"/settings/admin-access", "/settings/admin-access/{setting}"}
    assert all(require_interactive_admin in calls for calls in found.values())


def test_the_step_up_is_fixed_password_every_time_and_guarded_by_the_route():
    from app.core import fixed_step_up
    from app.core import second_factor_actions as acts
    assert acts.FIXED_STEP_UP_ACTIONS[aas.STEP_UP_ACTION] == (
        "Change where the administration can be reached from", "password_always")
    assert aas.STEP_UP_ACTION == "admin.admin_access.write" and aas.STEP_UP_ACTION not in acts.ACTION_KEYS
    assert aas.STEP_UP_ACTION in fixed_step_up.GUARDED and router._step_up.action == aas.STEP_UP_ACTION
    assert fixed_step_up.contract_problems() == []
    [listed] = [row for row in fixed_step_up.describe() if row["key"] == aas.STEP_UP_ACTION]
    assert listed["requires"] == "Always: your password, and your second factor when you have one"


# --------------------------------------------------------------------------- the step-up and the change, for real

PASSWORD = "the-account-password-1"


@pytest.fixture
def real_db(monkeypatch):
    from app.core import otp_service
    from app.core.models import (AuditLog, ManagedSetting, ManagedSettingChange, OtpCode, RoleEnum,
                                 SecondFactorAction, SecondFactorEnrollment, SecondFactorRecoveryCode,
                                 SystemSetting, User)
    from app.core.rate_limiter import rate_limiter
    from app.core.security import hash_password
    monkeypatch.setattr(otp_service, "_resolve_redis", lambda redis: None)
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(api, "_current_session_hash", lambda request: request.headers.get("x-test-session"))
    told = []
    monkeypatch.setattr(sc, "announce", lambda event, details, by=None: told.append((event, details["key"], by)))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'access.db'}")
        copies = sa.MetaData()
        for model in (User, AuditLog, OtpCode, SecondFactorAction, SecondFactorEnrollment, SecondFactorRecoveryCode,
                      SystemSetting, ManagedSetting, ManagedSettingChange):
            table = model.__table__.to_metadata(copies)
            for column in table.columns:
                if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                    column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
        copies.create_all(engine)
        factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
        monkeypatch.setattr(reg, "_default_session_factory", factory)
        session = factory()
        admin = User(username="ada", email="ada@example.test", password_hash=hash_password(PASSWORD),
                     role=RoleEnum.ADMIN, is_active=True, is_locked=False)
        session.add(admin)
        session.commit()
        yield types.SimpleNamespace(db=session, admin=admin, told=told)
        session.close()
        engine.dispose()


def _request(receipt=None, client="127.0.0.1", host="vault.example.com"):
    headers = [(b"x-test-session", b"s-1"), (b"host", host.encode())]
    if receipt:
        headers.append((b"x-second-factor", receipt.encode()))
    return Request({"type": "http", "method": "PUT", "path": "/", "headers": headers, "client": (client, 50000),
                    "query_string": b""})


def _receipt(db, admin):
    answer = run_coroutine(api.second_factor_step_up(
        body=api.SecondFactorStepUpRequest(action=aas.STEP_UP_ACTION, method="", code="", password=PASSWORD),
        request=_request(), current_user=admin, db=db))
    return answer["receipt"]


def _put(real, value, receipt=None, key=NETWORKS, client="127.0.0.1"):
    return router.put_admin_access_setting(key, router.AdminAccessValue(value=value), _request(receipt, client),
                                           current_user=real.admin, db=real.db)


def test_without_a_receipt_the_403_names_the_action_and_nothing_is_written(real_db):
    from app.core.models import ManagedSetting
    with pytest.raises(HTTPException) as refused:
        _put(real_db, ["127.0.0.1"])
    detail = refused.value.detail
    assert refused.value.status_code == 403 and detail["action"] == "admin.admin_access.write", detail
    assert detail["reason"] == "step_up_required" and "password" in detail["methods"]
    assert real_db.db.query(ManagedSetting).count() == 0 and real_db.told == []


def test_a_temporary_credential_is_refused(real_db):
    real_db.admin._is_temp_session = True
    with pytest.raises(HTTPException) as refused:
        _put(real_db, ["127.0.0.1"])
    assert refused.value.status_code == 403 and "temporary credential" in str(refused.value.detail)


def test_a_refused_save_spends_no_receipt_and_the_change_writes_its_row_and_comes_into_force(real_db):
    from app.core.models import AuditLog, ManagedSetting
    receipt = _receipt(real_db.db, real_db.admin)
    with pytest.raises(HTTPException) as refused:
        _put(real_db, ["10.0.0.0/8"], receipt)                       # keeps 127.0.0.1 out
    assert refused.value.status_code == 400 and "connected from 127.0.0.1" in refused.value.detail
    out = _put(real_db, ["127.0.0.1"], receipt)                       # the same receipt still works
    assert out["status"] == "applied" and out["setting"]["value"] == ["127.0.0.1"]
    assert out["you"] == {"address": "127.0.0.1", "host": "vault.example.com", "inside": True}
    real_db.db.expire_all()
    (row,) = real_db.db.query(ManagedSetting).all()
    assert (row.key, row.value, row.updated_by_name) == (NETWORKS, ["127.0.0.1"], "ada")
    (audit,) = real_db.db.query(AuditLog).filter(AuditLog.action == "setting_changed").all()
    assert audit.username == "ada" and audit.details["old"] == [] and audit.details["new"] == ["127.0.0.1"]
    assert real_db.told == [(sc.CHANGED_AT_ONCE, NETWORKS, "ada")]
    # In force in this process at once: the gate now judges by it.
    assert admin_access.rule().narrowed_networks == (ipaddress.ip_network("127.0.0.1/32"),)
    with pytest.raises(HTTPException) as again:
        _put(real_db, ["127.0.0.0/8"], receipt)                       # a receipt is used once
    assert again.value.status_code == 403 and again.value.detail["action"] == "admin.admin_access.write"


def test_a_save_is_judged_again_under_the_lock_against_the_other_list_as_the_database_holds_it(real_db):
    """A save of the other list committed a moment ago (in another process, or here before this copy was refreshed):
    the database holds it, this process's copy does not. Judged by the copy alone, the two saves together would keep
    every administrator out. Refused, nothing is stored and nobody is told."""
    from app.core.models import AuditLog, ManagedSetting
    reg.store(real_db.db, HOSTS, ["b.example.com"], by_name="bob")
    real_db.db.commit()                                               # the copy is not refreshed
    assert reg.held() == {}
    assert aas.save_refusal(NETWORKS, ["127.0.0.1"], address="127.0.0.1", host="vault.example.com") is None
    with pytest.raises(HTTPException) as refused:
        _put(real_db, ["127.0.0.1"], _receipt(real_db.db, real_db.admin))
    assert refused.value.status_code == 400 and "reached the vault as vault.example.com" in refused.value.detail
    real_db.db.expire_all()
    assert [r.key for r in real_db.db.query(ManagedSetting).all()] == [HOSTS]
    assert real_db.db.query(AuditLog).filter(AuditLog.action == "setting_changed").count() == 0
    assert real_db.told == []
    # The other list in force, not merely stored: locked, it keeps nobody out, and the save goes ahead.
    settings.settings_locked_keys = "admin_access_hosts"
    out = _put(real_db, ["127.0.0.1"], _receipt(real_db.db, real_db.admin))
    assert out["status"] == "applied"


@pytest.mark.parametrize("stored", ["nothing", "an empty list"])
@pytest.mark.parametrize("value", [None, []])
def test_clearing_what_narrows_nothing_in_the_app_writes_no_row_and_tells_nobody(real_db, value, stored):
    from app.core.models import AuditLog, ManagedSetting
    if stored == "an empty list":
        reg.store(real_db.db, NETWORKS, [], by_name="bob")
        real_db.db.commit()
    before = [(r.key, r.value, r.version) for r in real_db.db.query(ManagedSetting).all()]
    out = _put(real_db, value, _receipt(real_db.db, real_db.admin))
    assert out["status"] == "unchanged" and out["message"] == "Nothing was narrowed, so nothing was cleared."
    real_db.db.expire_all()
    assert [(r.key, r.value, r.version) for r in real_db.db.query(ManagedSetting).all()] == before
    assert real_db.db.query(AuditLog).filter(AuditLog.action == "setting_changed").count() == 0
    assert real_db.told == []


# --------------------------------------------------------------------------- telling the administrators

@pytest.fixture
def told(monkeypatch):
    seen = {"notices": [], "emails": []}
    admin = types.SimpleNamespace(id=uuid.uuid4(), email="alice@example.com", username="alice")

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

    import app.core.database as database
    monkeypatch.setattr(database, "get_db_context", ctx)
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **k: seen[
        "notices"].append((ntype, title, body, target)))
    monkeypatch.setattr(api, "_fire_action_email_bulk", lambda db, key, recipients, ctx=None: seen["emails"].append(
        (key, recipients, ctx)))
    return seen


def test_a_change_is_told_as_where_the_administration_can_be_reached_from(told):
    sc.announce(sc.CHANGED_AT_ONCE, {"key": NETWORKS, "old": [], "new": ["10.1.0.0/16", "192.0.2.10"]}, "alice")
    ((ntype, title, body, target),) = told["notices"]
    assert (ntype, target) == ("admin_access_change", "#settings/security")
    assert title == "Where the administration can be reached from was changed"
    assert body == ("alice changed “Networks the administration can be reached from” from no narrowing to "
                    "10.1.0.0/16, 192.0.2.10.")
    ((key, recipients, ctx),) = told["emails"]
    assert key == "admin_access_change" and recipients == [("alice@example.com", "alice")]
    assert ctx["change"] == body and ctx["by"] == "alice"
    sc.announce(sc.CHANGED_AT_ONCE, {"key": HOSTS, "old": ["admin.example.com"], "new": []}, "The server's operator")
    assert told["notices"][-1][2] == ("The server's operator changed “Host names the administration can be reached "
                                      "at” from admin.example.com to no narrowing.")


def test_the_records_and_sign_in_kinds_are_told_as_before(told):
    sc.announce(sc.CHANGED_AT_ONCE, {"key": "webauthn_mode", "old": "optional", "new": "required_for_roles"}, "bob")
    sc.announce(sc.CHANGED_AT_ONCE, {"key": "audit_max_days", "old": 30, "new": 60}, "bob")
    assert [(n[0], n[3]) for n in told["notices"]] == [("sign_in_policy_change", "#settings/signin"),
                                                       ("retention_change", "#settings")]
    assert [e[0] for e in told["emails"]] == ["sign_in_policy_change", "retention_change"]


def test_the_email_is_a_system_email_that_says_how_to_undo_it_from_the_host():
    from app.core import email_actions
    spec = email_actions.SPEC_BY_KEY["admin_access_change"]
    assert spec["category"] == email_actions.SYSTEM and spec["name"] == "Where the administration can be reached from"
    body = spec["default_body_html"]
    for token in ("{{action.change}}", "{{action.when}}", "{{action.by}}"):
        assert token in body
    assert "Settings, Security" in body and aas.HOST_CLEAR in body and "records" not in body
    assert len(spec["description"]) <= 500


# --------------------------------------------------------------------------- the host's way back

@pytest.fixture
def host_db(monkeypatch):
    from app.core import audit_privacy, data_requirements, database, one_at_a_time
    from app.core.models import AuditLog, ManagedSetting, ManagedSettingChange, SystemSetting, User
    told = []
    monkeypatch.setattr(sc, "announce", lambda event, details, by=None: told.append((event, dict(details), by)))
    monkeypatch.setattr(audit_privacy, "require", lambda: None)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'host.db'}")
        for model in (User, ManagedSetting, ManagedSettingChange, AuditLog, SystemSetting):
            model.__table__.create(engine)
        one_at_a_time.mark_ready(data_requirements.running_version(), engine=engine)    # the vault's start is done
        factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
        monkeypatch.setattr(database, "SessionLocal", factory)

        @contextmanager
        def ctx():
            s = factory()
            try:
                yield s
            finally:
                s.close()
        monkeypatch.setattr(database, "get_db_context", ctx)
        yield types.SimpleNamespace(factory=factory, told=told)
        engine.dispose()


def _store(factory, **values):
    with factory() as db:
        for key, value in values.items():
            reg.store(db, key, value, by_name="ada")
        db.commit()
    reg.refresh(factory)


def _host(args):
    from app.core import host_operator
    with pytest.raises(host_operator._Answer) as done:
        host_operator._run(host_operator.build_parser().parse_args(args), api)
    return done.value.obj, done.value.code


def test_the_host_shows_the_env_lists_and_the_narrowing_and_changes_nothing(host_db):
    _env(networks="192.0.2.0/24", hosts="*.example.com")
    _store(host_db.factory, **{NETWORKS: ["192.0.2.10"], HOSTS: ["admin.example.com"]})
    answer, code = _host(["admin-access"])
    assert code == 0 and answer["ok"] is True
    assert answer["deployment"] == {"networks": ["192.0.2.0/24"], "hosts": ["*.example.com"]}
    assert answer["narrowing"] == {"networks": ["192.0.2.10"], "hosts": ["admin.example.com"]}
    assert answer["stored"] == answer["narrowing"] and answer["warnings"] == []
    assert answer["locked"] == {"networks": False, "hosts": False}
    _env(networks="192.0.2.0/24", hosts="*.example.com", locked="admin_access")
    answer, _code = _host(["admin-access"])
    assert answer["locked"] == {"networks": True, "hosts": True}
    assert answer["narrowing"] == {"networks": [], "hosts": []}
    assert answer["stored"] == {"networks": ["192.0.2.10"], "hosts": ["admin.example.com"]}
    # One key alone may be locked: each list says whether it is.
    _env(networks="192.0.2.0/24", hosts="*.example.com", locked="admin_access_hosts")
    answer, _code = _host(["admin-access"])
    assert answer["locked"] == {"networks": False, "hosts": True}
    assert answer["narrowing"] == {"networks": ["192.0.2.10"], "hosts": []}
    assert host_db.told == []


@pytest.mark.parametrize("args", [["clear-admin-access"], ["clear-admin-access", "--confirm", "yes"],
                                  ["clear-admin-access", "--confirm", "Clear-Admin-Access"]])
def test_clearing_from_the_host_needs_its_confirmation(host_db, args):
    from app.core.models import ManagedSetting
    _store(host_db.factory, **{NETWORKS: ["192.0.2.10"]})
    answer, code = _host(args)
    assert code == 2 and answer["ok"] is False and "--confirm clear-admin-access" in answer["error"]
    with host_db.factory() as db:
        assert db.get(ManagedSetting, NETWORKS).value == ["192.0.2.10"]
    assert host_db.told == []


def test_clearing_from_the_host_works_while_the_lock_stands_and_writes_the_operators_rows(host_db):
    from app.core.models import AuditLog, ManagedSetting
    _store(host_db.factory, **{NETWORKS: ["192.0.2.10"], HOSTS: ["admin.example.com"]})
    _env(locked="admin_access")
    # Locked, neither the panel nor the registry's own store will clear it.
    with host_db.factory() as db:
        with pytest.raises(reg.SettingRefused):
            reg.store(db, NETWORKS, None, by_name="ada")
    answer, code = _host(["clear-admin-access", "--confirm", "clear-admin-access"])
    assert code == 0 and answer["ok"] is True and answer["cleared"] == ["networks", "hosts"]
    assert answer["stored"] == {"networks": None, "hosts": None} and answer["narrowing"] == {"networks": [],
                                                                                              "hosts": []}
    with host_db.factory() as db:
        rows = {r.key: r for r in db.query(ManagedSetting).all()}
        assert {k: (r.value, r.updated_by, r.updated_by_name) for k, r in rows.items()} == {
            NETWORKS: (None, None, "operator@host"), HOSTS: (None, None, "operator@host")}
        assert sorted(r.version for r in rows.values()) == [3, 4]
        audits = db.query(AuditLog).filter(AuditLog.action == "setting_changed").all()
        assert sorted((a.resource_id, a.username, a.user_id) for a in audits) == [
            (HOSTS, "operator@host", None), (NETWORKS, "operator@host", None)]
        by_key = {a.resource_id: a.details for a in audits}
        assert by_key[NETWORKS] == {"key": NETWORKS, "old": ["192.0.2.10"], "new": [], "setting": None,
                                    "superseded": []}
    assert [(e, d["key"], d["old"], d["new"], by) for e, d, by in host_db.told] == [
        (sc.CHANGED_AT_ONCE, NETWORKS, ["192.0.2.10"], [], "The server's operator"),
        (sc.CHANGED_AT_ONCE, HOSTS, ["admin.example.com"], [], "The server's operator")]
    # Lifting the lock brings nothing back.
    _env()
    assert reg.resolve(NETWORKS) == [] and admin_access.rule().empty
    # Cleared already: a second clear writes no row and tells nobody.
    del host_db.told[:]
    answer, code = _host(["clear-admin-access", "--confirm", "clear-admin-access"])
    assert code == 0 and answer["cleared"] == [] and host_db.told == []
    with host_db.factory() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "setting_changed").count() == 2
        assert sorted(r.version for r in db.query(ManagedSetting).all()) == [3, 4]


def test_clearing_when_nothing_is_stored_writes_nothing(host_db):
    from app.core.models import AuditLog
    answer, code = _host(["clear-admin-access", "--confirm", "clear-admin-access"])
    assert code == 0 and answer["cleared"] == []
    assert answer["message"] == "Nothing was narrowed, so nothing was cleared."
    with host_db.factory() as db:
        assert db.query(AuditLog).count() == 0
    assert host_db.told == []


def test_clearing_an_empty_list_from_the_host_writes_nothing(host_db):
    """An empty list narrows nothing, as nothing stored does: no row, no notice, nothing said cleared."""
    from app.core.models import AuditLog, ManagedSetting
    _store(host_db.factory, **{NETWORKS: [], HOSTS: ["admin.example.com"]})
    answer, code = _host(["clear-admin-access", "--confirm", "clear-admin-access"])
    assert code == 0 and answer["cleared"] == ["hosts"] and "message" not in answer
    with host_db.factory() as db:
        assert [(a.resource_id, a.details["old"]) for a in db.query(AuditLog).all()] == [
            (HOSTS, ["admin.example.com"])]
        assert db.get(ManagedSetting, NETWORKS).version == 1           # untouched
    assert [(d["key"], by) for _e, d, by in host_db.told] == [(HOSTS, "The server's operator")]


def test_clearing_a_stored_list_that_no_longer_reads_records_the_list_it_removes(host_db):
    """Ignored by the registry (not in its usual spelling), the stored list is what the start warning sends the
    operator to clear: the row and the notice name it, never "no narrowing"."""
    from app.core.models import AuditLog
    with host_db.factory() as db:
        reg._write(db, NETWORKS, ["192.0.2.10/32"], by_id=None, by_name="ada", now=None)
        db.commit()
    reg.refresh(host_db.factory)
    assert reg.resolve(NETWORKS) == [] and any("no longer reads" in s for s in aas.start_warnings())
    answer, code = _host(["clear-admin-access", "--confirm", "clear-admin-access"])
    assert code == 0 and answer["cleared"] == ["networks"]
    with host_db.factory() as db:
        (audit,) = db.query(AuditLog).all()
        assert audit.details["old"] == ["192.0.2.10/32"] and audit.details["new"] == []
    ((event, details, by),) = host_db.told
    assert details["old"] == ["192.0.2.10/32"] and details["new"] == []


def test_the_host_clear_tells_no_one_when_its_commit_fails(host_db, monkeypatch):
    """Told only after the commit: a clear that was not saved (a lock wait run out, say) must not tell every
    administrator, in a lockout, that the narrowing is gone."""
    from app.core import host_operator
    _store(host_db.factory, **{NETWORKS: ["192.0.2.10"]})
    db = host_db.factory()
    try:
        monkeypatch.setattr(db, "commit", lambda: (_ for _ in ()).throw(RuntimeError("lock wait ran out")))
        with pytest.raises(RuntimeError):
            host_operator.clear_admin_access(db)
    finally:
        db.close()
    assert host_db.told == []


def test_the_host_answers_one_json_line_with_the_refusals_exit_status(host_db, monkeypatch, capsys):
    import sys
    from app.core import host_operator, surfaces
    monkeypatch.setattr(surfaces, "_declared", surfaces._declared)       # the tool declares its surface
    monkeypatch.setitem(sys.modules, "app.api.api_server", api)
    monkeypatch.setattr(host_operator, "load_the_stored_settings", lambda: None)
    monkeypatch.setattr(host_operator, "_wait_for_background_work", lambda started_before: None)
    _store(host_db.factory, **{HOSTS: ["admin.example.com"]})
    capsys.readouterr()
    assert host_operator.run(["clear-admin-access"]) == 2
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines == [{"ok": False, "error": "Type --confirm clear-admin-access to clear where the administration "
                                            "can be reached from. Nothing was changed."}]
    assert host_operator.run(["clear-admin-access", "--confirm", "clear-admin-access"]) == 0
    (line,) = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert line["ok"] is True and line["cleared"] == ["hosts"]


def test_the_host_actions_are_in_the_tools_usage():
    from app.core import host_operator
    assert {"admin-access", "clear-admin-access"} <= set(host_operator.ACTIONS)
    assert "python -m app.core.host_operator admin-access\n" in host_operator.__doc__
    assert "python -m app.core.host_operator clear-admin-access --confirm clear-admin-access\n" in host_operator.__doc__


def test_the_registry_clear_ignores_the_lock_and_writes_only_none(host_db):
    from app.core.models import ManagedSetting
    _store(host_db.factory, **{NETWORKS: ["192.0.2.10"]})
    _env(locked="*")
    with host_db.factory() as db:
        version = reg.clear(db, NETWORKS, by_name="operator@host")
        db.commit()
        row = db.get(ManagedSetting, NETWORKS)
        assert (row.value, row.version, version) == (None, 2, 2)
        with pytest.raises(reg.SettingRefused):
            reg.clear(db, "not_a_setting", by_name="operator@host")
    import inspect
    assert list(inspect.signature(reg.clear).parameters) == ["db", "key", "by_name", "now"]


def test_a_setting_whose_change_deletes_sooner_is_never_cleared_from_the_host(host_db):
    """Such a change is sealed in the audit chain, which the host's clear does not write."""
    sooner = next(spec for spec in reg.all_specs() if spec.reduction is not None and spec.editable == reg.ADMIN)
    with host_db.factory() as db:
        with pytest.raises(reg.SettingRefused):
            sc.clear_by_host(db, sooner.key, by_name="operator@host")


# --------------------------------------------------------------------------- the documentation

def test_the_env_example_and_the_settings_say_how_to_narrow_and_undo_it():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "Administrators may narrow both lists in Settings, Security" in text
    assert aas.HOST_CLEAR in text
    # The lock is added to what SETTINGS_LOCKED_KEYS holds (replacing it would unlock the rest), and applies only
    # after a restart.
    assert "add admin_access to SETTINGS_LOCKED_KEYS (comma-separated, keeping what is there)" in text
    assert "python dockvault.py restart" in text and "SETTINGS_LOCKED_KEYS=admin_access" not in text
    config = (ROOT / "app" / "core" / "config.py").read_text(encoding="utf-8")
    assert "Administrators may narrow both lists in Settings, Security, never widen them" in config
    assert aas.HOST_CLEAR in config and "SETTINGS_LOCKED_KEYS=admin_access" not in config
    assert "added to what it holds, comma-separated" in config
    inventory = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    assert "at most one row per source and reason every five minutes" in inventory
