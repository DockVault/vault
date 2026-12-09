"""Settings, Security: an administrator narrows where the administration can be reached from, never widens it.

ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS (.env) say where the administration may be reached from
(app/core/admin_access.py). Two settings of the registry (app/core/settings_registry.py), saved through their own
route (app/api/admin_access_router.py) under their own fixed step-up, narrow them:

- ``admin_access_networks``: addresses and ranges the client address must also be in;
- ``admin_access_hosts``: host names, or ``*.`` patterns, the Host header must also name.

An empty list (the default) narrows nothing. The gate applies the .env lists and these together, each when it is not
empty, so a narrowing can only take addresses and hosts away from what .env allows: it never widens it, whatever it
holds. A save is refused when an entry is outside a .env list of its kind that is not empty, when a host name is one
the Host check (ALLOWED_HOSTS) would refuse, or when the rule the save makes would keep out the administrator saving
it, judged by their address and Host exactly as the gate judges them (save_refusal). A save that clears a list
(``null`` or ``[]``) is never refused: it is the way back.

A stored value is checked by its spelling alone (each entry written as the route stores it, each once, within the
bounds), never against .env or ALLOWED_HOSTS: a stored value that does not pass is ignored by the registry, so a
check against .env would drop the whole narrowing without a word whenever .env changed. What the start finds wrong
with the narrowing it says instead (start_warnings, also in the page's answer): lists that share no address or host
with .env, or host names ALLOWED_HOSTS no longer admits, so that no administrator can reach the administration; a
stored value that no longer reads; a narrowing the lock sets aside; a host narrowing with no list of networks in
force; and, as for the .env list, where the address the networks are checked against could be chosen by the client
(TRUST_ALL_PROXIES, a TRUSTED_PROXIES range, the container's gateway listed alone).

A save is judged twice: before its step-up, against this process's copy of the other list, so a refusal spends no
step-up; and again inside its transaction, under the changes' lock, against the other list as the database holds it,
so that two saves of the two lists at once cannot together keep every administrator out
(app/api/admin_access_router.py).

The deployment can set the narrowing aside: SETTINGS_LOCKED_KEYS naming ``admin_access`` (or ``*``) leaves the .env
lists alone in force while the lock stands, and the stored narrowing applies again once the lock is lifted. The
server's operator removes it from the host, lock or no lock (app/core/host_operator.py)::

    python -m app.core.host_operator clear-admin-access --confirm clear-admin-access
"""
from __future__ import annotations

import ipaddress
from typing import List, Optional, Tuple

from app.core import admin_access
from app.core import settings_registry as registry

GROUP = "admin_access"
PAGE = "security"
SINCE = "0.37.0"
NETWORKS = "admin_access_networks"
HOSTS = "admin_access_hosts"
KEYS = (NETWORKS, HOSTS)
# The fixed step-up every save asks for (app/core/second_factor_actions.py, FIXED_STEP_UP_ACTIONS), as the two
# settings name it (SettingSpec.step_up).
STEP_UP_ACTION = "admin.admin_access.write"
# At most so many entries in each list, and so many characters in an entry (the longest host name).
MAX_ENTRIES = 64
MAX_ENTRY_LENGTH = 253
# How to undo a narrowing from the host, as the messages name it.
HOST_CLEAR = "python -m app.core.host_operator clear-admin-access --confirm clear-admin-access"
# What a clear answers when there was no narrowing to clear (in the app and from the host).
NOTHING_NARROWED = "Nothing was narrowed, so nothing was cleared."

# The .env names in the reasons admin_access gives for an entry of a .env list, as this page names the same thing.
_WORDING = (("list addresses in ADMIN_ALLOWED_NETWORKS", "list addresses among the networks instead"),
            ("leave ADMIN_ALLOWED_HOSTS empty for that", "leave the list empty for that"))


def _worded(reason: str) -> str:
    for said, meant in _WORDING:
        reason = reason.replace(said, meant)
    return reason


# --------------------------------------------------------------------------- spelling

def spelled(net) -> str:
    """A network as this page writes it: a single address alone ("192.0.2.10"), a range as ``str(net)``."""
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def canonical_network(entry: str) -> Tuple[Optional[str], Optional[str]]:
    """(the entry as the route stores it, None), or (None, why it is not an address or a range)."""
    net, wrong = admin_access._network(entry.strip())
    if wrong:
        return None, wrong
    return spelled(net), None


def canonical_host(entry: str) -> Tuple[Optional[str], Optional[str]]:
    """(the entry as the route stores it: lower case, no port, no final dot, None), or (None, why it is not a host
    name or a ``*.`` pattern)."""
    name, wrong = admin_access._host(entry)
    if wrong:
        return None, _worded(wrong)
    return name, None


def _canonical_of(key: str):
    return canonical_network if key == NETWORKS else canonical_host


def _order(key: str, entry: str):
    if key == NETWORKS:
        net = ipaddress.ip_network(entry)
        return (net.version, int(net.network_address), net.prefixlen)
    return (entry,)


def canonical(key: str, value):
    """``value`` as the route stores it: each entry in its canonical spelling, each once, networks by version and
    address, host names in order. An empty list is ``null``: both mean no narrowing, so they are one value and
    clearing what is clear already changes nothing. An entry that does not read is kept as it was given, after the
    others, so the registry's check refuses it with its reason; anything but a list of text, and ``null``, are
    returned as they are."""
    if key in KEYS and value == []:
        return None
    if (key not in KEYS or not isinstance(value, list) or len(value) > MAX_ENTRIES
            or not all(isinstance(v, str) for v in value)):
        return value              # the registry's check refuses it as it is (too many entries, not text)
    canonical_of = _canonical_of(key)
    good, bad = set(), []
    for entry in value:
        written = canonical_of(entry)[0] if len(entry) <= MAX_ENTRY_LENGTH else None
        if written is None:
            bad.append(entry)
        else:
            good.add(written)
    return sorted(good, key=lambda e: _order(key, e)) + bad


def _validate(key: str, value) -> Optional[str]:
    """The spec's check: spelling only (canonical, each once, the bounds). Never .env or ALLOWED_HOSTS (the module
    docstring)."""
    what = "networks" if key == NETWORKS else "host names"
    if len(value) > MAX_ENTRIES:
        return f"At most {MAX_ENTRIES} {what} may be listed."
    canonical_of = _canonical_of(key)
    seen = set()
    for entry in value:
        if len(entry) > MAX_ENTRY_LENGTH:
            return f"An entry is longer than {MAX_ENTRY_LENGTH} characters."
        written, wrong = canonical_of(entry)
        if wrong:
            return wrong
        if written != entry:
            return f"{entry!r} is written {written!r} here."
        if entry in seen:
            return f"{entry!r} is listed twice."
        seen.add(entry)
    return None


def _valid_networks(value) -> Optional[str]:
    return _validate(NETWORKS, value)


def _valid_hosts(value) -> Optional[str]:
    return _validate(HOSTS, value)


registry.register(registry.SettingSpec(
    key=NETWORKS, kind="list", default=[], env=None, editable=registry.ADMIN, lockable=True,
    validate=_valid_networks, group=GROUP, page=PAGE, since=SINCE, level=registry.ADVANCED, step_up=STEP_UP_ACTION,
    label="Networks the administration can be reached from",
    help="Addresses and ranges, IPv4 and IPv6 (192.0.2.0/24, 2001:db8::/32, 203.0.113.7), the administration "
         "answers from. They narrow ADMIN_ALLOWED_NETWORKS when the deployment sets it, and never widen it: each "
         "must be inside it. Empty: no narrowing. From anywhere else the administration's pages answer as if they "
         "did not exist, and Activity records the attempt. A range never covers the container's gateway, and its "
         "address listed alone admits every connection Docker relays to the published port, so list it only with "
         "the web port published on loopback (WEB_BIND=127.0.0.1). A save that would keep you out is refused. If no "
         "administrator can reach the administration any more, the server's operator clears this from the host: "
         f"{HOST_CLEAR}."))
registry.register(registry.SettingSpec(
    key=HOSTS, kind="list", default=[], env=None, editable=registry.ADMIN, lockable=True,
    validate=_valid_hosts, group=GROUP, page=PAGE, since=SINCE, level=registry.ADVANCED, step_up=STEP_UP_ACTION,
    label="Host names the administration can be reached at",
    help="Host names, or *.example.com patterns, the browser must ask for to reach the administration. They "
         "narrow ADMIN_ALLOWED_HOSTS when the deployment sets it, and never widen it: each must be covered by it, "
         "and be in ALLOWED_HOSTS. Empty: no narrowing. The host is chosen by the client, so on its own this holds "
         "only behind a reverse proxy that serves those names: list networks too. A save that would keep you out "
         f"is refused. If no administrator can reach the administration any more, the server's operator clears "
         f"this from the host: {HOST_CLEAR}."))


# --------------------------------------------------------------------------- what is in force

def _settings():
    from app.core.config import settings
    return settings


def deployment(settings=None) -> Tuple[tuple, tuple]:
    """(networks, hosts): the .env lists as the gate reads them (parsed networks, host names in lower case)."""
    settings = settings if settings is not None else _settings()
    rule_ = admin_access._parse(str(getattr(settings, "admin_allowed_networks", "") or ""),
                                str(getattr(settings, "admin_allowed_hosts", "") or ""))
    return rule_.networks, rule_.hosts


def deployment_lists(settings=None) -> dict:
    """The .env lists as this page writes them: ``{"networks": [...], "hosts": [...]}``."""
    nets, hosts = deployment(settings)
    return {"networks": [spelled(n) for n in nets], "hosts": list(hosts)}


def _resolved(key: str) -> list:
    """The list in force for ``key`` from this process's copy. A key nobody registered narrows nothing while nothing
    is stored for it; with a value stored for it, it is an error (the caller falls back), never a quiet "none"."""
    if registry.spec_for(key) is None:
        if registry.held().get(key, (None, None))[0] is None:
            return []
        raise LookupError(f"{key} is stored but no setting describes it")
    value = registry.resolve(key)
    return [e for e in value if isinstance(e, str)] if isinstance(value, list) else []


def in_force() -> Tuple[tuple, tuple]:
    """(networks, hosts): the narrowing in force, parsed (empty: no narrowing): the administrator's stored lists
    when they are valid and not locked, from this process's copy of the registry. Raises on a copy that cannot be
    read; admin_access.rule() falls back then."""
    nets = tuple(net for net, _w in (admin_access._network(e) for e in _resolved(NETWORKS)) if net is not None)
    hosts = tuple(name for name, _w in (admin_access._host(e) for e in _resolved(HOSTS)) if name is not None)
    return nets, hosts


def _parsed(key: str, value) -> Tuple[tuple, tuple]:
    """(networks, hosts) with ``value`` (a list in force for ``key``, or None) parsed into its place, the other
    empty."""
    entries = [e for e in value if isinstance(e, str)] if isinstance(value, list) else []
    if key == NETWORKS:
        return tuple(net for net, _w in (admin_access._network(e) for e in entries) if net is not None), ()
    return (), tuple(name for name, _w in (admin_access._host(e) for e in entries) if name is not None)


def in_force_lists() -> dict:
    """The narrowing in force as this page writes it: ``{"networks": [...], "hosts": [...]}``."""
    nets, hosts = in_force()
    return {"networks": [spelled(n) for n in nets], "hosts": list(hosts)}


# --------------------------------------------------------------------------- a save

def _covers(allowed: str, entry: str) -> bool:
    """Whether every host ``entry`` (a name or a ``*.`` pattern) matches is one ``allowed`` matches: the same entry,
    or under an ``allowed`` pattern (``*.example.com`` covers ``a.example.com`` and ``*.a.example.com``, never
    ``example.com`` itself)."""
    if allowed == entry:
        return True
    if not allowed.startswith("*."):
        return False
    name = entry[2:] if entry.startswith("*.") else entry
    return name.endswith(allowed[1:])


def _outside(key: str, entries, settings) -> Optional[str]:
    """Why an entry of ``entries`` is outside what the deployment allows, or None."""
    env_nets, env_hosts = deployment(settings)
    if key == NETWORKS:
        if not env_nets:
            return None
        listed = ", ".join(spelled(n) for n in env_nets)
        for entry in entries:
            net, _w = admin_access._network(entry)
            if net is not None and not any(net.version == e.version and net.subnet_of(e) for e in env_nets):
                return (f"{entry} is outside ADMIN_ALLOWED_NETWORKS ({listed}): this list can only narrow it, never "
                        "widen it.")
        return None
    for entry in entries:
        name, _w = admin_access._host(entry)
        if name is None:
            continue
        if env_hosts and not any(_covers(allowed, name) for allowed in env_hosts):
            return (f"{entry} is not covered by ADMIN_ALLOWED_HOSTS ({', '.join(env_hosts)}): this list can only "
                    "narrow it, never widen it.")
        if not admin_access._admitted_by_allowed_hosts(name, getattr(settings, "allowed_hosts", "")):
            return (f"{entry} is not in ALLOWED_HOSTS, whose Host check refuses a request for it before the "
                    "administration is reached: the deployment must add it there first.")
    return None


def _shown_host(host: str) -> str:
    return host if host and len(host) <= MAX_ENTRY_LENGTH and host.isprintable() else "that host"


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _you_outside(reason: str, key: str, address, host: str) -> str:
    """The refusal of a save that would keep out the administrator saving it, naming their address or host and what
    to add."""
    from app.core import net_utils
    keep = "Saving this would keep you out of the administration: "
    if reason == admin_access.NETWORK:
        parsed = net_utils._parse_ip(address) if address else None
        if parsed is None:
            return (keep + "your address could not be read, and the networks it would leave in force admit only "
                    "addresses they can read. Nothing was saved.")
        where = "the list" if key == NETWORKS else "the networks"
        if parsed in admin_access._gateways():
            # Never the advice alone: the gateway listed on its own holds nothing back on most deployments.
            return (keep + f"you are connected from {parsed}, the container's gateway, which a range never covers. "
                    f"Listed on its own it admits every connection Docker relays to the published port (IPv6 "
                    f"clients, clients on this host, on Docker Desktop every client), so add {parsed} on its own to "
                    f"{where} only with the web port published on loopback (WEB_BIND=127.0.0.1); otherwise reach "
                    "the vault through a reverse proxy named in TRUSTED_PROXIES, so that your own address is seen.")
        return (keep + f"you are connected from {parsed}, and the networks it would leave in force do not cover "
                f"that address. Add {parsed}, or a range that holds it, to {where} first.")
    where = "the list" if key == HOSTS else "the host names"
    return (keep + f"you reached the vault as {_shown_host(host)}, and the host names it would leave in force do not "
            f"cover that name. Add {_shown_host(host)} to {where} first.")


def other_key(key: str) -> str:
    """The other list of the two: a save of one is judged with the other as it is in force."""
    return HOSTS if key == NETWORKS else NETWORKS


# What save_refusal is given when the caller names no value for the other list: this process's copy then gives it.
_FROM_THIS_PROCESS = object()


def save_refusal(key: str, value, *, address, host: str, settings=None, other=_FROM_THIS_PROCESS) -> Optional[str]:
    """Why an administrator connected from ``address``, who reached the vault as ``host`` (admin_access.saver), may
    not save ``value`` (as canonical() writes it) for ``key``, in plain words, or None. Pure: it reads the .env
    lists, ALLOWED_HOSTS and, unless ``other`` gives it, the other list in force from this process, never the
    database. ``other`` is the other list's value in force (a list, or None for none), as the route reads it from
    the database inside the change's transaction, so two saves of the two lists at once cannot each pass against the
    other as it was before.

    Refused: an entry outside a .env list of its kind that is not empty (networks: inside one of the same version;
    hosts: the same entry, or under one of its ``*.`` patterns, never that pattern's own name); a host name the Host
    check would refuse (ALLOWED_HOSTS); then, for a list that is not empty, the saver's address (a networks save) or
    host (a hosts save) that does not read, and a rule (.env, this list and the other one as in force) that would
    keep the saver out. A save that clears the list (``null`` or ``[]``) is never refused."""
    if value is None or value == []:
        return None
    spec = registry.spec_for(key)
    if spec is None or key not in KEYS:
        return f"{key} is not a setting of where the administration can be reached from."
    why = registry.check_value(spec, value)
    if why:
        return why
    settings = settings if settings is not None else _settings()
    why = _outside(key, value, settings)
    if why:
        return why
    if key == NETWORKS:
        from app.core import net_utils
        if (net_utils._parse_ip(address) if address else None) is None:
            return ("Your address could not be read, so the vault cannot tell whether this list would keep you out "
                    "of the administration. Nothing was saved.")
    elif not host:
        return ("Your browser named no host, so a list of host names would keep you out of the administration. "
                "Reach the vault at one of its host names, add that name here, and save again.")
    elif _is_address(host):
        return (f"You reached the vault at {_shown_host(host)}, an address rather than a host name, so a list of host "
                "names would keep you out of the administration. Reach the vault at one of its host names, add that "
                "name here, and save again.")
    env_nets, env_hosts = deployment(settings)
    other_nets, other_hosts = in_force() if other is _FROM_THIS_PROCESS else _parsed(other_key(key), other)
    if key == NETWORKS:
        nets = tuple(net for net, _w in (admin_access._network(e) for e in value) if net is not None)
        proposed = admin_access.Rule(env_nets, env_hosts, nets, other_hosts)
    else:
        hosts = tuple(name for name, _w in (admin_access._host(e) for e in value) if name is not None)
        proposed = admin_access.Rule(env_nets, env_hosts, other_nets, hosts)
    reason = admin_access.refusal(proposed, address, host)
    return _you_outside(reason, key, address, host) if reason else None


# --------------------------------------------------------------------------- what the start says

def _networks_meet(ours, theirs) -> bool:
    """Whether some address is admitted by a network of each list (networks nest or are apart, so two that overlap
    share the smaller one; a range never covers the container's gateway, so a gateway shared with a range counts
    only where both list it alone)."""
    gateways = admin_access._gateways()
    for a in ours:
        for b in theirs:
            if a.version != b.version or not a.overlaps(b):
                continue
            small = a if a.num_addresses <= b.num_addresses else b
            if (small.num_addresses == 1 and small.network_address in gateways
                    and not (a.num_addresses == 1 and b.num_addresses == 1)):
                continue
            return True
    return False


def _hosts_meet(ours, theirs) -> bool:
    return any(_covers(a, b) or _covers(b, a) for a in ours for b in theirs)


def _warnings(settings) -> List[str]:
    out = []
    rows = registry.held()
    names = {NETWORKS: "ADMIN_ALLOWED_NETWORKS", HOSTS: "ADMIN_ALLOWED_HOSTS"}
    for key in KEYS:
        spec = registry.spec_for(key)
        stored = rows.get(key, (None, None))[0]
        if spec is None or stored is None:
            continue
        if registry.is_locked(spec):
            if stored:
                out.append(f"SETTINGS_LOCKED_KEYS sets aside \"{spec.label}\" stored in Settings, Security: "
                           f"{names[key]} alone applies while the lock stands, and the stored list applies again "
                           f"once it is lifted. The server's operator removes it with: {HOST_CLEAR}")
            continue
        why = registry.check_value(spec, stored)
        if why:
            out.append(f"\"{spec.label}\" stored in Settings, Security no longer reads ({why}), so it is ignored and "
                       f"{names[key]} alone applies. An administrator saves the list again, or the server's operator "
                       f"clears it with: {HOST_CLEAR}")
    env_nets, env_hosts = deployment(settings)
    nets, hosts = in_force()
    if env_nets and nets and not _networks_meet(env_nets, nets):
        out.append("ADMIN_ALLOWED_NETWORKS and the networks listed in Settings, Security share no address, so no "
                   "administrator can reach the administration: change ADMIN_ALLOWED_NETWORKS, or have the server's "
                   f"operator clear the list with: {HOST_CLEAR}")
    if env_hosts and hosts and not _hosts_meet(env_hosts, hosts):
        out.append("ADMIN_ALLOWED_HOSTS and the host names listed in Settings, Security share no host, so no "
                   "administrator can reach the administration: change ADMIN_ALLOWED_HOSTS, or have the server's "
                   f"operator clear the list with: {HOST_CLEAR}")
    if hosts and not env_nets and not nets:
        out.append("The host names listed in Settings, Security apply with no list of networks: the Host header is "
                   "chosen by the client, so they hold only behind a reverse proxy that serves those names alone.")
    # Where the address the narrowing is checked against could be chosen by the client: the caveats the .env list
    # gets (admin_access.warnings), for the networks listed here.
    out.extend(admin_access.address_caveats(nets, settings, "The networks listed in Settings, Security",
                                            "The networks listed in Settings, Security name"))
    # A name ALLOWED_HOSTS no longer admits (it changed after the save): the Host check refuses a request for it
    # before the administration is reached. Every name refused keeps every administrator out.
    allowed_hosts = getattr(settings, "allowed_hosts", "")
    refused = [name for name in hosts if not admin_access._admitted_by_allowed_hosts(name, allowed_hosts)]
    if hosts and len(refused) == len(hosts):
        out.append(f"ALLOWED_HOSTS refuses every host name listed in Settings, Security ({', '.join(refused)}), so no "
                   "administrator can reach the administration: add them to ALLOWED_HOSTS, or have the server's "
                   f"operator clear the list with: {HOST_CLEAR}")
    elif refused:
        out.append(f"ALLOWED_HOSTS refuses {', '.join(refused)}, listed in Settings, Security: a request for it never "
                   "reaches the administration.")
    return out


def start_warnings(settings=None) -> List[str]:
    """What the web process says at start about the narrowing (the module docstring), one sentence each, once the
    registry's copy is loaded. Never raises."""
    try:
        return _warnings(settings if settings is not None else _settings())
    except Exception as exc:  # noqa: BLE001 -- the start goes on; the gate falls back on its own
        return [f"The narrowing of where the administration can be reached from could not be checked "
                f"({type(exc).__name__})."]


def host_view(settings=None) -> dict:
    """What the server's operator is shown from the host (app/core/host_operator.py, admin-access): the .env
    lists, the narrowing in force, the lists stored (shown whether or not they apply), whether the deployment
    locks each list (SETTINGS_LOCKED_KEYS may name one key alone), and what the start would say."""
    rows = registry.held()
    stored = {key: rows.get(key, (None, None))[0] for key in KEYS}

    def locked(key):
        spec = registry.spec_for(key)
        return spec is not None and registry.is_locked(spec)
    return {"deployment": deployment_lists(settings), "narrowing": in_force_lists(),
            "stored": {"networks": stored[NETWORKS], "hosts": stored[HOSTS]},
            "locked": {"networks": locked(NETWORKS), "hosts": locked(HOSTS)}, "warnings": start_warnings(settings)}
