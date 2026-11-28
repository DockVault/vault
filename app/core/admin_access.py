"""Where the administration may be reached from: ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS.

The routes app/core/surfaces.py classifies as the administration's answer only a request from an allowed address and,
where host names are listed, for an allowed host, on every surface that serves them (a combined deployment too). Empty
lists allow any (as every release before them). A request from outside is answered as the user surface answers it:
the administration's routes are not there for it, so the router itself answers 404 like a path that does not exist (or
405 or a redirect, exactly as for a deployment without those routes), with every header a 404 carries; a route the
route table does not know is not there for it either. And no administrator power applies to it: an administrator who
signs in from outside works as a user on every route (request_refused, read by app/core/admin_power.py). One Activity
row records an attempt, at most once per source in a window.

How: AdminAccessMiddleware runs just inside ClientIPMiddleware, once the client address is known and before anything
reads the body, checks a session or counts the request against a budget. For a request outside the rule it puts a
mark in the scope and lets the request go on. Every administration route's ``matches`` is wrapped at start
(hide_from_refused): with the mark in the scope it answers "no match", so the router goes on to the next route as if
the administration's were not registered, and the mark notes the route it hid. The router's own choice (first full
match, then a method mismatch, then the trailing-slash redirect) decides the answer; nothing here repeats it.

The client address is the one app/core/net_utils.client_ip decides from TRUSTED_PROXIES. A range never covers the
container's gateway (every connection Docker relays arrives from it): only the gateway's own address, listed alone,
allows it, the rule TRUSTED_PROXIES follows. The host is the Host header, in lower case, without its port or a final
dot; X-Forwarded-Host is not read anywhere in the app, and a reverse proxy must pass the Host on.
"""
from __future__ import annotations

import ipaddress
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import lru_cache
from typing import List, Optional, Tuple

# The scope key of the mark a request outside the rule carries (an object, so a copy of the scope shares it).
MARK = "dockvault.admin_access_refused"
NETWORK, HOST = "network", "host"
AUDIT_ACTION = "admin_access_refused_outside"
# At most one Activity row per reason and source in this window, and so many in an hour for the whole deployment:
# the rows are kept as security records, and anyone who can reach the address can cause one.
SOURCE_WINDOW_SECONDS = 300
DEPLOYMENT_ROWS_PER_HOUR = 20

# The request in progress came from outside the rule (set by AdminAccessMiddleware for its duration). Work it hands
# to a thread sees it where the hop copies the context, as the app's offloads do (app/core/off_loop.py,
# app/core/auth_offload.py); the account a request signed in with also carries it (_admin_power_withheld).
_REFUSED: ContextVar = ContextVar("dv_admin_access_refused", default=None)


def request_refused() -> bool:
    """Whether the request in progress came from outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS: then no
    administrator power applies to it."""
    return _REFUSED.get() is not None


# --- reading the two lists ------------------------------------------------------------------------------------------

def _entries(raw) -> List[str]:
    return [e.strip() for e in str(raw or "").split(",") if e.strip()]


def _network(entry: str):
    """``entry`` as a network, or the reason it is not one an allow-list takes."""
    if "%" in entry:
        return None, f"{entry!r} names an interface (a zone id): write the address alone"
    try:
        net = ipaddress.ip_network(entry, strict=True)
    except ValueError as wrong:
        if "host bits set" in str(wrong):
            loose = ipaddress.ip_network(entry, strict=False)
            return None, f"{entry!r} has host bits set: write {loose} for the range, or the address alone"
        return None, f"{entry!r} is not an address or a range"
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped is not None:
        return None, f"{entry!r} is an IPv4 range written as IPv6: write it in IPv4"
    return net, None


def _host(entry: str):
    """``entry`` as a host name or a ``*.`` pattern, in lower case without a port or a final dot, or the reason it is
    not one."""
    text = entry.strip().lower()
    if "://" in text or "/" in text:
        return None, f"{entry!r} is not a host name: write the name alone (admin.example.com)"
    if text.startswith("["):
        return None, f"{entry!r} is an address: list addresses in ADMIN_ALLOWED_NETWORKS"
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    if text in ("*", "*.", "0.0.0.0", ""):
        return None, f"{entry!r} allows any host: leave ADMIN_ALLOWED_HOSTS empty for that"
    name = text[2:] if text.startswith("*.") else text
    if "*" in name or ":" in name or not all(part and len(part) <= 63 for part in name.split(".")) \
            or not all(ch.isalnum() or ch in "-." for ch in name):
        return None, f"{entry!r} is not a host name or a *. pattern"
    try:
        ipaddress.ip_address(name)
        return None, f"{entry!r} is an address: list addresses in ADMIN_ALLOWED_NETWORKS"
    except ValueError:
        pass
    return text, None


def _admitted_by_allowed_hosts(name: str, allowed_hosts_raw) -> bool:
    """Whether the Host check (ALLOWED_HOSTS) lets a request for ``name`` (or, for a pattern, for every name under
    it) through to the app: the administration's host must reach it."""
    from app.core.allowed_hosts import middleware_hosts
    hosts = middleware_hosts(allowed_hosts_raw)
    if not hosts:
        return True
    for allowed in hosts:
        if allowed == "*" or allowed == name:
            return True
        if allowed.startswith("*.") and name.endswith(allowed[1:]):
            return True
    return False


def problems(candidate) -> List[str]:
    """What stops the start in the two lists, one sentence each (none is a secret): every entry must read as what
    its list takes, since an entry dropped quietly could leave the list empty, which allows any."""
    out = []
    for entry in _entries(getattr(candidate, "admin_allowed_networks", "")):
        _net, wrong = _network(entry)
        if wrong:
            out.append(f"ADMIN_ALLOWED_NETWORKS: {wrong}")
    for entry in _entries(getattr(candidate, "admin_allowed_hosts", "")):
        name, wrong = _host(entry)
        if wrong:
            out.append(f"ADMIN_ALLOWED_HOSTS: {wrong}")
        elif not _admitted_by_allowed_hosts(name, getattr(candidate, "allowed_hosts", "")):
            out.append(f"ADMIN_ALLOWED_HOSTS: {entry!r} is not in ALLOWED_HOSTS, whose Host check would refuse it "
                       "before the administration is reached: add it there too")
    return out


@dataclass(frozen=True)
class Rule:
    networks: Tuple = ()
    hosts: Tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not self.networks and not self.hosts


@lru_cache(maxsize=8)
def _parse(networks_raw: str, hosts_raw: str) -> Rule:
    nets = tuple(net for net, wrong in (_network(e) for e in _entries(networks_raw)) if net is not None)
    hosts = tuple(name for name, wrong in (_host(e) for e in _entries(hosts_raw)) if name is not None)
    return Rule(nets, hosts)


def rule() -> Rule:
    """The rule in force: the two lists as the settings hold them (checked at start, so nothing is dropped here)."""
    from app.core.config import settings
    return _parse(str(getattr(settings, "admin_allowed_networks", "") or ""),
                  str(getattr(settings, "admin_allowed_hosts", "") or ""))


@lru_cache(maxsize=1)
def _gateways() -> Tuple:
    from app.core import net_utils
    return tuple(net_utils._normalize(g) for g in net_utils._read_default_gateways())


def address_allowed(networks, address) -> bool:
    """Whether ``address`` (as client_ip gives it) is in ``networks``. Anything that does not read as an address is
    outside, and the container's gateway is inside only when listed alone (a range never covers it)."""
    from app.core import net_utils
    parsed = net_utils._parse_ip(address) if address else None
    if parsed is None:
        return False
    if parsed in _gateways():
        return any(net.num_addresses == 1 and parsed in net for net in networks)
    return any(parsed.version == net.version and parsed in net for net in networks)


def request_host(headers) -> str:
    """The request's host as the rule compares it: the first Host header, in lower case, without its port (an IPv6
    literal keeps its address) or a final dot; "" when there is none."""
    raw = ""
    for key, value in headers or ():
        if key == b"host":
            raw = value.decode("latin-1")
            break
    text = raw.strip().lower()
    if text.startswith("["):
        text = text[1:text.find("]")] if "]" in text else ""
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.rstrip(".")


def host_allowed(hosts, host: str) -> bool:
    if not host:
        return False
    for allowed in hosts:
        if allowed == host or (allowed.startswith("*.") and host.endswith(allowed[1:])):     # never the name itself
            return True
    return False


def refusal(rule_: Rule, address, host: str) -> Optional[str]:
    """Why a request from ``address`` for ``host`` may not reach the administration under ``rule_`` (NETWORK or
    HOST), or None when it may."""
    if rule_.networks and not address_allowed(rule_.networks, address):
        return NETWORK
    if rule_.hosts and not host_allowed(rule_.hosts, host):
        return HOST
    return None


def warnings(candidate=None) -> List[str]:
    """What the web process says at start about the rule: where the client address it reads could be chosen by the
    client, and a host rule with nothing in front to fix the Host."""
    if candidate is None:
        from app.core.config import settings as candidate
    current = _parse(str(getattr(candidate, "admin_allowed_networks", "") or ""),
                     str(getattr(candidate, "admin_allowed_hosts", "") or ""))
    out = []
    if current.networks and getattr(candidate, "trust_all_proxies", False):
        out.append("ADMIN_ALLOWED_NETWORKS with TRUST_ALL_PROXIES=true: the address the rule reads is taken from "
                   "X-Forwarded-For from any peer, so it holds only behind a proxy that replaces that header and "
                   "that nothing else can reach the web port past.")
    ranges = []
    for entry in _entries(getattr(candidate, "trusted_proxies", "")):
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if net.num_addresses > 1:
            ranges.append(str(net))
    if current.networks and ranges:
        out.append(f"ADMIN_ALLOWED_NETWORKS with TRUSTED_PROXIES={', '.join(ranges)}: every host in that range is "
                   "believed when it names any address in X-Forwarded-For, an allowed one too, so the rule holds "
                   "only if the range holds proxies alone (list each proxy's address instead where you can).")
    listed_gateways = [str(g) for g in _gateways() if any(net.num_addresses == 1 and g in net
                                                          for net in current.networks)]
    if listed_gateways:
        out.append(f"ADMIN_ALLOWED_NETWORKS lists the container's gateway ({', '.join(listed_gateways)}): every "
                   "connection Docker relays to the published port arrives from it (IPv6 clients, clients on this "
                   "host, on Docker Desktop every client), so it is safe only with the web port published on "
                   "loopback (WEB_BIND=127.0.0.1).")
    if current.hosts and not current.networks:
        out.append("ADMIN_ALLOWED_HOSTS without ADMIN_ALLOWED_NETWORKS: the Host header is chosen by the client, so "
                   "the host rule holds only behind a reverse proxy that serves those names alone.")
    return out


# --- the gate ---------------------------------------------------------------------------------------------------

@dataclass
class Refused:
    """The mark a request outside the rule carries: why, the administration routes the router passed over (taking the
    request whole, or its path alone), and the status it was answered with."""
    reason: str
    hidden: List[str] = field(default_factory=list)
    hidden_path_only: List[str] = field(default_factory=list)
    status: Optional[int] = None

    def attempt(self) -> Optional[str]:
        """The administration route this request was an attempt on, or None. A route that would have taken it whole
        counts; one that matched its path alone counts only when nothing else answered it (a 404): a request a
        user's route served, redirected or answered for another method was no attempt on the administration."""
        if self.hidden:
            return self.hidden[0]
        if self.hidden_path_only and self.status == 404:
            return self.hidden_path_only[0]
        return None


class AdminAccessMiddleware:
    """Marks a request from outside the rule (see the module docstring). Pure ASGI: http and WebSocket."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = scope.get("type")
        if kind not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        current = rule()
        if current.empty:
            await self.app(scope, receive, send)
            return
        address = _address(scope, kind)
        reason = refusal(current, address, request_host(scope.get("headers")))
        if reason is None:
            await self.app(scope, receive, send)
            return
        # On the scope itself, not a copy: the request's context (app/core/request_context.py) reads the route the
        # router matched from this same scope.
        mark = Refused(reason)
        scope[MARK] = mark
        refused = _REFUSED.set(mark)

        async def noting_send(message):
            if message.get("type") == "http.response.start":
                mark.status = message.get("status")
            await send(message)
        try:
            await self.app(scope, receive, noting_send)
        finally:
            _REFUSED.reset(refused)
            scope.pop(MARK, None)
            attempted = mark.attempt()
            if attempted:
                await _record_later(mark.reason, attempted, address,
                                    scope.get("method") or ("WS" if kind == "websocket" else None))


def _address(scope, kind) -> Optional[str]:
    from app.core import net_utils
    if kind == "http":
        found = net_utils.current_client_ip()
        if found:
            return found
    try:
        from starlette.requests import HTTPConnection
        return net_utils.client_ip(HTTPConnection(scope))
    except Exception:  # noqa: BLE001 -- no address: outside
        return None


def hide_from_refused(app) -> int:
    """Wrap ``matches`` of every route of ``app`` that surfaces.ROUTES classifies as the administration's, or does not
    classify at all (the documentation pages a development start adds: fail closed, as the user surface), so a
    request carrying the mark is not matched by it (the module docstring). Returns how many were wrapped. Call it
    once every route is registered; a route wrapped already is left as it is."""
    from app.core import surfaces
    return _wrap(app.router, "", surfaces)


def _wrap(router, prefix: str, surfaces) -> int:
    from starlette.routing import Mount
    wrapped = 0
    for route in router.routes:
        included = getattr(route, "original_router", None)
        if included is not None:
            context = getattr(route, "include_context", None)
            wrapped += _wrap(included, prefix + (getattr(context, "prefix", "") or ""), surfaces)
            continue
        if isinstance(route, Mount):
            continue
        path = getattr(route, "path", None)
        if path is None:
            continue
        template = prefix + path
        if any(surfaces.ROUTES.get(key) in (surfaces.ADMIN, None) for key in surfaces.route_keys(route, template)):
            if not getattr(route.matches, "_hides_from_refused", False):
                route.matches = _hiding(route.matches, template)
                wrapped += 1
    return wrapped


def _hiding(matches, template):
    from starlette.routing import Match

    def hidden_matches(scope):
        mark = scope.get(MARK)
        if mark is None:                     # every request inside the rule, and every one when there is none
            return matches(scope)
        found = matches(scope)
        if found[0] == Match.FULL:
            mark.hidden.append(template)
            return Match.NONE, {}
        if found[0] == Match.PARTIAL:
            mark.hidden_path_only.append(template)
            return Match.NONE, {}
        return found
    hidden_matches._hides_from_refused = True
    return hidden_matches


# --- the Activity row -------------------------------------------------------------------------------------------

async def _record_later(reason: str, template: str, address, method) -> None:
    import asyncio
    try:
        await asyncio.to_thread(record, reason, template, address, method)
    except Exception:  # noqa: BLE001 -- the answer stands whatever the record does
        pass


def _may_record(reason: str, address) -> bool:
    """Whether this attempt gets a row: once per reason and source in a window, and within the deployment's hourly
    ceiling. No row when the counter cannot be asked."""
    from app.core.rate_limiter import rate_limiter
    from app.core.sign_in_lockout import source_of
    try:
        mine, _, _ = rate_limiter.check_rate_limit(identifier=f"{reason}:{source_of(address)}", limit=1,
                                                   window=SOURCE_WINDOW_SECONDS, prefix=AUDIT_ACTION,
                                                   fail_open=False)
        if not mine:
            return False
        everyone, _, _ = rate_limiter.check_rate_limit(identifier="deployment", limit=DEPLOYMENT_ROWS_PER_HOUR,
                                                       window=3600, prefix=AUDIT_ACTION, fail_open=False)
        return bool(everyone)
    except Exception:  # noqa: BLE001
        return False


def record(reason: str, template: str, address, method) -> bool:
    """One Activity row for an attempt to reach the administration from outside the rule, when the throttle allows.
    Returns whether it was written. Never raises."""
    if not _may_record(reason, address):
        return False
    try:
        from app.core import net_utils, surfaces
        parsed = net_utils._parse_ip(address) if address else None
        address = str(parsed) if parsed is not None else None     # only an address goes into the row
        from app.core.database import get_db_context
        from app.services.audit_logger import AuditLogger
        with get_db_context() as db:
            AuditLogger(db).log_action(
                action=AUDIT_ACTION, status="failure", user=None, ip_address=address, method=method,
                endpoint=template, resource_type="route",
                details={"reason": reason, "surface": surfaces.current_surface()})
        return True
    except Exception:  # noqa: BLE001
        return False
