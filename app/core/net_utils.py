"""Trusted-proxy-aware client IP resolution.

Per-IP throttling and audit logging must use the REAL client IP, but X-Forwarded-For is
client-controllable and trivially spoofable when read blindly. We therefore honour XFF only
when the immediate TCP peer (request.client.host) is a trusted proxy, and even then we do NOT
blindly take the left-most entry — append-style proxies (nginx proxy_add_x_forwarded_for,
Traefik, ALB) APPEND the connecting IP, so a client that sends `X-Forwarded-For: 9.9.9.9`
produces `9.9.9.9, <real-ip>` at the app and the left-most value is attacker-chosen. Instead we
walk the chain RIGHT-TO-LEFT and return the first entry that is NOT itself a trusted proxy — the
real client. This closes the spoof both for a direct public client (untrusted peer => XFF
ignored) and behind a trusted proxy chain.

Trust set (settings.trusted_proxies, CIDR or bare IP, comma-separated). It is EMPTY by default:
no proxy is trusted, so X-Forwarded-For is ignored and the immediate TCP peer is used. This is
fail-closed — the shipped topology maps the container port directly (no fronting proxy), so the
peer is the Docker bridge gateway, which does NOT append XFF; trusting it (or any private range)
by default would let a DIRECT client forge its audit IP / evade the per-IP throttle by sending
its own X-Forwarded-For. To get real client IPs behind a genuine reverse proxy the operator must
list that proxy's network(s) explicitly. settings.trust_all_proxies=true honours XFF from any
peer (only correct behind a proxy that itself strips/normalises client-supplied XFF).

A range never trusts the container's gateway (its default route: the Docker network's gateway). Every
connection that Docker relays to a published port arrives from it: an IPv6 client, a client on the host
itself, and on Docker Desktop every client. So a range that happens to contain the gateway (the
172.16.0.0/12 that covers Docker's default networks, say) let any of those clients set its own address
with X-Forwarded-For. The gateway is trusted only when TRUSTED_PROXIES names it: the token ``gateway``,
or its exact address (/32, /128). That is right for a reverse proxy on the host that reaches a port
published on loopback only (WEB_BIND=127.0.0.1), and for nothing else.
"""
import contextvars
import ipaddress
import sys
import threading
from functools import lru_cache
from typing import List, NamedTuple, Optional, Tuple

from app.core.config import settings

# The TRUSTED_PROXIES token for the container's default gateway (see the module docstring).
GATEWAY_TOKEN = "gateway"


def _read_default_gateways(route_v4: str = "/proc/net/route",
                           route_v6: str = "/proc/net/ipv6_route") -> List["ipaddress._BaseAddress"]:
    """The addresses of this container's default routes, IPv4 and IPv6: the Docker network's gateway.
    Empty outside Linux, or with no default route."""
    found: List[ipaddress._BaseAddress] = []
    try:
        with open(route_v4, encoding="ascii") as fh:
            for line in fh.read().splitlines()[1:]:
                f = line.split()
                # Iface Destination Gateway Flags RefCnt Use Metric Mask ...: a default route has
                # destination and mask 0; the gateway is written as a little-endian hex word.
                if len(f) >= 8 and f[1] == "00000000" and f[7] == "00000000" and int(f[2], 16):
                    found.append(ipaddress.IPv4Address(int(f[2], 16).to_bytes(4, "little")))
    except (OSError, ValueError):
        pass
    try:
        with open(route_v6, encoding="ascii") as fh:
            for line in fh.read().splitlines():
                f = line.split()
                # destination, its prefix length, source, its prefix length, next hop, ...
                if len(f) >= 10 and f[0] == "0" * 32 and f[1] == "00" and f[4] != "0" * 32:
                    found.append(ipaddress.IPv6Address(bytes.fromhex(f[4])))
    except (OSError, ValueError):
        pass
    return list(dict.fromkeys(found))


class _Trust(NamedTuple):
    networks: Tuple["ipaddress._BaseNetwork", ...]    # every listed range and address
    gateway_named: bool                                  # TRUSTED_PROXIES has the token `gateway`
    gateways: Tuple["ipaddress._BaseAddress", ...]      # this container's default gateway(s)


@lru_cache(maxsize=1)
def _trusted_networks() -> _Trust:
    """The trusted set, parsed once (cached): the listed networks, whether the gateway is named, and the
    container's gateway(s), read at the same time. An empty settings.trusted_proxies means NO proxy
    is trusted (fail-closed: XFF ignored, peer used) — the operator must declare their proxy
    network(s) to opt into X-Forwarded-For. Unparseable entries are skipped."""
    raw = (getattr(settings, "trusted_proxies", "") or "").strip()
    nets: List[ipaddress._BaseNetwork] = []
    named = False
    for spec in (s.strip() for s in raw.split(",")):
        if not spec:
            continue
        if spec.lower() == GATEWAY_TOKEN:
            named = True
            continue
        try:
            nets.append(ipaddress.ip_network(spec, strict=False))
        except ValueError:
            continue
    return _Trust(tuple(nets), named, tuple(_normalize(g) for g in _read_default_gateways()))


def _names_exactly(trust: _Trust, addr) -> bool:
    return any(net.num_addresses == 1 and addr in net for net in trust.networks)


def _range_covers(trust: _Trust, addr) -> bool:
    return any(net.num_addresses > 1 and addr in net for net in trust.networks)


def _normalize(addr: "ipaddress._BaseAddress") -> "ipaddress._BaseAddress":
    """Map an IPv4-mapped IPv6 address (::ffff:a.b.c.d) to its IPv4 form so the membership
    test and the returned value are consistent on dual-stack listeners."""
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


# The longest text this parser accepts as one address: a bracketed IPv6 address with a port is at
# most 47 + 6 characters. Anything longer is not an address, and must never reach the 45-character
# ip_address column or become a per-IP throttle key.
_MAX_IP_TOKEN = 56


def _parse_ip(token: Optional[str]) -> Optional["ipaddress._BaseAddress"]:
    """Parse an XFF token (or peer host) to a normalized ip address, tolerating an optional
    :port and [ipv6] wrapper. Returns None for a non-IP token (e.g. 'unknown', '_hidden').

    An IPv6 zone id (``fe80::1%eth0``) is refused: Python accepts any text after the ``%``, so a
    forged hop could carry a value of any length that differs on every request, overflowing the
    stored column and escaping every per-IP throttle. No client address that reaches a web server
    carries one."""
    if not token:
        return None
    token = token.strip()
    if len(token) > _MAX_IP_TOKEN or "%" in token:
        return None
    candidates = [token]
    if token.startswith("[") and "]" in token:              # [::1] or [::1]:443
        candidates.append(token[1:token.index("]")])
    elif token.count(":") == 1:                              # 1.2.3.4:5678
        candidates.append(token.rsplit(":", 1)[0])
    for cand in candidates:
        try:
            return _normalize(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return None


def _is_trusted_addr(addr: Optional["ipaddress._BaseAddress"]) -> bool:
    if getattr(settings, "trust_all_proxies", False):
        return True
    if addr is None:
        return False
    trust = _trusted_networks()
    if addr in trust.gateways:
        # Only by name: a range never covers the gateway (see the module docstring).
        return trust.gateway_named or _names_exactly(trust, addr)
    return any(addr in net for net in trust.networks)


def stands_for_many(peer: Optional[str]) -> bool:
    """Whether a connection's own address says nothing about who opened it: it is a trusted proxy's, or this
    container's gateway, from which Docker may relay every connection to the published port."""
    addr = _parse_ip(peer)
    return addr is None or _is_trusted_addr(addr) or addr in _trusted_networks().gateways


def _gateway_advice(gateway) -> str:
    return (f"TRUSTED_PROXIES covers this container's gateway ({gateway}) with a range, and a range does "
            "not trust the gateway: every connection Docker relays to the published port arrives from it "
            "(IPv6 clients, clients on the host, on Docker Desktop every client), so those clients could "
            "have set their own address. Their X-Forwarded-For is ignored and they are recorded as the "
            "gateway. If your reverse proxy runs on this host and reaches the published port, set "
            "TRUSTED_PROXIES=gateway in .env and publish the port on loopback only: WEB_BIND=127.0.0.1 in "
            ".env with deploy/docker-compose.secure.yml, or 127.0.0.1:<port>:8000 in your own compose file.")


def trust_warnings() -> List[str]:
    """What the web process says at start about its trusted-proxy set: TRUST_ALL_PROXIES in force, a range
    that covers the gateway, and the token `gateway` with no gateway to trust."""
    out = []
    if getattr(settings, "trust_all_proxies", False):
        out.append("TRUST_ALL_PROXIES=true: X-Forwarded-For is believed from every peer, so any client that "
                   "reaches the web port directly can set its own address. Use it only behind a proxy that "
                   "replaces the header, and that nothing else can reach the port past; list your proxies in "
                   "TRUSTED_PROXIES instead where you can.")
    trust = _trusted_networks()
    for gateway in trust.gateways:
        if not trust.gateway_named and not _names_exactly(trust, gateway) and _range_covers(trust, gateway):
            out.append(_gateway_advice(gateway))
    if trust.gateway_named and not trust.gateways:
        out.append("TRUSTED_PROXIES names the gateway, but this process has no default route: nothing is "
                   "trusted by that token.")
    return out


_ignored_warned = threading.Event()


def _note_ignored_gateway_header(peer) -> None:
    """Once per process: a request came from the gateway with X-Forwarded-For that a range would have
    trusted before. Its header is ignored; say what to change, at the moment it matters."""
    if _ignored_warned.is_set():
        return
    _ignored_warned.set()
    print(f"WARNING: a request arrived from the gateway with X-Forwarded-For, which is ignored. "
          f"{_gateway_advice(peer)}", file=sys.stderr, flush=True)


def _is_trusted_peer(peer: Optional[str]) -> bool:
    return _is_trusted_addr(_parse_ip(peer))


def _real_client_from_xff(forwarded: str) -> Optional[str]:
    """Walk the X-Forwarded-For chain RIGHT-TO-LEFT and return the first entry that is a valid
    IP and NOT a trusted proxy — i.e. the real client. Junk / non-IP tokens are skipped.

    When every hop is trusted:
    - under TRUST_ALL_PROXIES that is always so, and the left-most entry is whatever the client
      wrote, so take the address the nearest proxy recorded (behind a chain of proxies, list each
      one in TRUSTED_PROXIES instead);
    - under a TRUSTED_PROXIES list it means the client is itself inside a trusted network (someone
      on the LAN behind internal proxies), so take the left-most entry, as nginx and most frameworks
      do, and each such person keeps their own address. They could only name another address
      inside the trusted networks."""
    parsed = [_parse_ip(p) for p in forwarded.split(",")]
    parsed = [a for a in parsed if a is not None]
    if not parsed:
        return None
    for addr in reversed(parsed):
        if not _is_trusted_addr(addr):
            return str(addr)
    if getattr(settings, "trust_all_proxies", False):
        return str(parsed[-1])
    return str(parsed[0])


def forwarded_for_chain(request) -> str:
    """Every X-Forwarded-For line, joined in order into one chain. A proxy may ADD its own header
    line instead of appending to the client's (HAProxy's ``option forwardfor`` does), and reading
    only the first line would then hand the client-written line to the walk; RFC 9110 section 5.3
    reads several lines as one comma-joined field."""
    getlist = getattr(request.headers, "getlist", None)
    if getlist is not None:
        lines = getlist("X-Forwarded-For")
    else:
        one = request.headers.get("X-Forwarded-For")
        lines = [one] if one else []
    return ", ".join(line for line in lines if line)


def client_ip(request) -> str:
    """Best-effort real client IP for a Starlette/FastAPI request.

    Honours X-Forwarded-For ONLY when the immediate peer is a trusted proxy, and then returns
    the right-most untrusted entry (so a direct/untrusted client — or a forged left-most value
    behind a trusted proxy — can't spoof its IP). Falls back to the peer address, then
    'unknown'."""
    peer = request.client.host if request.client else None
    forwarded = forwarded_for_chain(request)
    parsed_peer = _parse_ip(peer)
    if forwarded:
        if _is_trusted_addr(parsed_peer):
            real = _real_client_from_xff(forwarded)
            if real:
                return real
        elif parsed_peer is not None and not _ignored_warned.is_set():
            trust = _trusted_networks()
            if parsed_peer in trust.gateways and _range_covers(trust, parsed_peer):
                _note_ignored_gateway_header(parsed_peer)
    return str(parsed_peer) if parsed_peer is not None else (peer or "unknown")


# The resolved (trusted-proxy-aware) client IP for the CURRENT request, stamped once by the
# pure-ASGI ClientIPMiddleware. Lets code that has no `request` in hand -- e.g. the permission-
# denial audit helpers on endpoints that declare no `request` param -- still record the IP.
_CLIENT_IP: contextvars.ContextVar = contextvars.ContextVar("dv_client_ip", default=None)


def set_client_ip(ip):
    """Stamp the resolved client IP for this request; returns a token for reset_client_ip."""
    return _CLIENT_IP.set(ip)


def reset_client_ip(token) -> None:
    try:
        _CLIENT_IP.reset(token)
    except Exception:  # noqa: BLE001 — resetting a stale token must never surface
        pass


def current_client_ip():
    """The client IP the middleware stamped for this request, or None outside a request."""
    try:
        return _CLIENT_IP.get()
    except Exception:  # noqa: BLE001
        return None
