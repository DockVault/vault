"""Test the media server: asked by an administrator, answered in steps the settings page shows as they are.

This server does what it does for a call: it asks whether the media server answers, opens a room with a random name,
connects to it as nobody in particular, reads which address the media server gives out for sound and pictures, and
closes the room. An address that is not public is said, as people elsewhere cannot reach it. Whether sound comes
through to a person only their browser can tell.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import time
from typing import List, NamedTuple, Optional
from urllib.parse import urlencode

from app.core import media_passage, media_server

SECONDS = 5.0
_JOINED, _TRICKLE = 1, 4
_SERVER_INFO, _ITS_VERSION = 12, 2


class Way(NamedTuple):
    """One way in that the media server gives out."""
    protocol: str                   # "udp" or "tcp"
    address: str
    port: int
    public: bool


def way_of(candidate: str) -> Optional[Way]:
    """The way an ICE candidate names, or None: one that cannot be read, a name instead of a number, a closed port."""
    words = str(candidate or "").removeprefix("candidate:").split()
    if len(words) < 8 or words[2].lower() not in ("udp", "tcp") or not words[5].isdigit():
        return None
    try:
        address = ipaddress.ip_address(words[4])
    except ValueError:
        return None
    port = int(words[5])
    if not 1 < port < 65536 or (words[2].lower() == "tcp" and "active" in words):
        return None
    return Way(words[2].lower(), str(address), port, address.is_global)


def _connected(at: media_server.Server, room: str) -> tuple:
    """(version, ways) as somebody who joins ``room`` learns them. Blocking, in a loop of its own: the library's
    blocking client reads and writes a connection in two threads, and over TLS it now and then never sees the answer."""
    deadline = time.monotonic() + SECONDS
    return asyncio.run(_joined(at, media_server.address(at), room, deadline))


async def _joined(at: media_server.Server, found: str, room: str, deadline: float) -> tuple:
    from websockets.asyncio.client import connect
    from websockets.exceptions import WebSocketException

    class Straight(connect):
        def process_redirect(self, exc):
            return exc                              # none is followed

    query = urlencode({"auto_subscribe": "0", "protocol": "16", "sdk": "js"})
    version, ways = "", []
    try:
        async with Straight(at.signalling + "?" + query, host=found, port=at.port, ssl=media_server.tls(at), proxy=None,
                            additional_headers={"Authorization": "Bearer " + media_server.ticket(at, room, "test", [])},
                            user_agent_header=None, compression=None, max_size=media_server.MAX_ANSWER,
                            open_timeout=SECONDS, close_timeout=1) as ws:
            while {w.protocol for w in ways} != {"udp", "tcp"} and time.monotonic() < deadline:
                try:
                    data = await asyncio.wait_for(ws.recv(), max(0.01, min(2.0, deadline - time.monotonic())))
                except TimeoutError:
                    break
                for kind, value in media_passage.fields(data if isinstance(data, bytes) else b""):
                    if kind == _JOINED:
                        for number, part in media_passage.fields(bytes(value)):
                            if number == _SERVER_INFO:
                                version = next((bytes(v).decode("ascii", "replace")[:40]
                                                for n, v in media_passage.fields(bytes(part)) if n == _ITS_VERSION), "")
                    elif kind == _TRICKLE:
                        said = next((bytes(v) for n, v in media_passage.fields(bytes(value)) if n == 1), b"{}")
                        way = way_of(json.loads(said).get("candidate"))
                        if way is not None and way not in ways and len(ways) < 16:
                            ways.append(way)
    except media_server.Unreachable:
        raise
    except (OSError, WebSocketException, ValueError, AttributeError, TypeError, RecursionError) as exc:
        raise media_server.Unreachable(type(exc).__name__) from None
    return version, ways


def _open(at: media_server.Server, way: Way) -> Optional[bool]:
    """Whether this server gets through to a TCP way; None when it does not try: a media server elsewhere may name any
    address, so one that is not public is left alone unless the deployment itself named the media server."""
    if not way.public and not at.anywhere:
        return None
    try:
        socket.create_connection((way.address, way.port), timeout=2.0).close()
        return True
    except OSError:
        return False


def _step(ok, text: str) -> dict:
    return {"ok": ok, "text": text}


def run(at: Optional[media_server.Server]) -> dict:
    """{"ok", "version", "steps"}, each step {"ok", "text"}: true, false, or null for what is worth knowing. Blocking,
    some 10 s at most."""
    if at is None:
        return {"ok": False, "version": "", "steps": [_step(False, "No media server is set up.")]}
    steps: List[dict] = []

    def done(version=""):
        return {"ok": all(s["ok"] is not False for s in steps), "version": version, "steps": steps}
    if not media_server.healthy(at):
        steps.append(_step(False, "The media server does not answer. Check that it runs, and its address and "
                                  "certificate."))
        return done()
    steps.append(_step(True, "The media server answers."))
    room = media_server.new_room()
    try:
        media_server.open_room(at, room, 2)
    except media_server.Unreachable:
        steps.append(_step(False, "It does not take the API key and secret."))
        return done()
    steps.append(_step(True, "It takes the API key and secret."))
    try:
        version, ways = _connected(at, room)
    except media_server.Unreachable:
        steps.append(_step(False, "A call could not be opened. Its signalling (WebSocket) may be blocked on the way."))
        return done()
    finally:
        try:
            media_server.close_room(at, room)
        except media_server.Unreachable:
            pass                                    # it closes an empty room by itself
    steps += _said(at, ways)
    if not at.tls:
        steps += _beside_name({w.address for w in ways if w.public}, _public_name())
    return done(version)


def _public_name() -> str:
    from urllib.parse import urlsplit

    from app.core import public_url
    try:
        return urlsplit(public_url.link_base()).hostname or ""
    except ValueError:
        return ""


def _beside_name(given: set, name: str) -> List[dict]:
    """The media server beside this one is usually where the vault's name points to: when it is not, its address may be
    an old one. Behind a proxy or tunnel service that is as it should be, so it is only a note."""
    if not given or not name:
        return []
    try:
        found = {a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        return []
    found = {a for a in found if ipaddress.ip_address(a).is_global}
    if not found or found & given:
        return []
    return [_step(None, f"The vault's name points to {', '.join(sorted(found))}, the media server gives out "
                        f"{', '.join(sorted(given))}. If this server's address has changed, set CALL_MEDIA_ADDRESS. "
                        "Behind a proxy or tunnel service this is as it should be.")]


def _said(at: media_server.Server, ways: List[Way]) -> List[dict]:
    if not ways:
        return [_step(False, "It gives out no address for sound and pictures.")]
    out = []
    for address in dict.fromkeys(w.address for w in ways):
        ports = ", ".join(f"{w.port} ({w.protocol.upper()})" for w in ways if w.address == address)
        if next(w.public for w in ways if w.address == address):
            out.append(_step(True, f"People reach it at {address}, port {ports}."))
        else:
            out.append(_step(None, f"It gives out {address}, port {ports}. That address works only inside its own "
                                   "network: people elsewhere would hear nothing."))
    if not any(w.protocol == "udp" for w in ways):
        out.append(_step(None, "It offers TCP only. Calls work, with more delay."))
    tried = [(w, _open(at, w)) for w in ways if w.protocol == "tcp"]
    for way, came in tried:
        if came is False:
            out.append(_step(None, f"This server did not get through to {way.address}, port {way.port} (TCP). The port "
                                   "may be closed, or this server cannot reach its own public address."))
    return out
