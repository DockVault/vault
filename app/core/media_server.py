"""The media server for group calls (LiveKit): where it is, what this server asks of it, and the tickets made for it.

It is optional (CALL_MEDIA in .env, deploy/docker-compose.media-server.yml). With one, a group call's sound and pictures
go through it, encrypted by the browsers, and a call holds more people than one between the browsers.

Who is in a call is decided here, by the numbered list (app/core/group_calls.py), and the media server is made to follow
it: this server opens the room, under a name of its own; opens each connection to its signalling itself, with a ticket
no browser ever sees (app/core/media_passage.py); takes out who left; and compares now and then who is there with who
should be. The media server learns no name: a person is there by the name of their tab's key, new with every tab.

A ticket is for one room and one name, for ``TICKET_SECONDS``. It lets its holder hear everybody and send what the
settings allow (a microphone, a camera, a screen); no data messages, no names, nothing about others.

Every request here has a deadline, follows no redirect and takes no proxy from the environment.
"""
from __future__ import annotations

import functools
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import threading
import time
from concurrent.futures import Future
from typing import Dict, Iterable, List, NamedTuple, Optional

import jwt

# The service of deploy/docker-compose.media-server.yml, on the network it shares with this server alone.
BESIDE = "call-media"
CONTROL_PORT = 7880
KEY_NAME = "vault"
SECRET_LENGTH = 32

TICKET_SECONDS = 60
ANSWER_SECONDS = 2.0
HEALTH_SECONDS = 1.0
MAX_ANSWER = 1024 * 1024

MICROPHONE, CAMERA, SCREEN, SCREEN_SOUND = "microphone", "camera", "screen_share", "screen_share_audio"


class Unreachable(Exception):
    """The media server did not answer as it should. Its text names no address and no secret."""


class Server(NamedTuple):
    host: str
    port: int
    key: str
    secret: str
    # Elsewhere: over TLS, its certificate and name always checked; and, unless the deployment itself named it, only at
    # a public address, looked at where the connection is made.
    tls: bool = False
    anywhere: bool = True

    def __repr__(self) -> str:                  # never the secret, in a log line or a test's diff
        return f"Server({self.host}:{self.port})"

    @property
    def signalling(self) -> str:
        return f"{'wss' if self.tls else 'ws'}://{self.host}:{self.port}/rtc"


def given(settings=None) -> bool:
    """Whether the deployment's own settings say which media server there is; the panel then only shows it."""
    if settings is None:
        from app.core.config import settings
    beside = _word(settings, "call_media").lower() in ("on", "true", "yes", "1")
    return beside or bool(_word(settings, "call_media_url"))


def inner(settings=None) -> str:
    """The address of the media server inside the deployment's own network, for people there, or "": only beside a media
    server the deployment itself names. Everybody in a call sees it."""
    if settings is None:
        from app.core.config import settings
    try:
        address = ipaddress.IPv4Address(_word(settings, "call_media_inner_address"))
    except ValueError:
        return ""
    usable = not (address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local)
    return str(address) if usable and given(settings) else ""


def _word(settings, name: str) -> str:
    return str(getattr(settings, name, "") or "").strip()


def server(settings=None) -> Optional[Server]:
    """The media server of this deployment, or None when it has none (or its secret is too short to be one): the one
    its settings name, elsewhere or beside this server, else the one entered on the settings page
    (app/core/media_elsewhere.py; as this process last read it, so nothing here waits for the database)."""
    if settings is None:
        from app.core.config import settings
    if not given(settings):
        from app.core import media_elsewhere
        return media_elsewhere.held()
    secret = _word(settings, "call_media_secret")
    if len(secret) < SECRET_LENGTH:
        return None
    url = _word(settings, "call_media_url")
    if not url:
        return Server(BESIDE, CONTROL_PORT, KEY_NAME, secret)
    from app.core import media_elsewhere
    try:
        host, port = media_elsewhere.place(url, private=True)
    except ValueError:
        return None
    return Server(host, port, _word(settings, "call_media_key") or KEY_NAME, secret, True, True)


# --------------------------------------------------------------------------- tickets

def _signed(at: Server, video: dict, *, identity: Optional[str] = None, now: Optional[float] = None) -> str:
    now = int(time.time() if now is None else now)
    claims = {"iss": at.key, "nbf": now - 5, "exp": now + TICKET_SECONDS, "video": video}
    if identity is not None:
        claims["sub"] = identity
    return jwt.encode(claims, at.secret, algorithm="HS256")


def ticket(at: Server, room: str, name: str, sources: Iterable[str], now: Optional[float] = None, *,
           hears: bool = True) -> str:
    """The ticket for one person (``name``: their key's) into one room, to hear all, unless they wait outside the call
    (``hears``: let_hear comes with their entry), and to send ``sources``. It is this server's alone: it goes into the
    connection it opens for them, never to a page."""
    sources = list(sources)
    return _signed(at, {"roomJoin": True, "room": room, "canSubscribe": hears, "canPublish": bool(sources),
                        "canPublishSources": sources, "canPublishData": False, "canUpdateOwnMetadata": False,
                        "canSubscribeMetrics": False}, identity=name, now=now)


def sources_allowed(*, camera: bool, screen: bool) -> List[str]:
    """What a person may send, as the settings stand."""
    return [MICROPHONE] + ([CAMERA] if camera else []) + ([SCREEN, SCREEN_SOUND] if screen else [])


def new_room() -> str:
    """A room's name: random, so that it tells the media server nothing about the call."""
    return secrets.token_urlsafe(18)


# --------------------------------------------------------------------------- requests

# Lookups of the media server's name that go on, for all who wait for the same one.
_LOOK = threading.Lock()
_LOOKING = {}


def _look_up(host: str, found: Future) -> None:
    try:
        out, why = [found[4][0] for found in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)], None
    except Exception as exc:  # noqa: BLE001 -- told to whoever waits for it
        out, why = None, exc
    with _LOOK:
        _LOOKING.pop(host, None)
    if why is None:
        found.set_result(out)
    else:
        found.set_exception(why)


def address(at: Server, seconds: float = ANSWER_SECONDS) -> str:
    """The network address of the media server, for a connection made now; Unreachable when there is none it may take.
    When its container is gone, the answer that there is none takes seconds, and no time limit of a connection counts
    for it: so it is looked up apart, once for all, and waited for only so long."""
    host = at.host
    with _LOOK:
        found = _LOOKING.get(host)
        if found is None:
            found = _LOOKING[host] = Future()
            threading.Thread(target=_look_up, args=(host, found), name="call-media-name", daemon=True).start()
    try:
        addresses = found.result(seconds)
    except Exception as exc:  # noqa: BLE001 -- whatever the lookup met, there is no address now
        raise Unreachable(type(exc).__name__) from None
    if not at.anywhere:
        from app.services.oidc_client import _address_is_private
        addresses = [a for a in addresses if not _address_is_private(a)]
    if not addresses:
        raise Unreachable("no public address")
    return addresses[0]


@functools.lru_cache(maxsize=1)
def _checked() -> ssl.SSLContext:
    return ssl.create_default_context()             # reads every authority the system trusts: once is enough


def tls(at: Server) -> Optional[ssl.SSLContext]:
    """What a connection to it is encrypted with: certificate and name are checked. None for the one beside."""
    return _checked() if at.tls else None


class _Https(http.client.HTTPSConnection):
    """To an address already chosen, with the certificate checked for the server's name."""
    def __init__(self, at: Server, found: str, timeout: float):
        super().__init__(found, at.port, timeout=timeout, context=tls(at))
        self._name = at.host

    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._name)


def _request(at: Server, method: str, path: str, *, body: Optional[dict] = None, bearer: Optional[str] = None,
             seconds: float = ANSWER_SECONDS) -> tuple:
    """(status, bytes) of one request, all of it within ``seconds``; Unreachable when none came."""
    deadline = time.monotonic() + seconds
    headers = {"Content-Type": "application/json", "Host": f"{at.host}:{at.port}"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    connection = None
    try:
        found = address(at, seconds)
        left = max(0.01, deadline - time.monotonic())
        connection = _Https(at, found, left) if at.tls else http.client.HTTPConnection(found, at.port, timeout=left)
        connection.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        # One read can wait no longer than what is left; the answer is small, so there are few.
        connection.sock.settimeout(max(0.01, deadline - time.monotonic()))
        answer = connection.getresponse()
        data = b""
        while len(data) <= MAX_ANSWER:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Unreachable("the answer took too long")
            if connection.sock is not None:
                connection.sock.settimeout(left)
            more = answer.read1(64 * 1024)
            if not more:
                return answer.status, data
            data += more
        raise Unreachable("the answer is too long")
    except Unreachable:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise Unreachable(type(exc).__name__) from None
    finally:
        if connection is not None:
            connection.close()


def _ask(at: Server, what: str, room: str, body: dict, *, video: dict, missing_ok: bool = False) -> dict:
    status, data = _request(at, "POST", "/twirp/livekit.RoomService/" + what, body=body,
                            bearer=_signed(at, dict(video, room=room)))
    if status == 404 and missing_ok:
        return {}
    if status != 200:
        raise Unreachable(f"{what} answered {status}")
    try:
        out = json.loads(data)
    except (ValueError, RecursionError):
        raise Unreachable(f"{what} answered no JSON") from None
    return out if isinstance(out, dict) else {}


def open_room(at: Server, room: str, people: int) -> None:
    """Make the room, for at most ``people``. Made again, it stays as it is."""
    _ask(at, "CreateRoom", room, {"name": room, "max_participants": people, "empty_timeout": 60,
                                  "departure_timeout": 60}, video={"roomCreate": True})


def close_room(at: Server, room: str) -> None:
    """End the room, with every connection in it."""
    _ask(at, "DeleteRoom", room, {"room": room}, video={"roomCreate": True}, missing_ok=True)


def there(at: Server, room: str) -> Dict[str, bool]:
    """The names now in the room, each with whether it may hear the others."""
    out = _ask(at, "ListParticipants", room, {"room": room}, video={"roomAdmin": True}, missing_ok=True)
    people = out.get("participants")
    return {p["identity"]: _hears(p.get("permission")) for p in people
            if isinstance(p, dict) and isinstance(p.get("identity"), str)} if isinstance(people, list) else {}


def _hears(permission) -> bool:
    return isinstance(permission, dict) and (permission.get("can_subscribe", permission.get("canSubscribe")) is True)


def let_hear(at: Server, room: str, name: str, sources: Iterable[str]) -> None:
    """``name`` waited outside and is in the call now: over the connection they have, they may hear the others. All else
    is said again as their ticket said it, since what is not said is taken away."""
    sources = [s.upper() for s in sources]
    _ask(at, "UpdateParticipant", room, {"room": room, "identity": name, "permission": {
        "can_subscribe": True, "can_publish": bool(sources), "can_publish_sources": sources, "can_publish_data": False,
        "can_update_metadata": False, "can_subscribe_metrics": False}}, video={"roomAdmin": True}, missing_ok=True)


def take_out(at: Server, room: str, name: str) -> None:
    """End ``name``'s connection. Gone already is as good."""
    _ask(at, "RemoveParticipant", room, {"room": room, "identity": name}, video={"roomAdmin": True}, missing_ok=True)


def healthy(at: Server) -> bool:
    """Whether the media server answers and its own pulse beats: it says so itself when that stopped for 4 seconds, so
    one that hangs counts as gone."""
    try:
        return _request(at, "GET", "/", seconds=HEALTH_SECONDS)[0] == 200
    except Unreachable:
        return False


# The last answer to `healthy`, for all who ask within a second of it: when a media server dies, everybody in its calls
# asks at once.
_ASK = threading.Lock()
_LAST = {"at": None, "when": 0.0, "answer": False}


def healthy_now(at: Server) -> bool:
    """`healthy`, asked at most once a second in this process; whoever asks meanwhile waits for that answer."""
    asked = time.monotonic()
    with _ASK:
        if _LAST["at"] == at and asked - _LAST["when"] < 1.0:
            return _LAST["answer"]
        answer = healthy(at)
        _LAST.update(at=at, when=time.monotonic(), answer=answer)
        return answer
