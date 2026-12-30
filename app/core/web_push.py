"""Web push: the protocol the vault speaks to a browser's push service, and nothing about who gets what.

A notice to a phone or computer whose vault page is closed or in the background goes through that browser's own
push service (Google's for Chrome and most Android browsers, Mozilla's for Firefox, Apple's for Safari, Microsoft's
for Edge on Windows). The browser gives the page an address at that service (the subscription's endpoint) and two
keys; the vault encrypts each notice to those keys (RFC 8291, aes128gcm) and posts it there, signed with the vault's
own key so the service knows which server may use that address (VAPID, RFC 8292). The service cannot read a notice:
it sees that the vault sent one to that browser, when, how long it may wait to deliver it (TTL), and how urgent the
vault said it was. Every notice is padded to the same length, and none carries a Topic, so the service cannot tell
one kind of notice from another by its size, or group them.

What this module holds:

- the vault's signing key pair, derived from ENCRYPTION_KEY (HKDF-SHA256 with a label of its own), so it is the same
  after a restart, a backup and restore, and on every process; no new secret to keep. Never logged.
- the endpoint rule: https on port 443, a host on the allow-list (BUILT_IN_HOSTS), no user name or password in the
  address, no address written as a number, nothing a browser would read differently from this check. Checked when a
  page subscribes and again before every send.
- the keys' check: p256dh is a point on P-256, auth is 16 bytes.
- the encryption (RFC 8291) and the signature (RFC 8292).
- one send: TLS checked against the image's trust store, the connection made only to public addresses of the host
  (looked up where the connection is made, so a name that answers a public address to one lookup and a private one
  to the next reaches nothing), no redirect followed, the whole call (the name's lookups included) under one short
  deadline, the answer read to a small cap and thrown away; a service that asks the vault to wait (429) says how
  long, and the caller waits that long before that host again. The outbound connection is the single sign-on
  client's (app/services/oidc_client.py), which already holds those rules; behind an HTTPS proxy named in the
  environment the connection is to the proxy, which looks the service's name up itself.

app/core/push_notices.py decides who gets which notice; this module never reads the database.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# The push services of the browsers people use. "*." takes any name under it, not the name itself.
BUILT_IN_HOSTS = (
    "fcm.googleapis.com",
    "updates.push.services.mozilla.com",
    "push.services.mozilla.com",
    "web.push.apple.com",
    "*.push.apple.com",
    "*.notify.windows.com",
)

MAX_ENDPOINT_LENGTH = 2048
SEND_TIMEOUT_SECONDS = 8
MAX_ANSWER_BYTES = 4096
# Every notice's record holds this many bytes before encryption (the notice, its end mark and zeros): one size for
# all, so the push service learns nothing from it. A notice is cut to fit before it is padded (push_notices).
RECORD_CONTENT = 1024
MAX_NOTICE_BYTES = RECORD_CONTENT - 1
# How long the signature on one send is good for (RFC 8292 allows at most a day).
VAPID_SECONDS = 12 * 3600
USER_AGENT = "DockVault"
_KEY_LABEL = b"dockvault web push vapid v1"
_TAG_KEY_LABEL = b"dockvault web push call tag v1"
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
_B64URL = re.compile(r"[A-Za-z0-9_-]+={0,2}\Z")
# The urgencies RFC 8030 names.
URGENCIES = ("very-low", "low", "normal", "high")

GONE = "gone"            # 404 or 410: the browser dropped the subscription; delete it
SENT = "sent"
REFUSED = "refused"      # the endpoint broke a rule at send time; delete it
FAILED = "failed"        # the service did not take it now (time, network, 5xx): keep the subscription
BUSY = "busy"            # 429: the service asks the vault to wait (``answer["retry_after"]``); keep the subscription
RETRY_AFTER_MOST = 3600  # a wait the service asks for, at most an hour
# Sends still waiting on a name's lookup or the network after their caller stopped waiting; no new one starts while
# this many are, so a resolver that hangs cannot pile up threads. Counted for each lane of notices on its own
# (in_lane): a lane whose sends all hang never stops another's.
SENDS_LATE_MOST = 8
CAPS_KEPT_MOST = 200


class PushRuleError(ValueError):
    """A subscription the vault will not take or use, with the reason in words."""


# --------------------------------------------------------------------------- base64url

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text) -> bytes:
    """Strict base64url (padding optional); raises PushRuleError on anything else."""
    if not isinstance(text, str) or not text or len(text) > 512 or not _B64URL.match(text):
        raise PushRuleError("not base64url")
    raw = text.rstrip("=")
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (ValueError, TypeError):
        raise PushRuleError("not base64url") from None


# --------------------------------------------------------------------------- the vault's signing key

def _encryption_key() -> str:
    from app.core.config import settings
    return (getattr(settings, "encryption_key", "") or "").strip()


def derive_private_key(encryption_key: Optional[str] = None) -> ec.EllipticCurvePrivateKey:
    """The vault's VAPID key: HKDF-SHA256 of ENCRYPTION_KEY's UTF-8 text with a label of its own, read as a scalar of
    P-256 (48 bytes reduced, so the bias is negligible). The same key every time for the same ENCRYPTION_KEY."""
    secret = (encryption_key if encryption_key is not None else _encryption_key()).encode("utf-8")
    if not secret:
        raise PushRuleError("no ENCRYPTION_KEY")
    okm = HKDF(algorithm=hashes.SHA256(), length=48, salt=None, info=_KEY_LABEL).derive(secret)
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    scalar = int.from_bytes(okm, "big") % (order - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def derive_tag_key(encryption_key: Optional[str] = None) -> bytes:
    """The key the tags of a call's notices to a device whose sign-in has ended are made under (app/core/
    push_notices.py call_tag_key): HKDF-SHA256 of ENCRYPTION_KEY's UTF-8 text with a label of its own, 32 bytes.
    Nothing else is made with it."""
    secret = (encryption_key if encryption_key is not None else _encryption_key()).encode("utf-8")
    if not secret:
        raise PushRuleError("no ENCRYPTION_KEY")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_TAG_KEY_LABEL).derive(secret)


def public_key_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(serialization.Encoding.X962,
                                                 serialization.PublicFormat.UncompressedPoint)


def application_server_key(encryption_key: Optional[str] = None) -> str:
    """The public half, as a page passes it to PushManager.subscribe (base64url of the uncompressed point)."""
    return b64url(public_key_bytes(derive_private_key(encryption_key)))


# --------------------------------------------------------------------------- the endpoint rule

def extra_hosts() -> tuple:
    """Hosts a test adds to the allow-list; none in a deployment."""
    return ()


def _host_allowed(host: str, allowed) -> bool:
    for entry in allowed:
        if entry.startswith("*."):
            suffix = entry[1:]
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == entry:
            return True
    return False


def endpoint_problem(endpoint) -> Optional[str]:
    """Why ``endpoint`` cannot be used, or None. Strict on purpose: a push service's address is always a plain
    https URL on its own name, so anything else is refused rather than read the way some parser might read it."""
    if not isinstance(endpoint, str) or not endpoint:
        return "no address"
    if len(endpoint) > MAX_ENDPOINT_LENGTH:
        return "the address is too long"
    if any(c.isspace() or ord(c) < 0x21 or ord(c) > 0x7e for c in endpoint) or "\\" in endpoint:
        return "the address holds a character a push service's never does"
    try:
        parts = urllib.parse.urlsplit(endpoint)
        port = parts.port
    except ValueError:
        return "the address cannot be read"
    if parts.scheme != "https":
        return "the address must use https"
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        return "the address names a user"
    if parts.fragment or "#" in endpoint:
        return "the address has a fragment"
    if port not in (None, 443) or (port is not None and not parts.netloc.endswith(":443")):
        return "the address names a port other than 443"
    host = parts.hostname or ""
    netloc_host = parts.netloc.rsplit(":", 1)[0] if port is not None else parts.netloc
    if not host or netloc_host != host:
        return "the address's host is not written plainly"
    if not _HOST.match(host) or host.replace(".", "").isdigit() or ":" in host:
        return "the address's host is not a name"
    if not _host_allowed(host, BUILT_IN_HOSTS + tuple(extra_hosts())):
        return "the address is not at a push service this vault sends to"
    return None


def check_keys(p256dh, auth) -> tuple:
    """(the browser's public key, its auth secret) as bytes, or PushRuleError."""
    raw_key = b64url_decode(p256dh)
    raw_auth = b64url_decode(auth)
    if len(raw_key) != 65 or raw_key[0] != 4:
        raise PushRuleError("p256dh is not an uncompressed P-256 point")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw_key)
    except ValueError:
        raise PushRuleError("p256dh is not a point on P-256") from None
    if len(raw_auth) != 16:
        raise PushRuleError("auth is not 16 bytes")
    return raw_key, raw_auth


# --------------------------------------------------------------------------- RFC 8291: the encryption

def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def encrypt(plaintext: bytes, ua_public: bytes, auth_secret: bytes, *, as_private=None, salt: Optional[bytes] = None,
            record_size: int = 4096, pad_to: Optional[int] = None) -> bytes:
    """One aes128gcm message (RFC 8188 with the keys of RFC 8291) in a single record. ``pad_to``: the record's
    content (plaintext, the 0x02 end mark, zeros) is that many bytes. ``as_private``/``salt`` only for the RFC's
    test vector; a send uses a new key pair and salt every time."""
    as_private = as_private or ec.generate_private_key(ec.SECP256R1())
    salt = salt if salt is not None else os.urandom(16)
    if len(salt) != 16:
        raise ValueError("salt must be 16 bytes")
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    as_public = public_key_bytes(as_private)
    ecdh_secret = as_private.exchange(ec.ECDH(), ua_key)
    prk_key = _hmac(auth_secret, ecdh_secret)
    ikm = _hmac(prk_key, b"WebPush: info\x00" + ua_public + as_public + b"\x01")
    prk = _hmac(salt, ikm)
    cek = _hmac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hmac(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    content = plaintext + b"\x02"
    if pad_to is not None:
        if len(content) > pad_to:
            raise ValueError("the notice is longer than its record")
        content += b"\x00" * (pad_to - len(content))
    if len(content) + 16 > record_size:
        raise ValueError("the record is larger than its size")
    header = salt + struct.pack("!I", record_size) + bytes([len(as_public)]) + as_public
    return header + AESGCM(cek).encrypt(nonce, content, None)


def decrypt(body: bytes, ua_private, auth_secret: bytes) -> bytes:
    """The other side of :func:`encrypt` (what a browser does): for the tests and the fake push service."""
    salt, record_size, id_len = body[:16], struct.unpack("!I", body[16:20])[0], body[20]
    as_public = body[21:21 + id_len]
    ciphertext = body[21 + id_len:]
    if len(ciphertext) > record_size:
        raise ValueError("more than one record")
    ua_public = public_key_bytes(ua_private)
    ecdh_secret = ua_private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),
                                                                                             as_public))
    prk_key = _hmac(auth_secret, ecdh_secret)
    ikm = _hmac(prk_key, b"WebPush: info\x00" + ua_public + as_public + b"\x01")
    prk = _hmac(salt, ikm)
    cek = _hmac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hmac(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    content = AESGCM(cek).decrypt(nonce, ciphertext, None).rstrip(b"\x00")
    if not content.endswith(b"\x02"):
        raise ValueError("not the last record")
    return content[:-1]


# --------------------------------------------------------------------------- RFC 8292: the signature

def subject() -> Optional[str]:
    """The VAPID "sub": the vault's https address, the one its emailed links are built on (the first entry of
    ALLOWED_HOSTS); None where that is not an https address (a local trial), and the claim is then left out."""
    from app.core.public_url import link_base
    base = (link_base() or "").rstrip("/")
    return base if base.startswith("https://") else None


def vapid_header(endpoint: str, private_key=None, *, now: Optional[float] = None, sub: Optional[str] = None) -> str:
    """The Authorization header for one send: ``vapid t=<JWT>, k=<public key>``. The JWT's audience is the push
    service's origin, it ends within VAPID_SECONDS, and it is signed ES256 with the vault's key."""
    import jwt
    private_key = private_key or derive_private_key()
    parts = urllib.parse.urlsplit(endpoint)
    claims = {"aud": f"{parts.scheme}://{parts.hostname}", "exp": int((now or time.time()) + VAPID_SECONDS)}
    if sub:
        claims["sub"] = sub
    token = jwt.encode(claims, private_key, algorithm="ES256", headers={"typ": "JWT"})
    return f"vapid t={token}, k={b64url(public_key_bytes(private_key))}"


# --------------------------------------------------------------------------- one send

@dataclass(frozen=True)
class Subscription:
    endpoint: str
    p256dh: str
    auth: str = field(repr=False)


def _private_addresses_refused() -> bool:
    """Whether the connection may reach only public addresses: always, in a deployment."""
    return True


_opener = None


def _tls_context():
    """The certificate authorities the connection trusts: None, the image's own trust store (a test gives its own)."""
    return None


def _get_opener():
    """The connection's opener: no redirect followed, every connection held to the send's deadline, the address the
    name answers checked at the connection (app/services/oidc_client.py)."""
    global _opener
    if _opener is None:
        from app.services import oidc_client
        _opener = oidc_client._build_opener(context=_tls_context())
    return _opener


def _resolved_problem(endpoint: str) -> Optional[str]:
    from app.services import oidc_client
    if not _private_addresses_refused():
        return None
    why = oidc_client.resolved_address_problem(endpoint)
    return why


def retry_after(value, now: Optional[float] = None) -> Optional[int]:
    """The wait a service's Retry-After asks for, in whole seconds from 0 to RETRY_AFTER_MOST, or None when the
    header is missing or not one the standard allows (a number of seconds, or an HTTP date)."""
    if value is None:
        return None
    text = str(value).strip()
    if re.fullmatch(r"\d{1,10}", text):
        return min(int(text), RETRY_AFTER_MOST)
    try:
        from email.utils import parsedate_to_datetime
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None or when.tzinfo is None:
        return None
    wait = when.timestamp() - (time.time() if now is None else now)
    return int(min(max(wait, 0), RETRY_AFTER_MOST))


_late = threading.BoundedSemaphore(SENDS_LATE_MOST)      # the sends of a thread outside any lane
_lane_late: dict = {}                                     # a lane's name -> its own cap
_lane_late_lock = threading.Lock()
_here = threading.local()


def in_lane(name: str) -> None:
    """The sends this thread makes from now on count against the cap of late sends of the lane ``name``: a thread of
    the notices' lanes says so once, as it starts, and one that sends reminders of events for each push service it turns
    to, so that one whose name nobody can look up stops the sends to no other."""
    _here.lane = name


def _late_cap() -> threading.BoundedSemaphore:
    name = getattr(_here, "lane", None)
    if not name:
        return _late
    with _lane_late_lock:
        cap = _lane_late.get(name)
        if cap is None:
            if len(_lane_late) >= CAPS_KEPT_MOST:      # a send that is late keeps hold of its own
                _lane_late.clear()
            cap = _lane_late[name] = threading.BoundedSemaphore(SENDS_LATE_MOST)
        return cap


def send(sub: Subscription, notice: bytes, *, ttl: int, urgency: str = "normal", private_key=None,
         timeout: float = SEND_TIMEOUT_SECONDS, answer: Optional[dict] = None) -> str:
    """Encrypt ``notice`` to ``sub`` and post it, within ``timeout`` seconds in all, the lookups of the service's name
    included. Returns SENT, GONE (404/410: delete the subscription), REFUSED (the endpoint breaks the rule now: delete
    it), BUSY (429: the wait the service asks for, if it says, in ``answer["retry_after"]``) or FAILED (try nothing
    more now; keep it; ``answer["perhaps"]`` where the notice went out and only the answer did not come: the device may
    show it). Never raises, never logs a key or an address."""
    if endpoint_problem(sub.endpoint) is not None:
        return REFUSED
    try:
        ua_public, auth_secret = check_keys(sub.p256dh, sub.auth)
    except PushRuleError:
        return REFUSED
    if urgency not in URGENCIES:
        urgency = "normal"
    try:
        body = encrypt(notice, ua_public, auth_secret, pad_to=RECORD_CONTENT)
        auth_header = vapid_header(sub.endpoint, private_key, sub=subject())
    except Exception:  # noqa: BLE001 -- a notice too long, a key that cannot sign: nothing sent
        return FAILED
    request = urllib.request.Request(sub.endpoint, data=body, method="POST")
    request.add_header("TTL", str(max(0, int(ttl))))
    request.add_header("Urgency", urgency)
    request.add_header("Content-Encoding", "aes128gcm")
    request.add_header("Content-Type", "application/octet-stream")
    request.add_header("Authorization", auth_header)
    request.add_header("User-Agent", USER_AGENT)
    deadline = time.monotonic() + timeout
    late = _late_cap()
    if not late.acquire(blocking=False):
        return FAILED                   # too many sends of this lane still waiting on a lookup or the network
    box: dict = {}

    def run():
        try:
            box["outcome"] = _post(sub.endpoint, request, deadline, box)
        except Exception:  # noqa: BLE001 -- never raises
            box["outcome"] = FAILED
        finally:
            late.release()

    # The post runs on a thread of its own, so a name whose lookup hangs (the system's resolver has no deadline)
    # costs the caller no more than ``timeout``; the thread ends by itself, and its result is dropped.
    worker = threading.Thread(target=run, name="push-send", daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    outcome = box.get("outcome", FAILED)
    if outcome == BUSY and answer is not None:
        answer["retry_after"] = box.get("retry_after")
    if "outcome" in box and box.get("perhaps") and answer is not None:
        answer["perhaps"] = True
    return outcome


def _post(endpoint: str, request, deadline: float, box: dict) -> str:
    from app.services import oidc_client
    try:
        why = _resolved_problem(endpoint)
    except Exception:  # noqa: BLE001 -- a lookup that fails is the resolver's state, not the address
        return FAILED
    if why == oidc_client.UNRESOLVED:
        return FAILED
    if why is not None:
        return REFUSED
    left = deadline - time.monotonic()
    if left <= 0.05:
        return FAILED                   # the lookup took the time: nothing is posted after the deadline
    opener = _get_opener()
    token = oidc_client._PUBLIC_ONLY.set(_private_addresses_refused())
    try:
        # A little less than the caller waits, which so hears how it ended.
        with opener.open(request, timeout=left - min(0.25, left / 4)) as response:
            _read_capped(response, deadline)
            status = getattr(response, "status", 200)
    except urllib.error.HTTPError as exc:
        status = exc.code
        if status == 429:
            box["retry_after"] = retry_after(exc.headers.get("Retry-After") if exc.headers else None)
        try:
            exc.close()
        except Exception:  # noqa: BLE001
            pass
    except Exception as exc:  # noqa: BLE001 -- time, network, TLS, a private address where the connection was made
        if isinstance(exc, oidc_client._NotPublic) or isinstance(getattr(exc, "reason", None),
                                                                 oidc_client._NotPublic):
            return REFUSED
        # urllib says URLError until the whole request is sent, and passes on what goes wrong after that as it is.
        box["perhaps"] = not isinstance(exc, urllib.error.URLError)
        return FAILED
    finally:
        oidc_client._PUBLIC_ONLY.reset(token)
    if status in (404, 410):
        return GONE
    if 200 <= status < 300:
        return SENT
    if 300 <= status < 400:
        return REFUSED          # a push service never redirects; the address is not one
    if status == 429:
        return BUSY
    return FAILED


def _read_capped(response, deadline: float) -> None:
    total = 0
    while total <= MAX_ANSWER_BYTES:
        if time.monotonic() > deadline:
            return
        chunk = response.read(min(1024, MAX_ANSWER_BYTES + 1 - total))
        if not chunk:
            return
        total += len(chunk)


def notice_bytes(notice: dict) -> bytes:
    """The notice as the service worker reads it: compact JSON, at most MAX_NOTICE_BYTES."""
    raw = json.dumps(notice, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_NOTICE_BYTES:
        raise ValueError("the notice is too long")
    return raw
