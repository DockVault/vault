"""Web push, the protocol (app/core/web_push.py): what the vault sends to a browser's push service and where it may
send it.

  * the encryption is RFC 8291's (aes128gcm): the RFC's own example (Appendix A) gives the RFC's bytes, a browser's
    keys read every notice back, and every notice is the same size whatever it says;
  * the signature is RFC 8292's (VAPID): an ES256 token for the push service's origin, ending within the day, with
    the vault's https address as its contact, checked against the public key sent beside it;
  * the vault's key comes from ENCRYPTION_KEY alone: the same after a restart, another for another key;
  * an address is taken only at a push service of the list, over https on port 443, written plainly: never another
    host, an address written as a number, a user name or password in it, a port, a fragment, or a name a parser
    could read two ways; a browser's keys are a point on P-256 and a 16-byte secret;
  * one send, against a push service on this host: the right headers and nothing that groups notices, 201 sent,
    404 and 410 gone, 429 kept with the wait the service asks for, 500 kept for later, a redirect never followed (and
    the address dropped), an answer read only to a small cap, a service that does not answer given up within the
    time, a names lookup that hangs held to the same time and nothing posted after it, no new send while too many
    still wait; a name that answers a private address refused before any connection, and a name that answers a
    public address to the check and a private one to the connection refused at the connection.
"""
import base64
import http.client
import json
import socket
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _fake_push_service import HOST, Browser, push_service  # noqa: E402

from app.core import web_push as wp  # noqa: E402

pytestmark = pytest.mark.unit

KEY = base64.urlsafe_b64encode(b"k" * 32).decode()


def _b(text):
    return wp.b64url_decode(text)


# --------------------------------------------------------------------------- RFC 8291

# RFC 8291, Appendix A: the application server's and the browser's keys, the auth secret, the salt, the message and
# the encrypted body, as the RFC gives them.
AS_PRIVATE = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
UA_PRIVATE = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
UA_PUBLIC = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
AUTH = "BTBZMqHH6r4Tts7J_aSIgg"
SALT = "DGv6ra1nlYgDCS1FRnbzlw"
PLAINTEXT = b"When I grow up, I want to be a watermelon"
BODY = ("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru"
        "3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")


def _private(text):
    return ec.derive_private_key(int.from_bytes(_b(text), "big"), ec.SECP256R1())


def test_the_encryption_gives_the_rfcs_own_example_byte_for_byte():
    body = wp.encrypt(PLAINTEXT, _b(UA_PUBLIC), _b(AUTH), as_private=_private(AS_PRIVATE), salt=_b(SALT),
                      record_size=4096)
    assert wp.b64url(body) == BODY
    assert wp.decrypt(_b(BODY), _private(UA_PRIVATE), _b(AUTH)) == PLAINTEXT


def test_every_notice_is_the_same_size_and_a_browser_reads_it_back():
    browser = Browser()
    short = wp.encrypt(b"{}", _b(browser.p256dh), browser.auth_secret, pad_to=wp.RECORD_CONTENT)
    long = wp.encrypt(b"x" * wp.MAX_NOTICE_BYTES, _b(browser.p256dh), browser.auth_secret, pad_to=wp.RECORD_CONTENT)
    assert len(short) == len(long)
    assert wp.decrypt(short, browser.private, browser.auth_secret) == b"{}"
    assert wp.decrypt(long, browser.private, browser.auth_secret) == b"x" * wp.MAX_NOTICE_BYTES
    # A new key and salt each time: the same notice twice is two different bodies.
    again = wp.encrypt(b"{}", _b(browser.p256dh), browser.auth_secret, pad_to=wp.RECORD_CONTENT)
    assert again != short and again[:16] != short[:16]
    with pytest.raises(ValueError):
        wp.encrypt(b"x" * wp.RECORD_CONTENT, _b(browser.p256dh), browser.auth_secret, pad_to=wp.RECORD_CONTENT)
    with pytest.raises(ValueError):
        wp.notice_bytes({"title": "x" * 2000})


# --------------------------------------------------------------------------- RFC 8292 and the vault's key

def test_the_vaults_key_comes_from_encryption_key_alone():
    assert wp.application_server_key(KEY) == wp.application_server_key(KEY)
    assert wp.application_server_key(KEY) != wp.application_server_key(base64.urlsafe_b64encode(b"j" * 32).decode())
    raw = _b(wp.application_server_key(KEY))
    assert len(raw) == 65 and raw[0] == 4
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    with pytest.raises(wp.PushRuleError):
        wp.derive_private_key("")


def test_the_signature_is_an_es256_token_for_the_services_origin_with_the_vaults_contact():
    key = wp.derive_private_key(KEY)
    now = 1_800_000_000
    header = wp.vapid_header("https://fcm.googleapis.com/fcm/send/abc", key, now=now, sub="https://vault.example")
    assert header.startswith("vapid t=") and ", k=" in header
    token = header[len("vapid t="):].split(",")[0]
    k = header.split("k=", 1)[1]
    assert k == wp.application_server_key(KEY)
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _b(k))
    claims = jwt.decode(token, public, algorithms=["ES256"], audience="https://fcm.googleapis.com",
                        options={"verify_exp": False})
    assert claims == {"aud": "https://fcm.googleapis.com", "exp": now + 12 * 3600, "sub": "https://vault.example"}
    assert jwt.get_unverified_header(token) == {"alg": "ES256", "typ": "JWT"}
    other = wp.derive_private_key(base64.urlsafe_b64encode(b"j" * 32).decode()).public_key()
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(token, other, algorithms=["ES256"], audience="https://fcm.googleapis.com",
                   options={"verify_exp": False})
    # Without an https address of its own, the token names no contact.
    bare = wp.vapid_header("https://fcm.googleapis.com/x", key, now=now)
    assert "sub" not in jwt.decode(bare[len("vapid t="):].split(",")[0], public, algorithms=["ES256"],
                                   audience="https://fcm.googleapis.com", options={"verify_exp": False})


def test_the_contact_is_the_vaults_https_address_only(monkeypatch):
    from app.core import public_url
    monkeypatch.setattr(public_url, "link_base", lambda: "https://vault.example")
    assert wp.subject() == "https://vault.example"
    monkeypatch.setattr(public_url, "link_base", lambda: "http://localhost:8080")
    assert wp.subject() is None
    monkeypatch.setattr(public_url, "link_base", lambda: "")
    assert wp.subject() is None


# --------------------------------------------------------------------------- where a notice may go

@pytest.mark.parametrize("endpoint", [
    "https://fcm.googleapis.com/fcm/send/abc:APA91b-x_y",
    "https://fcm.googleapis.com:443/fcm/send/abc",
    "https://updates.push.services.mozilla.com/wpush/v2/gAAAA",
    "https://push.services.mozilla.com/wpush/v1/x",
    "https://web.push.apple.com/QGh1c2g",
    "https://api.push.apple.com/3/device/x",
    "https://wns2-par02p.notify.windows.com/w/?token=BQYAAA%2b",
])
def test_the_push_services_of_the_browsers_people_use_are_taken(endpoint):
    assert wp.endpoint_problem(endpoint) is None


@pytest.mark.parametrize("endpoint", [
    "http://fcm.googleapis.com/fcm/send/abc",                  # not https
    "https://evil.example/fcm/send/abc",                       # not a push service
    "https://fcm.googleapis.com.evil.example/x",               # a push service's name inside another
    "https://evilfcm.googleapis.com/x",
    "https://push.apple.com/x",                                # "*." takes names under it, not the name itself
    "https://notify.windows.com/x",
    "https://xpush.apple.com/x",
    "https://fcm.googleapis.com./x",                           # a trailing dot
    "https://FCM.googleapis.com/x",                            # not written as a browser writes it
    "https://203.0.113.10/fcm/send/abc",                       # an address written as a number
    "https://[::1]/x",
    "https://2130706433/x",
    "https://0x7f000001/x",
    "https://user@fcm.googleapis.com/x",                       # a user name or password
    "https://user:pw@fcm.googleapis.com/x",
    "https://fcm.googleapis.com@evil.example/x",
    "https://evil.example#@fcm.googleapis.com/x",
    "https://evil.example\\@fcm.googleapis.com/x",
    "https://fcm.googleapis.com/x#frag",                       # a fragment
    "https://fcm.googleapis.com:8443/x",                       # a port
    "https://fcm.googleapis.com:0443/x",
    "https://fcm.googleapis.com:/x",
    "https://fcm.googleapis.com /x",                           # a space, a control character
    "https://fcm.googleapis.com/\x00x",
    "https://fcm%2egoogleapis.com/x",
    "https://fcm.googleapis.com/" + "a" * 2048,                # too long
    "", None, 7,
])
def test_any_other_address_is_refused(endpoint):
    assert wp.endpoint_problem(endpoint) is not None


def test_a_browsers_keys_are_a_point_on_p256_and_a_16_byte_secret():
    browser = Browser()
    assert wp.check_keys(browser.p256dh, browser.auth) == (_b(browser.p256dh), browser.auth_secret)
    point = bytearray(_b(browser.p256dh))
    point[-1] ^= 1                                               # off the curve
    for p256dh, auth in [
        (wp.b64url(bytes(point)), browser.auth),
        (wp.b64url(_b(browser.p256dh)[:33]), browser.auth),        # a compressed point
        (wp.b64url(b"\x04" + b"\x00" * 64), browser.auth),
        (browser.p256dh, wp.b64url(b"a" * 15)),
        (browser.p256dh, wp.b64url(b"a" * 17)),
        ("not base64!", browser.auth),
        (browser.p256dh, ""),
        (None, browser.auth),
    ]:
        with pytest.raises(wp.PushRuleError):
            wp.check_keys(p256dh, auth)


# --------------------------------------------------------------------------- one send

def _notice():
    return wp.notice_bytes({"v": 1, "kind": "message", "title": "ada", "body": "New message"})


def _sub(browser, path):
    return wp.Subscription(f"https://{HOST}/{path}", browser.p256dh, browser.auth)


def test_a_send_is_encrypted_signed_and_carries_only_what_the_service_needs(tmp_path, monkeypatch):
    browser = Browser()
    with push_service(tmp_path, monkeypatch) as service:
        assert wp.send(_sub(browser, "ok/a"), _notice(), ttl=45, urgency="high",
                       private_key=wp.derive_private_key(KEY)) == wp.SENT
    (got,) = service.requests
    h = got["headers"]
    assert got["path"] == "/ok/a"
    assert (h["ttl"], h["urgency"], h["content-encoding"]) == ("45", "high", "aes128gcm")
    assert "topic" not in h and "cookie" not in h
    assert h["user-agent"] == "DockVault"
    assert browser.read(got["body"]) == {"v": 1, "kind": "message", "title": "ada", "body": "New message"}
    assert len(got["body"]) == 16 + 4 + 1 + 65 + wp.RECORD_CONTENT + 16
    token, k = h["authorization"][len("vapid t="):].split(", k=")
    assert k == wp.application_server_key(KEY)
    claims = jwt.decode(token, ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _b(k)),
                        algorithms=["ES256"], audience=f"https://{HOST}")
    assert claims["exp"] <= time.time() + 12 * 3600 + 5


@pytest.mark.parametrize("path, outcome, told", [
    ("ok/x", wp.SENT, {}), ("gone/x", wp.GONE, {}), ("nf/x", wp.GONE, {}), ("fail/x", wp.FAILED, {}),
    ("limit/x", wp.BUSY, {"retry_after": 120}), ("busy/x", wp.BUSY, {"retry_after": None}),
])
def test_what_the_service_answers_decides_whether_the_device_stays(tmp_path, monkeypatch, path, outcome, told):
    """... and a service that asks the vault to wait (429) says for how long, when it says."""
    with push_service(tmp_path, monkeypatch):
        answer = {}
        assert wp.send(_sub(Browser(), path), _notice(), ttl=60, answer=answer) == outcome
        assert answer == told


def test_the_wait_a_service_asks_for_is_read_from_either_form_and_bounded():
    now = 1_800_000_000.0
    from email.utils import formatdate
    assert wp.retry_after("120") == 120
    assert wp.retry_after(" 0 ") == 0
    assert wp.retry_after("999999") == wp.RETRY_AFTER_MOST
    assert wp.retry_after(formatdate(now + 90, usegmt=True), now=now) == 90
    assert wp.retry_after(formatdate(now - 90, usegmt=True), now=now) == 0
    for bad in (None, "", "soon", "-5", "1.5", "12 seconds"):
        assert wp.retry_after(bad, now=now) is None, bad


def test_the_names_lookup_is_held_to_the_deadline_and_nothing_is_posted_after_it(monkeypatch):
    """The system's resolver has no deadline of its own: a lookup that hangs costs the caller no more than the
    send's time, and a lookup that ends after it posts nothing."""
    import threading
    released, posted = threading.Event(), []

    def slow_lookup(endpoint):
        released.wait(60)
        return None

    class Opener:
        def open(self, request, timeout):
            posted.append(timeout)
            raise OSError("nothing here")

    monkeypatch.setattr(wp, "extra_hosts", lambda: (HOST,))
    monkeypatch.setattr(wp, "_resolved_problem", slow_lookup)
    monkeypatch.setattr(wp, "_get_opener", lambda: Opener())
    started = time.monotonic()
    assert wp.send(_sub(Browser(), "ok/x"), _notice(), ttl=60, timeout=0.3) == wp.FAILED
    assert time.monotonic() - started < 30, "it waited the lookup's minute out"
    released.set()
    for t in threading.enumerate():
        if t.name == "push-send":
            t.join(5)
    assert posted == []


def test_no_new_send_starts_while_too_many_still_wait_on_the_network(monkeypatch):
    import threading
    monkeypatch.setattr(wp, "extra_hosts", lambda: (HOST,))
    monkeypatch.setattr(wp, "_late", threading.BoundedSemaphore(1))
    looked = []
    monkeypatch.setattr(wp, "_resolved_problem", lambda endpoint: looked.append(endpoint))
    assert wp._late.acquire(blocking=False)
    try:
        assert wp.send(_sub(Browser(), "ok/x"), _notice(), ttl=60) == wp.FAILED
    finally:
        wp._late.release()
    assert looked == []


def test_a_lane_whose_sends_all_wait_on_the_network_never_stops_another_lanes_send(tmp_path, monkeypatch):
    """Each lane of notices counts its late sends on its own: the messages' lane with every place taken (a slow push
    service for a big group) refuses its own new send, and an incoming call's send in its own lane still goes."""
    import threading
    monkeypatch.setattr(wp, "_lane_late", {"messages": threading.BoundedSemaphore(1)})
    assert wp._lane_late["messages"].acquire(blocking=False)
    out = {}

    def in_lane(name):
        wp.in_lane(name)
        out[name] = wp.send(_sub(Browser(), f"ok/{name}"), _notice(), ttl=60)

    try:
        with push_service(tmp_path, monkeypatch) as service:
            for name in ("messages", "rings"):
                t = threading.Thread(target=in_lane, args=(name,))
                t.start()
                t.join(15)
    finally:
        wp._lane_late["messages"].release()
    assert out == {"messages": wp.FAILED, "rings": wp.SENT}
    assert [r["path"] for r in service.requests] == ["/ok/rings"]
    assert getattr(wp._here, "lane", None) is None                 # the test's own thread is in no lane


def test_the_caps_of_late_sends_do_not_grow_with_the_push_services_there_are(monkeypatch):
    """One for each that reminders of events went to. A send that is late still counts where it began."""
    import threading
    monkeypatch.setattr(wp, "_lane_late", {})
    monkeypatch.setattr(wp, "_here", threading.local())
    monkeypatch.setattr(wp, "CAPS_KEPT_MOST", 3)
    for n in range(10):
        wp.in_lane(f"reminders {n}")
        assert wp._late_cap() is wp._late_cap()
        assert len(wp._lane_late) <= 3


def test_a_redirect_is_never_followed_and_drops_the_address(tmp_path, monkeypatch):
    with push_service(tmp_path, monkeypatch) as service:
        assert wp.send(_sub(Browser(), "redirect/x"), _notice(), ttl=60) == wp.REFUSED
    assert [r["path"] for r in service.requests] == ["/redirect/x"]


def test_the_answer_is_read_only_to_a_small_cap(tmp_path, monkeypatch):
    with push_service(tmp_path, monkeypatch) as service:
        service.big_bytes = 256 * 1024 * 1024
        started = time.monotonic()
        assert wp.send(_sub(Browser(), "big/x"), _notice(), ttl=60) == wp.SENT
        assert time.monotonic() - started < 5
        time.sleep(0.5)
        # What the connection's buffers held when the vault stopped reading, never the whole answer.
        assert service.written < 64 * 1024 * 1024, service.written


def test_a_service_that_does_not_answer_is_given_up_within_the_time(tmp_path, monkeypatch):
    with push_service(tmp_path, monkeypatch) as service:
        service.slow_seconds = 10
        started = time.monotonic()
        answer = {}
        assert wp.send(_sub(Browser(), "slow/x"), _notice(), ttl=60, timeout=2, answer=answer) == wp.FAILED
        assert time.monotonic() - started < 9
    assert answer == {"perhaps": True}, "it has the notice, and may show it"


@pytest.mark.parametrize("how, answer", [("nobody is there", {}), ("nobody answers there", {}),
                                         ("the line ends once it is sent", {"perhaps": True})])
def test_a_notice_that_never_went_out_is_told_from_one_whose_answer_did_not_come(tmp_path, monkeypatch, how, answer):
    """Mutation: whatever goes wrong counts as an answer that did not come: caught for both."""
    with push_service(tmp_path, monkeypatch):
        if how == "the line ends once it is sent":
            monkeypatch.setattr(http.client.HTTPConnection, "getresponse", _raises(ConnectionResetError))
        else:
            monkeypatch.setattr(socket.socket, "connect", _raises(
                ConnectionRefusedError if how == "nobody is there" else TimeoutError))
        got = {}
        assert wp.send(_sub(Browser(), "ok/x"), _notice(), ttl=60, answer=got) == wp.FAILED
    assert got == answer


def _raises(error):
    def work(*_args, **_kwargs):
        raise error("not today")
    return work


def test_a_name_that_answers_a_private_address_is_refused_before_any_connection(tmp_path, monkeypatch):
    with push_service(tmp_path, monkeypatch, loopback_allowed=False) as service:
        assert wp.send(_sub(Browser(), "ok/x"), _notice(), ttl=60) == wp.REFUSED
    assert service.requests == []


def test_a_name_that_changes_its_answer_between_the_check_and_the_connection_is_refused(tmp_path, monkeypatch):
    """The name looked up public to the check and private to the connection: the connection is not made."""
    from app.services import oidc_client
    with push_service(tmp_path, monkeypatch, loopback_allowed=False) as service:
        monkeypatch.setattr(oidc_client, "resolved_address_problem", lambda url, **k: None)
        assert wp.send(_sub(Browser(), "ok/x"), _notice(), ttl=60) == wp.REFUSED
    assert service.requests == []


def test_an_address_or_keys_the_rule_refuses_are_never_sent_to(tmp_path, monkeypatch):
    browser = Browser()
    with push_service(tmp_path, monkeypatch) as service:
        assert wp.send(wp.Subscription("https://evil.example/x", browser.p256dh, browser.auth), _notice(),
                       ttl=60) == wp.REFUSED
        assert wp.send(wp.Subscription(f"https://{HOST}/ok/x", browser.p256dh, wp.b64url(b"a" * 15)), _notice(),
                       ttl=60) == wp.REFUSED
    assert service.requests == []


def test_a_subscription_never_shows_its_secret():
    browser = Browser()
    assert browser.auth not in repr(browser.subscription())


def test_only_the_push_services_of_the_browsers_people_use_and_nothing_loosens_it():
    assert set(wp.BUILT_IN_HOSTS) == {"fcm.googleapis.com", "updates.push.services.mozilla.com",
                                      "push.services.mozilla.com", "web.push.apple.com", "*.push.apple.com",
                                      "*.notify.windows.com"}
    assert wp.extra_hosts() == ()
    assert wp._private_addresses_refused() is True
    assert wp._tls_context() is None
    assert json.loads(wp.notice_bytes({"a": "é"}).decode("utf-8")) == {"a": "é"}
