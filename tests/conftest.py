"""
Shared pytest fixtures for the DockVault vault-service integration suite.

These tests run on the HOST and exercise the live container at
http://localhost:8200 (bring it up with `docker compose up -d`). The live tests
go over HTTP, so the suite tests the real, deployed surface. The unit tests run
the application's code in this process: this file starts its runtime once for
the run and gives every test the same settings (see "Every test starts from the
application settings the run started with" below).

Config (all optional, sensible defaults):
  VAULT_BASE_URL   default http://localhost:8200
  VAULT_ADMIN_USER / VAULT_ADMIN_PASS
        default: read from ../.env (ADMIN_USERNAME / ADMIN_PASSWORD)
"""
import base64
import json
import os
import random
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import pytest
import requests

# The key-proof client for the routes that change a zero-knowledge vault's keys. Re-exported here so a
# test takes every helper from one place.
from zk_proof_harness import (  # noqa: F401
    client_username, identity_private_key, post_zk, put_zk, team_public_key,
)


def _random_ip() -> str:
    """A unique-ish source IP so each client lands in its own login
    rate-limit bucket (the server honours X-Forwarded-For)."""
    return "10.%d.%d.%d" % (
        random.randint(1, 254), random.randint(1, 254), random.randint(1, 254)
    )

BASE_URL = os.environ.get("VAULT_BASE_URL", "http://localhost:8200").rstrip("/")
ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


def _read_env_file(path: Path) -> dict:
    """Parse a simple KEY=VALUE .env file (no external deps)."""
    values = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        values[key.strip()] = val.strip().strip('"').strip("'")
    return values


_ENV = _read_env_file(ENV_FILE)
ADMIN_USER = os.environ.get("VAULT_ADMIN_USER") or _ENV.get("ADMIN_USERNAME", "admin")
ADMIN_PASS = os.environ.get("VAULT_ADMIN_PASS") or _ENV.get("ADMIN_PASSWORD", "")


class _GenerateEmail:
    """Sentinel meaning "no email argument was given, so make one up".

    Exists so that ``None`` can mean what a reader expects it to mean -- genuinely no email --
    rather than being indistinguishable from "not specified". See ApiClient.create_user.
    """
    def __repr__(self):
        return "GENERATE_EMAIL"


GENERATE_EMAIL = _GenerateEmail()


def unique(prefix: str = "t") -> str:
    """A short unique token for names/emails that won't collide across runs."""
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


# The step-up that changing or testing the mail server settings asks for (app/core/mail_relay.py), and the
# routes that test-send through them.
MAIL_RELAY_STEP_UP = "admin.mail_relay.write"
MAIL_RELAY_TEST_SENDS = ("/email/profiles/test", "/settings/test-email")


def asks_for_the_mail_relay_step_up(response) -> bool:
    """Whether ``response`` is the refusal that asks for the mail server settings' step-up."""
    if response.status_code != 403:
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    detail = body.get("detail") if isinstance(body, dict) else None
    return (isinstance(detail, dict) and detail.get("action") == MAIL_RELAY_STEP_UP
            and detail.get("reason") == "step_up_required")


def skip_for_older_deployment(reason: str) -> None:
    """Keep compatibility skips local-only; same-commit CI must test the new image."""
    if os.environ.get("VAULT_SAME_COMMIT_CI", "").lower() in {"1", "true", "yes"}:
        pytest.fail(f"{reason}; the newly built image must advertise this endpoint")
    pytest.skip(reason)


def compute_registration_pop(client, priv, public_key_pem: str) -> dict:
    """Client-side registration proof-of-possession — a faithful Python mirror of
    app/services/ecc_pop.py / ecc_crypto.js.computeRegistrationPoP. Fetches a challenge, does
    ECDH(priv, server_ephemeral_pub) -> HKDF -> HMAC over (nonce || public_key_pem), and
    returns the {challenge_id, mac} dict to send with POST /ecc/keys/register. `priv` is the
    EC private key matching public_key_pem (proving possession). Salt/info/hash MUST match
    the server + browser, or a real browser's PoP won't verify."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    ch = client.post("/ecc/keys/register/challenge").json()
    server_pub = serialization.load_pem_public_key(ch["server_ephemeral_public_key"].encode())
    shared = priv.exchange(ec.ECDH(), server_pub)
    mac_key = HKDF(algorithm=hashes.SHA256(), length=32,
                   salt=b"dv-ecc-pop-v1", info=b"registration-pop").derive(shared)
    msg = _base64.b64decode(ch["nonce"]) + public_key_pem.encode()
    mac = _base64.b64encode(_hmac.new(mac_key, msg, _hashlib.sha256).digest()).decode()
    return {"challenge_id": ch["challenge_id"], "mac": mac}


def compute_key_update_pop(client, priv, public_key_pem: str, user_id: str, envelope: str) -> dict:
    """Client-side proof for REPLACING the private-key envelope -- a faithful Python mirror of
    app/services/ecc_update_pop.py and ecc_crypto.js.computeKeyUpdatePoP.

    Fetches an update challenge, derives the MAC key under the UPDATE domain (deliberately
    different salt and info from registration, so the two protocols cannot be cross-used), and
    MACs the transcript that binds the exact replacement bytes. `priv` must be the key matching
    the account's REGISTERED public key. Returns {challenge_id, mac} for PUT /ecc/keys/private.
    """
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    ch = client.post("/ecc/keys/private/challenge").json()
    server_pub = serialization.load_pem_public_key(ch["server_ephemeral_public_key"].encode())
    shared = priv.exchange(ec.ECDH(), server_pub)
    mac_key = HKDF(algorithm=hashes.SHA256(), length=32,
                   salt=b"dv-ecc-update-pop-v1", info=b"private-key-update-pop").derive(shared)
    point = serialization.load_pem_public_key(public_key_pem.encode()).public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    transcript = _hashlib.sha256(b"\x00".join([
        b"dockvault-private-key-update-pop-v1",
        str(ch["challenge_id"]).lower().encode(),
        _base64.b64decode(ch["nonce"]),
        str(user_id).lower().encode(),
        _hashlib.sha256(point).digest(),
        _hashlib.sha256(envelope.encode("utf-8")).digest(),
    ])).digest()
    mac = _base64.b64encode(_hmac.new(mac_key, transcript, _hashlib.sha256).digest()).decode()
    return {"challenge_id": ch["challenge_id"], "mac": mac}


def ensure_ecc_keypair(client) -> None:
    """Ensure the logged-in user has a registered ECC keypair (idempotent).

    Zero-knowledge vault creation now requires the owner to have one — the server
    wraps a fresh vault DEK to their public key at creation time. Registers a real
    P-384 public key with an OPAQUE encrypted-private-key blob (the server stores
    the blob but can't read it, so this doesn't weaken the zero-knowledge model),
    with a valid proof-of-possession (the server now requires one).

    The key is the account's DERIVED identity key (tests/zk_proof_harness.py), not a random one, so a
    later request that must prove the account holds its key can recompute it. An account that already
    has a key keeps it; the harness refuses to prove for one whose key it did not derive."""
    import json as _json
    if client.get("/ecc/keys/public").json().get("has_keypair"):
        return
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    username = client_username(client)
    priv = identity_private_key(username) if username else ec.generate_private_key(ec.SECP384R1())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    client.post("/ecc/keys/register", json={
        "public_key": pub_pem,
        "encrypted_private_key": _json.dumps(
            {"encrypted": "opaque", "salt": "opaque", "iterations": 600000}
        ),
        "pop": compute_registration_pop(client, priv, pub_pem),
    })


# Opaque stand-ins for a browser-wrapped DEK. The server stores these verbatim and
# cannot read them, so API tests (which never decrypt) can use fixed blobs; the real
# ECDH wrap/unwrap round-trip is covered by the Playwright E2E.
import base64 as _base64  # noqa: E402
ZK_WRAPPED_DEK_STUB = _base64.b64encode(b"wrapped-dek-stub" * 4).decode()
ZK_EPHEMERAL_STUB = _base64.b64encode(b"ephemeral-pubkey-stub" * 5).decode()
# A browser-sealed vault name is a zk2: blob the server stores verbatim and never decrypts. The
# server now REFUSES a ZK vault whose name is sent in the clear (a plaintext `name` with no
# enc_name), so a ZK create must carry a sealed name. API tests never decrypt the vault name, so a
# fixed well-formed zk2: stand-in suffices; the real seal/round-trip is covered by the Playwright E2E.
ZK_ENC_NAME_STUB = "zk2:" + _base64.urlsafe_b64encode(b"zk-vault-name-seal-stub" * 3).decode()


# ---------------------------------------------------------------------------
# Zero-knowledge name crypto — a faithful Python mirror of static/js/ecc_crypto.js
# (encryptName / decryptName / nameBlindIndex). Lets the HTTP suite encrypt a name the
# exact way the browser does, prove the server stores only opaque ciphertext + a blind
# index it can't reverse, and round-trip-decrypt it. Formats here MUST match ecc_crypto.js
# and security.ZK_NAME_PREFIX — if any of them drift, real browser names won't decrypt.
import hmac as _hmac  # noqa: E402
import hashlib as _hashlib  # noqa: E402

ZK_NAME_PREFIX = "zk1:"
ZK_NAME_PREFIX_V2 = "zk2:"


def _zk_name_aad(vault_id, field, epoch) -> bytes:
    return f"dv-zk-name-v1|{vault_id}|{field}|{epoch}".encode()


def _zk_name_aad_v2(vault_id, field, epoch, obj_id) -> bytes:
    return f"dv-zk-name-v2|{vault_id}|{field}|{epoch}|{obj_id}".encode()


def zk_encrypt_name(plaintext: str, dek: bytes, vault_id, field, epoch, obj_id=None) -> str:
    """AES-256-GCM(name) under the vault DEK. Mirrors ecc_crypto.js: v1 (zk1:, AAD vault|field|
    epoch) when obj_id is None (legacy/backward-compat); v2 (zk2:, AAD also binds obj_id) when an
    obj_id is given, so a v2 blob can't be transposed to a different object."""
    import os as _os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    iv = _os.urandom(12)
    if obj_id is None:
        aad, prefix = _zk_name_aad(vault_id, field, epoch), ZK_NAME_PREFIX
    else:
        aad, prefix = _zk_name_aad_v2(vault_id, field, epoch, obj_id), ZK_NAME_PREFIX_V2
    ct = AESGCM(dek).encrypt(iv, str(plaintext).encode(), aad)
    return prefix + _base64.b64encode(iv + ct).decode()


def zk_decrypt_name(token: str, dek: bytes, vault_id, field, epoch, obj_id=None) -> str:
    """Inverse of zk_encrypt_name; branches on the blob version (zk2: binds obj_id, zk1: does not).
    A v2 blob decrypted with the WRONG obj_id raises (GCM auth failure) — that IS the anti-
    transposition property."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if token.startswith(ZK_NAME_PREFIX_V2):
        b64, aad = token[len(ZK_NAME_PREFIX_V2):], _zk_name_aad_v2(vault_id, field, epoch, obj_id)
    else:
        b64 = token[len(ZK_NAME_PREFIX):] if token.startswith(ZK_NAME_PREFIX) else token
        aad = _zk_name_aad(vault_id, field, epoch)
    raw = _base64.b64decode(b64)
    return AESGCM(dek).decrypt(raw[:12], raw[12:], aad).decode()


def zk_name_blind_index(name: str, dek: bytes, vault_id, epoch) -> str:
    """Deterministic HMAC blind index, keyed by HKDF(DEK) per (vault, epoch) — the same
    digest the browser sends so the server can match same-name rows without the plaintext."""
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes as _h
    bi_key = HKDF(algorithm=_h.SHA256(), length=32, salt=b"dv-zk-name-bi-v1",
                  info=f"{vault_id}|{epoch}".encode()).derive(dek)
    return _hmac.new(bi_key, str(name).encode(), _hashlib.sha256).hexdigest()


#: A zero-knowledge upload declares an attempt token, and the server refuses such a session a FIRST
#: CHUNK shorter than this: the smallest real body is a 12-byte nonce plus a 16-byte tag, and a
#: shorter first chunk could carry a version-2 header past the token comparison in pieces.
ZK_MIN_FIRST_CHUNK = 28


def require_zk_first_chunk(first_chunk: bytes) -> None:
    """Fail at the CALL SITE when a test fabricates a zero-knowledge body below the server's bar.

    Without this the fabrication surfaces as a 409 on the first chunk, deep inside a test that is
    about something else -- and, since the suite stops at its first failure, it hides every other
    caller that has the same problem behind whichever one happens to sort first.
    """
    assert len(first_chunk) >= ZK_MIN_FIRST_CHUNK, (
        f"a zero-knowledge upload's first chunk must be at least {ZK_MIN_FIRST_CHUNK} bytes "
        f"(a 12-byte nonce + a 16-byte tag is the smallest real body; the server refuses a shorter "
        f"one for a session that declared an attempt token) -- this one is {len(first_chunk)}")


def zk_chunked_upload(client, vault_id, name, content, dek, epoch=1, mime="text/plain",
                      folder_id=None, chunk_size=None, file_id=None):
    """Upload a file to a ZERO-KNOWLEDGE vault the browser way: the name + MIME are encrypted
    client-side (never sent in the clear) and the content is sent as opaque bytes. Returns the
    completed file id. `dek` is the 32-byte vault DEK the caller uses for the name crypto.

    The name/MIME are sealed BOUND to the declared object id (v2), whether that id came from the
    caller or was minted here. The helper used to seal v1 -- binding nothing -- unless a caller
    passed `file_id`, which meant most of the suite exercised a form the server no longer accepts
    on write, and the anti-transposition property went untested on every call site that did not
    opt in."""
    chunk_size = chunk_size or max(1, len(content))
    require_zk_first_chunk(content[:chunk_size])
    total_chunks = max(1, (len(content) + chunk_size - 1) // chunk_size)
    declared_id = file_id or uuid.uuid4()
    init = client.post(f"/vaults/{vault_id}/uploads", json={
        "total_size": len(content), "total_chunks": total_chunks, "chunk_size": chunk_size,
        "zk_key_version": epoch, "folder_id": folder_id,
        "enc_name": zk_encrypt_name(name, dek, vault_id, "name", epoch, obj_id=declared_id),
        "enc_mime": zk_encrypt_name(mime, dek, vault_id, "mime", epoch, obj_id=declared_id) if mime else None,
        "name_bi": zk_name_blind_index(name, dek, vault_id, epoch),
        "file_id": str(declared_id),
        # A fresh token per call: two calls are two encryptions and must never share a session.
        "blob_id": uuid.uuid4().hex,
    })
    init.raise_for_status()
    sid = init.json()["session_id"]
    for i in range(total_chunks):
        part = content[i * chunk_size:(i + 1) * chunk_size]
        r = client.put(f"/vaults/{vault_id}/uploads/{sid}/chunks/{i}", data=part,
                       headers={"Content-Type": "application/octet-stream"})
        r.raise_for_status()
    done = client.post(f"/vaults/{vault_id}/uploads/{sid}/complete",
                       json={"file_id": str(declared_id)})
    done.raise_for_status()
    return done.json()["id"]


def create_zk_vault(client, name=None, wrapped_dek=None, ephemeral_public_key=None, seal_name=True):
    """Create a zero-knowledge vault the way the browser does — supplying a vault DEK
    that was generated and wrapped CLIENT-SIDE (the server never sees it). Ensures the
    creator has a keypair and returns the vault JSON. The caller must have enabled
    'zero_knowledge_enabled' (these helpers don't toggle deployment policy).

    seal_name=True (default) sends a sealed name (enc_name) at epoch 1 alongside a non-secret
    label, mirroring the browser. Pass seal_name=False for a NAMELESS vault (no label, no
    enc_name) when a test exercises DEK-epoch retirement in isolation: a sealed name pins its
    epoch (the name is a legitimate user of that DEK epoch), so a named vault's first epoch is
    not 'unused' after a rotation and cannot be retired."""
    ensure_ecc_keypair(client)
    body = {
        "type": "zero_knowledge",
        "wrapped_dek": wrapped_dek or ZK_WRAPPED_DEK_STUB,
        "ephemeral_public_key": ephemeral_public_key or ZK_EPHEMERAL_STUB,
    }
    if seal_name:
        # `name` is only the non-secret label the browser sends alongside the sealed name; the real
        # name rides sealed in enc_name (which the server now requires for a ZK vault).
        body["name"] = name or unique("zk")
        body["enc_name"] = ZK_ENC_NAME_STUB
        body["name_key_version"] = 1
    r = post_zk(client, "/vaults", json=body)
    r.raise_for_status()
    return r.json()


class ApiClient:
    """Thin requests.Session wrapper that knows the base URL and bearer token."""

    # Re-authenticate this many seconds before the token would expire. Comfortably longer than any
    # single request, short enough to cost one extra login per token lifetime.
    RENEW_MARGIN_SECONDS = 120
    # Floor between consecutive renewals; see _renew_if_stale.
    MIN_RENEW_INTERVAL_SECONDS = 30

    def __init__(self, base_url: str = BASE_URL, renew_before_expiry: bool = False):
        self.base_url = base_url
        self.session = requests.Session()
        # Each client uses a distinct source IP so the per-IP login rate limit
        # isn't shared across the whole suite.
        self.session.headers["X-Forwarded-For"] = _random_ip()
        self.token = None
        self.user = None
        # Opt-in; see _renew_if_stale for why it is off by default.
        self._renew_before_expiry = renew_before_expiry
        self._credentials = None
        self._last_renew_at = None

    # -- auth -------------------------------------------------------------
    def login(self, username: str, password: str):
        r = self.session.post(
            f"{self.base_url}/auth/login",
            json={"username": username, "password": password},
            timeout=15,
        )
        r.raise_for_status()
        data = r.json()
        self.token = data["access_token"]
        self.user = data.get("user")
        self._credentials = (username, password)
        self.session.headers.update({"Authorization": f"Bearer {self.token}"})
        return data

    def _token_claims(self) -> dict:
        """This token's claims, or {} if they cannot be read.

        No signature check: the client is reading its own token to decide when to renew, which is
        not a trust decision.
        """
        if not self.token:
            return {}
        try:
            payload = self.token.split(".")[1]
            payload += "=" * (-len(payload) % 4)
            return json.loads(base64.urlsafe_b64decode(payload))
        except Exception:  # noqa: BLE001 — an unreadable token simply never triggers renewal
            return {}

    def _token_expires_at(self):
        return self._token_claims().get("exp")

    def _renew_if_stale(self):
        """Re-login when the access token is close to expiring.

        The token defaults to a 30-minute life while the session-scoped `admin` client logs in once
        and lives for the whole run, so any run longer than that failed every remaining admin call
        with 401 — and the `finally` blocks that clean up failed too, leaking fixtures into whatever
        ran next and producing a second, unrelated-looking set of failures.

        Deliberately PROACTIVE, and deliberately not a retry on 401. Several tests assert that a
        client which HAS logged in then gets 401 — once its session is denylisted, durably revoked,
        logged out, or its account locked. Re-authenticating in response to a 401 would turn those
        into 200s and silently mask the security regressions they exist to catch. Renewing on age
        never changes what a 401 means.

        Off by default for the same reason: only a client that outlives a token needs it, and every
        other client here is function-scoped.
        """
        if not (self._renew_before_expiry and self._credentials):
            return
        exp = self._token_expires_at()
        if exp is None or exp - time.time() > self.RENEW_MARGIN_SECONDS:
            return
        # Never renew more often than this. A token whose whole life is shorter than the margin is
        # "about to expire" the moment it is minted, so without a floor every single request would
        # log in again until the shared per-username login budget was exhausted — and deployments
        # really do run short tokens (a suite elsewhere sets the session timeout to one minute).
        # Rate-limiting the renewal handles that without assuming anything about the lifetime.
        now = time.time()
        if self._last_renew_at is not None and now - self._last_renew_at < self.MIN_RENEW_INTERVAL_SECONDS:
            return
        self._last_renew_at = now
        try:
            self.login(*self._credentials)
        except Exception:  # noqa: BLE001
            # Never raise out of a verb. login() raises for status, and a re-login can legitimately
            # fail — a 429 from the shared per-username login budget, say. Raising here would
            # replace a caller's expected response with an exception from deep inside the client,
            # and worse, would abort a `finally:` cleanup mid-teardown and leak fixtures into the
            # next test. That is the failure this renewal exists to prevent, so it must not become
            # a new way to cause it. Keeping the stale token is no worse than not renewing at all:
            # the caller sees the 401 it would have seen anyway.
            pass

    def clone_anonymous(self) -> "ApiClient":
        return ApiClient(self.base_url)

    # -- verb helpers (paths are relative to base_url) --------------------
    def _url(self, path: str) -> str:
        return path if path.startswith("http") else f"{self.base_url}{path}"

    def get(self, path, **kw):
        self._renew_if_stale()
        return self.session.get(self._url(path), timeout=30, **kw)

    def post(self, path, **kw):
        self._renew_if_stale()
        return self._answered("post", path, 60, kw)

    def put(self, path, **kw):
        self._renew_if_stale()
        return self._answered("put", path, 30, kw)

    def patch(self, path, **kw):
        self._renew_if_stale()
        return self._answered("patch", path, 30, kw)

    def delete(self, path, **kw):
        self._renew_if_stale()
        return self._answered("delete", path, 30, kw)

    # -- the mail server settings' step-up ---------------------------------
    # Changing or testing the mail server settings asks for the administrator's password every time (the
    # fixed step-up admin.mail_relay.write), and many tests point the vault at a test mail server. A client
    # signed in with a password answers that step-up as a person answers the page's prompt: it confirms with
    # its password and sends the same request once more with the receipt. A test send is confirmed before it is
    # sent instead: each test-send route counts the sends that reach its own limit before it asks for the
    # step-up, and a send made twice would be counted twice. Only that refusal is answered; every other answer,
    # a 401 or another step-up included, reaches the test as it came, and a request that carries its own receipt
    # is left alone. A test that wants to see the refusal sets ``answers_mail_relay_step_up`` to False.
    answers_mail_relay_step_up = True

    def _answered(self, verb, path, timeout, kw):
        answering = bool(self.answers_mail_relay_step_up and self._credentials
                         and "X-Second-Factor" not in (kw.get("headers") or {}))
        if answering and verb == "post" and path in MAIL_RELAY_TEST_SENDS:
            confirmed = self._with_the_mail_relay_receipt(verb, path, timeout, kw)
            if confirmed is not None:
                return confirmed
            answering = False       # the password was refused: the request goes as it is, and its answer stands
        r = getattr(self.session, verb)(self._url(path), timeout=timeout, **kw)
        if answering and asks_for_the_mail_relay_step_up(r):
            return self._with_the_mail_relay_receipt(verb, path, timeout, kw) or r
        return r

    def _with_the_mail_relay_receipt(self, verb, path, timeout, kw):
        """The request sent with a receipt this client earned with its password, or None when the password is
        refused. A step-up is limited to ten an account in five minutes: when that limit answers, the request
        is made by a short-lived second administrator confirming with its own password, as
        _sf_helpers.put_settings_with_password does for a longer sign-in."""
        step = self.session.post(self._url("/auth/second-factor/step-up"), timeout=30, json={
            "action": MAIL_RELAY_STEP_UP, "method": "password", "code": self._credentials[1]})
        if step.status_code == 429:
            return self._as_a_second_administrator(verb, path, kw)
        if step.status_code != 200:
            return None
        headers = {**(kw.get("headers") or {}), "X-Second-Factor": step.json()["receipt"]}
        return getattr(self.session, verb)(self._url(path), timeout=timeout, **{**kw, "headers": headers})

    def _as_a_second_administrator(self, verb, path, kw):
        other = self.create_user(role="admin")
        done = False
        try:
            second = self.clone_anonymous()
            second.login(other["_username"], other["_password"])
            answer = getattr(second, verb)(path, **kw)
            done = True
            return answer
        finally:
            gone = self.delete_user(other["id"])
            # Checked only when nothing else went wrong, so the first failure is the one reported.
            if done:
                assert gone.status_code in (200, 204), f"the second administrator was not removed: {gone.text}"

    # -- high-level helpers used by fixtures/tests -----------------------
    def create_vault(self, name=None, password=None, description="created by tests",
                     expire_files_after_days=None):
        body = {"name": name or unique("vault"), "description": description}
        if password is not None:
            body["password"] = password
        if expire_files_after_days is not None:
            body["expire_files_after_days"] = expire_files_after_days
        r = self.post("/vaults", json=body)
        r.raise_for_status()
        return r.json()

    def delete_vault(self, vault_id, vault_password=None):
        params = {"vault_password": vault_password} if vault_password else None
        return self.post(f"/vaults/{vault_id}/delete", params=params)

    def create_user(self, username=None, email=GENERATE_EMAIL, password=None, role="user"):
        """Create a user. `email` has three meanings, and the distinction matters.

        * omitted (the default) -> a unique address is generated, as it always was;
        * ``None``              -> the field is left OUT of the request entirely, creating an
                                   account with NO email;
        * a string              -> sent verbatim, so a test can supply a deliberately odd address
                                   (different case, surrounding whitespace, malformed).

        The default is a sentinel rather than ``None`` on purpose. This used to read
        ``email or f"{username}@example.com"``, so a test asking for an email-less account by
        passing ``email=None`` silently got a generated address instead -- and would have passed
        just as happily with optional-email support removed entirely.
        """
        username = username or unique("user")
        body = {
            "username": username,
            "password": password or "TestPassw0rd!123",
            "role": role,
        }
        if email is GENERATE_EMAIL:
            # NB: .test / .local TLDs are rejected by the email validator as
            # reserved/special-use, so use a normal domain.
            body["email"] = f"{username}@example.com"
        elif email is not None:
            body["email"] = email
        r = self.post("/users", json=body)
        r.raise_for_status()
        out = r.json()
        out["_password"] = body["password"]  # remember for login tests
        out["_username"] = body["username"]
        return out

    def delete_user(self, user_id):
        return self.post(f"/users/{user_id}/delete")


# ---------------------------------------------------------------------------
# A deployment whose web address serves people alone.
# ---------------------------------------------------------------------------
# On a deployment run with DEPLOYMENT_PROFILE=personal and ADMIN_SURFACE=on_demand, the web address (BASE_URL)
# serves the user surface: no route of the administration answers there, and an administrator who signs in there
# acts as a person. The administration answers only at an address of its own while the server's operator runs it
# (VAULT_ADMIN_SURFACE_URL), and people arrive by an invitation made on the host, never by POST /users.
#
# The suite's fixtures follow the stack they are given. Its kind is read from the stack, never from a flag a
# default run could set by mistake: the web address says ``surface: user`` at GET /info AND the run was given the
# administration's address. Either alone is a default deployment, and the fixtures work as they always did. On such
# a deployment:
#
# - the ``admin`` client sends each request to a route of the administration (app/core/surfaces.py) to
#   VAULT_ADMIN_SURFACE_URL, signed in there with the administrator's own credentials; every other request goes to
#   the web address, where the administrator acts as a person;
# - ``admin.create_user`` invites the person from the host (python -m app.core.host_operator invite, in the
#   container VAULT_API_CONTAINER), accepts the invitation at the web address, and gives a role other than ``user``
#   at the administration; ``admin.delete_user`` deletes the person with the host command (delete-person).
PERSONAL = "personal"
DEFAULT = "default"
ADMIN_SURFACE_URL = (os.environ.get("VAULT_ADMIN_SURFACE_URL") or "").strip().rstrip("/")
API_CONTAINER = os.environ.get("VAULT_API_CONTAINER", "vault-api")
HOST_INVITE_HOURS = "24"


def read_deployment_kind(base_url, admin_url, get=requests.get) -> str:
    """PERSONAL when the web address at ``base_url`` serves the user surface (GET /info says ``surface: user``) and
    ``admin_url`` names the administration's address; DEFAULT otherwise. Without ``admin_url`` nothing is asked: a
    default run sends no request it did not send before. A web address that does not answer /info is DEFAULT, and
    the live tests then skip or fail as they did before."""
    if not admin_url:
        return DEFAULT
    try:
        info = get(f"{base_url}/info", timeout=10).json()
    except Exception:  # noqa: BLE001 -- no answer: nothing to follow
        return DEFAULT
    return PERSONAL if isinstance(info, dict) and info.get("surface") == "user" else DEFAULT


_DEPLOYMENT_KIND = {}


def deployment_kind() -> str:
    """The kind of the stack under test (read_deployment_kind), read once a run."""
    if "kind" not in _DEPLOYMENT_KIND:
        _DEPLOYMENT_KIND["kind"] = read_deployment_kind(BASE_URL, ADMIN_SURFACE_URL)
    return _DEPLOYMENT_KIND["kind"]


_ROUTE_PATTERNS = []


def route_is_administration(method: str, path: str) -> bool:
    """Whether ``method`` ``path`` (a path as sent, or a full address) is a route of the administration
    (app/core/surfaces.py), judged as the web app's own split judges it: the declared route the path meets, the one
    with the fewest named parts where several do (as /users/me before /users/{user_id})."""
    import re
    from urllib.parse import urlsplit
    from app.core import surfaces
    if not _ROUTE_PATTERNS:
        for key, surface in surfaces.ROUTES.items():
            verb, declared = key.split(" ", 1)
            pattern = "".join("[^/]+" if part.startswith("{") else re.escape(part)
                              for part in re.split(r"(\{[^}]+\})", declared))
            _ROUTE_PATTERNS.append((verb, re.compile(pattern), declared.count("{"), surface))
    bare = urlsplit(path).path
    met = sorted((named, surface) for verb, pattern, named, surface in _ROUTE_PATTERNS
                 if verb == method.upper() and pattern.fullmatch(bare))
    return bool(met) and met[0][1] == surfaces.ADMIN


def host_command(*args):
    """Run the host command (python -m app.core.host_operator) in the web container: (its exit status, the JSON
    line it answered, or {} when it answered none)."""
    done = subprocess.run(["docker", "exec", "-i", API_CONTAINER, "python", "-m", "app.core.host_operator", *args],
                          capture_output=True, text=True, timeout=180)
    lines = (done.stdout or "").strip().splitlines()
    try:
        answer = json.loads(lines[-1]) if lines else {}
    except ValueError:
        answer = {}
    if not answer:
        answer = {"ok": False, "error": (done.stderr or done.stdout or "")[-800:]}
    return done.returncode, answer


def _host_answer(code, answer) -> requests.Response:
    """The host command's answer as a response: 200 with its JSON when it did the work, 409 with its refusal as
    the detail otherwise. A test that checks a deletion's status reads it as it reads the app's."""
    r = requests.Response()
    done = code == 0 and answer.get("ok") is not False
    r.status_code = 200 if done else 409
    r._content = json.dumps(answer if done else {"detail": answer.get("error"), **answer}).encode()
    r.headers["Content-Type"] = "application/json"
    return r


class _AdministrationClient(ApiClient):
    """The administrator at the administration's own address. Sends no X-Forwarded-For: where the administration
    may be reached from is judged on the address a request comes from, and a made-up one is not the test host's.
    A person it needs (a second administrator to answer a step-up) is made by the client it belongs to."""

    def __init__(self, owner, renew_before_expiry=False):
        super().__init__(owner.admin_url, renew_before_expiry=renew_before_expiry)
        self.session.headers.pop("X-Forwarded-For", None)
        self.owner = owner

    def clone_anonymous(self) -> "ApiClient":
        other = ApiClient(self.base_url)
        other.session.headers.pop("X-Forwarded-For", None)
        return other

    def create_user(self, *args, **kwargs):
        return self.owner.create_user(*args, **kwargs)

    def delete_user(self, user_id):
        return self.owner.delete_user(user_id)


class PersonalAdminClient(ApiClient):
    """The ``admin`` client on a deployment whose web address serves people alone (see above)."""

    def __init__(self, base_url: str = BASE_URL, admin_url: str = ADMIN_SURFACE_URL,
                 renew_before_expiry: bool = False):
        super().__init__(base_url, renew_before_expiry=renew_before_expiry)
        self.admin_url = admin_url
        self._administration = None
        self._invited = {}          # the id of each person this client invited -> their username

    def administration(self) -> ApiClient:
        """The administrator signed in at the administration's address, on the first request that needs it."""
        if self._administration is None:
            side = _AdministrationClient(self, renew_before_expiry=self._renew_before_expiry)
            side.login(*self._credentials)
            self._administration = side
        return self._administration

    def clone_anonymous(self) -> "ApiClient":
        return PersonalAdminClient(self.base_url, self.admin_url)

    def _routed(self, verb, path, kw):
        if not path.startswith("http") and route_is_administration(verb, path):
            return getattr(self.administration(), verb)(path, **kw)
        return getattr(super(), verb)(path, **kw)

    def get(self, path, **kw):
        return self._routed("get", path, kw)

    def post(self, path, **kw):
        return self._routed("post", path, kw)

    def put(self, path, **kw):
        return self._routed("put", path, kw)

    def patch(self, path, **kw):
        return self._routed("patch", path, kw)

    def delete(self, path, **kw):
        return self._routed("delete", path, kw)

    def create_user(self, username=None, email=GENERATE_EMAIL, password=None, role="user"):
        """A person invited from the host who accepted at the web address, as ApiClient.create_user answers: the
        account as GET /users/me shows it, with ``_username`` and ``_password``."""
        username = username or unique("user")
        if email is None:
            pytest.skip("DEPLOYMENT_PROFILE=personal: people arrive by a host invitation, which always gives an "
                        "email, so an account with none cannot be made")
        address = f"{username}@example.com" if email is GENERATE_EMAIL else email
        password = password or "TestPassw0rd!123"
        code, invitation = host_command("invite", "--username", username, "--email", address,
                                        "--ttl-hours", HOST_INVITE_HOURS)
        assert code == 0 and invitation.get("token"), f"the host did not invite {username}: {invitation}"
        person = ApiClient(self.base_url)
        accepted = person.session.post(f"{self.base_url}/invites/{invitation['token']}/accept",
                                       json={"password": password}, timeout=30)
        assert accepted.status_code in (200, 201), f"{username} could not accept: {accepted.text[:300]}"
        person.login(username, password)
        out = person.get("/users/me")
        out.raise_for_status()
        out = out.json()
        self._invited[str(out["id"])] = username
        if role != "user":
            given = self.administration().patch(f"/users/{out['id']}", json={"role": role})
            assert given.status_code == 200, f"the administration did not make {username} {role}: {given.text[:300]}"
            out["role"] = role
        out["_password"] = password
        out["_username"] = username
        return out

    def delete_user(self, user_id):
        """The person deleted with their data by the host command. An account this client did not invite is looked
        up at the administration first, and that answer is returned when it finds none."""
        username = self._invited.get(str(user_id))
        if username is None:
            found = self.administration().get(f"/users/{user_id}")
            if found.status_code != 200:
                return found
            username = found.json()["username"]
        answer = _host_answer(*host_command("delete-person", "--username", username,
                                            "--confirm-username", username, "--with-data"))
        if answer.status_code == 200:
            self._invited.pop(str(user_id), None)
        return answer


# ---------------------------------------------------------------------------
# Live-deployment guard. Unit tests bypass this; every other test is
# classified as integration during collection and must see a healthy stack.
# ---------------------------------------------------------------------------
def _stack_health():
    """What the stack under test says of itself at its health address. Raises when it does not answer
    within five seconds, or answers with an error."""
    r = requests.get(f"{BASE_URL}/health", timeout=5)
    r.raise_for_status()
    return r.json()


@pytest.fixture(scope="session")
def _live_container_health():
    try:
        health = _stack_health()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(
            f"Vault container not reachable at {BASE_URL} ({exc}). "
            f"Bring it up with 'docker compose up -d' first.",
            allow_module_level=True,
        )
    if health.get("database") != "connected":
        pytest.skip(f"Vault DB not connected: {health}", allow_module_level=True)
    return health


@pytest.fixture(scope="session")
def _sftp_service_health():
    host = os.environ.get("VAULT_SFTP_HOST", "127.0.0.1")
    port = int(os.environ.get("VAULT_SFTP_PORT", "2322"))
    try:
        with socket.create_connection((host, port), timeout=5):
            return {"host": host, "port": port}
    except OSError as exc:
        pytest.skip(
            f"SFTP server not reachable at {host}:{port} ({exc})",
            allow_module_level=True,
        )


# Whether a live test of this run has been given a healthy stack (see "A run against a stack ends when
# the stack is gone" below). Set where the health is handed to a test, so that a module that answers
# for the stack with a health fixture of its own counts too.
_stack_was_healthy = False


def _uses_the_stack_under_test(item) -> bool:
    """Whether ``item`` is a test of the stack under test (BASE_URL): a live test that neither makes a stack or
    containers of its own (docker) nor restarts or reconfigures the stack (disruptive). Only such a test says
    anything of that stack by failing, so only such a test has the stack asked for its health after a failure."""
    return all(item.get_closest_marker(name) is None for name in ("unit", "docker", "disruptive"))


@pytest.fixture(autouse=True)
def _require_running_container(request):
    global _stack_was_healthy
    if request.node.get_closest_marker("unit") is not None:
        return None
    health = request.getfixturevalue("_live_container_health")
    if _uses_the_stack_under_test(request.node):
        _stack_was_healthy = True
    if request.node.get_closest_marker("sftp") is not None:
        request.getfixturevalue("_sftp_service_health")
    return health


# ---------------------------------------------------------------------------
# A run against a stack ends when the stack is gone.
# ---------------------------------------------------------------------------
# A run may go on past a failed test, so that one run shows every independent failure (--maxfail above
# 1). When the stack itself has stopped, every test left fails for that one reason, each after its own
# timeouts, and the run tells nothing more. So after a test that needs the stack has failed, and its
# fixtures are torn down, the stack is asked for its health once, the way the run asked before its
# first live test. A stack that gives no usable answer, or answers that its database is not connected,
# ends the run there, with the address in the message and STACK_GONE_EXIT_STATUS as pytest's exit
# status.
#
# Asked only where a stack was there to lose: never after a unit test, never in a run that selected
# only unit tests, and never when no stack answered at the start (the live tests skip then, as before).
# Asked only after a test of the stack under test (_uses_the_stack_under_test), at that stack's address
# (BASE_URL, from VAULT_BASE_URL): a drill that boots a stack of its own, or one that restarts the stack,
# fails for its own reasons, and the address of the stack under test says nothing of the stack it used.
STACK_GONE_EXIT_STATUS = 2      # pytest's own status for a run that was cut short

_a_phase_failed = pytest.StashKey[bool]()


def _why_the_stack_is_gone():
    """Why the stack under test can no longer be tested, or None while it can."""
    try:
        health = _stack_health()
    except Exception as exc:  # noqa: BLE001 — refused, timed out, an error status: nothing to test against
        return f"gave no usable answer ({type(exc).__name__}: {str(exc)[:200]})"
    if health.get("database") != "connected":
        return f"answers that its database is not connected ({health})"
    return None


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    if report.failed:
        item.stash[_a_phase_failed] = True
    return report


@pytest.hookimpl(wrapper=True)
def pytest_runtest_protocol(item, nextitem):
    result = yield
    if (_stack_was_healthy and item.stash.get(_a_phase_failed, False)
            and _uses_the_stack_under_test(item)):
        gone = _why_the_stack_is_gone()
        if gone is not None:
            pytest.exit(
                f"The stack under test is gone: {BASE_URL}/health {gone}, asked after {item.nodeid} "
                f"failed. The run ends here: the tests left would fail for the same reason.",
                returncode=STACK_GONE_EXIT_STATUS,
            )
    return result


@pytest.fixture(autouse=True)
def _recording_levels_start_afresh():
    """An offline test that builds audit rows in this process holds the recording levels' process state
    (app/core/audit_privacy.py: the policy it holds, whether it must read one, the alerts it queued). Each
    test starts without any, whatever an earlier one did. Nothing is imported here: a test that never
    loaded the module has none to clear."""
    yield
    import sys
    module = sys.modules.get("app.core.audit_privacy")
    if module is not None:
        module._reset_for_tests()


@pytest.fixture(autouse=True)
def _no_surface_declared():
    """The surface a process declared (app/core/surfaces.py, serve_as) is process state: the host command declares
    the admin surface when a test runs it in this process. Each test starts with none declared, so a test that sets
    ADMIN_SURFACE=on_demand gets the user surface whatever ran before it."""
    yield
    import sys
    module = sys.modules.get("app.core.surfaces")
    if module is not None:
        module._declared = None


# ---------------------------------------------------------------------------
# Every test starts from the application settings the run started with.
# ---------------------------------------------------------------------------
# The application keeps one settings object for the whole process (app.core.config.settings). The
# runtime's start fills it, once, from the environment and, on a host, from the .env in the working
# directory; importing the server module starts the runtime, and so does the first use of a key or of
# a database session. Many unit test modules import the server module, so in a full run the start
# happened while the tests were being collected, with whatever .env was in the working directory.
# Beside a running stack that is the stack's .env: every unit test of the run then worked under that
# deployment's limits, and a test that passes at the defaults failed there and nowhere else. A test
# that started the runtime again from an environment of its own left its values to every test after
# it in the same way.
#
# Three things keep the tests apart from a deployment, and from each other:
#
# - A start in the test process reads the process environment alone. The .env in the working directory
#   configures the stack under test, never the test process. A start that is given a file by name still
#   reads that file.
# - The run starts the runtime itself, below, before any test module is imported, from the minimal
#   environment the unit modules set (tests/_bare_api_env.py). The settings a test finds are then the
#   same whether its module runs alone, in the offline lane, or in the whole suite beside a stack.
# - Every test starts from the settings as that start left them, and they are put back when the test
#   ends (_settings_as_the_run_started), whatever the test or the code it ran did: a value changed,
#   an attribute added or removed, the object replaced by another, the runtime started again. The
#   credentials the start read from the environment are kept the same way: the settings take the
#   secrets the environment does not name from them.
#
# A test that needs another value sets it for itself, with monkeypatch or a fixture of its own, and the
# value holds while the test runs. A value set by a module- or session-scoped fixture does not reach
# the fixture's tests: each of them starts from the run's settings.
class _SettingsAtStart:
    """What the application's process-wide settings held when the run started, and how to put it back."""

    def __init__(self, config, credentials):
        self.config = config
        self.settings = config.settings
        self.values = dict(vars(config.settings))
        self.fields_set = frozenset(config.settings.__pydantic_fields_set__)
        self.initialized = config._runtime_initialized
        self.credentials = credentials
        self.unlocked = credentials.is_unlocked
        self.held = dict(credentials.credentials)
        self.cipher = credentials._fernet_cipher

    def put_back(self):
        config, settings, credentials = self.config, self.settings, self.credentials
        if config.settings is not settings:
            config.settings = settings
        # In place and without emptying it first: a thread the application started may be reading.
        live = vars(settings)
        live.update(self.values)
        if len(live) != len(self.values):
            for name in [name for name in live if name not in self.values]:
                del live[name]
        if settings.__pydantic_fields_set__ != self.fields_set:
            object.__setattr__(settings, "__pydantic_fields_set__", set(self.fields_set))
        config._runtime_initialized = self.initialized
        credentials.is_unlocked = self.unlocked
        if credentials.credentials != self.held:
            credentials.credentials = dict(self.held)
        credentials._fernet_cipher = self.cipher


def _start_the_run_with_its_own_settings():
    try:
        from app.core import config
        from app.core.startup_security import credential_manager
    except Exception:  # noqa: BLE001 — the application cannot be imported here: there are no settings to keep
        return None
    from _bare_api_env import set_bare_api_env

    read_dotenv = config.load_runtime_environment

    def read_only_a_named_dotenv(dotenv_path=None):
        return None if dotenv_path is None else read_dotenv(dotenv_path)

    config.load_runtime_environment = read_only_a_named_dotenv
    set_bare_api_env()
    try:
        config.initialize_runtime(interactive=False)
    except Exception:  # noqa: BLE001
        # The environment the run was given cannot start the runtime (a value the settings refuse, say).
        # The tests then start from the settings as they are, not started, and a module that imports the
        # server reports the refusal itself, as it did before.
        pass
    return _SettingsAtStart(config, credential_manager)


_SETTINGS_AT_START = _start_the_run_with_its_own_settings()


@pytest.fixture(autouse=True)
def _settings_as_the_run_started():
    """Each test starts from the application settings the run started with, and they are put back when
    it ends (see above). The fixture that gives a test `monkeypatch` asks for this one first, so that
    what a test patched is undone before the settings are put back, not after."""
    if _SETTINGS_AT_START is not None:
        _SETTINGS_AT_START.put_back()
    yield
    if _SETTINGS_AT_START is not None:
        _SETTINGS_AT_START.put_back()


# ---------------------------------------------------------------------------
# The host tool's unit tests see no running deployment.
# ---------------------------------------------------------------------------
# dockvault.py asks Docker about the deployment's containers by their fixed names (vault, vault-api,
# vault-sftp, vault-db): whether they run, whether they are paused, whether they exist, and what their
# database holds. A unit test that does not answer those itself would get the answers of the host it
# runs on, and the full suite runs on a host where a deployment is up: a unit backup there finds it
# running and pauses it. So each unit test (not one marked docker) gets "nothing runs" from them: the
# answer of a host where no such container is. A test that passes its own `run=` (its own Docker) is
# answered by it, and one that sets its own stand-in replaces this one.
_NOTHING_RUNS = {
    "container_running": False,
    "container_paused": None,
    "container_exists": False,
    "admin_bootstrap_done": None,
    "read_key_canary": None,
}


def _nothing_runs(real, answer):
    def stand_in(*args, **kwargs):
        return real(*args, **kwargs) if "run" in kwargs else answer
    return stand_in


@pytest.fixture(autouse=True)
def _host_tool_unit_tests_see_no_running_deployment(_settings_as_the_run_started, request, monkeypatch):
    # _settings_as_the_run_started is asked for first, and only for the order: this fixture is the one
    # that brings `monkeypatch` into every test, and a fixture set up later is undone earlier.
    if request.node.get_closest_marker("unit") is None or request.node.get_closest_marker("docker") is not None:
        return
    import types
    for module in vars(request.module).values():     # `import dockvault as dv`, or a copy loaded from its file
        if not isinstance(module, types.ModuleType):
            continue
        if os.path.basename(getattr(module, "__file__", None) or "") != "dockvault.py":
            continue
        for name, answer in _NOTHING_RUNS.items():
            monkeypatch.setattr(module, name, _nothing_runs(getattr(module, name), answer))


# ---------------------------------------------------------------------------
# A test's SQLite database is not forced to the disk at each commit.
# ---------------------------------------------------------------------------
# Many unit tests run the app's code on a throwaway SQLite file, and some commit hundreds of times. By
# default SQLite forces every commit to the disk (synchronous=FULL), with a journal file beside the
# database that it creates, syncs and deletes for each one. A forced write takes milliseconds on a CI
# runner's disk, and tens of them on a busy one: a commit took 40 ms where it takes 0.06 ms without the
# syncs, and the syncs took a large part of the offline lane's time. On Windows, creating and removing the
# journal file took five times as long as the commit without it. What the syncs protect is a database a
# power cut interrupted, and a test's database is deleted when the test ends: no test can see them. So
# each SQLite connection a test opens through SQLAlchemy commits without forcing the disk and keeps its
# rollback journal in memory. Nothing else changes: a transaction still rolls back, a second connection
# still waits for the lock, and a database a test put in WAL mode stays in it. The app's code is untouched
# (the vault runs on Postgres), and a process a test starts (python -c ...) opens its database with
# SQLite's defaults.
def _sqlite_commits_without_syncing(dbapi_connection, _connection_record):
    if type(dbapi_connection).__module__ != "sqlite3":      # Postgres in the live suite: nothing to do
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA synchronous=OFF")
        (mode,) = cursor.execute("PRAGMA journal_mode").fetchone()
        if mode.lower() == "delete":                        # SQLite's default for a file; WAL stays WAL
            cursor.execute("PRAGMA journal_mode=MEMORY")
    finally:
        cursor.close()


def _install_sqlite_hook():
    from sqlalchemy import event
    from sqlalchemy.engine import Engine
    event.listen(Engine, "connect", _sqlite_commits_without_syncing)


_install_sqlite_hook()


def pytest_collection_modifyitems(items):
    """Give every test exactly one execution-environment classification."""
    for item in items:
        unit = item.get_closest_marker("unit")
        integration = item.get_closest_marker("integration")
        if unit is not None and integration is not None:
            raise pytest.UsageError(
                f"{item.nodeid} is marked both unit and integration"
            )
        if unit is None and integration is None:
            item.add_marker(pytest.mark.integration)


@pytest.fixture(scope="session")
def base_url():
    return BASE_URL


@pytest.fixture(scope="session")
def admin_creds():
    if not ADMIN_PASS:
        pytest.skip(
            "No admin password available. Set VAULT_ADMIN_PASS or ensure "
            f"{ENV_FILE} has ADMIN_PASSWORD."
        )
    return {"username": ADMIN_USER, "password": ADMIN_PASS}


@pytest.fixture(scope="session")
def admin(admin_creds):
    """A session-scoped ApiClient logged in as the admin user (a PersonalAdminClient on a deployment whose web
    address serves people alone: see "A deployment whose web address serves people alone").

    This is the one client that outlives an access token, so it is the one that renews before
    expiry. Without that, any run longer than the token's 30-minute life failed every remaining
    admin call — including the cleanup in `finally` blocks, which then leaked fixtures into the
    next run. See ApiClient._renew_if_stale for why this renews on age rather than on a 401.

    A renewal mints a NEW session for this account and leaves the existing ones alone. Regular
    sessions coexist: `login` never revokes siblings, only logout, locking, deactivation and
    temp-credential revocation call `_revoke_sessions`, and there is no concurrent-session cap.
    This is not a claim to take on trust from a comment — it is pinned by
    `test_api_session_revocation.py::test_logout_revokes_only_that_token_and_concurrent_sessions_coexist`,
    whose module docstring says the same thing.

    This paragraph used to say the opposite: that logging in terminates the account's other
    non-temp sessions. It does not, and the inversion is worth naming because that sentence became
    the leading theory for a run of intermittent browser failures — browser tests authenticate as
    this same admin account, so an eviction on renewal would have explained a page that was
    suddenly logged out. It would have been a day spent giving browser tests their own accounts to
    fix a mechanism that does not exist. The eviction behaviour is real for TEMPORARY credentials
    (`auth_service.py` reuses an existing active session for one), which is the likely origin of
    the confusion.
    """
    client = admin_client()
    client.login(admin_creds["username"], admin_creds["password"])
    return client


def admin_client():
    """The client the ``admin`` fixture signs in: the kind the stack under test calls for (deployment_kind)."""
    if deployment_kind() == PERSONAL:
        return PersonalAdminClient(renew_before_expiry=True)
    return ApiClient(renew_before_expiry=True)


# NOTE: an autouse fixture used to reset max_login_attempts / lockout_duration / session_timeout to
# 0 after every browser test, because the Settings page rendered the shipped default for a stored 0
# and "Save All Changes" then PERSISTED it — one incidental save throttled the rest of the run to 5
# logins per user, and everything after it died on 429. That was a product defect, not a test
# problem: the page now renders those fields blank and saves 0, so nothing needs undoing.
# test_ui_settings_auth_limits.py holds the line. Do not reintroduce the cleanup — it would hide a
# regression of the same bug from every file except that one.


@pytest.fixture
def anon():
    """An unauthenticated ApiClient."""
    return ApiClient()


@pytest.fixture
def temp_vault(admin):
    """A password-less vault owned by admin, deleted on teardown."""
    vault = admin.create_vault()
    yield vault
    admin.delete_vault(vault["id"])


@pytest.fixture
def temp_vault_pw(admin):
    """A password-protected vault owned by admin, deleted on teardown."""
    pw = "Vault-Secret-123"
    vault = admin.create_vault(password=pw)
    vault["_password"] = pw
    yield vault
    admin.delete_vault(vault["id"], vault_password=pw)


@pytest.fixture
def temp_user(admin):
    """A fresh non-admin user, deleted on teardown."""
    user = admin.create_user(role="user")
    yield user
    admin.delete_user(user["id"])


@pytest.fixture
def temp_user_client(admin, temp_user):
    """An ApiClient logged in as a fresh non-admin user."""
    client = ApiClient()
    client.login(temp_user["_username"], temp_user["_password"])
    return client


# Things that mean this machine cannot take another stack right now, as opposed to the stack
# being broken. Matched against `docker compose up` stderr, lowercased.
HOST_CANNOT_TAKE_A_STACK = (
    "port is already allocated",
    "address already in use",
    "no space left on device",
)


def host_cannot_take_a_stack(completed):
    """Whether a failed `docker compose up` failed for a reason about the host, not the images.

    Kept deliberately narrow. Everything outside this list -- an image that will not start, a
    container that comes up and reports itself unhealthy, a compose file the daemon rejects -- is
    a result, and a drill that stands down on those proves nothing while staying green.
    """
    if completed is None:
        return True
    haystack = ((completed.stderr or "") + (completed.stdout or "")).lower()
    return any(marker in haystack for marker in HOST_CANNOT_TAKE_A_STACK)


def _docker_output(argv, timeout):
    """Run a docker command and return (its exit status, what it printed), or raise
    subprocess.TimeoutExpired once it is killed.

    What it prints goes to a file, never a pipe. subprocess.run reads its pipes again after it
    kills a command that took too long, and on Windows a process the docker command started can
    still hold them: that read then waits for it, and the timeout does not end the wait."""
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(argv, stdout=out, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        out.seek(0)
        return code, out.read().decode("utf-8", "replace")


# Whether this machine's Docker engine answers, asked once a run (see _docker_engine_answers).
_DOCKER_ENGINE = {}


def _docker_engine_answers(timeout=5):
    """None when this machine has no docker command; otherwise whether its engine answered
    `docker version` within `timeout` seconds. Asked once a run: an engine that is down is down
    for every module that asks."""
    if "answers" not in _DOCKER_ENGINE:
        if shutil.which("docker") is None:
            answers = None
        else:
            try:
                answers = _docker_output(["docker", "version", "--format", "{{.Server.Version}}"],
                                         timeout)[0] == 0
            except FileNotFoundError:
                answers = None
            except subprocess.TimeoutExpired:
                answers = False
        _DOCKER_ENGINE["answers"] = answers
    return _DOCKER_ENGINE["answers"]


def configured_int_setting(name, container=None):
    """The integer the RUNNING deployment has configured for `name`, or None if unreadable.

    Asked of the container, not of the environment the tests run in. A test that floods a
    surface until a limit trips needs to know whether the limit it is up against is small
    enough to have tripped -- and only the deployment knows that. Unreadable is a real answer
    here: an unset variable means the app default applies, and the tests must not guess at it.

    Some modules ask while they are collected, in every lane. With no docker command the
    setting is unreadable. With a docker command whose engine does not answer, the module (or
    the test) is skipped, saying why, instead of the collection hanging. An engine that answers
    and a deployment that does not is a failure, as before: a stuck stack must not pass green.
    """
    engine = _docker_engine_answers()
    if engine is None:
        return None
    if not engine:
        pytest.skip(f"Docker does not answer on this machine, so the deployment's {name} cannot be read",
                    allow_module_level=True)
    target = container or os.environ.get("VAULT_API_CONTAINER", "vault-api")
    try:
        code, printed = _docker_output(["docker", "exec", target, "printenv", name], timeout=15)
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired as exc:
        # A deployment that does not answer in time is not one whose setting is unset. With no
        # deployment at all there is no setting to read: the offline lanes import the live modules
        # that ask at import, and a runner's Docker can take longer than this to say that a
        # container is not there.
        if not deployment_listens():
            return None
        pytest.fail(f"the deployment did not say its {name} within {exc.timeout} s")
    if code != 0:
        return None
    try:
        return int(printed.strip())
    except ValueError:
        return None


def deployment_listens(timeout=2.0):
    """Whether anything accepts a connection at the tests' base address (BASE_URL)."""
    from urllib.parse import urlsplit

    parts = urlsplit(BASE_URL)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        with socket.create_connection((parts.hostname or "localhost", port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_out_breaker_cooldown(extra: float = 2.0) -> None:
    """After a Redis outage is lifted, wait until the process-wide rate-limiter breaker is closed
    again, so the NEXT test in the SAME pytest invocation starts on the Redis path.

    The breaker closes when its background probe pings a healthy Redis, not on a timer: while open, a
    daemon thread waits a cooldown, then probes. The last failed probe is before the unpause, so the
    probe's next cycle -- at most one cooldown plus its short probe timeout away -- pings the
    now-healthy Redis and closes the breaker, with no request needed. Sleeping cooldown + the probe
    timeout + a margin covers that worst case. Without this, a following throttle test starts inside
    that window: its first login is routed to the DB fallback, which still holds the previous
    module's failed attempts for the runner's shared IP, and the admin fixture's own login comes back
    429 before the test runs. Every Redis-pausing fixture calling this after it restores Redis removes
    the hazard wherever the fixture is used.

    Uses the module-level ``time`` (not a fresh ``import time`` inside the function) so a test can
    monkeypatch ``conftest.time.sleep`` and not spend the real cooldown."""
    try:
        from app.core.rate_limiter import (
            _CB_COOLDOWN_SECONDS as cooldown,
            _CB_PROBE_TIMEOUT_SECONDS as probe,
        )
    except Exception:  # noqa: BLE001 — app not importable in this lane; fall back to known values
        cooldown, probe = 10, 1.0
    time.sleep(cooldown + probe + extra)


def skip_if_container_absent(completed, container):
    """Skip when `docker exec` failed because there is no such container.

    A suite pointed at a remote deployment, or at an externally managed database, has nothing
    of that name to shell into -- an environment gap. Every other failure means the container
    was there and refused the command, which is the caller's to assert on rather than skip.
    """
    if completed is not None and "No such container" in (completed.stderr or ""):
        pytest.skip(f"no {container} container on this host to run the setup in")


def skip_without_a_public_address(admin):
    """Skip when the stack has no public address (ALLOWED_HOSTS). Every emailed link is built on it, never on a
    request's Host header, so a stack without one emails no reset or invitation link, and an administrator's
    "email a reset link" is refused. A test that needs such an email skips there, saying so; a stack brought up
    for email tests sets ALLOWED_HOSTS."""
    if not public_address_configured(admin):
        pytest.skip("this stack has no public address (ALLOWED_HOSTS), so it emails no reset or invitation link")


def public_address_configured(admin) -> bool:
    """Whether the stack has a public address (ALLOWED_HOSTS), on which every emailed link is built."""
    return admin.get("/settings").json().get("public_address_configured") is not False


def link_base_for(admin, page) -> str:
    """Where a link the page shows for copying (an invitation's, a reset link) must start: the stack's configured
    public address, or, with none, the page's own address (the page completes the server's relative link)."""
    if not public_address_configured(admin):
        return page.evaluate("location.origin")
    import subprocess
    from app.core.allowed_hosts import link_base
    api = os.environ.get("VAULT_API_CONTAINER", "vault-api")
    configured = subprocess.run(["docker", "exec", api, "printenv", "ALLOWED_HOSTS"], capture_output=True,
                                text=True, timeout=15).stdout.strip()
    return link_base(configured)
