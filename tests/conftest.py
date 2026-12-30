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
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import weakref
from pathlib import Path

import pytest
import requests

# The key-proof client for the routes that change a zero-knowledge vault's keys. Re-exported here so a
# test takes every helper from one place.
from zk_proof_harness import (  # noqa: F401
    client_username, identity_private_key, post_zk, put_zk, team_public_key,
)
import _first_failure
from _shared_texts import SharedTexts

# Before any test file is imported: those that read app.js and the like into a name all get one text.
SharedTexts(Path(__file__).resolve().parents[1]).install()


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


# Adding an SSH key to your own account asks for the password every time, and for the second factor too when the
# account has one (the fixed step-up account.ssh_key.add).
OWN_SSH_KEY_STEP_UP = "account.ssh_key.add"


def asks_for_the_password_alone_to_add_your_own_key(response) -> bool:
    """Whether ``response`` is the refusal that asks for the own-key step-up, with the password as all it needs
    (the account has no second factor: an account that has one is asked for that as well)."""
    if response.status_code != 403:
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    detail = body.get("detail") if isinstance(body, dict) else None
    return (isinstance(detail, dict) and detail.get("action") == OWN_SSH_KEY_STEP_UP
            and detail.get("reason") == "step_up_required" and detail.get("methods") == ["password"])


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


class FreshAfterIdle(requests.Session):
    """A session that opens a new connection when its last answer is IDLE_SECONDS old. A server closes a connection
    that was idle for a while (an older release after 5 seconds), and a request sent on one as it closes fails with
    RemoteDisconnected: nothing the vault answered, and never tried again here, since a request may not be sent
    twice."""

    IDLE_SECONDS = 3.0

    def __init__(self):
        super().__init__()
        self._turn = threading.Lock()
        self._last = time.monotonic()

    def send(self, request, **kw):
        with self._turn:                       # one of two threads after a pause closes, the other finds it done
            if time.monotonic() - self._last > self.IDLE_SECONDS:
                self.close()                   # its idle connections; one in use by another thread is not among them
            self._last = time.monotonic()
        try:
            return super().send(request, **kw)
        finally:
            self._last = time.monotonic()


class ApiClient:
    """Thin requests.Session wrapper that knows the base URL and bearer token."""

    # Re-authenticate this many seconds before the token would expire. Comfortably longer than any
    # single request, short enough to cost one extra login per token lifetime.
    RENEW_MARGIN_SECONDS = 120
    # Floor between consecutive renewals; see _renew_if_stale.
    MIN_RENEW_INTERVAL_SECONDS = 30

    def __init__(self, base_url: str = BASE_URL, renew_before_expiry: bool = False):
        self.base_url = base_url
        self.session = FreshAfterIdle()
        # Each client uses a distinct source IP so the per-IP login rate limit
        # isn't shared across the whole suite.
        self.session.headers["X-Forwarded-For"] = _random_ip()
        self.token = None
        self.user = None
        # Opt-in; see _renew_if_stale for why it is off by default.
        self._renew_before_expiry = renew_before_expiry
        self._credentials = None
        self._last_renew_at = None
        # On a deployment whose web address serves people alone (see that section below): the administration's
        # address, and this client there once a request needs it.
        self.admin_url = ADMIN_SURFACE_URL
        self._administration = None
        self._findable = False
        self._second_factor = None              # (username, password, recovery codes): see second_factor_held
        self._steps_up = {}                     # a receipt earned here -> the step-up that earned it (see below)
        self._receipts_there = {}               # a receipt earned here -> the same one earned there

    # -- auth -------------------------------------------------------------
    def login(self, username: str, password: str):
        r = self.session.post(
            f"{self.base_url}/auth/login",
            json={"username": username, "password": password},
            timeout=15,
        )
        r.raise_for_status()
        data = r.json()
        held = self._authenticator_of_the_suites(username)
        if held is not None and data.get("second_factor_required") and not data.get("enrollment_required"):
            data = self._with_the_suites_code(username, data)
            data["user"] = self.signed_in_with(data)
            self._second_factor = (username, password, held[1])
        self.token = data["access_token"]
        self.user = data.get("user")
        self._credentials = (username, password)
        self.session.headers.update({"Authorization": f"Bearer {self.token}"})
        if held is not None:
            self._keep_codes_up(held[1])
        self._administration = None             # signed in anew: at the administration too, when next needed
        if (self.user or {}).get("role") == "admin" and self._serves_the_administration_elsewhere():
            # An administrator signs in at the administration at once, as it signs in here: an authenticator it
            # enrolls later is then asked for neither here nor there (see administration).
            try:
                self.administration()
            except Exception:  # noqa: BLE001 -- tried again on the first request that needs it
                self._administration = None
        return data

    # -- the authenticator the suite set up for an account (_AdministrationClient.sign_in) ---------------------------
    # An account the administration on demand admits cannot turn its authenticator off, so it keeps the one its first
    # sign-in there set up, and is asked for it at the web address too: at its sign-in, and at each step-up that asks
    # for the account's second factor. Given here, with one of its recovery codes, as the person would. Nothing
    # changes for an account whose authenticator a test set up: that one is the test's to give.

    def _with_the_suites_code(self, username, held):
        """The finished sign-in of ``username``, held (``held``) for the code of the authenticator the suite set up."""
        codes = authenticator_of_the_suites(username)[1]
        if not codes:
            codes[:] = new_codes_from_the_host(username)
        code = self.a_code_of_the_suites_own(codes)
        assert code is not None, f"no recovery code is left for {username}"
        before = code_entries()
        r = self.session.post(f"{self.base_url}/auth/second-factor/verify", timeout=15,
                              headers={"Authorization": f"Bearer {held['pre_auth_token']}"},
                              json={"method": "recovery", "code": code})
        r.raise_for_status()
        # Its charge is given back: the test signed in with a password, and may do so more than ten times in five
        # minutes. A test's own codes count as they would.
        _give_back_the_one_new(code_entries(), before)
        self.finishing_answer = r
        return r.json()

    finishing_answer = None     # the answer that finished a sign-in with the suite's code or set-up: its cookie with it

    def signed_in_with(self, body):
        """The account of the finished sign-in ``body``, as the answer to a sign-in with a password names it. A body
        with no token is a page's, whose session is in this client's cookies and named by its headers."""
        if body.get("user"):
            return body["user"]
        token = body.get("access_token")
        me = self.session.get(f"{self.base_url}/users/me", timeout=15,
                              headers={"Authorization": f"Bearer {token}"} if token else {})
        return me.json() if me.status_code == 200 else None

    def _step_up_with_the_suites_code(self, path, body):
        """``body`` of a step-up that gives the password alone, with a code of the authenticator the suite set up for
        this client's account beside it: the account holds one, so the step-up asks for both."""
        from urllib.parse import urlsplit
        held = self._authenticator_of_the_suites((self._credentials or ("",))[0])
        if held is None or urlsplit(path).path != "/auth/second-factor/step-up" or not isinstance(body, dict):
            return body
        password = body.get("password") or (body.get("code") if body.get("method") == "password" else None)
        if body.get("method") not in (None, "password") or not password:
            return body
        self._keep_codes_up(held[1])
        code = self.a_code_of_the_suites_own(held[1])
        return {**body, "method": "recovery", "code": code, "password": password} if code else body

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
        side = self._administration_side("get", path, kw)
        if side is not None:
            return side.get(path, **kw)
        self._renew_if_stale()
        return self.session.get(self._url(path), timeout=30, **kw)

    def post(self, path, **kw):
        side = self._administration_side("post", path, kw)
        if side is not None:
            return in_force_at_the_web_address(side.post(path, **kw), kw)
        self._renew_if_stale()
        if "json" in kw:
            kw["json"] = self._step_up_with_the_suites_code(path, kw["json"])
        return self._noted_step_up(path, kw, self._answered("post", path, 60, kw))

    def put(self, path, **kw):
        side = self._administration_side("put", path, kw)
        if side is not None:
            return in_force_at_the_web_address(side.put(path, **kw), kw)
        self._renew_if_stale()
        return self._answered("put", path, 30, kw)

    def patch(self, path, **kw):
        side = self._administration_side("patch", path, kw)
        if side is not None:
            return in_force_at_the_web_address(side.patch(path, **kw), kw)
        self._renew_if_stale()
        return self._answered("patch", path, 30, kw)

    def delete(self, path, **kw):
        side = self._administration_side("delete", path, kw)
        if side is not None:
            return side.delete(path, **kw)
        self._renew_if_stale()
        return self._answered("delete", path, 30, kw)

    # -- a deployment whose web address serves people alone (see that section below) ----------------
    def _serves_the_administration_elsewhere(self) -> bool:
        """Whether this client is of the web address of a deployment whose administration has its own address."""
        return self._is_personal() and bool(self.admin_url) and self.base_url.rstrip("/") != self.admin_url

    def _is_personal(self) -> bool:
        """Whether the stack this client is of is a personal deployment: the stack under test, but see
        OtherStackClient."""
        return deployment_kind() == PERSONAL

    def _authenticator_of_the_suites(self, username):
        """authenticator_of_the_suites, for an account of the stack this client is of."""
        return authenticator_of_the_suites(username)

    def _administration_side(self, verb, path, kw):
        """The client that sends this request at the administration's address, or None to send it here. Only on
        such a deployment, only from a client of the web address, and only a request for the administration. A
        receipt it carries that was earned here is replaced by the same one earned there."""
        if not self._serves_the_administration_elsewhere():
            return None
        administrator = (self.user or {}).get("role") == "admin"
        if not (request_is_for_the_administration(verb, path, kw)
                or administrator and (asks_about_another_account(verb, path, self.user)
                                      or administrator_acts_there())):
            return None
        side = self.administration()
        headers = kw.get("headers") or {}
        there = self._earned_there(side, headers.get("X-Second-Factor"))
        if there is not None:
            kw["headers"] = {**headers, "X-Second-Factor": there}
        return side

    def _noted_step_up(self, path, kw, answer):
        """A step-up a person answered here for an action that is not the administration's alone (account.*): its
        receipt is spent where the request that carries it goes, here or at the administration (the matrix of
        second factors is the administration's), and a receipt is good only in the session that earned it. How it
        was earned is noted, so the same step-up can be answered there when the receipt is sent there
        (_earned_there). Not for a code from the authenticator, which may be given once."""
        from urllib.parse import urlsplit
        body = kw.get("json") or {}
        if (answer.status_code == 200 and urlsplit(path).path == "/auth/second-factor/step-up"
                and self._serves_the_administration_elsewhere() and isinstance(body, dict)
                and (body.get("method") == "recovery"
                     or (body.get("method") in (None, "password") and body.get("password")))):
            receipt = (answer.json() or {}).get("receipt")
            if receipt:
                self._steps_up[receipt] = body
        return answer

    def _earned_there(self, side, receipt):
        """The receipt to send at the administration in place of ``receipt``, earned here: the same step-up answered
        there, with the password again or with the next of the test's own recovery codes, or None. Only when the
        receipt goes there: one action holds one live receipt an account, so earning it there ends the one earned
        here."""
        if receipt in self._receipts_there:
            return self._receipts_there[receipt]
        body = self._steps_up.pop(receipt, None) if receipt else None
        if body is None or side is None:
            return None
        if body.get("method") == "recovery":
            codes = self._second_factor[2] if self._second_factor else None
            # Each such receipt costs the test two codes, one here and one there: codes running low are replaced
            # first, here, before the one there is earned (a step-up here for account.second_factor would end it).
            # The code the test took for this receipt is spent already, and step_up_receipt sends one as it takes it.
            if codes:
                self._keep_codes_up(codes)
            code = self.a_code_of_the_suites_own(codes)
            if code is None:
                return None
            body = {**body, "code": code}
        before = step_up_entries((self.user or {}).get("id"))
        there = side.post("/auth/second-factor/step-up", json=body)
        if there.status_code != 200:
            return None
        give_back_a_step_up((self.user or {}).get("id"), before)
        self._receipts_there[receipt] = there.json().get("receipt")
        return self._receipts_there[receipt]

    def administration(self):
        """This client at the administration's address: signed in there with its own credentials on the first
        request that needs it, or not signed in, carrying the token it carries, if it has no credentials. The
        administration asks every sign-in for the password and a code: an account that holds an authenticator gives
        one of its recovery codes, and one that holds none sets one up there (_AdministrationClient.sign_in). None
        when the administration refuses its sign-in (a person who administers nothing) or asks for a code the
        client cannot give (an authenticator whose codes it does not hold): its requests then stay at the web
        address, which answers them as it answers anyone there."""
        if self._administration is None:
            side = _AdministrationClient(self, renew_before_expiry=self._renew_before_expiry)
            held = self._second_factor
            credentials = self._credentials or (held[:2] if held else None)
            # One its sign-in answered as no administrator is asked of only if the administration's rule lets them in:
            # a sign-in refused there counts against the address every sign-in of the suite comes from.
            if credentials and (self.user or {}).get("role") != "admin" \
                    and self._serves_the_administration_elsewhere() \
                    and may_use_the_administration(credentials[0]) is False:
                side = _NOT_ADMITTED
            elif credentials and not side.sign_in(*credentials, recovery_codes=held[2] if held else None):
                side = _NOT_ADMITTED
            self._administration = side
        side = self._administration
        if side is _NOT_ADMITTED:
            return None
        if not side._credentials:
            carried = self.session.headers.get("Authorization")
            if carried:
                side.session.headers["Authorization"] = carried
            else:
                side.session.headers.pop("Authorization", None)
        return side

    def sign_in_at_the_administration_now(self):
        """Where the administration is served at an address of its own, sign this client in there now, not at the
        first request that needs it: one who signs in where both are served holds one session for both from that
        moment, and a test may change the account afterwards in a way that would refuse a sign-in made later. Changes
        nothing elsewhere."""
        if self._serves_the_administration_elsewhere():
            self.administration()

    LOW_ON_CODES = 4

    def a_code_of_the_suites_own(self, codes):
        """The next of ``codes`` (this client's account's recovery codes, the test's own list), or None when there is
        none, for a sign-in or a step-up at the administration's address: one made where both are served does not
        happen, and the test counted its codes without it (see _keep_codes_up)."""
        return codes.pop(0) if codes else None

    def _keep_codes_up(self, codes):
        """With LOW_ON_CODES or fewer of ``codes`` left, replace the account's codes (POST
        /users/me/second-factor/recovery/regenerate, its step-up answered with one of them), in the same list, so the
        suite's own (a_code_of_the_suites_own) leave the test at least as many as it would have had. Only when this
        client was just signed in with one of them or just enrolled, so no code the test has taken is still to be
        sent: one replaced would no longer be good. The codes of an authenticator the suite set up are replaced from
        the host when that step-up is refused (a test's own ten in five minutes are made), or none is left. A test's
        own that cannot be replaced stay as they were."""
        if codes is None or len(codes) > self.LOW_ON_CODES:
            return
        if codes and self._replaced_with_one_of(codes):
            return
        for username, (_seed, kept) in _AUTHENTICATORS.items():
            if kept is codes:
                codes[:] = new_codes_from_the_host(username)
                return

    def _replaced_with_one_of(self, codes) -> bool:
        before = step_up_entries((self.user or {}).get("id"))
        step = self.session.post(self._url("/auth/second-factor/step-up"), timeout=30, json={
            "action": "account.second_factor", "method": "recovery", "code": codes[0]})
        if step.status_code != 200:
            return False
        give_back_a_step_up((self.user or {}).get("id"), before)
        codes.pop(0)
        new = self.session.post(self._url("/users/me/second-factor/recovery/regenerate"), timeout=30,
                                headers={"X-Second-Factor": step.json().get("receipt") or ""})
        if new.status_code != 200 or not new.json().get("recovery_codes"):
            return False
        codes[:] = new.json()["recovery_codes"]
        return True

    def second_factor_held(self, username, password, recovery_codes):
        """This client's account (``username``, ``password``) now holds an authenticator whose recovery codes are
        ``recovery_codes``: the test's own list, so a code spent here is gone from it too. Enrolling one, or
        signing in again with one, ends the account's other sessions, the administration's among them, which is
        signed in again, with one of those codes, when next needed. Read nowhere else: on a deployment that serves
        the administration at the web address, this changes nothing."""
        self._second_factor = (username, password, recovery_codes)
        self._administration = None
        if self._serves_the_administration_elsewhere():
            self._keep_codes_up(recovery_codes)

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

    # -- the own SSH key's step-up -------------------------------------------
    # Adding an SSH key to your own account asks for the password every time (account.ssh_key.add), and many tests
    # add a key to reach SFTP. A client signed in with a password answers that refusal as the page's prompt is
    # answered: it confirms with its password and sends the request once more with the receipt. Only an account
    # with no second factor is answered (the password is all it is asked for); an account with one, a step-up
    # limit reached (429) and every other answer reach the test as they came. A test that wants to see the
    # refusal sets ``answers_own_ssh_key_step_up`` to False.
    answers_own_ssh_key_step_up = True

    def _answered(self, verb, path, timeout, kw):
        answering = bool(self.answers_mail_relay_step_up and self._credentials
                         and "X-Second-Factor" not in (kw.get("headers") or {}))
        if answering and verb == "post" and path in MAIL_RELAY_TEST_SENDS:
            confirmed = self._with_the_mail_relay_receipt(verb, path, timeout, kw)
            if confirmed is not None:
                return confirmed
            answering = False       # the password was refused: the request goes as it is, and its answer stands
        r = getattr(self.session, verb)(self._url(path), timeout=timeout, **kw)
        note_upload_session(self, verb, path, kw, r)
        if answering and asks_for_the_mail_relay_step_up(r):
            return self._with_the_mail_relay_receipt(verb, path, timeout, kw) or r
        if (self.answers_own_ssh_key_step_up and self._credentials and verb == "post"
                and "X-Second-Factor" not in (kw.get("headers") or {})
                and asks_for_the_password_alone_to_add_your_own_key(r)):
            # Not `or r`: a Response is falsy when its status is 4xx/5xx, and the answer with the receipt (a 400 for
            # a malformed key, say) is the one that stands.
            retried = self._with_the_own_ssh_key_receipt(path, timeout, kw)
            return r if retried is None else retried
        return r

    def _with_the_own_ssh_key_receipt(self, path, timeout, kw):
        """The key's request sent once more with a receipt this client earned with its password, or None when the
        step-up is refused (the refusal then stands)."""
        step = self.session.post(self._url("/auth/second-factor/step-up"), timeout=30, json={
            "action": OWN_SSH_KEY_STEP_UP, "method": "password", "code": self._credentials[1]})
        if step.status_code != 200:
            return None
        headers = {**(kw.get("headers") or {}), "X-Second-Factor": step.json()["receipt"]}
        return self.session.post(self._url(path), timeout=timeout, **{**kw, "headers": headers})

    def _with_the_mail_relay_receipt(self, verb, path, timeout, kw):
        """The request sent with a receipt this client earned with its password, or None when the password is
        refused. A step-up is limited to ten an account in five minutes: when that limit answers, the request
        is made by a short-lived second administrator confirming with its own password, as
        _sf_helpers.put_settings_with_password does for a longer sign-in."""
        step = self.session.post(self._url("/auth/second-factor/step-up"), timeout=30,
                                 json=self._step_up_with_the_suites_code("/auth/second-factor/step-up", {
                                     "action": MAIL_RELAY_STEP_UP, "method": "password",
                                     "code": self._credentials[1]}))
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
            second = self._signed_in_beside(other["_username"], other["_password"])
            answer = getattr(second, verb)(path, **kw)
            done = True
            return answer
        finally:
            gone = self.delete_user(other["id"])
            # Checked only when nothing else went wrong, so the first failure is the one reported.
            if done:
                assert gone.status_code in (200, 204), f"the second administrator was not removed: {gone.text}"

    def _signed_in_beside(self, username, password):
        second = self.clone_anonymous()
        second.login(username, password)
        return second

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

        Where the administration is served on demand, an administrator made here has signed in there, and so holds the
        authenticator the suite set up for it: administrator_without_an_authenticator makes one that holds none.
        """
        if self._is_personal():
            return invite_person(self, username, email, password, role)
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
        _record_made_account(self, out["id"], body["username"], out)
        out["_password"] = body["password"]  # remember for login tests
        out["_username"] = body["username"]
        return out

    def delete_user(self, user_id):
        if self._is_personal():
            return delete_person(self, user_id)            # crosses the account off itself
        answer = self.post(f"/users/{user_id}/delete")
        _forget_made_account(self, user_id, answer)
        return answer


class OtherStackClient(ApiClient):
    """A client of a stack a test sets up for itself, one whose web address serves everything (ADMIN_SURFACE=combined).
    Whatever the stack under test is, this one is asked at its own address alone: a request for the administration
    goes there, its accounts are made and deleted there and not by the host command of the stack under test, and an
    authenticator the suite set up belongs to an account of the stack under test, also where the names are the same
    (every stack has an ``admin``)."""

    def _is_personal(self) -> bool:
        return False

    def _authenticator_of_the_suites(self, username):
        return None

    def clone_anonymous(self) -> "ApiClient":
        return OtherStackClient(self.base_url)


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
# - a client of the web address sends each request for a route of the administration (app/core/surfaces.py), and
#   each step-up for one of its actions (whose receipt is spent there), to VAULT_ADMIN_SURFACE_URL, signed in there
#   with its own credentials; every other request goes to the web address, where an administrator acts as a person.
#   A client the administration does not let sign in (a person who administers nothing) keeps sending them to the
#   web address, and a client not signed in sends them to the administration as it is;
# - ``create_user`` invites the person from the host (python -m app.core.host_operator invite, in the container
#   VAULT_API_CONTAINER), accepts the invitation at the web address, makes the person a contact of the client that
#   made them (people share with their contacts alone there), and gives a role other than ``user`` at the
#   administration; ``delete_user`` deletes the person with the host command (delete-person);
# - a client whose account holds an authenticator (second_factor_held, called where a test enrolls one or signs
#   in with a code) signs in at the administration with one of the test's own recovery codes;
# - the people the suite makes, and the administrator, are given from the host what a default deployment gives
#   everyone (HOST_GRANTS): both extras, and room for the vaults, the bytes and the largest file (MAX_FILE_SIZE_MB,
#   the most any file may be) a test makes. The profile's own
#   per-person defaults are what the tests listed in PERSONAL_SKIPS, and tests/test_ui_personal_profile.py, are
#   about.
PERSONAL = "personal"
DEFAULT = "default"
ADMIN_SURFACE_URL = (os.environ.get("VAULT_ADMIN_SURFACE_URL") or "").strip().rstrip("/")
API_CONTAINER = os.environ.get("VAULT_API_CONTAINER", "vault-api")
REDIS_CONTAINER = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")
HOST_INVITE_HOURS = "24"
HOST_GRANTS = ("zero-knowledge=on", "public-links=on", "vaults=100000", "storage-gb=1000", "file-size-mb=10240")
# The step-ups of the administration's actions (app/core/second_factor_actions.py).
ADMINISTRATION_STEP_UPS = ("admin.", "compliance.")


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


def personal() -> bool:
    """Whether the stack under test is a personal deployment (DEPLOYMENT_PROFILE=personal). A test one step of which
    is answered otherwise there asserts that answer at that step, and runs the rest as it is."""
    return deployment_kind() == PERSONAL


# What a personal deployment answers at such a step, as the app words it (app/core/deployment_profile.py,
# app/core/access_notices.py).
TEMPORARY_CREDENTIALS_OFF = "Temporary credentials are not offered on this deployment"
LIMITS_SET_FROM_THE_HOST = "a person's limits and extras are set from the host"
MAKER_NOT_RECORDED = "who created it is not recorded"
PASSWORD_THEIR_OWN = "its password is their own"
SHARED_ONE_BY_ONE = "Here people are shared with one by one, through their contacts"   # app/core/contacts.py


def to_its_people(body, *people):
    """A share's body (POST /shares) as the deployment takes it. A share to anyone inside who has its link
    (claim_audience anyone_internal) is one where that is offered; where a share names its people one by one
    (a personal deployment: share_with_contacts_only), it names ``people`` (ids of the people the test has claim
    it, each a contact of its maker as the suite makes people) instead. Its link is minted all the same, so a
    claim by the link works for them as it does for anyone inside elsewhere. Any other body is returned as it is."""
    if not personal() or body.get("claim_audience") != "anyone_internal":
        return body
    assert people, "a share that names its people names at least one"
    return {**body, "claim_audience": "users", "audience_user_ids": [str(person) for person in people]}


def audiences_of_a_tag(*allowed):
    """A share tag's allowed_audiences: ``allowed``, and, where a share names its people one by one, the people
    (users) as well when it allows anyone inside who has the link, so to_its_people's share of it is allowed."""
    allowed = list(allowed)
    if personal() and "anyone_internal" in allowed and "users" not in allowed:
        allowed.append("users")
    return allowed


def refused_by_link_where_shared_one_by_one(maker, body):
    """On a personal deployment, the answer to ``maker``'s share of ``body`` to anyone inside who has its link:
    refused (403), as the app words it. Asserts both; elsewhere does nothing."""
    if not personal():
        return
    refused = maker.post("/shares", json={**body, "claim_audience": "anyone_internal"})
    assert refused.status_code == 403 and SHARED_ONE_BY_ONE in refused.text, refused.text


def kept_out_of_the_administration(client, answer):
    """On a personal deployment, ``answer`` to a request of the administration's that ``client`` sent: the
    administration did not let its account in (it may not act there), so the request stayed at the web address,
    which serves no route of the administration (404). Asserts both."""
    assert client.administration() is None, "the administration let in an account that may not act there"
    assert answer.status_code == 404 and answer.json().get("detail") == "Not Found", answer.text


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


# The administration's own rule for who may sign in there (app/core/admin_run.py: may_sign_in), asked of the database
# in the web container as the administration's process asks it, for a username: "yes", "no" or "unknown". Nothing is
# written: the session is rolled back.
_MAY_SIGN_IN_THERE = """
import sys
from app.core import admin_run
from app.core.database import SessionLocal
from app.core.models import User
admin_run.signs_in_managers_only = lambda: True
db = SessionLocal()
try:
    user = db.query(User).filter(User.username == sys.argv[1]).one_or_none()
    print("unknown" if user is None else ("yes" if admin_run.may_sign_in(db, user) else "no"))
finally:
    db.rollback()
    db.close()
"""


def may_use_the_administration(username):
    """Whether the administration would let ``username`` sign in (an administrator, the holder of a grant to view or
    manage users, an auditor whose right is in force, or the holder of a suspended right who may confirm it again),
    by its own rule: True or False, or None when that cannot be told (no such username, or no answer)."""
    done = subprocess.run(["docker", "exec", "-i", API_CONTAINER, "python", "-", username], input=_MAY_SIGN_IN_THERE,
                          capture_output=True, text=True, timeout=60)
    answer = (done.stdout or "").strip().splitlines()[-1:] if done.returncode == 0 else []
    return {"yes": True, "no": False}.get(answer[0] if answer else None)


# Set in host_command's answer when the host command did not run to an answer of its own: docker or the exec
# failed, or it printed no JSON line. No answer of the command carries it.
HOST_COMMAND_DID_NOT_RUN = "_host_command_did_not_run"


def host_command(*args):
    """Run the host command (python -m app.core.host_operator) in the web container: (its exit status, the JSON
    line it answered). When it answered none, {"ok": False, "error": what docker or the command printed,
    HOST_COMMAND_DID_NOT_RUN: True}."""
    done = subprocess.run(["docker", "exec", "-i", API_CONTAINER, "python", "-m", "app.core.host_operator", *args],
                          capture_output=True, text=True, timeout=180)
    lines = (done.stdout or "").strip().splitlines()
    try:
        answer = json.loads(lines[-1]) if lines else {}
    except ValueError:
        answer = {}
    if not answer:
        answer = {"ok": False, "error": (done.stderr or done.stdout or "")[-800:], HOST_COMMAND_DID_NOT_RUN: True}
    return done.returncode, answer


# Several host commands in one process: each prints its answer, one line, as it does alone.
_HOST_COMMANDS = """
import json, sys
from app.core import host_operator
for args in json.load(sys.stdin):
    sys.stdout = sys.__stdout__
    host_operator.run(args)
"""


def host_commands(commands) -> list:
    """The answers of several host commands (each a list of arguments, as host_command takes them) run one after the
    other by one process in the web container: starting it is most of what one command costs."""
    commands = [[str(part) for part in command] for command in commands]
    done = subprocess.run(["docker", "exec", "-i", API_CONTAINER, "python", "-c", _HOST_COMMANDS],
                          input=json.dumps(commands), capture_output=True, text=True, timeout=300)
    answers = [json.loads(line) for line in (done.stdout or "").splitlines() if line.startswith("{")]
    assert len(answers) == len(commands), (f"{len(answers)} answers to {len(commands)} host commands "
                                           f"(exit {done.returncode}): {(done.stderr or '')[-800:]}")
    return answers


def make_people(admin, usernames, made):
    """An account of the role user for each of ``usernames``, as create_user answers them, added to the list ``made``
    one by one (so remove_people finds those made before a failure), for a test that lists many and signs in as none:
    on a personal deployment all are invited by one host process and only accept, with no sign-in and no contacts."""
    usernames, password = list(usernames), "TestPassw0rd!123"
    if deployment_kind() != PERSONAL:
        for name in usernames:
            made.append(admin.create_user(username=name, password=password))
        return
    invited = host_commands([["invite", "--username", name, "--email", f"{name}@example.com", "--ttl-hours",
                              HOST_INVITE_HOURS, "--entitlements", *HOST_GRANTS] for name in usernames])
    for name, invitation in zip(usernames, invited):
        assert invitation.get("token"), f"the host did not invite {name}: {invitation}"
        accepted = ApiClient(admin.base_url).session.post(
            f"{admin.base_url}/invites/{invitation['token']}/accept", json={"password": password}, timeout=30)
        assert accepted.status_code in (200, 201), f"{name} could not accept: {accepted.text[:300]}"
        found = admin.get("/users", params={"search": name, "limit": 50})
        found.raise_for_status()
        out = next(user for user in found.json()["users"] if user["username"] == name)
        _INVITED[str(out["id"])] = name
        _record_made_account(admin, out["id"], name)
        made.append({**out, "_username": name, "_password": password})


def remove_people(admin, usernames, made):
    """Delete the accounts named ``usernames``, whatever became of making them; ``made``: those make_people answered."""
    if deployment_kind() != PERSONAL:
        for user in made:
            admin.delete_user(user["id"])
        return
    answers = host_commands([["delete-person", "--username", name, "--confirm-username", name, "--with-data"]
                             for name in usernames])
    gone = {name for name, answer in zip(usernames, answers) if answer.get("ok")}
    for user in made:
        if user["_username"] in gone:
            _INVITED.pop(str(user["id"]), None)
            made_accounts().discard(user["id"])
    left = [user["_username"] for user in made if user["_username"] not in gone]
    assert not left, f"not deleted: {left}: {[a for a in answers if not a.get('ok')][:3]}"


def step_up_entries(user_id) -> set:
    """The entries of the account ``user_id``'s sf_step_up windows (app/api/api_server.py), as "<key> <member>":
    each step-up charged adds one, under a name of its own. Empty for no account."""
    if not user_id:
        return set()
    return _window_entries([f"sf_step_up:*:{user_id}"])


def _window_entries(patterns) -> set:
    """The members of every Redis sorted set (a rate limiter's window) whose key matches one of ``patterns``, as
    "<key> <member>"."""
    listed = " ; ".join(f"for k in $(redis-cli --scan --pattern '{pattern}'); do "
                        f"redis-cli zrange \"$k\" 0 -1 | while read -r m; do echo \"$k $m\"; done; done"
                        for pattern in patterns)
    done = subprocess.run(["docker", "exec", REDIS_CONTAINER, "sh", "-c", listed],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, f"the windows could not be read: {done.stderr[-300:]}"
    return {line.strip() for line in done.stdout.splitlines() if line.strip()}


def forget_earlier_step_ups():
    """Take the step-ups charged before the running test began out of every account's sf_step_up window. Ten in five
    minutes an account and address is a person's measure, and a shard's page tests confirm more often than that with
    one administrator. The test's own stay, so within a test the limit is reached as a person reaches it: an action
    that charged more than its one confirmation shows in a test that makes many, and no longer across a file. Asked
    once a test, by the first confirmation it answers in the page."""
    if _BEGAN["step_ups_from"] == _BEGAN["at"]:
        return
    each = (f"for k in $(redis-cli --scan --pattern 'sf_step_up:*'); do "
            f"redis-cli zremrangebyscore \"$k\" -inf \"({_BEGAN['at']}\"; done")
    done = subprocess.run(["docker", "exec", REDIS_CONTAINER, "sh", "-c", each],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, f"the earlier step-ups were not taken out: {done.stderr[-300:]}"
    _BEGAN["step_ups_from"] = _BEGAN["at"]


def give_back_a_step_up(user_id, before):
    """Give back the charge of the step-up the suite just answered for the account ``user_id``: one the test did
    not ask for, made to send a receipt to the administration's address or to replace codes running low. It is the
    one entry of its sf_step_up windows that is not among ``before`` (step_up_entries() just before the suite's
    request): the test asks for nothing while the suite's request runs, so every entry of the test's own is among
    them and stays. With no new entry, or more than one, nothing is given back. The test's own step-ups count as
    they would where one address serves both, and their limit (so many in five minutes) is reached as there."""
    if not user_id:
        return
    _give_back_the_one_new(step_up_entries(user_id), before)


def _give_back_the_one_new(entries, before):
    new = set(entries) - set(before)
    if len(new) != 1:
        return
    key, member = new.pop().split(" ", 1)
    done = subprocess.run(["docker", "exec", REDIS_CONTAINER, "redis-cli", "zrem", key, member],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, f"the suite's own charge was not given back: {done.stderr[-300:]}"


def code_entries() -> set:
    """The entries of every account's window of codes given at a held sign-in (POST /auth/second-factor/verify: ten in
    five minutes an account and address), as "<key> <member>"."""
    return _window_entries(["sf_login_verify:*"])


def requests_made_keys(user_id) -> list:
    """The Redis key patterns that count the requests of the account ``user_id``: its API requests, and the contact
    requests it sent this hour and this day (app/core/contacts.py; a person asks each person made after them)."""
    return [f"rate_limit:api:*:user:{user_id}", f"contact_request_hour:{user_id}", f"contact_request_day:{user_id}"]


def requests_made_entries(user_id) -> set:
    """The entries of the windows that count the account ``user_id``'s requests (requests_made_keys), as
    "<key> <member>": each request counted adds one, under a name of its own."""
    return _window_entries(requests_made_keys(user_id))


def forget_requests_made(user_id, before=()):
    """Forget the requests the account ``user_id`` made as the suite made a person (accepting, signing in, contacts):
    an account a test is given has made none, as one made by POST /users has not, and a test that counts what
    its requests may number (rate_limit_api_*, contact requests by the hour) counts from there. Only the entries
    that are not among ``before`` (requests_made_entries() as the suite began) are taken out: the test asks for
    nothing while the suite makes a person, so the requests of the test's own stay counted."""
    new = requests_made_entries(user_id) - set(before)
    by_key = {}
    for entry in sorted(new):
        key, member = entry.split(" ", 1)
        by_key.setdefault(key, []).append(member)
    for key, members in by_key.items():         # one command a window: a person made costs a few, not one an entry
        done = subprocess.run(["docker", "exec", REDIS_CONTAINER, "redis-cli", "zrem", key, *members],
                              capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, f"the requests {user_id} made were not forgotten: {done.stderr[-300:]}"


def sign_in_entries() -> set:
    """The entries of the sign-in throttle's windows (app/services/auth_service.py: by address, and by account and
    address), as "<key> <member>": each refused sign-in adds one to each, under a name of its own."""
    return _window_entries(["rate_limit:login_ip:*", "rate_limit:login_user:*"])


def give_back_a_refused_sign_in(before):
    """Give back what the suite's own sign-in at the administration, just refused, counted in the sign-in throttle:
    the entries that are not among ``before`` (sign_in_entries() just before it). One the administration's rule
    does not let in is not asked to sign in there (ApiClient.administration); what is left is a sign-in that rule
    could not be asked about (a username it does not know) and an administrator's, by the role its sign-in
    answered, whom the test has since made no administrator. Where one address serves both no sign-in is made, so
    none is counted, and the address the suite's sign-ins share keeps its budget of refusals for the tests' own.
    The test asks for nothing while the suite signs in, so every entry of a refusal of the test's own is among
    ``before`` and stays. The refusal stays recorded where the server records it (the audit log)."""
    for entry in sorted(sign_in_entries() - set(before)):
        key, member = entry.split(" ", 1)
        done = subprocess.run(["docker", "exec", REDIS_CONTAINER, "redis-cli", "zrem", key, member],
                              capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, f"the suite's refused sign-in was not given back: {done.stderr[-300:]}"


def _host_answer(code, answer) -> requests.Response:
    """The host command's answer as a response: 200 with its JSON when it did the work, 409 with its refusal as
    the detail otherwise. A test that checks a deletion's status reads it as it reads the app's. A command that did
    not run (HOST_COMMAND_DID_NOT_RUN) raises: no answer of the app's, a refusal (409) above all, is made of it."""
    if answer.get(HOST_COMMAND_DID_NOT_RUN):
        raise AssertionError(f"the host command did not run (exit {code}): {answer.get('error')}")
    r = requests.Response()
    done = code == 0 and answer.get("ok") is not False
    r.status_code = 200 if done else 409
    r._content = json.dumps(answer if done else {"detail": answer.get("error"), **answer}).encode()
    r.headers["Content-Type"] = "application/json"
    return r


# What such a deployment changes on purpose, and the tests that are about it. Each skips there, with the setting
# that changes it named in its reason, and runs everywhere else. Listed here and nowhere else: by file
# ("tests/test_x.py"), by test ("tests/test_x.py::test_y", every parameter of it), or by one parameter of a test
# ("tests/test_x.py::test_y[p]"). A test marked sftp needs no entry (NO_SFTP).
NO_SFTP = "DEPLOYMENT_PROFILE=personal: no SFTP, the SFTP server does not start and refuses every sign-in"
NO_SSH_KEYS = "DEPLOYMENT_PROFILE=personal: no SFTP, so an SSH key is refused (403)"
NO_TEMPORARY_CREDENTIALS = ("DEPLOYMENT_PROFILE=personal: no temporary credentials (they are for SFTP, which is off), "
                            "so minting one is refused (403)")
NO_DEPARTMENT_ACCESS = ("DEPLOYMENT_PROFILE=personal: share_with_contacts_only, so a department cannot be given a "
                        "vault's access (403)")
INVITES_PINNED = "DEPLOYMENT_PROFILE=personal: invite_enabled is pinned by the profile, so a save of it is refused"
ADDRESS_FROM_THE_HOST = ("DEPLOYMENT_PROFILE=personal: an invitation is made from the host with its address, checked "
                         "as it is made (ASCII, the sign-up domain rules, an address in use), and its acceptance takes "
                         "that address alone, so none leaves its address to its invitee (tests/test_host_accounts.py "
                         "asserts the host's checks)")
SWITCH_LEAVES_THE_HOSTS = ("DEPLOYMENT_PROFILE=personal: invite_enabled is pinned off, and an invitation made from the "
                           "host stands whatever it says (tests/test_host_accounts.py asserts one is accepted with it "
                           "off), so no invitation is turned off by it")
NO_ADMINISTRATORS_INVITATION = ("DEPLOYMENT_PROFILE=personal: invitations are made from the host, for the role user "
                                "alone (invite_enabled is pinned off, so an administrator makes none), so none makes "
                                "an administrator")
SIGNUP_PINNED = "DEPLOYMENT_PROFILE=personal: signup_enabled is pinned off by the profile, so a save of it is refused"
NOTE_LINKS_PINNED = ("DEPLOYMENT_PROFILE=personal: public_note_links_enabled is pinned on by the profile, so the test "
                     "cannot switch note links off")
FILE_LINKS_PINNED = ("DEPLOYMENT_PROFILE=personal: public_file_links_enabled is pinned on by the profile, so the test "
                     "cannot switch public file links off")
PERSON_NOT_ADMITTED = ("ADMIN_SURFACE=on_demand: the route is the administration's, where only an administrator or "
                       "the holder of a grant to manage people may sign in, so the web address answers the test's "
                       "person 404")
RECEIVERS_PINNED = ("DEPLOYMENT_PROFILE=personal: public_receivers_enabled is pinned on by the profile, so the test "
                    "cannot switch upload links off")
NO_SHARE_BY_LINK = ("DEPLOYMENT_PROFILE=personal: share_with_contacts_only, so a share names its people: a share "
                    "claimed by its link (claim_audience: anyone who has it, or a department) is refused (403)")
LIMITS_FROM_HOST = ("DEPLOYMENT_PROFILE=personal: the per-person defaults (default_user_quota, max_vaults_per_user, "
                    "max_file_size) are pinned, and a person's own limits are set from the host, so the deployment's "
                    "cap or default the test reads or sets is not the one in force")
ZERO_KNOWLEDGE_PINNED = ("DEPLOYMENT_PROFILE=personal: zero_knowledge_enabled is pinned on by the profile, so a save "
                         "of it is refused")
INVITED_ACCOUNTS = ("DEPLOYMENT_PROFILE=personal: every account is made by a host invitation that carried its "
                    "address, which the statement under test confirms, so no account the test makes is one without "
                    "such an invitation")
VAULTS_GO_WITH_THE_ACCOUNT = ("DEPLOYMENT_PROFILE=personal: an account is deleted from the host, which deletes its "
                              "vaults with it, so the vaults an administrator's deletion is refused over do not stand "
                              "in its way")
LINK_DAYS_PINNED = ("DEPLOYMENT_PROFILE=personal: what an upload link receives is kept 10 days after the link ends, pinned "
                    "by the profile, so a link or a test that sets days of its own is refused")
RECEIVER_CAP_PINNED = ("DEPLOYMENT_PROFILE=personal: public_receiver_user_cap is pinned by the profile (5), so a save of "
                       "it is refused")
CALLS_AND_ROOMS_PINNED = ("DEPLOYMENT_PROFILE=personal: calls (chat_calls_enabled, chat_group_calls_enabled) and secure "
                          "rooms (rooms_enabled) are pinned off by the profile, so the test cannot have one")
EMAIL_CHANGE_PINNED = ("DEPLOYMENT_PROFILE=personal: email_change_requires_verification is pinned on by the profile, "
                       "so nobody changes their address without a code sent to it")
NO_API_DESCRIPTION = ("ENVIRONMENT=production: the compose this mode runs serves no API description "
                      "(/openapi.json is served in development only)")
ACCOUNTS_FROM_HOST = ("DEPLOYMENT_PROFILE=personal: accounts are made from the host, so POST /users is refused (403) "
                      "before the body is read")
NOT_SERVED_HERE = ("ADMIN_SURFACE=on_demand: the web address serves no route of the administration, so it answers a "
                   "person's request for one 404 (the test expects the administration's 403)")
SIGNAL_AT_THE_ADMINISTRATION = ("ADMIN_SURFACE=on_demand: the Activity signal goes only to sockets of the "
                                "administration's own address, and the test listens at the web address")
ROUTERS_NOT_SERVED_HERE = ("ADMIN_SURFACE=on_demand: the routers the test compares include the administration's, which "
                           "the web address does not serve (404 whatever the session)")
PROCESS_SERVES_PEOPLE = ("ADMIN_SURFACE=on_demand: the web process the test starts in the container serves people "
                         "alone, so the Activity routes it asks answer 404")
SHARING_PINNED = ("DEPLOYMENT_PROFILE=personal: sharing_enabled is pinned on by the profile, so the test cannot switch "
                  "sharing off")
DIRECTORY_PINNED = ("DEPLOYMENT_PROFILE=personal: directory_search_scope is pinned by the profile (people are found by "
                    "their exact username, as contacts), so a save of it is refused")
ROUTE_ASKED_HERE = ("ADMIN_SURFACE=on_demand: the test sends a request for a route of the administration to the web "
                    "address itself, not through the suite's client, and the web address answers it 404")
ADMINISTRATOR_BUDGETED = ("ADMIN_SURFACE=on_demand: at the web address an administrator acts as a person, so the "
                          "account's storage budget applies to it there (the test expects the administrator's "
                          "exemption)")
MANAGES_NO_OTHERS_SHARE = ("ADMIN_SURFACE=on_demand: a share is managed at the web address alone, where an "
                           "administrator acts as a person, so an administrator cannot manage another person's share "
                           "(403)")
MADE_ON_THE_HOST = ("DEPLOYMENT_PROFILE=personal: an account is made by a host invitation, which records no account as "
                    "its maker (users.created_by), so the test's maker is not recorded")
ADMIN_ACCESS_LISTED = ("ADMIN_SURFACE=on_demand: the administration on demand needs ADMIN_ALLOWED_NETWORKS, "
                       "which keeps the admin-access-narrowed marker, one more downgrade blocker than the test "
                       "lists")
METRICS_PER_PROCESS = ("ADMIN_SURFACE=on_demand: the monitoring metrics are answered by the administration's own "
                       "process, which counts the transfers it serves, and the test's downloads are served by the "
                       "web process")
EXTRAS_FROM_HOST = ("DEPLOYMENT_PROFILE=personal: a person's extras (zero-knowledge vaults, public links) are set from "
                    "the host and are off by default, so the account the test acts as has none of them")
SCENARIO_ON_THE_USER_SURFACE = ("ADMIN_SURFACE=on_demand: the scenario runs an administrator's step in a process of "
                                "the web container, which serves the user surface, where an administrator acts as a "
                                "person, so the step is refused (403 Access denied); there the administration's own "
                                "process serves that step")
NO_SFTP_CONTAINER = ("DEPLOYMENT_PROFILE=personal: no SFTP, so the stack runs no SFTP container, the second address "
                     "the test signs in from (it asks for the web app as vault-api from there)")
ADMINISTRATION_SCREENS = ("ADMIN_SURFACE=on_demand: the web address serves the user surface alone, where an "
                          "administrator has none of the administration's screens (Users, Activity, Settings) the "
                          "test visits")
ACCOUNT_SWITCHES_PINNED = ("DEPLOYMENT_PROFILE=personal: invite_enabled and signup_enabled are pinned by the "
                           "profile, so the Accounts and access page shows them locked (invitation by link "
                           "hidden, self-signup off and disabled), the switches the test reads or sets")
ROLE_SWITCH_ON_ONE_TAB = ("ADMIN_SURFACE=on_demand: an administrator's items are shown only at the "
                          "administration's address, where only an administrator may sign in, so no person signs "
                          "in after an administrator on a tab that showed them")
INVITATIONS_FROM_HOST = ("DEPLOYMENT_PROFILE=personal: invite_enabled is pinned off, so an administrator may not "
                         "invite: the invitation is refused (400 Invitations are disabled for this deployment) "
                         "and no invite button is offered, the invitation the test makes, lists or opens; people "
                         "are invited from the host there")
CARD_DELETE_FOR_ADMINISTRATORS = ("ADMIN_SURFACE=on_demand: at the web address an administrator acts as a "
                                  "person, and a vault's card shows its delete button to an administrator only "
                                  "(an owner deletes from the vault's settings), the button the test clicks")
NO_COMPLIANCE_AT_THE_WEB_ADDRESS = ("ADMIN_SURFACE=on_demand: the web address serves the user surface, where "
                                    "Compliance and Activity are no pages, so a person's session there never "
                                    "asks /compliance/me, the answer the test holds")
NO_CREATE_USER_BUTTON = ("DEPLOYMENT_PROFILE=personal: accounts are made from the host, so the Users page shows "
                         "no Create user button (static/js/app.js accountsMadeHere), the button the test clicks")
SECTIONS_AT_TWO_ADDRESSES = ("ADMIN_SURFACE=on_demand: the test visits a person's sections (Vaults, Notes) and "
                             "the administration's (Users, Settings) in one page, and those are served at two "
                             "addresses there, neither of which shows both")
OWN_WEB_PROCESS_SERVES_PEOPLE = ("ADMIN_SURFACE=on_demand: the test starts a web process of its own in the web "
                                 "container, and there such a process serves the user surface, which does not "
                                 "serve the administration's routes it asks (/settings/managed, Settings)")
RESTORE_CARRIES_A_PINNED_LIMIT = ("DEPLOYMENT_PROFILE=personal: max_file_size is pinned (locked by the "
                                  "deployment), and the test saves it, or saves it back with the rate limits "
                                  "it changed, so that save is refused whole (400)")
GENERAL_PAGE_PINNED = ("DEPLOYMENT_PROFILE=personal: the profile pins settings of the General page "
                       "(max_file_size, the default quota), shown there as set by the provider, locked and folded "
                       "away, where the test expects an editable max_file_size field or a page with nothing "
                       "folded")
PEOPLE_AND_ADMINISTRATION_IN_ONE_TEST = ("ADMIN_SURFACE=on_demand: the test opens the pages of an administrator "
                                         "or auditor and of a person, all from one address (its module's "
                                         "BASE_URL), and there the administration's pages and a person's are "
                                         "served at two addresses, where only an administrator or auditor signs "
                                         "in at the first")
HAS_SIGNED_IN = ("DEPLOYMENT_PROFILE=personal: a person arrives by a host invitation and the suite signs them in "
                 "to make them a contact of the people they share with, so no account the test makes has never "
                 "signed in, the case the test reads")
NO_SFTP_PROCESS = ("DEPLOYMENT_PROFILE=personal: SFTP is off, so the stack runs no SFTP process for the test to start "
                   "another of")
AUDITORS_KEEP_AN_AUTHENTICATOR = ("ADMIN_SURFACE=on_demand: the administration admits an auditor whose right is live, "
                                  "and every account it admits may not turn its authenticator off (409, "
                                  "admin_run.must_keep_its_authenticator), so an auditor removing their own second "
                                  "factor, the case the test reads, does not arise")

PERSONAL_SKIPS = {
    "tests/test_api_a_repeated_wrong_password.py::test_a_vault_given_to_a_device_or_a_temporary_credential_counts_the_"
    "same_way[a temporary credential]": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_calls.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_api_files_between_vaults.py::test_a_temporary_login_without_the_right_to_download_carries_nothing":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_group_calls.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_api_rooms.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_auditor_liveness_live.py::test_removing_their_own_second_factor_ends_the_holders_right":
        AUDITORS_KEEP_AN_AUTHENTICATOR,
    "tests/test_data_requirements_live.py::test_the_sftp_process_refuses_to_start_too": NO_SFTP_PROCESS,
    "tests/test_email_triggers.py::test_invitation_email_sent_on_mint_carries_the_link": INVITATIONS_FROM_HOST,
    "tests/test_api_account_policy.py::test_email_change_verification_gated_on_smtp": EMAIL_CHANGE_PINNED,
    "tests/test_api_vault_groups.py::test_a_temporary_credential_is_told_none_and_changes_none":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_triggers.py::test_temp_credential_issued_delivered_to_owner": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_password_origin.py::test_what_was_added_goes_with_the_password_and_the_link_is_shown_again":
        EMAIL_CHANGE_PINNED,
    "tests/test_ui_temp_creds_rights.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_activity_press.py::test_a_temporary_credential_opens_wherever_it_is_pressed":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_call_quality.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_call_quality_pages.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_call_waiting_room.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_check.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_encrypted.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_heard.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_keep_signed_in.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_phone_and_laptop.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_private.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_reconnect.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_look_in_a_call.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_case_picker_channels_note.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_missed_calls.py::test_a_missed_call_is_in_the_number_until_its_conversation_is_opened":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_missed_calls.py::test_a_declined_call_is_in_no_number": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_missed_calls.py::test_the_page_a_calls_notice_opens_shows_the_call_first": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_missed_calls.py::test_a_call_answered_while_the_page_still_opens_connects": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_missed_calls.py::test_a_call_answered_while_the_page_still_opens_is_not_hung_up_by_a_changed_look":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_access_list_of_the_open_vault.py::test_what_is_chosen_beside_a_name_goes_to_its_own_vault_or_nowhere"
    "[chromium-its vault is open-department's level]": NO_DEPARTMENT_ACCESS,
    "tests/test_ui_access_list_of_the_open_vault.py::test_what_is_chosen_beside_a_name_goes_to_its_own_vault_or_nowhere"
    "[chromium-its vault is open-remove department]": NO_DEPARTMENT_ACCESS,
    "tests/test_ui_access_list_of_the_open_vault.py::test_what_is_chosen_beside_a_name_goes_to_its_own_vault_or_nowhere"
    "[chromium-its vault is open-add department]": NO_DEPARTMENT_ACCESS,
    "tests/test_ui_access_list_of_the_open_vault.py::test_what_is_chosen_beside_a_name_goes_to_its_own_vault_or_nowhere"
    "[chromium-another vault is open-department's level]": NO_DEPARTMENT_ACCESS,
    "tests/test_ui_access_list_of_the_open_vault.py::test_what_is_chosen_beside_a_name_goes_to_its_own_vault_or_nowhere"
    "[chromium-another vault is open-remove department]": NO_DEPARTMENT_ACCESS,
    "tests/test_ui_access_list_of_the_open_vault.py::test_what_is_chosen_beside_a_name_goes_to_its_own_vault_or_nowhere"
    "[chromium-another vault is open-add department]": NO_DEPARTMENT_ACCESS,
    "tests/test_ui_access_list_of_the_open_vault.py::test_without_the_list_of_departments_those_with_access_are_shown":
        NO_DEPARTMENT_ACCESS,
    "tests/test_ui_busy_once_costs_nothing.py::test_a_question_answered_busy_once_brings_its_entries_with_the_answer"
    "[chromium-/rooms/config]": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_busy_once_costs_nothing.py::test_a_page_that_waits_for_a_busy_vault_after_a_reload_says_so"
    "[chromium-rooms-/rooms/config]": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_busy_once_costs_nothing.py::test_a_guest_lands_in_rooms_and_is_shown_nothing_else_meanwhile":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_busy_once_costs_nothing.py::test_who_has_more_than_rooms_is_back_on_the_dashboard":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_two_tabs_two_devices.py::test_a_call_rings_in_one_tab_of_each_browser_and_stops_in_all_at_once":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_two_tabs_two_devices.py::test_the_ring_goes_on_in_the_next_tab_when_the_ringing_one_is_closed":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_two_tabs_two_devices.py::test_an_accept_that_does_not_reach_the_vault_puts_the_call_back_in_every_"
    "tab": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_two_tabs_two_devices.py::test_a_call_nobody_answered_is_not_read_by_the_conversation_left_open":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_every_dialog_has_room.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_email_change.py::test_direct_email_change_when_unrestricted": EMAIL_CHANGE_PINNED,
    "tests/test_ui_chat_layout.py::test_messages_go_under_a_line_below_the_group_call_buttons":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_group_call_buttons_stay_free.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_group_calls.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_group_calls_connections.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_group_calls_encrypted.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_group_calls_screen.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_group_calls_setup.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_one_ring.py::test_open_files_put_no_line_around_a_conversation": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_page_follows_its_notice.py::test_a_tables_search_and_its_open_row_stay": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_push.py::test_a_ring_the_page_declines_or_learns_has_ended_leaves_no_ringing_notice":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_new_sound.py::test_no_sound_while_a_call_rings_or_goes_on_in_any_tab": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_new_sound.py::test_ten_messages_in_a_moment_make_one_sound": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_new_sound.py::test_the_switch_and_the_sound_to_hear_are_there_for_someone_from_outside_without_"
    "notices": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_someone_added_is_told_and_the_open_list_shows_the_room":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_someone_added_to_a_channel_is_told_its_name_and_the_maker_of_a_room_nothing":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_room_made_while_a_count_is_on_its_way_is_not_told_to_its_maker":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_slow_answer_does_not_come_over_the_room_opened_since":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_the_open_people_follow_and_a_page_being_filled_in_stays":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_room_taken_away_says_only_that_it_is_not_available": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_channel_taken_away_leaves_the_room_open": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_names_channels_and_a_role_change_around_what_is_being_written":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_room_that_closes_says_so_where_the_message_box_was": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_closed_room_looked_at_again_offers_no_new_channel": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_click_that_failed_leaves_the_page_and_what_follows_on_what_it_shows":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_only_a_change_of_what_is_on_the_page_is_told_to_someone_filling_it_in":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_what_could_not_be_read_once_is_asked_again": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_slow_room_does_not_come_over_the_list_of_every_room": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_a_new_admin_is_told_in_the_bell_which_opens_rooms": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_changes.py::test_the_address_of_a_rooms_notice_opens_rooms": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_channel_files.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_next_press.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_own_page.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_room_page_in_step.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_what_is_half_written_is_there_again": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_the_files_chosen_and_what_is_answered_stay_too":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_an_edit_thought_better_of_gives_the_half_written_message_back":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_half_written_message_goes_with_the_channel": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_half_written_message_goes_with_the_session": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_change_under_way_goes_on_as_a_change": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_room_closed_gives_back_what_was_being_written":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_message_with_a_file_is_sent_wherever_the_person_goes":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_refusal_is_said_where_the_person_is_and_the_message_is_kept":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_message_that_fails_with_its_channel_gone_from_the_page_says_so":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_refusal_on_the_page_is_not_said_twice": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_what_is_written_on_after_send_stays": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_enter_again_while_the_files_are_checked_sends_once":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_message_of_the_session_before_is_not_sent": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_file_deleted_before_trying_again_goes_up_once_more":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_file_still_there_is_not_sent_again": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_channels_file_deleted_before_it_is_sent_is_named":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_half_written_message.py::test_a_channels_file_deleted_meanwhile_is_not_tried_again":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_a_channel_renamed_under_its_question_is_asked_about_again":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_a_room_renamed_under_close_and_erase": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_a_question_after_a_rename_has_the_new_name_at_once":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_a_question_whose_names_cannot_be_read_goes_on": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_enter_in_a_channels_rename_that_changed_nothing_renames_nothing":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_the_warning_about_an_overseer_goes_by_whom_the_room_lets_in_now":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_a_room_handed_over_has_the_name_it_has_now": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_a_room_closed_since_is_not_handed_over": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_the_table_of_every_room_follows_and_goes_with_the_right":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_an_older_search_does_not_answer_the_newer_one": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_questions_name_what.py::test_a_long_name_of_one_word_stays_inside_its_question":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_answers_lost.py::test_a_conversation_that_could_not_be_read_says_so[chromium-rooms-gone]":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_answers_lost.py::test_a_conversation_that_could_not_be_read_says_so[chromium-rooms-503]":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_answers_lost.py::test_what_is_still_on_its_way_stays_unread[chromium-rooms]":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_answers_lost.py::test_what_is_sent_while_the_vault_is_away_says_so_and_goes_out_again"
    "[chromium-rooms-v1]": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_answers_lost.py::test_what_is_sent_while_the_vault_is_away_says_so_and_goes_out_again"
    "[chromium-rooms-v2]": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_answers_lost.py::test_what_is_sent_while_the_vault_is_away_says_so_and_goes_out_again"
    "[chromium-a file in a room-v1]": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_answers_lost.py::test_what_is_sent_while_the_vault_is_away_says_so_and_goes_out_again"
    "[chromium-a file in a room-v2]": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chats_hold_still.py::test_the_buttons_over_a_channel_do_not_move": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chats_hold_still.py::test_leave_is_offered_where_the_server_takes_it": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chats_hold_still.py::test_leave_comes_and_goes_with_the_role": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chats_hold_still.py::test_half_a_date_stays_when_another_field_is_saved": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_press_counts.py::test_try_again_counts_as_a_message_arrives[chromium-rooms-mouse]":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_press_counts.py::test_try_again_counts_as_a_message_arrives[chromium-rooms-space]":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_press_counts.py::test_a_press_thought_better_of_lets_the_list_be_drawn": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_press_counts.py::test_the_card_of_a_group_call_is_put_away_as_someone_joins":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_something_new.py::test_a_line_about_a_channel_names_it_and_opens_it": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_something_new.py::test_a_muted_channel_is_in_no_number_and_tells_nothing": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_something_new.py::test_a_rooms_channel_is_read_again_when_the_person_is_back":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_something_new.py::test_no_more_than_three_lines_and_each_goes_by_itself": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_rooms.py": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_rooms_turned_off.py::test_rooms_turned_on_again_are_shown_without_a_new_sign_in":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_rooms_turned_off.py::test_who_may_use_more_than_rooms_keeps_their_menu_without_rooms":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_rooms_turned_off.py::test_turning_rooms_off_says_first_how_many_people_will_see_nothing":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_rooms_turned_off.py::test_nobody_is_asked_about_where_no_one_has_only_rooms": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_rooms_turned_off.py::test_making_somebody_external_while_rooms_are_off_says_they_will_see_nothing":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_search.py::test_a_channel_found_opens_its_room_on_it": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_files.py::test_signing_out_drops_what_the_panel_held": CALLS_AND_ROOMS_PINNED,
    "tests/test_live_catch_up_live.py::test_a_redis_outage_ends_in_a_catch_up_on_every_open_page":
        ADMINISTRATION_SCREENS,
    "tests/test_live_catch_up_live.py::test_an_unplanned_close_ends_in_a_catch_up_on_every_open_page":
        ADMINISTRATION_SCREENS,
    "tests/test_ui_search.py::test_call_opens_the_conversation_and_rings": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_search.py::test_someone_from_outside_is_offered_their_rooms_channels_only": CALLS_AND_ROOMS_PINNED,
    "tests/test_api_search.py::test_a_member_finds_the_channels_of_their_room_and_no_one_else_does":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_api_search.py::test_a_person_from_outside_finds_their_rooms_channels_only": CALLS_AND_ROOMS_PINNED,
    "tests/test_api_search.py::test_the_chats_search_limit_holds_for_someone_from_outside": CALLS_AND_ROOMS_PINNED,
    "tests/test_api_search.py::test_a_temporary_credential_is_refused": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_e2e.py::test_the_temporary_credentials_empty_state_is_centered": NO_TEMPORARY_CREDENTIALS,
    "tests/test_access_changes_are_audited.py::test_a_group_grant_records_the_level_written_and_refuses_one_it_"
    "cannot_grant": NO_DEPARTMENT_ACCESS,
    "tests/test_access_changes_are_audited.py::test_revoking_group_access_is_recorded_once_and_only_when_it_happened":
        NO_DEPARTMENT_ACCESS,
    "tests/test_access_notices_live.py::test_the_department_paths_each_tell_the_owner_in_the_changes_transaction":
        NO_DEPARTMENT_ACCESS,
    "tests/test_account_change_notices_live.py::test_the_user_is_told_in_the_app[ssh key]": NO_SSH_KEYS,
    "tests/test_account_change_notices_live.py::test_a_new_password_of_ones_own_is_told_by_email_too": EMAIL_CHANGE_PINNED,
    "tests/test_activity_archive_unread_live.py::test_a_web_process_that_has_just_started_reads_and_exports_an_"
    "archived_day_at_once": PROCESS_SERVES_PEOPLE,
    "tests/test_activity_signal_live.py::test_an_administrator_hears_a_new_row_by_id_and_category_only":
        SIGNAL_AT_THE_ADMINISTRATION,
    "tests/test_activity_signal_live.py::test_an_administrator_whose_role_is_taken_away_stops_hearing_it":
        SIGNAL_AT_THE_ADMINISTRATION,
    "tests/test_activity_signal_live.py::test_the_deployment_wide_feed_no_longer_reaches_an_administrator":
        SIGNAL_AT_THE_ADMINISTRATION,
    "tests/test_activity_signal_live.py::test_a_temporary_credential_does_not_hear_another_credential_of_its_account_"
    "sign_in": NO_TEMPORARY_CREDENTIALS,
    "tests/test_activity_signal_live.py::test_nobody_but_an_administrators_own_session_hears_it":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_a_folder_that_is_gone.py::test_a_temporary_credential_cannot_tell_a_folder_it_may_not_see_from_"
    "one_that_is_not_there": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_a_folder_that_is_gone.py::test_no_other_route_tells_such_a_credential_either":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_an_upload_into_a_folder_that_is_gone.py::test_a_temporary_credential_does_not_learn_that_a_folder_"
    "outside_its_scope_is_gone": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_access_hardening.py::test_web_session_rejected_when_temp_cred_deactivated":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_account_policy.py::test_login_identifier_readiness_is_admin_only": NOT_SERVED_HERE,
    "tests/test_api_account_policy.py::test_non_admin_cannot_change_policy": NOT_SERVED_HERE,
    "tests/test_api_account_policy.py::test_partial_save_leaves_other_keys_intact": INVITES_PINNED,
    "tests/test_api_account_policy.py::test_roundtrip_core_keys": INVITES_PINNED,
    "tests/test_api_account_policy.py::test_temp_cred_admin_cannot_change_policy": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_activity_events.py::test_an_export_refuses_an_unknown_format_and_a_non_admin": NOT_SERVED_HERE,
    "tests/test_api_activity_events.py::test_only_an_administrator_reads_the_feed": NOT_SERVED_HERE,
    "tests/test_api_activity_events.py::test_names_follow_a_department_grant": NO_DEPARTMENT_ACCESS,
    "tests/test_api_activity_paging.py::test_only_an_administrator_gets_the_typeahead": NOT_SERVED_HERE,
    "tests/test_api_activity_paging.py::test_a_temporary_credential_is_found_by_its_name_even_after_it_is_deleted":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_activity_paging.py::test_the_credential_typeahead_names_state_and_expiry_but_never_the_note":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_activity_saved_searches.py::test_nobody_else_sees_or_touches_them": NOT_SERVED_HERE,
    "tests/test_api_activity_summary.py::test_only_an_administrators_own_session_reads_the_band": NOT_SERVED_HERE,
    "tests/test_api_activity_summary.py::test_who_is_online_lists_people_and_credentials_in_use":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_admin_denial_audit.py::test_nonadmin_admin_denial_is_audited": NOT_SERVED_HERE,
    "tests/test_api_admin_denial_audit.py::test_temp_admin_interactive_denial_is_audited": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_audit_coverage.py::test_a_temporary_credential_is_recorded_when_deactivated_and_deleted":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_auth.py::test_temp_credential_can_log_in": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_auth_parity.py::test_durably_revoked_session_is_denied_identically": ROUTERS_NOT_SERVED_HERE,
    "tests/test_api_auth_parity.py::test_expired_jwt_is_denied_identically": ROUTERS_NOT_SERVED_HERE,
    "tests/test_api_auth_parity.py::test_inactive_account_is_denied_identically_on_every_router":
        ROUTERS_NOT_SERVED_HERE,
    "tests/test_api_auth_parity.py::test_locked_account_is_denied_identically_on_every_router": ROUTERS_NOT_SERVED_HERE,
    "tests/test_api_auth_parity.py::test_redis_denylisted_session_is_denied_identically": ROUTERS_NOT_SERVED_HERE,
    "tests/test_api_auth_parity.py::test_active_then_deactivated_temp_session_has_router_parity":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_users.py::test_create_user_duplicate_username": ACCOUNTS_FROM_HOST,
    "tests/test_api_chat.py::test_a_temporary_credential_lists_shared_without_learning_who_sent_the_files":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_chat.py::test_a_temporary_credential_is_refused": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_chat.py::test_an_account_is_not_deleted_over_what_others_keep_in_its_main_vault":
        VAULTS_GO_WITH_THE_ACCOUNT,
    "tests/test_file_expiry_live.py::test_an_upload_link_retention_is_enforced_the_same_way": LINK_DAYS_PINNED,
    "tests/test_receiver_retention.py::test_the_owner_changes_the_retention_and_new_uploads_follow_it": LINK_DAYS_PINNED,
    "tests/test_receiver_retention.py::test_the_tag_bounds_the_change": LINK_DAYS_PINNED,
    "tests/test_receiver_retention.py::test_keeping_uploads_takes_the_deadline_off_every_file": LINK_DAYS_PINNED,
    "tests/test_receiver_retention.py::test_a_link_whose_tag_is_deactivated_can_only_be_shortened": LINK_DAYS_PINNED,
    "tests/test_receiver_retention.py::test_only_the_owner_can_change_it": LINK_DAYS_PINNED,
    "tests/test_receiver_retention.py::test_the_vault_settings_refusal_points_at_the_link": LINK_DAYS_PINNED,
    "tests/test_receiver_retention.py::test_the_details_dialog_changes_the_retention": LINK_DAYS_PINNED,
    "tests/test_api_chat.py::test_an_account_with_other_vaults_is_still_refused_naming_only_those":
        VAULTS_GO_WITH_THE_ACCOUNT,
    "tests/test_ui_temp_passcode_mint.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_vault_receipts.py::test_a_temporary_login_gets_its_own_for_the_password_and_none_for_its_passcode":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_vault_receipts.py::test_a_temporary_login_is_made_with_a_password_in_any_letters":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_upload_links.py::test_receivers_toggle_and_cap_persist": RECEIVER_CAP_PINNED,
    "tests/test_api_dashboard.py::test_active_connections_forbidden_for_non_admin": NOT_SERVED_HERE,
    "tests/test_api_dashboard.py::test_security_metrics_forbidden_for_non_admin": NOT_SERVED_HERE,
    "tests/test_api_email_confirmation_live.py::test_an_administrator_confirms_the_address_a_person_typed_and_never_"
    "their_own": NOT_SERVED_HERE,
    "tests/test_api_email_confirmation_live.py::test_an_invitation_confirms_the_address_it_carried_and_not_one_typed_"
    "at_acceptance": INVITES_PINNED,
    "tests/test_api_email_confirmation_live.py::test_an_address_typed_at_self_sign_up_is_not_confirmed": SIGNUP_PINNED,
    "tests/test_api_email_confirmation_live.py::test_the_one_time_statement_writes_on_postgresql_the_mark_the_vault_"
    "reads": INVITED_ACCOUNTS,
    "tests/test_api_email_optional.py::test_a_dotted_capital_i_cannot_create_a_twin_of_an_existing_address":
        ACCOUNTS_FROM_HOST,
    "tests/test_api_email_optional.py::test_an_explicit_null_in_the_create_body_is_accepted": ACCOUNTS_FROM_HOST,
    "tests/test_api_email_optional.py::test_a_case_variant_duplicate_is_refused": ACCOUNTS_FROM_HOST,
    "tests/test_api_email_optional.py::test_a_whitespace_padded_duplicate_is_refused": ACCOUNTS_FROM_HOST,
    "tests/test_api_email_optional.py::test_an_exact_duplicate_is_refused": ACCOUNTS_FROM_HOST,
    "tests/test_api_endpoint_denial_audit.py::test_endpoint_permission_denial_is_audited": NOT_SERVED_HERE,
    "tests/test_api_extend_expiry.py::test_a_temporary_credential_cannot_extend": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_extend_expiry.py::test_every_item_carries_its_extend_ceiling_and_a_refusal_reads_as_a_date":
        NO_SHARE_BY_LINK,
    "tests/test_api_extend_expiry.py::test_a_link_is_extended_only_while_it_could_still_be_made": RECEIVERS_PINNED,
    "tests/test_api_files.py::test_upload_session_maintenance_requires_admin": NOT_SERVED_HERE,
    "tests/test_api_files.py::test_file_password_is_a_header_not_a_url_query": NO_API_DESCRIPTION,
    "tests/test_api_get_started.py::test_only_an_administrator_reads_or_writes_it": NOT_SERVED_HERE,
    "tests/test_api_login_identifier.py::test_create_user_rejects_username_colliding_with_existing_email":
        ACCOUNTS_FROM_HOST,
    "tests/test_api_note_links.py::test_admin_note_link_endpoints_require_admin": NOT_SERVED_HERE,
    "tests/test_api_note_links.py::test_disabling_feature_is_a_redeem_kill_switch": NOTE_LINKS_PINNED,
    "tests/test_api_note_links.py::test_feature_gate_off_blocks_create": NOTE_LINKS_PINNED,
    "tests/test_api_note_links.py::test_note_link_policy_off_returns_no_tags": NOTE_LINKS_PINNED,
    "tests/test_api_onboarding_hardening.py::test_signup_rejects_pending_invited_email": SIGNUP_PINNED,
    "tests/test_api_onboarding_hardening.py::test_signup_created_by_is_null_even_when_injected": SIGNUP_PINNED,
    "tests/test_api_onboarding_hardening.py::test_signup_email_in_use_uses_generic_message": SIGNUP_PINNED,
    "tests/test_api_password_policy.py::test_policy_enforced_on_create": ACCOUNTS_FROM_HOST,
    "tests/test_api_permissions.py::test_audit_permission_exists_and_controls_own_activity": PERSON_NOT_ADMITTED,
    "tests/test_api_permissions.py::test_dashboard_toggle_is_a_real_runtime_guard": NOT_SERVED_HERE,
    "tests/test_api_permissions.py::test_non_admin_cannot_grant": NOT_SERVED_HERE,
    "tests/test_api_permissions.py::test_non_admin_cannot_list_groups": NOT_SERVED_HERE,
    "tests/test_api_permissions.py::test_temp_admin_cannot_use_permission_admin_surface": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_notifications.py::test_temp_login_notifies_owner": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_notifications.py::test_temp_session_owns_no_notifications": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_preview_render.py::test_upload_only_credential_cannot_render": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_preview_route.py::test_a_stranger_and_a_credential_without_download_are_refused":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_public_links.py::test_admin_endpoints_require_admin": NOT_SERVED_HERE,
    "tests/test_api_public_links.py::test_default_off_and_settings_flag": FILE_LINKS_PINNED,
    "tests/test_api_public_links.py::test_policy_off_returns_no_tags": FILE_LINKS_PINNED,
    "tests/test_api_public_links.py::test_temp_session_cannot_create": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_public_links_capped.py::test_a_grant_is_refused_once_the_link_is_revoked_or_the_feature_is_off"
    "[kill switch]": FILE_LINKS_PINNED,
    "tests/test_api_public_links_redeem.py::test_kill_switch_stops_redeem_and_download": FILE_LINKS_PINNED,
    "tests/test_api_rate_limit_classes.py::test_rate_limit_settings_require_interactive_admin": NOT_SERVED_HERE,
    "tests/test_api_push.py::test_a_temporary_credential_turns_no_device_on_and_may_end_the_one_it_finds":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_receiver_upload.py::test_master_switch_off_blocks_open": RECEIVERS_PINNED,
    "tests/test_api_receiver_upload_finalize.py::test_kill_switch_between_open_and_finalize": RECEIVERS_PINNED,
    "tests/test_api_receivers.py::test_admin_oversight": NOT_SERVED_HERE,
    "tests/test_api_receivers.py::test_admin_tag_crud_and_validation": NOT_SERVED_HERE,
    "tests/test_api_receivers.py::test_default_off_and_settings_flag": RECEIVERS_PINNED,
    "tests/test_api_receivers.py::test_policy_off_returns_no_tags": RECEIVERS_PINNED,
    "tests/test_api_receivers.py::test_wrapped_vault_is_policy_frozen": NO_DEPARTMENT_ACCESS,
    "tests/test_api_receivers.py::test_temp_session_cannot_create": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_resource_caps.py::test_cap_settings_report_effective_defaults": LIMITS_FROM_HOST,
    "tests/test_api_resource_caps.py::test_default_account_quota_is_50gb_for_non_admin": LIMITS_FROM_HOST,
    "tests/test_api_resource_caps.py::test_vault_count_cap_enforced_for_non_admin": LIMITS_FROM_HOST,
    "tests/test_api_resource_caps.py::test_temp_cred_cap_caps_non_admin_delegated_child": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_resource_caps.py::test_temp_cred_cap_enforced_for_non_admin": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_resource_caps.py::test_temp_cred_cap_exempts_admin_delegated_child": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_second_factor_policy.py::test_matrix_is_admin_only": NOT_SERVED_HERE,
    "tests/test_api_self_account.py::test_temp_credential_cannot_change_account": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_session_extend.py::test_a_temporary_credentials_session_is_not_extended": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_session_extend.py::test_a_temporary_credentials_session_knows_when_its_credential_ends":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_settings_policy.py::test_zero_knowledge_enabled_round_trip": ZERO_KNOWLEDGE_PINNED,
    "tests/test_ui_key_reminder.py::test_allowed_later_or_set_up_elsewhere_it_follows_with_no_request_of_its_own":
        ZERO_KNOWLEDGE_PINNED,
    "tests/test_ui_key_reminder.py::test_the_line_waits_for_a_dialog_and_lets_a_notice_go_first":
        ZERO_KNOWLEDGE_PINNED,
    "tests/test_ui_key_reminder.py::test_a_new_event_opens_the_set_up_and_then_the_event[chromium-without]":
        ZERO_KNOWLEDGE_PINNED,
    "tests/test_api_share_audience_revocation.py::test_department_removal_cuts_live_share_access": NO_SHARE_BY_LINK,
    "tests/test_api_share_authz.py::test_disabling_sharing_org_wide_cuts_existing_access": SHARING_PINNED,
    "tests/test_api_share_claim.py::test_claim_departments_audience_enforced": NO_SHARE_BY_LINK,
    "tests/test_api_share_claim.py::test_claim_refused_for_temp_session_and_sharing_off": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_share_direct_push.py::test_department_push_available_to_member": NO_SHARE_BY_LINK,
    "tests/test_api_share_direct_push.py::test_claim_by_id_temp_session_denied": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_email_change_verification.py::test_direct_email_change_allowed_when_policy_off":
        EMAIL_CHANGE_PINNED,
    "tests/test_api_email_change_verification.py::test_request_refused_when_policy_off": EMAIL_CHANGE_PINNED,
    "tests/test_api_email_change_verification.py::test_temp_credential_cannot_request_or_confirm":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_login_identifier.py::test_temp_credential_logs_in_in_every_mode": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_move_copy.py::test_replace_same_name_requires_delete_authority_on_destination":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_move_copy.py::test_scoped_temp_cannot_copy_to_the_vault_root": NO_TEMPORARY_CREDENTIALS,
    "tests/test_auth_survives_cache_outage.py::test_mints_during_a_cache_outage_do_not_500_or_orphan":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_note_link_tags.py::test_tag_management_requires_interactive_admin": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_note_links.py::test_note_link_policy_filters_by_allowlist_and_temp": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_note_links.py::test_temp_session_cannot_create": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_note_live_delivery.py::test_temp_credential_socket_gets_no_notification_nudge":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_notes.py::test_temp_session_has_no_notes": NO_TEMPORARY_CREDENTIALS,

    "tests/test_api_users.py::test_non_admin_cannot_list_users": NOT_SERVED_HERE,
    "tests/test_api_users.py::test_non_admin_cannot_create_users": NOT_SERVED_HERE,
    "tests/test_api_share_policy.py::test_share_policy_empty_when_sharing_off": SHARING_PINNED,
    "tests/test_api_share_policy.py::test_temp_session_never_creatable_and_denied_tag_crud": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_share_push_scope.py::test_admin_creator_not_department_scoped": DIRECTORY_PINNED,
    "tests/test_api_share_push_scope.py::test_push_to_out_of_department_user_rejected_under_same_department":
        DIRECTORY_PINNED,
    "tests/test_api_share_revoke.py::test_admin_can_revoke_another_users_share": MANAGES_NO_OTHERS_SHARE,
    "tests/test_api_share_revoke.py::test_revoke_idempotent_and_temp_session_denied": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_share_tags.py::test_sharing_enabled_settings_key_bool_only_and_effective": SHARING_PINNED,
    "tests/test_api_share_tags.py::test_tag_crud_requires_interactive_admin": NOT_SERVED_HERE,
    "tests/test_api_shared_with_me.py::test_shared_with_me_empty_for_temp_session": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_shared_with_me_scope.py::test_available_scan_scoped_by_audience": NO_SHARE_BY_LINK,
    "tests/test_api_shares.py::test_create_refused_when_sharing_off": SHARING_PINNED,
    "tests/test_api_shares.py::test_temp_session_cannot_create_or_list_shares": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_sign_in_pipeline_live.py::test_a_temporary_credential_sign_in_answers_as_before_and_names_the_proof"
    "": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_sign_out.py::test_a_session_that_has_ended_is_refused_without_clear_site_data":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_sign_out.py::test_a_temporary_credentials_web_session_ends_and_frees_its_slot":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_sign_out.py::test_no_other_token_of_the_account_uses_up_the_sign_out_of_its_live_session[a-temporar"
    "y-credentials]": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_signup.py::test_auth_policy_minimal_keys_and_no_leak": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_allowlist_is_exact_no_subdomains": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_denylist_blocks_domain_and_subdomain": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_domain_block_message_is_generic_across_modes": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_domain_uppercase_and_whitespace_normalized": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_email_absent_when_optional_creates_null_email": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_email_required_missing_400": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_email_required_when_login_is_email": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_email_taken_including_case_variant": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_happy_path_creates_active_plain_user": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_malformed_email_422[a@b@example.com]": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_malformed_email_422[not-an-email]": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_malformed_email_422[user@example]": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_mass_assignment_ignored": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_outcomes_are_audited": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_plus_addressing_allowed": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_rate_limited_per_username": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_short_password_422": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_unicode_idn_email_rejected_400": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_username_shape_enforced[ab-422]": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_username_shape_enforced[has<script>-422]": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_username_shape_enforced[has@sign-422]": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_username_taken": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_signup_weak_password_400": SIGNUP_PINNED,
    "tests/test_api_signup.py::test_the_restore_removes_a_key_that_was_never_set_and_saves_one_that_was": SIGNUP_PINNED,
    "tests/test_api_storage_deployment_limit.py::test_a_non_admin_cannot_read_or_change_the_deployment_limit":
        NOT_SERVED_HERE,
    "tests/test_api_storage_stats.py::test_storage_stats_require_admin": NOT_SERVED_HERE,
    "tests/test_api_temp_cred_mint_membership.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_scope_contract.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_admin_for_user_allowed_when_policy_allows": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_admin_for_user_allowed_when_target_owns_no_zk_under_deny":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_allow_default_permits_zk_in_scope": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_allow_permits_zk_for_delegated_child": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_deny_permits_unscoped_mint_when_owner_has_no_zk":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_deny_rejects_all_vaults_mint_when_owner_has_zk":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_deny_rejects_unscoped_mint_when_owner_has_zk":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_deny_rejects_zk_for_delegated_child": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_cred_zk_policy.py::test_deny_rejects_zk_in_scope_self_service": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_audit.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_mint.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_policy.py::test_policy_endpoint_temp_session": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_policy.py::test_temp_session_cannot_read_settings": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_policy.py::test_temp_session_cannot_write_settings": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_disabling_feature_blocks_redemption": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_download_with_passcode": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_expired_passcode_denied": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_multi_use_passcode_allows_repeat": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_one_time_passcode_burns_after_one_use": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_one_time_passcode_concurrent_single_success":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_passcode_denied_after_credential_revoked": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_passcode_does_not_widen_caps": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_passcode_scoped_to_its_own_vault": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_temp_passcode_redeem.py::test_wrong_passcode_increments_rate_counter": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_admin_creates_temp_cred_for_user": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_create_default_lifetime": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_create_with_custom_validity_applies_expiry": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_create_with_separate_total_lifetime": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_deactivate_then_login_fails": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_delegation_intersects_child_scope": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_delete_credential": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_download_cap_implies_see_info_not_see_files": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_id_scope_stored_and_delegation_clamps": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_legacy_unscoped_temp_cred_is_not_nav_locked": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_list_contains_new_credential": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_minting_a_temporary_credential_writes_no_copy_to_the_cache":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_note_round_trips_through_create_and_list": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_scoped_delete_cap_required": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_scoped_session_reports_effective_caps_for_action_gating":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_scoped_session_reports_mode_all_and_global_caps": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_scoped_temp_page_denied": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_scoped_temp_sees_only_granted_vaults_and_caps": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_scoped_temp_session_reports_only_permitted_nav_sections":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_see_files_still_grants_listing_when_asked": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_selected_mode_only_unresolvable_vaults_rejected": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_selected_mode_zero_vaults_with_vault_scope_rejected": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_temp_account_can_mint_creds_when_granted": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_temp_account_cannot_mint_creds_by_default": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_temp_create_requires_permission": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_temp_credential_can_list_vaults": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_temp_creds_list_does_not_leak_session_token": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_temp_creds_only_credential_needs_no_vaults": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_terminate_sessions": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_timestamps_are_js_parseable": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_tempcreds.py::test_total_lifetime_never_below_validity": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_test_email.py::test_test_email_requires_admin": NOT_SERVED_HERE,
    "tests/test_api_update_settings.py::test_update_endpoints_admin_only": NOT_SERVED_HERE,
    "tests/test_api_upload_policy.py::test_max_file_size_setting_enforced": LIMITS_FROM_HOST,
    "tests/test_api_user_preferences_activity.py::test_a_temporary_credential_cannot_change_them_for_the_account":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_user_search.py::test_directory_search_scope_validation": DIRECTORY_PINNED,
    "tests/test_api_user_search.py::test_same_department_scope_filters_search": DIRECTORY_PINNED,
    "tests/test_api_user_storage_quota.py": LIMITS_FROM_HOST,
    "tests/test_api_user_terminate_sessions.py::test_terminate_sessions_requires_admin": NOT_SERVED_HERE,
    "tests/test_api_vault_cap_denial_audit.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_vault_manager.py::test_manager_can_manage_group_access": NO_DEPARTMENT_ACCESS,
    "tests/test_api_vault_member_count.py::test_a_temporary_credential_needs_the_see_permissions_capability":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_vault_member_count.py::test_the_counts_are_the_vaults_own_member_and_department_lists":
        NO_DEPARTMENT_ACCESS,
    "tests/test_api_vault_member_count.py::test_the_member_count_does_not_depend_on_who_is_in_a_department":
        NO_DEPARTMENT_ACCESS,
    "tests/test_api_vault_size_quota.py::test_a_size_less_create_fits_under_a_ceiling_below_the_default":
        LIMITS_FROM_HOST,
    "tests/test_api_vault_size_quota.py::test_account_budget_enforced_for_non_admin": LIMITS_FROM_HOST,
    "tests/test_api_vault_size_quota.py::test_account_storage_endpoint": ADMINISTRATOR_BUDGETED,
    "tests/test_api_vault_size_quota.py::test_admin_exempt_from_account_budget": LIMITS_FROM_HOST,
    "tests/test_api_vault_size_quota.py::test_per_vault_ceiling_enforced_at_create": LIMITS_FROM_HOST,
    "tests/test_api_vault_size_quota.py::test_per_vault_ceiling_enforced_at_edit": LIMITS_FROM_HOST,
    "tests/test_api_vault_size_quota.py::test_settings_quota_validation": LIMITS_FROM_HOST,
    "tests/test_api_vault_size_quota.py::test_the_bounded_default_has_a_floor": LIMITS_FROM_HOST,
    "tests/test_api_vault_storage_grants.py::test_a_temporary_credential_cannot_spend_the_account_budget":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_vault_views.py::test_a_temporary_credential_cannot_read_the_owners_history":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_vault_views.py::test_a_temporary_credential_does_not_stamp_the_owners_history":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_websocket.py::test_a_temporary_credentials_sockets_never_take_the_places_of_its_account":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_websocket.py::test_an_accounts_temporary_credentials_hold_at_most_twenty_live_sockets_together":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_websocket.py::test_an_open_temporary_socket_is_closed_at_the_end_of_its_validity_window":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_websocket.py::test_an_open_temporary_socket_is_closed_when_its_credential_is_revoked":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_websocket.py::test_ws_revoked_temp_cred_closed": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_websocket.py::test_ws_temp_cred_isolated_from_others_activity": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_websocket.py::test_ws_temp_cred_past_validity_window_closed": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_zk_vault.py::test_standard_vault_still_allows_group_access": NO_DEPARTMENT_ACCESS,
    "tests/test_api_zk_vault.py::test_zk_enabled_flag_reflects_setting": ZERO_KNOWLEDGE_PINNED,
    "tests/test_api_zk_vault.py::test_zk_enabled_reports_must_use_zk": ZERO_KNOWLEDGE_PINNED,
    "tests/test_audit_integrity_live.py::test_the_status_is_for_administrators_only": NOT_SERVED_HERE,
    "tests/test_api_upload_replace.py::test_scoped_upload_only_cred_cannot_replace": NO_TEMPORARY_CREDENTIALS,
    "tests/test_audit_privacy_live.py::test_a_failed_sign_in_for_a_temporary_credential_names_it_on_web_and_sftp_at_eve"
    "ry_level": NO_TEMPORARY_CREDENTIALS,
    "tests/test_audit_privacy_live.py::test_a_failed_sign_in_for_an_account_names_it_on_web_and_sftp_at_every_level":
        NO_SFTP,
    "tests/test_audit_privacy_live.py::test_a_shortened_address_and_no_typed_name_on_web_and_sftp": NO_SFTP,
    "tests/test_audit_privacy_live.py::test_an_address_names_the_account_only_where_the_sign_in_method_takes_one":
        NO_SFTP,
    "tests/test_auditor_liveness_live.py::test_an_administrators_change_suspends_the_right_and_the_holder_reconfirms[ss"
    "h_key-ssh_key]": NO_SSH_KEYS,
    "tests/test_bounded_memory_transfers_live.py::test_a_file_larger_than_the_ceiling_streams_up_and_round_trips_identi"
    "cally": NO_SFTP,
    "tests/test_bounded_memory_transfers_live.py::test_two_concurrent_sftp_uploads_cannot_both_pass_one_vaults_quota":
        NO_SFTP,
    "tests/test_case_access_live.py::test_first_views_of_one_file_made_at_once_write_one_row": ROUTE_ASKED_HERE,
    "tests/test_case_access_live.py::test_refusals_are_each_recorded": PERSON_NOT_ADMITTED,
    "tests/test_case_export_live.py::test_an_export_needs_the_session_and_one_stopped_early_is_recorded":
        ROUTE_ASKED_HERE,
    "tests/test_cases_live.py::test_an_administrator_made_by_whoever_created_the_auditors_account_may_not_approve":
        MADE_ON_THE_HOST,
    "tests/test_compliance_marker_live.py::test_downgrade_blockers_write_and_name_the_marker_a_counted_row_was_left_wit"
    "hout": ADMIN_ACCESS_LISTED,
    "tests/test_copies_on_the_transfer_ceiling_live.py::test_requests_waiting_for_a_slot_hold_no_database_connection":
        METRICS_PER_PROCESS,
    "tests/test_credential_change_rule_live.py::test_a_denied_or_withdrawn_request_changes_nothing": NO_SSH_KEYS,
    "tests/test_credential_change_rule_live.py::test_a_second_change_of_every_kind_is_held_and_changes_nothing[ssh_key]"
    "": NO_SSH_KEYS,
    "tests/test_credential_change_rule_live.py::test_a_user_cannot_see_or_decide_requests": NOT_SERVED_HERE,
    "tests/test_credential_change_rule_live.py::test_an_administrator_the_requester_made_cannot_approve":
        MADE_ON_THE_HOST,
    "tests/test_credential_change_rule_live.py::test_changing_your_own_credentials_is_not_affected": NO_SSH_KEYS,
    "tests/test_credential_change_rule_live.py::test_every_kind_opens_the_window": NO_SSH_KEYS,
    "tests/test_credential_change_rule_live.py::test_who_made_or_approved_a_change_to_the_account_cannot_approve_the_ne"
    "xt": NO_SSH_KEYS,
    "tests/test_ecc_register_ratelimit_order.py::test_temp_session_register_is_refused_without_charging_the_budget":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ecc_zk_hardening.py::test_ecc_register_rejects_temp_session": NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_actions.py::test_actions_require_interactive_admin": NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_default_templates_api.py::test_default_templates_endpoint_requires_interactive_admin":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_profiles.py::test_non_admin_is_rejected": NOT_SERVED_HERE,
    "tests/test_email_profiles.py::test_temp_credential_admin_is_rejected": NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_resources.py::test_serve_is_admin_gated": NOT_SERVED_HERE,
    "tests/test_email_resources.py::test_upload_delete_require_interactive_admin": NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_send_flow.py::test_send_requires_interactive_admin": NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_templates.py::test_temp_credential_gets_interactive_admin_message": NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_templates.py::test_templates_reject_non_admin_and_temp_credential": NO_TEMPORARY_CREDENTIALS,
    "tests/test_email_triggers.py::test_invitation_without_email_reports_not_sent": INVITES_PINNED,
    "tests/test_file_info_and_sort.py::test_a_temporary_credential_is_told_no_usernames_by_the_listing_or_info":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_granted_by.py::test_a_department_grant_names_who_granted_it": NO_DEPARTMENT_ACCESS,
    "tests/test_host_operator_zk_status_live.py::test_a_force_kept_after_the_plan_dropped_zero_knowledge_refuses_no_sta"
    "ndard_vault": EXTRAS_FROM_HOST,
    "tests/test_id_scope_enforcement.py::test_chunked_resume_is_folder_aware": NO_TEMPORARY_CREDENTIALS,
    "tests/test_id_scope_enforcement.py::test_id_scope_chunked_upload_enforcement": NO_TEMPORARY_CREDENTIALS,
    "tests/test_id_scope_enforcement.py::test_id_scope_denial_is_audited": NO_TEMPORARY_CREDENTIALS,
    "tests/test_id_scope_enforcement.py::test_id_scope_no_whole_vault_aggregate_leak": NO_TEMPORARY_CREDENTIALS,
    "tests/test_id_scope_enforcement.py::test_id_scope_rename_polymorphic": NO_TEMPORARY_CREDENTIALS,
    "tests/test_id_scope_enforcement.py::test_id_scope_rest_enforcement": NO_TEMPORARY_CREDENTIALS,
    "tests/test_inflight_upload_markers_live.py::test_a_marker_shows_the_final_name_and_never_stores_it_in_cleartext":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_inflight_upload_markers_live.py::test_a_member_without_folder_read_sees_no_inflight_row":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_inflight_upload_markers_live.py::test_a_second_same_name_upload_is_refused_naming_the_member":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_inflight_upload_markers_live.py::test_breaker_open_skips_the_marker_and_still_allows_the_upload":
        NO_SFTP,
    "tests/test_inflight_upload_markers_live.py::test_a_sigkilled_client_removes_the_marker_before_the_ttl":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_invite_accept.py::test_accept_body_email_is_ascii_and_domain_gated": ADDRESS_FROM_THE_HOST,
    "tests/test_invite_accept.py::test_email_required_when_invite_has_none_and_policy_requires": ADDRESS_FROM_THE_HOST,
    "tests/test_invite_accept.py::test_email_in_use_rejected_at_accept": ADDRESS_FROM_THE_HOST,
    "tests/test_invite_accept.py::test_disabled_after_mint_is_not_acceptable": SWITCH_LEAVES_THE_HOSTS,
    "tests/test_invite_accept.py::test_accepting_an_administrators_invitation_records_who_invited":
        NO_ADMINISTRATORS_INVITATION,
    "tests/test_invite_accept.py::test_an_administrators_invitation_goes_with_its_inviter":
        NO_ADMINISTRATORS_INVITATION,
    "tests/test_invite_accept.py::test_an_administrators_invitation_left_pending_by_a_departed_inviter_is_refused":
        NO_ADMINISTRATORS_INVITATION,
    "tests/test_invites.py": INVITES_PINNED,
    "tests/test_invites_resend.py": INVITES_PINNED,
    "tests/test_host_operator_live.py::test_the_host_turns_on_the_sftp_an_administrator_turned_off": NO_SFTP,
    "tests/test_legal_holds_live.py::test_a_hold_is_refused_while_an_sftp_server_of_another_version_runs": NO_SFTP,
    "tests/test_managed_settings_live.py::test_a_user_and_no_session_are_refused": PERSON_NOT_ADMITTED,
    "tests/test_name_reveal_live.py::test_a_vault_with_a_password_is_refused_and_only_an_auditor_reveals":
        PERSON_NOT_ADMITTED,
    "tests/test_name_reveal_live.py::test_reveals_at_once_in_one_vault_tell_its_owner_once_and_all_succeed":
        ROUTE_ASKED_HERE,
    "tests/test_no_self_granted_access_live.py::test_the_owner_can_still_share": NO_DEPARTMENT_ACCESS,
    "tests/test_no_self_granted_access_live.py::test_an_admin_cannot_reach_a_shared_file_by_joining_its_department":
        NO_SHARE_BY_LINK,
    "tests/test_no_self_granted_access_live.py::test_a_share_that_has_ended_does_not_stop_the_join": NO_SHARE_BY_LINK,
    "tests/test_no_self_granted_access_live.py::test_an_admin_cannot_drop_their_own_row_to_get_their_departments_"
    "wider_access": NO_DEPARTMENT_ACCESS,
    "tests/test_operation_cancellation.py::test_temp_admin_does_not_inherit_admin_override": NO_TEMPORARY_CREDENTIALS,
    "tests/test_operation_cancellation.py::test_temp_operation_requires_exact_originating_credential":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_owner_access_live.py::test_a_temporary_credential_reads_no_owners_notices": NO_TEMPORARY_CREDENTIALS,
    "tests/test_request_body_limit_live.py::test_a_session_that_has_ended_cannot_send_a_large_body[temporary credential"
    " switched off]": NO_TEMPORARY_CREDENTIALS,
    "tests/test_request_body_limit_live.py::test_a_temporary_credential_still_uploads_above_the_anonymous_limit":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_request_body_limit_live.py::test_a_device_sync_still_works": NO_SFTP,
    "tests/test_retention_screen_live.py::test_a_user_and_no_session_are_refused": PERSON_NOT_ADMITTED,
    "tests/test_same_name_uploads_live.py::test_sftp_is_refused_while_a_browser_upload_holds_the_name":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_same_name_uploads_live.py::test_a_browser_upload_is_refused_while_sftp_holds_the_name":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_security_records_live.py::test_a_failed_sftp_password_writes_its_record": NO_SFTP,
    "tests/test_security_records_live.py::test_a_record_the_database_refuses_never_costs_the_audit_row_or_the_answer":
        NO_SFTP,
    "tests/test_sftp_policy_fails_closed_live.py::test_a_policy_that_cannot_be_checked_refuses_both_sign_ins": NO_SFTP,
    "tests/test_sftp_versions_live.py::test_the_sftp_container_records_its_version_and_keeps_it_fresh": NO_SFTP,
    "tests/test_sftp_versions_live.py::test_the_web_app_sees_every_sftp_process_on_its_version": NO_SFTP,
    "tests/test_sftp_versions_live.py::test_an_older_sftp_process_beside_it_makes_the_answer_no": NO_SFTP,
    "tests/test_sftp_versions_live.py::test_a_web_container_started_on_its_own_never_answers_that_sftp_is_off": NO_SFTP,
    "tests/test_sftp_versions_live.py::test_a_row_its_process_stopped_refreshing_counts_for_about_a_minute_only":
        NO_SFTP,
    "tests/test_password_origin_live.py::test_no_link_goes_to_an_address_changed_while_somebody_else_knew_the_"
    "password": EMAIL_CHANGE_PINNED,
    "tests/test_password_origin_live.py::test_the_earlier_address_is_told_when_the_account_moves_its_own":
        EMAIL_CHANGE_PINNED,
    "tests/test_password_reset.py::test_temp_credential_cannot_send_reset_link": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_deactivated_temp_cred_is_401_on_dashboard":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_null_scope_temp_cred_confined_to_own_subtree":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_null_scope_temp_cred_manages_its_own_children":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_scoped_temp_admin_denied_audit_and_security":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_change_role_via_user_management":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_cleanup_upload_sessions":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_create_user": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_grant_permission": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_inspect_upload_sessions":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_manage_groups": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_mint_credentials_for_user":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_plant_ssh_key_on_another_user":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_plant_ssh_key_on_own_account":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_read_user_activity": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_resolve_security_alert": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_send_test_email": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_toggle_account_state": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_cannot_update_or_delete_user": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_dashboard_stats_is_own_scoped": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_denied_active_connections": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_denied_admin_only_read_routes": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_denied_user_directory_and_audit_reads":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_admin_escalation.py::test_temp_admin_recent_events_excludes_other_users":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_scope_discipline.py::test_omitting_scope_does_not_bypass_the_delegate_gate":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_scope_discipline.py::test_one_time_credential_is_an_atomic_claim": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_scope_discipline.py::test_uma_by_id_endpoints_confine_a_scoped_delegate":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_scope_discipline.py::test_uma_create_for_user_rejects_a_temp_session":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_scope_discipline.py::test_uma_list_is_scoped_to_created_creds_for_a_delegate":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_scope_discipline.py::test_validity_window_deactivate_at_is_enforced":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_cred_scope_discipline.py::test_validity_window_enforced_per_request_on_a_live_session":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_creds_sections_live.py::test_a_finished_device_credential_shows_expired_never_active":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_creds_sections_live.py::test_a_second_user_never_sees_the_owners_device_credentials":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_creds_sections_live.py::test_the_listing_splits_shared_and_per_computer_and_names_the_device":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_session_cannot_manage_devices.py::test_a_temporary_session_cannot_manage_or_enumerate_devices":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_a_credential_cannot_manufacture_its_own_envelope_eligibility":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_change_permissions_key_release_tracks_live_manager_role":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_conflicted_parent_cannot_mint_zk_subset_but_can_mint_standard_child":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_delegated_child_cannot_inherit_or_request_zk_object_scope":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_direct_mode_old_epoch_cannot_substitute_for_inactive_current_epoch":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_direct_reader_see_files_qualifies_only_while_zk_vault_is_active":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_global_admin_manager_cap_requires_live_direct_relationship_not_key_only":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_hierarchical_key_release_tracks_live_current_teampriv_state":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_hierarchical_old_epoch_key_release_is_denied_by_live_object_conflict":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_id_scoped_change_permissions_allows_vault_wide_safe_noop":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_key_release_requires_vaults_page_for_selected_and_all_scoped_sessions":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_key_release_tracks_live_current_member_key_state":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_live_scope_change_to_zk_object_scope_denies_further_key_release":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_malformed_persisted_credential_scope_shapes_fail_closed_live":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_mixed_standard_and_zk_selection_rejects_conflicts_and_duplicates_"
    "atomically": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_new_zk_object_scoped_mint_is_rejected_atomically":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_no_key_ordinary_and_temp_reads_and_temp_identity_write_denials":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_nonqualifying_object_caps_do_not_poison_until_live_cap_becomes_"
    "qualifying": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_object_scope_conflict_poisons_other_valid_zk_when_current_wrap_is_"
    "inactive": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_one_live_zk_object_conflict_poisons_all_key_release_not_standard_access":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_policy_flip_cuts_off_authenticated_selected_all_and_legacy_sessions":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_private_blob_whole_vault_scope_and_policy_matrix":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_sql_and_json_null_are_whole_vault_but_malformed_persisted_scope_denies":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_standard_selected_grant_refuses_malformed_restriction_instead_of_"
    "widening_it": NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_temp_zk_selected_scope_fetches_opaque_identity_and_only_granted_wrap":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_wrapped_dek_capability_vault_and_legacy_compatibility_matrix":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_temp_zk_compatibility.py::test_zk_policy_denies_new_selected_all_and_unrestricted_mints":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_person_erase_live.py::test_a_user_and_no_session_are_refused": PERSON_NOT_ADMITTED,
    "tests/test_receiver_replace_link.py::test_replace_link_refuses_once_upload_links_are_switched_off":
        RECEIVERS_PINNED,
    "tests/test_recording_levels_live.py::test_a_user_who_is_not_an_administrator_is_refused": NOT_SERVED_HERE,
    "tests/test_recording_levels_live.py::test_a_save_with_the_password_writes_a_version_the_sftp_server_records_under":
        NO_SFTP,
    "tests/test_request_body_limit_live.py::test_a_signed_in_multipart_upload_is_held_to_the_largest_file":
        LIMITS_FROM_HOST,
    "tests/test_request_body_limit_live.py::test_a_signed_in_multipart_upload_is_held_to_the_single_request_cap":
        LIMITS_FROM_HOST,
    "tests/test_settings_levels_live.py::test_only_an_administrator_reads_it_or_marks_it_seen": NOT_SERVED_HERE,
    "tests/test_sign_in_lock_order_live.py::test_a_sign_in_writing_in_its_turn_and_what_ends_the_sessions_both_"
    "finish[the lock of an administrator]": SCENARIO_ON_THE_USER_SURFACE,
    "tests/test_sign_in_lock_order_live.py::test_a_sign_in_writing_in_its_turn_and_what_ends_the_sessions_both_"
    "finish[a promotion with an SFTP switch]": SCENARIO_ON_THE_USER_SURFACE,
    "tests/test_sign_in_lock_order_live.py::test_two_administrators_who_lock_or_turn_off_an_auditors_account_by_two_"
    "routes_both_finish": SCENARIO_ON_THE_USER_SURFACE,
    "tests/test_smart_lockout_live.py::test_failures_from_several_addresses_pause_every_address": NO_SFTP_CONTAINER,
    "tests/test_smart_lockout_live.py::test_an_automatic_lock_keeps_sessions_and_devices_an_administrators_lock_does_"
    "not": NO_SFTP,
    "tests/test_smart_lockout_live.py::test_sftp_sign_ins_follow_the_same_locks": NO_SSH_KEYS,
    "tests/test_smart_lockout_live.py::test_the_account_wide_lock_refuses_an_sftp_key": NO_SSH_KEYS,
    "tests/test_smart_lockout_live.py::test_a_burst_of_guesses_from_several_addresses_gets_no_more_checks_than_the_"
    "backstop": NO_SFTP,
    "tests/test_smart_lockout_live.py::test_twelve_sftp_sign_ins_at_once_with_the_right_password_all_succeed": NO_SFTP,
    "tests/test_sso_leavers_live.py::test_the_form_and_sftp_refuse_a_held_account_and_its_open_connections_go_no_"
    "further": NO_SFTP,
    "tests/test_temp_cred_admin_escalation.py::test_interactive_admin_not_blocked_by_ssh_temp_gate": NO_SSH_KEYS,
    "tests/test_temp_cred_admin_escalation.py::test_monitoring_metrics_requires_admin": NOT_SERVED_HERE,
    "tests/test_transfer_admission_live.py::test_a_multi_file_upload_takes_one_slot_for_the_whole_request":
        METRICS_PER_PROCESS,
    "tests/test_transfer_waits_live.py": METRICS_PER_PROCESS,
    "tests/test_ui_accessibility.py::test_every_main_screen_has_no_serious_finding": ADMINISTRATION_SCREENS,
    "tests/test_ui_accessibility.py::test_every_settings_page_has_no_serious_finding": ADMINISTRATION_SCREENS,
    "tests/test_ui_accounts_policy.py::test_tab_renders_with_controls_and_summary": ACCOUNT_SWITCHES_PINNED,
    "tests/test_ui_accounts_policy.py::test_sub_controls_follow_their_master_switches": ACCOUNT_SWITCHES_PINNED,
    "tests/test_ui_accounts_policy.py::test_email_change_toggle_disabled_without_smtp": EMAIL_CHANGE_PINNED,
    "tests/test_ui_accounts_policy.py::test_domain_chip_add_and_remove": ACCOUNT_SWITCHES_PINNED,
    "tests/test_ui_accounts_policy.py::test_domain_gate_stays_editable_with_self_signup_off": ACCOUNT_SWITCHES_PINNED,
    "tests/test_ui_accounts_policy.py::test_save_round_trips_through_reload": ACCOUNT_SWITCHES_PINNED,
    "tests/test_ui_accounts_policy.py::test_no_console_errors_on_the_tab": ACCOUNT_SWITCHES_PINNED,
    "tests/test_ui_activity_states.py::test_a_temporary_credential_gets_the_own_sign_in_message_and_nothing_is_asked":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_admin_nav_role_switch.py::test_a_user_after_an_administrator_on_the_same_tab_gets_no_administrator_"
    "items": ROLE_SWITCH_ON_ONE_TAB,
    "tests/test_ui_dashboard_actions.py::test_needs_attention_names_an_expiring_share_and_pending_invitations":
        NO_SHARE_BY_LINK,
    "tests/test_ui_dashboard_actions.py::test_an_expiring_share_row_leads_to_its_card_on_the_shared_by_me_tab":
        NO_SHARE_BY_LINK,
    "tests/test_ui_dashboard_actions.py::test_an_attention_row_shows_its_whole_title_on_hover": NO_SHARE_BY_LINK,
    "tests/test_ui_dashboard_system_status.py::test_scoped_temp_credential_of_an_admin_does_not_see_system_status":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_dashboard_system_status.py::test_account_switch_in_one_tab_does_not_strand_the_card":
        ROLE_SWITCH_ON_ONE_TAB,
    "tests/test_ui_dashboard_upload_links.py::test_switched_off_a_sign_in_asks_the_policy_once_and_no_link":
        RECEIVERS_PINNED,
    "tests/test_ui_dashboard_upload_links.py::test_the_next_person_on_the_tab_does_not_start_from_the_last_ones_answer":
        ROLE_SWITCH_ON_ONE_TAB,
    "tests/test_ui_e2e.py::test_temp_credential_modal_applies_chosen_validity": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_e2e.py::test_temp_credential_end_datetime_overrides_minutes": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_e2e.py::test_temp_cred_file_folder_restriction_picker": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_invite_accept.py::test_accept_page_does_not_flash_the_app_even_with_a_stale_token":
        INVITATIONS_FROM_HOST,
    "tests/test_ui_invite_accept.py::test_accept_end_to_end_lands_on_login": INVITATIONS_FROM_HOST,
    "tests/test_ui_invite_accept.py::test_the_page_offers_the_providers_the_invitation_may_be_accepted_through":
        INVITATIONS_FROM_HOST,
    "tests/test_ui_invite_resend.py::test_a_pending_invitation_can_be_sent_again_from_its_row": INVITATIONS_FROM_HOST,
    "tests/test_ui_invite_resend.py::test_an_invitation_sent_by_another_administrator_offers_revoke_but_not_send_again":
        INVITATIONS_FROM_HOST,
    "tests/test_ui_invites.py::test_invite_button_gated_on_policy": INVITATIONS_FROM_HOST,
    "tests/test_ui_invites.py::test_invite_modal_shows_link_once_and_lists_pending": INVITATIONS_FROM_HOST,
    "tests/test_ui_invites.py::test_no_console_errors_in_invite_flow": INVITATIONS_FROM_HOST,
    "tests/test_ui_layout_fits.py::test_the_invitations_table_sorts_searches_and_leaves_out_revoked":
        INVITATIONS_FROM_HOST,
    "tests/test_ui_layout_fits.py::test_the_shared_cards_keep_the_view_only_note_inside": NO_SHARE_BY_LINK,
    "tests/test_ui_method_fixes.py::test_vault_delete_from_card_works": CARD_DELETE_FOR_ADMINISTRATORS,
    "tests/test_ui_method_fixes.py::test_password_vault_delete_from_card_prompts_and_works":
        CARD_DELETE_FOR_ADMINISTRATORS,
    "tests/test_ui_nav_group_labels.py::test_scoped_temp_cred_hides_empty_group_labels": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_nav_while_deciding.py::test_a_user_who_asks_for_compliance_or_activity_meanwhile_lands_on_the_"
    "dashboard": NO_COMPLIANCE_AT_THE_WEB_ADDRESS,
    "tests/test_ui_nav_while_deciding.py::test_going_elsewhere_or_signing_out_ends_the_wait": ROLE_SWITCH_ON_ONE_TAB,
    "tests/test_ui_nav_while_deciding.py::test_a_reload_on_upload_links_comes_back_to_it_and_to_the_dashboard_once_"
    "they_are_off": RECEIVERS_PINNED,
    "tests/test_ui_note_share.py::test_public_tile_hidden_when_feature_off": NOTE_LINKS_PINNED,
    "tests/test_ui_notes.py::test_temp_session_has_no_notes_nav": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_notices_outlast_the_session.py::test_somebody_else_sees_none_of_the_notices_a_session_that_ran_out_"
    "left": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_people_chips.py": NO_SHARE_BY_LINK,
    "tests/test_ui_password_rule_on_admin_forms.py::test_create_user_shows_the_rule_and_accepts_what_it_allows":
        NO_CREATE_USER_BUTTON,
    "tests/test_ui_e2e.py::test_create_user_via_ui": NO_CREATE_USER_BUTTON,
    "tests/test_ui_phone_layout.py::test_no_section_is_wider_than_the_phone": SECTIONS_AT_TWO_ADDRESSES,
    "tests/test_ui_public_file_links.py::test_file_links_toggle_persists": FILE_LINKS_PINNED,
    "tests/test_ui_retention_hold_unread_live.py": OWN_WEB_PROCESS_SERVES_PEOPLE,
    "tests/test_ui_session_expiry_warning.py::test_a_temporary_credential_is_warned_about_its_end_and_offered_no_"
    "renewal": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_person_details.py::test_the_pages_fit_in_both_interfaces_and_themes":
        PEOPLE_AND_ADMINISTRATION_IN_ONE_TEST,
    "tests/test_ui_settings_auth_limits.py": RESTORE_CARRIES_A_PINNED_LIMIT,
    "tests/test_ui_settings_levels.py::test_one_switch_shows_the_advanced_settings_on_every_page": GENERAL_PAGE_PINNED,
    "tests/test_ui_settings_levels.py::test_locked_settings_fold_into_the_providers_list_on_their_page":
        GENERAL_PAGE_PINNED,
    "tests/test_ui_settings_levels.py::test_the_search_finds_a_setting_on_any_page_and_goes_to_it": GENERAL_PAGE_PINNED,
    "tests/test_ui_share_create.py::test_create_whole_vault_share_from_toolbar": NO_SHARE_BY_LINK,
    "tests/test_ui_share_create.py::test_create_file_share_from_row": NO_SHARE_BY_LINK,
    "tests/test_ui_shared_by_me.py::test_shared_by_me_list_kick_and_revoke": NO_SHARE_BY_LINK,
    "tests/test_ui_shared_by_me.py::test_shared_by_me_card_padding_pill_and_layout": NO_SHARE_BY_LINK,
    "tests/test_ui_shared_tab.py::test_the_claim_box_sends_a_shares_token_and_nothing_else": NO_SHARE_BY_LINK,
    "tests/test_ui_shared_tab.py::test_shared_tab_lists_opens_and_claims": NO_SHARE_BY_LINK,
    "tests/test_ui_sharing_settings.py::test_sharing_tab_renders_and_switch_round_trips": SHARING_PINNED,
    "tests/test_ui_sign_in_after_invite_or_reset.py::test_signing_in_after_accepting_an_invitation_gives_a_working_app":
        INVITATIONS_FROM_HOST,
    "tests/test_ui_tables.py::test_vault_members_show_who_granted_and_the_table_searches": NO_SHARE_BY_LINK,
    "tests/test_ui_tables.py::test_shared_cards_say_who_shared_when_and_until_when": NO_SHARE_BY_LINK,
    "tests/test_ui_compliance.py::test_the_whole_flow_in_the_browser": PEOPLE_AND_ADMINISTRATION_IN_ONE_TEST,
    "tests/test_ui_compliance.py::test_the_badge_and_the_nav_for_each_kind_of_account":
        PEOPLE_AND_ADMINISTRATION_IN_ONE_TEST,
    "tests/test_ui_dashboard_actions.py::test_quick_actions_and_stat_cards_for_an_administrator": INVITATIONS_FROM_HOST,
    "tests/test_ui_e2e.py::test_directory_search_scope_setting_persists_via_ui": DIRECTORY_PINNED,
    "tests/test_ui_e2e.py::test_settings_zero_knowledge_toggle_persists": ZERO_KNOWLEDGE_PINNED,
    "tests/test_ui_e2e.py::test_user_ssh_key_add_and_delete_via_ui": NO_SSH_KEYS,
    "tests/test_ui_extend_expiry.py::test_a_share_is_extended_from_its_card": NO_SHARE_BY_LINK,
    "tests/test_ui_extend_expiry.py::test_the_suggested_date_is_within_the_ceiling_and_the_server_accepts_it":
        NO_SHARE_BY_LINK,
    "tests/test_ui_invite_resend.py::test_the_dialog_says_how_the_invitation_goes_out": INVITATIONS_FROM_HOST,
    "tests/test_ui_tables.py::test_users_table_has_the_new_columns_sorts_and_remembers_the_sort": HAS_SIGNED_IN,
    "tests/test_ui_sign_out_replaces_the_page.py::test_a_reset_or_invitation_page_brought_back_from_the_cache_is_"
    "loaded_again_without_its_form[chromium-invitation]": INVITATIONS_FROM_HOST,
    "tests/test_ui_signup.py": ACCOUNT_SWITCHES_PINNED,
    "tests/test_ui_sftp_held_off.py": NO_SFTP,
    "tests/test_ui_ssh_key_provenance.py": NO_SSH_KEYS,
    "tests/test_ui_person_card_places.py::test_a_temporary_credentials_maker_is_the_rows": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_whats_new.py::test_a_temporary_credential_gets_neither_entry_nor_dot_nor_card":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_whats_new.py::test_your_account_opens_on_the_tab_a_highlight_is_about"
    "[chromium-your-ssh-keys-SFTP]": NO_SSH_KEYS,
    "tests/test_ui_whats_new_pointer.py::test_rooms_are_pointed_at_with_a_room_open": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_whats_new_pointer.py::test_a_message_in_the_room_that_show_me_opens_stays_unread":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_whats_new_pointer.py::test_a_call_that_rings_is_reached_and_declined_by_keyboard":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_whats_new_pointer.py::test_a_call_that_is_taken_ends_the_pointing": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_whats_new_pointer.py::test_a_press_on_the_words_leaves_the_menu_open[chromium-ssh-keys]":
        NO_SSH_KEYS,
    "tests/test_ui_whats_new_pointer.py::test_no_show_me_for_an_upload_link_where_no_type_of_link_is_theirs":
        EXTRAS_FROM_HOST,
    "tests/test_ui_skin_switch.py::test_console_nav_sections_still_work": SECTIONS_AT_TWO_ADDRESSES,
    "tests/test_ui_temp_cred_modal.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_temp_creds_sections.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_user_pages_write_no_refusals.py::test_a_users_pages_and_vault_tabs_write_no_refused_administrator_"
    "action": NO_DEPARTMENT_ACCESS,
    "tests/test_ui_user_pages_write_no_refusals.py::test_a_users_own_probe_of_an_administrator_route_is_still_recorded_"
    "once": NOT_SERVED_HERE,
    "tests/test_ui_user_settings.py::test_account_modal_hides_credentials_for_temp_credential":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_vault_card_counts.py::test_the_card_counts_the_members_and_says_member_for_one":
        NO_DEPARTMENT_ACCESS,
    "tests/test_ui_vault_size.py::test_settings_quota_display_is_honest": LIMITS_FROM_HOST,
    "tests/test_ui_vault_size_hint.py::test_scoped_temp_credential_is_never_promised_later": NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_view_only_preview.py::test_the_recipient_previews_in_the_browser_and_cannot_download":
        NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_the_owner_keeps_download_share_and_the_preview_download":
        NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_the_recipient_of_a_names_only_share_is_told_why_and_no_preview_opens":
        NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_a_refused_preview_shows_the_servers_sentence": NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_the_share_dialog_says_what_view_only_gives_under_the_chosen_tag":
        NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_a_share_made_after_the_tag_changed_keeps_what_its_maker_was_shown":
        NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_a_share_made_after_the_tag_stopped_requiring_view_only_stays_view_only":
        NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_a_share_refused_because_the_tag_changed_shows_the_tags_rules_again":
        NO_SHARE_BY_LINK,
    "tests/test_ui_view_only_preview.py::test_a_recipient_with_no_download_button_is_not_sent_a_file_the_preview_shows_"
    "nothing_of": NO_SHARE_BY_LINK,
    "tests/test_ui_widths.py::test_the_main_dialogs_stay_on_a_phone_screen": NO_CREATE_USER_BUTTON,
    "tests/test_ui_widths.py::test_a_recipients_shared_section_and_shared_vaults_fit_the_screen": NO_SHARE_BY_LINK,
    "tests/test_ui_widths.py::test_the_users_page_with_a_pending_invitation_does_not_scroll_sideways":
        INVITATIONS_FROM_HOST,
    "tests/test_ui_storage_quota.py::test_editing_a_user_quota_writes_the_override": LIMITS_FROM_HOST,
    "tests/test_ui_storage_quota.py::test_unlimited_is_a_distinct_choice_from_inherit": LIMITS_FROM_HOST,
    "tests/test_upload_session_principal.py::test_a_credential_cannot_reach_a_session_it_did_not_open":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_a_credential_can_still_run_its_own_upload": NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_the_account_owner_may_clear_but_not_finish_a_credentials_upload":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_revoking_a_credential_releases_the_uploads_it_left_open":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_a_credential_cannot_adopt_the_owners_session_by_resuming":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_the_folder_scope_check_still_runs_after_the_principal_matches":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_a_credential_cannot_exhaust_the_accounts_upload_slots":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_a_credentials_actions_are_attributed_to_it": NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_the_account_ceiling_engages": NO_TEMPORARY_CREDENTIALS,
    "tests/test_upload_session_principal.py::test_the_owner_can_tell_whose_session_is_whose": NO_TEMPORARY_CREDENTIALS,
    "tests/test_value_removal_live.py::test_a_user_and_no_session_are_refused": NOT_SERVED_HERE,
    "tests/test_web_door_refuses_device_credentials.py::test_wrong_password_is_indistinguishable_across_credential_"
    "kinds": NO_TEMPORARY_CREDENTIALS,
    "tests/test_websocket_guard_live.py::test_a_sign_in_opens_the_socket_and_the_activity_signal_still_arrives":
        SIGNAL_AT_THE_ADMINISTRATION,
    "tests/test_zk_auto_enable.py::test_zk_off_states_are_distinguishable": ZERO_KNOWLEDGE_PINNED,
    "tests/test_zk_ecc_scope.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_zk_key_proof_challenge_live.py::test_create_is_checked_as_creating_a_vault_is": ZERO_KNOWLEDGE_PINNED,
    "tests/test_zk_key_proof_challenge_live.py::test_a_temporary_credential_cannot_ask_to_set_up_or_reset":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_zk_key_proof_live.py::test_a_temporary_session_cannot_reset_a_key": NO_TEMPORARY_CREDENTIALS,
    "tests/test_zk_passphrase_change.py::test_passphrase_change_blocked_for_temp_credential": NO_TEMPORARY_CREDENTIALS,
    "tests/test_zk_unsealed_count.py::test_zk_unsealed_count_is_admin_only": NOT_SERVED_HERE,
    "tests/test_zk_vault_type_scope.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_activity_auditor_live.py::test_an_auditor_reads_the_log_but_not_the_live_views_and_is_recorded_once":
        NOT_SERVED_HERE,
    "tests/test_activity_auditor_live.py::test_an_auditors_socket_hears_the_signal_until_the_right_ends":
        SIGNAL_AT_THE_ADMINISTRATION,
    "tests/test_activity_auditor_live.py::test_a_case_selected_shows_its_names_and_a_page_fetched_again_writes_no_more":
        NOT_SERVED_HERE,
    "tests/test_activity_counts_automatic_locks_live.py::test_the_band_counts_both_kinds_of_automatic_lock":
        NO_SFTP_CONTAINER,
    "tests/test_api_second_factor_admin_routes.py::test_admin_user_manage_gates_user_routes": ACCOUNTS_FROM_HOST,
    "tests/test_api_second_factor_admin_routes.py::test_temp_credential_create_is_gated_when_opted_in":
        NO_TEMPORARY_CREDENTIALS,
    # The page offers no way in to temporary credentials where they are not offered (services.temp_credentials).
    "tests/test_ui_temp_cred_zk_policy.py": NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_deleting_many_files.py::test_a_credential_for_one_folder_deletes_only_there":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_api_deleting_many_files.py::test_a_credential_that_may_not_delete_deletes_nothing":
        NO_TEMPORARY_CREDENTIALS,
    "tests/test_ui_calls_page_of_before.py::test_starting_a_call_says_what_to_do_and_rings_nobody":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_page_of_before.py::test_answering_a_call_says_what_to_do_and_the_caller_is_told":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_calls_page_of_before.py::test_starting_and_joining_a_group_call_says_what_to_do_and_the_others_"
    "go_on":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_fewer_questions.py::test_somebody_with_the_rooms_alone_is_asked_nothing_for_a_dashboard":
        CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_message_button.py::test_a_rooms_channel_has_the_button_too": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_chat_message_button.py::test_a_closed_room_offers_only_what_still_works": CALLS_AND_ROOMS_PINNED,
    "tests/test_ui_side_menu_stands_still.py::test_a_temporary_login_sees_no_entry_before_its_pages_are_known":
        NO_TEMPORARY_CREDENTIALS,
}


def personal_skip_reason(item):
    """Why ``item`` skips on a deployment whose web address serves people alone, or None when it runs there."""
    if item.get_closest_marker("sftp") is not None:
        return NO_SFTP
    return _listed(PERSONAL_SKIPS, item)


def _listed(table, item):
    """What ``table`` holds for ``item``, the narrowest entry first: its test with this parameter, its test (every
    parameter), its file; None when none of them is listed."""
    path, sep, name = item.nodeid.partition("::")
    test = path.replace("\\", "/") + sep + name                     # a parameter's own backslashes are kept
    bare = test.split("[", 1)[0]                                     # without its parameters
    for key in (test, bare, bare.split("::", 1)[0]):
        if key in table:
            return table[key]
    return None


# The browser tests of the administration's own pages. On such a deployment those pages are served at the
# administration's address alone, so there the test's browser opens that address (VAULT_ADMIN_SURFACE_URL) in
# place of the web address; every other browser test opens the web address, as everywhere. Listed as
# PERSONAL_SKIPS is (by file, by test or by one parameter of a test), each with the page it is about; a test of a
# listed file whose own entry is None is about what a person sees, and opens the web address.
ADMINISTRATION_PAGES = {
    "tests/test_ui_a_click_beside_keeps_what_was_typed.py::test_a_click_beside_a_dialog_with_something_in_it_does_"
    "nothing[chromium-a new case, a vault picked]": "Compliance",
    "tests/test_ui_a_click_beside_keeps_what_was_typed.py::test_a_click_beside_a_dialog_with_something_in_it_does_"
    "nothing[chromium-a legal hold, its reason]": "Compliance",
    "tests/test_ui_a_click_beside_keeps_what_was_typed.py::test_a_click_beside_a_dialog_with_something_in_it_does_"
    "nothing[chromium-a legal hold, a vault picked]": "Compliance",
    "tests/test_ui_a_click_beside_keeps_what_was_typed.py::test_a_click_beside_a_dialog_with_something_in_it_does_"
    "nothing[chromium-an auditor proposed]": "Compliance",
    "tests/test_ui_a_click_beside_keeps_what_was_typed.py::test_a_click_beside_a_dialog_with_something_in_it_does_"
    "nothing[chromium-people for a department]": "Users, Departments",
    "tests/test_ui_a_click_beside_keeps_what_was_typed.py::test_a_click_beside_a_dialog_with_something_in_it_does_"
    "nothing[chromium-a department's colour]": "Users, Departments",
    "tests/test_ui_a_click_beside_keeps_what_was_typed.py::test_a_click_beside_a_dialog_with_something_in_it_does_"
    "nothing[chromium-departments from a template]": "Users, Departments",
    "tests/test_ui_a_chosen_entry_closes_the_menu.py::test_every_entry_of_a_phones_side_menu_closes_it":
        "the administrators' sidebar items",
    "tests/test_ui_accounts_policy.py": "Settings, Accounts and access",
    "tests/test_ui_activity.py": "Activity",
    "tests/test_ui_activity.py::test_the_activity_page_is_for_administrators_only": None,
    "tests/test_ui_activity_archive.py": "Activity",
    "tests/test_ui_activity_band.py": "Activity",
    "tests/test_ui_activity_case_unlock.py": "Activity, a case",
    "tests/test_ui_activity_deleted_accounts.py": "Activity",
    "tests/test_ui_activity_event_time.py": "Activity",
    "tests/test_ui_activity_integrity_strip.py": "Activity",
    "tests/test_ui_activity_list.py": "Activity",
    "tests/test_ui_activity_live.py": "Activity",
    "tests/test_ui_activity_press.py": "Activity",
    "tests/test_ui_activity_saved.py": "Activity",
    "tests/test_ui_activity_sign_out.py": "Activity",
    "tests/test_ui_activity_states.py": "Activity",
    "tests/test_ui_activity_unlock.py": "Activity",
    "tests/test_ui_admin_nav_role_switch.py": "the administrators' sidebar items",
    "tests/test_ui_case_chats.py": "Compliance, a case of chats",
    "tests/test_ui_case_export_download.py": "Compliance, a case export",
    "tests/test_ui_chat.py::test_an_administrator_has_a_chat_tab_in_settings": "Settings, Chat",
    "tests/test_ui_compliance.py": "Compliance",
    "tests/test_ui_compliance_sign_out.py": "Compliance",
    "tests/test_ui_compliance_step_ups.py": "Compliance",
    "tests/test_ui_credential_requests.py": "Users, credential requests",
    "tests/test_ui_decoys.py": "Settings, Activity and records",
    "tests/test_ui_email_actions.py": "Settings, Email",
    "tests/test_ui_email_load_from.py": "Settings, Email",
    "tests/test_ui_email_templates.py": "Settings, Email",
    "tests/test_ui_invites.py": "Users, invitations",
    "tests/test_ui_log_access.py": "Settings, Log access",
    "tests/test_ui_log_access_lists_served_components.py": "Settings, Log access",
    "tests/test_ui_log_token_usage.py": "Settings, Log access",
    "tests/test_ui_notice_targets_live.py": "Settings",
    "tests/test_ui_password_origin.py": "Users",
    "tests/test_ui_an_administrators_address_waits.py::test_the_users_page_says_so_and_asks_first": "Users",
    "tests/test_ui_password_policy_save.py": "Settings, Password policy",
    "tests/test_ui_password_rule_on_admin_forms.py": "Users",
    "tests/test_ui_person_erase.py": "Settings, erase a person",
    "tests/test_ui_picker_search.py": "Groups and Settings, Email",
    "tests/test_ui_recording_levels.py": "Settings, Activity and records",
    "tests/test_ui_retention.py": "Settings, Activity and records",
    "tests/test_ui_page_follows_its_notice.py::test_an_administrators_menu_counts_the_requests_that_wait_for_them":
        "Users, credential requests",
    "tests/test_ui_person_card_places.py::test_an_administrators_pages": "Users, Groups and Activity",
    "tests/test_ui_person_card_places.py::test_the_online_list_of_activity": "Activity",
    "tests/test_ui_person_card_places.py::test_changes_waiting_for_approval_name_two_people": "Users",
    "tests/test_ui_person_card_places.py::test_what_an_administrator_changes_is_on_the_next_card": "Users",
    "tests/test_ui_person_details.py::test_an_administrator_writes_them_and_finds_by_the_name": "Users",
    "tests/test_ui_profile_photo.py::test_the_switch_on_accounts_and_access_hides_every_photo_and_shows_them_again":
        "Settings, Accounts and access, and Users",
    "tests/test_ui_profile_photo.py::test_an_administrator_removes_a_photo_on_the_users_page": "Users",
    "tests/test_ui_profile_photo.py::test_an_administrator_who_removes_their_own_there_sees_it_gone_from_the_menu":
        "Users",
    "tests/test_ui_second_factor_departments.py": "Settings, Security",
    "tests/test_ui_settings_levels.py": "Settings",
    "tests/test_ui_settings_load_before_save.py": "Settings",
    "tests/test_ui_settings_mfa.py": "Settings, Second factor",
    "tests/test_ui_settings_pages.py": "Settings",
    "tests/test_ui_settings_two_administrators.py": "Settings",
    "tests/test_ui_sharing_settings.py": "Settings, Sharing",
    "tests/test_ui_signin_settings.py": "Settings, Sign-in methods",
    "tests/test_ui_sso_settings.py": "Settings, Sign-in methods",
    "tests/test_ui_temp_passcode_settings.py": "Settings",
    "tests/test_ui_update_check.py": "Settings, General",
    "tests/test_ui_users_paging.py": "Users",
    "tests/test_ui_users_sort.py": "Users",
    "tests/test_ui_value_removal.py": "Settings, Activity and records",
    "tests/test_ui_zk_idle_lock.py": "Settings, Zero-knowledge vaults",
    "tests/test_ui_zk_rekey_notice.py::test_a_key_holder_removing_themselves_never_rotates":
        "A vault's members, by an administrator who removes their own access",
    "tests/test_ui_app_socket.py::test_the_live_monitor_and_the_settings_audit_log_are_gone":
        "the administrators' sidebar items",
    "tests/test_ui_branding.py::test_admin_branding_editor_saves_live": "Settings, Branding",
    "tests/test_ui_branding.py::test_admin_uploads_logo_via_form": "Settings, Branding",
    "tests/test_ui_admin_nav_role_switch.py::test_a_saved_settings_view_restores_the_dashboard_for_a_user": None,
    "tests/test_ui_admin_nav_role_switch.py::test_a_hidden_item_is_refused_when_scripted": None,
    "tests/test_ui_compliance_sign_out.py::test_the_owners_page_and_receipts_are_gone_for_the_next_person_on_the_tab":
        None,
    "tests/test_ui_compliance_sign_out.py::test_a_password_asked_on_access_to_my_vaults_and_left_open_takes_nothing_of_"
    "the_next_person": None,
    "tests/test_ui_dashboard_actions.py::test_the_get_started_checklist_ticks_what_is_recorded_and_can_be_dismissed":
        "the administrator's dashboard",
    "tests/test_ui_dashboard_actions.py::test_get_started_opens_the_settings_page_of_its_item":
        "the administrator's dashboard",
    "tests/test_ui_dashboard_summary.py::test_the_dashboard_counts_the_accounts_without_loading_them":
        "the administrator's dashboard",
    "tests/test_ui_dashboard_system_status.py::test_admin_sees_system_status_populated":
        "the administrator's dashboard",
    "tests/test_ui_dashboard_system_status.py::test_admin_sees_whether_leak_detection_runs_and_why_not":
        "the administrator's dashboard",
    "tests/test_ui_department_mappings_live.py": "Users, Departments",
    "tests/test_ui_department_members.py": "Users, Departments",
    "tests/test_ui_e2e.py::test_settings_sftp_temp_cred_group_picker": "Settings, SFTP and encryption",
    "tests/test_ui_e2e.py::test_settings_sftp_group_picker_remove_persists": "Settings, SFTP and encryption",
    "tests/test_ui_e2e.py::test_settings_sftp_policy_survives_groups_fetch_failure": "Settings, SFTP and encryption",
    "tests/test_ui_e2e.py::test_user_sftp_password_auth_toggle_via_ui": "Users",
    "tests/test_ui_e2e.py::test_user_sftp_enabled_toggle_via_ui": "Users",
    "tests/test_ui_email_confirmation.py::test_an_administrator_confirms_on_the_users_page_an_address_a_person_typed":
        "Users",
    "tests/test_ui_group_templates.py": "Users, Departments",
    "tests/test_ui_invite_resend.py": "Users, Invitations",
    "tests/test_ui_layout_fits.py::test_recent_events_name_people_with_a_chip_and_a_time":
        "the administrator's dashboard",
    "tests/test_ui_layout_fits.py::test_a_sort_on_a_time_column_is_kept_by_its_id_across_a_redraw": "Users",
    "tests/test_ui_layout_fits.py::test_each_admin_link_tables_revoke_is_inside_its_scroll_box":
        "Settings, Public links",
    "tests/test_ui_log_sink_note.py": "Settings, Log access",
    "tests/test_ui_login_guard.py::test_no_console_errors_toggling_login_identifier": "Settings, Accounts and access",
    "tests/test_ui_method_fixes.py::test_terminate_user_sessions_button_renders_and_works": "Users",
    "tests/test_ui_method_fixes.py::test_user_edit_saves": "Users",
    "tests/test_ui_nav_group_labels.py::test_admin_keeps_all_nav_group_labels": "the administrators' sidebar items",
    "tests/test_ui_nav_while_deciding.py": "Compliance and Activity",
    "tests/test_ui_not_known_is_not_none.py::test_a_list_that_did_not_come_says_so_and_is_asked_again":
        "Users, Departments, and Settings",
    "tests/test_ui_not_known_is_not_none.py::test_a_busy_list_says_it_is_still_coming_and_comes": "Settings, Sharing",
    "tests/test_ui_not_known_is_not_none.py::test_an_auditors_open_cases_that_did_not_come_are_not_none": "Compliance",
    "tests/test_ui_the_keyboard_after_a_dialog.py::test_a_dialog_opened_from_a_row_gives_the_keyboard_to_that_button_"
    "of_the_row_drawn_anew": "Users",
    "tests/test_ui_the_keyboard_after_a_dialog.py::test_the_list_drawn_anew_before_the_dialog_is_there": "Users",
    "tests/test_ui_the_keyboard_after_a_dialog.py::test_a_dialog_whose_row_is_gone_leaves_the_keyboard_on_the_list":
        "Users",
    "tests/test_ui_note_link_admin.py": "Settings, Note links",
    "tests/test_ui_note_link_tag_picker.py": "Settings, Note links",
    "tests/test_ui_note_shared_section.py::test_admin_all_links_table_revokes_any_users_link": "Settings, Note links",
    "tests/test_ui_storage_quota.py::test_deployment_limit_shows_its_ceiling_and_usage": "Settings, Storage",
    "tests/test_ui_storage_quota.py::test_saving_a_deployment_limit_takes_effect": "Settings, Storage",
    "tests/test_ui_storage_quota.py::test_clearing_the_field_returns_to_the_deployment_maximum": "Settings, Storage",
    "tests/test_ui_storage_quota.py::test_the_storage_statistics_report_allocation_separately": "Settings, Storage",
    "tests/test_ui_tables.py::test_link_tables_have_created_and_last_used_and_sort": "Settings, Public links",
    "tests/test_ui_upload_links.py::test_receivers_toggle_and_cap_persist": "Settings, Upload links",
    "tests/test_ui_upload_links.py::test_receiver_tag_editor_persists_with_mb_conversion": "Settings, Upload links",
    "tests/test_ui_upload_links.py::test_admin_receivers_oversight_present": "Settings, Upload links",
    "tests/test_ui_extend_expiry.py::test_an_administrator_extends_a_persons_upload_link_from_the_settings_list":
        "Settings, Upload links",
    "tests/test_ui_vault_password_remember.py::test_org_floor_card_round_trips": "Settings, Vault passwords",
    "tests/test_ui_vault_size.py::test_settings_quota_display_is_honest": "Settings, Storage",
    "tests/test_ui_public_file_links.py": "Settings, Public file links",
    "tests/test_ui_public_link_card.py": "Settings, Public links",
    "tests/test_ui_storage_panel.py": "Settings, Storage",
    "tests/test_ui_storage_kept.py": "Settings, Storage",
    "tests/test_ui_test_email.py": "Settings, Email",
    "tests/test_ui_settings_plan_zk.py": "Settings, SFTP and encryption",
    "tests/test_ui_sign_out_replaces_the_page.py::test_back_after_a_sign_out_shows_nothing_of_the_person": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_back_after_a_sign_out_opens_nothing_of_the_person_for_the_next_"
    "administrator": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_a_copied_link_to_an_activity_search_opens_after_the_sign_in_and_"
    "leaves_the_address_meanwhile": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_back_and_forward_after_the_next_administrator_signed_in_bring_"
    "back_no_earlier_search": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_a_search_on_an_entry_this_page_did_not_write_leaves_the_address_"
    "while_signed_in": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_a_copied_link_opens_after_a_sign_in_that_reloads_for_the_"
    "accounts_saved_look": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_a_copied_link_opens_after_a_two_factor_sign_in": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_a_copied_link_pasted_into_the_sign_in_screen_opens_after_the_"
    "sign_in": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_a_link_in_a_browser_that_says_nothing_of_how_the_address_moved"
    "[chromium-tapped]": "Activity",
    "tests/test_ui_sign_out_replaces_the_page.py::test_an_answer_that_comes_after_the_sign_out_does_nothing_on_the_"
    "page": "Settings",
    "tests/test_ui_what_the_browser_remembers.py::test_nobody_elses_name_is_kept_from_the_administrators_forms":
        "Users",
    "tests/test_ui_whats_new_pointer.py::test_the_advanced_settings_are_hidden_again_unless_the_setting_was_used":
        "Settings",
    "tests/test_ui_whats_new_pointer.py::test_on_a_low_window_the_words_leave_a_settings_name_in_sight": "Settings",
    "tests/test_ui_whats_new_pointer.py::test_a_page_that_scrolls_by_itself_keeps_the_thing_and_who_scrolls_is_left_"
    "alone": "Settings",
    "tests/test_ui_sso_admin_requests.py": "Users",
    "tests/test_ui_users_sign_in_pause.py": "Users",
    "tests/test_ui_widths.py::test_every_settings_page_fits_the_screen": "Settings",
    "tests/test_ui_whats_new.py::test_show_me_goes_to_every_place_and_back[chromium-v1-light-desktop-administrators]":
        "Settings",
    "tests/test_ui_whats_new.py::test_show_me_goes_to_every_place_and_back[chromium-v1-dark-390-administrators]":
        "Settings",
    "tests/test_ui_whats_new.py::test_show_me_goes_to_every_place_and_back[chromium-v2-dark-desktop-administrators]":
        "Settings",
    "tests/test_ui_whats_new.py::test_show_me_goes_to_every_place_and_back[chromium-v2-light-375-administrators]":
        "Settings",
    "tests/test_ui_activity_stays_put.py": "Activity",
    "tests/test_ui_case_calendars.py": "Compliance, a case of calendars",
    "tests/test_ui_fewer_questions.py::test_who_is_online_is_asked_for_only_while_their_list_is_open": "Activity",
    "tests/test_ui_kept_for_the_person.py::test_what_is_typed_before_the_settings_come_is_kept": "Settings",
    "tests/test_ui_kept_for_the_person.py::test_a_change_after_the_settings_came_is_not_put_back_at_the_next_visit":
        "Settings",
    "tests/test_ui_no_addresses.py": "Settings and Activity",
    "tests/test_ui_nothing_covers_another.py::test_what_a_tag_allows_stays_clear_of_its_buttons": "Settings, Sharing",
    "tests/test_ui_people_everywhere.py::test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_"
    "keys[chromium-who may use a share tag]": "Settings, Sharing",
    "tests/test_ui_people_everywhere.py::test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_"
    "keys[chromium-who may not use a share tag]": "Settings, Sharing",
    "tests/test_ui_people_everywhere.py::test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_"
    "keys[chromium-a test email]": "Settings, Email",
    "tests/test_ui_people_everywhere.py::test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_"
    "keys[chromium-an email to people]": "Settings, Email",
    "tests/test_ui_people_everywhere.py::test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_"
    "keys[chromium-the activity of a person]": "Activity",
    "tests/test_ui_people_everywhere.py::test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_"
    "keys[chromium-a case about somebody]": "Compliance",
    "tests/test_ui_people_everywhere.py::test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_"
    "keys[chromium-a new auditor]": "Compliance",
    "tests/test_ui_people_everywhere.py::test_a_look_at_a_card_leaves_the_activity_filter_as_it_is": "Activity",
    # The menu with the administration's own entries in it, which stand below those that come late.
    "tests/test_ui_side_menu_stands_still.py": "Users and Settings, in the side menu",
    "tests/test_ui_side_menu_stands_still.py::test_rights_that_come_late_come_into_their_rows": None,
    "tests/test_ui_side_menu_stands_still.py::test_the_offer_of_a_passkey_waits_until_the_pointer_has_left_the_menu":
        None,
    "tests/test_ui_side_menu_stands_still.py::test_somebody_from_outside_sees_no_entry_before_the_rooms_have_answered":
        None,
}


def opens_at_the_administration(item) -> bool:
    """Whether the browser of ``item`` opens the administration's address: on a deployment whose web address
    serves people alone, for a test listed in ADMINISTRATION_PAGES."""
    return (deployment_kind() == PERSONAL and bool(ADMIN_SURFACE_URL)
            and bool(_listed(ADMINISTRATION_PAGES, item)))


# Settings a test saves back together with a value the profile pins otherwise (zero_knowledge_enabled off). On such a
# deployment that save is refused whole, so what the test had set stays for every test after it (a force to
# zero-knowledge, then the vault type no one may choose). For the tests listed (by file or by test, as PERSONAL_SKIPS
# is), the keys named are read before the test and saved again after it, as they were, by the administrator. Each
# key names the value the app reads when it was never saved (null on a new deployment), which is what is saved back
# then: a save takes no null for these (the groups must be a list).
SETTINGS_PUT_BACK = {
    "tests/test_api_zk_vault.py": {"force_zero_knowledge": False, "standard_vault_allowed_groups": []},
    "tests/test_ui_e2e.py": {"force_zero_knowledge": False, "standard_vault_allowed_groups": []},
}


def put_back_settings(item, administrator, on_teardown):
    """Read the SETTINGS_PUT_BACK keys of ``item`` now, and save them again as they were once it ends
    (``on_teardown``), when they changed; nothing for a test not listed. A key never saved is read, and saved
    back, as the value the app reads for it then. A put-back that fails stops the session (put_back_or_stop)."""
    keys = _listed(SETTINGS_PUT_BACK, item)
    if not keys:
        return

    def read():
        answer = administrator.get("/settings")
        answer.raise_for_status()
        stored = answer.json()
        return {key: unset if stored.get(key) is None else stored.get(key) for key, unset in keys.items()}
    kept = read()

    def back():
        if read() != kept:
            put_back_or_stop(administrator, kept, f"The settings {', '.join(sorted(kept))}")
    on_teardown(back)


# Files of ADMINISTRATION_PAGES whose tests make their browser context themselves, from the BASE_URL they import:
# there it names the administration's address while such a test runs (they use it for nothing else).
OWN_BROWSER_CONTEXT = {"tests/test_ui_activity_case_unlock.py", "tests/test_ui_activity_stays_put.py",
                       "tests/test_ui_case_calendars.py", "tests/test_ui_case_chats.py",
                       "tests/test_ui_case_export_download.py", "tests/test_ui_compliance.py",
                       "tests/test_ui_page_follows_its_notice.py", "tests/test_ui_settings_two_administrators.py",
                       "tests/test_ui_what_the_browser_remembers.py", "tests/test_ui_zk_rekey_notice.py"}


def place_the_browser(item, on_teardown=None):
    """Give ``item``'s browser the administration's address as its base when it opens there; pytest-playwright reads
    the marker as it makes the test's browser context, and a test of OWN_BROWSER_CONTEXT reads its module's
    BASE_URL (given back through ``on_teardown``). Nothing changes for any other test."""
    if not opens_at_the_administration(item):
        return
    item.add_marker(pytest.mark.browser_context_args(base_url=ADMIN_SURFACE_URL))
    module = getattr(item, "module", None)
    if item.nodeid.split("::", 1)[0].replace("\\", "/") in OWN_BROWSER_CONTEXT and module is not None:
        module.BASE_URL = ADMIN_SURFACE_URL
        on_teardown(lambda: setattr(module, "BASE_URL", BASE_URL))


class _AdministrationClient(ApiClient):
    """A client of the web address (its owner), at the administration's own address. Sends no X-Forwarded-For: where
    the administration may be reached from is judged on the address a request comes from, and a made-up one is not
    the test host's. A person it needs (a second administrator to answer a step-up) is made by its owner."""

    def __init__(self, owner, renew_before_expiry=False):
        super().__init__(owner.admin_url, renew_before_expiry=renew_before_expiry)
        self.session.headers.pop("X-Forwarded-For", None)
        self.admin_url = owner.admin_url
        self.owner = owner

    @property
    def answers_mail_relay_step_up(self):
        """As its owner does: a test that turns the answering off on its client turns it off here too."""
        return self.owner.answers_mail_relay_step_up

    def clone_anonymous(self) -> "ApiClient":
        other = ApiClient(self.base_url)
        other.session.headers.pop("X-Forwarded-For", None)
        return other

    def _signed_in_beside(self, username, password):
        """Signed in here, through the set-up of an authenticator the administration asks for (sign_in)."""
        person = ApiClient()
        person.admin_url = self.admin_url
        second = _AdministrationClient(person)
        assert second.sign_in(username, password), "the second administrator was not signed in at the administration"
        return second

    def _answered(self, verb, path, timeout, kw):
        """As a client of the web address answers, from the administration as it runs now. A test that restarts the
        web container closes the administration (a run never outlives the launcher, which never starts one again by
        itself) and ends its sessions: a request it cannot reach then opens it again from the host, as its operator
        does, and is sent once more (reopen_the_administration). A client signed in to an earlier run signs in again
        first. A request the administration refuses, or one it cannot reach while it runs, reaches the test as it
        came."""
        return self._reaching(lambda: super(_AdministrationClient, self)._answered(verb, path, timeout, kw))

    def get(self, path, **kw):
        return self._reaching(lambda: super(_AdministrationClient, self).get(path, **kw))

    def _reaching(self, send):
        if self._credentials and self._run_signed_in != _ADMINISTRATION_RUNS["opened"]:
            self._sign_in_again()
        try:
            return send()
        except requests.ConnectionError:
            if not reopen_the_administration(self.base_url):
                raise
        if self._credentials:
            self._sign_in_again()
        return send()

    _run_signed_in = 0

    def _sign_in_again(self):
        held = self.owner._second_factor
        self.sign_in(*self._credentials, recovery_codes=held[2] if held else None)

    def sign_in(self, username, password, recovery_codes=None) -> bool:
        """Sign in here as ``username``; where a second factor is asked for, with the next of ``recovery_codes``
        (spent; replaced first when few are left: ApiClient.a_code_of_the_suites_own). An account that holds no
        authenticator is asked to set one up after its password: it does, as its owner would, and finishes the
        sign-in with it. It keeps it, as the app has it keep it, and the suite gives its codes from then on, here and
        at the web address (authenticator_of_the_suites). False when the sign-in is refused (401 or 403), or a second
        factor is asked for and there is no code to give, or a step of the set-up is refused."""
        def asked():
            return self.session.post(f"{self.base_url}/auth/login", json={"username": username, "password": password},
                                     timeout=15)
        counted = sign_in_entries()
        try:
            r = asked()
        except requests.ConnectionError:
            if not reopen_the_administration(self.base_url):    # see _answered
                raise
            r = asked()
        if r.status_code in (401, 403):
            give_back_a_refused_sign_in(counted)
            return False
        r.raise_for_status()
        body = r.json()
        kept = authenticator_of_the_suites(username)
        if body.get("second_factor_required") and body.get("enrollment_required"):
            body = self._set_up_at_the_held_sign_in(username, password, body)
            if body is None:
                return False
        elif body.get("second_factor_required") and kept is not None:
            body = self._with_the_suites_code(username, body)
        elif body.get("second_factor_required"):
            if not recovery_codes:
                return False
            r = self.session.post(f"{self.base_url}/auth/second-factor/verify", timeout=15,
                                  headers={"Authorization": f"Bearer {body['pre_auth_token']}"},
                                  json={"method": "recovery", "code": self.owner.a_code_of_the_suites_own(
                                      recovery_codes)})
            r.raise_for_status()
            body = r.json()
        self.token = body["access_token"]
        self.user = self.signed_in_with(body)
        self._credentials = (username, password)
        self._run_signed_in = _ADMINISTRATION_RUNS["opened"]
        self.session.headers.update({"Authorization": f"Bearer {self.token}"})
        kept = authenticator_of_the_suites(username)
        if kept is not None:
            self.owner._second_factor = (username, password, kept[1])
            self._keep_codes_up(kept[1])
        return True

    def _set_up_at_the_held_sign_in(self, username, password, held):
        """The authenticator's set-up the administration asks of an account that holds none, at the sign-in
        ``held`` (its answer to the password): the set-up's three requests, as the page sends them. The answer that
        finishes the sign-in, or None when a step is refused. The authenticator is the suite's to give from then on."""
        from _sf_helpers import totp
        bearer = {"Authorization": f"Bearer {held['pre_auth_token']}"}
        started = self.session.post(f"{self.base_url}/users/me/second-factor/totp/enroll", headers=bearer,
                                    json={"current_password": password}, timeout=15)
        if started.status_code != 200:
            return None
        confirmed = self.session.post(f"{self.base_url}/users/me/second-factor/totp/confirm", headers=bearer,
                                      json={"code": totp(started.json()["secret"])}, timeout=15)
        if confirmed.status_code != 200:
            return None
        done = self.session.post(f"{self.base_url}/users/me/second-factor/recovery/acknowledge", headers=bearer,
                                 timeout=15)
        if done.status_code != 200 or not (done.json().get("access_token") or done.json().get("session")):
            return None
        self.finishing_answer = done
        _AUTHENTICATORS[username] = (started.json()["secret"], list(confirmed.json().get("recovery_codes") or []))
        return done.json()

    def create_user(self, *args, **kwargs):
        return self.owner.create_user(*args, **kwargs)

    def delete_user(self, user_id):
        return self.owner.delete_user(user_id)


_AUTHENTICATORS = {}            # username -> (the seed, the recovery codes left) of what the suite set up for it


def authenticator_of_the_suites(username):
    """(the seed, the recovery codes left) of the authenticator the suite set up for ``username`` at its first sign-in
    to the administration on demand, or None: for every account on every other deployment, and for one whose
    authenticator a test took over."""
    return _AUTHENTICATORS.get(username)


def new_codes_from_the_host(username) -> list:
    """New recovery codes of ``username``, whose authenticator the suite set up, put in the place of those it has as
    the app makes them, inside the stack's web container: with no request, so no limit a test has used up refuses
    it, and nothing is recorded or sent that a test may count."""
    from _account_change_helpers import in_api_container
    made = in_api_container(
        "import json\n"
        "from app.core import second_factor as sf\n"
        "from app.core.database import get_db_context\n"
        "from app.core.models import SecondFactorRecoveryCode as Code, User\n"
        "made = sf.generate_recovery_codes()\n"
        "with get_db_context() as db:\n"
        f"    user = db.query(User).filter(User.username == {username!r}).one()\n"
        "    db.query(Code).filter(Code.user_id == user.id).delete(synchronize_session=False)\n"
        "    for _plain, prefix, code_hash in made:\n"
        "        db.add(Code(user_id=user.id, code_prefix=prefix, code_hash=code_hash))\n"
        "    db.commit()\n"
        "print(json.dumps([sf.format_recovery_code(plain) for plain, _prefix, _hash in made]))\n")
    return json.loads(made.stdout.strip().splitlines()[-1])


def take_over_the_authenticator(username):
    """authenticator_of_the_suites, from now on the test's own to give, as one it set up itself: a sign-in in a
    browser shows its code's step again, and a step-up with the password alone is sent as the test sends it."""
    return _AUTHENTICATORS.pop(username, None)


def start_without_an_authenticator(username, password):
    """The run's administrator as on a stack no run has used: an earlier run's authenticator, whose codes went with
    that run, is taken off in the stack's database. Neither the app nor the host's tool takes one off such an
    administrator."""
    r = requests.post(f"{BASE_URL}/auth/login", json={"username": username, "password": password}, timeout=15)
    if r.status_code == 200 and r.json().get("second_factor_required") and not authenticator_of_the_suites(username):
        _take_its_authenticator_off(username)


def _take_its_authenticator_off(username):
    from _account_change_helpers import psql
    assert re.fullmatch(r"[A-Za-z0-9_.@-]+", username), username
    for table in ("second_factor_recovery_codes", "second_factor_enrollments"):
        psql(f"DELETE FROM {table} WHERE user_id = (SELECT id FROM users WHERE username = '{username}')")


def as_one_that_never_set_one_up(username):
    """The account ``username`` as it was before the suite set an authenticator up for it, for a test of an
    administrator's first factor of another kind. The suite's sign-ins at the administration set one up, where its
    owner cannot turn it off again (admin_run.must_keep_its_authenticator)."""
    if take_over_the_authenticator(username) is not None:
        _take_its_authenticator_off(username)


_NOT_ADMITTED = object()        # ApiClient.administration: the administration refused this client's sign-in
_ADMINISTRATION_RUNS = {"opened": 0}    # how often reopen_the_administration opened it during the run
def _finish_the_sign_in(route):
    """Answer a browser's sign-in with the authenticator the suite set up for the account, or at the administration set
    one up where the account holds none (_AdministrationClient.sign_in). The steps are made by their own requests, as
    the page makes them (X-DV-Client: page), and the page is given the finished sign-in's answer, the session's cookie
    with it. The page's own steps are tested in tests/test_ui_mfa.py and its like, with authenticators those tests set
    up; any other answer reaches the page as it came."""
    answer = route.fetch()
    held = answer.json() if answer.status == 200 else {}
    asked = route.request.post_data_json or {}
    username = asked.get("username")
    there = route.request.url.startswith(f"{ADMIN_SURFACE_URL}/")
    set_up = there and held.get("enrollment_required")
    if not held.get("second_factor_required") or not (set_up or authenticator_of_the_suites(username)):
        route.fulfill(response=answer)
        return
    administrator = _OPEN_UPLOADS["administrator"]
    ours = administrator is not None and (administrator._credentials or ("",))[0] == username
    side = _AdministrationClient(administrator if ours else ApiClient()) if there else ApiClient()
    side.session.headers["X-DV-Client"] = "page"
    body = (side._set_up_at_the_held_sign_in(username, asked["password"], held) if set_up
            else side._with_the_suites_code(username, held))
    assert body is not None, "the second factor a browser's sign-in asks for was not given"
    side.session.headers["X-DV-Session"] = body["session"].rsplit(".", 1)[1]    # as static/js/app.js names it
    side.user = side.signed_in_with(body)
    side._keep_codes_up(authenticator_of_the_suites(username)[1])
    # The finished sign-in's answer names no account.
    route.fulfill(status=200, json={**body, "user": side.user},
                  headers={"Set-Cookie": side.finishing_answer.headers["Set-Cookie"]})


def finish_sign_ins_in(context):
    """``context`` finishes its sign-ins (_finish_the_sign_in), at the administration and at the web address, on a
    deployment whose administration asks every account for a code. Asked for by a test that starts a browser with a
    profile of its own on the disk: not done for each of those, a route turns the browser's cache off, and what a
    second visit takes out of that cache is what tests/test_ui_files_fetched_once.py is about."""
    if deployment_kind() != PERSONAL or not ADMIN_SURFACE_URL:
        return
    for address in (ADMIN_SURFACE_URL, BASE_URL):
        context.route(f"{address}/auth/login", _finish_the_sign_in)


def finish_sign_ins_in_browsers(item, monkeypatch):
    """Every browser context of ``item`` finishes its sign-in (finish_sign_ins_in). A test that answers /auth/login
    for its page itself is asked first, as a page's route is."""
    if deployment_kind() != PERSONAL or not ADMIN_SURFACE_URL:
        return
    from playwright.sync_api import Browser
    made = Browser.new_context

    def new_context(browser, *args, **kwargs):
        context = made(browser, *args, **kwargs)
        finish_sign_ins_in(context)
        return context
    monkeypatch.setattr(Browser, "new_context", new_context)


REOPENED_FOR_MINUTES = 60


def reopen_the_administration(admin_url) -> bool:
    """Open the administration from the host for REOPENED_FOR_MINUTES when it is not running (a test restarted the
    web container), and wait until it answers at ``admin_url``. False when it runs, or is starting or closing, or
    does not open: the request that could not reach it then fails as it did."""
    code, answer = host_command("admin-surface", "status")
    view = answer.get("admin_surface") or {}
    if code != 0 or not answer.get("ok") or view.get("running") or view.get("starting") or view.get("stopping"):
        return False
    code, answer = host_command("admin-surface", "start", "--minutes", str(REOPENED_FOR_MINUTES))
    if code != 0 or answer.get("ok") is False:
        return False
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            if requests.get(f"{admin_url}/health", timeout=5).status_code == 200:
                _ADMINISTRATION_RUNS["opened"] += 1
                return True
        except requests.RequestException:
            pass
        time.sleep(2)
    return False


_INVITED = {}                   # the id of each person the suite invited -> their username
_PEOPLE = {}                    # a test file -> the people made last in it: [(username, their client, their id)]
RECENT_PEOPLE = 4
# A test that shares with more people at once than RECENT_PEOPLE: how many of the people made last are made contacts
# of the next one while it runs.
MORE_CONTACTS = {
    "tests/test_ui_chat_one_question.py": 10,
    "tests/test_ui_zk_background.py::test_a_locked_bulk_share_of_ten_zero_knowledge_asks_once_with_at_most_four_"
    "in_flight": 11,
    "tests/test_ui_zk_key_proof.py::test_a_locked_share_to_five_asks_for_the_passphrase_once_and_sets_up_an_old_"
    "vault": 5,
    "tests/test_zk_key_proof_live.py::test_twenty_shares_of_one_vault_at_once_all_go_through": 20,
}
_RUNNING = {"file": "", "test": ""}    # the test file and the test running (pytest_runtest_setup)
_BEGAN = {"at": 0.0, "step_ups_from": None}    # when it began, and from when step-ups count (forget_earlier_step_ups)


def recent_people() -> int:
    """How many of the people made last in the running test's file a new person is made a contact of."""
    import types
    listed = _listed(MORE_CONTACTS, types.SimpleNamespace(nodeid=_RUNNING.get("test") or _RUNNING["file"]))
    return listed or RECENT_PEOPLE


# Tests of what an administrator may and may not do to another person's vaults, access and links. On such a
# deployment an administrator holds that power at the administration alone (at the web address it acts as a
# person), and the administration serves every route, so while one of these runs an administrator's client sends
# every request there. Listed as PERSONAL_SKIPS is, each with what it guards.
ADMINISTRATOR_THERE = {
    "tests/test_access_notices_live.py::test_an_administrators_grant_tells_the_owner_in_its_own_transaction_and_by_"
    "email": "an administrator's grant",
    "tests/test_access_notices_live.py::test_a_grant_by_someone_other_than_the_owner_never_writes_the_compliance_"
    "records_marker": "an administrator's grant",
    "tests/test_api_extend_expiry.py::test_an_administrator_who_extends_a_users_public_or_upload_link_gets_only_the_"
    "expiry": "an administrator's extension",
    "tests/test_api_extend_expiry.py::test_an_administrator_who_extends_another_persons_note_link_gets_no_content":
        "an administrator's extension",
    "tests/test_api_permissions.py::test_get_user_permissions": "permissions",
    "tests/test_api_permissions.py::test_grant_adds_transitive_dependencies_and_revoke_cascades": "permissions",
    "tests/test_api_permissions.py::test_permission_change_rolls_back_when_audit_insert_fails": "permissions",
    "tests/test_api_permissions.py::test_vault_permission_grant_cannot_escalate_to_user_directory": "permissions",
    "tests/test_no_self_granted_access_live.py": "no self-granted access",
    "tests/test_operation_cancellation.py::test_interactive_admin_can_cancel_another_users_operation":
        "an administrator's cancellation",
    "tests/test_ui_zk_rekey_notice.py": "the rotation of a zero-knowledge vault",
    "tests/test_vault_owner_not_revocable_live.py": "the owner is not revocable",
    "tests/test_zk_rekey_key_holder_live.py": "the rotation of a zero-knowledge vault",
}


def administrator_acts_there() -> bool:
    """Whether the running test is listed in ADMINISTRATOR_THERE."""
    import types
    return bool(_listed(ADMINISTRATOR_THERE, types.SimpleNamespace(nodeid=_RUNNING.get("test") or _RUNNING["file"])))


# Three settings are kept for five seconds by each process that reads them (app/core/settings_store.py): a save at
# the administration is in force at the web address, another process, within that time. A save of one of them made
# at the administration waits it out before the test goes on, as one made where it is read needs no wait.
WEB_COPY_SECONDS = 5.5


def _kept_a_while(key) -> bool:
    from app.core import rate_limit_settings
    return key in rate_limit_settings.OVERRIDE_KEYS or str(key).startswith("rate_limit_api_") or key == "max_file_size"


def in_force_at_the_web_address(answer, kw):
    """``answer``, once a save it reports of a setting kept a while (above) is in force at the web address."""
    body = kw.get("json")
    if 200 <= answer.status_code < 300 and isinstance(body, dict) and any(_kept_a_while(key) for key in body):
        time.sleep(WEB_COPY_SECONDS)
    return answer


def request_is_for_the_administration(verb, path, kw) -> bool:
    """Whether a client of the web address sends ``verb`` ``path`` to the administration: a route of the
    administration, or a step-up for one of its actions. A full address goes where it says."""
    if path.startswith("http"):
        return False
    if route_is_administration(verb, path):
        return True
    from urllib.parse import urlsplit
    if verb.lower() == "post" and urlsplit(path).path == "/auth/second-factor/step-up":
        return str((kw.get("json") or {}).get("action") or "").startswith(ADMINISTRATION_STEP_UPS)
    return False


# Routes of both addresses whose answer about another account is given to an administrator alone, as one: at the
# web address an administrator acts as a person and is refused it, so its client asks them at the administration.
ABOUT_ANOTHER_ACCOUNT = ("GET /permissions/users/{user_id}",)


def asks_about_another_account(verb, path, me) -> bool:
    """Whether ``verb`` ``path`` is one of ABOUT_ANOTHER_ACCOUNT naming an account other than ``me`` (the
    client's own account, as its sign-in answered). A full address goes where it says."""
    import re
    from urllib.parse import urlsplit
    if path.startswith("http"):
        return False
    bare = urlsplit(path).path
    for route in ABOUT_ANOTHER_ACCOUNT:
        declared_verb, declared = route.split(" ", 1)
        pattern = re.escape(declared).replace(re.escape("{user_id}"), "(?P<user_id>[^/]+)")
        found = re.fullmatch(pattern, bare) if verb.upper() == declared_verb else None
        if found and found.group("user_id") != str((me or {}).get("id")):
            return True
    return False


def sign_in_as_made(person, identifier, password):
    """``person`` signs in as the suite makes it. Where one address serves both, POST /users makes an account with no
    sign-in, so none is refused there; here the suite signs in, at the address every sign-in of the suite comes
    from, and a sign-in throttle the test under check tightened may refuse it for the refusals of the tests before
    it. Refused so (429), it is tried once more when the throttle's answer says it would pass, at most the
    throttle's window later, as a person would; nothing the throttle counted is changed."""
    try:
        person.login(identifier, password)
    except requests.HTTPError as refused:
        answer = refused.response
        if answer is None or answer.status_code != 429:
            raise
        try:
            wait = int((answer.json() or {}).get("retry_after") or answer.headers.get("Retry-After") or 0)
        except (ValueError, TypeError):
            wait = 0
        if not 0 < wait <= SIGN_IN_THROTTLE_WINDOW:
            raise
        time.sleep(wait + 1)
        person.login(identifier, password)


SIGN_IN_THROTTLE_WINDOW = 300     # seconds: RATE_LIMIT_LOGIN_WINDOW_SECONDS as the deployments the suite runs on set it

# The longest a put-back waits for a limit the test set to let it through: the longest window such a test sets.
PUT_BACK_WAIT = 61
PUT_BACK_TRIES = 4


def put_back_or_stop(client, body, what):
    """PUT /settings ``body`` as ``client``, to put back ``what`` a test changed. A refusal by a rate limit the
    test itself set (429) is waited out, as its answer says (retry_after, at most PUT_BACK_WAIT seconds), and the
    save is tried again, PUT_BACK_TRIES times in all. A put-back that still fails stops the session
    (pytest.exit), naming what was left: every later test would run on a stack the test left so. Returns the
    answer of the save that put it back."""
    answer = None
    for _ in range(PUT_BACK_TRIES):
        answer = client.put("/settings", json=body)
        if answer.status_code in (200, 204):
            return answer
        if answer.status_code != 429:
            break
        try:
            wait = int((answer.json() or {}).get("retry_after") or answer.headers.get("Retry-After") or 0)
        except (ValueError, TypeError):
            wait = 0
        time.sleep(min(max(wait, 1), PUT_BACK_WAIT) + 1)
    pytest.exit(f"{what} could not be put back ({answer.status_code}: {answer.text[:300]}): it is left as the test "
                f"set it, so no later test runs on this stack. Put back: {body}", returncode=3)


def invite_person(maker, username=None, email=GENERATE_EMAIL, password=None, role="user"):
    """A person invited from the host who accepted at the web address and is a contact of ``maker``, as
    ApiClient.create_user answers: the account as GET /users/me shows it, with ``_username`` and ``_password``."""
    username = username or unique("user")
    if email is None:
        pytest.skip("DEPLOYMENT_PROFILE=personal: people arrive by a host invitation, which always gives an email, "
                    "so an account with none cannot be made")
    address = f"{username}@example.com" if email is GENERATE_EMAIL else email
    password = password or "TestPassw0rd!123"
    code, invitation = host_command("invite", "--username", username, "--email", address,
                                    "--ttl-hours", HOST_INVITE_HOURS, "--entitlements", *HOST_GRANTS)
    assert code == 0 and invitation.get("token"), f"the host did not invite {username}: {invitation}"
    person = ApiClient(maker.base_url)
    accepted = person.session.post(f"{maker.base_url}/invites/{invitation['token']}/accept",
                                   json={"password": password}, timeout=30)
    assert accepted.status_code in (200, 201), f"{username} could not accept: {accepted.text[:300]}"
    # Where people sign in by their email address alone (login_identifier=email), with the address the invitation
    # carried: asked first, as the sign-in page asks, so no sign-in is refused (each one refused counts against the
    # test host's address).
    policy = person.session.get(f"{person.base_url}/auth/policy", timeout=15)
    policy.raise_for_status()
    identifier = address if policy.json().get("login_identifier") == "email" else username
    sign_in_as_made(person, identifier, password)
    out = person.get("/users/me")
    out.raise_for_status()
    out = out.json()
    _INVITED[str(out["id"])] = username
    _record_made_account(maker, out["id"], username)       # written down before any later step can fail
    make_contacts(maker, person, username, out["id"])
    if role != "user":
        side = maker.administration()
        assert side is not None, f"{role} {username} is given at the administration, which did not let its maker in"
        # They go on with the password they chose at the invitation, which the promotion would end otherwise.
        given = side.patch(f"/users/{out['id']}", json={"role": role, "choose_new_password": False})
        assert given.status_code == 200, f"the administration did not make {username} {role}: {given.text[:300]}"
        out["role"] = role
        # A session from before the promotion has ended: the person signs in again, so later people of the file
        # are asked by a client that still works.
        sign_in_as_made(person, identifier, password)
        forget_requests_made(out["id"])     # its new sessions' requests: the suite's too
    out["_password"] = password
    out["_username"] = username
    return out


def administrator_without_an_authenticator(admin):
    """(account, client): an administrator who holds no authenticator, and a client signed in as it at the web address
    alone. Where the administration is served on demand its sign-in sets one up, so there the account is a person made
    administrator who has not signed in there since, and every request of the client stays at the web address.
    Elsewhere it is any new administrator. The caller deletes the account."""
    account = admin.create_user(role="user" if personal() else "admin")
    try:
        if personal():
            side = admin.administration()
            assert side is not None, "the administration did not let the maker in"
            given = side.patch(f"/users/{account['id']}", json={"role": "admin", "choose_new_password": False})
            assert given.status_code == 200, f"not made an administrator: {given.text[:300]}"
            account["role"] = "admin"
        client = ApiClient()
        client.admin_url = ""                   # of the web address alone: never signed in at the administration
        client.login(account["_username"], account["_password"])
        assert client.get("/users/me/second-factor").json()["enrolled"] is False
    except BaseException:
        admin.delete_user(account["id"])
        raise
    return account, client


def chosen_by_its_maker(maker, account, *clients):
    """``account`` with a password its administrator chose, as POST /users makes one. On a personal deployment a
    person chooses their own at the invitation, so the administration sets it there, to the one ``account`` holds:
    recorded as someone else's, as POST /users records it. Unlike POST /users that is a change of the account's
    sign-in details by an administrator, so the 14-day window is open afterwards, as it is there for such a change.
    The change ends the account's sessions: each of ``clients`` (signed in as it) signs in again. Elsewhere POST
    /users did it already, and this does nothing. Returns ``account``."""
    if not personal():
        return account
    side = maker.administration()
    assert side is not None, "the administration did not let the maker in to choose a password"
    chosen = side.patch(f"/users/{account['id']}", json={"password": account["_password"]})
    assert chosen.status_code == 200, f"the administration did not set the password: {chosen.text[:300]}"
    for client in clients:
        client.login(*client._credentials)
    return account


def make_contacts(maker, person, username, user_id):
    """Make ``person`` (signed in as ``username``) a contact of ``maker`` and of the people made last in the same test
    file (recent_people() of them), as people who share with each other there are. ``maker`` is made findable by anyone
    (once) and accepts the person's request. The person is findable by anyone only while the others ask, and accepts
    each: its own choice is the deployment's default again afterwards. Anyone it may talk to adds it to a group chat
    without asking, as everywhere else; who chose nothing there is asked first (tests/test_api_chat.py has that). One
    of the others whose request cannot be sent (its session ended in its test) is left out, and left out of later ones
    too. The requests the person and those others made here are forgotten (forget_requests_made)."""
    assert maker._credentials, "a person is made by a client that is signed in"
    if not maker._findable:
        found = maker.put("/account/privacy", json={"findable_by": "anyone"})
        assert found.status_code == 200, f"{maker._credentials[0]} could not be made findable: {found.text[:300]}"
        maker._findable = True
    asked = person.post("/contacts/requests", json={"username": maker._credentials[0]})
    assert asked.status_code == 202, f"{username} could not ask to be a contact: {asked.text[:300]}"
    waiting = maker.get("/contacts/requests")
    waiting.raise_for_status()
    mine = [r for r in waiting.json().get("incoming", []) if r["from"]["username"] == username]
    assert mine, f"the request of {username} did not arrive"
    accepted = maker.post(f"/contacts/requests/{mine[0]['id']}/accept")
    assert accepted.status_code == 200, f"the request of {username} was not accepted: {accepted.text[:300]}"

    added = person.put("/account/privacy", json={"group_addable_by": "anyone"})
    assert added.status_code == 200, f"{username} could not let people add it to groups: {added.text[:300]}"

    recent = recent_people()
    others = _PEOPLE.setdefault(_RUNNING["file"], [])
    del others[:-recent]
    asking = list(others)
    counted = {other[2]: requests_made_entries(other[2]) for other in asking}   # theirs from the test stay counted
    if others:
        opened = person.put("/account/privacy", json={"findable_by": "anyone"})
        assert opened.status_code == 200, f"{username} could not be made findable: {opened.text[:300]}"
        try:
            for other in list(others):
                if other[1].post("/contacts/requests", json={"username": username}).status_code != 202:
                    others.remove(other)
            waiting = person.get("/contacts/requests")
            waiting.raise_for_status()
            names = {other[0] for other in others}
            for request in waiting.json().get("incoming", []):
                if request["from"]["username"] in names:
                    done = person.post(f"/contacts/requests/{request['id']}/accept")
                    assert done.status_code == 200, f"{username} could not accept: {done.text[:300]}"
        finally:
            back = person.put("/account/privacy", json={"findable_by": None})
            assert back.status_code == 200, f"{username}'s own choice was not put back: {back.text[:300]}"
    forget_contact_notices(maker, {username})
    forget_contact_notices(person, {maker._credentials[0]} | {other[0] for other in others})
    for other in others:
        forget_contact_notices(other[1], {username})
    # Last, so the requests of the forgetting above are forgotten too.
    for other in asking:                    # a request refused still counts: those left out too
        forget_requests_made(other[2], counted[other[2]])
    forget_requests_made(user_id)           # made just now: every request it made was the suite's
    others.append((username, person, user_id))
    del others[:-recent]


CONTACT_NOTICES = ("contact_request", "contact_accepted")


def forget_contact_notices(client, names):
    """Dismiss the notices ``client`` was given as the suite made people contacts (a request from, or an acceptance
    by, one of ``names``), so an account the suite made shows what a new one does. Any other notice is kept; one
    that cannot be read or dismissed (a session ended in its test) is left."""
    listed = client.get("/notifications", params={"limit": 100})
    if listed.status_code != 200:
        return
    for notice in listed.json().get("notifications", []):
        if notice.get("type") in CONTACT_NOTICES and (notice.get("title") or "").split(" ", 1)[0] in names:
            client.delete(f"/notifications/{notice['id']}")


def _detail_of(answer):
    """The ``detail`` of a JSON answer, or None."""
    try:
        body = answer.json()
    except ValueError:
        return None
    return body.get("detail") if isinstance(body, dict) else None


def delete_person(client, user_id):
    """The person deleted with their data by the host command, answered as a response (_host_answer). The person is
    looked up at the administration first, for the username they have now; that answer is returned when it finds
    nobody (404 "User not found": deleted already), and for one the suite did not invite when it does not find them.
    Any other 404 (no such route there) fails, naming the route: it says nothing of the person. Where the lookup is
    refused (a client that is not let in there), the name kept at the invitation is used."""
    username = _INVITED.get(str(user_id))
    side = client.administration() if isinstance(client, ApiClient) else client
    if side is not None or username is None:
        found = (side or client).get(f"/users/{user_id}")
        if found.status_code == 200:
            username = found.json()["username"]     # the name it has now: a test may have changed it in the database
        elif found.status_code == 404 and _detail_of(found) != "User not found":
            asked = getattr(getattr(found, "request", None), "url", None) or f"/users/{user_id}"
            raise AssertionError(f"GET {asked} answered 404 without finding nobody (no such route?): "
                                 f"{found.text[:200]}")
        elif found.status_code == 404 or username is None:
            _INVITED.pop(str(user_id), None)        # gone already (a test deleted them), or never known here
            if _no_such_user(found):
                made_accounts().discard(user_id)
            return found
    answer = _host_answer(*host_command("delete-person", "--username", username,
                                        "--confirm-username", username, "--with-data"))
    if answer.status_code == 200:
        _INVITED.pop(str(user_id), None)
        made_accounts().discard(user_id)
        for others in _PEOPLE.values():
            others[:] = [other for other in others if other[0] != username]
    return answer


class PersonalAdminClient(ApiClient):
    """The ``admin`` client on a deployment whose web address serves people alone (see above)."""

    def __init__(self, base_url: str = BASE_URL, admin_url: str = ADMIN_SURFACE_URL,
                 renew_before_expiry: bool = False):
        super().__init__(base_url, renew_before_expiry=renew_before_expiry)
        self.admin_url = admin_url

    def clone_anonymous(self) -> "ApiClient":
        return PersonalAdminClient(self.base_url, self.admin_url)

    def prepare(self, username):
        """Give the administrator the deployment started with HOST_GRANTS from the host, as an invitation from the
        suite gives them."""
        grants = dict(grant.split("=", 1) for grant in HOST_GRANTS)
        for action, options in (("set-limits", ("--vaults", grants["vaults"], "--storage-gb", grants["storage-gb"],
                                                "--file-size-mb", grants["file-size-mb"])),
                                ("set-entitlements", ("--zero-knowledge", grants["zero-knowledge"],
                                                      "--public-links", grants["public-links"]))):
            code, answer = host_command(action, "--username", username, "--confirm-username", username, *options)
            assert code == 0, f"the host did not {action} for {username}: {answer}"


# ---------------------------------------------------------------------------
# The accounts a run makes are deleted, also when the run stopped part-way.
# ---------------------------------------------------------------------------
# A test deletes the accounts it makes in a `finally`, a fixture's teardown or a context manager. None of
# those runs when the run itself stops part-way: pytest-timeout ends the whole process when a test hangs,
# and a run can be killed for memory or by hand. The accounts it made then stay on the stack, and a stack
# used again gives other answers than a fresh one. The rule for confirming a legal hold counts every
# administrator who could confirm it, so two administrators left behind with an authenticator turned the
# host's confirmation of a hold into a refusal in a later run.
#
# So each account a client of this file makes on the stack under test (create_user) is written down in a
# file of this process's own until the client deletes it (delete_user). The files are kept in a directory of
# this user's own under the system's temporary directory (mode 0700; on a POSIX system one another user owns,
# or others may enter, is not used). The process holds a lock on its file while it lives, and writes the file
# only while it holds that lock; the operating system lets go of the lock when the process ends, however it
# ends. When a run signs its administrator in (the ``admin`` fixture), it deletes what the files of ended runs
# on the same stack list; a run still going keeps its lock, and its file is left alone. When the run ends
# normally, it deletes what its own file still lists.
#
# Only an id that parses as a UUID is acted on, and an account is looked up by that id on the server, so
# nothing but an account a run made can be deleted. An account is crossed off when it is deleted, when the
# server says there is no such user, and when the server refuses for good (409, 400, 422: it stays, and that is
# told); an answer that may change (no answer, 401, 403, 429, 5xx, another 404) keeps it written down for the
# next run. No administrator may delete a vault another owns, so an account refused because it still owns vaults
# is signed in as at the end of the run, with the password the run chose for it (kept in the process, never in the
# file), deletes them itself, and is asked for again. All of this is bookkeeping: a file that cannot be written,
# read or removed is told as a warning or left for the next run, and never fails a test or a run.
#
# On a deployment whose web address serves people alone the same holds, by that deployment's own ways: a person
# the suite invites from the host is written down as soon as their account is there (invite_person), and
# delete_person crosses them off when the host command has deleted them or the administration finds nobody. A
# sweep deletes through delete_user, which there runs the host command (delete-person) and never POST
# /users/{id}/delete; the name written down stands in where the administration cannot be asked for the name the
# person has now. A refusal of the host command is never taken for good: docker or the container may be what
# refused, so the person stays written down for the next run.
def _this_user() -> str:
    import getpass
    try:
        name = getpass.getuser()
    except Exception:  # noqa: BLE001 -- no name to be had: the id stands in
        name = str(os.getuid()) if hasattr(os, "getuid") else "user"
    return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name) or "user"


MADE_ACCOUNTS_DIR = Path(tempfile.gettempdir()) / f"dockvault-test-accounts-{_this_user()}"
# The answers that cross an account off however they read: deleted, or refused for good.
_FINAL_DELETED = (200, 204)
_FINAL_REFUSED = (400, 409, 422)


def _warn(text):
    import warnings
    warnings.warn(text, stacklevel=3)


def _private_directory(directory) -> bool:
    """Whether ``directory`` exists (made now, mode 0700, when missing) and is this user's alone. On a POSIX system
    one that another user owns, or that others may enter, is not used."""
    directory = Path(directory)
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "nt":
            return directory.is_dir()
        st = directory.stat()
        return directory.is_dir() and st.st_uid == os.getuid() and not st.st_mode & 0o077
    except OSError:
        return False


def _unlink(path):
    """Remove ``path`` if it can be; another process holding it open (Windows) leaves it for the next run."""
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass


def _lock_if_free(path):
    """An open handle holding an exclusive lock on ``path`` (created when missing), or None when another handle
    holds one or the file cannot be opened. A process's locks end with the process."""
    handle = None
    try:
        handle = open(path, "a+b")
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        if handle is not None:
            handle.close()
        return None
    return handle


def _account_ids(accounts) -> dict:
    """The entries of ``accounts`` ({id: username}) whose id parses as a UUID."""
    out = {}
    for account_id, username in (accounts.items() if isinstance(accounts, dict) else ()):
        try:
            out[str(uuid.UUID(str(account_id)))] = str(username)
        except ValueError:
            continue
    return out


def _write_list(path, accounts):
    part = Path(path).with_suffix(".part")
    part.write_text(json.dumps(accounts), encoding="utf-8")
    os.replace(part, path)


class MadeAccounts:
    """The accounts this process made on the stack at ``base_url`` and has not deleted ({id: username}), kept in
    a file in ``directory`` that this process writes only while it holds the file's lock."""

    def __init__(self, directory, base_url):
        import threading
        self.directory = Path(directory)
        self.stack = _hashlib.sha256(base_url.encode()).hexdigest()[:16]
        self.path = self.directory / f"{self.stack}-{os.getpid()}-{uuid.uuid4().hex[:8]}.json"
        self.accounts = {}
        # The accounts as create_user returned them, with the password it chose: held in this process alone and
        # never written to the file, so that the end of the run can sign in as one that still owns vaults.
        self.holders = {}
        self._lock = None
        self._guard = threading.Lock()

    def add(self, account_id, username, holder=None):
        with self._guard:
            self.accounts[str(account_id)] = username
            if holder is not None:
                self.holders[str(account_id)] = holder
            self._write()

    def discard(self, account_id):
        with self._guard:
            self.holders.pop(str(account_id), None)
            if self.accounts.pop(str(account_id), None) is not None:
                self._write()

    def keep_only(self, accounts):
        with self._guard:
            self.accounts = dict(accounts)
            self.holders = {k: v for k, v in self.holders.items() if k in self.accounts}
            self._write()

    def _write(self):
        """Write the list, taking the lock first; without the lock nothing is written."""
        try:
            if self._lock is None:
                if not self.accounts:
                    return                            # nothing to write down, and no file yet
                if not _private_directory(self.directory):
                    _warn(f"the accounts this run makes are not written down: {self.directory} is not this "
                          "user's own")
                    return
                held = _lock_if_free(self.path.with_suffix(".lock"))
                if held is None:
                    _warn(f"the accounts this run makes are not written down: {self.path} could not be locked")
                    return
                self._lock = held
            _write_list(self.path, self.accounts)
        except OSError as exc:
            _warn(f"the accounts this run makes could not be written down: {type(exc).__name__}: {exc}")

    def release(self):
        """Let go of the lock and leave the file (when it lists anything) for the next run."""
        with self._guard:
            if not self.accounts:
                _unlink(self.path)
            if self._lock is not None:
                self._lock.close()
                self._lock = None
            if not self.accounts:
                _unlink(self.path.with_suffix(".lock"))

    def close(self):
        """Forget the list and remove its file and lock."""
        with self._guard:
            self.accounts = {}
            self.holders = {}
        self.release()


_MADE_ACCOUNTS = {}


def made_accounts() -> MadeAccounts:
    """This process's record of the accounts it made on the stack under test."""
    if "record" not in _MADE_ACCOUNTS:
        _MADE_ACCOUNTS["record"] = MadeAccounts(MADE_ACCOUNTS_DIR, BASE_URL)
    return _MADE_ACCOUNTS["record"]


def _record_made_account(client, account_id, username, holder=None):
    if client.base_url == BASE_URL:
        made_accounts().add(account_id, username, holder)


def _no_such_user(answer) -> bool:
    if answer.status_code != 404:
        return False
    try:
        detail = answer.json().get("detail")
    except Exception:  # noqa: BLE001 -- not JSON: not the server's answer for a missing user
        return False
    return isinstance(detail, str) and "user not found" in detail.lower()


def _from_the_host(answer) -> bool:
    """Whether ``answer`` is the host command's (_host_answer: its JSON carries ``ok``), not the app's."""
    try:
        body = answer.json()
    except Exception:  # noqa: BLE001 -- not JSON: not the host command's
        return False
    return isinstance(body, dict) and "ok" in body


def _crossed_off(answer) -> bool:
    """A host command's refusal (409) is no answer for good: docker or the container may be what refused."""
    if _from_the_host(answer):
        return answer.status_code in _FINAL_DELETED
    return answer.status_code in _FINAL_DELETED + _FINAL_REFUSED or _no_such_user(answer)


def _owns_vaults(answer) -> bool:
    """Whether ``answer`` is the app's refusal to delete an account that still owns vaults."""
    if answer.status_code != 409 or _from_the_host(answer):
        return False
    try:
        detail = answer.json().get("detail")
    except Exception:  # noqa: BLE001 -- not JSON: not that refusal
        return False
    return isinstance(detail, str) and "owns" in detail and "vault" in detail


def _delete_their_vaults(holder):
    """Sign in as ``holder`` (an account as create_user returned it) and delete the vaults it owns, which no
    administrator may delete for it. Bookkeeping: what fails here leaves the refusal to be told."""
    try:
        owner = ApiClient(BASE_URL)
        owner.login(holder["_username"], holder["_password"])
        listing = owner.get("/vaults")
        listing.raise_for_status()
        for vault in listing.json():
            if str(vault.get("owner_id")) == str(holder["id"]):
                owner.delete_vault(vault["id"])
    except Exception:  # noqa: BLE001 -- the account's deletion is asked again, and its answer told
        pass


def _forget_made_account(client, account_id, answer):
    if client.base_url == BASE_URL and (answer.status_code in _FINAL_DELETED or _no_such_user(answer)):
        made_accounts().discard(account_id)


def _delete_listed(client, accounts, holders=None):
    """Delete each account of ``accounts`` ({id: username}) with ``client``. Returns (one line for each account that
    is not deleted, the accounts to keep for the next run: those whose answer may yet change). An id that is not a
    UUID is never acted on. An account refused because it still owns vaults, whose password ``holders`` holds
    ({id: account as create_user returned it}), deletes its vaults itself, signed in, and is asked for again: no
    administrator may delete a vault another owns."""
    left, kept = [], {}
    for account_id, username in _account_ids(accounts).items():
        if deployment_kind() == PERSONAL:
            _INVITED.setdefault(account_id, username)    # delete_person's name for it, where it cannot look it up
        try:
            answer = client.delete_user(account_id)
            if _owns_vaults(answer) and account_id in (holders or {}):
                _delete_their_vaults(holders[account_id])
                answer = client.delete_user(account_id)
        except Exception as exc:  # noqa: BLE001 -- no answer: tried again by the next run
            left.append(f"{username} ({account_id}): {type(exc).__name__}: {str(exc)[:200]}")
            kept[account_id] = username
            continue
        if answer.status_code in _FINAL_DELETED or _no_such_user(answer):
            continue
        left.append(f"{username} ({account_id}): {answer.status_code} {answer.text[:200]}")
        if not _crossed_off(answer):
            kept[account_id] = username
    return left, kept


def _stem(path) -> Path:
    return Path(path).with_suffix("")


def delete_accounts_of_ended_runs(client, record: MadeAccounts) -> list:
    """Delete the accounts that the files of ended runs on ``record``'s stack list. A file whose run still holds its
    lock is left alone; a file is removed once nothing in it is kept, and rewritten with what is. Lock and part
    files no process holds are removed. Returns one line for each account that was not deleted."""
    left = []
    if not _private_directory(record.directory):
        return left
    own = _stem(record.path)
    for path in sorted(record.directory.glob(f"{record.stack}-*.json")):
        if _stem(path) == own:
            continue
        lock = path.with_suffix(".lock")
        held = _lock_if_free(lock)
        if held is None:
            continue                                  # its run is still going
        kept = {}
        try:
            try:
                accounts = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                accounts = {}
            lines, kept = _delete_listed(client, accounts)
            left += lines
            try:
                _write_list(path, kept) if kept else _unlink(path)
            except OSError:
                pass                                  # the next run reads what is there
        finally:
            held.close()
        if not kept:
            _unlink(lock)
    for leftover in sorted([*record.directory.glob(f"{record.stack}-*.lock"),
                            *record.directory.glob(f"{record.stack}-*.part")]):
        if _stem(leftover) == own or _stem(leftover).with_suffix(".json").exists():
            continue
        held = _lock_if_free(_stem(leftover).with_suffix(".lock"))
        if held is None:
            continue
        held.close()
        _unlink(leftover.with_suffix(".part"))
        _unlink(leftover.with_suffix(".lock"))
    return left


def delete_accounts_this_run_left(client, record: MadeAccounts) -> list:
    """Delete what ``record`` still lists. What may yet be deleted stays written down for the next run; the rest of
    the file is forgotten. Returns one line for each account that was not deleted."""
    left, kept = _delete_listed(client, dict(record.accounts), dict(record.holders))
    record.keep_only(kept)
    record.release()
    return left


def _tell_of_accounts_left(left, how):
    if left:
        _warn(f"accounts {how} were not deleted: " + "; ".join(left))


def page_sign_in(page, user) -> dict:
    """Sign `user` in as the web app's page does (X-DV-Client: page), through the page's own browser: the session's
    cookie goes into that browser and the answer's body carries the session's marker ("session"), never its token.
    A stand-in for a server answer that opens a session for the page (a provider's finish, a passkey set up at a
    sign-in) answers with this body, so the page goes on with a session its cookie holds. Call it when the stand-in
    answers, not before the page loads: a cookie set earlier would be in the browser before the page's own sign-in."""
    r = page.request.post("/auth/login", headers={"X-DV-Client": "page"},
                          data={"username": user["_username"], "password": user["_password"]})
    assert r.ok, r.text()
    body = r.json()
    assert body.get("session") and not body.get("access_token"), body
    return body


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
    if deployment_kind() == PERSONAL:
        place_the_browser(request.node, request.addfinalizer)
        if _listed(SETTINGS_PUT_BACK, request.node):
            put_back_settings(request.node, request.getfixturevalue("admin"), request.addfinalizer)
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


def pytest_configure(config):
    config.pluginmanager.register(_first_failure)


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


def pytest_runtest_setup(item):
    """Note the test file and the test that run, before its fixtures are set up (make_contacts). A test that has
    nothing to test on a personal deployment (PERSONAL_SKIPS) skips here, before what its file sets up for all of its
    tests: a room, say, which cannot be made there."""
    _RUNNING["file"] = item.nodeid.split("::", 1)[0]
    _RUNNING["test"] = item.nodeid
    _BEGAN["at"] = time.time()
    if item.get_closest_marker("unit") is None and deployment_kind() == PERSONAL:
        why = personal_skip_reason(item)
        if why:
            pytest.skip(why)


def end_push_workers() -> list:
    """End what a test started by handing over a notice of a message or a call (app/core/push_notices.py): the names of
    the threads that did not end. What they still have is sent first."""
    notices = sys.modules.get("app.core.push_notices")
    if notices is None or not (notices._lanes or notices._held_thread):
        return []
    notices.stop()
    return [t.name for t in threading.enumerate() if t.name.startswith("push-")]


def forget_the_tests_databases() -> None:
    """Drop what two libraries keep of a test's database for as long as the program runs: SQLAlchemy, with each model,
    the statements it compiled to save its objects, by the engine's dialect; FastAPI, by the function itself, what kind
    of function a dependency is, and a test's own dependency holds the test's database. The app has one engine and its
    own dependencies. Many unit tests make theirs, so thousands of databases that were gone stayed in memory, and a
    worker of the offline lane grew by gigabytes. What is dropped is worked out again when it is next needed."""
    models = sys.modules.get("app.core.models")
    for base in (getattr(models, "Base", None), getattr(models, "KeptBase", None)):
        for mapper in base.registry.mappers if base is not None else ():
            mapper.__dict__.pop("_compiled_cache", None)
    for kept in list(vars(sys.modules.get("fastapi.dependencies.models", object)).values()):
        if hasattr(kept, "cache_clear"):
            kept.cache_clear()


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_teardown(item):
    """The push workers a test started end with it, before what it stands in for (its database, its sends) is put back.
    Left running, one sends a notice up to half a minute later, in another test, against another database, and what it
    prints lands in that test's output."""
    left = end_push_workers()
    result = yield
    forget_the_tests_databases()
    assert not left, f"a push worker outlived its test: {left}"
    return result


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
def _hash_turns_of_this_test_alone():
    """The password hashes' turns (app/core/hash_slots.py) are shared by the processes of a container through lock
    files in the temporary directory, and the test processes of a run share that directory: one worker's hashes
    would take another's turns, and a hash on an event loop that finds none free is refused. Each test starts with
    the most turns, counted in its process alone, and as a process that does not serve yet (a test that ran a
    server's start does not leave its event loop refusing to wait); the tests of the sharing make turns of their own.
    A suite a test writes and runs in a folder of its own has no application to import, and no turns."""
    try:
        from app.core import hash_slots
    except ModuleNotFoundError:
        hash_slots = None
    if hash_slots is not None:
        hash_slots._turns = hash_slots._Turns(hash_slots.MOST, None)
        hash_slots._server_loop = None
    yield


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
# A device a test registers is removed when the test ends.
# ---------------------------------------------------------------------------
# A device registered on a stack (POST /devices) stays there until someone deletes it, and an account's
# active devices count against max_devices_per_user (10 by default). An administrator acting as a person at
# a web address that serves people alone is held to that limit too, so a stack reused across runs refused
# the next registration with 409 once earlier runs had filled it. So a test that registers a device hands
# it to remove_device_after_test (_device_boundary_helpers.register_device does), and the device is deleted
# with the client that registered it when the test ends: after a pass, a failed assertion, an exception or
# a skip alike. The removal runs after the test's own fixtures are torn down (an autouse fixture is set up
# first, so it ends last): a cache the test paused is running again by then. A device that is already gone
# (404) was removed by the test itself; anything else is reported as an error of the test's teardown.
# A device registered outside a test body or a function-scoped fixture would be deleted at the end of the
# first test that follows: the next test's setup refuses it instead (register it with remove=False).
_DEVICES_TO_REMOVE = []


def remove_device_after_test(client, device_id):
    """Have the device ``device_id``, registered by ``client``, deleted when the running test ends."""
    _DEVICES_TO_REMOVE.append((client, str(device_id)))


def device_deleted_by_test(device_id):
    """Take the device ``device_id`` off the list once the test has deleted it itself."""
    _DEVICES_TO_REMOVE[:] = [entry for entry in _DEVICES_TO_REMOVE if entry[1] != str(device_id)]


def remove_registered_devices():
    """Delete every device handed to remove_device_after_test, the newest first, and forget them all. Returns
    one line for each device that could not be deleted; a device already gone counts as deleted."""
    left = []
    while _DEVICES_TO_REMOVE:
        client, device_id = _DEVICES_TO_REMOVE.pop()
        try:
            r = client.delete(f"/devices/{device_id}")
        except Exception as exc:  # noqa: BLE001 -- reported below with the rest
            left.append(f"{device_id}: {type(exc).__name__}: {str(exc)[:200]}")
            continue
        if r.status_code not in (200, 204, 404):
            left.append(f"{device_id}: {r.status_code} {r.text[:200]}")
    return left


@pytest.fixture(autouse=True)
def _registered_devices_are_removed():
    assert not _DEVICES_TO_REMOVE, (
        "a device was handed to remove_device_after_test outside a test body or a function-scoped fixture: "
        f"{[device_id for _client, device_id in _DEVICES_TO_REMOVE]}. Register it with remove=False and have its "
        "owner delete it")
    yield
    left = remove_registered_devices()
    assert not left, "devices this test registered could not be deleted: " + "; ".join(left)


# ---------------------------------------------------------------------------
# An upload session a live test opens and leaves open is cancelled when the test ends.
# ---------------------------------------------------------------------------
# A resumable upload's session stays open until it is completed, cancelled or expired, and one person may hold
# OPEN_UPLOADS_PER_PERSON open sessions at once: past that, the server answers 429. A session someone opens at an
# upload link (POST /receivers/{token}/upload-session) counts against the link's owner. Tests that opened sessions
# and neither completed nor cancelled them left them counted against their accounts until they expired, and on a
# stack reused across runs the suite's administrator reached the bound part-way through a run: a later test that
# opens several at once got a 429 that had nothing to do with what it tests.
#
# So while a live test runs, each session a client of the suite opens is written down (ApiClient._answered calls
# note_upload_session): one in a vault with the client that opened it, one at an upload link the test made with the
# client that made the link, its owner. A session a client completes or cancels is crossed off. When the test ends,
# each one still written down that is still open is cancelled (end_open_uploads): after a pass, a failed assertion,
# an exception or a skip alike. This runs after the test's own fixtures are torn down (an autouse fixture is set up
# first, so it ends last), so a session in a vault a fixture deleted is gone already, with its vault.
#
# A client that can no longer reach its session (401 or 403: signed out, its credential revoked, its account
# deleted) and is of the suite administrator's account leaves it to the administrator, who may cancel any session
# on the account. A session of another account its client can no longer reach (401) goes with that account, which
# the suite deletes, or expires: nothing is said. One still out of reach (403, or 429 for now) is told as a warning;
# any other answer is an error of the test's teardown. A session opened outside a live test, as by a module- or
# session-scoped fixture before the test, is not written down: ending it is that fixture's work.
OPEN_UPLOADS_PER_PERSON = 25            # the server's bound on one person's open sessions (init_chunked_upload)
OPEN_UPLOADS_PER_ACCOUNT = 100          # and on one account's, its temporary credentials' sessions included
_UPLOAD_ROUTE = re.compile(r"/vaults/(?P<vault>[^/]+)/uploads(?:/(?P<session>[^/]+)(?P<complete>/complete)?)?")
_LINK_ROUTE = re.compile(r"/receivers(?:/(?P<key>[^/]+)/(?P<what>replace-link|upload-session)"
                         r"(?:/(?P<session>[^/]+)/complete)?)?")
# Sent again to reach a session in a locked vault.
_VAULT_UNLOCKS = ("x-vault-password", "x-vault-passcode", "x-vault-receipt")
# "sessions": while a live test runs, session id -> (client, vault id, headers). "links": the upload links it made,
# id -> (its owner's client, its vault id); "tokens": token -> link id. "administrator": the suite administrator's
# client, once signed in (the admin fixture).
_OPEN_UPLOADS = {"sessions": None, "links": {}, "tokens": {}, "administrator": None}


def _body_of(answer) -> dict:
    try:
        body = answer.json()
    except Exception:  # noqa: BLE001 -- no JSON: nothing in it
        return {}
    return body if isinstance(body, dict) else {}


def note_upload_session(client, verb, path, kw, answer):
    """Write down the upload session ``client`` opened with this request, or cross off one a client completed or
    cancelled, and note the upload links a test makes; only while a live test runs, and only on a 200 (see "An
    upload session a live test opens")."""
    sessions = _OPEN_UPLOADS["sessions"]
    if sessions is None or verb not in ("post", "delete") or getattr(answer, "status_code", None) != 200:
        return
    from urllib.parse import urlsplit
    where = urlsplit(path).path
    route = _UPLOAD_ROUTE.fullmatch(where)
    if route is not None:
        if verb == "post" and route["session"] is None:
            session_id = _body_of(answer).get("session_id")
            if session_id:
                headers = {k: v for k, v in (kw.get("headers") or {}).items() if k.lower() in _VAULT_UNLOCKS}
                sessions[str(session_id)] = (client, route["vault"], headers)
        elif route["session"] is not None and (verb == "post" and route["complete"]
                                               or verb == "delete" and not route["complete"]):
            sessions.pop(route["session"], None)
        return
    link = _LINK_ROUTE.fullmatch(where)
    if link is None or verb != "post":
        return
    body = _body_of(answer)
    if link["key"] is None:                                         # a link made
        if body.get("id") and body.get("token") and body.get("vault_id"):
            _OPEN_UPLOADS["links"][str(body["id"])] = (client, str(body["vault_id"]))
            _OPEN_UPLOADS["tokens"][str(body["token"])] = str(body["id"])
    elif link["what"] == "replace-link":                            # the link's new token
        if body.get("token"):
            _OPEN_UPLOADS["tokens"][str(body["token"])] = str(body.get("id") or link["key"])
    elif link["session"] is not None:                               # completed at the link
        sessions.pop(link["session"], None)
    elif body.get("session_id"):                                    # opened at the link
        made = _OPEN_UPLOADS["links"].get(_OPEN_UPLOADS["tokens"].get(link["key"]))
        if made is not None:
            sessions[str(body["session_id"])] = (made[0], made[1], {})


def _account_of(client):
    user = getattr(client, "user", None)
    return user.get("id") if isinstance(user, dict) else None


def _open_ones(client, vault_id, headers):
    """``client``'s answer to which of its sessions in the vault are open, and their ids (None but on a 200)."""
    listed = client.get(f"/vaults/{vault_id}/uploads", headers=headers)
    if listed.status_code != 200:
        return listed, None
    return listed, {str(s.get("session_id")) for s in listed.json()}


def end_open_uploads(administrator=None):
    """Cancel each session written down that is still open, the newest first, and forget them all. Each client is
    asked once a vault which of its sessions there are open; one of the suite administrator's account
    (``administrator``) it can no longer reach is asked of the administrator. Returns (errors, unreachable): one
    line for each session whose end went wrong, and one for each still out of reach."""
    sessions = _OPEN_UPLOADS["sessions"] or {}
    groups = {}
    for session_id, (client, vault_id, headers) in reversed(list(sessions.items())):
        key = (id(client), vault_id, tuple(sorted(headers.items())))
        groups.setdefault(key, (client, vault_id, headers, []))[3].append(session_id)
    sessions.clear()
    errors, unreachable = [], []
    for client, vault_id, headers, ids in groups.values():
        account = _account_of(client)
        ours = account is not None and account == _account_of(administrator)
        try:
            listed, still_open = _open_ones(client, vault_id, headers)
            if listed.status_code in (401, 403) and ours and client is not administrator:
                client = administrator
                listed, still_open = _open_ones(client, vault_id, headers)
        except Exception as exc:  # noqa: BLE001 -- reported below with the rest
            errors.extend(f"{sid}: {type(exc).__name__}: {str(exc)[:200]}" for sid in ids)
            continue
        if listed.status_code == 404 or (listed.status_code == 401 and not ours):
            continue                    # the vault is gone, and its sessions with it; or another account's client
        if still_open is None:
            lines = unreachable if listed.status_code in (401, 403, 429) else errors
            lines.extend(f"{sid}: {listed.status_code} {listed.text[:200]}" for sid in ids)
            continue
        for sid in ids:
            if sid not in still_open:
                continue
            try:
                ended = client.delete(f"/vaults/{vault_id}/uploads/{sid}", headers=headers)
            except Exception as exc:  # noqa: BLE001 -- reported below with the rest
                errors.append(f"{sid}: {type(exc).__name__}: {str(exc)[:200]}")
                continue
            if ended.status_code not in (200, 204, 404):
                lines = unreachable if ended.status_code in (401, 403, 429) else errors
                lines.append(f"{sid}: {ended.status_code} {ended.text[:200]}")
    return errors, unreachable


def upload_room_missing(admin, needed):
    """None when the administrator ``admin`` can open ``needed`` more upload sessions now; else a sentence that says
    why not, for a test that opens several at once to fail with before it opens any.

    A session an earlier test or run left open counts against OPEN_UPLOADS_PER_PERSON, and against
    OPEN_UPLOADS_PER_ACCOUNT, until it expires. The sessions open on the whole deployment bound the
    administrator's own: when they leave room for ``needed``, nothing more is asked. Otherwise the administrator's
    own are counted in each vault it lists (a vault it cannot read now, a locked one, counts none)."""
    deployment = admin.get("/api/maintenance/upload-sessions")
    if deployment.status_code == 200 and deployment.json()["active_sessions"] + needed <= OPEN_UPLOADS_PER_PERSON:
        return None
    vaults = admin.get("/vaults")
    vaults.raise_for_status()
    own = account = 0
    for vault in vaults.json():
        listed = admin.get(f"/vaults/{vault['id']}/uploads")
        if listed.status_code != 200:
            continue
        for session in listed.json():
            account += 1
            own += session.get("temp_credential_id") is None
    if own + needed <= OPEN_UPLOADS_PER_PERSON and account + needed <= OPEN_UPLOADS_PER_ACCOUNT:
        return None
    return (f"this test opens {needed} upload sessions as the administrator, who may hold {OPEN_UPLOADS_PER_PERSON} "
            f"open at once ({OPEN_UPLOADS_PER_ACCOUNT} on the account, its temporary credentials' included), and "
            f"{own} are open already ({account} on the account): an earlier test or run left them open. Cancel them "
            "(DELETE /vaults/{vault}/uploads/{session}), or wait until they expire")


def end_upload_links(administrator):
    """Revoke the upload links the suite's administrator has open. DEPLOYMENT_PROFILE=personal pins how many a person
    may have at 5 (public_receiver_user_cap), so the links of the tests before would refuse a test its own."""
    listed = administrator.get("/receivers")
    assert listed.status_code == 200, f"the upload links open were not listed: {listed.status_code} {listed.text[:200]}"
    for link in listed.json()["receivers"]:
        if link.get("status") not in ("revoked", "expired"):
            ended = administrator.post(f"/receivers/{link['id']}/revoke")
            assert ended.status_code in (200, 404), f"an upload link was not revoked: {ended.text[:200]}"


@pytest.fixture(autouse=True)
def _upload_links_are_ended(request):
    """On a personal deployment a test begins with none of the administrator's upload links open."""
    if (request.node.get_closest_marker("unit") is None and _OPEN_UPLOADS["administrator"] is not None
            and _uses_the_stack_under_test(request.node) and personal()):
        end_upload_links(_OPEN_UPLOADS["administrator"])
    yield


@pytest.fixture(autouse=True)
def _browsers_finish_sign_ins_there(_settings_as_the_run_started, request, monkeypatch):
    # The settings are asked for first, as every fixture that brings `monkeypatch` into a test does (see there).
    if request.node.get_closest_marker("unit") is None and _uses_the_stack_under_test(request.node):
        finish_sign_ins_in_browsers(request.node, monkeypatch)
    yield


@pytest.fixture(autouse=True)
def _open_uploads_are_ended(request):
    if request.node.get_closest_marker("unit") is not None:
        yield
        return
    _OPEN_UPLOADS["sessions"] = {}
    try:
        yield
    finally:
        try:
            errors, unreachable = end_open_uploads(_OPEN_UPLOADS["administrator"])
        finally:
            _OPEN_UPLOADS["sessions"] = None
            _OPEN_UPLOADS["links"].clear()
            _OPEN_UPLOADS["tokens"].clear()
    for line in unreachable:
        _warn(f"an upload session this test opened is left open, out of reach: {line}")
    assert not errors, "upload sessions this test opened could not be cancelled: " + "; ".join(errors)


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
    _no_free_space_floor_unless_named(config.settings)
    return _SettingsAtStart(config, credential_manager)


# The free space the storage volume keeps (MIN_FREE_SPACE_GB, app/core/free_space.py) is the volume the test
# process writes to here: this machine's disk. By default the floor is 5% of it, up to 20 GB, so on a machine with
# less than that free every unit test that stores a file was refused (507, "The server's storage is nearly full"),
# although none of them is about the floor. So the run's settings start with the floor off; the floor's own tests
# (tests/test_free_space.py) set the floor and the volume's figures they need. A run given MIN_FREE_SPACE_GB in its
# environment keeps that value.
TEST_RUN_FREE_SPACE_GB = 0


def _no_free_space_floor_unless_named(settings):
    if "MIN_FREE_SPACE_GB" not in os.environ and hasattr(settings, "min_free_space_gb"):
        settings.min_free_space_gb = TEST_RUN_FREE_SPACE_GB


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
#
# Those named questions are not the only ones. The update and a setup re-run ask the web container which
# version it runs (`docker exec vault ... /app/VERSION`, then `docker cp` from a stopped one), and other
# paths ask for networks, images and compose state: on a host where a vault runs, that vault answered, and a
# newer one refused every update under test as a step back. So no docker command dockvault.py runs in a
# unit test reaches the host's Docker: the module gets a subprocess of its own (_HostToolSubprocess) whose
# run answers every docker command as a host where none of the vault exists, and the `run=subprocess.run`
# defaults its functions bound when it was loaded are given the same answer. Every other command runs as
# before. A test that sets dv.subprocess.run, or passes its own `run=`, is answered by its own; one that
# replaced subprocess.run itself is too, as it was when dockvault.py's subprocess was the process's.
# That holds for every copy of dockvault.py the run has loaded, not only one in the test module's globals (a
# copy a helper or a fixture loads is noted as it loads, below). And whatever way remains, a docker process
# that dockvault.py starts in a unit test fails as if there were no docker, and fails the test.
_NOTHING_RUNS = {
    "container_running": False,
    "container_paused": None,
    "container_exists": False,
    "admin_bootstrap_done": None,
    "read_key_canary": None,
}


# subprocess.run as the test process started with it: what the host's Docker would be reached through.
_HOST_SUBPROCESS_RUN = subprocess.run


def is_docker_command(cmd) -> bool:
    """Whether ``cmd`` (as given to subprocess.run) starts the docker command."""
    return (isinstance(cmd, (list, tuple)) and bool(cmd)
            and os.path.basename(str(cmd[0])).lower() in ("docker", "docker.exe"))


def _no_vault_here(cmd, kwargs):
    """What Docker answers on a host where none of the vault exists: no such container, network or image."""
    text = bool(kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding"))
    said = "Error response from daemon: No such object"
    return subprocess.CompletedProcess(list(cmd), 1, "" if text else b"", said if text else said.encode())


class _HostToolSubprocess:
    """The subprocess module as a unit test's dockvault.py sees it: ``run`` answers every docker command with
    _no_vault_here; every other command, and every other name, is the real module's, looked up when it is used."""

    def run(self, cmd, *args, **kwargs):
        current = subprocess.run
        if current is _HOST_SUBPROCESS_RUN and is_docker_command(cmd):
            return _no_vault_here(cmd, kwargs)
        return current(cmd, *args, **kwargs)

    def bound_default(self, cmd, *args, **kwargs):
        """For a `run=subprocess.run` default: docker is answered as above, and every other command runs on the
        subprocess.run the default was bound to, as it did before."""
        if is_docker_command(cmd):
            return _no_vault_here(cmd, kwargs)
        return _HOST_SUBPROCESS_RUN(cmd, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(subprocess, name)


def functions_of(module):
    """Every function dockvault.py defines at its top level or in its classes (methods, static and class methods),
    and nothing it imported."""
    import types
    found = []
    for value in vars(module).values():
        candidates = [value]
        if isinstance(value, type) and value.__module__ == module.__name__:
            candidates = [getattr(member, "__func__", member) for member in vars(value).values()]
        found.extend(c for c in candidates
                     if isinstance(c, types.FunctionType) and c.__globals__ is vars(module))
    return found


def _no_host_docker_for(module, monkeypatch):
    tools = _HostToolSubprocess()
    monkeypatch.setattr(module, "subprocess", tools)
    for function in functions_of(module):
        if function.__defaults__ and any(d is _HOST_SUBPROCESS_RUN for d in function.__defaults__):
            monkeypatch.setattr(function, "__defaults__", tuple(
                tools.bound_default if d is _HOST_SUBPROCESS_RUN else d for d in function.__defaults__))
        if function.__kwdefaults__ and any(d is _HOST_SUBPROCESS_RUN for d in function.__kwdefaults__.values()):
            monkeypatch.setattr(function, "__kwdefaults__", {
                k: tools.bound_default if d is _HOST_SUBPROCESS_RUN else d for k, d in function.__kwdefaults__.items()})


def _nothing_runs(real, answer):
    def stand_in(*args, **kwargs):
        return real(*args, **kwargs) if "run" in kwargs else answer
    return stand_in


# Every copy of dockvault.py the run loads, whenever and wherever it is loaded: at a test module's top, in a
# helper a test calls, in a fixture of any scope, or by `import dockvault`. A copy held only by a fixture or a
# local variable is not in the test module's globals, so the copies are noted as the loader runs them, and each
# unit test patches every one still alive and every one loaded while it runs.
_DOCKVAULT_COPIES = weakref.WeakSet()
_LATE_COPY = {"patch": None}  # set for the length of a unit test: what to do with a copy loaded during it


def _is_dockvault_copy(module) -> bool:
    return os.path.basename(getattr(module, "__file__", None) or "") == "dockvault.py"


def _note_dockvault_copies():
    from importlib.machinery import SourceFileLoader
    run_module = SourceFileLoader.exec_module

    def exec_module(self, module):
        run_module(self, module)
        if _is_dockvault_copy(module):
            _DOCKVAULT_COPIES.add(module)
            if _LATE_COPY["patch"] is not None:
                _LATE_COPY["patch"](module)
    SourceFileLoader.exec_module = exec_module


_note_dockvault_copies()


def _from_dockvault() -> bool:
    """Whether the code that is starting a process runs in a copy of dockvault.py."""
    frame = sys._getframe(2)
    while frame is not None:
        if os.path.basename(frame.f_code.co_filename) == "dockvault.py":
            return True
        frame = frame.f_back
    return False


def _docker_refusing_popen(reached):
    """subprocess.Popen as a unit test sees it: a docker command started from dockvault.py is noted in
    ``reached`` and fails as if there were no docker on the host, so it never reaches the host's Docker; the
    test is failed at its end. Every other process starts as before."""
    real = subprocess.Popen

    class Popen(real):
        def __init__(self, args, *rest, **kwargs):
            if is_docker_command(args) and _from_dockvault():
                reached.append(" ".join(str(a) for a in args[:4]))
                raise FileNotFoundError(2, "docker is not reached from a unit test", str(args[0]))
            super().__init__(args, *rest, **kwargs)
    return Popen


@pytest.fixture(autouse=True)
def _host_tool_unit_tests_see_no_running_deployment(_settings_as_the_run_started, request, monkeypatch):
    # _settings_as_the_run_started is asked for first, and only for the order: this fixture is the one
    # that brings `monkeypatch` into every test, and a fixture set up later is undone earlier.
    if request.node.get_closest_marker("unit") is None or request.node.get_closest_marker("docker") is not None:
        yield
        return
    import types

    def patch(module):
        _no_host_docker_for(module, monkeypatch)
        for name, answer in _NOTHING_RUNS.items():
            if hasattr(module, name):      # a copy from an older release may not have it yet
                monkeypatch.setattr(module, name, _nothing_runs(getattr(module, name), answer))

    copies = {id(m): m for m in list(_DOCKVAULT_COPIES)}
    for module in vars(request.module).values():     # `import dockvault as dv`, or a copy loaded from its file
        if isinstance(module, types.ModuleType) and _is_dockvault_copy(module):
            copies[id(module)] = module
    for module in copies.values():
        patch(module)
    monkeypatch.setitem(_LATE_COPY, "patch", patch)         # a copy the test loads itself is patched as it loads
    reached = []
    request.node.docker_reached = reached             # tests/test_tool_tests_reach_no_docker.py reads it
    monkeypatch.setattr(subprocess, "Popen", _docker_refusing_popen(reached))
    yield
    if reached:
        pytest.fail("dockvault.py started docker in a unit test (it would have reached the host's Docker): "
                    + "; ".join(reached[:5]), pytrace=False)


# ---------------------------------------------------------------------------
# On a real PostgreSQL, a side that waits for the other is given the time the machine needs.
# ---------------------------------------------------------------------------
# A test of tests/*_pg.py holds one of two sides until it sees the other wait for its lock, and lets it go then. For
# some of these locks the vault waits half a second at most (app/services/sign_in.py WRITE_WAIT_MS), and answers as busy
# after that. A machine that stood still for so long between the two made the second side busy where the test asks what
# it does once its turn comes. So that wait is a long one in these files, and in every test marked docker: some run the
# app's code on a PostgreSQL of their own in files of other names. A test about the short wait itself, or about
# what is served beside it, asks for the fixture the_short_wait and has the vault's own.
LONG_ENOUGH_FOR_A_SLOW_MACHINE_MS = 30000


@pytest.fixture
def the_short_wait():
    """The vault's own short wait for a lock (sign_in.WRITE_WAIT_MS), in milliseconds, as it is: for a test about it."""
    from app.services import sign_in
    return sign_in.WRITE_WAIT_MS


@pytest.fixture(autouse=True)
def _a_side_that_waits_is_given_time(_settings_as_the_run_started, request, monkeypatch):
    sign_in = sys.modules.get("app.services.sign_in")       # never imported: nothing of the test waits by it
    on_postgres = request.node.path.name.endswith("_pg.py") or request.node.get_closest_marker("docker") is not None
    if sign_in is not None and on_postgres and "the_short_wait" not in request.fixturenames:
        monkeypatch.setattr(sign_in, "WRITE_WAIT_MS", LONG_ENOUGH_FOR_A_SLOW_MACHINE_MS)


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

    Signed in, it deletes the accounts that runs which stopped part-way left on the stack, and at the end of the
    run the accounts this run made and left (see "The accounts a run makes are deleted").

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
    if isinstance(client, PersonalAdminClient):
        start_without_an_authenticator(admin_creds["username"], admin_creds["password"])
    client.login(admin_creds["username"], admin_creds["password"])
    if isinstance(client, PersonalAdminClient):
        client.prepare(admin_creds["username"])
    _OPEN_UPLOADS["administrator"] = client      # cancels what a client of its account left open (end_open_uploads)
    try:
        _tell_of_accounts_left(delete_accounts_of_ended_runs(client, made_accounts()),
                               "that a run on this stack made before it stopped part-way")
    except Exception as exc:  # noqa: BLE001 -- bookkeeping: the run goes on, and the next one tries again
        _warn(f"the accounts runs that stopped part-way left were not looked at: {type(exc).__name__}: {exc}")
    # "Not now" to encrypted notes: once a test gave this account an encryption key, the Notes page would ask, over
    # what a later test presses. An older release under test has no such question (404).
    client.put("/notes/encryption-choice", json={"choice": "later"})
    yield client
    _tell_of_accounts_left(delete_accounts_this_run_left(client, made_accounts()), "this run made and left")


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


def why_not_the_stack_under_test(container):
    """None when the container named ``container`` is part of the stack that serves VAULT_BASE_URL on this computer:
    it, or a container of the same Compose project, publishes the address's port here. Otherwise why not (no such
    container, a vault under test elsewhere, or a container of another stack). The containers' default names are the
    ones a real deployment uses, so a test that reads or changes one by name checks it first: a suite pointed at a
    test stack never reaches a vault of the same names that runs here too."""
    from urllib.parse import urlsplit
    url = urlsplit(BASE_URL)
    if (url.hostname or "") not in ("localhost", "127.0.0.1", "::1"):
        return f"the vault under test is not on this computer, so no {container} container here serves it"
    port = str(url.port or (443 if url.scheme == "https" else 80))

    def docker(*args):
        return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=30)

    try:
        found = docker("inspect", "-f", '{{ index .Config.Labels "com.docker.compose.project" }}', container)
        if found.returncode != 0:
            return f"no {container} container on this host"
        project = found.stdout.strip()
        names = [container]
        if project and project != "<no value>":
            mates = docker("ps", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.Names}}")
            names += [n for n in mates.stdout.split() if n != container]
        for name in names:
            ports = docker("port", name)
            if any(line.rsplit(":", 1)[-1].strip() == port for line in ports.stdout.splitlines()):
                return None
    except FileNotFoundError:
        return "docker is not available here"
    except subprocess.TimeoutExpired:
        return "docker did not answer"
    return f"the {container} container is not part of the stack serving the vault under test (port {port})"


def skip_unless_the_stack_under_test(container):
    """Skip, saying why, unless ``container`` is part of the stack under test (why_not_the_stack_under_test)."""
    why = why_not_the_stack_under_test(container)
    if why:
        pytest.skip(why)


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
