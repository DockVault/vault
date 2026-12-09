"""Live API acceptance for public self-signup (POST /auth/signup) and GET /auth/policy.

Covers: signup disabled -> 404; the enabled happy path (a self-signed account is a plain USER,
active, and can immediately log in); username taken; email taken; email case-variant taken;
malformed + multiple-'@' email -> 422; email required-vs-optional (absent creates a NULL-email
account); domain allow/deny incl. subdomain positives/negatives; uppercase-domain + whitespace
normalization; plus-addressing; unicode/IDN rejection (the ASCII decision that closes the homograph
gate mismatch); weak password; mass-assignment ignored (no admin/quota/active escalation from the
body); the per-username rate limit; and the /auth/policy minimal-key negative test (no domain lists,
invite settings, or SMTP/brand leak).

The settings row is global, so every test restores the keys it touches and deletes any account it
creates. A key the deployment never set is restored by removing it again: GET /settings reports it as
None, and a save refuses None for these keys, so putting the snapshot back as it was read restored
nothing at all and left a password policy switched on for every later test.
"""
import json
import warnings

import pytest

from conftest import BASE_URL, unique
from _account_change_helpers import psql
from _settings_rows import set_value

pytestmark = pytest.mark.integration

ACCOUNT_KEYS = ("email_requirement", "invite_enabled", "invite_ttl_hours", "signup_enabled",
                "signup_email_domain_mode", "signup_email_domains", "login_identifier",
                "email_change_requires_verification")
PASSWORD_KEYS = ("password_min_length", "require_uppercase", "require_lowercase",
                 "require_numbers", "require_special")
# The mail settings the public-policy test fills in. Left behind, they make the next start import them as the
# deployment's sending profile, and every later test then runs with mail configured. The password is emptied
# with them, since a stored one may not follow the relay to the test's server unless it is entered again; no
# GET returns it, so the restore removes it.
SMTP_KEYS = ("smtp_server", "from_email", "smtp_password")
SNAPSHOT_KEYS = ACCOUNT_KEYS + PASSWORD_KEYS + SMTP_KEYS

STRONG_PW = "S1gnup-Passw0rd!"


def _snapshot(admin):
    before = admin.get("/settings").json()
    return {k: before.get(k) for k in SNAPSHOT_KEYS}


def _stored_settings():
    """The settings the deployment stores (the general row), as stored."""
    raw = psql("SELECT value FROM system_settings WHERE key = 'global'")
    return json.loads(raw) if raw else {}


def _remove_stored(keys):
    """Remove keys from the stored settings, as if they had never been set (no route removes one)."""
    removed = "".join(f" - '{k}'" for k in keys)
    psql(set_value(f"(value::jsonb{removed})::json"))     # the stamp moved, so the stack sees it


def _restore(admin, snap):
    """Put the snapshot back: a key that had a value is saved again; a key that was never set is removed."""
    held = {k: v for k, v in snap.items() if v is not None}
    never_set = sorted(k for k, v in snap.items() if v is None)
    if held:
        r = admin.put("/settings", json=held)
        assert r.status_code == 200, r.text
    if never_set:
        try:
            _remove_stored(never_set)
        except pytest.skip.Exception as exc:     # no database container to reach (a remote deployment)
            warnings.warn(f"could not remove {never_set} from the stored settings: {exc}")


@pytest.fixture
def restore_settings(admin):
    """Snapshot the account + password-policy keys these tests mutate and put them back afterwards."""
    snap = _snapshot(admin)
    yield snap
    _restore(admin, snap)


def test_every_setting_a_test_here_writes_is_in_the_snapshot():
    import ast
    from pathlib import Path
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    written = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) in ("_set", "_enable_signup"):
            written |= {kw.arg for kw in node.keywords if kw.arg}
        if isinstance(node, ast.FunctionDef) and node.name == "_enable_signup":
            for d in ast.walk(node):
                if isinstance(d, ast.Dict):
                    written |= {k.value for k in d.keys if isinstance(k, ast.Constant)}
    assert {"signup_enabled", "require_uppercase", "smtp_server"} <= written
    assert written <= set(SNAPSHOT_KEYS), f"written but never put back: {sorted(written - set(SNAPSHOT_KEYS))}"


def test_the_restore_removes_a_key_that_was_never_set_and_saves_one_that_was(admin):
    original = _snapshot(admin)
    try:
        _remove_stored(["require_special"])
        snap = _snapshot(admin)
        assert snap["require_special"] is None, "a key never set is reported as None"
        _set(admin, require_special=True, password_min_length=(snap["password_min_length"] or 8) + 3)
        _restore(admin, snap)
        assert "require_special" not in _stored_settings()
        after = _snapshot(admin)
        assert after["require_special"] is None
        assert after["password_min_length"] == snap["password_min_length"]
    finally:
        _restore(admin, original)


def _set(admin, **kw):
    r = admin.put("/settings", json=kw)
    assert r.status_code == 200, r.text


def _enable_signup(admin, **overrides):
    """Turn signup on with a permissive baseline (email optional, username login, domain off)."""
    payload = {"signup_enabled": True, "email_requirement": "optional",
               "login_identifier": "username", "signup_email_domain_mode": "off",
               "signup_email_domains": []}
    payload.update(overrides)
    _set(admin, **payload)


def _cleanup(admin, *usernames):
    rows = admin.get("/users").json()
    by_name = {u.get("username"): u.get("id") for u in rows}
    for name in usernames:
        uid = by_name.get(name)
        if uid:
            admin.delete_user(uid)


def _signup(admin, body):
    return admin.clone_anonymous().post("/auth/signup", json=body)


def _find(admin, username):
    for u in admin.get("/users").json():
        if u.get("username") == username:
            return u
    return None


# ---- GET /auth/policy: minimal public surface --------------------------------------------------
def test_auth_policy_minimal_keys_and_no_leak(admin, restore_settings):
    # deliberately load the settings blob with things that MUST NOT leak to the login screen
    _set(admin, signup_enabled=True, login_identifier="either", email_requirement="required",
         invite_enabled=True, invite_ttl_hours=72,
         signup_email_domain_mode="denylist", signup_email_domains=["evil.com"],
         smtp_server="mail.example.com", from_email="vault@example.com", smtp_password="")

    r = admin.clone_anonymous().get("/auth/policy")
    assert r.status_code == 200, r.text
    body = r.json()

    assert body["signup_enabled"] is True
    assert body["login_identifier"] == "either"
    assert body["email_requirement"] == "required"
    pp = body["password_policy"]
    assert isinstance(pp, dict)

    # EXACT key-set (not just a denylist): any future key added to the response — sensitive or not —
    # trips this and forces a review of the public surface.
    assert set(body) == {"signup_enabled", "password_reset_enabled", "login_identifier",
                         "email_requirement", "password_policy", "methods"}
    assert set(pp) == {"min_length", "require_uppercase", "require_lowercase",
                       "require_numbers", "require_special"}
    # What the sign-in page may offer: the form, the passkey button, the provider buttons; nothing else, and
    # each provider entry (when there are any) only its id, label, kind, icon and order.
    methods = body["methods"]
    assert set(methods) == {"password", "passkeys", "providers", "origin"}
    # The address the passkey and provider buttons work at: the configured one (in every emailed link), or none.
    assert methods["origin"] is None or methods["origin"] == admin.base_url.rstrip("/")
    assert methods["password"] in ("visible", "link", "hidden") and isinstance(methods["passkeys"], bool)
    assert isinstance(methods["providers"], list)
    for provider in methods["providers"]:
        assert set(provider) == {"id", "label", "kind", "icon", "order"}

    # NEGATIVE (belt-and-braces): none of the leak-sensitive keys may ride along.
    for leaked in ("invite_enabled", "invite_ttl_hours", "signup_email_domain_mode",
                   "signup_email_domains", "email_change_requires_verification",
                   "smtp_server", "from_email", "smtp_password", "zero_knowledge_enabled",
                   "directory_search_scope", "rate_limit_api_enabled", "sharing_enabled"):
        assert leaked not in body, f"/auth/policy leaked {leaked!r}"


# ---- master switch -----------------------------------------------------------------------------
def test_signup_disabled_returns_404(admin, restore_settings):
    _set(admin, signup_enabled=False)
    r = _signup(admin, {"username": unique("nope"), "password": STRONG_PW})
    assert r.status_code == 404, r.text


# ---- happy path --------------------------------------------------------------------------------
def test_signup_happy_path_creates_active_plain_user(admin, restore_settings):
    _enable_signup(admin)
    name = unique("newbie")
    try:
        r = _signup(admin, {"username": name, "password": STRONG_PW,
                            "email": f"{name}@example.com"})
        assert r.status_code == 200, r.text
        assert r.json()["username"] == name

        # a self-signed account is a plain USER, active, and can log in immediately
        row = _find(admin, name)
        assert row is not None
        assert str(row.get("role")).lower() == "user"
        assert row.get("is_active") is True
        assert row.get("is_locked") in (False, None)

        anon = admin.clone_anonymous()
        assert anon.login(name, STRONG_PW), "self-signed account cannot log in"
    finally:
        _cleanup(admin, name)


def test_signup_email_absent_when_optional_creates_null_email(admin, restore_settings):
    _enable_signup(admin, email_requirement="optional", login_identifier="username")
    name = unique("noemail")
    try:
        r = _signup(admin, {"username": name, "password": STRONG_PW})
        assert r.status_code == 200, r.text
        row = _find(admin, name)
        assert row is not None
        assert not (row.get("email") or "")   # created with NO email
    finally:
        _cleanup(admin, name)


# ---- uniqueness --------------------------------------------------------------------------------
def test_signup_username_taken(admin, restore_settings):
    _enable_signup(admin)
    existing = admin.create_user(role="user")
    try:
        r = _signup(admin, {"username": existing["_username"], "password": STRONG_PW,
                            "email": f"{unique('e')}@example.com"})
        assert r.status_code == 400, r.text
    finally:
        _cleanup(admin, existing["_username"])


def test_signup_email_taken_including_case_variant(admin, restore_settings):
    _enable_signup(admin)
    addr = f"{unique('owner')}@example.com"
    existing = admin.create_user(role="user", email=addr)
    name = unique("dup")
    try:
        # exact
        r = _signup(admin, {"username": unique("d1"), "password": STRONG_PW, "email": addr})
        assert r.status_code == 400, r.text
        # case-variant of the SAME address collides through the folded uniqueness check
        variant = addr.upper()
        r2 = _signup(admin, {"username": name, "password": STRONG_PW, "email": variant})
        assert r2.status_code == 400, r2.text
    finally:
        _cleanup(admin, existing["_username"], name)


# ---- email shape (schema layer) ----------------------------------------------------------------
@pytest.mark.parametrize("bad_email", ["not-an-email", "a@b@example.com", "user@example"])
def test_signup_malformed_email_422(admin, restore_settings, bad_email):
    _enable_signup(admin)
    r = _signup(admin, {"username": unique("mal"), "password": STRONG_PW, "email": bad_email})
    assert r.status_code == 422, f"{bad_email!r} -> {r.status_code}: {r.text}"


def test_signup_email_required_missing_400(admin, restore_settings):
    _enable_signup(admin, email_requirement="required")
    r = _signup(admin, {"username": unique("req"), "password": STRONG_PW})
    assert r.status_code == 400, r.text


def test_signup_email_required_when_login_is_email(admin, restore_settings):
    # even with email_requirement 'optional', email login needs an address to sign in with
    _enable_signup(admin, email_requirement="optional", login_identifier="email")
    r = _signup(admin, {"username": unique("emx"), "password": STRONG_PW})
    assert r.status_code == 400, r.text


# ---- domain gate -------------------------------------------------------------------------------
def test_signup_denylist_blocks_domain_and_subdomain(admin, restore_settings):
    _enable_signup(admin, signup_email_domain_mode="denylist", signup_email_domains=["evil.com"])
    ok = unique("d_ok")
    try:
        assert _signup(admin, {"username": unique("d1"), "password": STRONG_PW,
                               "email": "x@evil.com"}).status_code == 400            # exact domain blocked
        assert _signup(admin, {"username": unique("d2"), "password": STRONG_PW,
                               "email": "x@sub.evil.com"}).status_code == 400        # subdomain blocked
        # notevil.com is NOT a subdomain of evil.com (the '.' boundary matters) -> allowed
        r = _signup(admin, {"username": ok, "password": STRONG_PW, "email": f"{ok}@notevil.com"})
        assert r.status_code == 200, r.text
    finally:
        _cleanup(admin, ok)


def test_signup_allowlist_is_exact_no_subdomains(admin, restore_settings):
    _enable_signup(admin, signup_email_domain_mode="allowlist", signup_email_domains=["acme.com"])
    hit, miss, sub = unique("a_hit"), unique("a_miss"), unique("a_sub")
    try:
        assert _signup(admin, {"username": hit, "password": STRONG_PW,
                               "email": f"{hit}@acme.com"}).status_code == 200
        assert _signup(admin, {"username": miss, "password": STRONG_PW,
                               "email": f"{miss}@other.com"}).status_code == 400
        assert _signup(admin, {"username": sub, "password": STRONG_PW,
                               "email": f"{sub}@sub.acme.com"}).status_code == 400   # subdomain NOT covered
    finally:
        _cleanup(admin, hit, miss, sub)


def test_signup_domain_uppercase_and_whitespace_normalized(admin, restore_settings):
    _enable_signup(admin, signup_email_domain_mode="allowlist", signup_email_domains=["acme.com"])
    name = unique("norm")
    try:
        r = _signup(admin, {"username": name, "password": STRONG_PW,
                            "email": f"  {name}@ACME.COM "})
        assert r.status_code == 200, r.text
    finally:
        _cleanup(admin, name)


def test_signup_plus_addressing_allowed(admin, restore_settings):
    _enable_signup(admin, signup_email_domain_mode="allowlist", signup_email_domains=["acme.com"])
    name = unique("plus")
    try:
        r = _signup(admin, {"username": name, "password": STRONG_PW,
                            "email": f"{name}+tag@acme.com"})
        assert r.status_code == 200, r.text
    finally:
        _cleanup(admin, name)


@pytest.mark.parametrize("idn_email", ["x@bücher.de", "x@evіl.com"])  # unicode IDN + Cyrillic homograph
def test_signup_unicode_idn_email_rejected_400(admin, restore_settings, idn_email):
    # ASCII-only signup: a unicode domain would slip the ASCII/punycode allow/deny gate. Homograph
    # of a denylisted domain must not get through either. EmailStr accepts these, so it is the
    # handler's ASCII gate that returns 400 (not a 422 schema rejection).
    _enable_signup(admin, signup_email_domain_mode="denylist", signup_email_domains=["evil.com"])
    r = _signup(admin, {"username": unique("idn"), "password": STRONG_PW, "email": idn_email})
    assert r.status_code == 400, f"{idn_email!r} -> {r.status_code}: {r.text}"


# ---- username validated identically to every other creation path -------------------------------
@pytest.mark.parametrize("bad_username,expect", [
    ("ab", 422),               # under the 3-char floor (schema)
    ("has@sign", 422),         # '@' banned (would shadow an email under 'either' login)
    ("has<script>", 422),      # markup chars banned
])
def test_signup_username_shape_enforced(admin, restore_settings, bad_username, expect):
    _enable_signup(admin)
    r = _signup(admin, {"username": bad_username, "password": STRONG_PW,
                        "email": f"{unique('u')}@example.com"})
    assert r.status_code == expect, f"{bad_username!r} -> {r.status_code}: {r.text}"


def test_signup_domain_block_message_is_generic_across_modes(admin, restore_settings):
    # A blocked address returns the SAME generic message whether it missed an allowlist, hit a
    # denylist, or was rejected as non-ASCII — so the response can't be used to fingerprint the mode.
    _enable_signup(admin, signup_email_domain_mode="allowlist", signup_email_domains=["acme.com"])
    miss = _signup(admin, {"username": unique("g1"), "password": STRONG_PW, "email": "x@other.com"})
    idn = _signup(admin, {"username": unique("g2"), "password": STRONG_PW, "email": "x@bücher.de"})
    _set(admin, signup_email_domain_mode="denylist", signup_email_domains=["evil.com"])
    hit = _signup(admin, {"username": unique("g3"), "password": STRONG_PW, "email": "x@evil.com"})
    for r in (miss, idn, hit):
        assert r.status_code == 400, r.text
    msgs = {miss.json().get("detail"), idn.json().get("detail"), hit.json().get("detail")}
    assert len(msgs) == 1, f"domain-block message differs across modes (fingerprintable): {msgs}"


# ---- password policy ---------------------------------------------------------------------------
def test_signup_weak_password_400(admin, restore_settings):
    _enable_signup(admin)
    _set(admin, require_uppercase=True, require_numbers=True, password_min_length=10)
    # >= 8 chars (so it clears the schema floor) but violates the org policy
    r = _signup(admin, {"username": unique("weak"), "password": "alllowercase",
                        "email": f"{unique('w')}@example.com"})
    assert r.status_code == 400, r.text


def test_signup_short_password_422(admin, restore_settings):
    _enable_signup(admin)
    r = _signup(admin, {"username": unique("short"), "password": "a1B!",
                        "email": f"{unique('s')}@example.com"})
    assert r.status_code == 422, r.text   # under the model's 8-char floor


# ---- mass-assignment ---------------------------------------------------------------------------
def test_signup_mass_assignment_ignored(admin, restore_settings):
    _enable_signup(admin)
    name = unique("massass")
    try:
        r = _signup(admin, {
            "username": name, "password": STRONG_PW, "email": f"{name}@example.com",
            # none of these may take effect — they aren't fields on SignupRequest
            "role": "admin", "is_active": False, "is_locked": True,
            "storage_quota_gb": 999999, "created_by": "00000000-0000-0000-0000-000000000000",
        })
        assert r.status_code == 200, r.text
        row = _find(admin, name)
        assert row is not None
        assert str(row.get("role")).lower() == "user", "signup minted a non-user role"
        assert row.get("is_active") is True, "signup honored a body is_active=false"
        assert row.get("is_locked") in (False, None), "signup honored a body is_locked=true"
        # the injected quota must not have taken effect (account inherits the deployment default)
        if "storage_quota_bytes" in row:
            assert row.get("storage_quota_bytes") is None, "signup honored a body storage quota"
    finally:
        _cleanup(admin, name)


# ---- rate limit (per-username hard cap of 5/60s, testable even with the round's inflated caps) --
def test_signup_rate_limited_per_username(admin, restore_settings):
    _enable_signup(admin)
    name = unique("rl")
    codes = []
    try:
        for _ in range(6):
            codes.append(_signup(admin, {"username": name, "password": STRONG_PW,
                                         "email": f"{unique('rl')}@example.com"}).status_code)
        assert codes[0] == 200, codes
        assert 429 in codes, f"per-username throttle never fired: {codes}"
    finally:
        _cleanup(admin, name)


# ---- audit -------------------------------------------------------------------------------------
def test_signup_outcomes_are_audited(admin, restore_settings):
    _enable_signup(admin)
    name = unique("aud")
    try:
        assert _signup(admin, {"username": name, "password": STRONG_PW,
                               "email": f"{name}@example.com"}).status_code == 200
        _set(admin, signup_enabled=False)
        _signup(admin, {"username": unique("audx"), "password": STRONG_PW})  # a disabled failure
        r = admin.get("/audit/events", params={"limit": 200})
        if r.status_code != 200:
            pytest.skip("audit events endpoint unavailable")
        rows = r.json()
        rows = rows.get("events", rows) if isinstance(rows, dict) else rows
        pairs = [(e.get("action"), e.get("level")) for e in rows]
        # both outcomes recorded DISTINCTLY (the success action is a strict substring of the failed
        # one, so a substring match would be vacuous — match the exact action + level instead).
        assert ("account_self_signup", "success") in pairs, pairs[:10]
        assert any(a == "account_self_signup_failed" for a, _ in pairs), pairs[:10]
    finally:
        _cleanup(admin, name)
